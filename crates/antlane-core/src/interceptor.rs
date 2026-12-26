use crate::exit_guard::RuleExitGuardRuntimeEffect;
use crate::mihomo::{is_direct_like_outbound, SystemUpdaterRuntimeRoute};
use crate::nat_table::{
    rewrite_ipv4_tcp_packet_without_checksum,
    rewrite_wsl_forward_ipv4_tcp_to_relay_without_checksum,
    rewrite_wsl_relay_reply_ipv4_tcp_without_checksum, FlowLifecycleState, NatFlowEntry, NatKey,
    NatTable, PacketRewriteOutcome, WslForwardNatKey, WslForwardRewriteOutcome, WslNatFlowEntry,
    WslNatKey, WslNatTable, WslRelayNatKey, WslReplyRewriteOutcome,
};
#[cfg(test)]
use crate::nat_table::rewrite_ipv4_tcp_packet;
use crate::process_tree::{
    query_live_process, ActiveRunProtection, ProcessTreeTracker, ResolvedProcess,
};
use crate::proxy_client::{
    configure_tcp_keepalive, connect_via_proxy, Socks5UdpRelay, TargetAddr,
    SOCKS5_UDP_HEADER_MAX_LEN,
};
use crate::service_resolver::{ServicePidResolver, TcpEndpointHint};
use crate::sniffer::{
    is_known_ech_public_name, is_tls_client_hello_incomplete, normalize_and_validate_domain,
    sniff_domain_info, tls_client_hello_expected_len, SniffedHost,
    MAX_TLS_CLIENT_HELLO_SNIFF_LEN,
};
use crate::traffic_stats::{FlowByteCounters, FlowProto, TrafficStatsCollector};
use crate::windivert_ffi::{
    host_u32x4_to_ip, recalc_ipv4_checksums_in_place, recalc_ipv6_tcp_checksum_in_place,
    split_windivert_packet_ranges, WinDivertAddress, WinDivertApi, WinDivertHandle,
    WINDIVERT_BATCH_MAX, WINDIVERT_EVENT_FLOW_DELETED, WINDIVERT_EVENT_FLOW_ESTABLISHED,
    WINDIVERT_EVENT_SOCKET_ACCEPT, WINDIVERT_EVENT_SOCKET_BIND, WINDIVERT_EVENT_SOCKET_CLOSE,
    WINDIVERT_EVENT_SOCKET_CONNECT, WINDIVERT_FLAG_RECV_ONLY, WINDIVERT_FLAG_SNIFF,
    WINDIVERT_LAYER_FLOW, WINDIVERT_LAYER_NETWORK, WINDIVERT_LAYER_NETWORK_FORWARD,
    WINDIVERT_LAYER_SOCKET, WINDIVERT_MTU_MAX, WINDIVERT_PARAM_QUEUE_LENGTH,
    WINDIVERT_PARAM_QUEUE_SIZE, WINDIVERT_PARAM_QUEUE_TIME,
};
use antlane_common::{
    custom_proxy_mihomo_name, exit_guard_failover_binding_id, is_run_session_id, is_tailscale_ipv4,
    is_tailscale_ipv6, parse_cross_profile_node_mihomo_name, parse_custom_proxy_mihomo_name,
    AppConfig, AppRule, ConnectionDiagnosticCode, ConnectionEvent, DefaultAppPolicy,
    DnsEnhancedMode, DnsProxyScope, LineageInheritanceSource,
    MatchMode, ParsedLanTarget, ProxyHealthStatus, ProxyProtocol, ProxyServerConfig, RuleAction,
    SplitLaneTarget, WslRuntimeStatus, BUILTIN_MIHOMO_PROXY_ID, DEFAULT_POLICY_RULE_ID,
    SYSTEM_UPDATER_LISTENER_NAME, SYSTEM_UPDATER_RULE_ID, TRAFFIC_DEFAULT_POLICY_KEY,
    TRAFFIC_RUN_SESSION_KEY, TRAFFIC_SYSTEM_UPDATER_KEY, TRAFFIC_WSL_PROXY_KEY,
};
use anyhow::{anyhow, Result};
use dashmap::{mapref::entry::Entry, DashMap};
use sha2::{Digest, Sha256};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_DATA, ERROR_NOT_ENOUGH_MEMORY, ERROR_NO_DATA, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

pub const DEFAULT_RELAY_PORT: u16 = 19081;
pub const DEFAULT_POLICY_RULE_NAME: &str = "默认策略";
pub const SOCKET_LAYER_FILTER: &str = "!loopback and (tcp or udp)";
pub const FLOW_LAYER_FILTER: &str = "outbound and !loopback and udp";
pub const NETWORK_LAYER_FILTER: &str =
    "!loopback and ((ip and ((outbound and (tcp or udp)) or (!outbound and (tcp.DstPort == 19081 or tcp.DstPort == 53 or udp.DstPort == 53)))) or (ipv6 and outbound and (tcp or udp)))";
pub const FORWARD_LAYER_FILTER: &str = "(ip and (tcp or udp)) or (ipv6 and (tcp or udp))";

const NETWORK_RECV_BATCH_MAX: usize = 64;
const NETWORK_RECV_BUF_LEN: usize = 256 * 1024;
const META_RECV_BATCH_MAX: usize = 128;
const WINDIVERT_QUEUE_SIZE_BYTES: u64 = 32 * 1024 * 1024;

const _: () = {
    assert!(NETWORK_RECV_BATCH_MAX <= WINDIVERT_BATCH_MAX);
    assert!(META_RECV_BATCH_MAX <= WINDIVERT_BATCH_MAX);
    assert!(NETWORK_RECV_BUF_LEN >= WINDIVERT_MTU_MAX * 3);
};

pub fn build_network_layer_filter(relay_port: u16) -> String {
    format!(
        "!loopback and ((ip and ((outbound and (tcp or udp)) or (!outbound and (tcp.DstPort == {relay_port} or tcp.DstPort == 53 or udp.DstPort == 53)))) or (ipv6 and outbound and (tcp or udp)))"
    )
}

static MONOTONIC_EPOCH: OnceLock<Instant> = OnceLock::new();

fn monotonic_now_ms() -> u64 {
    MONOTONIC_EPOCH
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis() as u64
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectBypassMatch {
    Tailscale,
    LanAllowlist,
}

fn direct_bypass_reason(matched: DirectBypassMatch) -> &'static str {
    match matched {
        DirectBypassMatch::Tailscale => "Tailscale direct bypass",
        DirectBypassMatch::LanAllowlist => "LAN direct bypass",
    }
}

pub(crate) fn evaluate_direct_bypass(
    cfg: &AppConfig,
    bypass_tailscale: bool,
    bypass_lan_direct: bool,
    dst_ip: IpAddr,
    dst_port: u16,
    compiled_targets: &[ParsedLanTarget],
    default_gateways: Option<&[Ipv4Addr]>,
) -> Option<DirectBypassMatch> {
    // DNS anti-leak redline: ports 53 and 853 are NEVER direct-bypassed.
    if matches!(dst_port, 53 | 853) {
        return None;
    }
    // Strictly never bypass IPv6 when IPv6 blocking on proxy rules is enabled.
    if dst_ip.is_ipv6() && cfg.block_ipv6_on_proxy {
        return None;
    }

    if bypass_tailscale {
        match dst_ip {
            IpAddr::V4(v4) if is_tailscale_ipv4(v4) => return Some(DirectBypassMatch::Tailscale),
            IpAddr::V6(v6) if is_tailscale_ipv6(v6) => return Some(DirectBypassMatch::Tailscale),
            _ => {}
        }
    }

    if bypass_lan_direct {
        let matches_target = |target: &ParsedLanTarget| match dst_ip {
            IpAddr::V4(v4) => target.matches_v4(v4, dst_port),
            IpAddr::V6(v6) => target.matches_v6(v6, dst_port),
        };

        // Pass 1: explicit host (/32 or /128) takes precedence over default-gateway CIDR exclusion.
        if compiled_targets
            .iter()
            .any(|t| t.is_explicit_host && matches_target(t))
        {
            return Some(DirectBypassMatch::LanAllowlist);
        }

        // Pass 2: CIDR targets respect exclude_default_gateway for IPv4 gateways.
        if compiled_targets
            .iter()
            .any(|t| !t.is_explicit_host && matches_target(t))
        {
            if cfg.direct_bypass.exclude_default_gateway {
                if let IpAddr::V4(v4) = dst_ip {
                    match default_gateways {
                        None => return None,
                        Some(gateways) if gateways.contains(&v4) => return None,
                        Some(_) => {}
                    }
                }
            }
            return Some(DirectBypassMatch::LanAllowlist);
        }
    }

    None
}

fn direct_bypass_permitted_in_state(
    cfg: &AppConfig,
    kill_switch: bool,
    is_healthy: bool,
    rule_direct_blocked: bool,
) -> bool {
    !kill_switch || (is_healthy && !rule_direct_blocked) || cfg.direct_bypass.allow_during_kill_switch
}

#[derive(Debug, Clone)]
pub struct UdpBindPolicy {
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub root_process_name: Option<String>,
    #[allow(dead_code)]
    pub rule_id: Uuid,
    pub rule_name: String,
    pub mihomo_target: Option<String>,
    pub action: RuleAction,
    pub kill_switch: bool,
    pub allow_quic: bool,
    pub bypass_tailscale: bool,
    pub bypass_lan_direct: bool,
    pub target_exempt_direct: bool,
    pub preset_id: Option<Uuid>,
    pub process_creation_time: u64,
    pub event_logged: bool,
    pub roots_epoch: u64,
    #[allow(dead_code)]
    pub created_at: Instant,
    pub last_active_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpPolicyKey {
    pub local_ip: Ipv4Addr,
    pub local_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpSocketKey {
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub pid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpOutboundLaneKey {
    pub proxy_id: Uuid,
    pub proxy_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpSessionKey {
    pub socket: UdpSocketKey,
    pub lane: UdpOutboundLaneKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UdpRelayRouteKey {
    pid: u32,
    is_fake_ip: bool,
    rule_id: Uuid,
    roots_epoch: u64,
    ks_strict_epoch: u64,
    proxy_id: Uuid,
    proxy_host: String,
    proxy_port: u16,
    proxy_username: Option<String>,
    proxy_password: Option<String>,
}

pub struct UdpRelayChannel {
    relay_id: u64,
    route: UdpRelayRouteKey,
    tx: mpsc::Sender<(Ipv4Addr, u16, Vec<u8>)>,
    cancel_tx: tokio::sync::watch::Sender<bool>,
    last_active: Instant,
}

impl UdpRelayChannel {
    fn new(
        relay_id: u64,
        route: UdpRelayRouteKey,
        tx: mpsc::Sender<(Ipv4Addr, u16, Vec<u8>)>,
    ) -> (Self, tokio::sync::watch::Receiver<bool>) {
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        (
            Self {
                relay_id,
                route,
                tx,
                cancel_tx,
                last_active: Instant::now(),
            },
            cancel_rx,
        )
    }

    pub fn cancel(&self) {
        let _ = self.cancel_tx.send(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.cancel_tx.borrow()
    }

    fn cancel_sender(&self) -> tokio::sync::watch::Sender<bool> {
        self.cancel_tx.clone()
    }

    pub fn is_recent(&self, now: Instant, max_idle: Duration) -> bool {
        now.duration_since(self.last_active) < max_idle
    }
}

struct UdpRelayTaskRegistrationGuard {
    state: Arc<SharedInterceptorState>,
    relay_id: u64,
}

impl Drop for UdpRelayTaskRegistrationGuard {
    fn drop(&mut self) {
        self.state.active_udp_relay_tasks.remove(&self.relay_id);
    }
}

async fn wait_udp_relay_cancelled(cancel_rx: &mut tokio::sync::watch::Receiver<bool>) {
    if *cancel_rx.borrow() {
        return;
    }
    loop {
        match cancel_rx.changed().await {
            Ok(()) => {
                if *cancel_rx.borrow() {
                    return;
                }
            }
            Err(_) => {
                // Sender dropped without explicit `cancel()` (graceful socket close / idle prune):
                // pend forever so `select!` lets `rx.recv()` drain all queued datagrams until `None`.
                std::future::pending::<()>().await;
            }
        }
    }
}

enum UdpRelayStep<In> {
    Cancelled,
    ControlClosed,
    Outbound(Option<(Ipv4Addr, u16, Vec<u8>)>),
    Inbound(In),
}

async fn next_udp_relay_step_fair<ControlFut, InFut>(
    cancel_rx: &mut tokio::sync::watch::Receiver<bool>,
    rx: &mut mpsc::Receiver<(Ipv4Addr, u16, Vec<u8>)>,
    control_closed: ControlFut,
    inbound_fut: InFut,
    prefer_inbound: &mut bool,
) -> UdpRelayStep<InFut::Output>
where
    ControlFut: std::future::Future<Output = ()>,
    InFut: std::future::Future,
{
    if *cancel_rx.borrow() {
        return UdpRelayStep::Cancelled;
    }
    if *prefer_inbound && !rx.is_closed() {
        tokio::select! {
            biased;
            _ = wait_udp_relay_cancelled(cancel_rx) => UdpRelayStep::Cancelled,
            _ = control_closed => UdpRelayStep::ControlClosed,
            inbound = inbound_fut => {
                *prefer_inbound = false;
                if *cancel_rx.borrow() {
                    UdpRelayStep::Cancelled
                } else if rx.is_closed() {
                    match rx.try_recv() {
                        Ok(pkt) => UdpRelayStep::Outbound(Some(pkt)),
                        Err(mpsc::error::TryRecvError::Disconnected) => UdpRelayStep::Outbound(None),
                        Err(mpsc::error::TryRecvError::Empty) => UdpRelayStep::Inbound(inbound),
                    }
                } else {
                    UdpRelayStep::Inbound(inbound)
                }
            }
            maybe_pkt = rx.recv() => {
                *prefer_inbound = true;
                if *cancel_rx.borrow() {
                    UdpRelayStep::Cancelled
                } else {
                    UdpRelayStep::Outbound(maybe_pkt)
                }
            }
        }
    } else {
        tokio::select! {
            biased;
            _ = wait_udp_relay_cancelled(cancel_rx) => UdpRelayStep::Cancelled,
            _ = control_closed => UdpRelayStep::ControlClosed,
            maybe_pkt = rx.recv() => {
                *prefer_inbound = true;
                if *cancel_rx.borrow() {
                    UdpRelayStep::Cancelled
                } else {
                    UdpRelayStep::Outbound(maybe_pkt)
                }
            }
            inbound = inbound_fut => {
                *prefer_inbound = false;
                if *cancel_rx.borrow() {
                    UdpRelayStep::Cancelled
                } else if rx.is_closed() {
                    match rx.try_recv() {
                        Ok(pkt) => UdpRelayStep::Outbound(Some(pkt)),
                        Err(mpsc::error::TryRecvError::Disconnected) => UdpRelayStep::Outbound(None),
                        Err(mpsc::error::TryRecvError::Empty) => UdpRelayStep::Inbound(inbound),
                    }
                } else {
                    UdpRelayStep::Inbound(inbound)
                }
            }
        }
    }
}

enum WslUdpRelayStep<In> {
    ControlClosed,
    Revoked,
    Outbound(Option<(Ipv4Addr, u16, Vec<u8>)>),
    Inbound(In),
}

async fn next_wsl_udp_relay_step_fair<ControlFut, RevokedFut, InFut>(
    control_closed: ControlFut,
    revoked: RevokedFut,
    rx: &mut mpsc::Receiver<(Ipv4Addr, u16, Vec<u8>)>,
    inbound_fut: InFut,
    prefer_inbound: &mut bool,
) -> WslUdpRelayStep<InFut::Output>
where
    ControlFut: std::future::Future<Output = ()>,
    RevokedFut: std::future::Future<Output = ()>,
    InFut: std::future::Future,
{
    if *prefer_inbound && !rx.is_closed() {
        tokio::select! {
            biased;
            _ = control_closed => WslUdpRelayStep::ControlClosed,
            _ = revoked => WslUdpRelayStep::Revoked,
            inbound = inbound_fut => {
                *prefer_inbound = false;
                if rx.is_closed() {
                    match rx.try_recv() {
                        Ok(pkt) => WslUdpRelayStep::Outbound(Some(pkt)),
                        Err(mpsc::error::TryRecvError::Disconnected) => WslUdpRelayStep::Outbound(None),
                        Err(mpsc::error::TryRecvError::Empty) => WslUdpRelayStep::Inbound(inbound),
                    }
                } else {
                    WslUdpRelayStep::Inbound(inbound)
                }
            }
            maybe_pkt = rx.recv() => {
                *prefer_inbound = true;
                WslUdpRelayStep::Outbound(maybe_pkt)
            }
        }
    } else {
        tokio::select! {
            biased;
            _ = control_closed => WslUdpRelayStep::ControlClosed,
            _ = revoked => WslUdpRelayStep::Revoked,
            maybe_pkt = rx.recv() => {
                *prefer_inbound = true;
                WslUdpRelayStep::Outbound(maybe_pkt)
            }
            inbound = inbound_fut => {
                *prefer_inbound = false;
                if rx.is_closed() {
                    match rx.try_recv() {
                        Ok(pkt) => WslUdpRelayStep::Outbound(Some(pkt)),
                        Err(mpsc::error::TryRecvError::Disconnected) => WslUdpRelayStep::Outbound(None),
                        Err(mpsc::error::TryRecvError::Empty) => WslUdpRelayStep::Inbound(inbound),
                    }
                } else {
                    WslUdpRelayStep::Inbound(inbound)
                }
            }
        }
    }
}

pub struct WslUdpRelayEntry {
    pub relay_id: u64,
    pub wsl_host_ip: Ipv4Addr,
    pub wsl_if_idx: u32,
    pub wsl_sub_if_idx: u32,
    pub tx: mpsc::Sender<(Ipv4Addr, u16, Vec<u8>)>,
    pub last_active: Instant,
}

impl WslUdpRelayEntry {
    pub fn is_recent(&self, now: Instant, max_idle: Duration) -> bool {
        now.duration_since(self.last_active) < max_idle
    }
}

pub struct WslState {
    pub nat_table: WslNatTable,
    pub udp_relays: DashMap<WslNatKey, WslUdpRelayEntry>,
    pub adapters: RwLock<Vec<crate::wsl::WslAdapterSubnet>>,
    pub mihomo_port: RwLock<Option<u16>>,
    pub mihomo_route: RwLock<Option<SystemUpdaterRuntimeRoute>>,
    pub forward_active: AtomicBool,
    pub status: RwLock<WslRuntimeStatus>,
    pub firewall_signature: RwLock<Option<(String, u16, Vec<String>)>>,
}

impl Default for WslState {
    fn default() -> Self {
        Self {
            nat_table: WslNatTable::new(),
            udp_relays: DashMap::new(),
            adapters: RwLock::new(Vec::new()),
            mihomo_port: RwLock::new(None),
            mihomo_route: RwLock::new(None),
            forward_active: AtomicBool::new(false),
            status: RwLock::new(WslRuntimeStatus::default()),
            firewall_signature: RwLock::new(None),
        }
    }
}

impl WslState {
    pub fn find_adapter_for_client(
        &self,
        ip: Ipv4Addr,
    ) -> Option<crate::wsl::WslAdapterSubnet> {
        self.adapters
            .read()
            .unwrap()
            .iter()
            .find(|a| a.contains_client_ip(ip))
            .cloned()
    }
}

pub trait EventSink: Send + Sync + 'static {
    fn emit(&self, event: ConnectionEvent);
    fn register_mihomo_flow_event(
        &self,
        _network: &str,
        _local_port: u16,
        _inbound_port: u16,
        _event_id: u64,
    ) {
    }
}

pub struct InterceptorCounters {
    pub total_connections: AtomicU64,
    pub total_blocked: AtomicU64,
    pub total_proxied: AtomicU64,
    pub network_packets_recv: AtomicU64,
    pub network_recv_batches: AtomicU64,
    pub network_send_batches: AtomicU64,
    pub socket_recv_batches: AtomicU64,
    pub socket_events_recv: AtomicU64,
    pub flow_recv_batches: AtomicU64,
    pub flow_events_recv: AtomicU64,
    pub forward_recv_batches: AtomicU64,
    pub forward_packets_recv: AtomicU64,
    pub forward_send_batches: AtomicU64,
    pub impostor_loop_drops: AtomicU64,
    pub network_send_errors: AtomicU64,
    pub orphaned_relay_drops: AtomicU64,
    pub tcp_table_fallbacks: AtomicU64,
    pub udp_table_fallbacks: AtomicU64,
    pub mihomo_proxy_connect_errors: AtomicU64,
}

impl Default for InterceptorCounters {
    fn default() -> Self {
        Self {
            total_connections: AtomicU64::new(0),
            total_blocked: AtomicU64::new(0),
            total_proxied: AtomicU64::new(0),
            network_packets_recv: AtomicU64::new(0),
            network_recv_batches: AtomicU64::new(0),
            network_send_batches: AtomicU64::new(0),
            socket_recv_batches: AtomicU64::new(0),
            socket_events_recv: AtomicU64::new(0),
            flow_recv_batches: AtomicU64::new(0),
            flow_events_recv: AtomicU64::new(0),
            forward_recv_batches: AtomicU64::new(0),
            forward_packets_recv: AtomicU64::new(0),
            forward_send_batches: AtomicU64::new(0),
            impostor_loop_drops: AtomicU64::new(0),
            network_send_errors: AtomicU64::new(0),
            orphaned_relay_drops: AtomicU64::new(0),
            tcp_table_fallbacks: AtomicU64::new(0),
            udp_table_fallbacks: AtomicU64::new(0),
            mihomo_proxy_connect_errors: AtomicU64::new(0),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RuntimeDnsState {
    pub scope: DnsProxyScope,
    pub enhanced_mode: DnsEnhancedMode,
    pub block_dot_853: bool,
    pub fail_closed: bool,
    pub dns_port: Option<u16>,
    pub mihomo_healthy: bool,
    pub bootstrap_ips: Vec<IpAddr>,
}

pub fn extract_bootstrap_ips(entries: &[String]) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for raw in entries {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let without_tag = trimmed.split('#').next().unwrap_or(trimmed).trim();
        let without_scheme = without_tag
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(without_tag);
        let authority = without_scheme
            .split('/')
            .next()
            .unwrap_or(without_scheme)
            .trim();
        let parsed = authority.parse::<IpAddr>().ok().or_else(|| {
            if let Some(inner) = authority
                .strip_prefix('[')
                .and_then(|rest| rest.split(']').next())
            {
                inner.parse::<IpAddr>().ok()
            } else {
                authority
                    .split_once(':')
                    .and_then(|(h, _)| h.trim().parse::<IpAddr>().ok())
            }
        });
        if let Some(ip) = parsed {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    ips
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnsPort53Decision {
    PassThrough,
    Proxy(u16),
    BlockKillSwitch,
}

fn decide_ipv4_dns_53(
    dns_state: &RuntimeDnsState,
    action: Option<&RuleAction>,
    kill_switch: bool,
    rule_direct_blocked: bool,
) -> DnsPort53Decision {
    if rule_direct_blocked && kill_switch && matches!(action, Some(RuleAction::Proxy { .. })) {
        return DnsPort53Decision::BlockKillSwitch;
    }
    if dns_state.scope == DnsProxyScope::Off {
        return DnsPort53Decision::PassThrough;
    }
    match action {
        Some(RuleAction::Direct) | Some(RuleAction::Block) => DnsPort53Decision::PassThrough,
        Some(RuleAction::Proxy { .. }) => {
            if !rule_direct_blocked && dns_state.mihomo_healthy {
                if let Some(port) = dns_state.dns_port {
                    return DnsPort53Decision::Proxy(port);
                }
            }
            if kill_switch {
                DnsPort53Decision::BlockKillSwitch
            } else {
                DnsPort53Decision::PassThrough
            }
        }
        None => {
            if dns_state.scope != DnsProxyScope::SystemTransparent {
                return DnsPort53Decision::PassThrough;
            }
            if dns_state.mihomo_healthy {
                if let Some(port) = dns_state.dns_port {
                    return DnsPort53Decision::Proxy(port);
                }
            }
            if dns_state.fail_closed {
                DnsPort53Decision::BlockKillSwitch
            } else {
                DnsPort53Decision::PassThrough
            }
        }
    }
}

fn should_block_dot_853(
    dns_state: &RuntimeDnsState,
    action: Option<&RuleAction>,
    kill_switch: bool,
    rule_direct_blocked: bool,
) -> Option<&'static str> {
    if rule_direct_blocked && kill_switch && matches!(action, Some(RuleAction::Proxy { .. })) {
        return Some("KILL_SWITCH_DROP");
    }
    if dns_state.scope == DnsProxyScope::Off || !dns_state.block_dot_853 {
        return None;
    }
    let healthy_ready = dns_state.mihomo_healthy && dns_state.dns_port.is_some();
    match action {
        Some(RuleAction::Direct) | Some(RuleAction::Block) => None,
        Some(RuleAction::Proxy { .. }) => {
            if !rule_direct_blocked && healthy_ready {
                Some("DOT_BLOCK")
            } else if kill_switch {
                Some("KILL_SWITCH_DROP")
            } else {
                None
            }
        }
        None => {
            if dns_state.scope != DnsProxyScope::SystemTransparent {
                return None;
            }
            if healthy_ready {
                Some("DOT_BLOCK")
            } else if dns_state.fail_closed {
                Some("KILL_SWITCH_DROP")
            } else {
                None
            }
        }
    }
}

fn should_block_ipv6_dns_53_decision(
    dns_state: &RuntimeDnsState,
    action: Option<&RuleAction>,
    kill_switch: bool,
    rule_direct_blocked: bool,
) -> Option<&'static str> {
    if rule_direct_blocked && kill_switch && matches!(action, Some(RuleAction::Proxy { .. })) {
        return Some("KILL_SWITCH_DROP");
    }
    if dns_state.scope == DnsProxyScope::Off {
        return None;
    }
    let healthy_ready = dns_state.mihomo_healthy && dns_state.dns_port.is_some();
    match action {
        Some(RuleAction::Direct) | Some(RuleAction::Block) => None,
        Some(RuleAction::Proxy { .. }) => {
            if !rule_direct_blocked && healthy_ready {
                Some("IPV6_BLOCK")
            } else if kill_switch {
                Some("KILL_SWITCH_DROP")
            } else {
                None
            }
        }
        None => {
            if dns_state.scope != DnsProxyScope::SystemTransparent {
                return None;
            }
            if healthy_ready {
                Some("IPV6_BLOCK")
            } else if dns_state.fail_closed {
                Some("KILL_SWITCH_DROP")
            } else {
                None
            }
        }
    }
}

fn should_drop_unknown_pid_dns(
    dns_state: &RuntimeDnsState,
    dst_ip: IpAddr,
    dst_port: u16,
) -> bool {
    if dns_state.scope != DnsProxyScope::SystemTransparent || !dns_state.fail_closed {
        return false;
    }
    let managed_port = dst_port == 53 || (dst_port == 853 && dns_state.block_dot_853);
    managed_port && !dns_state.bootstrap_ips.contains(&dst_ip)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnresolvedTcpAction {
    PassThrough,
    DropDnsFailClosed,
    DropProtectedAmbiguous,
    DropProtectedTableQueryFailed,
    DropStrictNotFound,
}

fn classify_unresolved_ipv4_tcp_packet(
    cfg: &AppConfig,
    dns_state: &RuntimeDnsState,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    is_syn: bool,
    resolution: TcpPidResolution,
    run_protection: ActiveRunProtection,
) -> UnresolvedTcpAction {
    if !cfg.engine_enabled || matches!(resolution, TcpPidResolution::Resolved(_)) {
        return UnresolvedTcpAction::PassThrough;
    }
    if should_drop_unknown_pid_dns(dns_state, IpAddr::V4(dst_ip), dst_port) {
        return UnresolvedTcpAction::DropDnsFailClosed;
    }
    if dst_port == 53
        && dns_state.scope != DnsProxyScope::Off
        && dns_state.bootstrap_ips.contains(&IpAddr::V4(dst_ip))
    {
        return UnresolvedTcpAction::PassThrough;
    }
    let has_strict_rules = run_protection.has_strict
        || cfg.rules.iter().any(|r| {
            r.enabled
                && (matches!(r.action, RuleAction::Block)
                    || (matches!(r.action, RuleAction::Proxy { .. }) && r.kill_switch))
        });
    let has_protective_rules = has_strict_rules
        || run_protection.has_proxy
        || cfg
            .rules
            .iter()
            .any(|r| r.enabled && matches!(r.action, RuleAction::Proxy { .. }))
        || cfg.system_updater.enabled
        || !matches!(cfg.default_app_policy, DefaultAppPolicy::Direct);
    if !has_protective_rules {
        return UnresolvedTcpAction::PassThrough;
    }
    match resolution {
        TcpPidResolution::Ambiguous => UnresolvedTcpAction::DropProtectedAmbiguous,
        TcpPidResolution::TableQueryFailed => UnresolvedTcpAction::DropProtectedTableQueryFailed,
        TcpPidResolution::NotFound if is_syn && has_strict_rules => {
            UnresolvedTcpAction::DropStrictNotFound
        }
        TcpPidResolution::NotFound | TcpPidResolution::Resolved(_) => {
            UnresolvedTcpAction::PassThrough
        }
    }
}

fn handle_unresolved_ipv4_tcp_resolution_action(
    state: &SharedInterceptorState,
    cfg: &AppConfig,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    is_syn: bool,
    resolution: TcpPidResolution,
) -> UnresolvedTcpAction {
    let dns_state = state.dns_state.read().unwrap();
    let run_protection = state.process_tree.active_run_protection();
    let action = classify_unresolved_ipv4_tcp_packet(
        cfg,
        &dns_state,
        dst_ip,
        dst_port,
        is_syn,
        resolution,
        run_protection,
    );
    let (rule_name, reason) = match action {
        UnresolvedTcpAction::PassThrough => {
            if matches!(cfg.default_app_policy, DefaultAppPolicy::Block)
                && resolution == TcpPidResolution::NotFound
            {
                state.emit_default_policy_event_rate_limited(
                    0,
                    "system".to_string(),
                    String::new(),
                    "TCP",
                    dst_ip.to_string(),
                    dst_port,
                    "UNKNOWN_PID_BYPASS",
                    Some(DEFAULT_POLICY_RULE_NAME.to_string()),
                    Some("Outbound IPv4 TCP with unresolved PID passed through under default Block policy".into()),
                );
            }
            return UnresolvedTcpAction::PassThrough;
        }
        UnresolvedTcpAction::DropDnsFailClosed => (
            "System DNS",
            "IPv4 TCP DNS blocked: strict fail-closed on unresolved socket PID",
        ),
        UnresolvedTcpAction::DropProtectedAmbiguous => (
            "System TCP Guard",
            "Outbound IPv4 TCP dropped: ambiguous multi-process socket ownership",
        ),
        UnresolvedTcpAction::DropProtectedTableQueryFailed => (
            "System TCP Guard",
            "Outbound IPv4 TCP dropped: kernel TCP table query failed",
        ),
        UnresolvedTcpAction::DropStrictNotFound => (
            "System TCP Guard",
            "Outbound IPv4 TCP SYN dropped: unresolved socket PID under strict protection",
        ),
    };
    state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
    state.emit_dns_event_rate_limited_with_meta(
        0,
        "system".to_string(),
        String::new(),
        None,
        "TCP",
        dst_ip.to_string(),
        dst_port,
        None,
        "KILL_SWITCH_DROP",
        Some(rule_name.to_string()),
        Some(reason.into()),
        ConnectionEventMeta {
            diagnostic_code: matches!(action, UnresolvedTcpAction::DropDnsFailClosed)
                .then_some(ConnectionDiagnosticCode::DnsFailClosedDrop),
            ..Default::default()
        },
    );
    action
}

#[cfg(test)]
fn handle_unresolved_ipv4_tcp_resolution(
    state: &SharedInterceptorState,
    cfg: &AppConfig,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    is_syn: bool,
    resolution: TcpPidResolution,
) -> bool {
    handle_unresolved_ipv4_tcp_resolution_action(state, cfg, dst_ip, dst_port, is_syn, resolution)
        != UnresolvedTcpAction::PassThrough
}

#[derive(Debug, Clone, Copy)]
pub struct DnsInflightEntry {
    pub orig_tx_id: u16,
    pub expected_dns_port: u16,
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub orig_dns_ip: Ipv4Addr,
    pub orig_dns_port: u16,
    pub if_idx: u32,
    pub sub_if_idx: u32,
    pub reply_outbound: bool,
    pub rule_id: Option<Uuid>,
    pub created_at: Instant,
}

#[derive(Debug, Clone)]
pub struct PendingDnsUdpQuery {
    pub proxy_tx_id: u16,
    pub dns_port: u16,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DualStackV4Eligibility {
    NativeV4 {
        local_ip: Ipv4Addr,
        remote_ip: Option<Ipv4Addr>,
        remote_port: u16,
    },
    PureV6Only {
        local_ip: Ipv6Addr,
        remote_ip: Option<Ipv6Addr>,
        remote_port: u16,
    },
    MappedV4 {
        local_v4: Option<Ipv4Addr>,
        remote_v4: Option<Ipv4Addr>,
        remote_port: u16,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketPidEntry {
    pub pid: u32,
    pub v4_eligibility: DualStackV4Eligibility,
}

#[derive(Debug)]
pub struct UdpFlowPidEntry {
    pub local_ip: Ipv4Addr,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
    pub pid: u32,
    pub last_active_ms: AtomicU64,
}

impl SocketPidEntry {
    fn is_exact_local_v4(&self, src_ip: Ipv4Addr) -> bool {
        match self.v4_eligibility {
            DualStackV4Eligibility::NativeV4 { local_ip, .. } => local_ip == src_ip,
            DualStackV4Eligibility::MappedV4 { local_v4, .. } => local_v4 == Some(src_ip),
            DualStackV4Eligibility::PureV6Only { .. } => false,
        }
    }

    fn is_exact_tcp_v4_tuple(&self, src_ip: Ipv4Addr, dst_ip: Ipv4Addr, dst_port: u16) -> bool {
        matches!(
            self.v4_eligibility,
            DualStackV4Eligibility::NativeV4 {
                local_ip,
                remote_ip: Some(r_ip),
                remote_port,
            } if local_ip == src_ip
                && r_ip == dst_ip
                && remote_port != 0
                && remote_port == dst_port
        )
    }

    fn is_wildcard_remote_tcp_v4_tuple(&self, dst_ip: Ipv4Addr, dst_port: u16) -> bool {
        matches!(
            self.v4_eligibility,
            DualStackV4Eligibility::NativeV4 {
                local_ip,
                remote_ip: Some(r_ip),
                remote_port,
            } if local_ip.is_unspecified()
                && r_ip == dst_ip
                && remote_port != 0
                && remote_port == dst_port
        )
    }

    fn matches_ipv4_tcp(&self, src_ip: Ipv4Addr, dst_ip: Ipv4Addr, dst_port: u16) -> bool {
        match self.v4_eligibility {
            DualStackV4Eligibility::NativeV4 {
                local_ip,
                remote_ip,
                remote_port,
            } => {
                (local_ip == src_ip || local_ip.is_unspecified())
                    && remote_ip.map_or(true, |r| {
                        r == dst_ip && (remote_port == 0 || remote_port == dst_port)
                    })
            }
            DualStackV4Eligibility::MappedV4 {
                local_v4,
                remote_v4,
                remote_port,
            } => {
                local_v4.map_or(true, |l| l == src_ip || l.is_unspecified())
                    && remote_v4 == Some(dst_ip)
                    && remote_port != 0
                    && remote_port == dst_port
            }
            DualStackV4Eligibility::PureV6Only { .. } => false,
        }
    }

    fn matches_ipv4_udp(&self, src_ip: Ipv4Addr, dst_ip: Ipv4Addr, dst_port: u16) -> bool {
        match self.v4_eligibility {
            DualStackV4Eligibility::NativeV4 {
                local_ip,
                remote_ip,
                remote_port,
            } => {
                (local_ip == src_ip || local_ip.is_unspecified())
                    && remote_ip.map_or(true, |r| {
                        r == dst_ip && (remote_port == 0 || remote_port == dst_port)
                    })
            }
            DualStackV4Eligibility::MappedV4 {
                local_v4,
                remote_v4,
                remote_port,
            } => {
                (local_v4.is_some() || remote_v4.is_some())
                    && local_v4.map_or(true, |l| l == src_ip || l.is_unspecified())
                    && remote_v4.map_or(true, |r| {
                        r == dst_ip && (remote_port == 0 || remote_port == dst_port)
                    })
            }
            DualStackV4Eligibility::PureV6Only { .. } => false,
        }
    }

    fn matches_ipv6_packet(&self, src_ip: Ipv6Addr) -> bool {
        match self.v4_eligibility {
            DualStackV4Eligibility::PureV6Only { local_ip, .. } => {
                local_ip == src_ip || local_ip.is_unspecified()
            }
            DualStackV4Eligibility::MappedV4 { .. } | DualStackV4Eligibility::NativeV4 { .. } => false,
        }
    }

    fn matches_close_local_ip(&self, local_ip: IpAddr) -> bool {
        match (self.v4_eligibility, local_ip) {
            (DualStackV4Eligibility::NativeV4 { local_ip: cached, .. }, IpAddr::V4(ip)) => {
                ip.is_unspecified() || cached == ip || cached.is_unspecified()
            }
            (DualStackV4Eligibility::MappedV4 { local_v4: Some(cached), .. }, IpAddr::V4(ip)) => {
                ip.is_unspecified() || cached == ip || cached.is_unspecified()
            }
            (DualStackV4Eligibility::PureV6Only { local_ip: cached, .. }, IpAddr::V6(ip)) => {
                ip.is_unspecified() || cached == ip || cached.is_unspecified()
            }
            _ => true,
        }
    }
}

pub(crate) fn classify_socket_v4_eligibility(
    is_ipv6: bool,
    _protocol: u8,
    _event: u8,
    local_ip: IpAddr,
    remote_ip: IpAddr,
    remote_port: u16,
) -> DualStackV4Eligibility {
    if !is_ipv6 {
        let local_v4 = match local_ip {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
        };
        let remote_v4 = match remote_ip {
            IpAddr::V4(ip) if !ip.is_unspecified() => Some(ip),
            _ => None,
        };
        return DualStackV4Eligibility::NativeV4 {
            local_ip: local_v4,
            remote_ip: remote_v4,
            remote_port,
        };
    }
    if matches!(local_ip, IpAddr::V4(_)) || matches!(remote_ip, IpAddr::V4(_)) {
        let local_v4 = match local_ip {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        };
        let remote_v4 = match remote_ip {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        };
        return DualStackV4Eligibility::MappedV4 {
            local_v4,
            remote_v4,
            remote_port,
        };
    }
    // Windows defaults AF_INET6 sockets to IPV6_V6ONLY = 1; an unbound `[::]:port` socket cannot
    // prove dual-stack IPv4 capability and must wait for explicit `::ffff:v4` or FLOW attribution.
    let local_v6 = match local_ip {
        IpAddr::V6(ip) => ip,
        IpAddr::V4(_) => Ipv6Addr::UNSPECIFIED,
    };
    let remote_v6 = match remote_ip {
        IpAddr::V6(ip) if !ip.is_unspecified() => Some(ip),
        _ => None,
    };
    DualStackV4Eligibility::PureV6Only {
        local_ip: local_v6,
        remote_ip: remote_v6,
        remote_port,
    }
}

#[derive(Debug, Clone, Default)]
pub struct ConnectionEventMeta {
    pub rule_id: Option<Uuid>,
    pub root_pid: Option<u32>,
    pub root_process_path: Option<String>,
    pub split_lane_id: Option<Uuid>,
    pub split_lane_name: Option<String>,
    pub shim_name: Option<String>,
    pub inheritance_source: Option<LineageInheritanceSource>,
    pub diagnostic_code: Option<ConnectionDiagnosticCode>,
    pub preset_id: Option<Uuid>,
    pub process_creation_time: u64,
}

impl ConnectionEventMeta {
    pub fn from_resolved(resolved: &ResolvedProcess) -> Self {
        Self {
            rule_id: Some(resolved.rule.id),
            root_pid: resolved.root_pid,
            root_process_path: resolved.root_process_path.clone(),
            split_lane_id: None,
            split_lane_name: None,
            shim_name: resolved.shim_name.clone(),
            inheritance_source: Some(resolved.inheritance_source),
            diagnostic_code: None,
            preset_id: resolved.preset_id,
            process_creation_time: resolved.creation_time,
        }
    }
}

pub fn classify_connection_diagnostic_code(
    decision: &str,
    error: Option<&str>,
) -> Option<ConnectionDiagnosticCode> {
    classify_connection_diagnostic_code_ctx(decision, error, 0, None)
}

pub fn classify_connection_diagnostic_code_ctx(
    decision: &str,
    error: Option<&str>,
    dst_port: u16,
    rule_name: Option<&str>,
) -> Option<ConnectionDiagnosticCode> {
    // Never diagnose allow/success decisions (especially DNS_PROXY) as failures.
    match decision {
        "DNS_PROXY" | "PROXY" | "DIRECT" | "DEFAULT_PROXY" | "LOCAL_BYPASS" | "LAN_DIRECT"
        | "DIRECT_BYPASS" | "MIHOMO_BYPASS" | "UNKNOWN_PID_BYPASS" => return None,
        _ => {}
    }

    let err_lc = error.map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let err_raw = error.unwrap_or("");
    let is_system_dns = rule_name.is_some_and(|n| n.eq_ignore_ascii_case("System DNS"));
    let is_dns_fail_closed = is_system_dns
        || (err_lc.contains("dns")
            && (err_lc.contains("fail-closed")
                || err_lc.contains("fail closed")
                || err_lc.contains("dns kill switch")
                || err_lc.contains("tcp/53")
                || err_lc.contains("udp/53")
                || err_lc.contains("dot/doq")
                || err_lc.contains("dot (853)")
                || err_lc.contains("ipv6 dns")
                || err_lc.contains("unavailable")
                || err_lc.contains("offline")
                || err_raw.contains("失败封闭")
                || err_raw.contains("不可用")
                || err_raw.contains("未运行")));

    match decision {
        "QUIC_FALLBACK_DROP" => {
            if err_lc.contains("udp blocked to enforce tcp fallback")
                || (dst_port != 0 && dst_port != 443)
            {
                Some(ConnectionDiagnosticCode::UpstreamUdpUnsupported)
            } else {
                Some(ConnectionDiagnosticCode::QuicFallbackDrop)
            }
        }
        "IPV6_BLOCK" => {
            if dst_port == 53
                || err_lc.contains("transparent dns")
                || err_lc.contains("ipv6 dns (53)")
                || err_lc.contains("managed dns")
                || err_lc.contains("dot (853)")
            {
                Some(ConnectionDiagnosticCode::Ipv6DnsRedirectDrop)
            } else if err_lc.contains("strict cli session")
                || err_lc.contains("strict session")
                || err_lc.contains("shim")
            {
                Some(ConnectionDiagnosticCode::Ipv6StrictSessionDrop)
            } else {
                Some(ConnectionDiagnosticCode::Ipv6AntiLeakDrop)
            }
        }
        "EXIT_GUARD_BLOCK" => Some(ConnectionDiagnosticCode::ExitGuardTripped),
        "KILL_SWITCH_DROP" => {
            if err_lc.contains("exit guard") || err_raw.contains("出口守卫") {
                Some(ConnectionDiagnosticCode::ExitGuardTripped)
            } else if is_dns_fail_closed {
                Some(ConnectionDiagnosticCode::DnsFailClosedDrop)
            } else if err_lc.contains("stale")
                || err_lc.contains("cross-profile")
                || err_raw.contains("跨订阅")
                || err_raw.contains("目标已失效")
                || err_raw.contains("未找到绑定的节点")
                || err_raw.contains("绑定失效")
            {
                Some(ConnectionDiagnosticCode::StaleCrossProfileTarget)
            } else if err_lc.contains("direct")
                || err_raw.contains("直连")
                || err_lc.contains("direct_mode")
            {
                Some(ConnectionDiagnosticCode::KillSwitchDirectBlocked)
            } else {
                Some(ConnectionDiagnosticCode::KillSwitchCoreOffline)
            }
        }
        "PROXY_ERROR" => {
            if err_lc.contains("stale")
                || err_lc.contains("cross-profile")
                || err_raw.contains("跨订阅")
                || err_raw.contains("目标已失效")
            {
                Some(ConnectionDiagnosticCode::StaleCrossProfileTarget)
            } else {
                Some(ConnectionDiagnosticCode::UpstreamProxyError)
            }
        }
        "BLOCK" => {
            if is_dns_fail_closed {
                Some(ConnectionDiagnosticCode::DnsFailClosedDrop)
            } else {
                None
            }
        }
        "DNS_BLOCK" | "DNS_FAIL_CLOSED" | "DNS_DROP" | "DNS_ERROR" => {
            Some(ConnectionDiagnosticCode::DnsFailClosedDrop)
        }
        "DEFAULT_DIRECT" | "UNMATCHED_DIRECT" => {
            Some(ConnectionDiagnosticCode::UnmatchedDirect)
        }
        _ => None,
    }
}

const UDP_CACHE_PORT_LOCK_SHARDS: usize = 64;

#[inline]
fn udp_cache_port_shard(local_port: u16) -> usize {
    (local_port as usize) & (UDP_CACHE_PORT_LOCK_SHARDS - 1)
}

type PortReverseShard<K> =
    std::sync::Mutex<std::collections::HashMap<(u32, u16), std::collections::HashSet<K>>>;

fn new_port_reverse_shards<K>() -> Box<[PortReverseShard<K>; UDP_CACHE_PORT_LOCK_SHARDS]> {
    Box::new(std::array::from_fn(|_| {
        std::sync::Mutex::new(std::collections::HashMap::new())
    }))
}

fn reverse_shard_insert<K: Eq + std::hash::Hash>(
    shard: &mut std::collections::HashMap<(u32, u16), std::collections::HashSet<K>>,
    pid: u32,
    local_port: u16,
    key: K,
) {
    shard.entry((pid, local_port)).or_default().insert(key);
}

fn reverse_shard_remove<K: Eq + std::hash::Hash>(
    shard: &mut std::collections::HashMap<(u32, u16), std::collections::HashSet<K>>,
    pid: u32,
    local_port: u16,
    key: &K,
) {
    let bucket_key = (pid, local_port);
    let remove_bucket = if let Some(bucket) = shard.get_mut(&bucket_key) {
        bucket.remove(key);
        bucket.is_empty()
    } else {
        false
    };
    if remove_bucket {
        shard.remove(&bucket_key);
    }
}

pub struct UdpPolicyCache {
    entries: DashMap<UdpPolicyKey, UdpBindPolicy>,
    by_pid_port_shards: Box<[PortReverseShard<UdpPolicyKey>; UDP_CACHE_PORT_LOCK_SHARDS]>,
}

impl Default for UdpPolicyCache {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpPolicyCache {
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
            by_pid_port_shards: new_port_reverse_shards(),
        }
    }

    #[inline]
    fn lock_port_shard(
        &self,
        local_port: u16,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<(u32, u16), std::collections::HashSet<UdpPolicyKey>>,
    > {
        self.by_pid_port_shards[udp_cache_port_shard(local_port)]
            .lock()
            .unwrap()
    }

    pub fn get(
        &self,
        key: &UdpPolicyKey,
    ) -> Option<dashmap::mapref::one::Ref<'_, UdpPolicyKey, UdpBindPolicy>> {
        self.entries.get(key)
    }

    pub fn get_mut(
        &self,
        key: &UdpPolicyKey,
    ) -> Option<dashmap::mapref::one::RefMut<'_, UdpPolicyKey, UdpBindPolicy>> {
        self.entries.get_mut(key)
    }

    pub fn contains_key(&self, key: &UdpPolicyKey) -> bool {
        self.entries.contains_key(key)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn insert(&self, key: UdpPolicyKey, policy: UdpBindPolicy) -> Option<UdpBindPolicy> {
        let new_pid = policy.pid;
        let mut rev = self.lock_port_shard(key.local_port);
        let prev = self.entries.insert(key, policy);
        let prev_pid = prev.as_ref().map(|p| p.pid);
        if let Some(old_pid) = prev_pid {
            if old_pid != new_pid {
                reverse_shard_remove(&mut rev, old_pid, key.local_port, &key);
            }
        }
        if prev_pid != Some(new_pid) {
            reverse_shard_insert(&mut rev, new_pid, key.local_port, key);
        }
        drop(rev);
        prev
    }

    pub fn remove(&self, key: &UdpPolicyKey) -> Option<(UdpPolicyKey, UdpBindPolicy)> {
        let mut rev = self.lock_port_shard(key.local_port);
        let removed = self.entries.remove(key);
        if let Some((k, p)) = removed.as_ref() {
            reverse_shard_remove(&mut rev, p.pid, k.local_port, k);
        }
        drop(rev);
        removed
    }

    pub fn remove_if<F>(&self, key: &UdpPolicyKey, pred: F) -> Option<(UdpPolicyKey, UdpBindPolicy)>
    where
        F: FnOnce(&UdpPolicyKey, &UdpBindPolicy) -> bool,
    {
        let mut rev = self.lock_port_shard(key.local_port);
        let removed = self.entries.remove_if(key, pred);
        if let Some((k, p)) = removed.as_ref() {
            reverse_shard_remove(&mut rev, p.pid, k.local_port, k);
        }
        drop(rev);
        removed
    }

    pub fn remove_for_socket(&self, pid: u32, local_port: u16, local_v4_filter: Option<Ipv4Addr>) {
        let bucket_key = (pid, local_port);
        let mut rev = self.lock_port_shard(local_port);
        let keys: Vec<UdpPolicyKey> = if let Some(ip) = local_v4_filter {
            let remove_bucket = if let Some(bucket) = rev.get_mut(&bucket_key) {
                let matched: Vec<UdpPolicyKey> =
                    bucket.iter().copied().filter(|k| k.local_ip == ip).collect();
                for k in &matched {
                    bucket.remove(k);
                }
                if bucket.is_empty() {
                    Some(matched)
                } else {
                    if matched.is_empty() {
                        return;
                    }
                    let mut removed = Vec::with_capacity(matched.len());
                    for key in matched {
                        if let Some(val) = self.entries.remove_if(&key, |_, p| p.pid == pid) {
                            removed.push(val);
                        }
                    }
                    drop(rev);
                    drop(removed);
                    return;
                }
            } else {
                return;
            };
            let matched = remove_bucket.unwrap();
            rev.remove(&bucket_key);
            matched
        } else {
            let Some(set) = rev.remove(&bucket_key) else {
                return;
            };
            set.into_iter().collect()
        };
        let mut removed = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(val) = self.entries.remove_if(&key, |_, p| p.pid == pid) {
                removed.push(val);
            }
        }
        drop(rev);
        drop(removed);
    }

    pub fn retain<F>(&self, mut f: F)
    where
        F: FnMut(&UdpPolicyKey, &mut UdpBindPolicy) -> bool,
    {
        let mut guards: Vec<_> = self
            .by_pid_port_shards
            .iter()
            .map(|shard| shard.lock().unwrap())
            .collect();
        let mut removed_keys: Vec<(u32, u16, UdpPolicyKey)> = Vec::new();
        self.entries.retain(|k, p| {
            let keep = f(k, p);
            if !keep {
                removed_keys.push((p.pid, k.local_port, *k));
            }
            keep
        });
        for (pid, local_port, key) in removed_keys {
            reverse_shard_remove(
                &mut guards[udp_cache_port_shard(local_port)],
                pid,
                local_port,
                &key,
            );
        }
        drop(guards);
    }

    pub fn clear(&self) {
        let mut guards: Vec<_> = self
            .by_pid_port_shards
            .iter()
            .map(|shard| shard.lock().unwrap())
            .collect();
        self.entries.clear();
        for guard in &mut guards {
            guard.clear();
        }
        drop(guards);
    }

    #[cfg(test)]
    fn reverse_index_len(&self) -> usize {
        let guards: Vec<_> = self
            .by_pid_port_shards
            .iter()
            .map(|shard| shard.lock().unwrap())
            .collect();
        guards
            .iter()
            .flat_map(|g| g.values())
            .map(|s| s.len())
            .sum()
    }
}

type Ipv6UdpBypassKey = (Ipv6Addr, u16, Ipv6Addr, u16);
type Ipv6UdpBypassVal = (u32, u64, u64);

pub struct Ipv6UdpBypassCache {
    entries: DashMap<Ipv6UdpBypassKey, Ipv6UdpBypassVal>,
    by_pid_port_shards: Box<[PortReverseShard<Ipv6UdpBypassKey>; UDP_CACHE_PORT_LOCK_SHARDS]>,
}

impl Default for Ipv6UdpBypassCache {
    fn default() -> Self {
        Self::new()
    }
}

impl Ipv6UdpBypassCache {
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
            by_pid_port_shards: new_port_reverse_shards(),
        }
    }

    #[inline]
    fn lock_port_shard(
        &self,
        local_port: u16,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<(u32, u16), std::collections::HashSet<Ipv6UdpBypassKey>>,
    > {
        self.by_pid_port_shards[udp_cache_port_shard(local_port)]
            .lock()
            .unwrap()
    }

    pub fn get(
        &self,
        key: &Ipv6UdpBypassKey,
    ) -> Option<dashmap::mapref::one::Ref<'_, Ipv6UdpBypassKey, Ipv6UdpBypassVal>> {
        self.entries.get(key)
    }

    pub fn get_mut(
        &self,
        key: &Ipv6UdpBypassKey,
    ) -> Option<dashmap::mapref::one::RefMut<'_, Ipv6UdpBypassKey, Ipv6UdpBypassVal>> {
        self.entries.get_mut(key)
    }

    pub fn contains_key(&self, key: &Ipv6UdpBypassKey) -> bool {
        self.entries.contains_key(key)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn insert(
        &self,
        key: Ipv6UdpBypassKey,
        val: Ipv6UdpBypassVal,
    ) -> Option<Ipv6UdpBypassVal> {
        let new_pid = val.0;
        let mut rev = self.lock_port_shard(key.1);
        let prev = self.entries.insert(key, val);
        let prev_pid = prev.map(|v| v.0);
        if let Some(old_pid) = prev_pid {
            if old_pid != new_pid {
                reverse_shard_remove(&mut rev, old_pid, key.1, &key);
            }
        }
        if prev_pid != Some(new_pid) {
            reverse_shard_insert(&mut rev, new_pid, key.1, key);
        }
        drop(rev);
        prev
    }

    pub fn remove(&self, key: &Ipv6UdpBypassKey) -> Option<(Ipv6UdpBypassKey, Ipv6UdpBypassVal)> {
        let mut rev = self.lock_port_shard(key.1);
        let removed = self.entries.remove(key);
        if let Some((k, v)) = removed.as_ref() {
            reverse_shard_remove(&mut rev, v.0, k.1, k);
        }
        drop(rev);
        removed
    }

    pub fn remove_for_socket(&self, pid: u32, local_port: u16, local_ip: IpAddr) {
        if matches!(local_ip, IpAddr::V4(v4) if !v4.is_unspecified()) {
            return;
        }
        let bucket_key = (pid, local_port);
        let mut rev = self.lock_port_shard(local_port);
        let (matched, remove_bucket) = if let Some(bucket) = rev.get_mut(&bucket_key) {
            let matched: Vec<Ipv6UdpBypassKey> = bucket
                .iter()
                .copied()
                .filter(|k| match local_ip {
                    IpAddr::V6(v6) => v6.is_unspecified() || k.0 == v6,
                    IpAddr::V4(v4) => v4.is_unspecified(),
                })
                .collect();
            for k in &matched {
                bucket.remove(k);
            }
            (matched, bucket.is_empty())
        } else {
            return;
        };
        if remove_bucket {
            rev.remove(&bucket_key);
        }
        for key in matched {
            self.entries.remove_if(&key, |_, v| v.0 == pid);
        }
        drop(rev);
    }

    pub fn retain<F>(&self, mut f: F)
    where
        F: FnMut(&Ipv6UdpBypassKey, &mut Ipv6UdpBypassVal) -> bool,
    {
        let mut guards: Vec<_> = self
            .by_pid_port_shards
            .iter()
            .map(|shard| shard.lock().unwrap())
            .collect();
        let mut removed_keys: Vec<(u32, u16, Ipv6UdpBypassKey)> = Vec::new();
        self.entries.retain(|k, v| {
            let keep = f(k, v);
            if !keep {
                removed_keys.push((v.0, k.1, *k));
            }
            keep
        });
        for (pid, local_port, key) in removed_keys {
            reverse_shard_remove(
                &mut guards[udp_cache_port_shard(local_port)],
                pid,
                local_port,
                &key,
            );
        }
        drop(guards);
    }

    pub fn clear(&self) {
        let mut guards: Vec<_> = self
            .by_pid_port_shards
            .iter()
            .map(|shard| shard.lock().unwrap())
            .collect();
        self.entries.clear();
        for guard in &mut guards {
            guard.clear();
        }
        drop(guards);
    }

    #[cfg(test)]
    fn reverse_index_len(&self) -> usize {
        let guards: Vec<_> = self
            .by_pid_port_shards
            .iter()
            .map(|shard| shard.lock().unwrap())
            .collect();
        guards
            .iter()
            .flat_map(|g| g.values())
            .map(|s| s.len())
            .sum()
    }
}

type UdpRelayLaneMap = std::collections::HashMap<UdpOutboundLaneKey, UdpRelayChannel>;

pub struct UdpRelayCache {
    entries: DashMap<UdpSocketKey, UdpRelayLaneMap>,
    by_pid_port_shards: Box<[PortReverseShard<UdpSocketKey>; UDP_CACHE_PORT_LOCK_SHARDS]>,
}

impl Default for UdpRelayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpRelayCache {
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
            by_pid_port_shards: new_port_reverse_shards(),
        }
    }

    #[inline]
    fn lock_port_shard(
        &self,
        local_port: u16,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<(u32, u16), std::collections::HashSet<UdpSocketKey>>,
    > {
        self.by_pid_port_shards[udp_cache_port_shard(local_port)]
            .lock()
            .unwrap()
    }

    pub fn contains_key(&self, key: &UdpSocketKey) -> bool {
        self.entries.contains_key(key)
    }

    pub fn get(
        &self,
        key: &UdpSocketKey,
    ) -> Option<dashmap::mapref::one::Ref<'_, UdpSocketKey, UdpRelayLaneMap>> {
        self.entries.get(key)
    }

    #[cfg(test)]
    pub fn get_mut(
        &self,
        key: &UdpSocketKey,
    ) -> Option<dashmap::mapref::one::RefMut<'_, UdpSocketKey, UdpRelayLaneMap>> {
        self.entries.get_mut(key)
    }

    pub fn iter(&self) -> dashmap::iter::Iter<'_, UdpSocketKey, UdpRelayLaneMap> {
        self.entries.iter()
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[cfg(test)]
    pub fn insert(&self, key: UdpSocketKey, lanes: UdpRelayLaneMap) -> Option<UdpRelayLaneMap> {
        let mut rev = self.lock_port_shard(key.client_port);
        let prev = self.entries.insert(key, lanes);
        if prev.is_none() {
            reverse_shard_insert(&mut rev, key.pid, key.client_port, key);
        }
        drop(rev);
        prev
    }

    pub fn insert_lane(
        &self,
        key: UdpSessionKey,
        channel: UdpRelayChannel,
    ) -> Option<UdpRelayChannel> {
        let mut rev = self.lock_port_shard(key.socket.client_port);
        let prev = {
            let mut entry = self.entries.entry(key.socket).or_default();
            let was_empty = entry.is_empty();
            let prev = entry.insert(key.lane, channel);
            if was_empty && prev.is_none() {
                reverse_shard_insert(&mut rev, key.socket.pid, key.socket.client_port, key.socket);
            }
            prev
        };
        drop(rev);
        prev
    }

    fn try_reuse(
        &self,
        key: &UdpSessionKey,
        expected_route: &UdpRelayRouteKey,
        pkt: (Ipv4Addr, u16, Vec<u8>),
    ) -> std::result::Result<(), (Ipv4Addr, u16, Vec<u8>)> {
        // Fast path: reuse an active lane without acquiring the reverse-index shard lock.
        let dead_pkt = {
            let Some(mut entry) = self.entries.get_mut(&key.socket) else {
                return Err(pkt);
            };
            let Some(existing) = entry.get_mut(&key.lane) else {
                return Err(pkt);
            };
            if existing.is_cancelled() {
                pkt
            } else if existing.route == *expected_route {
                match existing.tx.try_send(pkt) {
                    Ok(()) => {
                        existing.last_active = Instant::now();
                        return Ok(());
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        existing.last_active = Instant::now();
                        return Ok(());
                    }
                    Err(mpsc::error::TrySendError::Closed(returned_pkt)) => returned_pkt,
                }
            } else {
                return Err(pkt);
            }
        };
        // Slow path: drop the `entries` guard first, then lock the port shard before removing.
        let mut rev = self.lock_port_shard(key.socket.client_port);
        let mut removed_channel = None;
        if let Entry::Occupied(mut entry) = self.entries.entry(key.socket) {
            let lanes = entry.get_mut();
            if lanes
                .get(&key.lane)
                .is_some_and(|ch| ch.is_cancelled() || ch.tx.is_closed())
            {
                removed_channel = lanes.remove(&key.lane);
                if lanes.is_empty() {
                    entry.remove();
                    reverse_shard_remove(
                        &mut rev,
                        key.socket.pid,
                        key.socket.client_port,
                        &key.socket,
                    );
                }
            }
        }
        drop(rev);
        drop(removed_channel);
        Err(dead_pkt)
    }

    pub fn remove_lane_if_matching(&self, key: &UdpSessionKey, relay_id: u64) {
        let mut rev = self.lock_port_shard(key.socket.client_port);
        let mut removed_channel = None;
        if let Entry::Occupied(mut entry) = self.entries.entry(key.socket) {
            let lanes = entry.get_mut();
            if lanes
                .get(&key.lane)
                .is_some_and(|ch| ch.relay_id == relay_id)
            {
                removed_channel = lanes.remove(&key.lane);
                if lanes.is_empty() {
                    entry.remove();
                    reverse_shard_remove(
                        &mut rev,
                        key.socket.pid,
                        key.socket.client_port,
                        &key.socket,
                    );
                }
            }
        }
        drop(rev);
        drop(removed_channel);
    }

    pub fn remove(&self, key: &UdpSocketKey) -> Option<(UdpSocketKey, UdpRelayLaneMap)> {
        let mut rev = self.lock_port_shard(key.client_port);
        let removed = self.entries.remove(key);
        if let Some((k, _)) = removed.as_ref() {
            reverse_shard_remove(&mut rev, k.pid, k.client_port, k);
        }
        drop(rev);
        removed
    }

    pub fn remove_for_pid_port(&self, pid: u32, local_port: u16) {
        let mut rev = self.lock_port_shard(local_port);
        let Some(keys) = rev.remove(&(pid, local_port)) else {
            return;
        };
        let mut removed = Vec::with_capacity(keys.len());
        for key in keys {
            // Graceful close: drop lanes without calling `cancel()` so queued outbound drains.
            if let Some(val) = self.entries.remove(&key) {
                removed.push(val);
            }
        }
        drop(rev);
        drop(removed);
    }

    pub fn prune_lanes_for_socket<F>(&self, socket_key: &UdpSocketKey, mut keep_fn: F)
    where
        F: FnMut(&UdpOutboundLaneKey, &mut UdpRelayChannel) -> bool,
    {
        if !self.entries.contains_key(socket_key) {
            return;
        }
        let mut rev = self.lock_port_shard(socket_key.client_port);
        if let Entry::Occupied(mut entry) = self.entries.entry(*socket_key) {
            let lanes = entry.get_mut();
            lanes.retain(|lane_key, ch| keep_fn(lane_key, ch));
            if lanes.is_empty() {
                entry.remove();
                reverse_shard_remove(&mut rev, socket_key.pid, socket_key.client_port, socket_key);
            }
        }
        drop(rev);
    }

    pub fn retain<F>(&self, mut f: F)
    where
        F: FnMut(&UdpSocketKey, &mut UdpRelayLaneMap) -> bool,
    {
        let mut guards: Vec<_> = self
            .by_pid_port_shards
            .iter()
            .map(|shard| shard.lock().unwrap())
            .collect();
        let mut removed_keys: Vec<UdpSocketKey> = Vec::new();
        self.entries.retain(|k, lanes| {
            let keep = f(k, lanes);
            if !keep {
                removed_keys.push(*k);
            }
            keep
        });
        for key in removed_keys {
            reverse_shard_remove(
                &mut guards[udp_cache_port_shard(key.client_port)],
                key.pid,
                key.client_port,
                &key,
            );
        }
        drop(guards);
    }

    #[cfg(test)]
    fn reverse_index_len(&self) -> usize {
        let guards: Vec<_> = self
            .by_pid_port_shards
            .iter()
            .map(|shard| shard.lock().unwrap())
            .collect();
        guards
            .iter()
            .flat_map(|g| g.values())
            .map(|s| s.len())
            .sum()
    }
}

pub struct SharedInterceptorState {
    pub config: RwLock<AppConfig>,
    pub health: RwLock<std::collections::HashMap<Uuid, ProxyHealthStatus>>,
    pub process_tree: Arc<ProcessTreeTracker>,
    pub service_resolver: Arc<ServicePidResolver>,
    pub nat_table: Arc<NatTable>,
    pub socket_pids: DashMap<(bool, u8, u16), Vec<SocketPidEntry>>,
    pub udp_flow_pids: DashMap<u16, Vec<UdpFlowPidEntry>>,
    pub flow_layer_active: AtomicBool,
    pub tcp_bypass: DashMap<(IpAddr, u16, IpAddr, u16), Instant>,
    pub ipv6_udp_bypass: Ipv6UdpBypassCache,
    pub udp_policies: UdpPolicyCache,
    pub udp_relays: UdpRelayCache,
    pub policy_tx: tokio::sync::watch::Sender<u64>,
    pub counters: InterceptorCounters,
    pub event_sink: Arc<dyn EventSink>,
    pub next_event_id: AtomicU64,
    pub next_flow_id: AtomicU64,
    pub self_pid: u32,
    pub mihomo_pid: Arc<AtomicU32>,
    pub mihomo_proxy: RwLock<Option<ProxyServerConfig>>,
    pub mihomo_target_ports: RwLock<std::collections::HashMap<String, u16>>,
    pub mihomo_quic_rules_port: RwLock<Option<u16>>,
    pub mihomo_ks_rules_port: RwLock<Option<u16>>,
    pub mihomo_ks_quic_rules_port: RwLock<Option<u16>>,
    pub mihomo_ks_target_ports: RwLock<std::collections::HashMap<String, u16>>,
    pub mihomo_split_direct_port: RwLock<Option<u16>>,
    pub exit_guard_states: RwLock<std::collections::HashMap<Uuid, RuleExitGuardRuntimeEffect>>,
    pub active_udp_relay_tasks: DashMap<u64, (Uuid, tokio::sync::watch::Sender<bool>)>,
    pub udp_global_revoke_epoch: AtomicU64,
    pub udp_rule_revoke_epochs: DashMap<Uuid, AtomicU64>,
    pub mihomo_direct_blocked_rules: RwLock<std::collections::HashMap<Uuid, String>>,
    pub mihomo_ks_strict_epoch: AtomicU64,
    pub mihomo_system_updater_port: RwLock<Option<u16>>,
    pub mihomo_system_updater_route: RwLock<Option<SystemUpdaterRuntimeRoute>>,
    pub default_gateways: RwLock<Option<Vec<Ipv4Addr>>>,
    pub compiled_lan_targets: RwLock<Vec<ParsedLanTarget>>,
    pub direct_bypass_log_last: BoundedLogDedupCache<(u32, String)>,
    pub ipv6_log_last: BoundedLogDedupCache<u32>,
    pub dns_state: RwLock<RuntimeDnsState>,
    pub dns_inflight: DashMap<u16, DnsInflightEntry>,
    pub next_dns_tx_id: AtomicU16,
    pub dns_log_last: BoundedLogDedupCache<(u32, String)>,
    pub dns_forward_tx: RwLock<Option<mpsc::Sender<PendingDnsUdpQuery>>>,
    pub traffic_stats: Arc<TrafficStatsCollector>,
    pub wsl: WslState,
    pub active_preset_id: RwLock<Option<Uuid>>,
    pub dns_ech_cache: DnsEchCache,
}

const LOG_DEDUP_MAX_ENTRIES: usize = 4096;
const LOG_DEDUP_TTL: Duration = Duration::from_secs(30);

struct BoundedLogDedupInner<K> {
    entries: std::collections::HashMap<K, Instant>,
    order: std::collections::VecDeque<(K, Instant)>,
}

impl<K: Eq + std::hash::Hash> BoundedLogDedupInner<K> {
    fn compact_queue_if_needed(&mut self, max_entries: usize) {
        let limit = max_entries.saturating_mul(2).max(256);
        if self.order.len() > limit {
            let entries = &self.entries;
            self.order.retain(|(k, ts)| entries.get(k) == Some(ts));
        }
    }

    fn pop_expired(&mut self, now: Instant, max_age: Duration) {
        if max_age.is_zero() {
            self.entries.clear();
            self.order.clear();
            return;
        }
        while let Some((_, ts)) = self.order.front() {
            if now.duration_since(*ts) < max_age {
                break;
            }
            let (old_k, old_ts) = self.order.pop_front().unwrap();
            if self.entries.get(&old_k) == Some(&old_ts) {
                self.entries.remove(&old_k);
            }
        }
    }
}

pub struct BoundedLogDedupCache<K> {
    inner: std::sync::Mutex<BoundedLogDedupInner<K>>,
}

impl<K> Default for BoundedLogDedupCache<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K> BoundedLogDedupCache<K> {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Mutex::new(BoundedLogDedupInner {
                entries: std::collections::HashMap::new(),
                order: std::collections::VecDeque::new(),
            }),
        }
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().unwrap().entries.is_empty()
    }

    pub fn clear(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.entries.clear();
        inner.order.clear();
    }
}

impl<K: Eq + std::hash::Hash + Clone> BoundedLogDedupCache<K> {
    pub fn check_and_record_at(
        &self,
        key: K,
        now: Instant,
        dedup_window: Duration,
        ttl: Duration,
        max_entries: usize,
    ) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if let Some(last) = inner.entries.get_mut(&key) {
            if now.duration_since(*last) < dedup_window {
                return false;
            }
            *last = now;
            inner.order.push_back((key, now));
            inner.compact_queue_if_needed(max_entries);
            return true;
        }

        inner.pop_expired(now, ttl);

        while max_entries > 0 && inner.entries.len() >= max_entries {
            let Some((old_k, old_ts)) = inner.order.pop_front() else {
                inner.entries.clear();
                break;
            };
            if inner.entries.get(&old_k) == Some(&old_ts) {
                inner.entries.remove(&old_k);
            }
        }

        inner.entries.insert(key.clone(), now);
        inner.order.push_back((key, now));
        inner.compact_queue_if_needed(max_entries);
        true
    }

    pub fn prune_expired(&self, max_age: Duration) {
        self.prune_expired_at(Instant::now(), max_age);
    }

    pub fn prune_expired_at(&self, now: Instant, max_age: Duration) {
        let mut inner = self.inner.lock().unwrap();
        inner.pop_expired(now, max_age);
    }

    #[cfg(test)]
    pub fn contains_key(&self, key: &K) -> bool {
        self.inner.lock().unwrap().entries.contains_key(key)
    }

    #[cfg(test)]
    fn queue_len(&self) -> usize {
        self.inner.lock().unwrap().order.len()
    }
}

const DNS_ECH_IP_CACHE_MAX_ENTRIES: usize = 2048;
const DNS_ECH_IP_CACHE_TTL: Duration = Duration::from_secs(120);
const DNS_ECH_FAKE_IP_MIN_TTL: Duration = Duration::from_secs(30);
const DNS_ECH_ZERO_TTL_CONFLICT_TTL: Duration = Duration::from_secs(30);
const DNS_ECH_MAX_DOMAINS_PER_IP: usize = 8;
const DNS_ECH_PUBLIC_NAME_MAX_ENTRIES: usize = 256;
const DNS_ECH_PUBLIC_NAME_TTL: Duration = Duration::from_secs(3600);

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct DnsResponseInfo {
    pub qname: Option<String>,
    pub ipv4_records: Vec<(Ipv4Addr, u32)>,
    pub ech_public_names: Vec<String>,
}

#[derive(Default)]
struct IpDomainCandidates {
    domains: Vec<(String, Instant)>,
    ambiguous_until: Option<Instant>,
}

#[derive(Default)]
pub struct DnsEchCache {
    ip_to_domain: DashMap<Ipv4Addr, IpDomainCandidates>,
    ech_public_names: DashMap<String, Instant>,
}

impl DnsEchCache {
    pub fn record_dns_response(&self, dns_payload: &[u8]) {
        self.record_dns_response_at(dns_payload, Instant::now());
    }

    fn ensure_ip_cache_capacity(&self, ip: Ipv4Addr, now: Instant) {
        if self.ip_to_domain.len() >= DNS_ECH_IP_CACHE_MAX_ENTRIES
            && !self.ip_to_domain.contains_key(&ip)
        {
            self.ip_to_domain.retain(|_, c| {
                c.domains.retain(|(_, exp)| *exp > now);
                if c.ambiguous_until.is_some_and(|u| u <= now) {
                    c.ambiguous_until = None;
                }
                !c.domains.is_empty() || c.ambiguous_until.is_some()
            });
            if self.ip_to_domain.len() >= DNS_ECH_IP_CACHE_MAX_ENTRIES {
                // Drop iterator read guard before calling remove() to avoid shard deadlock.
                let evict_key = self.ip_to_domain.iter().next().map(|entry| *entry.key());
                if let Some(evict_key) = evict_key {
                    self.ip_to_domain.remove(&evict_key);
                }
            }
        }
    }

    pub(crate) fn record_dns_response_at(&self, dns_payload: &[u8], now: Instant) {
        let info = parse_dns_response_info(dns_payload);

        if let Some(qname) = info.qname {
            for (ip, ttl_secs) in info.ipv4_records {
                if ip.is_unspecified() || ip.is_loopback() {
                    continue;
                }
                let is_fake = is_fake_ip_v4(ip);
                if !is_fake && ttl_secs == 0 {
                    // Do not cache TTL=0 records, invalidate the same domain, and record a
                    // short-lived ambiguity marker even if this IP is not yet cached so arrival
                    // order (B[TTL=0] -> A[TTL=60] vs A[TTL=60] -> B[TTL=0]) yields the same result.
                    self.ensure_ip_cache_capacity(ip, now);
                    let mut entry = self.ip_to_domain.entry(ip).or_default();
                    let c = entry.value_mut();
                    c.domains.retain(|(dom, exp)| *exp > now && dom != &qname);
                    if c.ambiguous_until.is_some_and(|u| u <= now) {
                        c.ambiguous_until = None;
                    }
                    let conflict_until = now + DNS_ECH_ZERO_TTL_CONFLICT_TTL;
                    c.ambiguous_until = Some(
                        c.ambiguous_until
                            .map_or(conflict_until, |prev| prev.max(conflict_until)),
                    );
                    continue;
                }

                let ttl = if is_fake {
                    Duration::from_secs(u64::from(ttl_secs))
                        .max(DNS_ECH_FAKE_IP_MIN_TTL)
                        .min(DNS_ECH_IP_CACHE_TTL)
                } else {
                    Duration::from_secs(u64::from(ttl_secs).min(DNS_ECH_IP_CACHE_TTL.as_secs()))
                };
                let expires_at = now + ttl;

                self.ensure_ip_cache_capacity(ip, now);

                if is_fake {
                    self.ip_to_domain.insert(
                        ip,
                        IpDomainCandidates {
                            domains: vec![(qname.clone(), expires_at)],
                            ambiguous_until: None,
                        },
                    );
                } else {
                    let mut entry = self.ip_to_domain.entry(ip).or_default();
                    let c = entry.value_mut();
                    c.domains.retain(|(_, exp)| *exp > now);
                    if c.ambiguous_until.is_some_and(|u| u <= now) {
                        c.ambiguous_until = None;
                    }
                    if let Some((_, existing_exp)) =
                        c.domains.iter_mut().find(|(dom, _)| dom == &qname)
                    {
                        *existing_exp = expires_at;
                    } else if c.domains.len() < DNS_ECH_MAX_DOMAINS_PER_IP {
                        c.domains.push((qname.clone(), expires_at));
                    } else {
                        // Candidate overflow: conservatively mark IP ambiguous until overflow expires.
                        c.ambiguous_until = Some(
                            c.ambiguous_until
                                .map_or(expires_at, |prev| prev.max(expires_at)),
                        );
                    }
                }
            }
        }

        for ech_name in info.ech_public_names {
            if self.ech_public_names.len() >= DNS_ECH_PUBLIC_NAME_MAX_ENTRIES
                && !self.ech_public_names.contains_key(&ech_name)
            {
                self.ech_public_names
                    .retain(|_, exp| *exp > now);
                if self.ech_public_names.len() >= DNS_ECH_PUBLIC_NAME_MAX_ENTRIES {
                    // Drop iterator read guard before calling remove() to avoid shard deadlock.
                    let evict_key = self
                        .ech_public_names
                        .iter()
                        .next()
                        .map(|entry| entry.key().clone());
                    if let Some(evict_key) = evict_key {
                        self.ech_public_names.remove(&evict_key);
                    }
                }
            }
            self.ech_public_names
                .insert(ech_name, now + DNS_ECH_PUBLIC_NAME_TTL);
        }
    }

    pub fn lookup_domain_for_ip(&self, ip: Ipv4Addr) -> Option<String> {
        self.lookup_domain_for_ip_at(ip, Instant::now())
    }

    pub(crate) fn lookup_domain_for_ip_at(&self, ip: Ipv4Addr, now: Instant) -> Option<String> {
        let entry = self.ip_to_domain.get(&ip)?;
        let c = entry.value();
        let has_active_ambiguity = c.ambiguous_until.is_some_and(|u| u > now);
        if has_active_ambiguity {
            return None;
        }
        let mut live_domain: Option<&str> = None;
        let mut live_count = 0usize;
        for (dom, exp) in &c.domains {
            if *exp > now {
                live_count += 1;
                if live_count == 1 {
                    live_domain = Some(dom.as_str());
                } else {
                    // Ambiguous shared CDN IP: never guess among multiple live domains.
                    return None;
                }
            }
        }
        if live_count == 0 {
            drop(entry);
            self.ip_to_domain.remove(&ip);
            return None;
        }
        live_domain.map(str::to_string)
    }

    pub fn is_ech_public_name(&self, domain: &str) -> bool {
        if is_known_ech_public_name(domain) {
            return true;
        }
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let Some(entry) = self.ech_public_names.get(&key) else {
            return false;
        };
        if *entry.value() <= Instant::now() {
            drop(entry);
            self.ech_public_names.remove(&key);
            return false;
        }
        true
    }

    pub fn clear(&self) {
        self.ip_to_domain.clear();
        self.ech_public_names.clear();
    }
}

fn skip_dns_wire_name(msg: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    let mut end_pos: Option<usize> = None;
    let mut jumps = 0usize;
    loop {
        if pos >= msg.len() {
            return None;
        }
        let b = msg[pos];
        if b == 0 {
            return Some(end_pos.unwrap_or(pos + 1));
        }
        if (b & 0xC0) == 0xC0 {
            if pos + 1 >= msg.len() || jumps >= 16 {
                return None;
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            let ptr = (((b & 0x3F) as usize) << 8) | (msg[pos + 1] as usize);
            if ptr >= msg.len() {
                return None;
            }
            pos = ptr;
            jumps += 1;
        } else if (b & 0xC0) == 0 {
            let label_len = b as usize;
            let next = pos.checked_add(1)?.checked_add(label_len)?;
            if next > msg.len() {
                return None;
            }
            pos = next;
        } else {
            return None;
        }
    }
}

fn parse_https_svc_params_and_ech(
    rdata: &[u8],
    ttl: u32,
    ipv4_records: &mut Vec<(Ipv4Addr, u32)>,
    ech_public_names: &mut Vec<String>,
) {
    // RFC 9460 HTTPS RR: SvcPriority (2B) + TargetName (uncompressed DNS wire name) + SvcParams
    if rdata.len() < 3 {
        return;
    }
    let mut pos = 2usize;
    loop {
        let Some(&len) = rdata.get(pos) else {
            return;
        };
        if len == 0 {
            pos += 1;
            break;
        }
        if (len & 0xC0) != 0 {
            return;
        }
        pos = match pos.checked_add(1).and_then(|p| p.checked_add(len as usize)) {
            Some(next) if next <= rdata.len() => next,
            _ => return,
        };
    }

    while pos + 4 <= rdata.len() {
        let key = u16::from_be_bytes([rdata[pos], rdata[pos + 1]]);
        let val_len = u16::from_be_bytes([rdata[pos + 2], rdata[pos + 3]]) as usize;
        pos += 4;
        let Some(val_end) = pos.checked_add(val_len) else {
            return;
        };
        if val_end > rdata.len() {
            return;
        }
        let val = &rdata[pos..val_end];
        if key == 4 && val_len > 0 && val_len % 4 == 0 {
            // ipv4hint
            for chunk in val.chunks_exact(4) {
                ipv4_records.push((Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]), ttl));
            }
        } else if key == 5 && val_len >= 2 {
            // ech: ECHConfigList (2B total length + ECHConfig entries)
            let list_len = u16::from_be_bytes([val[0], val[1]]) as usize;
            let list_end = (2usize.saturating_add(list_len)).min(val.len());
            let mut ep = 2usize;
            while ep + 4 <= list_end {
                let version = u16::from_be_bytes([val[ep], val[ep + 1]]);
                let cfg_len = u16::from_be_bytes([val[ep + 2], val[ep + 3]]) as usize;
                ep += 4;
                let Some(cfg_end) = ep.checked_add(cfg_len) else {
                    break;
                };
                if cfg_end > list_end {
                    break;
                }
                if version == 0xfe0d {
                    // RFC draft-ietf-tls-esni ECHConfigContents:
                    // config_id(1) + kem_id(2) + public_key(2+N) + cipher_suites(2+M)
                    // + maximum_name_length(1) + public_name(1+K) + extensions(2+E)
                    let mut cp = ep;
                    if cp + 3 <= cfg_end {
                        cp += 3; // config_id + kem_id
                        if cp + 2 <= cfg_end {
                            let pk_len = u16::from_be_bytes([val[cp], val[cp + 1]]) as usize;
                            cp = cp.saturating_add(2 + pk_len);
                            if cp + 2 <= cfg_end {
                                let cs_len = u16::from_be_bytes([val[cp], val[cp + 1]]) as usize;
                                cp = cp.saturating_add(2 + cs_len);
                                if cp + 2 <= cfg_end {
                                    cp += 1; // maximum_name_length
                                    let name_len = val[cp] as usize;
                                    cp += 1;
                                    if name_len > 0 && cp + name_len <= cfg_end {
                                        if let Ok(raw_name) =
                                            std::str::from_utf8(&val[cp..cp + name_len])
                                        {
                                            if let Some(valid) =
                                                normalize_and_validate_domain(raw_name, false)
                                            {
                                                if !ech_public_names.contains(&valid) {
                                                    ech_public_names.push(valid);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                ep = cfg_end;
            }
        }
        pos = val_end;
    }
}

/// Parses a raw UDP DNS response payload (starting at DNS header) for A records,
/// HTTPS (Type 65) `ipv4hint`, and ECH `public_name` values without panicking.
pub(crate) fn parse_dns_response_info(dns_payload: &[u8]) -> DnsResponseInfo {
    let mut info = DnsResponseInfo::default();
    if dns_payload.len() < 12 {
        return info;
    }
    let is_response = (dns_payload[2] & 0x80) != 0;
    let rcode = dns_payload[3] & 0x0F;
    if !is_response || rcode != 0 {
        return info;
    }
    let qdcount = u16::from_be_bytes([dns_payload[4], dns_payload[5]]) as usize;
    let ancount = u16::from_be_bytes([dns_payload[6], dns_payload[7]]) as usize;
    if qdcount == 0 || ancount == 0 {
        return info;
    }

    info.qname = parse_dns_query_name(dns_payload)
        .and_then(|raw| normalize_and_validate_domain(&raw, false));

    let mut pos = 12usize;
    for _ in 0..qdcount.min(16) {
        let Some(after_name) = skip_dns_wire_name(dns_payload, pos) else {
            return info;
        };
        let Some(after_q) = after_name.checked_add(4) else {
            return info;
        };
        if after_q > dns_payload.len() {
            return info;
        }
        pos = after_q;
    }

    for _ in 0..ancount.min(64) {
        let Some(after_name) = skip_dns_wire_name(dns_payload, pos) else {
            break;
        };
        let Some(rdata_start) = after_name.checked_add(10) else {
            break;
        };
        if rdata_start > dns_payload.len() {
            break;
        }
        let rtype = u16::from_be_bytes([dns_payload[after_name], dns_payload[after_name + 1]]);
        let rclass = u16::from_be_bytes([dns_payload[after_name + 2], dns_payload[after_name + 3]]);
        let ttl = u32::from_be_bytes([
            dns_payload[after_name + 4],
            dns_payload[after_name + 5],
            dns_payload[after_name + 6],
            dns_payload[after_name + 7],
        ]);
        let rdlen =
            u16::from_be_bytes([dns_payload[after_name + 8], dns_payload[after_name + 9]]) as usize;
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            break;
        };
        if rdata_end > dns_payload.len() {
            break;
        }
        if rclass == 1 {
            let rdata = &dns_payload[rdata_start..rdata_end];
            if rtype == 1 && rdlen == 4 {
                info.ipv4_records.push((
                    Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]),
                    ttl,
                ));
            } else if rtype == 65 {
                parse_https_svc_params_and_ech(
                    rdata,
                    ttl,
                    &mut info.ipv4_records,
                    &mut info.ech_public_names,
                );
            }
        }
        pos = rdata_end;
    }

    info
}

pub(crate) fn resolve_relayed_tcp_target(
    orig_dst_ip: Ipv4Addr,
    orig_dst_port: u16,
    proxy_id: Uuid,
    sniffed: Option<&SniffedHost>,
    is_ech_public_name: bool,
    tls_client_hello_incomplete: bool,
    dns_cached_domain: Option<&str>,
) -> (TargetAddr, Option<String>) {
    // 1. Fake-IP + built-in Mihomo: always hand the Fake-IP directly to Mihomo so it resolves
    // the original domain from its Fake-IP mapping instead of being clobbered by an ECH outer SNI.
    if is_fake_ip_v4(orig_dst_ip) && proxy_id == BUILTIN_MIHOMO_PROXY_ID {
        let display_domain = dns_cached_domain
            .map(str::to_string)
            .or_else(|| sniffed.map(|s| s.domain.clone()));
        return (TargetAddr::Ip(IpAddr::V4(orig_dst_ip), orig_dst_port), display_domain);
    }

    // 2. Non-Fake-IP + confirmed or potentially incomplete ECH outer placeholder SNI
    // (e.g., cloudflare-ech.com): recover real domain from DNS cache only when ClientHello is
    // complete and ECH outer is confirmed; otherwise conservatively connect by exact IP.
    if let Some(s) = sniffed {
        if (s.has_tls_ech_outer || tls_client_hello_incomplete) && is_ech_public_name {
            if s.has_tls_ech_outer && !tls_client_hello_incomplete {
                if let Some(real_domain) = dns_cached_domain {
                    return (
                        TargetAddr::Domain(real_domain.to_string(), orig_dst_port),
                        Some(real_domain.to_string()),
                    );
                }
            }
            return (
                TargetAddr::Ip(IpAddr::V4(orig_dst_ip), orig_dst_port),
                Some(s.domain.clone()),
            );
        }
        // 3. Normal sniffed host (including Chrome GREASE ECH on normal domains).
        return (
            TargetAddr::Domain(s.domain.clone(), orig_dst_port),
            Some(s.domain.clone()),
        );
    }

    // 4. No sniffed host.
    (TargetAddr::Ip(IpAddr::V4(orig_dst_ip), orig_dst_port), None)
}

pub fn is_fake_ip_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 198 && octets[1] == 18
}

/// Extracts the queried domain name from a raw UDP DNS payload (starting at DNS header).
/// Rejects compressed/malformed labels safely without panicking.
pub fn parse_dns_query_name(dns_payload: &[u8]) -> Option<String> {
    if dns_payload.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([dns_payload[4], dns_payload[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::with_capacity(6);
    for _ in 0..64 {
        let len = *dns_payload.get(pos)?;
        if len == 0 {
            if labels.is_empty() {
                return None;
            }
            return Some(labels.join("."));
        }
        // Reject compression pointers or reserved label types in question section
        if (len & 0xC0) != 0 {
            return None;
        }
        let l = len as usize;
        pos += 1;
        let end = pos.checked_add(l)?;
        let label_bytes = dns_payload.get(pos..end)?;
        let label = std::str::from_utf8(label_bytes).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos = end;
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpPidResolution {
    Resolved(u32),
    Ambiguous,
    TableQueryFailed,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ipv6PidResolution {
    Resolved(u32),
    Ambiguous,
    TableQueryFailed,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnresolvedIpv6Action {
    PassThrough,
    DropDnsFailClosed,
    DropProtectedAmbiguous,
    DropProtectedTableQueryFailed,
    DropStrictNotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpV4TableMatch {
    Exact(u32),
    Wildcard(u32),
    LocalOnly(u32),
    Ambiguous,
    TableQueryFailed,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DualStackTcpTableMatch {
    Exact(u32),
    Wildcard(u32),
    Ambiguous,
    TableQueryFailed,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CachedSocketMatch {
    Exact(u32),
    Wildcard(u32),
    LocalOnly(u32),
    Ambiguous,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DualStackCachedSocketMatch {
    Exact(u32),
    Wildcard(u32),
    Ambiguous,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpPidResolution {
    Resolved(u32),
    Ambiguous,
    UnverifiedWildcardV6,
    TableQueryFailed,
    NotFound,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct UdpCandidateSet {
    v4_pid: Option<u32>,
    v4_ambiguous: bool,
    wildcard_v6_pid: Option<u32>,
    wildcard_v6_ambiguous: bool,
}

impl UdpCandidateSet {
    fn record_v4_pid(&mut self, pid: u32) {
        if pid == 0 {
            return;
        }
        match self.v4_pid {
            None => self.v4_pid = Some(pid),
            Some(prev) if prev != pid => self.v4_ambiguous = true,
            Some(_) => {}
        }
    }

    fn record_wildcard_v6_pid(&mut self, pid: u32) {
        if pid == 0 {
            return;
        }
        match self.wildcard_v6_pid {
            None => self.wildcard_v6_pid = Some(pid),
            Some(prev) if prev != pid => self.wildcard_v6_ambiguous = true,
            Some(_) => {}
        }
    }

    fn merge(&mut self, other: Self) {
        if other.v4_ambiguous {
            self.v4_ambiguous = true;
        }
        if let Some(pid) = other.v4_pid {
            self.record_v4_pid(pid);
        }
        if other.wildcard_v6_ambiguous {
            self.wildcard_v6_ambiguous = true;
        }
        if let Some(pid) = other.wildcard_v6_pid {
            self.record_wildcard_v6_pid(pid);
        }
    }

    fn finalize(self) -> UdpPidResolution {
        if self.v4_ambiguous {
            return UdpPidResolution::Ambiguous;
        }
        match self.v4_pid {
            Some(pid) => {
                // If a different PID holds `[::]:src_port` on the same port, Windows UDP tables
                // cannot prove whether that socket has IPV6_V6ONLY=0 (dual-stack) vs 1, so we must
                // treat cross-family multi-PID bindings as Ambiguous until 5-tuple FLOW resolves it.
                if self.wildcard_v6_ambiguous
                    || self.wildcard_v6_pid.is_some_and(|v6_pid| v6_pid != pid)
                {
                    UdpPidResolution::Ambiguous
                } else {
                    UdpPidResolution::Resolved(pid)
                }
            }
            None => {
                if self.wildcard_v6_ambiguous || self.wildcard_v6_pid.is_some() {
                    UdpPidResolution::UnverifiedWildcardV6
                } else {
                    UdpPidResolution::NotFound
                }
            }
        }
    }
}

impl SharedInterceptorState {
    pub(crate) fn record_socket_pid(
        &self,
        is_ipv6: bool,
        protocol: u8,
        local_port: u16,
        entry: SocketPidEntry,
    ) {
        const MAX_SOCKETS_PER_PORT: usize = 32;
        if entry.pid == 0 || local_port == 0 {
            return;
        }
        let mut entries = self
            .socket_pids
            .entry((is_ipv6, protocol, local_port))
            .or_default();
        if let Some(pos) = entries.iter().position(|e| {
            e.pid == entry.pid && e.v4_eligibility == entry.v4_eligibility
        }) {
            entries.remove(pos);
        } else if entries.len() >= MAX_SOCKETS_PER_PORT {
            entries.remove(0);
        }
        entries.push(entry);
    }

    pub(crate) fn remove_socket_pid(
        &self,
        is_ipv6: bool,
        protocol: u8,
        local_port: u16,
        local_ip: IpAddr,
        pid: u32,
    ) {
        let key = (is_ipv6, protocol, local_port);
        if let Some(mut entries) = self.socket_pids.get_mut(&key) {
            entries.retain(|e| !(e.pid == pid && e.matches_close_local_ip(local_ip)));
            let empty = entries.is_empty();
            drop(entries);
            if empty {
                self.socket_pids.remove_if(&key, |_, v| v.is_empty());
            }
        }
    }

    fn lookup_cached_native_v4_socket_pid(
        &self,
        protocol: u8,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
    ) -> CachedSocketMatch {
        let Some(entries) = self.socket_pids.get(&(false, protocol, src_port)) else {
            return CachedSocketMatch::NotFound;
        };
        let mut exact_pid: Option<u32> = None;
        let mut exact_ambiguous = false;
        let mut wildcard_pid: Option<u32> = None;
        let mut wildcard_ambiguous = false;
        let mut local_only_pid: Option<u32> = None;
        let mut local_only_ambiguous = false;
        for entry in entries.iter() {
            let matched = if protocol == 6 {
                entry.matches_ipv4_tcp(src_ip, dst_ip, dst_port)
            } else {
                entry.matches_ipv4_udp(src_ip, dst_ip, dst_port)
            };
            if !matched {
                continue;
            }
            if protocol == 6 && entry.is_exact_tcp_v4_tuple(src_ip, dst_ip, dst_port) {
                match exact_pid {
                    None => exact_pid = Some(entry.pid),
                    Some(prev) if prev != entry.pid => exact_ambiguous = true,
                    Some(_) => {}
                }
            } else if protocol == 6 && entry.is_wildcard_remote_tcp_v4_tuple(dst_ip, dst_port) {
                match wildcard_pid {
                    None => wildcard_pid = Some(entry.pid),
                    Some(prev) if prev != entry.pid => wildcard_ambiguous = true,
                    Some(_) => {}
                }
            } else {
                match local_only_pid {
                    None => local_only_pid = Some(entry.pid),
                    Some(prev) if prev != entry.pid => local_only_ambiguous = true,
                    Some(_) => {}
                }
            }
        }
        if exact_ambiguous {
            CachedSocketMatch::Ambiguous
        } else if let Some(pid) = exact_pid {
            CachedSocketMatch::Exact(pid)
        } else if wildcard_ambiguous {
            CachedSocketMatch::Ambiguous
        } else if let Some(pid) = wildcard_pid {
            CachedSocketMatch::Wildcard(pid)
        } else if local_only_ambiguous {
            CachedSocketMatch::Ambiguous
        } else if let Some(pid) = local_only_pid {
            CachedSocketMatch::LocalOnly(pid)
        } else {
            CachedSocketMatch::NotFound
        }
    }

    pub(crate) fn check_or_clear_tcp_bypass(
        &self,
        bypass_key: (IpAddr, u16, IpAddr, u16),
        is_syn: bool,
    ) -> bool {
        if is_syn {
            self.tcp_bypass.remove(&bypass_key);
            false
        } else {
            self.tcp_bypass.contains_key(&bypass_key)
        }
    }

    pub(crate) fn remove_tcp_bypass_for_socket(
        &self,
        local_ip: IpAddr,
        local_port: u16,
        remote_ip: IpAddr,
        remote_port: u16,
    ) {
        if local_port == 0 {
            return;
        }
        if !local_ip.is_unspecified() && !remote_ip.is_unspecified() && remote_port != 0 {
            self.tcp_bypass
                .remove(&(local_ip, local_port, remote_ip, remote_port));
            return;
        }
        self.tcp_bypass.retain(|k, _| {
            let local_matches = local_ip.is_unspecified() || k.0 == local_ip;
            let remote_matches = (remote_ip.is_unspecified() || k.2 == remote_ip)
                && (remote_port == 0 || k.3 == remote_port);
            !(k.1 == local_port && local_matches && remote_matches)
        });
    }

    pub(crate) fn insert_tcp_bypass_with_cap(
        &self,
        bypass_key: (IpAddr, u16, IpAddr, u16),
        max_entries: usize,
    ) {
        if !self.tcp_bypass.contains_key(&bypass_key) && self.tcp_bypass.len() >= max_entries {
            return;
        }
        self.tcp_bypass.insert(bypass_key, Instant::now());
    }

    pub(crate) fn insert_tcp_bypass(&self, bypass_key: (IpAddr, u16, IpAddr, u16)) {
        const MAX_TCP_BYPASS: usize = 32768;
        self.insert_tcp_bypass_with_cap(bypass_key, MAX_TCP_BYPASS);
    }

    pub(crate) fn insert_tcp_bypass_for_pid(
        &self,
        pid: u32,
        bypass_key: (IpAddr, u16, IpAddr, u16),
    ) {
        if !self.is_ignored_pid(pid) && self.process_tree.needs_package_family_recheck(pid) {
            self.tcp_bypass.remove(&bypass_key);
            return;
        }
        self.insert_tcp_bypass(bypass_key);
    }

    pub(crate) fn insert_ipv6_udp_bypass_with_cap(
        &self,
        src_ip: Ipv6Addr,
        src_port: u16,
        dst_ip: Ipv6Addr,
        dst_port: u16,
        pid: u32,
        roots_epoch: u64,
        max_entries: usize,
    ) {
        if pid == 0 || matches!(dst_port, 53 | 853) {
            return;
        }
        let key = (src_ip, src_port, dst_ip, dst_port);
        if !self.ipv6_udp_bypass.contains_key(&key)
            && self.ipv6_udp_bypass.len() >= max_entries
        {
            return;
        }
        self.ipv6_udp_bypass
            .insert(key, (pid, roots_epoch, monotonic_now_ms()));
    }

    pub(crate) fn insert_ipv6_udp_bypass(
        &self,
        src_ip: Ipv6Addr,
        src_port: u16,
        dst_ip: Ipv6Addr,
        dst_port: u16,
        pid: u32,
        roots_epoch: u64,
    ) {
        const MAX_IPV6_UDP_BYPASS: usize = 16384;
        self.insert_ipv6_udp_bypass_with_cap(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            pid,
            roots_epoch,
            MAX_IPV6_UDP_BYPASS,
        );
    }

    pub(crate) fn check_ipv6_udp_bypass(
        &self,
        src_ip: Ipv6Addr,
        src_port: u16,
        dst_ip: Ipv6Addr,
        dst_port: u16,
        roots_epoch: u64,
    ) -> bool {
        if matches!(dst_port, 53 | 853) {
            return false;
        }
        let key = (src_ip, src_port, dst_ip, dst_port);
        let cached_pid = match self.ipv6_udp_bypass.get(&key) {
            Some(entry) => {
                if entry.1 != roots_epoch {
                    drop(entry);
                    self.ipv6_udp_bypass.remove(&key);
                    return false;
                }
                entry.0
            }
            None => return false,
        };
        match self.lookup_cached_ipv6_socket_pid(17, src_ip, src_port, dst_ip, dst_port) {
            DualStackCachedSocketMatch::Exact(p) | DualStackCachedSocketMatch::Wildcard(p)
                if p == cached_pid =>
            {
                self.confirm_ipv6_udp_bypass_for_pid(
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    cached_pid,
                    roots_epoch,
                )
            }
            DualStackCachedSocketMatch::NotFound => false,
            _ => {
                self.ipv6_udp_bypass.remove(&key);
                false
            }
        }
    }

    pub(crate) fn confirm_ipv6_udp_bypass_for_pid(
        &self,
        src_ip: Ipv6Addr,
        src_port: u16,
        dst_ip: Ipv6Addr,
        dst_port: u16,
        confirmed_pid: u32,
        roots_epoch: u64,
    ) -> bool {
        if matches!(dst_port, 53 | 853) {
            return false;
        }
        let key = (src_ip, src_port, dst_ip, dst_port);
        if let Some(mut entry) = self.ipv6_udp_bypass.get_mut(&key) {
            if entry.0 == confirmed_pid && entry.1 == roots_epoch {
                entry.2 = monotonic_now_ms();
                true
            } else {
                drop(entry);
                self.ipv6_udp_bypass.remove(&key);
                false
            }
        } else {
            false
        }
    }

    fn lookup_cached_dual_stack_v4_tcp_pid(
        &self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
    ) -> DualStackCachedSocketMatch {
        let Some(entries) = self.socket_pids.get(&(true, 6, src_port)) else {
            return DualStackCachedSocketMatch::NotFound;
        };
        let mut exact_pid: Option<u32> = None;
        let mut exact_ambiguous = false;
        let mut wildcard_pid: Option<u32> = None;
        let mut wildcard_ambiguous = false;
        for entry in entries.iter() {
            if !entry.matches_ipv4_tcp(src_ip, dst_ip, dst_port) {
                continue;
            }
            if entry.is_exact_local_v4(src_ip) {
                match exact_pid {
                    None => exact_pid = Some(entry.pid),
                    Some(prev) if prev != entry.pid => exact_ambiguous = true,
                    Some(_) => {}
                }
            } else {
                match wildcard_pid {
                    None => wildcard_pid = Some(entry.pid),
                    Some(prev) if prev != entry.pid => wildcard_ambiguous = true,
                    Some(_) => {}
                }
            }
        }
        if exact_ambiguous {
            DualStackCachedSocketMatch::Ambiguous
        } else if let Some(pid) = exact_pid {
            DualStackCachedSocketMatch::Exact(pid)
        } else if wildcard_ambiguous {
            DualStackCachedSocketMatch::Ambiguous
        } else if let Some(pid) = wildcard_pid {
            DualStackCachedSocketMatch::Wildcard(pid)
        } else {
            DualStackCachedSocketMatch::NotFound
        }
    }

    fn lookup_cached_ipv6_socket_pid(
        &self,
        protocol: u8,
        src_ip: Ipv6Addr,
        src_port: u16,
        dst_ip: Ipv6Addr,
        dst_port: u16,
    ) -> DualStackCachedSocketMatch {
        let Some(entries) = self.socket_pids.get(&(true, protocol, src_port)) else {
            return DualStackCachedSocketMatch::NotFound;
        };
        let mut exact_pid: Option<u32> = None;
        let mut exact_ambiguous = false;
        let mut wildcard_pid: Option<u32> = None;
        let mut wildcard_ambiguous = false;
        for entry in entries.iter() {
            if !entry.matches_ipv6_packet(src_ip) {
                continue;
            }
            if let DualStackV4Eligibility::PureV6Only {
                local_ip,
                remote_ip,
                remote_port,
            } = entry.v4_eligibility
            {
                if let Some(r_ip) = remote_ip {
                    if r_ip != dst_ip || (remote_port != 0 && remote_port != dst_port) {
                        continue;
                    }
                }
                if local_ip == src_ip {
                    match exact_pid {
                        None => exact_pid = Some(entry.pid),
                        Some(prev) if prev != entry.pid => exact_ambiguous = true,
                        Some(_) => {}
                    }
                } else {
                    match wildcard_pid {
                        None => wildcard_pid = Some(entry.pid),
                        Some(prev) if prev != entry.pid => wildcard_ambiguous = true,
                        Some(_) => {}
                    }
                }
            }
        }
        if exact_ambiguous {
            DualStackCachedSocketMatch::Ambiguous
        } else if let Some(pid) = exact_pid {
            if wildcard_ambiguous || wildcard_pid.is_some_and(|w| w != pid) {
                DualStackCachedSocketMatch::Ambiguous
            } else {
                DualStackCachedSocketMatch::Exact(pid)
            }
        } else if wildcard_ambiguous {
            DualStackCachedSocketMatch::Ambiguous
        } else if let Some(pid) = wildcard_pid {
            DualStackCachedSocketMatch::Wildcard(pid)
        } else {
            DualStackCachedSocketMatch::NotFound
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn resolve_ipv4_tcp_pid_with<FV4, FV6>(
        &self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        lookup_v4: FV4,
        lookup_dual_stack: FV6,
    ) -> TcpPidResolution
    where
        FV4: FnOnce(Ipv4Addr, u16, Ipv4Addr, u16) -> TcpV4TableMatch,
        FV6: FnOnce(Ipv4Addr, u16, Ipv4Addr, u16) -> DualStackTcpTableMatch,
    {
        self.resolve_ipv4_tcp_pid_with_syn(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            false,
            lookup_v4,
            lookup_dual_stack,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn resolve_ipv4_tcp_pid_with_syn<FV4, FV6>(
        &self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        is_syn: bool,
        lookup_v4: FV4,
        lookup_dual_stack: FV6,
    ) -> TcpPidResolution
    where
        FV4: FnOnce(Ipv4Addr, u16, Ipv4Addr, u16) -> TcpV4TableMatch,
        FV6: FnOnce(Ipv4Addr, u16, Ipv4Addr, u16) -> DualStackTcpTableMatch,
    {
        let resolve_dual_stack = |fallback: Option<u32>,
                                  v4_wildcard_pid: Option<u32>,
                                  require_exact_only: bool,
                                  v4_failed: bool,
                                  v4_ambiguous: bool|
         -> TcpPidResolution {
            let unresolved_reason = |ds_failed: bool| -> TcpPidResolution {
                if v4_ambiguous {
                    TcpPidResolution::Ambiguous
                } else if v4_failed || ds_failed {
                    TcpPidResolution::TableQueryFailed
                } else {
                    TcpPidResolution::Ambiguous
                }
            };
            let resolve_ds_wildcard = |pid: u32| -> TcpPidResolution {
                if require_exact_only {
                    unresolved_reason(false)
                } else if v4_wildcard_pid.is_some_and(|v4_pid| v4_pid != pid) {
                    TcpPidResolution::Ambiguous
                } else {
                    TcpPidResolution::Resolved(pid)
                }
            };
            match self.lookup_cached_dual_stack_v4_tcp_pid(src_ip, src_port, dst_ip, dst_port) {
                DualStackCachedSocketMatch::Exact(pid) => TcpPidResolution::Resolved(pid),
                DualStackCachedSocketMatch::Wildcard(ds_wildcard_pid) => {
                    match lookup_dual_stack(src_ip, src_port, dst_ip, dst_port) {
                        DualStackTcpTableMatch::Exact(pid) => TcpPidResolution::Resolved(pid),
                        DualStackTcpTableMatch::Wildcard(pid) => resolve_ds_wildcard(pid),
                        DualStackTcpTableMatch::Ambiguous => TcpPidResolution::Ambiguous,
                        DualStackTcpTableMatch::TableQueryFailed => unresolved_reason(true),
                        DualStackTcpTableMatch::NotFound => {
                            if require_exact_only {
                                unresolved_reason(false)
                            } else if v4_wildcard_pid
                                .is_some_and(|v4_pid| v4_pid != ds_wildcard_pid)
                            {
                                TcpPidResolution::Ambiguous
                            } else {
                                TcpPidResolution::Resolved(ds_wildcard_pid)
                            }
                        }
                    }
                }
                DualStackCachedSocketMatch::Ambiguous => {
                    match lookup_dual_stack(src_ip, src_port, dst_ip, dst_port) {
                        DualStackTcpTableMatch::Exact(pid) => TcpPidResolution::Resolved(pid),
                        DualStackTcpTableMatch::Wildcard(_)
                        | DualStackTcpTableMatch::Ambiguous
                        | DualStackTcpTableMatch::NotFound => TcpPidResolution::Ambiguous,
                        DualStackTcpTableMatch::TableQueryFailed => unresolved_reason(true),
                    }
                }
                DualStackCachedSocketMatch::NotFound => {
                    match lookup_dual_stack(src_ip, src_port, dst_ip, dst_port) {
                        DualStackTcpTableMatch::Exact(pid) => TcpPidResolution::Resolved(pid),
                        DualStackTcpTableMatch::Wildcard(pid) => resolve_ds_wildcard(pid),
                        DualStackTcpTableMatch::Ambiguous => TcpPidResolution::Ambiguous,
                        DualStackTcpTableMatch::TableQueryFailed => unresolved_reason(true),
                        DualStackTcpTableMatch::NotFound => {
                            if v4_ambiguous {
                                TcpPidResolution::Ambiguous
                            } else if v4_failed {
                                TcpPidResolution::TableQueryFailed
                            } else if let Some(pid) = fallback {
                                TcpPidResolution::Resolved(pid)
                            } else {
                                TcpPidResolution::NotFound
                            }
                        }
                    }
                }
            }
        };

        match self.lookup_cached_native_v4_socket_pid(6, src_ip, src_port, dst_ip, dst_port) {
            CachedSocketMatch::Exact(pid) => TcpPidResolution::Resolved(pid),
            CachedSocketMatch::Wildcard(wildcard_pid) => {
                match lookup_v4(src_ip, src_port, dst_ip, dst_port) {
                    TcpV4TableMatch::Exact(table_pid) => TcpPidResolution::Resolved(table_pid),
                    TcpV4TableMatch::Wildcard(table_pid) => {
                        resolve_dual_stack(Some(table_pid), Some(table_pid), false, false, false)
                    }
                    TcpV4TableMatch::Ambiguous => resolve_dual_stack(None, None, true, false, true),
                    TcpV4TableMatch::TableQueryFailed => {
                        resolve_dual_stack(None, None, true, true, false)
                    }
                    TcpV4TableMatch::LocalOnly(_) | TcpV4TableMatch::NotFound => {
                        resolve_dual_stack(
                            Some(wildcard_pid),
                            Some(wildcard_pid),
                            false,
                            false,
                            false,
                        )
                    }
                }
            }
            CachedSocketMatch::LocalOnly(local_pid) => {
                match lookup_v4(src_ip, src_port, dst_ip, dst_port) {
                    TcpV4TableMatch::Exact(table_pid) => TcpPidResolution::Resolved(table_pid),
                    TcpV4TableMatch::Wildcard(table_pid) => {
                        resolve_dual_stack(Some(table_pid), Some(table_pid), false, false, false)
                    }
                    TcpV4TableMatch::Ambiguous => resolve_dual_stack(None, None, true, false, true),
                    TcpV4TableMatch::TableQueryFailed => {
                        resolve_dual_stack(None, None, true, true, false)
                    }
                    TcpV4TableMatch::LocalOnly(_) | TcpV4TableMatch::NotFound => {
                        resolve_dual_stack(Some(local_pid), None, false, false, false)
                    }
                }
            }
            CachedSocketMatch::Ambiguous => match lookup_v4(src_ip, src_port, dst_ip, dst_port) {
                TcpV4TableMatch::Exact(table_pid) => TcpPidResolution::Resolved(table_pid),
                TcpV4TableMatch::Ambiguous => resolve_dual_stack(None, None, true, false, true),
                TcpV4TableMatch::TableQueryFailed => {
                    resolve_dual_stack(None, None, true, true, false)
                }
                TcpV4TableMatch::Wildcard(_)
                | TcpV4TableMatch::LocalOnly(_)
                | TcpV4TableMatch::NotFound => resolve_dual_stack(None, None, true, false, true),
            },
            CachedSocketMatch::NotFound => {
                if !is_syn {
                    if let DualStackCachedSocketMatch::Exact(pid) =
                        self.lookup_cached_dual_stack_v4_tcp_pid(src_ip, src_port, dst_ip, dst_port)
                    {
                        return TcpPidResolution::Resolved(pid);
                    }
                }
                match lookup_v4(src_ip, src_port, dst_ip, dst_port) {
                    TcpV4TableMatch::Exact(table_pid) => TcpPidResolution::Resolved(table_pid),
                    TcpV4TableMatch::Wildcard(table_pid) => {
                        resolve_dual_stack(Some(table_pid), Some(table_pid), false, false, false)
                    }
                    TcpV4TableMatch::LocalOnly(pid) => {
                        resolve_dual_stack(Some(pid), None, false, false, false)
                    }
                    TcpV4TableMatch::Ambiguous => resolve_dual_stack(None, None, true, false, true),
                    TcpV4TableMatch::TableQueryFailed => {
                        resolve_dual_stack(None, None, true, true, false)
                    }
                    TcpV4TableMatch::NotFound => resolve_dual_stack(None, None, false, false, false),
                }
            }
        }
    }

    pub(crate) fn resolve_ipv4_tcp_pid(
        &self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        is_syn: bool,
    ) -> TcpPidResolution {
        self.resolve_ipv4_tcp_pid_with_syn(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            is_syn,
            |s_ip, s_port, d_ip, d_port| {
                self.counters
                    .tcp_table_fallbacks
                    .fetch_add(1, Ordering::Relaxed);
                lookup_tcp_pid_v4(s_ip, s_port, d_ip, d_port)
            },
            |s_ip, s_port, d_ip, d_port| {
                self.counters
                    .tcp_table_fallbacks
                    .fetch_add(1, Ordering::Relaxed);
                lookup_dual_stack_tcp_pid_for_v4(s_ip, s_port, d_ip, d_port)
            },
        )
    }

    pub(crate) fn record_ipv4_udp_flow(
        &self,
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        pid: u32,
    ) {
        self.record_ipv4_udp_flow_at(
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            pid,
            monotonic_now_ms(),
        );
    }

    pub(crate) fn record_ipv4_udp_flow_at(
        &self,
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        pid: u32,
        now_ms: u64,
    ) {
        const MAX_PORT_BUCKETS: usize = 8192;
        const MAX_FLOWS_PER_PORT: usize = 128;
        const STALE_FLOW_IDLE_MS: u64 = 300_000;

        if pid == 0
            || local_port == 0
            || remote_port == 0
            || local_ip.is_unspecified()
            || remote_ip.is_unspecified()
        {
            return;
        }
        if !self.udp_flow_pids.contains_key(&local_port)
            && self.udp_flow_pids.len() >= MAX_PORT_BUCKETS
        {
            self.udp_flow_pids.retain(|_, entries| {
                entries.retain(|e| {
                    now_ms.saturating_sub(e.last_active_ms.load(Ordering::Relaxed))
                        < STALE_FLOW_IDLE_MS
                });
                !entries.is_empty()
            });
            if self.udp_flow_pids.len() >= MAX_PORT_BUCKETS {
                return;
            }
        }
        let mut entries = self.udp_flow_pids.entry(local_port).or_default();
        if let Some(existing) = entries.iter_mut().find(|e| {
            e.local_ip == local_ip && e.remote_ip == remote_ip && e.remote_port == remote_port
        }) {
            existing.pid = pid;
            existing.last_active_ms.store(now_ms, Ordering::Relaxed);
            return;
        }
        entries.retain(|e| {
            now_ms.saturating_sub(e.last_active_ms.load(Ordering::Relaxed)) < STALE_FLOW_IDLE_MS
        });
        if entries.len() >= MAX_FLOWS_PER_PORT {
            if let Some((oldest_idx, _)) = entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_active_ms.load(Ordering::Relaxed))
            {
                entries.remove(oldest_idx);
            }
        }
        entries.push(UdpFlowPidEntry {
            local_ip,
            remote_ip,
            remote_port,
            pid,
            last_active_ms: AtomicU64::new(now_ms),
        });
    }

    pub(crate) fn remove_ipv4_udp_flow(
        &self,
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        pid: u32,
    ) {
        if let Some(mut entries) = self.udp_flow_pids.get_mut(&local_port) {
            entries.retain(|e| {
                !(e.local_ip == local_ip
                    && e.remote_ip == remote_ip
                    && e.remote_port == remote_port
                    && e.pid == pid)
            });
            let empty = entries.is_empty();
            drop(entries);
            if empty {
                self.udp_flow_pids
                    .remove_if(&local_port, |_, entries| entries.is_empty());
            }
        }
        let policy_key = UdpPolicyKey {
            local_ip,
            local_port,
            remote_ip,
            remote_port,
        };
        self.udp_policies.remove_if(&policy_key, |_, p| p.pid == pid);
    }

    pub(crate) fn remove_udp_flows_for_socket(
        &self,
        local_port: u16,
        local_ip: IpAddr,
        pid: u32,
    ) {
        let local_v4_filter = match local_ip {
            IpAddr::V4(ip) if !ip.is_unspecified() => Some(ip),
            _ => None,
        };
        if let Some(mut entries) = self.udp_flow_pids.get_mut(&local_port) {
            entries.retain(|e| {
                !(e.pid == pid && local_v4_filter.map_or(true, |ip| e.local_ip == ip))
            });
            let empty = entries.is_empty();
            drop(entries);
            if empty {
                self.udp_flow_pids
                    .remove_if(&local_port, |_, entries| entries.is_empty());
            }
        }
        self.udp_policies
            .remove_for_socket(pid, local_port, local_v4_filter);
        self.ipv6_udp_bypass
            .remove_for_socket(pid, local_port, local_ip);
        if let Some(client_ip) = local_v4_filter {
            self.udp_relays.remove(&UdpSocketKey {
                client_ip,
                client_port: local_port,
                pid,
            });
        } else {
            self.udp_relays.remove_for_pid_port(pid, local_port);
        }
    }

    pub fn prune_idle_udp_relays(&self, now: Instant, max_idle: Duration) {
        self.udp_relays.retain(|_, lanes| {
            lanes.retain(|_, ch| ch.is_recent(now, max_idle));
            !lanes.is_empty()
        });
    }

    pub fn prune_idle_udp_flows(&self, max_idle: Duration) {
        self.prune_idle_udp_flows_at(monotonic_now_ms(), max_idle.as_millis() as u64);
    }

    pub(crate) fn prune_idle_udp_flows_at(&self, now_ms: u64, max_idle_ms: u64) {
        self.udp_flow_pids.retain(|_, entries| {
            entries.retain(|e| {
                now_ms.saturating_sub(e.last_active_ms.load(Ordering::Relaxed)) < max_idle_ms
            });
            !entries.is_empty()
        });
        self.udp_policies
            .retain(|_, p| now_ms.saturating_sub(p.last_active_ms) < max_idle_ms);
        self.ipv6_udp_bypass
            .retain(|_, (_, _, last_ms)| now_ms.saturating_sub(*last_ms) < max_idle_ms);
    }

    pub(crate) fn lookup_ipv4_udp_flow_pid(
        &self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
    ) -> Option<u32> {
        self.lookup_ipv4_udp_flow_pid_at(src_ip, src_port, dst_ip, dst_port, monotonic_now_ms())
    }

    pub(crate) fn lookup_ipv4_udp_flow_pid_at(
        &self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        now_ms: u64,
    ) -> Option<u32> {
        self.udp_flow_pids.get(&src_port).and_then(|entries| {
            entries
                .iter()
                .rev()
                .find(|e| e.local_ip == src_ip && e.remote_ip == dst_ip && e.remote_port == dst_port)
                .map(|e| {
                    e.last_active_ms.store(now_ms, Ordering::Relaxed);
                    e.pid
                })
        })
    }

    fn lookup_cached_ipv4_udp_socket_pid(
        &self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
    ) -> UdpPidResolution {
        let mut candidates = UdpCandidateSet::default();
        if let Some(entries) = self.socket_pids.get(&(false, 17, src_port)) {
            for entry in entries.iter() {
                if entry.matches_ipv4_udp(src_ip, dst_ip, dst_port) {
                    candidates.record_v4_pid(entry.pid);
                }
            }
        }
        if let Some(entries) = self.socket_pids.get(&(true, 17, src_port)) {
            for entry in entries.iter() {
                match entry.v4_eligibility {
                    DualStackV4Eligibility::PureV6Only { local_ip, .. } => {
                        if local_ip.is_unspecified() {
                            candidates.record_wildcard_v6_pid(entry.pid);
                        }
                    }
                    DualStackV4Eligibility::MappedV4 { .. }
                    | DualStackV4Eligibility::NativeV4 { .. } => {
                        if entry.matches_ipv4_udp(src_ip, dst_ip, dst_port) {
                            candidates.record_v4_pid(entry.pid);
                        }
                    }
                }
            }
        }
        candidates.finalize()
    }

    pub(crate) fn resolve_ipv4_udp_pid(
        &self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
    ) -> UdpPidResolution {
        self.resolve_ipv4_udp_pid_with_kernel(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            |s_ip, s_port| {
                self.counters
                    .udp_table_fallbacks
                    .fetch_add(1, Ordering::Relaxed);
                lookup_kernel_ipv4_udp_pid(s_ip, s_port)
            },
        )
    }

    fn resolve_ipv4_udp_pid_with_kernel<F>(
        &self,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        kernel_lookup: F,
    ) -> UdpPidResolution
    where
        F: FnOnce(Ipv4Addr, u16) -> UdpPidResolution,
    {
        // 1. Exact 5-tuple FLOW evidence always wins over 2-tuple socket caches/tables and
        //    automatically refreshes activity timestamp so long-lived UDP streams remain attributed.
        if let Some(pid) = self.lookup_ipv4_udp_flow_pid(src_ip, src_port, dst_ip, dst_port) {
            return UdpPidResolution::Resolved(pid);
        }

        // 2. Unified cross-family live kernel UDP table attribution (AF_INET + AF_INET6 together).
        //    Both tables must succeed before accepting a single candidate or falling back to cache.
        let kernel_res = kernel_lookup(src_ip, src_port);
        if kernel_res != UdpPidResolution::NotFound {
            return kernel_res;
        }

        // 3. Fallback to cross-family SOCKET cache ONLY when BOTH kernel UDP tables succeeded and
        //    confirmed no matching live socket (e.g., short-lived socket closed right after send).
        self.lookup_cached_ipv4_udp_socket_pid(src_ip, src_port, dst_ip, dst_port)
    }

    pub fn is_ignored_pid(&self, pid: u32) -> bool {
        if pid <= 4 || pid == self.self_pid {
            return true;
        }
        let m_pid = self.mihomo_pid.load(Ordering::Relaxed);
        m_pid != 0 && pid == m_pid
    }

    pub fn resolve_proxy(&self, proxy_id: Uuid, _cfg: &AppConfig) -> Option<ProxyServerConfig> {
        if proxy_id == BUILTIN_MIHOMO_PROXY_ID {
            return self.mihomo_proxy.read().unwrap().clone();
        }
        None
    }

    pub fn direct_block_reason(&self, rule_id: Uuid) -> Option<String> {
        self.mihomo_direct_blocked_rules
            .read()
            .unwrap()
            .get(&rule_id)
            .cloned()
    }

    pub fn exit_guard_effect(&self, rule_id: Uuid) -> RuleExitGuardRuntimeEffect {
        self.exit_guard_states
            .read()
            .unwrap()
            .get(&rule_id)
            .cloned()
            .unwrap_or(RuleExitGuardRuntimeEffect::Allow)
    }

    pub fn exit_guard_block_reason(&self, rule_id: Uuid) -> Option<String> {
        match self.exit_guard_effect(rule_id) {
            RuleExitGuardRuntimeEffect::Block { reason } => Some(reason),
            _ => None,
        }
    }

    pub fn exit_guard_failover_target(&self, rule_id: Uuid) -> Option<String> {
        match self.exit_guard_effect(rule_id) {
            RuleExitGuardRuntimeEffect::Failover { target } if !target.trim().is_empty() => {
                Some(target)
            }
            _ => None,
        }
    }

    /// Returns the active Kill Switch direct-block reason for `rule_id`, taking Exit Guard
    /// failover into account (when Failover is active, checks the failover binding ID instead of
    /// the primary rule ID).
    pub fn effective_direct_block_reason(&self, rule_id: Uuid) -> Option<String> {
        if self.exit_guard_failover_target(rule_id).is_some() {
            self.direct_block_reason(exit_guard_failover_binding_id(rule_id))
        } else {
            self.direct_block_reason(rule_id)
        }
    }

    /// Atomically replaces the active Exit Guard runtime effects map.
    /// Returns the list of rule IDs whose dataplane enforcement effect changed (ignoring
    /// `Block.reason` text churn), and selectively invalidates caches + affected rules' UDP
    /// relays + wakes active TCP relays via `policy_tx` ONLY when enforcement actually changed.
    pub fn set_exit_guard_effects(
        &self,
        next: std::collections::HashMap<Uuid, RuleExitGuardRuntimeEffect>,
    ) -> Vec<Uuid> {
        let enforcement_changed = {
            let mut guard = self.exit_guard_states.write().unwrap();
            let mut diff = Vec::new();
            for (id, prev_eff) in guard.iter() {
                let next_eff = next.get(id).unwrap_or(&RuleExitGuardRuntimeEffect::Allow);
                if !prev_eff.same_enforcement(next_eff) {
                    diff.push(*id);
                }
            }
            for (id, next_eff) in next.iter() {
                if !guard.contains_key(id)
                    && !next_eff.same_enforcement(&RuleExitGuardRuntimeEffect::Allow)
                {
                    diff.push(*id);
                }
            }
            if *guard != next {
                *guard = next;
            }
            diff
        };
        if !enforcement_changed.is_empty() {
            let changed_set: std::collections::HashSet<Uuid> =
                enforcement_changed.iter().copied().collect();
            for &rid in &enforcement_changed {
                self.bump_udp_rule_revoke_epoch(rid);
            }
            self.tcp_bypass.clear();
            self.ipv6_udp_bypass.clear();
            self.dns_inflight.retain(|_, entry| {
                !entry.rule_id.is_some_and(|rid| changed_set.contains(&rid))
            });
            self.udp_policies
                .retain(|_, policy| !changed_set.contains(&policy.rule_id));
            self.udp_relays.retain(|_, lanes| {
                lanes.retain(|_, chan| {
                    if changed_set.contains(&chan.route.rule_id) {
                        chan.cancel();
                        false
                    } else {
                        true
                    }
                });
                !lanes.is_empty()
            });
            // Also cancel any live or already-detached draining UDP relay tasks for affected rules
            for entry in self.active_udp_relay_tasks.iter() {
                if changed_set.contains(&entry.value().0) {
                    let _ = entry.value().1.send(true);
                }
            }
            self.policy_tx.send_modify(|v| *v = v.wrapping_add(1));
        }
        enforcement_changed
    }

    #[allow(clippy::too_many_arguments)]
    pub fn emit_exit_guard_block_event_rate_limited(
        &self,
        pid: u32,
        process_name: String,
        process_path: String,
        root_process_name: Option<String>,
        protocol: &str,
        dst_ip: String,
        dst_port: u16,
        domain_sni: Option<String>,
        rule_name: Option<String>,
        reason: String,
        meta: ConnectionEventMeta,
    ) {
        let key = (pid, format!("__exit_guard__:{protocol}:{dst_ip}:{dst_port}"));
        let now = Instant::now();
        if !self.direct_bypass_log_last.check_and_record_at(
            key,
            now,
            Duration::from_secs(2),
            LOG_DEDUP_TTL,
            LOG_DEDUP_MAX_ENTRIES,
        ) {
            return;
        }
        self.emit_event_with_meta(
            pid,
            process_name,
            process_path,
            root_process_name,
            protocol,
            dst_ip,
            dst_port,
            domain_sni,
            "EXIT_GUARD_BLOCK",
            rule_name,
            Some(reason),
            meta,
        );
    }

    pub fn update_direct_bypass_runtime(
        &self,
        targets: Vec<ParsedLanTarget>,
        gateways: Vec<Ipv4Addr>,
    ) {
        self.update_direct_bypass_runtime_opt(targets, Some(gateways));
    }

    pub fn update_direct_bypass_runtime_opt(
        &self,
        targets: Vec<ParsedLanTarget>,
        gateways: Option<Vec<Ipv4Addr>>,
    ) {
        *self.compiled_lan_targets.write().unwrap() = targets;
        if let Some(mut gws) = gateways {
            gws.sort_unstable();
            gws.dedup();
            *self.default_gateways.write().unwrap() = Some(gws);
        }
    }

    pub fn update_compiled_lan_targets(&self, targets: Vec<ParsedLanTarget>) {
        *self.compiled_lan_targets.write().unwrap() = targets;
    }

    pub fn update_default_gateways(&self, mut gateways: Vec<Ipv4Addr>) -> bool {
        gateways.sort_unstable();
        gateways.dedup();
        let next = Some(gateways);
        let mut guard = self.default_gateways.write().unwrap();
        if *guard == next {
            return false;
        }
        *guard = next;
        true
    }

    pub fn current_default_gateways(&self) -> Vec<Ipv4Addr> {
        self.default_gateways
            .read()
            .unwrap()
            .clone()
            .unwrap_or_default()
    }

    pub fn current_default_gateways_opt(&self) -> Option<Vec<Ipv4Addr>> {
        self.default_gateways.read().unwrap().clone()
    }

    pub fn prune_direct_bypass_log_last(&self, max_age: Duration) {
        self.direct_bypass_log_last.prune_expired(max_age);
    }

    pub(crate) fn check_direct_bypass(
        &self,
        cfg: &AppConfig,
        bypass_tailscale: bool,
        bypass_lan_direct: bool,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> Option<DirectBypassMatch> {
        if !bypass_tailscale && !bypass_lan_direct {
            return None;
        }
        if matches!(dst_port, 53 | 853) || (dst_ip.is_ipv6() && cfg.block_ipv6_on_proxy) {
            return None;
        }
        if bypass_tailscale {
            match dst_ip {
                IpAddr::V4(v4) if is_tailscale_ipv4(v4) => {
                    return Some(DirectBypassMatch::Tailscale);
                }
                IpAddr::V6(v6) if is_tailscale_ipv6(v6) => {
                    return Some(DirectBypassMatch::Tailscale);
                }
                _ => {}
            }
        }
        if !bypass_lan_direct {
            return None;
        }
        let targets = self.compiled_lan_targets.read().unwrap();
        if targets.is_empty() {
            return None;
        }
        let gateways = self.default_gateways.read().unwrap();
        evaluate_direct_bypass(
            cfg,
            bypass_tailscale,
            bypass_lan_direct,
            dst_ip,
            dst_port,
            &targets,
            gateways.as_deref(),
        )
    }

    pub fn resolve_proxy_for_rule(
        &self,
        proxy_id: Uuid,
        mihomo_target: Option<&str>,
        rule_id: Uuid,
        kill_switch: bool,
        allow_quic: bool,
        _cfg: &AppConfig,
    ) -> Option<ProxyServerConfig> {
        if proxy_id == BUILTIN_MIHOMO_PROXY_ID {
            let mut proxy = self.mihomo_proxy.read().unwrap().clone()?;
            if rule_id == SYSTEM_UPDATER_RULE_ID {
                proxy.port = (*self.mihomo_system_updater_port.read().unwrap())?;
                return Some(proxy);
            }
            let failover_target = match self.exit_guard_effect(rule_id) {
                RuleExitGuardRuntimeEffect::Block { .. } => return None,
                RuleExitGuardRuntimeEffect::Failover { target } => {
                    let trimmed = target.trim().to_string();
                    if trimmed.is_empty() {
                        return None;
                    }
                    Some(trimmed)
                }
                RuleExitGuardRuntimeEffect::Allow => None,
            };
            let explicit_target = failover_target
                .as_deref()
                .or_else(|| mihomo_target.filter(|s| !s.trim().is_empty()));
            if kill_switch {
                if let Some(target) = explicit_target {
                    if failover_target.is_some()
                        && self
                            .direct_block_reason(exit_guard_failover_binding_id(rule_id))
                            .is_some()
                    {
                        return None;
                    }
                    proxy.port = *self.mihomo_ks_target_ports.read().unwrap().get(target)?;
                    return Some(proxy);
                }
                if allow_quic {
                    proxy.port = (*self.mihomo_ks_quic_rules_port.read().unwrap())?;
                    return Some(proxy);
                }
                proxy.port = (*self.mihomo_ks_rules_port.read().unwrap())?;
                return Some(proxy);
            }
            if let Some(target) = explicit_target {
                if let Some(&port) = self.mihomo_target_ports.read().unwrap().get(target) {
                    proxy.port = port;
                } else if failover_target.is_some()
                    || parse_custom_proxy_mihomo_name(target).is_some()
                    || parse_cross_profile_node_mihomo_name(target).is_some()
                {
                    return None;
                }
            } else if allow_quic {
                if let Some(port) = *self.mihomo_quic_rules_port.read().unwrap() {
                    proxy.port = port;
                }
            }
            return Some(proxy);
        }
        None
    }

    pub(crate) fn resolve_proxy_for_default_policy(
        &self,
        mihomo_target: Option<&str>,
        allow_quic: bool,
    ) -> DefaultProxyResolution {
        let is_healthy = self
            .health
            .read()
            .unwrap()
            .get(&BUILTIN_MIHOMO_PROXY_ID)
            .map(|h| h.healthy)
            .unwrap_or(false);
        if !is_healthy {
            return DefaultProxyResolution::FailOpenDirect {
                reason: "Built-in Mihomo core unhealthy; fail-open direct".to_string(),
            };
        }
        let Some(mut base_proxy) = self.mihomo_proxy.read().unwrap().clone() else {
            return DefaultProxyResolution::FailOpenDirect {
                reason: "Built-in Mihomo default listener unavailable; fail-open direct"
                    .to_string(),
            };
        };
        if base_proxy.port == 0 {
            return DefaultProxyResolution::FailOpenDirect {
                reason: "Built-in Mihomo default listener port unready; fail-open direct"
                    .to_string(),
            };
        }

        if let Some(target) = mihomo_target.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(&port) = self.mihomo_target_ports.read().unwrap().get(target) {
                if port > 0 {
                    base_proxy.port = port;
                    return DefaultProxyResolution::Ready {
                        proxy: base_proxy,
                        target_fallback_warning: None,
                    };
                }
            }
            // Tier 2: explicit mihomo_target listener is missing/stale while core & default
            // routing listener are healthy -> fall back to builtin default auto-routing listener.
            return DefaultProxyResolution::Ready {
                proxy: base_proxy,
                target_fallback_warning: Some(format!(
                    "Default policy target '{target}' listener missing; falling back to built-in Mihomo auto routing"
                )),
            };
        }

        if allow_quic {
            if let Some(port) = *self.mihomo_quic_rules_port.read().unwrap() {
                if port > 0 {
                    base_proxy.port = port;
                }
            }
        }
        DefaultProxyResolution::Ready {
            proxy: base_proxy,
            target_fallback_warning: None,
        }
    }

    pub fn system_updater_fingerprint(
        cfg: &AppConfig,
        runtime_route: Option<SystemUpdaterRuntimeRoute>,
    ) -> Option<u64> {
        if !cfg.system_updater.enabled {
            return None;
        }
        let mut hasher = Sha256::new();
        hasher.update([1u8, u8::from(cfg.system_updater.bypass_microsoft_update)]);
        match runtime_route {
            Some(SystemUpdaterRuntimeRoute::ProfileRules(fp)) => {
                hasher.update([1u8]);
                hasher.update(fp.to_le_bytes());
            }
            Some(SystemUpdaterRuntimeRoute::PinnedSubscriptionTarget(fp)) => {
                hasher.update([2u8]);
                hasher.update(fp.to_le_bytes());
            }
            Some(SystemUpdaterRuntimeRoute::PinnedCustomProxy(fp)) => {
                hasher.update([3u8]);
                hasher.update(fp.to_le_bytes());
            }
            None => hasher.update([0u8]),
        }
        match cfg
            .system_updater
            .target_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(t) => {
                hasher.update([1u8]);
                hasher.update((t.len() as u64).to_le_bytes());
                hasher.update(t.as_bytes());
                if let Some(fp) = Self::custom_proxy_fingerprint_for_target(Some(t), cfg) {
                    hasher.update(fp.to_le_bytes());
                }
            }
            None => {
                hasher.update([0u8]);
                if !matches!(
                    runtime_route,
                    Some(
                        SystemUpdaterRuntimeRoute::ProfileRules(_)
                            | SystemUpdaterRuntimeRoute::PinnedSubscriptionTarget(_)
                    )
                ) {
                    let fallback = cfg
                        .system_updater
                        .fallback_proxy_id
                        .or(cfg.default_proxy_id)
                        .and_then(|id| cfg.find_proxy(id))
                        .or_else(|| cfg.proxies.first());
                    if let Some(p) = fallback {
                        let cname = custom_proxy_mihomo_name(p.id);
                        if let Some(fp) = Self::custom_proxy_fingerprint_for_target(Some(&cname), cfg)
                        {
                            hasher.update(fp.to_le_bytes());
                        }
                    }
                }
            }
        }
        let digest = hasher.finalize();
        let mut first8 = [0u8; 8];
        first8.copy_from_slice(&digest[..8]);
        Some(u64::from_le_bytes(first8))
    }

    pub fn resolve_pid_with_system_updater(
        &self,
        pid: u32,
        cfg: &AppConfig,
        tcp_hint: Option<TcpEndpointHint>,
    ) -> Option<ResolvedProcess> {
        if let Some(resolved) = self.process_tree.resolve_pid(pid) {
            return Some(resolved);
        }
        if !cfg.system_updater.enabled {
            return None;
        }
        let updater_ready = self.mihomo_system_updater_port.read().unwrap().is_some();
        if !updater_ready {
            return None;
        }
        let mihomo_healthy = self
            .health
            .read()
            .unwrap()
            .get(&BUILTIN_MIHOMO_PROXY_ID)
            .map(|h| h.healthy)
            .unwrap_or(false);
        if !mihomo_healthy {
            return None;
        }
        let (exe_path, exe_name, kernel_pfn) = match self.process_tree.get_cached_exe_info(pid) {
            Some(info) => info,
            None => {
                let live = query_live_process(pid)?;
                let kernel_pfn = if live.kernel_package_family {
                    live.package_family_name
                } else {
                    None
                };
                (live.exe_path, live.exe_name, kernel_pfn)
            }
        };
        let matched = self.service_resolver.match_system_updater(
            pid,
            &exe_path,
            &exe_name,
            kernel_pfn.as_deref(),
            tcp_hint,
        )?;
        Some(ResolvedProcess {
            pid,
            exe_path: matched.exe_path,
            exe_name: matched.display_name,
            rule: AppRule {
                id: SYSTEM_UPDATER_RULE_ID,
                name: "系统应用更新通道".to_string(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: SYSTEM_UPDATER_LISTENER_NAME.to_string(),
                include_children: false,
                kill_switch: false,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: Some(SYSTEM_UPDATER_LISTENER_NAME.to_string()),
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: Vec::new(),
                exit_guard: None,
                process_filter: None,
            },
            root_process_name: Some(matched.service_label),
            preset_id: None,
            root_pid: None,
            root_process_path: None,
            shim_name: None,
            inheritance_source: LineageInheritanceSource::DirectMatch,
            creation_time: 0,
        })
    }

    pub fn custom_proxy_fingerprint_for_target(
        mihomo_target: Option<&str>,
        cfg: &AppConfig,
    ) -> Option<u64> {
        let target = mihomo_target.map(str::trim).filter(|s| !s.is_empty())?;
        let custom_id = parse_custom_proxy_mihomo_name(target)?;
        let proxy = cfg.find_proxy(custom_id)?;

        let mut hasher = Sha256::new();
        let proto_byte = match proxy.protocol {
            ProxyProtocol::Socks5 => 1u8,
            ProxyProtocol::Http => 2u8,
        };
        hasher.update([proto_byte]);

        let host_norm = proxy.host.trim().to_ascii_lowercase();
        hasher.update((host_norm.len() as u64).to_le_bytes());
        hasher.update(host_norm.as_bytes());

        hasher.update(proxy.port.to_le_bytes());
        hasher.update([u8::from(proxy.udp_enabled), u8::from(proxy.tls)]);

        let norm_sni = if proxy.tls && proxy.protocol == ProxyProtocol::Http {
            proxy
                .tls_server_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
        } else {
            None
        };
        match norm_sni.as_deref() {
            Some(sni) => {
                hasher.update([1u8]);
                hasher.update((sni.len() as u64).to_le_bytes());
                hasher.update(sni.as_bytes());
            }
            None => hasher.update([0u8]),
        }

        match proxy.username.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
            Some(user) => {
                hasher.update([1u8]);
                hasher.update((user.len() as u64).to_le_bytes());
                hasher.update(user.as_bytes());
            }
            None => hasher.update([0u8]),
        }

        match proxy.password.as_deref().filter(|p| !p.is_empty()) {
            Some(pass) => {
                hasher.update([1u8]);
                hasher.update((pass.len() as u64).to_le_bytes());
                hasher.update(pass.as_bytes());
            }
            None => hasher.update([0u8]),
        }

        let digest = hasher.finalize();
        let mut first8 = [0u8; 8];
        first8.copy_from_slice(&digest[..8]);
        Some(u64::from_le_bytes(first8))
    }

    fn snapshot_udp_revoke_epochs(&self, rule_id: Uuid) -> (u64, u64) {
        let global = self.udp_global_revoke_epoch.load(Ordering::SeqCst);
        let rule = self
            .udp_rule_revoke_epochs
            .get(&rule_id)
            .map(|e| e.load(Ordering::SeqCst))
            .unwrap_or(0);
        (global, rule)
    }

    fn bump_udp_rule_revoke_epoch(&self, rule_id: Uuid) {
        self.udp_rule_revoke_epochs
            .entry(rule_id)
            .or_insert_with(|| AtomicU64::new(0))
            .fetch_add(1, Ordering::SeqCst);
    }

    fn register_udp_relay_task(
        self: &Arc<Self>,
        relay_id: u64,
        rule_id: Uuid,
        cancel_tx: tokio::sync::watch::Sender<bool>,
        created_epochs: (u64, u64),
    ) -> Option<UdpRelayTaskRegistrationGuard> {
        self.active_udp_relay_tasks
            .insert(relay_id, (rule_id, cancel_tx.clone()));
        if self.snapshot_udp_revoke_epochs(rule_id) != created_epochs {
            self.active_udp_relay_tasks.remove(&relay_id);
            let _ = cancel_tx.send(true);
            return None;
        }
        Some(UdpRelayTaskRegistrationGuard {
            state: Arc::clone(self),
            relay_id,
        })
    }

    fn cancel_all_udp_relays_atomically(&self) {
        self.udp_global_revoke_epoch.fetch_add(1, Ordering::SeqCst);
        self.udp_relays.retain(|_, lanes| {
            for chan in lanes.values() {
                chan.cancel();
            }
            false
        });
        for entry in self.active_udp_relay_tasks.iter() {
            let _ = entry.value().1.send(true);
        }
    }

    pub fn clear_caches(&self) {
        self.tcp_bypass.clear();
        self.ipv6_udp_bypass.clear();
        self.udp_policies.clear();
        self.cancel_all_udp_relays_atomically();
        self.dns_inflight.clear();
        self.dns_log_last.clear();
        self.dns_ech_cache.clear();
        self.direct_bypass_log_last.clear();
        self.ipv6_log_last.clear();
        self.policy_tx.send_modify(|v| *v = v.wrapping_add(1));
    }

    pub fn reset_attribution_caches(&self) {
        self.socket_pids.clear();
        self.udp_flow_pids.clear();
        self.ipv6_udp_bypass.clear();
        self.udp_policies.clear();
        self.cancel_all_udp_relays_atomically();
    }

    #[allow(clippy::too_many_arguments)]
    pub fn emit_dns_event_rate_limited(
        &self,
        pid: u32,
        process_name: String,
        process_path: String,
        root_process_name: Option<String>,
        protocol: &str,
        dst_ip: String,
        dst_port: u16,
        domain_sni: Option<String>,
        decision: &str,
        rule_name: Option<String>,
        error: Option<String>,
    ) {
        self.emit_dns_event_rate_limited_with_meta(
            pid,
            process_name,
            process_path,
            root_process_name,
            protocol,
            dst_ip,
            dst_port,
            domain_sni,
            decision,
            rule_name,
            error,
            ConnectionEventMeta::default(),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn emit_dns_event_rate_limited_with_meta(
        &self,
        pid: u32,
        process_name: String,
        process_path: String,
        root_process_name: Option<String>,
        protocol: &str,
        dst_ip: String,
        dst_port: u16,
        domain_sni: Option<String>,
        decision: &str,
        rule_name: Option<String>,
        error: Option<String>,
        meta: ConnectionEventMeta,
    ) {
        let log_key_domain = domain_sni
            .clone()
            .unwrap_or_else(|| format!("{decision}:{dst_port}"));
        let key = (pid, log_key_domain);
        let now = Instant::now();
        if !self.dns_log_last.check_and_record_at(
            key,
            now,
            Duration::from_secs(2),
            LOG_DEDUP_TTL,
            LOG_DEDUP_MAX_ENTRIES,
        ) {
            return;
        }
        self.emit_event_with_meta(
            pid,
            process_name,
            process_path,
            root_process_name,
            protocol,
            dst_ip,
            dst_port,
            domain_sni,
            decision,
            rule_name,
            error,
            meta,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn emit_direct_bypass_event_rate_limited(
        &self,
        pid: u32,
        process_name: String,
        process_path: String,
        root_process_name: Option<String>,
        protocol: &str,
        dst_ip: String,
        dst_port: u16,
        rule_name: Option<String>,
        reason: Option<String>,
    ) {
        let key = (pid, format!("{protocol}:{dst_ip}:{dst_port}"));
        let now = Instant::now();
        if !self.direct_bypass_log_last.check_and_record_at(
            key,
            now,
            Duration::from_secs(2),
            LOG_DEDUP_TTL,
            LOG_DEDUP_MAX_ENTRIES,
        ) {
            return;
        }
        self.emit_event(
            pid,
            process_name,
            process_path,
            root_process_name,
            protocol,
            dst_ip,
            dst_port,
            None,
            "DIRECT_BYPASS",
            rule_name,
            reason,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn emit_default_policy_event_rate_limited(
        &self,
        pid: u32,
        process_name: String,
        process_path: String,
        protocol: &str,
        dst_ip: String,
        dst_port: u16,
        decision: &str,
        rule_name: Option<String>,
        error: Option<String>,
    ) {
        let key = (pid, format!("__default_policy__:{decision}"));
        let now = Instant::now();
        if !self.direct_bypass_log_last.check_and_record_at(
            key,
            now,
            Duration::from_secs(2),
            LOG_DEDUP_TTL,
            LOG_DEDUP_MAX_ENTRIES,
        ) {
            return;
        }
        self.emit_event(
            pid,
            process_name,
            process_path,
            None,
            protocol,
            dst_ip,
            dst_port,
            None,
            decision,
            rule_name,
            error,
        );
    }

    pub fn is_proxy_endpoint(
        &self,
        proxy: &ProxyServerConfig,
        dst_ip: Ipv4Addr,
        dst_port: u16,
    ) -> bool {
        if dst_port != proxy.port {
            return false;
        }
        if proxy.host.parse::<Ipv4Addr>().ok() == Some(dst_ip) {
            return true;
        }
        proxy.host.eq_ignore_ascii_case("localhost") && dst_ip.is_loopback()
    }
    #[allow(clippy::too_many_arguments)]
    pub fn emit_event(
        &self,
        pid: u32,
        process_name: String,
        process_path: String,
        root_process_name: Option<String>,
        protocol: &str,
        dst_ip: String,
        dst_port: u16,
        domain_sni: Option<String>,
        decision: &str,
        rule_name: Option<String>,
        error: Option<String>,
    ) -> u64 {
        self.emit_event_with_meta(
            pid,
            process_name,
            process_path,
            root_process_name,
            protocol,
            dst_ip,
            dst_port,
            domain_sni,
            decision,
            rule_name,
            error,
            ConnectionEventMeta::default(),
        )
    }

    pub fn set_active_preset_id(&self, id: Uuid) {
        *self.active_preset_id.write().unwrap() = Some(id);
    }

    pub fn current_active_preset_id(&self) -> Option<Uuid> {
        *self.active_preset_id.read().unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn emit_event_with_meta(
        &self,
        pid: u32,
        process_name: String,
        process_path: String,
        root_process_name: Option<String>,
        protocol: &str,
        dst_ip: String,
        dst_port: u16,
        domain_sni: Option<String>,
        decision: &str,
        rule_name: Option<String>,
        error: Option<String>,
        meta: ConnectionEventMeta,
    ) -> u64 {
        let id = self.next_event_id.fetch_add(1, Ordering::Relaxed) + 1;
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let (
            cached_rule_id,
            cached_preset_id,
            cached_root_pid,
            cached_root_path,
            cached_shim,
            cached_source,
        ) = if pid > 4
            && (meta.rule_id.is_none()
                || meta.root_pid.is_none()
                || meta.root_process_path.is_none()
                || meta.shim_name.is_none()
                || meta.inheritance_source.is_none())
        {
            self.process_tree
                .lookup_cached_lineage_for_event_with_ct(pid, meta.process_creation_time)
        } else {
            (None, None, None, None, None, None)
        };
        let diagnostic_code = meta.diagnostic_code.or_else(|| {
            classify_connection_diagnostic_code_ctx(
                decision,
                error.as_deref(),
                dst_port,
                rule_name.as_deref(),
            )
        });
        // P1-1: Treat (rule_id, preset_id) as an atomic pair.
        let (effective_rule_id, preset_id, allow_cached_lineage) = if meta.rule_id.is_some() {
            let can_borrow = cached_rule_id == meta.rule_id
                && (meta.preset_id.is_none() || cached_preset_id == meta.preset_id);
            (meta.rule_id, meta.preset_id, can_borrow)
        } else if cached_rule_id.is_some() {
            (cached_rule_id, cached_preset_id, true)
        } else {
            (
                None,
                meta.preset_id.or_else(|| self.current_active_preset_id()),
                false,
            )
        };
        let (eff_cached_root_pid, eff_cached_root_path, eff_cached_shim, eff_cached_source) =
            if allow_cached_lineage {
                (
                    cached_root_pid,
                    cached_root_path,
                    cached_shim,
                    cached_source,
                )
            } else {
                (None, None, None, None)
            };
        let inheritance_source = meta.inheritance_source.or(eff_cached_source).or_else(|| {
            if decision.starts_with("DEFAULT_") {
                Some(LineageInheritanceSource::DefaultPolicy)
            } else {
                None
            }
        });
        self.event_sink.emit(ConnectionEvent {
            id,
            timestamp_ms,
            pid,
            process_name,
            process_path,
            root_process_name,
            protocol: protocol.to_string(),
            dst_ip,
            dst_port,
            domain_sni,
            decision: decision.to_string(),
            rule_name,
            error,
            mihomo_outbound: None,
            mihomo_rule: None,
            mihomo_chains: None,
            rule_id: effective_rule_id,
            root_pid: meta.root_pid.or(eff_cached_root_pid),
            root_process_path: meta.root_process_path.or(eff_cached_root_path),
            split_lane_id: meta.split_lane_id,
            split_lane_name: meta.split_lane_name,
            shim_name: meta.shim_name.or(eff_cached_shim),
            inheritance_source,
            diagnostic_code,
            preset_id,
            process_creation_time: (meta.process_creation_time > 0)
                .then_some(meta.process_creation_time),
        });
        id
    }

    pub fn active_udp_connection_counts_by_pid(&self) -> std::collections::HashMap<u32, usize> {
        let mut counts = std::collections::HashMap::new();
        for entry in self.udp_relays.iter() {
            let pid = entry.key().pid;
            if pid > 4 {
                *counts.entry(pid).or_insert(0) += entry.value().len().max(1);
            }
        }
        counts
    }
}

pub struct WinDivertInterceptor {
    relay_port: u16,
    running: Arc<AtomicBool>,
    socket_handle: Arc<WinDivertHandle>,
    flow_handle: Option<Arc<WinDivertHandle>>,
    network_handle: Arc<WinDivertHandle>,
    forward_handle: Option<Arc<WinDivertHandle>>,
    forward_running: Option<Arc<AtomicBool>>,
    forward_thread: Option<JoinHandle<()>>,
    socket_thread: Option<JoinHandle<()>>,
    flow_thread: Option<JoinHandle<()>>,
    network_thread: Option<JoinHandle<()>>,
    relay_task: Option<tokio::task::JoinHandle<()>>,
    dns_task: Option<tokio::task::JoinHandle<()>>,
    api: Arc<WinDivertApi>,
    state: Arc<SharedInterceptorState>,
}

impl WinDivertInterceptor {
    pub async fn start(
        api: Arc<WinDivertApi>,
        state: Arc<SharedInterceptorState>,
    ) -> Result<Self> {
        let listener = match TcpListener::bind(("0.0.0.0", DEFAULT_RELAY_PORT)).await {
            Ok(l) => l,
            Err(_) => TcpListener::bind("0.0.0.0:0").await?,
        };
        let relay_port = listener.local_addr()?.port();
        #[cfg(not(test))]
        {
            if let Ok(exe_path) = std::env::current_exe() {
                match tokio::task::spawn_blocking(move || {
                    crate::firewall::ensure_relay_inbound_rule(&exe_path, relay_port)
                })
                .await
                {
                    Ok(Ok(())) => info!(
                        "Synced Windows Firewall inbound rule for TCP relay port {}",
                        relay_port
                    ),
                    Ok(Err(e)) => warn!(
                        "Failed syncing Windows Firewall inbound rule for TCP relay port {}: {}",
                        relay_port, e
                    ),
                    Err(e) => warn!(
                        "Windows Firewall rule sync task panicked for TCP relay port {}: {}",
                        relay_port, e
                    ),
                }
            }
        }
        let dns_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);

        // WINDIVERT_LAYER_SOCKET requires WINDIVERT_FLAG_RECV_ONLY; we open with SNIFF | RECV_ONLY
        // to track (protocol, local_port) -> PID in real time while NETWORK layer enforces blocking & NAT.
        const TRANSIENT_RETRY_DELAYS_MS: [u64; 3] = [300, 600, 900];
        let socket_handle = {
            let mut retry_idx = 0usize;
            loop {
                match api.open_with_win32_error(
                    SOCKET_LAYER_FILTER,
                    WINDIVERT_LAYER_SOCKET,
                    100,
                    WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
                ) {
                    Ok(handle) => break Arc::new(handle),
                    Err((win32_err, err)) => {
                        if crate::windivert_ffi::is_transient_windivert_open_error(win32_err)
                            && retry_idx < TRANSIENT_RETRY_DELAYS_MS.len()
                        {
                            let delay_ms = TRANSIENT_RETRY_DELAYS_MS[retry_idx];
                            retry_idx += 1;
                            warn!(
                                "Transient WinDivertOpen error (win32={}); retrying driver open ({}/{}) after {}ms",
                                win32_err,
                                retry_idx,
                                TRANSIENT_RETRY_DELAYS_MS.len(),
                                delay_ms
                            );
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                            continue;
                        }
                        return Err(err);
                    }
                }
            }
        };
        let _ = socket_handle.set_param(WINDIVERT_PARAM_QUEUE_LENGTH, 8192);
        let _ = socket_handle.set_param(WINDIVERT_PARAM_QUEUE_TIME, 2000);

        // WINDIVERT_LAYER_FLOW provides exact kernel 5-tuple attribution (including dual-stack
        // IPv4-mapped UDP flows from `[::]:port` sockets) without touching packet forwarding.
        let flow_handle = {
            let mut retry_idx = 0usize;
            loop {
                match api.open_with_win32_error(
                    FLOW_LAYER_FILTER,
                    WINDIVERT_LAYER_FLOW,
                    95,
                    WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
                ) {
                    Ok(handle) => {
                        let _ = handle.set_param(WINDIVERT_PARAM_QUEUE_LENGTH, 8192);
                        let _ = handle.set_param(WINDIVERT_PARAM_QUEUE_TIME, 2000);
                        break Some(Arc::new(handle));
                    }
                    Err((win32_err, err)) => {
                        if crate::windivert_ffi::is_transient_windivert_open_error(win32_err)
                            && retry_idx < TRANSIENT_RETRY_DELAYS_MS.len()
                        {
                            let delay_ms = TRANSIENT_RETRY_DELAYS_MS[retry_idx];
                            retry_idx += 1;
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                            continue;
                        }
                        warn!(
                            "WinDivert FLOW layer failed to open (continuing with SOCKET/IPHelper attribution): {}",
                            err
                        );
                        break None;
                    }
                }
            }
        };

        let network_filter = build_network_layer_filter(relay_port);
        let network_handle = Arc::new(api.open(
            &network_filter,
            WINDIVERT_LAYER_NETWORK,
            90,
            0,
        )?);
        let _ = network_handle.set_param(WINDIVERT_PARAM_QUEUE_LENGTH, 16384);
        let _ = network_handle.set_param(WINDIVERT_PARAM_QUEUE_SIZE, WINDIVERT_QUEUE_SIZE_BYTES);

        let running = Arc::new(AtomicBool::new(true));
        let rt_handle = tokio::runtime::Handle::current();

        state.reset_attribution_caches();
        state
            .flow_layer_active
            .store(flow_handle.is_some(), Ordering::Release);

        let (dns_tx, dns_rx) = mpsc::channel::<PendingDnsUdpQuery>(1024);
        *state.dns_forward_tx.write().unwrap() = Some(dns_tx);

        let d_api = Arc::clone(&api);
        let d_net = Arc::clone(&network_handle);
        let d_state = Arc::clone(&state);
        let d_running = Arc::clone(&running);
        let dns_task = tokio::spawn(async move {
            run_dns_udp_task(dns_sock, dns_rx, d_api, d_net, d_state, d_running).await;
        });

        let relay_state = Arc::clone(&state);
        let relay_running = Arc::clone(&running);
        let relay_task = tokio::spawn(async move {
            run_tcp_relay_acceptor(listener, relay_port, relay_state, relay_running).await;
        });

        let s_handle = Arc::clone(&socket_handle);
        let s_state = Arc::clone(&state);
        let s_running = Arc::clone(&running);
        let socket_thread = std::thread::Builder::new()
            .name("antlane-wd-socket".into())
            .spawn(move || {
                run_socket_loop(s_handle, s_state, s_running);
            })?;

        let flow_thread = if let Some(ref f_handle) = flow_handle {
            let fh = Arc::clone(f_handle);
            let f_state = Arc::clone(&state);
            let f_running = Arc::clone(&running);
            Some(
                std::thread::Builder::new()
                    .name("antlane-wd-flow".into())
                    .spawn(move || {
                        run_flow_loop(fh, f_state, f_running);
                    })?,
            )
        } else {
            None
        };

        let n_api = Arc::clone(&api);
        let n_handle = Arc::clone(&network_handle);
        let n_state = Arc::clone(&state);
        let n_running = Arc::clone(&running);
        let n_rt = rt_handle.clone();
        let network_thread = std::thread::Builder::new()
            .name("antlane-wd-network".into())
            .spawn(move || {
                run_network_loop(
                    n_api,
                    n_handle,
                    relay_port,
                    n_state,
                    n_running,
                    n_rt,
                );
            })?;

        info!(
            "WinDivert multi-layer interceptor started (TCP relay port {})",
            relay_port
        );
        let interceptor = Self {
            relay_port,
            running,
            socket_handle,
            flow_handle,
            network_handle,
            forward_handle: None,
            forward_running: None,
            forward_thread: None,
            socket_thread: Some(socket_thread),
            flow_thread,
            network_thread: Some(network_thread),
            relay_task: Some(relay_task),
            dns_task: Some(dns_task),
            api,
            state,
        };
        Ok(interceptor)
    }

    pub fn sync_wsl_forward_layer(&mut self, should_run: bool) -> Result<()> {
        if should_run {
            let thread_finished = self
                .forward_thread
                .as_ref()
                .map(|t| t.is_finished())
                .unwrap_or(true);
            if is_wsl_forward_worker_alive(
                self.forward_handle.is_some(),
                thread_finished,
                self.state.wsl.forward_active.load(Ordering::Acquire),
            ) {
                return Ok(());
            }
            if self.forward_handle.is_some()
                || self.forward_running.is_some()
                || self.forward_thread.is_some()
            {
                warn!("Reaping stale/dead WSL WinDivert FORWARD worker");
                if let Some(running) = self.forward_running.take() {
                    running.store(false, Ordering::SeqCst);
                }
                if let Some(handle) = self.forward_handle.take() {
                    handle.shutdown_both();
                }
                if let Some(thread) = self.forward_thread.take() {
                    let _ = thread.join();
                }
                self.state.wsl.forward_active.store(false, Ordering::Release);
                self.state.wsl.nat_table.clear();
                self.state.wsl.udp_relays.clear();
            }
            let forward_running = Arc::new(AtomicBool::new(true));
            let rt_handle = tokio::runtime::Handle::current();
            let api = Arc::clone(&self.api);
            let api_for_loop = Arc::clone(&api);
            let forward_handle = Arc::new(api.open(
                FORWARD_LAYER_FILTER,
                WINDIVERT_LAYER_NETWORK_FORWARD,
                85,
                0,
            )?);
            let _ = forward_handle.set_param(WINDIVERT_PARAM_QUEUE_LENGTH, 16384);
            let _ = forward_handle.set_param(WINDIVERT_PARAM_QUEUE_SIZE, WINDIVERT_QUEUE_SIZE_BYTES);
            let fh = Arc::clone(&forward_handle);
            let net = Arc::clone(&self.network_handle);
            let state = Arc::clone(&self.state);
            let running = Arc::clone(&forward_running);
            let relay_port = self.relay_port;
            // Publish the active flag before spawning so a worker that exits
            // immediately cannot be overwritten by a late `true` store.
            self.state.wsl.forward_active.store(true, Ordering::Release);
            let thread = match std::thread::Builder::new()
                .name("antlane-wd-forward".into())
                .spawn(move || {
                    run_forward_loop(
                        fh,
                        net,
                        relay_port,
                        state,
                        running,
                        rt_handle,
                        api_for_loop,
                    );
                }) {
                Ok(thread) => thread,
                Err(e) => {
                    self.state.wsl.forward_active.store(false, Ordering::Release);
                    return Err(e.into());
                }
            };
            self.forward_handle = Some(forward_handle);
            self.forward_running = Some(forward_running);
            self.forward_thread = Some(thread);
            info!("WinDivert FORWARD layer started for WSL 2 NAT interception");
        } else if let Some(handle) = self.forward_handle.take() {
            if let Some(running) = self.forward_running.take() {
                running.store(false, Ordering::SeqCst);
            }
            handle.shutdown_both();
            if let Some(t) = self.forward_thread.take() {
                let _ = t.join();
            }
            self.state.wsl.forward_active.store(false, Ordering::Release);
            self.state.wsl.nat_table.clear();
            self.state.wsl.udp_relays.clear();
            info!("WinDivert FORWARD layer stopped for WSL 2 NAT interception");
        }
        Ok(())
    }

    pub fn relay_port(&self) -> u16 {
        self.relay_port
    }

    pub fn stop(&mut self) {
        self.sync_wsl_forward_layer(false).ok();
        self.running.store(false, Ordering::SeqCst);
        self.state.flow_layer_active.store(false, Ordering::Release);
        *self.state.dns_forward_tx.write().unwrap() = None;
        self.state.dns_inflight.clear();
        self.socket_handle.shutdown_both();
        if let Some(ref flow_handle) = self.flow_handle {
            flow_handle.shutdown_both();
        }
        self.network_handle.shutdown_both();
        if let Some(task) = self.relay_task.take() {
            task.abort();
        }
        if let Some(task) = self.dns_task.take() {
            task.abort();
        }
        if let Some(t) = self.socket_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.flow_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.network_thread.take() {
            let _ = t.join();
        }
        self.state.reset_attribution_caches();
        info!("WinDivert interceptor stopped");
    }
}

impl Drop for WinDivertInterceptor {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn is_valid_dns_udp_reply(buf: &[u8], peer: SocketAddr, expected_dns_port: u16) -> bool {
    buf.len() >= 12
        && (buf[2] & 0x80) != 0
        && peer == SocketAddr::from(([127, 0, 0, 1], expected_dns_port))
}

async fn run_dns_udp_task(
    dns_sock: Arc<UdpSocket>,
    mut dns_rx: mpsc::Receiver<PendingDnsUdpQuery>,
    api: Arc<WinDivertApi>,
    net_handle: Arc<WinDivertHandle>,
    state: Arc<SharedInterceptorState>,
    running: Arc<AtomicBool>,
) {
    let mut recv_buf = vec![0u8; 4096];
    let template_addr = WinDivertAddress::default();
    while running.load(Ordering::Relaxed) {
        tokio::select! {
            biased;
            maybe_req = dns_rx.recv() => {
                let Some(mut req) = maybe_req else {
                    break;
                };
                if req.payload.len() >= 2 {
                    req.payload[0..2].copy_from_slice(&req.proxy_tx_id.to_be_bytes());
                    if let Err(e) = dns_sock.send_to(&req.payload, ("127.0.0.1", req.dns_port)).await {
                        debug!("Failed forwarding UDP DNS query to mihomo 127.0.0.1:{}: {}", req.dns_port, e);
                        state.dns_inflight.remove(&req.proxy_tx_id);
                    }
                } else {
                    state.dns_inflight.remove(&req.proxy_tx_id);
                }
            }
            recv_res = dns_sock.recv_from(&mut recv_buf) => {
                match recv_res {
                    Ok((n, peer)) if n >= 12 && (recv_buf[2] & 0x80) != 0 => {
                        let proxy_tx_id = u16::from_be_bytes([recv_buf[0], recv_buf[1]]);
                        if let Some((_, entry)) = state.dns_inflight.remove_if(&proxy_tx_id, |_, e| {
                            is_valid_dns_udp_reply(&recv_buf[..n], peer, e.expected_dns_port)
                        }) {
                            let mut resp_payload = recv_buf[..n].to_vec();
                            state.dns_ech_cache.record_dns_response(&resp_payload);
                            resp_payload[0..2].copy_from_slice(&entry.orig_tx_id.to_be_bytes());
                            let mut raw = build_ipv4_udp_packet(
                                entry.orig_dns_ip,
                                entry.orig_dns_port,
                                entry.client_ip,
                                entry.client_port,
                                &resp_payload,
                            );
                            let mut inject_addr = template_addr;
                            inject_addr.set_outbound(entry.reply_outbound);
                            inject_addr.set_impostor(true);
                            inject_addr.network_mut().if_idx = entry.if_idx;
                            inject_addr.network_mut().sub_if_idx = entry.sub_if_idx;
                            api.calc_checksums(&mut raw, Some(&mut inject_addr), 0);
                            if net_handle.send(&raw, &inject_addr).is_err() {
                                state
                                    .counters
                                    .network_send_errors
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        debug!("DNS UDP loopback socket recv failed: {}", e);
                        if !running.load(Ordering::Relaxed) {
                            break;
                        }
                    }
                }
            }
        }
    }
}

fn handle_socket_event(state: &SharedInterceptorState, addr: &WinDivertAddress) {
    let sock = addr.socket();
    let event = addr.event();
    let pid = sock.process_id;
    // Record every non-zero PID (including self_pid and mihomo_pid) so NETWORK layer can do O(1) bypass.
    if pid == 0 {
        return;
    }
    if event == WINDIVERT_EVENT_SOCKET_BIND
        || event == WINDIVERT_EVENT_SOCKET_CONNECT
        || event == WINDIVERT_EVENT_SOCKET_ACCEPT
    {
        if sock.local_port != 0 {
            let is_ipv6 = addr.ipv6();
            let local_ip = host_u32x4_to_ip(sock.local_addr, is_ipv6);
            let remote_ip = host_u32x4_to_ip(sock.remote_addr, is_ipv6);
            let v4_eligibility = classify_socket_v4_eligibility(
                is_ipv6,
                sock.protocol,
                event,
                local_ip,
                remote_ip,
                sock.remote_port,
            );
            state.record_socket_pid(
                is_ipv6,
                sock.protocol,
                sock.local_port,
                SocketPidEntry {
                    pid,
                    v4_eligibility,
                },
            );
        }
    } else if event == WINDIVERT_EVENT_SOCKET_CLOSE && sock.local_port != 0 {
        let is_ipv6 = addr.ipv6();
        let local_ip = host_u32x4_to_ip(sock.local_addr, is_ipv6);
        state.remove_socket_pid(is_ipv6, sock.protocol, sock.local_port, local_ip, pid);
        if sock.protocol == 6 {
            let remote_ip = host_u32x4_to_ip(sock.remote_addr, is_ipv6);
            state.remove_tcp_bypass_for_socket(local_ip, sock.local_port, remote_ip, sock.remote_port);
        } else if sock.protocol == 17 {
            state.remove_udp_flows_for_socket(sock.local_port, local_ip, pid);
        }
    }
}

fn run_socket_loop(
    handle: Arc<WinDivertHandle>,
    state: Arc<SharedInterceptorState>,
    running: Arc<AtomicBool>,
) {
    let mut addrs = vec![WinDivertAddress::default(); META_RECV_BATCH_MAX];
    let mut last_insufficient_buf_log: Option<Instant> = None;
    while running.load(Ordering::Relaxed) {
        let count = match handle.recv_addrs_ex(&mut addrs) {
            Ok(n) => n,
            Err(err) => {
                if err == ERROR_INSUFFICIENT_BUFFER && running.load(Ordering::Relaxed) {
                    let now = Instant::now();
                    if last_insufficient_buf_log
                        .map(|prev| now.duration_since(prev) >= Duration::from_secs(30))
                        .unwrap_or(true)
                    {
                        last_insufficient_buf_log = Some(now);
                        warn!(
                            "WinDivert SOCKET recv_ex buffer too small (win32={}); continuing",
                            err
                        );
                    }
                    continue;
                }
                if running.load(Ordering::Relaxed) && err != ERROR_NO_DATA {
                    warn!("WinDivert SOCKET recv_ex exited: win32 error {}", err);
                }
                break;
            }
        };
        state
            .counters
            .socket_recv_batches
            .fetch_add(1, Ordering::Relaxed);
        state
            .counters
            .socket_events_recv
            .fetch_add(count as u64, Ordering::Relaxed);
        for addr in &addrs[..count] {
            handle_socket_event(&state, addr);
        }
    }
}

fn run_flow_loop(
    handle: Arc<WinDivertHandle>,
    state: Arc<SharedInterceptorState>,
    running: Arc<AtomicBool>,
) {
    struct FlowActiveGuard<'a>(&'a SharedInterceptorState);
    impl Drop for FlowActiveGuard<'_> {
        fn drop(&mut self) {
            self.0.flow_layer_active.store(false, Ordering::Release);
        }
    }
    let _guard = FlowActiveGuard(&state);
    let mut addrs = vec![WinDivertAddress::default(); META_RECV_BATCH_MAX];
    let mut last_insufficient_buf_log: Option<Instant> = None;
    while running.load(Ordering::Relaxed) {
        let count = match handle.recv_addrs_ex(&mut addrs) {
            Ok(n) => n,
            Err(err) => {
                if err == ERROR_INSUFFICIENT_BUFFER && running.load(Ordering::Relaxed) {
                    let now = Instant::now();
                    if last_insufficient_buf_log
                        .map(|prev| now.duration_since(prev) >= Duration::from_secs(30))
                        .unwrap_or(true)
                    {
                        last_insufficient_buf_log = Some(now);
                        warn!(
                            "WinDivert FLOW recv_ex buffer too small (win32={}); continuing",
                            err
                        );
                    }
                    continue;
                }
                if running.load(Ordering::Relaxed) && err != ERROR_NO_DATA {
                    warn!("WinDivert FLOW recv_ex exited: win32 error {}", err);
                }
                break;
            }
        };
        state
            .counters
            .flow_recv_batches
            .fetch_add(1, Ordering::Relaxed);
        state
            .counters
            .flow_events_recv
            .fetch_add(count as u64, Ordering::Relaxed);

        for addr in &addrs[..count] {
            let flow = addr.flow();
            if flow.protocol != 17
                || flow.process_id == 0
                || flow.local_port == 0
                || flow.remote_port == 0
            {
                continue;
            }
            let is_ipv6 = addr.ipv6();
            let (IpAddr::V4(local_ip), IpAddr::V4(remote_ip)) = (
                host_u32x4_to_ip(flow.local_addr, is_ipv6),
                host_u32x4_to_ip(flow.remote_addr, is_ipv6),
            ) else {
                continue;
            };
            let event = addr.event();
            if event == WINDIVERT_EVENT_FLOW_ESTABLISHED {
                state.record_ipv4_udp_flow(
                    local_ip,
                    flow.local_port,
                    remote_ip,
                    flow.remote_port,
                    flow.process_id,
                );
            } else if event == WINDIVERT_EVENT_FLOW_DELETED {
                state.remove_ipv4_udp_flow(
                    local_ip,
                    flow.local_port,
                    remote_ip,
                    flow.remote_port,
                    flow.process_id,
                );
            }
        }
    }
}

fn should_bypass_wsl_lan(
    bypass_lan: bool,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    host_ip: Ipv4Addr,
    proxy_dns: bool,
) -> bool {
    bypass_lan
        && is_non_global_ipv4(dst_ip)
        && !is_fake_ip_v4(dst_ip)
        && !(dst_ip == host_ip && dst_port == 53 && proxy_dns)
}

fn is_wsl_forward_worker_alive(
    has_handle: bool,
    thread_finished: bool,
    forward_active: bool,
) -> bool {
    has_handle && !thread_finished && forward_active
}

struct ForwardActiveResetGuard {
    state: Arc<SharedInterceptorState>,
    running: Arc<AtomicBool>,
}

impl Drop for ForwardActiveResetGuard {
    fn drop(&mut self) {
        self.state
            .wsl
            .forward_active
            .store(false, Ordering::Release);
        if self.running.load(Ordering::Acquire) {
            self.state.wsl.nat_table.clear();
            self.state.wsl.udp_relays.clear();
        }
    }
}

#[derive(Clone, Copy)]
enum PacketAction {
    ReinjectInPlace,
    Drop,
    ReplaceWith {
        packet: [u8; 60],
        len: u8,
        addr: WinDivertAddress,
    },
}

#[derive(Clone, Copy)]
enum ForwardPacketAction {
    PassThroughForward,
    InjectNetworkInPlace(WinDivertAddress),
    InjectNetworkSynthesized {
        packet: [u8; 60],
        len: u8,
        addr: WinDivertAddress,
    },
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FlushOutcome {
    /// Actual number of packets injected, or `None` when `WinDivertSendEx` returned an error
    /// and partial injection count is unknown.
    sent_packets: Option<usize>,
    send_errors: u64,
    last_err: Option<u32>,
}

impl Default for FlushOutcome {
    fn default() -> Self {
        Self {
            sent_packets: Some(0),
            send_errors: 0,
            last_err: None,
        }
    }
}

/// Reusable packet batch builder with a zero-copy in-place fast path and lazy spill.
///
/// When every packet in a batch is kept in-place (untouched or rewritten in-place with equal
/// length), `flush_with` passes `&recv_buf[..in_place_bytes]` and `&recv_addrs[..in_place_count]`
/// straight to `WinDivertSendEx` with zero memcpy and zero heap allocation.
struct SendBatch {
    in_place_only: bool,
    in_place_bytes: usize,
    in_place_count: usize,
    spill_buf: Vec<u8>,
    spill_addrs: Vec<WinDivertAddress>,
}

impl SendBatch {
    fn new(byte_cap: usize, pkt_cap: usize) -> Self {
        Self {
            in_place_only: true,
            in_place_bytes: 0,
            in_place_count: 0,
            spill_buf: Vec::with_capacity(byte_cap),
            spill_addrs: Vec::with_capacity(pkt_cap),
        }
    }

    fn new_standalone(byte_cap: usize, pkt_cap: usize) -> Self {
        Self {
            in_place_only: false,
            in_place_bytes: 0,
            in_place_count: 0,
            spill_buf: Vec::with_capacity(byte_cap),
            spill_addrs: Vec::with_capacity(pkt_cap),
        }
    }

    #[inline]
    fn reset(&mut self) {
        self.in_place_only = true;
        self.in_place_bytes = 0;
        self.in_place_count = 0;
        self.spill_buf.clear();
        self.spill_addrs.clear();
    }

    #[inline]
    fn reset_standalone(&mut self) {
        self.in_place_only = false;
        self.in_place_bytes = 0;
        self.in_place_count = 0;
        self.spill_buf.clear();
        self.spill_addrs.clear();
    }

    #[inline]
    fn spill_prefix(&mut self, recv_buf: &[u8], recv_addrs: &[WinDivertAddress]) {
        if self.in_place_only {
            self.spill_buf
                .extend_from_slice(&recv_buf[..self.in_place_bytes]);
            self.spill_addrs
                .extend_from_slice(&recv_addrs[..self.in_place_count]);
            self.in_place_only = false;
        }
    }

    #[inline]
    fn push_in_place(
        &mut self,
        recv_buf: &[u8],
        recv_addrs: &[WinDivertAddress],
        offset: usize,
        len: usize,
        addr_idx: usize,
    ) {
        if self.in_place_only && offset == self.in_place_bytes && addr_idx == self.in_place_count {
            self.in_place_bytes += len;
            self.in_place_count += 1;
        } else {
            self.spill_prefix(recv_buf, recv_addrs);
            self.spill_buf
                .extend_from_slice(&recv_buf[offset..offset + len]);
            self.spill_addrs.push(recv_addrs[addr_idx]);
        }
    }

    #[inline]
    fn drop_current(&mut self, recv_buf: &[u8], recv_addrs: &[WinDivertAddress]) {
        self.spill_prefix(recv_buf, recv_addrs);
    }

    #[inline]
    fn push_replaced(
        &mut self,
        recv_buf: &[u8],
        recv_addrs: &[WinDivertAddress],
        pkt: &[u8],
        addr: WinDivertAddress,
    ) {
        self.spill_prefix(recv_buf, recv_addrs);
        self.spill_buf.extend_from_slice(pkt);
        self.spill_addrs.push(addr);
    }

    #[inline]
    fn push_standalone(&mut self, pkt: &[u8], addr: WinDivertAddress) {
        debug_assert!(!self.in_place_only);
        self.spill_buf.extend_from_slice(pkt);
        self.spill_addrs.push(addr);
    }

    #[inline]
    fn len(&self) -> usize {
        if self.in_place_only {
            self.in_place_count
        } else {
            self.spill_addrs.len()
        }
    }

    #[inline]
    #[cfg(test)]
    fn is_in_place(&self) -> bool {
        self.in_place_only
    }

    /// Flushes the queued packets in a single `WinDivertSendEx` call.
    ///
    /// Does NOT retry packets individually on error: WinDivert 2.2.2 continues injecting the
    /// remaining packets in a batch after a per-packet failure and then returns an error, so
    /// re-sending the batch would duplicate already-injected packets.
    fn flush_with<FB>(
        &self,
        recv_buf: &[u8],
        recv_addrs: &[WinDivertAddress],
        mut send_batch: FB,
    ) -> FlushOutcome
    where
        FB: FnMut(&[u8], &[WinDivertAddress]) -> std::result::Result<usize, u32>,
    {
        if self.len() == 0 {
            return FlushOutcome::default();
        }
        let (data, addrs): (&[u8], &[WinDivertAddress]) = if self.in_place_only {
            (
                &recv_buf[..self.in_place_bytes],
                &recv_addrs[..self.in_place_count],
            )
        } else {
            (&self.spill_buf, &self.spill_addrs)
        };
        match send_batch(data, addrs) {
            Ok(_) => FlushOutcome {
                sent_packets: Some(addrs.len()),
                send_errors: 0,
                last_err: None,
            },
            Err(err) => FlushOutcome {
                sent_packets: None,
                send_errors: 1,
                last_err: Some(err),
            },
        }
    }
}

fn log_send_error_rate_limited(
    label: &str,
    err: u32,
    last_err_log: &mut Option<Instant>,
) {
    let now = Instant::now();
    let should_log = last_err_log
        .map(|prev| now.duration_since(prev) >= Duration::from_secs(30))
        .unwrap_or(true);
    if should_log {
        *last_err_log = Some(now);
        warn!("WinDivert {} send failed: win32 error {}", label, err);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_forward_packet(
    pkt: &mut [u8],
    addr: &WinDivertAddress,
    relay_port: u16,
    state: &Arc<SharedInterceptorState>,
    api: &Arc<WinDivertApi>,
    network_handle: &Arc<WinDivertHandle>,
    rt: &tokio::runtime::Handle,
    last_impostor_drop_log: &mut Option<Instant>,
) -> ForwardPacketAction {
    if should_drop_impostor_packet(pkt, addr) {
        state
            .counters
            .impostor_loop_drops
            .fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let should_log = last_impostor_drop_log
            .map(|prev| now.duration_since(prev) >= Duration::from_secs(30))
            .unwrap_or(true);
        if should_log {
            *last_impostor_drop_log = Some(now);
            warn!(
                "Dropped looping WinDivert FORWARD impostor packet (len={}, outbound={})",
                pkt.len(),
                addr.outbound()
            );
        }
        return ForwardPacketAction::Drop;
    }
    let (engine_enabled, wsl_enabled, bypass_lan, proxy_dns, block_ipv6) = {
        let cfg = state.config.read().unwrap();
        (
            cfg.engine_enabled,
            cfg.wsl_proxy.enabled,
            cfg.wsl_proxy.bypass_lan,
            cfg.wsl_proxy.proxy_dns,
            cfg.block_ipv6_on_proxy,
        )
    };
    if !engine_enabled || !wsl_enabled || pkt.len() < 20 {
        return ForwardPacketAction::PassThroughForward;
    }

    let version = pkt[0] >> 4;
    if version == 6 {
        // Drop global IPv6 from WSL when IPv6 blocking is enabled; keep link-local/ULA.
        if block_ipv6 && pkt.len() >= 40 {
            let src = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).unwrap_or([0u8; 16]));
            let is_wsl_source = state
                .wsl
                .adapters
                .read()
                .unwrap()
                .iter()
                .any(|a| a.contains_client_ipv6(src));
            if is_wsl_source {
                let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).unwrap_or([0u8; 16]));
                if !is_non_global_ipv6(dst) {
                    return ForwardPacketAction::Drop;
                }
            }
        }
        return ForwardPacketAction::PassThroughForward;
    }
    if version != 4 {
        return ForwardPacketAction::PassThroughForward;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return ForwardPacketAction::PassThroughForward;
    }
    let proto = pkt[9];
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    let Some(adapter) = state.wsl.find_adapter_for_client(src_ip) else {
        return ForwardPacketAction::PassThroughForward;
    };

    if proto == 6 && pkt.len() >= ihl + 20 {
        let tcp_flags = pkt[ihl + 13];
        let is_syn = (tcp_flags & 0x02) != 0 && (tcp_flags & 0x10) == 0;
        let key = WslForwardNatKey {
            wsl_ip: src_ip,
            wsl_port: src_port,
            orig_dst_ip: dst_ip,
            orig_dst_port: dst_port,
        };
        if is_syn {
            state.wsl.nat_table.remove_if_closing(&key);
        }
    }

    if should_bypass_wsl_lan(bypass_lan, dst_ip, dst_port, adapter.host_ip, proxy_dns) {
        return ForwardPacketAction::PassThroughForward;
    }

    if proto == 6 {
        if pkt.len() < ihl + 20 {
            return ForwardPacketAction::PassThroughForward;
        }
        let tcp_flags = pkt[ihl + 13];
        let is_syn = (tcp_flags & 0x02) != 0 && (tcp_flags & 0x10) == 0;
        let key = WslForwardNatKey {
            wsl_ip: src_ip,
            wsl_port: src_port,
            orig_dst_ip: dst_ip,
            orig_dst_port: dst_port,
        };
        let dns_state = state.dns_state.read().unwrap().clone();
        let direct_dns_port = if dst_port == 53
            && proxy_dns
            && dns_state.scope != DnsProxyScope::Off
            && dns_state.mihomo_healthy
        {
            dns_state.dns_port
        } else {
            None
        };
        if dst_port == 53 && proxy_dns && direct_dns_port.is_none() {
            return ForwardPacketAction::PassThroughForward;
        }
        if is_syn {
            let target_ready = direct_dns_port.is_some()
                || (state.wsl.mihomo_port.read().unwrap().is_some()
                    && state
                        .health
                        .read()
                        .unwrap()
                        .get(&BUILTIN_MIHOMO_PROXY_ID)
                        .map(|h| h.healthy)
                        .unwrap_or(false));
            if !target_ready {
                return ForwardPacketAction::PassThroughForward;
            }
            let flow_id = state.next_flow_id.fetch_add(1, Ordering::Relaxed) + 1;
            let Some((_, reused)) = state.wsl.nat_table.allocate_or_reuse_syn(
                key,
                direct_dns_port,
                adapter.host_ip,
                adapter.if_idx,
                0,
                is_fake_ip_v4(dst_ip),
                flow_id,
            ) else {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                warn!(
                    "WSL NAT translated port pool exhausted; resetting new SYN from {}:{} to {}:{}",
                    src_ip, src_port, dst_ip, dst_port
                );
                return match build_wsl_ipv4_tcp_rst_packet(pkt, adapter.if_idx) {
                    Some((packet, len, addr)) => {
                        ForwardPacketAction::InjectNetworkSynthesized { packet, len, addr }
                    }
                    None => ForwardPacketAction::Drop,
                };
            };
            if !reused {
                state
                    .counters
                    .total_connections
                    .fetch_add(1, Ordering::Relaxed);
                state.counters.total_proxied.fetch_add(1, Ordering::Relaxed);
            }
        } else if !state.wsl.nat_table.has_forward(&key) {
            return ForwardPacketAction::PassThroughForward;
        }

        return match rewrite_wsl_forward_ipv4_tcp_to_relay_without_checksum(
            pkt,
            relay_port,
            &state.wsl.nat_table,
        ) {
            WslForwardRewriteOutcome::Matched { .. } => {
                let mut inject = WinDivertAddress::default();
                inject.set_outbound(false);
                inject.set_impostor(true);
                inject.set_ip_checksum(true);
                inject.set_tcp_checksum(true);
                inject.network_mut().if_idx = adapter.if_idx;
                inject.network_mut().sub_if_idx = 0;
                api.calc_checksums(pkt, Some(&mut inject), 0);
                ForwardPacketAction::InjectNetworkInPlace(inject)
            }
            WslForwardRewriteOutcome::Untouched => ForwardPacketAction::PassThroughForward,
        };
    }

    if proto == 17 {
        if pkt.len() < ihl + 8 {
            return ForwardPacketAction::PassThroughForward;
        }
        let payload = &pkt[ihl + 8..];
        if dst_port == 53 && proxy_dns {
            let dns_state = state.dns_state.read().unwrap().clone();
            if dns_state.scope != DnsProxyScope::Off && dns_state.mihomo_healthy {
                if let Some(dns_port) = dns_state.dns_port {
                    if inject_wsl_dns_query(
                        payload,
                        src_ip,
                        src_port,
                        dst_ip,
                        dst_port,
                        adapter.if_idx,
                        dns_port,
                        state,
                    ) {
                        return ForwardPacketAction::Drop;
                    }
                }
            }
            return ForwardPacketAction::PassThroughForward;
        }

        let mihomo_port = *state.wsl.mihomo_port.read().unwrap();
        let healthy = state
            .health
            .read()
            .unwrap()
            .get(&BUILTIN_MIHOMO_PROXY_ID)
            .map(|h| h.healthy)
            .unwrap_or(false);
        let Some(mihomo_port) = mihomo_port.filter(|_| healthy) else {
            return ForwardPacketAction::PassThroughForward;
        };
        let Some(proxy) = state.mihomo_proxy.read().unwrap().clone().map(|mut p| {
            p.host = "127.0.0.1".to_string();
            p.port = mihomo_port;
            p
        }) else {
            return ForwardPacketAction::PassThroughForward;
        };
        let expected_route = *state.wsl.mihomo_route.read().unwrap();
        let key = WslNatKey {
            wsl_ip: src_ip,
            wsl_port: src_port,
        };
        ensure_wsl_udp_relay(
            state,
            key,
            adapter.host_ip,
            adapter.if_idx,
            proxy,
            mihomo_port,
            expected_route,
            Arc::clone(network_handle),
            Arc::clone(api),
            rt,
        );
        if let Some(entry) = state.wsl.udp_relays.get(&key) {
            let _ = entry.tx.try_send((dst_ip, dst_port, payload.to_vec()));
            return ForwardPacketAction::Drop;
        }
        return ForwardPacketAction::PassThroughForward;
    }

    ForwardPacketAction::PassThroughForward
}

fn run_forward_loop(
    forward_handle: Arc<WinDivertHandle>,
    network_handle: Arc<WinDivertHandle>,
    relay_port: u16,
    state: Arc<SharedInterceptorState>,
    running: Arc<AtomicBool>,
    rt: tokio::runtime::Handle,
    api: Arc<WinDivertApi>,
) {
    let _active_guard = ForwardActiveResetGuard {
        state: Arc::clone(&state),
        running: Arc::clone(&running),
    };
    let mut recv_buf = vec![0u8; NETWORK_RECV_BUF_LEN];
    let mut recv_addrs = vec![WinDivertAddress::default(); NETWORK_RECV_BATCH_MAX];
    let mut ranges = Vec::with_capacity(NETWORK_RECV_BATCH_MAX);
    let mut forward_batch = SendBatch::new(NETWORK_RECV_BUF_LEN, NETWORK_RECV_BATCH_MAX);
    let mut network_batch = SendBatch::new_standalone(NETWORK_RECV_BUF_LEN, NETWORK_RECV_BATCH_MAX);
    let mut last_impostor_drop_log: Option<Instant> = None;
    let mut last_insufficient_buf_log: Option<Instant> = None;
    let mut last_framing_warn_log: Option<Instant> = None;
    let mut last_fwd_send_err_log: Option<Instant> = None;
    let mut last_net_send_err_log: Option<Instant> = None;

    while running.load(Ordering::Relaxed) {
        let (recv_len, addr_count) = match forward_handle.recv_ex(&mut recv_buf, &mut recv_addrs) {
            Ok(pair) => pair,
            Err(err) => {
                if err == ERROR_INSUFFICIENT_BUFFER && running.load(Ordering::Relaxed) {
                    let now = Instant::now();
                    if last_insufficient_buf_log
                        .map(|prev| now.duration_since(prev) >= Duration::from_secs(30))
                        .unwrap_or(true)
                    {
                        last_insufficient_buf_log = Some(now);
                        warn!(
                            "WinDivert FORWARD recv_ex buffer too small (win32={}); continuing",
                            err
                        );
                    }
                    continue;
                }
                if running.load(Ordering::Relaxed) && err != ERROR_NO_DATA {
                    warn!("WinDivert FORWARD recv_ex exited: win32 error {}", err);
                }
                break;
            }
        };

        state
            .counters
            .forward_recv_batches
            .fetch_add(1, Ordering::Relaxed);
        state
            .counters
            .forward_packets_recv
            .fetch_add(addr_count as u64, Ordering::Relaxed);

        if !split_windivert_packet_ranges(&recv_buf[..recv_len], addr_count, &mut ranges) {
            let now = Instant::now();
            if last_framing_warn_log
                .map(|prev| now.duration_since(prev) >= Duration::from_secs(30))
                .unwrap_or(true)
            {
                last_framing_warn_log = Some(now);
                warn!(
                    "Malformed WinDivert FORWARD batch framing (recv_len={}, addr_count={}, parsed={})",
                    recv_len,
                    addr_count,
                    ranges.len()
                );
            }
        }

        forward_batch.reset();
        network_batch.reset_standalone();

        for (idx, &(offset, len)) in ranges.iter().enumerate() {
            let action = {
                let pkt = &mut recv_buf[offset..offset + len];
                let addr = &recv_addrs[idx];
                handle_forward_packet(
                    pkt,
                    addr,
                    relay_port,
                    &state,
                    &api,
                    &network_handle,
                    &rt,
                    &mut last_impostor_drop_log,
                )
            };
            match action {
                ForwardPacketAction::PassThroughForward => {
                    forward_batch.push_in_place(&recv_buf, &recv_addrs, offset, len, idx);
                }
                ForwardPacketAction::Drop => {
                    forward_batch.drop_current(&recv_buf, &recv_addrs);
                }
                ForwardPacketAction::InjectNetworkInPlace(inject_addr) => {
                    forward_batch.drop_current(&recv_buf, &recv_addrs);
                    network_batch.push_standalone(&recv_buf[offset..offset + len], inject_addr);
                }
                ForwardPacketAction::InjectNetworkSynthesized { packet, len, addr } => {
                    forward_batch.drop_current(&recv_buf, &recv_addrs);
                    network_batch.push_standalone(&packet[..len as usize], addr);
                }
            }
        }

        if network_batch.len() > 0 {
            let outcome = network_batch.flush_with(&recv_buf, &recv_addrs, |data, addrs| {
                network_handle.send_ex(data, addrs)
            });
            state
                .counters
                .network_send_batches
                .fetch_add(1, Ordering::Relaxed);
            if outcome.send_errors > 0 {
                state
                    .counters
                    .network_send_errors
                    .fetch_add(outcome.send_errors, Ordering::Relaxed);
                if let Some(err) = outcome.last_err {
                    log_send_error_rate_limited("NETWORK (WSL inject)", err, &mut last_net_send_err_log);
                }
            }
        }

        if forward_batch.len() > 0 {
            let outcome = forward_batch.flush_with(&recv_buf, &recv_addrs, |data, addrs| {
                forward_handle.send_ex(data, addrs)
            });
            state
                .counters
                .forward_send_batches
                .fetch_add(1, Ordering::Relaxed);
            if outcome.send_errors > 0 {
                state
                    .counters
                    .network_send_errors
                    .fetch_add(outcome.send_errors, Ordering::Relaxed);
                if let Some(err) = outcome.last_err {
                    log_send_error_rate_limited("FORWARD", err, &mut last_fwd_send_err_log);
                }
            }
        }
    }
}

fn inject_wsl_dns_query(
    payload: &[u8],
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    if_idx: u32,
    dns_port: u16,
    state: &SharedInterceptorState,
) -> bool {
    if payload.len() < 12 || (payload[2] & 0x80) != 0 {
        return false;
    }
    if state.dns_inflight.len() >= 4096 {
        return false;
    }
    let sender = state.dns_forward_tx.read().unwrap().clone();
    let Some(sender) = sender else {
        return false;
    };
    let orig_tx_id = u16::from_be_bytes([payload[0], payload[1]]);
    let entry = DnsInflightEntry {
        orig_tx_id,
        expected_dns_port: dns_port,
        client_ip: src_ip,
        client_port: src_port,
        orig_dns_ip: dst_ip,
        orig_dns_port: dst_port,
        if_idx,
        sub_if_idx: 0,
        reply_outbound: true,
        rule_id: None,
        created_at: Instant::now(),
    };
    let mut allocated = None;
    for _ in 0..64 {
        let candidate = state.next_dns_tx_id.fetch_add(1, Ordering::Relaxed);
        if let Entry::Vacant(v) = state.dns_inflight.entry(candidate) {
            v.insert(entry);
            allocated = Some(candidate);
            break;
        }
    }
    let Some(proxy_tx_id) = allocated else {
        return false;
    };
    if sender
        .try_send(PendingDnsUdpQuery {
            proxy_tx_id,
            dns_port,
            payload: payload.to_vec(),
        })
        .is_err()
    {
        state.dns_inflight.remove(&proxy_tx_id);
        return false;
    }
    true
}

fn ensure_wsl_udp_relay(
    state: &Arc<SharedInterceptorState>,
    key: WslNatKey,
    wsl_host_ip: Ipv4Addr,
    if_idx: u32,
    proxy: ProxyServerConfig,
    expected_port: u16,
    expected_route: Option<SystemUpdaterRuntimeRoute>,
    network_handle: Arc<WinDivertHandle>,
    api: Arc<WinDivertApi>,
    rt: &tokio::runtime::Handle,
) {
    if let Some(mut existing) = state.wsl.udp_relays.get_mut(&key) {
        existing.last_active = Instant::now();
        return;
    }
    let (tx, mut rx) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(128);
    let relay_id = state.next_flow_id.fetch_add(1, Ordering::Relaxed) + 1;
    state.wsl.udp_relays.insert(
        key,
        WslUdpRelayEntry {
            relay_id,
            wsl_host_ip,
            wsl_if_idx: if_idx,
            wsl_sub_if_idx: 0,
            tx,
            last_active: Instant::now(),
        },
    );
    let state_ref = Arc::clone(state);
    rt.spawn(async move {
        let target = state_ref
            .config
            .read()
            .unwrap()
            .wsl_proxy
            .target_override
            .clone();
        let traffic_guard = state_ref.traffic_stats.register_flow(
            FlowProto::Udp,
            None,
            TRAFFIC_WSL_PROXY_KEY.to_string(),
            TRAFFIC_WSL_PROXY_KEY.to_string(),
            TRAFFIC_WSL_PROXY_KEY.to_string(),
            "WSL 2".to_string(),
            String::new(),
            target,
            false,
            None,
        );
        let mut policy_rx = state_ref.policy_tx.subscribe();
        let relay = match Socks5UdpRelay::establish(&proxy, Duration::from_secs(4)).await {
            Ok(r) => r,
            Err(e) => {
                if proxy.id == BUILTIN_MIHOMO_PROXY_ID {
                    state_ref
                        .counters
                        .mihomo_proxy_connect_errors
                        .fetch_add(1, Ordering::Relaxed);
                }
                debug!("WSL SOCKS5 UDP ASSOCIATE failed: {}", e);
                remove_wsl_udp_relay_if_matching(&state_ref, &key, relay_id);
                return;
            }
        };
        if !is_wsl_runtime_authorized(&state_ref, Some(expected_port), expected_route) {
            remove_wsl_udp_relay_if_matching(&state_ref, &key, relay_id);
            return;
        }
        let wait_revoked = async {
            while policy_rx.changed().await.is_ok() {
                if !is_wsl_runtime_authorized(
                    &state_ref,
                    Some(expected_port),
                    expected_route,
                ) {
                    break;
                }
            }
        };
        tokio::pin!(wait_revoked);
        let mut recv_raw_buf = vec![0u8; 65535 + SOCKS5_UDP_HEADER_MAX_LEN];
        let mut send_scratch = Vec::with_capacity(1536);
        let mut inject_pkt_buf = Vec::with_capacity(1536);
        let mut prefer_inbound = false;
        loop {
            match next_wsl_udp_relay_step_fair(
                relay.wait_control_closed(),
                &mut wait_revoked,
                &mut rx,
                tokio::time::timeout(
                    Duration::from_secs(60),
                    relay.recv_from_into_raw(&mut recv_raw_buf),
                ),
                &mut prefer_inbound,
            )
            .await
            {
                WslUdpRelayStep::ControlClosed | WslUdpRelayStep::Revoked => break,
                WslUdpRelayStep::Outbound(maybe) => match maybe {
                    Some((dst_ip, dst_port, data)) => {
                        if relay
                            .send_to_with_buf(
                                &TargetAddr::Ip(IpAddr::V4(dst_ip), dst_port),
                                &data,
                                &mut send_scratch,
                            )
                            .await
                            .is_ok()
                        {
                            traffic_guard.add_up(data.len() as u64);
                        } else {
                            break;
                        }
                    }
                    None => break,
                },
                WslUdpRelayStep::Inbound(res) => match res {
                    Ok(Ok((TargetAddr::Ip(IpAddr::V4(ip), port), payload_range))) => {
                        let payload = &recv_raw_buf[payload_range];
                        if 28 + payload.len() > u16::MAX as usize {
                            continue;
                        }
                        traffic_guard.add_down(payload.len() as u64);
                        let inject = prepare_wsl_udp_reply_into(
                            &mut inject_pkt_buf,
                            &api,
                            ip,
                            port,
                            key.wsl_ip,
                            key.wsl_port,
                            if_idx,
                            payload,
                        );
                        let _ = network_handle.send(&inject_pkt_buf, &inject);
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) | Err(_) => break,
                },
            }
        }
        remove_wsl_udp_relay_if_matching(&state_ref, &key, relay_id);
    });
}

#[allow(clippy::too_many_arguments)]
fn prepare_wsl_udp_reply_into(
    out: &mut Vec<u8>,
    api: &WinDivertApi,
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    if_idx: u32,
    payload: &[u8],
) -> WinDivertAddress {
    build_ipv4_udp_packet_into(out, src_ip, src_port, dst_ip, dst_port, payload);
    let mut inject = WinDivertAddress::default();
    inject.set_outbound(true);
    inject.set_impostor(true);
    inject.network_mut().if_idx = if_idx;
    inject.network_mut().sub_if_idx = 0;
    api.calc_checksums(out, Some(&mut inject), 0);
    inject
}

#[cfg(test)]
fn prepare_wsl_udp_reply(
    api: &WinDivertApi,
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    if_idx: u32,
    payload: &[u8],
) -> (Vec<u8>, WinDivertAddress) {
    let mut raw = Vec::with_capacity(28 + payload.len());
    let inject = prepare_wsl_udp_reply_into(
        &mut raw, api, src_ip, src_port, dst_ip, dst_port, if_idx, payload,
    );
    (raw, inject)
}

#[cfg(test)]
fn wsl_flow_tuple_matches(
    entry: &crate::nat_table::WslNatFlowEntry,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    require_dns: bool,
) -> bool {
    entry.orig_dst_ip == dst_ip
        && entry.orig_dst_port == dst_port
        && (!require_dns || entry.direct_dns_port.is_some())
}

fn remove_wsl_udp_relay_if_matching(
    state: &SharedInterceptorState,
    key: &WslNatKey,
    relay_id: u64,
) {
    state
        .wsl
        .udp_relays
        .remove_if(key, |_, v| v.relay_id == relay_id);
}

fn should_drop_impostor_packet(pkt: &[u8], addr: &WinDivertAddress) -> bool {
    if !addr.impostor() {
        return false;
    }
    if pkt.len() >= 20 && (pkt[0] >> 4) == 4 {
        return pkt[8] <= 1;
    }
    if pkt.len() >= 40 && (pkt[0] >> 4) == 6 {
        return pkt[7] <= 1;
    }
    true
}

fn run_network_loop(
    api: Arc<WinDivertApi>,
    handle: Arc<WinDivertHandle>,
    relay_port: u16,
    state: Arc<SharedInterceptorState>,
    running: Arc<AtomicBool>,
    rt: tokio::runtime::Handle,
) {
    let mut recv_buf = vec![0u8; NETWORK_RECV_BUF_LEN];
    let mut recv_addrs = vec![WinDivertAddress::default(); NETWORK_RECV_BATCH_MAX];
    let mut ranges = Vec::with_capacity(NETWORK_RECV_BATCH_MAX);
    let mut send_batch = SendBatch::new(NETWORK_RECV_BUF_LEN, NETWORK_RECV_BATCH_MAX);
    let mut last_send_err_log: Option<Instant> = None;
    let mut last_impostor_drop_log: Option<Instant> = None;
    let mut last_insufficient_buf_log: Option<Instant> = None;
    let mut last_framing_warn_log: Option<Instant> = None;

    while running.load(Ordering::Relaxed) {
        let (recv_len, addr_count) = match handle.recv_ex(&mut recv_buf, &mut recv_addrs) {
            Ok(pair) => pair,
            Err(err) => {
                if err == ERROR_INSUFFICIENT_BUFFER && running.load(Ordering::Relaxed) {
                    let now = Instant::now();
                    if last_insufficient_buf_log
                        .map(|prev| now.duration_since(prev) >= Duration::from_secs(30))
                        .unwrap_or(true)
                    {
                        last_insufficient_buf_log = Some(now);
                        warn!(
                            "WinDivert NETWORK recv_ex buffer too small (win32={}); continuing",
                            err
                        );
                    }
                    continue;
                }
                if running.load(Ordering::Relaxed) && err != ERROR_NO_DATA {
                    warn!("WinDivert NETWORK recv_ex exited: win32 error {}", err);
                }
                break;
            }
        };

        state
            .counters
            .network_recv_batches
            .fetch_add(1, Ordering::Relaxed);
        state
            .counters
            .network_packets_recv
            .fetch_add(addr_count as u64, Ordering::Relaxed);

        if !split_windivert_packet_ranges(&recv_buf[..recv_len], addr_count, &mut ranges) {
            let now = Instant::now();
            if last_framing_warn_log
                .map(|prev| now.duration_since(prev) >= Duration::from_secs(30))
                .unwrap_or(true)
            {
                last_framing_warn_log = Some(now);
                warn!(
                    "Malformed WinDivert NETWORK batch framing (recv_len={}, addr_count={}, parsed={})",
                    recv_len,
                    addr_count,
                    ranges.len()
                );
            }
        }

        send_batch.reset();

        for (idx, &(offset, len)) in ranges.iter().enumerate() {
            let action = {
                let pkt_slice = &mut recv_buf[offset..offset + len];
                let addr = &mut recv_addrs[idx];
                if should_drop_impostor_packet(pkt_slice, addr) {
                    state
                        .counters
                        .impostor_loop_drops
                        .fetch_add(1, Ordering::Relaxed);
                    let now = Instant::now();
                    let should_log = last_impostor_drop_log
                        .map(|prev| now.duration_since(prev) >= Duration::from_secs(30))
                        .unwrap_or(true);
                    if should_log {
                        last_impostor_drop_log = Some(now);
                        warn!(
                            "Dropped looping WinDivert impostor packet (len={}, outbound={})",
                            pkt_slice.len(),
                            addr.outbound()
                        );
                    }
                    PacketAction::Drop
                } else if pkt_slice.len() >= 20 {
                    let version = pkt_slice[0] >> 4;
                    if version == 4 {
                        let proto = pkt_slice[9];
                        if proto == 6 {
                            handle_ipv4_tcp_packet(
                                pkt_slice,
                                addr,
                                relay_port,
                                &api,
                                &state,
                            )
                        } else if proto == 17 && addr.outbound() {
                            if handle_outbound_ipv4_udp(
                                pkt_slice,
                                addr,
                                &handle,
                                &api,
                                &state,
                                &rt,
                            ) {
                                PacketAction::Drop
                            } else {
                                PacketAction::ReinjectInPlace
                            }
                        } else if proto == 17 && !addr.outbound() {
                            if handle_inbound_wsl_udp(pkt_slice, addr, &state) {
                                PacketAction::Drop
                            } else {
                                PacketAction::ReinjectInPlace
                            }
                        } else {
                            PacketAction::ReinjectInPlace
                        }
                    } else if version == 6 && addr.outbound() {
                        handle_outbound_ipv6_packet(pkt_slice, addr, &state)
                    } else {
                        PacketAction::ReinjectInPlace
                    }
                } else {
                    PacketAction::ReinjectInPlace
                }
            };

            match action {
                PacketAction::ReinjectInPlace => {
                    send_batch.push_in_place(&recv_buf, &recv_addrs, offset, len, idx);
                }
                PacketAction::Drop => {
                    send_batch.drop_current(&recv_buf, &recv_addrs);
                }
                PacketAction::ReplaceWith { packet, len, addr } => {
                    send_batch.push_replaced(&recv_buf, &recv_addrs, &packet[..len as usize], addr);
                }
            }
        }

        if send_batch.len() > 0 {
            let outcome = send_batch.flush_with(&recv_buf, &recv_addrs, |data, addrs| {
                handle.send_ex(data, addrs)
            });
            state
                .counters
                .network_send_batches
                .fetch_add(1, Ordering::Relaxed);
            if outcome.send_errors > 0 {
                state
                    .counters
                    .network_send_errors
                    .fetch_add(outcome.send_errors, Ordering::Relaxed);
                if let Some(err) = outcome.last_err {
                    log_send_error_rate_limited("NETWORK", err, &mut last_send_err_log);
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum DefaultProxyResolution {
    Ready {
        proxy: ProxyServerConfig,
        target_fallback_warning: Option<String>,
    },
    FailOpenDirect {
        reason: String,
    },
}

#[derive(Debug, Clone)]
struct EffectiveDnsPolicy {
    action: Option<RuleAction>,
    kill_switch: bool,
    rule_direct_blocked: bool,
    is_default_policy: bool,
}

fn evaluate_effective_dns_policy(
    state: &SharedInterceptorState,
    cfg: &AppConfig,
    pid: u32,
    resolved_opt: Option<&ResolvedProcess>,
) -> EffectiveDnsPolicy {
    if let Some(r) = resolved_opt {
        let eg_blocked = state.exit_guard_block_reason(r.rule.id).is_some();
        return EffectiveDnsPolicy {
            action: Some(r.rule.action.clone()),
            kill_switch: r.rule.kill_switch || eg_blocked,
            rule_direct_blocked: eg_blocked
                || (r.rule.kill_switch
                    && state.effective_direct_block_reason(r.rule.id).is_some()),
            is_default_policy: false,
        };
    }
    if state.process_tree.is_windows_system_process(pid) {
        return EffectiveDnsPolicy {
            action: None,
            kill_switch: false,
            rule_direct_blocked: false,
            is_default_policy: false,
        };
    }
    match &cfg.default_app_policy {
        DefaultAppPolicy::Direct => EffectiveDnsPolicy {
            action: None,
            kill_switch: false,
            rule_direct_blocked: false,
            is_default_policy: false,
        },
        DefaultAppPolicy::Block => EffectiveDnsPolicy {
            action: Some(RuleAction::Block),
            kill_switch: false,
            rule_direct_blocked: false,
            is_default_policy: true,
        },
        DefaultAppPolicy::Proxy { .. } => EffectiveDnsPolicy {
            action: Some(RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            }),
            kill_switch: false,
            rule_direct_blocked: false,
            is_default_policy: true,
        },
    }
}

#[derive(Debug, Clone)]
pub(crate) enum UnmatchedTcpDecision {
    BypassAllow,
    DefaultBlock,
    DefaultProxyFailOpen {
        reason: String,
    },
    DefaultProxyResetStaleDirect,
    DefaultProxyRelay {
        proxy: ProxyServerConfig,
        mihomo_target: Option<String>,
        target_fallback_warning: Option<String>,
    },
}

fn evaluate_unmatched_ipv4_tcp_decision(
    state: &SharedInterceptorState,
    cfg: &AppConfig,
    pid: u32,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    is_syn: bool,
) -> UnmatchedTcpDecision {
    if state.process_tree.is_windows_system_process(pid) {
        return UnmatchedTcpDecision::BypassAllow;
    }
    if !matches!(dst_port, 53 | 853) && is_non_global_ipv4(dst_ip) {
        return UnmatchedTcpDecision::BypassAllow;
    }
    match &cfg.default_app_policy {
        DefaultAppPolicy::Direct => UnmatchedTcpDecision::BypassAllow,
        DefaultAppPolicy::Block => UnmatchedTcpDecision::DefaultBlock,
        DefaultAppPolicy::Proxy {
            mihomo_target,
            allow_quic,
        } => match state.resolve_proxy_for_default_policy(mihomo_target.as_deref(), *allow_quic) {
            DefaultProxyResolution::FailOpenDirect { reason } => {
                UnmatchedTcpDecision::DefaultProxyFailOpen { reason }
            }
            DefaultProxyResolution::Ready {
                proxy,
                target_fallback_warning,
            } => {
                if state.is_proxy_endpoint(&proxy, dst_ip, dst_port) {
                    UnmatchedTcpDecision::BypassAllow
                } else if !is_syn {
                    UnmatchedTcpDecision::DefaultProxyResetStaleDirect
                } else {
                    UnmatchedTcpDecision::DefaultProxyRelay {
                        proxy,
                        mihomo_target: mihomo_target.clone(),
                        target_fallback_warning,
                    }
                }
            }
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UnmatchedIpv6Decision {
    AllowDirect,
    DefaultBlock,
    ProxyIpv6Block,
}

fn evaluate_unmatched_ipv6_decision(
    state: &SharedInterceptorState,
    cfg: &AppConfig,
    pid: u32,
    dst_ip: Ipv6Addr,
    dst_port: u16,
) -> UnmatchedIpv6Decision {
    if state.process_tree.is_windows_system_process(pid) {
        return UnmatchedIpv6Decision::AllowDirect;
    }
    if !matches!(dst_port, 53 | 853) && is_non_global_ipv6(dst_ip) {
        return UnmatchedIpv6Decision::AllowDirect;
    }
    match &cfg.default_app_policy {
        DefaultAppPolicy::Direct => UnmatchedIpv6Decision::AllowDirect,
        DefaultAppPolicy::Block => UnmatchedIpv6Decision::DefaultBlock,
        DefaultAppPolicy::Proxy { .. } => {
            let healthy = state
                .health
                .read()
                .unwrap()
                .get(&BUILTIN_MIHOMO_PROXY_ID)
                .map(|h| h.healthy)
                .unwrap_or(false);
            if healthy && cfg.block_ipv6_on_proxy {
                UnmatchedIpv6Decision::ProxyIpv6Block
            } else {
                UnmatchedIpv6Decision::AllowDirect
            }
        }
    }
}

/// Returns `true` if the packet was already handled (dropped or reflected+reinjected),
/// or `false` if the caller should pass it through untouched.
fn is_non_global_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_link_local()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64)
}

fn is_non_global_ipv6(ip: Ipv6Addr) -> bool {
    ip.is_loopback()
        || ip.is_multicast()
        || ip.is_unspecified()
        || (ip.segments()[0] & 0xffc0) == 0xfe80
        || (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn disable_closing_nat_forward_on_outbound_syn(
    nat_table: &NatTable,
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    is_syn: bool,
) -> bool {
    if !is_syn {
        return false;
    }
    nat_table.disable_closing_forward_for_dst_port(
        &NatKey {
            client_ip: src_ip,
            client_port: src_port,
            orig_dst_ip: dst_ip,
        },
        dst_port,
    )
}

#[allow(clippy::too_many_arguments)]
fn insert_and_reflect_ipv4_tcp_syn(
    pkt_slice: &mut [u8],
    addr: &mut WinDivertAddress,
    relay_port: u16,
    api: &Arc<WinDivertApi>,
    state: &SharedInterceptorState,
    key: NatKey,
    entry: NatFlowEntry,
) -> PacketAction {
    if !state.nat_table.try_insert_flow(key, entry) {
        state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
        return build_ipv4_tcp_rst_action(pkt_slice, addr);
    }
    state.counters.total_proxied.fetch_add(1, Ordering::Relaxed);
    match rewrite_ipv4_tcp_packet_without_checksum(pkt_slice, true, relay_port, &state.nat_table) {
        PacketRewriteOutcome::ReflectedToRelay => {
            addr.set_outbound(false);
            addr.set_impostor(true);
            addr.set_ip_checksum(true);
            addr.set_tcp_checksum(true);
            let _ = api.calc_checksums(pkt_slice, Some(addr), 0);
            PacketAction::ReinjectInPlace
        }
        _ => PacketAction::ReinjectInPlace,
    }
}

fn handle_ipv4_tcp_packet(
    pkt_slice: &mut [u8],
    addr: &mut WinDivertAddress,
    relay_port: u16,
    api: &Arc<WinDivertApi>,
    state: &SharedInterceptorState,
) -> PacketAction {
    // WSL 2 relay reply reflection: outbound host_ip:relay_port -> wsl_ip:wsl_port.
    if state.wsl.forward_active.load(Ordering::Acquire)
        && addr.outbound()
        && pkt_slice.len() >= 40
        && (pkt_slice[0] >> 4) == 4
        && pkt_slice[9] == 6
    {
        let ihl = ((pkt_slice[0] & 0x0F) as usize) * 4;
        if ihl >= 20 && pkt_slice.len() >= ihl + 20 {
            let src_port = u16::from_be_bytes([pkt_slice[ihl], pkt_slice[ihl + 1]]);
            if src_port == relay_port {
                if let WslReplyRewriteOutcome::ReflectedToWsl { if_idx, sub_if_idx } =
                    rewrite_wsl_relay_reply_ipv4_tcp_without_checksum(
                        pkt_slice,
                        relay_port,
                        &state.wsl.nat_table,
                    )
                {
                    addr.set_outbound(true);
                    addr.set_impostor(true);
                    addr.set_ip_checksum(true);
                    addr.set_tcp_checksum(true);
                    addr.network_mut().if_idx = if_idx;
                    addr.network_mut().sub_if_idx = sub_if_idx;
                    let _ = api.calc_checksums(pkt_slice, Some(addr), 0);
                    return PacketAction::ReinjectInPlace;
                }
            }
        }
    }

    // WSL 2 default gateway DNS (TCP/53) interception. WSL points at the host
    // gateway IP; rewrite to the local relay and inject as inbound.
    if !addr.outbound()
        && pkt_slice.len() >= 40
        && (pkt_slice[0] >> 4) == 4
        && pkt_slice[9] == 6
    {
        if let Some(action) =
            try_handle_wsl_inbound_tcp_dns(pkt_slice, addr, relay_port, api, state)
        {
            return action;
        }
    }

    match rewrite_ipv4_tcp_packet_without_checksum(
        pkt_slice,
        addr.outbound(),
        relay_port,
        &state.nat_table,
    ) {
        PacketRewriteOutcome::DropInboundToRelay => return PacketAction::Drop,
        PacketRewriteOutcome::ReflectedToRelay => {
            addr.set_outbound(false);
            addr.set_impostor(true);
            addr.set_ip_checksum(true);
            addr.set_tcp_checksum(true);
            let _ = api.calc_checksums(pkt_slice, Some(addr), 0);
            return PacketAction::ReinjectInPlace;
        }
        PacketRewriteOutcome::ReflectedToClient { if_idx, sub_if_idx } => {
            addr.set_outbound(false);
            addr.set_impostor(true);
            addr.set_ip_checksum(true);
            addr.set_tcp_checksum(true);
            addr.network_mut().if_idx = if_idx;
            addr.network_mut().sub_if_idx = sub_if_idx;
            let _ = api.calc_checksums(pkt_slice, Some(addr), 0);
            return PacketAction::ReinjectInPlace;
        }
        PacketRewriteOutcome::Untouched => {}
    }

    if !addr.outbound() {
        return PacketAction::ReinjectInPlace;
    }

    let ihl = ((pkt_slice[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt_slice.len() < ihl + 20 {
        return PacketAction::ReinjectInPlace;
    }

    let src_ip = Ipv4Addr::new(pkt_slice[12], pkt_slice[13], pkt_slice[14], pkt_slice[15]);
    let dst_ip = Ipv4Addr::new(pkt_slice[16], pkt_slice[17], pkt_slice[18], pkt_slice[19]);
    let src_port = u16::from_be_bytes([pkt_slice[ihl], pkt_slice[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt_slice[ihl + 2], pkt_slice[ihl + 3]]);

    if src_port == relay_port {
        state
            .counters
            .orphaned_relay_drops
            .fetch_add(1, Ordering::Relaxed);
        return PacketAction::Drop;
    }

    if dst_ip.is_loopback() || dst_ip.is_unspecified() {
        return PacketAction::ReinjectInPlace;
    }

    let tcp_flags = pkt_slice[ihl + 13];
    let has_syn_flag = (tcp_flags & 0x02) != 0;
    let is_syn = has_syn_flag && (tcp_flags & 0x10) == 0;

    // If an old proxied flow on this exact 4-tuple is in its delayed-cleanup closing window,
    // immediately disable forward (and stale reverse) NAT rewriting on the new SYN while
    // retaining the `NatKey` reservation until the closing grace window expires, so direct/blocked
    // ACKs cannot be hijacked AND colliding ports (e.g. :8443) cannot overwrite the closing slot.
    disable_closing_nat_forward_on_outbound_syn(
        &state.nat_table,
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        is_syn,
    );

    let bypass_key = (IpAddr::V4(src_ip), src_port, IpAddr::V4(dst_ip), dst_port);
    if state.check_or_clear_tcp_bypass(bypass_key, has_syn_flag) {
        return PacketAction::ReinjectInPlace;
    }

    let cfg = state.config.read().unwrap();
    if !cfg.engine_enabled {
        return PacketAction::ReinjectInPlace;
    }

    let pid = match state.resolve_ipv4_tcp_pid(src_ip, src_port, dst_ip, dst_port, is_syn) {
        TcpPidResolution::Resolved(pid) => pid,
        other => {
            let action = handle_unresolved_ipv4_tcp_resolution_action(
                state,
                &cfg,
                dst_ip,
                dst_port,
                is_syn,
                other,
            );
            if action != UnresolvedTcpAction::PassThrough {
                if action != UnresolvedTcpAction::DropStrictNotFound {
                    return build_ipv4_tcp_rst_action(pkt_slice, addr);
                }
                return PacketAction::Drop;
            }
            return PacketAction::ReinjectInPlace;
        }
    };

    if state.is_ignored_pid(pid) {
        if !is_syn {
            state.insert_tcp_bypass(bypass_key);
        }
        return PacketAction::ReinjectInPlace;
    }

    let dns_state = state.dns_state.read().unwrap();
    let fake_ip_hit = is_fake_ip_v4(dst_ip)
        && dns_state.scope != DnsProxyScope::Off
        && dns_state.enhanced_mode == DnsEnhancedMode::FakeIp
        && dns_state.mihomo_healthy;

    let resolved_opt = state.resolve_pid_with_system_updater(
        pid,
        &cfg,
        Some(TcpEndpointHint {
            src_ip: IpAddr::V4(src_ip),
            src_port,
            dst_ip: IpAddr::V4(dst_ip),
            dst_port,
        }),
    );

    // Block DoT (TCP/853) when DNS proxy + block_dot_853 are active (with Fail-Closed on unhealthy core)
    if dst_port == 853 {
        let eff_dns =
            evaluate_effective_dns_policy(state, &cfg, pid, resolved_opt.as_ref());
        if let Some(decision) = should_block_dot_853(
            &dns_state,
            eff_dns.action.as_ref(),
            eff_dns.kill_switch,
            eff_dns.rule_direct_blocked,
        ) {
            let (proc_name, proc_path, root_proc, rule_name) = match &resolved_opt {
                Some(r) => (
                    r.exe_name.clone(),
                    r.exe_path.clone(),
                    r.root_process_name.clone(),
                    Some(r.rule.name.clone()),
                ),
                None if eff_dns.is_default_policy => {
                    let id = state.process_tree.get_cached_process_identity(pid);
                    (
                        id.exe_name,
                        id.exe_path,
                        None,
                        Some(DEFAULT_POLICY_RULE_NAME.to_string()),
                    )
                }
                None => (
                    "system".to_string(),
                    String::new(),
                    None,
                    Some("System DNS".to_string()),
                ),
            };
            let reason = if decision == "KILL_SWITCH_DROP" {
                "DoT (TCP/853) blocked by Fail-Closed DNS Kill Switch"
            } else {
                "DoT (TCP/853) blocked to enforce managed DNS proxy"
            };
            state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
            state.emit_dns_event_rate_limited(
                pid,
                proc_name,
                proc_path,
                root_proc,
                "TCP",
                dst_ip.to_string(),
                dst_port,
                None,
                decision,
                rule_name,
                Some(reason.into()),
            );
            return build_ipv4_tcp_rst_action(pkt_slice, addr);
        }
    }

    // Transparent TCP/53 DNS proxy interception (SYN) with Fail-Closed Kill Switch enforcement
    if is_syn && dst_port == 53 {
        let eff_dns =
            evaluate_effective_dns_policy(state, &cfg, pid, resolved_opt.as_ref());
        match decide_ipv4_dns_53(
            &dns_state,
            eff_dns.action.as_ref(),
            eff_dns.kill_switch,
            eff_dns.rule_direct_blocked,
        ) {
            DnsPort53Decision::PassThrough => {}
            DnsPort53Decision::BlockKillSwitch => {
                let (proc_name, proc_path, root_proc, rule_name) = match &resolved_opt {
                    Some(r) => (
                        r.exe_name.clone(),
                        r.exe_path.clone(),
                        r.root_process_name.clone(),
                        Some(r.rule.name.clone()),
                    ),
                    None => (
                        "system".to_string(),
                        String::new(),
                        None,
                        Some("System DNS".to_string()),
                    ),
                };
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                let mut meta = resolved_opt
                    .as_ref()
                    .map(ConnectionEventMeta::from_resolved)
                    .unwrap_or_default();
                meta.diagnostic_code = Some(ConnectionDiagnosticCode::DnsFailClosedDrop);
                state.emit_dns_event_rate_limited_with_meta(
                    pid,
                    proc_name,
                    proc_path,
                    root_proc,
                    "TCP",
                    dst_ip.to_string(),
                    dst_port,
                    None,
                    "KILL_SWITCH_DROP",
                    rule_name,
                    Some("TCP/53 DNS blocked by Fail-Closed DNS Kill Switch".into()),
                    meta,
                );
                return build_ipv4_tcp_rst_action(pkt_slice, addr);
            }
            DnsPort53Decision::Proxy(dns_port) => {
                let (
                    rule_id,
                    rule_name,
                    mihomo_target,
                    rule_match_mode,
                    rule_pattern,
                    proc_name,
                    proc_path,
                    root_proc,
                ) = match &resolved_opt {
                    Some(r) => (
                        r.rule.id,
                        r.rule.name.clone(),
                        r.rule.mihomo_target.clone(),
                        r.rule.match_mode,
                        AppConfig::normalize_pattern(r.rule.match_mode, &r.rule.pattern),
                        r.exe_name.clone(),
                        r.exe_path.clone(),
                        r.root_process_name.clone(),
                    ),
                    None if eff_dns.is_default_policy => {
                        let id = state.process_tree.get_cached_process_identity(pid);
                        (
                            DEFAULT_POLICY_RULE_ID,
                            DEFAULT_POLICY_RULE_NAME.to_string(),
                            None,
                            MatchMode::ProcessName,
                            String::new(),
                            id.exe_name,
                            id.exe_path,
                            None,
                        )
                    }
                    None => (
                        Uuid::nil(),
                        "System DNS".to_string(),
                        None,
                        MatchMode::ProcessName,
                        String::new(),
                        "system".to_string(),
                        String::new(),
                        None,
                    ),
                };
                let flow_id = state.next_flow_id.fetch_add(1, Ordering::Relaxed) + 1;
                let orig_net = *addr.network();
                state.counters.total_connections.fetch_add(1, Ordering::Relaxed);
                return insert_and_reflect_ipv4_tcp_syn(
                    pkt_slice,
                    addr,
                    relay_port,
                    api,
                    state,
                    NatKey {
                        client_ip: src_ip,
                        client_port: src_port,
                        orig_dst_ip: dst_ip,
                    },
                    NatFlowEntry {
                        flow_id,
                        orig_dst_port: dst_port,
                        if_idx: orig_net.if_idx,
                        sub_if_idx: orig_net.sub_if_idx,
                        proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                        rule_id,
                        rule_name,
                        mihomo_target,
                        upstream_fingerprint: None,
                        rule_match_mode,
                        rule_pattern,
                        pid,
                        process_name: proc_name,
                        process_path: proc_path,
                        root_process_name: root_proc,
                        direct_dns_port: Some(dns_port),
                        is_fake_ip_fallback: false,
                        preset_id: match &resolved_opt {
                            Some(r) => r.preset_id,
                            None => state.current_active_preset_id(),
                        },
                        process_creation_time: resolved_opt
                            .as_ref()
                            .map(|r| r.creation_time)
                            .unwrap_or(0),
                        kill_switch: eff_dns.kill_switch,
                        ks_strict_epoch: state.mihomo_ks_strict_epoch.load(Ordering::Acquire),
                        created_at: Instant::now(),
                        lifecycle: Arc::new(FlowLifecycleState::new()),
                    },
                );
            }
        }
    }

    // Fake-IP safety fallback: if an unmatched process (or even a Direct rule hitting a cached Fake-IP)
    // connects to 198.18.0.0/16 while Fake-IP mode is active, route through mihomo instead of blackholing.
    // DefaultAppPolicy::Block must NOT enter Fake-IP fallback; DefaultAppPolicy::Proxy routes via normal default proxy.
    if is_syn && fake_ip_hit {
        let needs_fallback = match resolved_opt.as_ref().map(|r| &r.rule.action) {
            Some(RuleAction::Direct) => true,
            Some(RuleAction::Block) | Some(RuleAction::Proxy { .. }) => false,
            None => {
                state.process_tree.is_windows_system_process(pid)
                    || matches!(cfg.default_app_policy, DefaultAppPolicy::Direct)
            }
        };
        if needs_fallback {
            if let Some(proxy) = state.resolve_proxy(BUILTIN_MIHOMO_PROXY_ID, &cfg) {
                let (
                    proc_name,
                    proc_path,
                    root_proc,
                    rule_id,
                    rule_name,
                    rule_match_mode,
                    rule_pattern,
                ) = match &resolved_opt {
                    Some(r) => (
                        r.exe_name.clone(),
                        r.exe_path.clone(),
                        r.root_process_name.clone(),
                        r.rule.id,
                        format!("{} (Fake-IP)", r.rule.name),
                        r.rule.match_mode,
                        AppConfig::normalize_pattern(r.rule.match_mode, &r.rule.pattern),
                    ),
                    None => (
                        "system".to_string(),
                        String::new(),
                        None,
                        Uuid::nil(),
                        "System Fake-IP".to_string(),
                        MatchMode::ProcessName,
                        String::new(),
                    ),
                };
                let flow_id = state.next_flow_id.fetch_add(1, Ordering::Relaxed) + 1;
                let orig_net = *addr.network();
                state.counters.total_connections.fetch_add(1, Ordering::Relaxed);
                return insert_and_reflect_ipv4_tcp_syn(
                    pkt_slice,
                    addr,
                    relay_port,
                    api,
                    state,
                    NatKey {
                        client_ip: src_ip,
                        client_port: src_port,
                        orig_dst_ip: dst_ip,
                    },
                    NatFlowEntry {
                        flow_id,
                        orig_dst_port: dst_port,
                        if_idx: orig_net.if_idx,
                        sub_if_idx: orig_net.sub_if_idx,
                        proxy_id: proxy.id,
                        rule_id,
                        rule_name,
                        mihomo_target: None,
                        upstream_fingerprint: None,
                        rule_match_mode,
                        rule_pattern,
                        pid,
                        process_name: proc_name,
                        process_path: proc_path,
                        root_process_name: root_proc,
                        direct_dns_port: None,
                        is_fake_ip_fallback: true,
                        preset_id: match &resolved_opt {
                            Some(r) => r.preset_id,
                            None => state.current_active_preset_id(),
                        },
                        process_creation_time: resolved_opt
                            .as_ref()
                            .map(|r| r.creation_time)
                            .unwrap_or(0),
                        kill_switch: false,
                        ks_strict_epoch: 0,
                        created_at: Instant::now(),
                        lifecycle: Arc::new(FlowLifecycleState::new()),
                    },
                );
            }
        }
    }

    let Some(resolved) = resolved_opt else {
        match evaluate_unmatched_ipv4_tcp_decision(state, &cfg, pid, dst_ip, dst_port, is_syn) {
            UnmatchedTcpDecision::BypassAllow => {
                if !is_syn {
                    state.insert_tcp_bypass_for_pid(pid, bypass_key);
                }
                return PacketAction::ReinjectInPlace;
            }
            UnmatchedTcpDecision::DefaultBlock => {
                let id = state.process_tree.get_cached_process_identity(pid);
                if is_syn {
                    state
                        .counters
                        .total_connections
                        .fetch_add(1, Ordering::Relaxed);
                }
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                state.emit_default_policy_event_rate_limited(
                    pid,
                    id.exe_name,
                    id.exe_path,
                    "TCP",
                    dst_ip.to_string(),
                    dst_port,
                    "DEFAULT_BLOCK",
                    Some(DEFAULT_POLICY_RULE_NAME.to_string()),
                    Some("Blocked by default application policy".into()),
                );
                return build_ipv4_tcp_rst_action(pkt_slice, addr);
            }
            UnmatchedTcpDecision::DefaultProxyFailOpen { reason } => {
                let id = state.process_tree.get_cached_process_identity(pid);
                if is_syn {
                    state
                        .counters
                        .total_connections
                        .fetch_add(1, Ordering::Relaxed);
                }
                state.insert_tcp_bypass_for_pid(pid, bypass_key);
                state.emit_default_policy_event_rate_limited(
                    pid,
                    id.exe_name,
                    id.exe_path,
                    "TCP",
                    dst_ip.to_string(),
                    dst_port,
                    "DEFAULT_PROXY_FALLBACK",
                    Some(DEFAULT_POLICY_RULE_NAME.to_string()),
                    Some(reason),
                );
                return PacketAction::ReinjectInPlace;
            }
            UnmatchedTcpDecision::DefaultProxyResetStaleDirect => {
                let id = state.process_tree.get_cached_process_identity(pid);
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                state.emit_default_policy_event_rate_limited(
                    pid,
                    id.exe_name,
                    id.exe_path,
                    "TCP",
                    dst_ip.to_string(),
                    dst_port,
                    "RESET_STALE_DIRECT",
                    Some(DEFAULT_POLICY_RULE_NAME.to_string()),
                    Some("Reset pre-existing direct connection to enforce default proxy policy".into()),
                );
                return build_ipv4_tcp_rst_action(pkt_slice, addr);
            }
            UnmatchedTcpDecision::DefaultProxyRelay {
                proxy,
                mihomo_target,
                target_fallback_warning,
            } => {
                let id = state.process_tree.get_cached_process_identity(pid);
                state
                    .counters
                    .total_connections
                    .fetch_add(1, Ordering::Relaxed);
                if let Some(warn_msg) = target_fallback_warning {
                    state.emit_default_policy_event_rate_limited(
                        pid,
                        id.exe_name.clone(),
                        id.exe_path.clone(),
                        "TCP",
                        dst_ip.to_string(),
                        dst_port,
                        "DEFAULT_PROXY_FALLBACK",
                        Some(DEFAULT_POLICY_RULE_NAME.to_string()),
                        Some(warn_msg),
                    );
                }
                let upstream_fingerprint =
                    SharedInterceptorState::custom_proxy_fingerprint_for_target(
                        mihomo_target.as_deref(),
                        &cfg,
                    );
                let flow_id = state.next_flow_id.fetch_add(1, Ordering::Relaxed) + 1;
                let orig_net = *addr.network();
                return insert_and_reflect_ipv4_tcp_syn(
                    pkt_slice,
                    addr,
                    relay_port,
                    api,
                    state,
                    NatKey {
                        client_ip: src_ip,
                        client_port: src_port,
                        orig_dst_ip: dst_ip,
                    },
                    NatFlowEntry {
                        flow_id,
                        orig_dst_port: dst_port,
                        if_idx: orig_net.if_idx,
                        sub_if_idx: orig_net.sub_if_idx,
                        proxy_id: proxy.id,
                        rule_id: DEFAULT_POLICY_RULE_ID,
                        rule_name: DEFAULT_POLICY_RULE_NAME.to_string(),
                        mihomo_target,
                        upstream_fingerprint,
                        rule_match_mode: MatchMode::ProcessName,
                        rule_pattern: String::new(),
                        pid,
                        process_name: id.exe_name,
                        process_path: id.exe_path,
                        root_process_name: None,
                        direct_dns_port: None,
                        is_fake_ip_fallback: false,
                        preset_id: state.current_active_preset_id(),
                        process_creation_time: 0,
                        kill_switch: false,
                        ks_strict_epoch: 0,
                        created_at: Instant::now(),
                        lifecycle: Arc::new(FlowLifecycleState::new()),
                    },
                );
            }
        }
    };

    // For pre-existing established connections (non-SYN) belonging to Proxy/Block rules,
    // send RST to the local socket and drop the packet so it cannot bypass via old flows.
    if !is_syn {
        if resolved.rule.id == SYSTEM_UPDATER_RULE_ID {
            state.insert_tcp_bypass_for_pid(pid, bypass_key);
            return PacketAction::ReinjectInPlace;
        }
        match resolved.rule.action {
            RuleAction::Direct => {
                state.insert_tcp_bypass_for_pid(pid, bypass_key);
                return PacketAction::ReinjectInPlace;
            }
            RuleAction::Block | RuleAction::Proxy { .. } => {
                if let RuleAction::Proxy { proxy_id } = resolved.rule.action {
                    if let Some(eg_reason) = state.exit_guard_block_reason(resolved.rule.id) {
                        state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                        let mut eg_meta = ConnectionEventMeta::from_resolved(&resolved);
                        eg_meta.diagnostic_code = Some(ConnectionDiagnosticCode::ExitGuardTripped);
                        state.emit_exit_guard_block_event_rate_limited(
                            pid,
                            resolved.exe_name,
                            resolved.exe_path,
                            resolved.root_process_name,
                            "TCP",
                            dst_ip.to_string(),
                            dst_port,
                            None,
                            Some(resolved.rule.name),
                            eg_reason,
                            eg_meta,
                        );
                        return build_ipv4_tcp_rst_action(pkt_slice, addr);
                    }
                    let rule_direct_blocked = resolved.rule.kill_switch
                        && state.effective_direct_block_reason(resolved.rule.id).is_some();
                    if state
                        .check_direct_bypass(
                            &cfg,
                            resolved.rule.bypass_tailscale,
                            resolved.rule.bypass_lan_direct,
                            IpAddr::V4(dst_ip),
                            dst_port,
                        )
                        .is_some()
                    {
                        let is_healthy = state
                            .health
                            .read()
                            .unwrap()
                            .get(&proxy_id)
                            .map(|h| h.healthy)
                            .unwrap_or(false);
                        if direct_bypass_permitted_in_state(
                            &cfg,
                            resolved.rule.kill_switch,
                            is_healthy,
                            rule_direct_blocked,
                        ) {
                            state.insert_tcp_bypass_for_pid(pid, bypass_key);
                            return PacketAction::ReinjectInPlace;
                        }
                    }
                    if !rule_direct_blocked {
                        if let Some(proxy) = state.resolve_proxy_for_rule(
                            proxy_id,
                            resolved.rule.mihomo_target.as_deref(),
                            resolved.rule.id,
                            resolved.rule.kill_switch,
                            resolved.rule.allow_quic,
                            &cfg,
                        ) {
                            if state.is_proxy_endpoint(&proxy, dst_ip, dst_port) {
                                state.insert_tcp_bypass_for_pid(pid, bypass_key);
                                return PacketAction::ReinjectInPlace;
                            }
                        }
                    }
                }
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                state.emit_event_with_meta(
                    pid,
                    resolved.exe_name.clone(),
                    resolved.exe_path.clone(),
                    resolved.root_process_name.clone(),
                    "TCP",
                    dst_ip.to_string(),
                    dst_port,
                    None,
                    "RESET_STALE_DIRECT",
                    Some(resolved.rule.name.clone()),
                    Some("Reset pre-existing direct connection to enforce rule".into()),
                    ConnectionEventMeta::from_resolved(&resolved),
                );
                return build_ipv4_tcp_rst_action(pkt_slice, addr);
            }
        }
    }

    state.counters.total_connections.fetch_add(1, Ordering::Relaxed);

    match &resolved.rule.action {
        RuleAction::Direct => {
            state.insert_tcp_bypass_for_pid(pid, bypass_key);
            state.emit_event_with_meta(
                pid,
                resolved.exe_name.clone(),
                resolved.exe_path.clone(),
                resolved.root_process_name.clone(),
                "TCP",
                dst_ip.to_string(),
                dst_port,
                None,
                "DIRECT",
                Some(resolved.rule.name.clone()),
                None,
                ConnectionEventMeta::from_resolved(&resolved),
            );
            PacketAction::ReinjectInPlace
        }
        RuleAction::Block => {
            state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
            state.emit_event_with_meta(
                pid,
                resolved.exe_name.clone(),
                resolved.exe_path.clone(),
                resolved.root_process_name.clone(),
                "TCP",
                dst_ip.to_string(),
                dst_port,
                None,
                "BLOCK",
                Some(resolved.rule.name.clone()),
                None,
                ConnectionEventMeta::from_resolved(&resolved),
            );
            build_ipv4_tcp_rst_action(pkt_slice, addr)
        }
        RuleAction::Proxy { proxy_id } => {
            if let Some(eg_reason) = state.exit_guard_block_reason(resolved.rule.id) {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                let mut eg_meta = ConnectionEventMeta::from_resolved(&resolved);
                eg_meta.diagnostic_code = Some(ConnectionDiagnosticCode::ExitGuardTripped);
                state.emit_exit_guard_block_event_rate_limited(
                    pid,
                    resolved.exe_name,
                    resolved.exe_path,
                    resolved.root_process_name,
                    "TCP",
                    dst_ip.to_string(),
                    dst_port,
                    None,
                    Some(resolved.rule.name),
                    eg_reason,
                    eg_meta,
                );
                return build_ipv4_tcp_rst_action(pkt_slice, addr);
            }
            let direct_reason = if resolved.rule.kill_switch {
                state.effective_direct_block_reason(resolved.rule.id)
            } else {
                None
            };
            let is_healthy = state
                .health
                .read()
                .unwrap()
                .get(proxy_id)
                .map(|h| h.healthy)
                .unwrap_or(false);
            if resolved.rule.id != SYSTEM_UPDATER_RULE_ID {
                if let Some(matched) = state.check_direct_bypass(
                    &cfg,
                    resolved.rule.bypass_tailscale,
                    resolved.rule.bypass_lan_direct,
                    IpAddr::V4(dst_ip),
                    dst_port,
                ) {
                    if direct_bypass_permitted_in_state(
                        &cfg,
                        resolved.rule.kill_switch,
                        is_healthy,
                        direct_reason.is_some(),
                    ) {
                        state.insert_tcp_bypass_for_pid(pid, bypass_key);
                        state.emit_event_with_meta(
                            pid,
                            resolved.exe_name.clone(),
                            resolved.exe_path.clone(),
                            resolved.root_process_name.clone(),
                            "TCP",
                            dst_ip.to_string(),
                            dst_port,
                            None,
                            "DIRECT_BYPASS",
                            Some(resolved.rule.name.clone()),
                            Some(direct_bypass_reason(matched).into()),
                            ConnectionEventMeta::from_resolved(&resolved),
                        );
                        return PacketAction::ReinjectInPlace;
                    }
                }
            }
            if let Some(direct_reason) = direct_reason {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                state.emit_event_with_meta(
                    pid,
                    resolved.exe_name.clone(),
                    resolved.exe_path.clone(),
                    resolved.root_process_name.clone(),
                    "TCP",
                    dst_ip.to_string(),
                    dst_port,
                    None,
                    "KILL_SWITCH_DROP",
                    Some(resolved.rule.name.clone()),
                    Some(direct_reason),
                    ConnectionEventMeta::from_resolved(&resolved),
                );
                return build_ipv4_tcp_rst_action(pkt_slice, addr);
            }
            let Some(proxy) = state.resolve_proxy_for_rule(
                *proxy_id,
                resolved.rule.mihomo_target.as_deref(),
                resolved.rule.id,
                resolved.rule.kill_switch,
                resolved.rule.allow_quic,
                &cfg,
            ) else {
                let (decision, msg) = if resolved.rule.kill_switch {
                    (
                        "KILL_SWITCH_DROP",
                        "Strict Kill Switch proxy listener unavailable",
                    )
                } else {
                    ("PROXY_ERROR", "Configured upstream proxy not found")
                };
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                state.emit_event_with_meta(
                    pid,
                    resolved.exe_name.clone(),
                    resolved.exe_path.clone(),
                    resolved.root_process_name.clone(),
                    "TCP",
                    dst_ip.to_string(),
                    dst_port,
                    None,
                    decision,
                    Some(resolved.rule.name.clone()),
                    Some(msg.into()),
                    ConnectionEventMeta::from_resolved(&resolved),
                );
                return build_ipv4_tcp_rst_action(pkt_slice, addr);
            };

            if !is_healthy && resolved.rule.kill_switch {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                state.emit_event_with_meta(
                    pid,
                    resolved.exe_name.clone(),
                    resolved.exe_path.clone(),
                    resolved.root_process_name.clone(),
                    "TCP",
                    dst_ip.to_string(),
                    dst_port,
                    None,
                    "KILL_SWITCH_DROP",
                    Some(resolved.rule.name.clone()),
                    Some("Upstream proxy unhealthy with Kill Switch enabled".into()),
                    ConnectionEventMeta::from_resolved(&resolved),
                );
                return build_ipv4_tcp_rst_action(pkt_slice, addr);
            }

            if resolved.rule.id == SYSTEM_UPDATER_RULE_ID && is_non_global_ipv4(dst_ip) {
                state.insert_tcp_bypass_for_pid(pid, bypass_key);
                return PacketAction::ReinjectInPlace;
            }

            if state.is_proxy_endpoint(&proxy, dst_ip, dst_port) {
                state.insert_tcp_bypass_for_pid(pid, bypass_key);
                return PacketAction::ReinjectInPlace;
            }

            let effective_rule_target = state
                .exit_guard_failover_target(resolved.rule.id)
                .or_else(|| resolved.rule.mihomo_target.clone());
            let upstream_fingerprint = if resolved.rule.id == SYSTEM_UPDATER_RULE_ID {
                SharedInterceptorState::system_updater_fingerprint(
                    &cfg,
                    *state.mihomo_system_updater_route.read().unwrap(),
                )
            } else {
                SharedInterceptorState::custom_proxy_fingerprint_for_target(
                    effective_rule_target.as_deref(),
                    &cfg,
                )
            };
            let flow_id = state.next_flow_id.fetch_add(1, Ordering::Relaxed) + 1;
            let orig_net = *addr.network();

            insert_and_reflect_ipv4_tcp_syn(
                pkt_slice,
                addr,
                relay_port,
                api,
                state,
                NatKey {
                    client_ip: src_ip,
                    client_port: src_port,
                    orig_dst_ip: dst_ip,
                },
                NatFlowEntry {
                    flow_id,
                    orig_dst_port: dst_port,
                    if_idx: orig_net.if_idx,
                    sub_if_idx: orig_net.sub_if_idx,
                    proxy_id: proxy.id,
                    rule_id: resolved.rule.id,
                    rule_name: resolved.rule.name,
                    mihomo_target: effective_rule_target,
                    upstream_fingerprint,
                    rule_match_mode: resolved.rule.match_mode,
                    rule_pattern: AppConfig::normalize_pattern(
                        resolved.rule.match_mode,
                        &resolved.rule.pattern,
                    ),
                    pid,
                    process_name: resolved.exe_name,
                    process_path: resolved.exe_path,
                    root_process_name: resolved.root_process_name,
                    direct_dns_port: None,
                    is_fake_ip_fallback: false,
                    preset_id: resolved.preset_id,
                    process_creation_time: resolved.creation_time,
                    kill_switch: resolved.rule.kill_switch,
                    ks_strict_epoch: state.mihomo_ks_strict_epoch.load(Ordering::Acquire),
                    created_at: Instant::now(),
                    lifecycle: Arc::new(FlowLifecycleState::new()),
                },
            )
        }
    }
}

fn try_handle_wsl_inbound_tcp_dns(
    pkt_slice: &mut [u8],
    addr: &mut WinDivertAddress,
    relay_port: u16,
    api: &Arc<WinDivertApi>,
    state: &SharedInterceptorState,
) -> Option<PacketAction> {
    let ihl = ((pkt_slice[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt_slice.len() < ihl + 20 {
        return None;
    }
    let src_ip = Ipv4Addr::new(pkt_slice[12], pkt_slice[13], pkt_slice[14], pkt_slice[15]);
    let dst_ip = Ipv4Addr::new(pkt_slice[16], pkt_slice[17], pkt_slice[18], pkt_slice[19]);
    let src_port = u16::from_be_bytes([pkt_slice[ihl], pkt_slice[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt_slice[ihl + 2], pkt_slice[ihl + 3]]);
    if !state.wsl.forward_active.load(Ordering::Acquire)
        || dst_port != 53
        || state.wsl.adapters.read().unwrap().is_empty()
    {
        return None;
    }
    let (engine_enabled, wsl_enabled, proxy_dns) = {
        let cfg = state.config.read().unwrap();
        (
            cfg.engine_enabled,
            cfg.wsl_proxy.enabled,
            cfg.wsl_proxy.proxy_dns,
        )
    };
    if !engine_enabled || !wsl_enabled || !proxy_dns {
        return None;
    }
    let adapter = state.wsl.find_adapter_for_client(src_ip)?;
    if dst_ip != adapter.host_ip && !is_fake_ip_v4(dst_ip) {
        return None;
    }
    let dns_state = state.dns_state.read().unwrap().clone();
    let dns_port = dns_state
        .dns_port
        .filter(|_| dns_state.scope != DnsProxyScope::Off && dns_state.mihomo_healthy)?;
    let tcp_flags = pkt_slice[ihl + 13];
    let is_syn = (tcp_flags & 0x02) != 0 && (tcp_flags & 0x10) == 0;
    let key = WslForwardNatKey {
        wsl_ip: src_ip,
        wsl_port: src_port,
        orig_dst_ip: dst_ip,
        orig_dst_port: dst_port,
    };
    if is_syn {
        let flow_id = state.next_flow_id.fetch_add(1, Ordering::Relaxed) + 1;
        let Some((_, reused)) = state.wsl.nat_table.allocate_or_reuse_syn(
            key,
            Some(dns_port),
            adapter.host_ip,
            adapter.if_idx,
            0,
            false,
            flow_id,
        ) else {
            state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
            warn!(
                "WSL NAT translated port pool exhausted; resetting DNS SYN from {}:{}",
                src_ip, src_port
            );
            return Some(match build_wsl_ipv4_tcp_rst_packet(pkt_slice, adapter.if_idx) {
                Some((packet, len, addr)) => PacketAction::ReplaceWith { packet, len, addr },
                None => PacketAction::Drop,
            });
        };
        if !reused {
            state
                .counters
                .total_connections
                .fetch_add(1, Ordering::Relaxed);
            state.counters.total_proxied.fetch_add(1, Ordering::Relaxed);
        }
    } else if !state
        .wsl
        .nat_table
        .forward_matches_tuple(&key, dst_ip, dst_port, true)
    {
        return None;
    }
    match rewrite_wsl_forward_ipv4_tcp_to_relay_without_checksum(
        pkt_slice,
        relay_port,
        &state.wsl.nat_table,
    ) {
        WslForwardRewriteOutcome::Matched { .. } => {
            addr.set_outbound(false);
            addr.set_impostor(true);
            addr.set_ip_checksum(true);
            addr.set_tcp_checksum(true);
            addr.network_mut().if_idx = adapter.if_idx;
            addr.network_mut().sub_if_idx = 0;
            let _ = api.calc_checksums(pkt_slice, Some(addr), 0);
            Some(PacketAction::ReinjectInPlace)
        }
        WslForwardRewriteOutcome::Untouched => None,
    }
}

fn build_wsl_ipv4_tcp_rst_packet(
    pkt: &[u8],
    if_idx: u32,
) -> Option<([u8; 60], u8, WinDivertAddress)> {
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return None;
    }
    let tcp_flags = pkt[ihl + 13];
    let is_ack = (tcp_flags & 0x10) != 0;

    let mut rst = [0u8; 60];
    rst[0] = 0x45;
    rst[2..4].copy_from_slice(&40u16.to_be_bytes());
    rst[8] = 64;
    rst[9] = 6;
    rst[12..16].copy_from_slice(&pkt[16..20]);
    rst[16..20].copy_from_slice(&pkt[12..16]);
    rst[20..22].copy_from_slice(&pkt[ihl + 2..ihl + 4]);
    rst[22..24].copy_from_slice(&pkt[ihl..ihl + 2]);
    rst[32] = 0x50;

    if is_ack {
        rst[24..28].copy_from_slice(&pkt[ihl + 8..ihl + 12]);
        rst[33] = 0x04;
    } else {
        let client_seq =
            u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
        rst[28..32].copy_from_slice(&client_seq.wrapping_add(1).to_be_bytes());
        rst[33] = 0x14;
    }

    recalc_ipv4_checksums_in_place(&mut rst[..40]);
    let mut reply_addr = WinDivertAddress::default();
    reply_addr.set_outbound(true);
    reply_addr.set_impostor(true);
    reply_addr.set_ip_checksum(true);
    reply_addr.set_tcp_checksum(true);
    reply_addr.network_mut().if_idx = if_idx;
    reply_addr.network_mut().sub_if_idx = 0;
    Some((rst, 40, reply_addr))
}

fn build_ipv4_tcp_rst_action(pkt: &[u8], orig_addr: &WinDivertAddress) -> PacketAction {
    if pkt.len() < 20 {
        return PacketAction::Drop;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return PacketAction::Drop;
    }
    let tcp_flags = pkt[ihl + 13];
    if (tcp_flags & 0x04) != 0 {
        return PacketAction::Drop;
    }
    let is_ack = (tcp_flags & 0x10) != 0;

    let mut rst = [0u8; 60];
    rst[0] = 0x45;
    rst[2..4].copy_from_slice(&40u16.to_be_bytes());
    rst[8] = 64;
    rst[9] = 6;
    // Swap src <-> dst
    rst[12..16].copy_from_slice(&pkt[16..20]);
    rst[16..20].copy_from_slice(&pkt[12..16]);
    rst[20..22].copy_from_slice(&pkt[ihl + 2..ihl + 4]);
    rst[22..24].copy_from_slice(&pkt[ihl..ihl + 2]);
    rst[32] = 0x50;

    if is_ack {
        // Established connection reset: Seq = client's AckNum, Flags = RST (0x04)
        rst[24..28].copy_from_slice(&pkt[ihl + 8..ihl + 12]);
        rst[33] = 0x04;
    } else {
        // SYN reset: Seq = 0, Ack = client_seq + 1, Flags = RST | ACK (0x14)
        let client_seq =
            u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
        rst[28..32].copy_from_slice(&client_seq.wrapping_add(1).to_be_bytes());
        rst[33] = 0x14;
    }

    recalc_ipv4_checksums_in_place(&mut rst[..40]);
    let mut reply_addr = *orig_addr;
    reply_addr.set_outbound(false);
    reply_addr.set_impostor(true);
    reply_addr.set_ip_checksum(true);
    reply_addr.set_tcp_checksum(true);
    PacketAction::ReplaceWith {
        packet: rst,
        len: 40,
        addr: reply_addr,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ipv6ParseOutcome {
    Transport {
        proto: u8,
        src_port: u16,
        dst_port: u16,
        transport_offset: usize,
    },
    NonInitialFragment,
    MalformedOrExcessive,
}

fn parse_ipv6_transport(pkt: &[u8]) -> Ipv6ParseOutcome {
    if pkt.len() < 40 || (pkt[0] >> 4) != 6 {
        return Ipv6ParseOutcome::MalformedOrExcessive;
    }
    let mut next_hdr = pkt[6];
    let mut offset = 40usize;

    for _ in 0..32 {
        match next_hdr {
            6 | 17 => {
                if pkt.len() < offset + 4 {
                    return Ipv6ParseOutcome::MalformedOrExcessive;
                }
                let src_port = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
                let dst_port = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]);
                return Ipv6ParseOutcome::Transport {
                    proto: next_hdr,
                    src_port,
                    dst_port,
                    transport_offset: offset,
                };
            }
            // Hop-by-Hop (0), Routing (43), Destination Options (60)
            0 | 43 | 60 => {
                if pkt.len() < offset + 8 {
                    return Ipv6ParseOutcome::MalformedOrExcessive;
                }
                next_hdr = pkt[offset];
                let hdr_len = (pkt[offset + 1] as usize + 1) * 8;
                let Some(next_off) = offset.checked_add(hdr_len) else {
                    return Ipv6ParseOutcome::MalformedOrExcessive;
                };
                if next_off > pkt.len() {
                    return Ipv6ParseOutcome::MalformedOrExcessive;
                }
                offset = next_off;
            }
            // Fragment (44): 8 bytes fixed
            44 => {
                if pkt.len() < offset + 8 {
                    return Ipv6ParseOutcome::MalformedOrExcessive;
                }
                let frag_off = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]) & 0xFFF8;
                next_hdr = pkt[offset];
                offset += 8;
                if frag_off != 0 {
                    return Ipv6ParseOutcome::NonInitialFragment;
                }
            }
            // Authentication Header (51)
            51 => {
                if pkt.len() < offset + 8 {
                    return Ipv6ParseOutcome::MalformedOrExcessive;
                }
                next_hdr = pkt[offset];
                let hdr_len = (pkt[offset + 1] as usize + 2) * 4;
                let Some(next_off) = offset.checked_add(hdr_len) else {
                    return Ipv6ParseOutcome::MalformedOrExcessive;
                };
                if next_off > pkt.len() {
                    return Ipv6ParseOutcome::MalformedOrExcessive;
                }
                offset = next_off;
            }
            _ => return Ipv6ParseOutcome::MalformedOrExcessive,
        }
    }
    Ipv6ParseOutcome::MalformedOrExcessive
}

fn build_ipv6_tcp_rst_array(pkt: &[u8], transport_offset: usize) -> Option<[u8; 60]> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 6 || pkt.len() < transport_offset + 20 {
        return None;
    }
    let tcp_flags = pkt[transport_offset + 13];
    if (tcp_flags & 0x04) != 0 {
        return None;
    }
    let is_ack = (tcp_flags & 0x10) != 0;

    let mut rst = [0u8; 60];
    rst[0] = 0x60;
    rst[4..6].copy_from_slice(&20u16.to_be_bytes());
    rst[6] = 6; // Next Header = TCP
    rst[7] = 64; // Hop Limit
    // Swap Src <-> Dst IPv6
    rst[8..24].copy_from_slice(&pkt[24..40]);
    rst[24..40].copy_from_slice(&pkt[8..24]);
    // Swap Src <-> Dst TCP ports
    rst[40..42].copy_from_slice(&pkt[transport_offset + 2..transport_offset + 4]);
    rst[42..44].copy_from_slice(&pkt[transport_offset..transport_offset + 2]);
    // Data offset = 5 (20 bytes)
    rst[52] = 0x50;

    if is_ack {
        rst[44..48].copy_from_slice(&pkt[transport_offset + 8..transport_offset + 12]);
        rst[53] = 0x04; // RST
    } else {
        let client_seq = u32::from_be_bytes([
            pkt[transport_offset + 4],
            pkt[transport_offset + 5],
            pkt[transport_offset + 6],
            pkt[transport_offset + 7],
        ]);
        rst[48..52].copy_from_slice(&client_seq.wrapping_add(1).to_be_bytes());
        rst[53] = 0x14; // RST | ACK
    }

    recalc_ipv6_tcp_checksum_in_place(&mut rst);
    Some(rst)
}

pub fn build_ipv6_tcp_rst_packet(pkt: &[u8], transport_offset: usize) -> Option<Vec<u8>> {
    build_ipv6_tcp_rst_array(pkt, transport_offset).map(|arr| arr.to_vec())
}

fn build_ipv6_tcp_rst_action(
    pkt: &[u8],
    transport_offset: usize,
    orig_addr: &WinDivertAddress,
) -> PacketAction {
    let Some(rst) = build_ipv6_tcp_rst_array(pkt, transport_offset) else {
        return PacketAction::Drop;
    };
    let mut reply_addr = *orig_addr;
    reply_addr.set_outbound(false);
    reply_addr.set_impostor(true);
    reply_addr.set_tcp_checksum(true);
    PacketAction::ReplaceWith {
        packet: rst,
        len: 60,
        addr: reply_addr,
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_ipv6_block_event_rate_limited(
    state: &SharedInterceptorState,
    pid: u32,
    exe_name: String,
    exe_path: String,
    root_process_name: Option<String>,
    proto: &str,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    decision: &str,
    rule_name: String,
    reason: Option<String>,
    meta: ConnectionEventMeta,
) {
    let now = Instant::now();
    if state.ipv6_log_last.check_and_record_at(
        pid,
        now,
        Duration::from_secs(5),
        LOG_DEDUP_TTL,
        LOG_DEDUP_MAX_ENTRIES,
    ) {
        state.emit_event_with_meta(
            pid,
            exe_name,
            exe_path,
            root_process_name,
            proto,
            dst_ip.to_string(),
            dst_port,
            None,
            decision,
            Some(rule_name),
            reason,
            meta,
        );
    }
}

fn custom_target_disallows_udp(mihomo_target: Option<&str>, cfg: &AppConfig) -> bool {
    let Some(target) = mihomo_target else {
        return false;
    };
    let Some(custom_id) = parse_custom_proxy_mihomo_name(target) else {
        return false;
    };
    cfg.find_proxy(custom_id)
        .map(|p| p.protocol == ProxyProtocol::Http || !p.udp_enabled)
        .unwrap_or(false)
}

fn classify_udp_outbound_drop_code(
    proxy: &ProxyServerConfig,
    default_fallback_warning: bool,
    effective_mihomo_target: Option<&str>,
    dst_port: u16,
    allow_quic: bool,
    cfg: &AppConfig,
) -> Option<(ConnectionDiagnosticCode, &'static str)> {
    if proxy.protocol == ProxyProtocol::Http
        || !proxy.udp_enabled
        || (!default_fallback_warning
            && custom_target_disallows_udp(effective_mihomo_target, cfg))
    {
        return Some((
            ConnectionDiagnosticCode::UpstreamUdpUnsupported,
            "UDP blocked to enforce TCP fallback over proxy",
        ));
    }
    if dst_port == 443 && !allow_quic {
        return Some((
            ConnectionDiagnosticCode::QuicFallbackDrop,
            "QUIC (UDP/443) blocked by default; enable Allow QUIC on rule to pass via proxy",
        ));
    }
    None
}

#[cfg(test)]
fn should_block_ipv6_dns_53(dns_state: &RuntimeDnsState, action: Option<&RuleAction>) -> bool {
    should_block_ipv6_dns_53_decision(dns_state, action, false, false) == Some("IPV6_BLOCK")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ipv6ProxyRuleAction {
    Allow,
    DirectBypass(DirectBypassMatch),
    DropKillSwitch(String),
    DropIpv6Block(&'static str),
}

fn should_force_block_ipv6_for_proxy_rule(cfg: &AppConfig, rule: &AppRule) -> bool {
    cfg.block_ipv6_on_proxy || (is_run_session_id(rule.id) && rule.kill_switch)
}

fn decide_ipv6_proxy_rule_action(
    cfg: &AppConfig,
    rule: &AppRule,
    healthy: bool,
    direct_reason: Option<String>,
    direct_bypass_match: Option<DirectBypassMatch>,
) -> Ipv6ProxyRuleAction {
    let force_block_ipv6 = should_force_block_ipv6_for_proxy_rule(cfg, rule);
    if !force_block_ipv6 && rule.id != SYSTEM_UPDATER_RULE_ID {
        if let Some(matched) = direct_bypass_match {
            if direct_bypass_permitted_in_state(
                cfg,
                rule.kill_switch,
                healthy,
                direct_reason.is_some(),
            ) {
                return Ipv6ProxyRuleAction::DirectBypass(matched);
            }
        }
    }
    if let Some(reason) = direct_reason {
        return Ipv6ProxyRuleAction::DropKillSwitch(reason);
    }
    if !healthy && rule.kill_switch {
        return Ipv6ProxyRuleAction::DropKillSwitch(
            "Upstream proxy unhealthy with Kill Switch enabled".into(),
        );
    }
    if force_block_ipv6 {
        let reason = if is_run_session_id(rule.id) && rule.kill_switch {
            "IPv6 blocked to enforce strict CLI session IPv4 proxy fallback"
        } else {
            "IPv6 blocked to force IPv4 proxy fallback"
        };
        return Ipv6ProxyRuleAction::DropIpv6Block(reason);
    }
    Ipv6ProxyRuleAction::Allow
}

#[allow(clippy::too_many_arguments)]
fn classify_unresolved_ipv6_packet(
    cfg: &AppConfig,
    dns_state: &RuntimeDnsState,
    next_hdr: u8,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    is_tcp_syn: bool,
    flow_layer_active: bool,
    resolution: Ipv6PidResolution,
    run_protection: ActiveRunProtection,
) -> UnresolvedIpv6Action {
    if !cfg.engine_enabled || matches!(resolution, Ipv6PidResolution::Resolved(_)) {
        return UnresolvedIpv6Action::PassThrough;
    }
    if should_drop_unknown_pid_dns(dns_state, IpAddr::V6(dst_ip), dst_port) {
        return UnresolvedIpv6Action::DropDnsFailClosed;
    }
    if dst_port == 53
        && dns_state.scope != DnsProxyScope::Off
        && dns_state.bootstrap_ips.contains(&IpAddr::V6(dst_ip))
    {
        return UnresolvedIpv6Action::PassThrough;
    }
    let has_strict_ipv6 = run_protection.has_strict
        || cfg.rules.iter().any(|r| {
            r.enabled
                && (matches!(r.action, RuleAction::Block)
                    || (matches!(r.action, RuleAction::Proxy { .. })
                        && r.kill_switch
                        && cfg.block_ipv6_on_proxy))
        });
    let has_explicit_protective_ipv6 = has_strict_ipv6
        || cfg.rules.iter().any(|r| {
            r.enabled && matches!(r.action, RuleAction::Proxy { .. }) && r.kill_switch
        })
        || (cfg.block_ipv6_on_proxy
            && (run_protection.has_proxy
                || cfg
                    .rules
                    .iter()
                    .any(|r| r.enabled && matches!(r.action, RuleAction::Proxy { .. }))
                || cfg.system_updater.enabled));
    let has_protective_ipv6 = has_explicit_protective_ipv6
        || matches!(cfg.default_app_policy, DefaultAppPolicy::Block)
        || (cfg.block_ipv6_on_proxy
            && matches!(cfg.default_app_policy, DefaultAppPolicy::Proxy { .. }));
    if !has_protective_ipv6 {
        return UnresolvedIpv6Action::PassThrough;
    }
    match resolution {
        Ipv6PidResolution::Resolved(_) => UnresolvedIpv6Action::PassThrough,
        Ipv6PidResolution::Ambiguous => UnresolvedIpv6Action::DropProtectedAmbiguous,
        Ipv6PidResolution::TableQueryFailed => UnresolvedIpv6Action::DropProtectedTableQueryFailed,
        Ipv6PidResolution::NotFound => {
            if next_hdr == 17 {
                if has_strict_ipv6 || (!flow_layer_active && has_explicit_protective_ipv6) {
                    UnresolvedIpv6Action::DropStrictNotFound
                } else {
                    UnresolvedIpv6Action::PassThrough
                }
            } else if next_hdr == 6 && has_strict_ipv6 && is_tcp_syn {
                UnresolvedIpv6Action::DropStrictNotFound
            } else {
                UnresolvedIpv6Action::PassThrough
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_unresolved_ipv6_resolution(
    state: &SharedInterceptorState,
    cfg: &AppConfig,
    dns_state: &RuntimeDnsState,
    next_hdr: u8,
    proto_label: &str,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    is_tcp_syn: bool,
    resolution: Ipv6PidResolution,
) -> bool {
    let flow_layer_active = state.flow_layer_active.load(Ordering::Acquire);
    let run_protection = state.process_tree.active_run_protection();
    let action = classify_unresolved_ipv6_packet(
        cfg,
        dns_state,
        next_hdr,
        dst_ip,
        dst_port,
        is_tcp_syn,
        flow_layer_active,
        resolution,
        run_protection,
    );
    let (rule_name, reason) = match action {
        UnresolvedIpv6Action::PassThrough => {
            if matches!(cfg.default_app_policy, DefaultAppPolicy::Block)
                && resolution == Ipv6PidResolution::NotFound
            {
                state.emit_default_policy_event_rate_limited(
                    0,
                    "system".to_string(),
                    String::new(),
                    proto_label,
                    dst_ip.to_string(),
                    dst_port,
                    "UNKNOWN_PID_BYPASS",
                    Some(DEFAULT_POLICY_RULE_NAME.to_string()),
                    Some("Outbound IPv6 with unresolved PID passed through under default Block policy".into()),
                );
            }
            return false;
        }
        UnresolvedIpv6Action::DropDnsFailClosed => (
            "System DNS",
            "IPv6 DNS blocked: strict fail-closed on unresolved socket PID",
        ),
        UnresolvedIpv6Action::DropProtectedAmbiguous => (
            "System IPv6 Guard",
            "Outbound IPv6 dropped: ambiguous multi-process socket ownership",
        ),
        UnresolvedIpv6Action::DropProtectedTableQueryFailed => (
            "System IPv6 Guard",
            "Outbound IPv6 dropped: kernel IPv6 socket table query failed",
        ),
        UnresolvedIpv6Action::DropStrictNotFound => (
            "System IPv6 Guard",
            "Outbound IPv6 dropped: unresolved socket PID under strict protection",
        ),
    };
    let unresolved_diag = if matches!(action, UnresolvedIpv6Action::DropDnsFailClosed) {
        Some(ConnectionDiagnosticCode::DnsFailClosedDrop)
    } else {
        None
    };
    state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
    emit_ipv6_block_event_rate_limited(
        state,
        0,
        "system".into(),
        String::new(),
        None,
        proto_label,
        dst_ip,
        dst_port,
        "KILL_SWITCH_DROP",
        rule_name.into(),
        Some(reason.into()),
        ConnectionEventMeta {
            diagnostic_code: unresolved_diag,
            ..Default::default()
        },
    );
    true
}

fn handle_outbound_ipv6_packet(
    pkt_slice: &[u8],
    addr: &WinDivertAddress,
    state: &SharedInterceptorState,
) -> PacketAction {
    let (next_hdr, src_port, dst_port, transport_offset) = match parse_ipv6_transport(pkt_slice) {
        Ipv6ParseOutcome::Transport {
            proto,
            src_port,
            dst_port,
            transport_offset,
        } => (proto, src_port, dst_port, transport_offset),
        Ipv6ParseOutcome::NonInitialFragment | Ipv6ParseOutcome::MalformedOrExcessive => {
            let cfg = state.config.read().unwrap();
            let run_prot = state.process_tree.active_run_protection();
            let should_drop = cfg.engine_enabled
                && (run_prot.has_strict
                    || (cfg.block_ipv6_on_proxy && run_prot.has_proxy)
                    || matches!(cfg.default_app_policy, DefaultAppPolicy::Block)
                    || (cfg.block_ipv6_on_proxy
                        && matches!(cfg.default_app_policy, DefaultAppPolicy::Proxy { .. }))
                    || cfg.rules.iter().any(|r| {
                        r.enabled
                            && (matches!(r.action, RuleAction::Block)
                                || (cfg.block_ipv6_on_proxy
                                    && matches!(r.action, RuleAction::Proxy { .. })))
                    }));
            return if should_drop {
                PacketAction::Drop
            } else {
                PacketAction::ReinjectInPlace
            };
        }
    };

    let src_ip = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt_slice[8..24]).unwrap_or([0; 16]));
    let dst_ip = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt_slice[24..40]).unwrap_or([0; 16]));
    if dst_ip.is_loopback() || dst_ip.is_unspecified() {
        return PacketAction::ReinjectInPlace;
    }

    let tcp_flags_opt = (next_hdr == 6 && pkt_slice.len() >= transport_offset + 14)
        .then(|| pkt_slice[transport_offset + 13]);
    let has_tcp_syn_flag = tcp_flags_opt.is_some_and(|f| (f & 0x02) != 0);
    let is_tcp_syn = tcp_flags_opt.is_some_and(|f| (f & 0x02) != 0 && (f & 0x10) == 0);

    // Fast path: check IPv6 TCP/UDP bypass cache before locking config/dns_state or querying PIDs.
    if next_hdr == 6 {
        let tcp_bypass_key = (IpAddr::V6(src_ip), src_port, IpAddr::V6(dst_ip), dst_port);
        if state.check_or_clear_tcp_bypass(tcp_bypass_key, has_tcp_syn_flag) {
            return PacketAction::ReinjectInPlace;
        }
    } else if next_hdr == 17 && !matches!(dst_port, 53 | 853) {
        let roots_epoch = crate::process_tree::registered_windowsapps_roots_epoch();
        if state.check_ipv6_udp_bypass(src_ip, src_port, dst_ip, dst_port, roots_epoch) {
            return PacketAction::ReinjectInPlace;
        }
    }

    let cfg = state.config.read().unwrap();
    if !cfg.engine_enabled {
        return PacketAction::ReinjectInPlace;
    }

    let proto_label = if next_hdr == 6 { "TCP" } else { "UDP" };
    let dns_state = state.dns_state.read().unwrap();

    let pid_res = match state.lookup_cached_ipv6_socket_pid(next_hdr, src_ip, src_port, dst_ip, dst_port) {
        DualStackCachedSocketMatch::Exact(pid)
        | DualStackCachedSocketMatch::Wildcard(pid) => Ipv6PidResolution::Resolved(pid),
        DualStackCachedSocketMatch::Ambiguous => {
            if next_hdr == 6 {
                match lookup_tcp_pid_v6(src_ip, src_port, dst_ip, dst_port) {
                    Ipv6PidResolution::Resolved(pid) => Ipv6PidResolution::Resolved(pid),
                    Ipv6PidResolution::TableQueryFailed => Ipv6PidResolution::TableQueryFailed,
                    Ipv6PidResolution::Ambiguous | Ipv6PidResolution::NotFound => {
                        Ipv6PidResolution::Ambiguous
                    }
                }
            } else {
                Ipv6PidResolution::Ambiguous
            }
        }
        DualStackCachedSocketMatch::NotFound => {
            if next_hdr == 6 {
                lookup_tcp_pid_v6(src_ip, src_port, dst_ip, dst_port)
            } else {
                lookup_udp_pid_v6(src_ip, src_port)
            }
        }
    };

    let pid = match pid_res {
        Ipv6PidResolution::Resolved(pid) => pid,
        other => {
            if handle_unresolved_ipv6_resolution(
                state,
                &cfg,
                &dns_state,
                next_hdr,
                proto_label,
                dst_ip,
                dst_port,
                is_tcp_syn,
                other,
            ) {
                if next_hdr == 6 {
                    return build_ipv6_tcp_rst_action(pkt_slice, transport_offset, addr);
                }
                return PacketAction::Drop;
            }
            return PacketAction::ReinjectInPlace;
        }
    };
    let cache_ipv6_direct = |allow_tcp_syn: bool, allow_udp: bool| {
        if matches!(dst_port, 53 | 853) {
            return;
        }
        if !state.is_ignored_pid(pid) && state.process_tree.needs_package_family_recheck(pid) {
            if next_hdr == 6 {
                state.tcp_bypass.remove(&(
                    IpAddr::V6(src_ip),
                    src_port,
                    IpAddr::V6(dst_ip),
                    dst_port,
                ));
            } else if next_hdr == 17 {
                state
                    .ipv6_udp_bypass
                    .remove(&(src_ip, src_port, dst_ip, dst_port));
            }
            return;
        }
        if next_hdr == 6 && (!is_tcp_syn || allow_tcp_syn) {
            state.insert_tcp_bypass((IpAddr::V6(src_ip), src_port, IpAddr::V6(dst_ip), dst_port));
        } else if next_hdr == 17 && allow_udp {
            state.insert_ipv6_udp_bypass(
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                pid,
                crate::process_tree::registered_windowsapps_roots_epoch(),
            );
        }
    };
    if state.is_ignored_pid(pid) {
        cache_ipv6_direct(false, true);
        return PacketAction::ReinjectInPlace;
    }
    if next_hdr == 17 && !matches!(dst_port, 53 | 853) {
        let roots_epoch = crate::process_tree::registered_windowsapps_roots_epoch();
        if state.confirm_ipv6_udp_bypass_for_pid(src_ip, src_port, dst_ip, dst_port, pid, roots_epoch)
        {
            return PacketAction::ReinjectInPlace;
        }
    }
    let tcp_hint = if next_hdr == 6 {
        Some(TcpEndpointHint {
            src_ip: IpAddr::V6(src_ip),
            src_port,
            dst_ip: IpAddr::V6(dst_ip),
            dst_port,
        })
    } else {
        None
    };
    let resolved_opt = state.resolve_pid_with_system_updater(pid, &cfg, tcp_hint);

    // Block IPv6 DoT (853) or IPv6 DNS (53) for managed traffic (with Fail-Closed on unhealthy core)
    if dns_state.scope != DnsProxyScope::Off && (dst_port == 853 || dst_port == 53) {
        let eff_dns =
            evaluate_effective_dns_policy(state, &cfg, pid, resolved_opt.as_ref());
        if dst_port == 853 {
            if let Some(decision) = should_block_dot_853(
                &dns_state,
                eff_dns.action.as_ref(),
                eff_dns.kill_switch,
                eff_dns.rule_direct_blocked,
            ) {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                let (exe_name, exe_path, root_proc, rule_name) = match &resolved_opt {
                    Some(r) => (
                        r.exe_name.clone(),
                        r.exe_path.clone(),
                        r.root_process_name.clone(),
                        r.rule.name.clone(),
                    ),
                    None if eff_dns.is_default_policy => {
                        let id = state.process_tree.get_cached_process_identity(pid);
                        (
                            id.exe_name,
                            id.exe_path,
                            None,
                            DEFAULT_POLICY_RULE_NAME.to_string(),
                        )
                    }
                    None => ("system".into(), String::new(), None, "System DNS".into()),
                };
                let reason = if decision == "KILL_SWITCH_DROP" {
                    "IPv6 DoT/DoQ (853) blocked by Fail-Closed DNS Kill Switch"
                } else {
                    "IPv6 DoT (853) blocked to enforce managed DNS proxy"
                };
                let mut meta = resolved_opt
                    .as_ref()
                    .map(ConnectionEventMeta::from_resolved)
                    .unwrap_or_default();
                meta.diagnostic_code = Some(if decision == "KILL_SWITCH_DROP" {
                    ConnectionDiagnosticCode::DnsFailClosedDrop
                } else {
                    ConnectionDiagnosticCode::Ipv6DnsRedirectDrop
                });
                emit_ipv6_block_event_rate_limited(
                    state,
                    pid,
                    exe_name,
                    exe_path,
                    root_proc,
                    proto_label,
                    dst_ip,
                    dst_port,
                    decision,
                    rule_name,
                    Some(reason.into()),
                    meta,
                );
                return if next_hdr == 6 {
                    build_ipv6_tcp_rst_action(pkt_slice, transport_offset, addr)
                } else {
                    PacketAction::Drop
                };
            }
        }
        if dst_port == 53 {
            if let Some(decision) = should_block_ipv6_dns_53_decision(
                &dns_state,
                eff_dns.action.as_ref(),
                eff_dns.kill_switch,
                eff_dns.rule_direct_blocked,
            ) {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                let (exe_name, exe_path, root_proc, rule_name) = match &resolved_opt {
                    Some(r) => (
                        r.exe_name.clone(),
                        r.exe_path.clone(),
                        r.root_process_name.clone(),
                        r.rule.name.clone(),
                    ),
                    None if eff_dns.is_default_policy => {
                        let id = state.process_tree.get_cached_process_identity(pid);
                        (
                            id.exe_name,
                            id.exe_path,
                            None,
                            DEFAULT_POLICY_RULE_NAME.to_string(),
                        )
                    }
                    None => ("system".into(), String::new(), None, "System DNS".into()),
                };
                let reason = if decision == "KILL_SWITCH_DROP" {
                    "IPv6 DNS (53) blocked by Fail-Closed DNS Kill Switch"
                } else {
                    "IPv6 DNS (53) blocked to force IPv4 transparent DNS proxy"
                };
                let mut meta = resolved_opt
                    .as_ref()
                    .map(ConnectionEventMeta::from_resolved)
                    .unwrap_or_default();
                meta.diagnostic_code = Some(if decision == "KILL_SWITCH_DROP" {
                    ConnectionDiagnosticCode::DnsFailClosedDrop
                } else {
                    ConnectionDiagnosticCode::Ipv6DnsRedirectDrop
                });
                emit_ipv6_block_event_rate_limited(
                    state,
                    pid,
                    exe_name,
                    exe_path,
                    root_proc,
                    proto_label,
                    dst_ip,
                    dst_port,
                    decision,
                    rule_name,
                    Some(reason.into()),
                    meta,
                );
                return if next_hdr == 6 {
                    build_ipv6_tcp_rst_action(pkt_slice, transport_offset, addr)
                } else {
                    PacketAction::Drop
                };
            }
        }
    }

    let Some(resolved) = resolved_opt else {
        match evaluate_unmatched_ipv6_decision(state, &cfg, pid, dst_ip, dst_port) {
            UnmatchedIpv6Decision::AllowDirect => {
                cache_ipv6_direct(false, true);
                return PacketAction::ReinjectInPlace;
            }
            UnmatchedIpv6Decision::DefaultBlock => {
                let id = state.process_tree.get_cached_process_identity(pid);
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                emit_ipv6_block_event_rate_limited(
                    state,
                    pid,
                    id.exe_name,
                    id.exe_path,
                    None,
                    proto_label,
                    dst_ip,
                    dst_port,
                    "DEFAULT_BLOCK",
                    DEFAULT_POLICY_RULE_NAME.to_string(),
                    Some("Blocked by default application policy".into()),
                    ConnectionEventMeta::default(),
                );
                return if next_hdr == 6 {
                    build_ipv6_tcp_rst_action(pkt_slice, transport_offset, addr)
                } else {
                    PacketAction::Drop
                };
            }
            UnmatchedIpv6Decision::ProxyIpv6Block => {
                let id = state.process_tree.get_cached_process_identity(pid);
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                emit_ipv6_block_event_rate_limited(
                    state,
                    pid,
                    id.exe_name,
                    id.exe_path,
                    None,
                    proto_label,
                    dst_ip,
                    dst_port,
                    "IPV6_BLOCK",
                    DEFAULT_POLICY_RULE_NAME.to_string(),
                    Some("IPv6 blocked to force IPv4 proxy fallback".into()),
                    ConnectionEventMeta {
                        diagnostic_code: Some(ConnectionDiagnosticCode::Ipv6AntiLeakDrop),
                        ..Default::default()
                    },
                );
                return if next_hdr == 6 {
                    build_ipv6_tcp_rst_action(pkt_slice, transport_offset, addr)
                } else {
                    PacketAction::Drop
                };
            }
        }
    };

    if resolved.rule.id == SYSTEM_UPDATER_RULE_ID && is_non_global_ipv6(dst_ip) {
        cache_ipv6_direct(false, true);
        return PacketAction::ReinjectInPlace;
    }

    match &resolved.rule.action {
        RuleAction::Direct => {
            cache_ipv6_direct(true, true);
            PacketAction::ReinjectInPlace
        }
        RuleAction::Block => {
            state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
            let meta = ConnectionEventMeta::from_resolved(&resolved);
            emit_ipv6_block_event_rate_limited(
                state,
                pid,
                resolved.exe_name,
                resolved.exe_path,
                resolved.root_process_name,
                proto_label,
                dst_ip,
                dst_port,
                "BLOCK",
                resolved.rule.name,
                None,
                meta,
            );
            if next_hdr == 6 {
                build_ipv6_tcp_rst_action(pkt_slice, transport_offset, addr)
            } else {
                PacketAction::Drop
            }
        }
        RuleAction::Proxy { proxy_id } => {
            if let Some(eg_reason) = state.exit_guard_block_reason(resolved.rule.id) {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                let mut eg_meta = ConnectionEventMeta::from_resolved(&resolved);
                eg_meta.diagnostic_code = Some(ConnectionDiagnosticCode::ExitGuardTripped);
                state.emit_exit_guard_block_event_rate_limited(
                    pid,
                    resolved.exe_name,
                    resolved.exe_path,
                    resolved.root_process_name,
                    proto_label,
                    dst_ip.to_string(),
                    dst_port,
                    None,
                    Some(resolved.rule.name),
                    eg_reason,
                    eg_meta,
                );
                return if next_hdr == 6 {
                    build_ipv6_tcp_rst_action(pkt_slice, transport_offset, addr)
                } else {
                    PacketAction::Drop
                };
            }
            let direct_reason = if resolved.rule.kill_switch {
                state.effective_direct_block_reason(resolved.rule.id)
            } else {
                None
            };
            let healthy = state
                .health
                .read()
                .unwrap()
                .get(proxy_id)
                .map(|h| h.healthy)
                .unwrap_or(false);
            let direct_bypass_match =
                if !should_force_block_ipv6_for_proxy_rule(&cfg, &resolved.rule)
                    && resolved.rule.id != SYSTEM_UPDATER_RULE_ID
                {
                    state.check_direct_bypass(
                        &cfg,
                        resolved.rule.bypass_tailscale,
                        resolved.rule.bypass_lan_direct,
                        IpAddr::V6(dst_ip),
                        dst_port,
                    )
                } else {
                    None
                };
            match decide_ipv6_proxy_rule_action(
                &cfg,
                &resolved.rule,
                healthy,
                direct_reason,
                direct_bypass_match,
            ) {
                Ipv6ProxyRuleAction::Allow => {
                    cache_ipv6_direct(false, false);
                    PacketAction::ReinjectInPlace
                }
                Ipv6ProxyRuleAction::DirectBypass(matched) => {
                    cache_ipv6_direct(false, false);
                    state.emit_direct_bypass_event_rate_limited(
                        pid,
                        resolved.exe_name,
                        resolved.exe_path,
                        resolved.root_process_name,
                        proto_label,
                        dst_ip.to_string(),
                        dst_port,
                        Some(resolved.rule.name),
                        Some(direct_bypass_reason(matched).into()),
                    );
                    PacketAction::ReinjectInPlace
                }
                Ipv6ProxyRuleAction::DropKillSwitch(reason) => {
                    let meta = ConnectionEventMeta::from_resolved(&resolved);
                    state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                    emit_ipv6_block_event_rate_limited(
                        state,
                        pid,
                        resolved.exe_name,
                        resolved.exe_path,
                        resolved.root_process_name,
                        proto_label,
                        dst_ip,
                        dst_port,
                        "KILL_SWITCH_DROP",
                        resolved.rule.name,
                        Some(reason),
                        meta,
                    );
                    if next_hdr == 6 {
                        build_ipv6_tcp_rst_action(pkt_slice, transport_offset, addr)
                    } else {
                        PacketAction::Drop
                    }
                }
                Ipv6ProxyRuleAction::DropIpv6Block(reason) => {
                    let mut meta = ConnectionEventMeta::from_resolved(&resolved);
                    meta.diagnostic_code = Some(
                        if is_run_session_id(resolved.rule.id) && resolved.rule.kill_switch {
                            ConnectionDiagnosticCode::Ipv6StrictSessionDrop
                        } else {
                            ConnectionDiagnosticCode::Ipv6AntiLeakDrop
                        },
                    );
                    state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                    // Fast RST so Happy Eyeballs falls back immediately to IPv4 transparent proxy
                    emit_ipv6_block_event_rate_limited(
                        state,
                        pid,
                        resolved.exe_name,
                        resolved.exe_path,
                        resolved.root_process_name,
                        proto_label,
                        dst_ip,
                        dst_port,
                        "IPV6_BLOCK",
                        resolved.rule.name,
                        Some(reason.into()),
                        meta,
                    );
                    if next_hdr == 6 {
                        build_ipv6_tcp_rst_action(pkt_slice, transport_offset, addr)
                    } else {
                        PacketAction::Drop
                    }
                }
            }
        }
    }
}

fn should_drop_unknown_pid_ipv4_udp(
    cfg: &AppConfig,
    dns_state: &RuntimeDnsState,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    flow_layer_active: bool,
    resolution: UdpPidResolution,
    run_protection: ActiveRunProtection,
) -> bool {
    if !cfg.engine_enabled || matches!(resolution, UdpPidResolution::Resolved(_)) {
        return false;
    }
    if dst_port == 53
        && dns_state.scope != DnsProxyScope::Off
        && dns_state.bootstrap_ips.contains(&IpAddr::V4(dst_ip))
    {
        return false;
    }
    let has_strict_rules = run_protection.has_strict
        || cfg.rules.iter().any(|r| {
            r.enabled
                && (matches!(r.action, RuleAction::Block)
                    || (matches!(r.action, RuleAction::Proxy { .. }) && r.kill_switch))
        });
    let has_explicit_protective_rules = has_strict_rules
        || run_protection.has_proxy
        || cfg
            .rules
            .iter()
            .any(|r| r.enabled && matches!(r.action, RuleAction::Proxy { .. }))
        || cfg.system_updater.enabled;
    let has_protective_rules =
        has_explicit_protective_rules || !matches!(cfg.default_app_policy, DefaultAppPolicy::Direct);
    if !has_protective_rules {
        return false;
    }
    match resolution {
        UdpPidResolution::Resolved(_) => false,
        UdpPidResolution::Ambiguous
        | UdpPidResolution::UnverifiedWildcardV6
        | UdpPidResolution::TableQueryFailed => true,
        UdpPidResolution::NotFound => {
            has_strict_rules || (!flow_layer_active && has_explicit_protective_rules)
        }
    }
}

fn can_cache_unmatched_udp_direct(
    state: &SharedInterceptorState,
    pid: u32,
    dst_port: u16,
    fake_ip_hit: bool,
) -> bool {
    !fake_ip_hit
        && !matches!(dst_port, 53 | 853)
        && !state.process_tree.needs_package_family_recheck(pid)
}

fn can_cache_resolved_udp_policy(
    state: &SharedInterceptorState,
    pid: u32,
    action: &RuleAction,
) -> bool {
    matches!(action, RuleAction::Block)
        || !state.process_tree.needs_package_family_recheck(pid)
}

fn try_fast_direct_udp_policy(
    state: &SharedInterceptorState,
    key: UdpPolicyKey,
    confirmed_pid: u32,
    roots_epoch: u64,
) -> Option<(Uuid, bool)> {
    let now_ms = monotonic_now_ms();
    state.udp_policies.get_mut(&key).and_then(|mut existing| {
        if existing.roots_epoch == roots_epoch
            && existing.pid == confirmed_pid
            && matches!(existing.action, RuleAction::Direct)
        {
            existing.last_active_ms = now_ms;
            Some((existing.rule_id, existing.target_exempt_direct))
        } else {
            None
        }
    })
}

fn make_direct_udp_bypass_policy(
    pid: u32,
    roots_epoch: u64,
    now_ms: u64,
    target_exempt_direct: bool,
) -> UdpBindPolicy {
    UdpBindPolicy {
        pid,
        process_name: String::new(),
        process_path: String::new(),
        root_process_name: None,
        rule_id: Uuid::nil(),
        rule_name: String::new(),
        mihomo_target: None,
        action: RuleAction::Direct,
        kill_switch: false,
        allow_quic: false,
        bypass_tailscale: false,
        bypass_lan_direct: false,
        target_exempt_direct,
        event_logged: false,
        preset_id: None,
        process_creation_time: 0,
        roots_epoch,
        created_at: Instant::now(),
        last_active_ms: now_ms,
    }
}

fn lookup_cached_udp_policy(
    state: &SharedInterceptorState,
    key: UdpPolicyKey,
    confirmed_pid: u32,
    roots_epoch: u64,
) -> Option<UdpBindPolicy> {
    let now_ms = monotonic_now_ms();
    state.udp_policies.get_mut(&key).and_then(|mut existing| {
        if existing.roots_epoch == roots_epoch && existing.pid == confirmed_pid {
            existing.last_active_ms = now_ms;
            Some(existing.clone())
        } else {
            None
        }
    })
}

fn insert_udp_policy_bounded_with_cap(
    state: &SharedInterceptorState,
    key: UdpPolicyKey,
    policy: UdpBindPolicy,
    max_entries: usize,
) {
    if !state.udp_policies.contains_key(&key) && state.udp_policies.len() >= max_entries {
        return;
    }
    state.udp_policies.insert(key, policy);
}

fn insert_udp_policy_bounded(
    state: &SharedInterceptorState,
    key: UdpPolicyKey,
    policy: UdpBindPolicy,
) {
    const MAX_UDP_POLICIES: usize = 16384;
    insert_udp_policy_bounded_with_cap(state, key, policy, MAX_UDP_POLICIES);
}

fn cache_resolved_udp_policy(
    state: &SharedInterceptorState,
    policy_key: UdpPolicyKey,
    pid: u32,
    policy: &UdpBindPolicy,
) {
    if can_cache_resolved_udp_policy(state, pid, &policy.action) {
        insert_udp_policy_bounded(state, policy_key, policy.clone());
    } else {
        state.udp_policies.remove(&policy_key);
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_udp_policy_event_dedup(
    state: &SharedInterceptorState,
    policy_key: UdpPolicyKey,
    policy: &UdpBindPolicy,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    domain_sni: Option<String>,
    decision: &str,
    rule_name: Option<String>,
    error: Option<String>,
) {
    emit_udp_policy_event_dedup_diag(
        state,
        policy_key,
        policy,
        dst_ip,
        dst_port,
        domain_sni,
        decision,
        rule_name,
        error,
        None,
        None,
        None,
    );
}

#[allow(clippy::too_many_arguments)]
fn emit_udp_policy_event_dedup_diag(
    state: &SharedInterceptorState,
    policy_key: UdpPolicyKey,
    policy: &UdpBindPolicy,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    domain_sni: Option<String>,
    decision: &str,
    rule_name: Option<String>,
    error: Option<String>,
    diagnostic_code: Option<ConnectionDiagnosticCode>,
    split_lane_id: Option<Uuid>,
    split_lane_name: Option<String>,
) {
    if policy.event_logged {
        return;
    }
    let cached_matched = if let Some(mut entry) = state.udp_policies.get_mut(&policy_key) {
        if entry.pid == policy.pid && entry.roots_epoch == policy.roots_epoch {
            if entry.event_logged {
                return;
            }
            entry.event_logged = true;
            true
        } else {
            false
        }
    } else {
        false
    };
    if !cached_matched {
        let key = (
            policy.pid,
            format!("__udp_policy_event__:{decision}:{dst_ip}:{dst_port}"),
        );
        let now = Instant::now();
        if !state.direct_bypass_log_last.check_and_record_at(
            key,
            now,
            Duration::from_secs(2),
            LOG_DEDUP_TTL,
            LOG_DEDUP_MAX_ENTRIES,
        ) {
            return;
        }
    }
    state.emit_event_with_meta(
        policy.pid,
        policy.process_name.clone(),
        policy.process_path.clone(),
        policy.root_process_name.clone(),
        "UDP",
        dst_ip.to_string(),
        dst_port,
        domain_sni,
        decision,
        rule_name,
        error,
        ConnectionEventMeta {
            rule_id: Some(policy.rule_id),
            split_lane_id,
            split_lane_name,
            preset_id: policy.preset_id,
            process_creation_time: policy.process_creation_time,
            diagnostic_code: diagnostic_code.or_else(|| {
                if decision == "QUIC_FALLBACK_DROP" {
                    if dst_port != 443 {
                        Some(ConnectionDiagnosticCode::UpstreamUdpUnsupported)
                    } else {
                        Some(ConnectionDiagnosticCode::QuicFallbackDrop)
                    }
                } else {
                    None
                }
            }),
            ..Default::default()
        },
    );
}

fn insert_udp_relay(
    state: &SharedInterceptorState,
    key: UdpSessionKey,
    channel: UdpRelayChannel,
) {
    if let Some(prev) = state.udp_relays.insert_lane(key, channel) {
        prev.cancel();
    }
}

fn try_reuse_udp_relay(
    state: &SharedInterceptorState,
    key: &UdpSessionKey,
    expected_route: &UdpRelayRouteKey,
    pkt: (Ipv4Addr, u16, Vec<u8>),
) -> std::result::Result<(), (Ipv4Addr, u16, Vec<u8>)> {
    state.udp_relays.try_reuse(key, expected_route, pkt)
}

fn remove_udp_relay_if_matching(
    state: &SharedInterceptorState,
    key: &UdpSessionKey,
    relay_id: u64,
) {
    state.udp_relays.remove_lane_if_matching(key, relay_id);
}

fn remove_udp_relays_for_socket(
    state: &SharedInterceptorState,
    socket_key: &UdpSocketKey,
) {
    if let Some((_, lanes)) = state.udp_relays.remove(socket_key) {
        for chan in lanes.into_values() {
            chan.cancel();
        }
    }
}

fn prune_udp_relay_for_direct_packet(
    state: &SharedInterceptorState,
    socket_key: &UdpSocketKey,
    rule_id: Uuid,
    roots_epoch: u64,
) {
    state.udp_relays.prune_lanes_for_socket(socket_key, |_, ch| {
        let keep = ch.route.is_fake_ip
            && ch.route.rule_id == rule_id
            && ch.route.roots_epoch == roots_epoch;
        if !keep {
            ch.cancel();
        }
        keep
    });
}

fn handle_inbound_wsl_udp(
    packet: &[u8],
    _addr: &WinDivertAddress,
    state: &SharedInterceptorState,
) -> bool {
    if packet.len() < 20 || (packet[0] >> 4) != 4 || packet[9] != 17 {
        return false;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < 20 || packet.len() < ihl + 8 {
        return false;
    }
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
    let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
    if !state.wsl.forward_active.load(Ordering::Acquire)
        || dst_port != 53
        || state.wsl.adapters.read().unwrap().is_empty()
    {
        return false;
    }
    let (engine_enabled, wsl_enabled, proxy_dns) = {
        let cfg = state.config.read().unwrap();
        (
            cfg.engine_enabled,
            cfg.wsl_proxy.enabled,
            cfg.wsl_proxy.proxy_dns,
        )
    };
    if !engine_enabled || !wsl_enabled || !proxy_dns {
        return false;
    }
    let Some(adapter) = state.wsl.find_adapter_for_client(src_ip) else {
        return false;
    };
    if dst_ip != adapter.host_ip && !is_fake_ip_v4(dst_ip) {
        return false;
    }
    let dns_state = state.dns_state.read().unwrap().clone();
    let Some(dns_port) = dns_state
        .dns_port
        .filter(|_| dns_state.scope != DnsProxyScope::Off && dns_state.mihomo_healthy)
    else {
        return false;
    };
    let payload = &packet[ihl + 8..];
    if inject_wsl_dns_query(
        payload,
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        adapter.if_idx,
        dns_port,
        state,
    ) {
        state.counters.total_connections.fetch_add(1, Ordering::Relaxed);
        state.counters.total_proxied.fetch_add(1, Ordering::Relaxed);
        true
    } else {
        false
    }
}

fn get_or_resolve_ipv4_udp_pid<F>(
    cached: &mut Option<UdpPidResolution>,
    resolve: F,
) -> UdpPidResolution
where
    F: FnOnce() -> UdpPidResolution,
{
    if let Some(res) = *cached {
        res
    } else {
        let res = resolve();
        *cached = Some(res);
        res
    }
}

fn handle_outbound_ipv4_udp(
    packet: &[u8],
    addr: &WinDivertAddress,
    net_handle: &Arc<WinDivertHandle>,
    api: &Arc<WinDivertApi>,
    state: &Arc<SharedInterceptorState>,
    rt: &tokio::runtime::Handle,
) -> bool {
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < 20 || packet.len() < ihl + 8 {
        return false;
    }
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
    let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);

    if dst_ip.is_loopback()
        || dst_ip.is_unspecified()
        || dst_ip.is_multicast()
        || dst_ip.is_broadcast()
        || dst_port == 67
        || dst_port == 68
    {
        return false;
    }

    let cfg = state.config.read().unwrap();
    if !cfg.engine_enabled {
        return false;
    }

    let dns_state = state.dns_state.read().unwrap();
    let mut cached_udp_pid: Option<UdpPidResolution> = None;

    // Transparent UDP/53 DNS proxy interception (controlled Proxy rules + SystemTransparent global mode)
    if dst_port == 53 && dns_state.scope != DnsProxyScope::Off {
        if let Some(handled) = try_handle_ipv4_udp_dns(
            packet,
            addr,
            ihl,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            &dns_state,
            &cfg,
            state,
            &mut cached_udp_pid,
        ) {
            return handled;
        }
    }

    // Block DoQ (UDP/853) when block_dot_853 is active (with Fail-Closed on unhealthy core)
    if dst_port == 853 && dns_state.scope != DnsProxyScope::Off && dns_state.block_dot_853 {
        if let Some(handled) = try_handle_ipv4_udp_doq_block(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            &dns_state,
            &cfg,
            state,
            &mut cached_udp_pid,
        ) {
            return handled;
        }
    }

    let policy_key = UdpPolicyKey {
        local_ip: src_ip,
        local_port: src_port,
        remote_ip: dst_ip,
        remote_port: dst_port,
    };
    let resolution = get_or_resolve_ipv4_udp_pid(&mut cached_udp_pid, || {
        state.resolve_ipv4_udp_pid(src_ip, src_port, dst_ip, dst_port)
    });
    let pid = match resolution {
        UdpPidResolution::Resolved(pid) => pid,
        other => {
            state.udp_policies.remove(&policy_key);
            let flow_active = state.flow_layer_active.load(Ordering::Acquire);
            if should_drop_unknown_pid_ipv4_udp(
                &cfg,
                &dns_state,
                dst_ip,
                dst_port,
                flow_active,
                other,
                state.process_tree.active_run_protection(),
            ) {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                let reason = match other {
                    UdpPidResolution::Ambiguous => {
                        "Outbound IPv4 UDP dropped: ambiguous multi-process socket ownership"
                    }
                    UdpPidResolution::UnverifiedWildcardV6 => {
                        "Outbound IPv4 UDP dropped: awaiting 5-tuple FLOW attribution for `[::]` socket"
                    }
                    UdpPidResolution::TableQueryFailed => {
                        "Outbound IPv4 UDP dropped: kernel dual-stack UDP table query failed"
                    }
                    UdpPidResolution::NotFound if !flow_active => {
                        "Outbound IPv4 UDP dropped: unresolved PID while WinDivert FLOW attribution is unavailable"
                    }
                    UdpPidResolution::NotFound | UdpPidResolution::Resolved(_) => {
                        "Outbound IPv4 UDP dropped: strict fail-closed on unresolved socket PID"
                    }
                };
                state.emit_dns_event_rate_limited(
                    0,
                    "system".to_string(),
                    String::new(),
                    None,
                    "UDP",
                    dst_ip.to_string(),
                    dst_port,
                    None,
                    "KILL_SWITCH_DROP",
                    Some("System UDP Guard".to_string()),
                    Some(reason.into()),
                );
                return true;
            }
            if matches!(cfg.default_app_policy, DefaultAppPolicy::Block)
                && other == UdpPidResolution::NotFound
            {
                state.emit_default_policy_event_rate_limited(
                    0,
                    "system".to_string(),
                    String::new(),
                    "UDP",
                    dst_ip.to_string(),
                    dst_port,
                    "UNKNOWN_PID_BYPASS",
                    Some(DEFAULT_POLICY_RULE_NAME.to_string()),
                    Some("Outbound IPv4 UDP with unresolved PID passed through under default Block policy".into()),
                );
            }
            return false;
        }
    };
    if state.is_ignored_pid(pid) {
        return false;
    }

    let roots_epoch = crate::process_tree::registered_windowsapps_roots_epoch();
    let fake_ip_hit = is_fake_ip_v4(dst_ip)
        && dns_state.scope != DnsProxyScope::Off
        && dns_state.enhanced_mode == DnsEnhancedMode::FakeIp
        && dns_state.mihomo_healthy;

    if !fake_ip_hit && !matches!(dst_port, 53 | 853) {
        if let Some((rule_id, target_exempt_direct)) =
            try_fast_direct_udp_policy(state, policy_key, pid, roots_epoch)
        {
            if !target_exempt_direct {
                let socket_key = UdpSocketKey {
                    client_ip: src_ip,
                    client_port: src_port,
                    pid,
                };
                prune_udp_relay_for_direct_packet(state, &socket_key, rule_id, roots_epoch);
            }
            return false;
        }
    }

    let cached_valid = lookup_cached_udp_policy(state, policy_key, pid, roots_epoch);

    let now_ms = monotonic_now_ms();
    let mut policy = if let Some(existing) = cached_valid {
        existing
    } else {
        match state.resolve_pid_with_system_updater(pid, &cfg, None) {
            Some(resolved) => {
                let new_policy = UdpBindPolicy {
                    pid,
                    process_name: resolved.exe_name,
                    process_path: resolved.exe_path,
                    root_process_name: resolved.root_process_name,
                    rule_id: resolved.rule.id,
                    rule_name: resolved.rule.name,
                    mihomo_target: resolved.rule.mihomo_target,
                    action: resolved.rule.action,
                    kill_switch: resolved.rule.kill_switch,
                    allow_quic: resolved.rule.allow_quic,
                    bypass_tailscale: resolved.rule.bypass_tailscale,
                    bypass_lan_direct: resolved.rule.bypass_lan_direct,
                    target_exempt_direct: false,
                    preset_id: resolved.preset_id,
                    process_creation_time: resolved.creation_time,
                    event_logged: false,
                    roots_epoch,
                    created_at: Instant::now(),
                    last_active_ms: now_ms,
                };
                cache_resolved_udp_policy(state, policy_key, pid, &new_policy);
                new_policy
            }
            None => {
                let id = state.process_tree.get_cached_process_identity(pid);
                let non_global_exempt =
                    !matches!(dst_port, 53 | 853) && is_non_global_ipv4(dst_ip);
                if id.is_windows_system_process || non_global_exempt {
                    if id.is_windows_system_process && fake_ip_hit {
                        state.udp_policies.remove(&policy_key);
                        UdpBindPolicy {
                            pid,
                            process_name: id.exe_name,
                            process_path: id.exe_path,
                            root_process_name: None,
                            rule_id: Uuid::nil(),
                            rule_name: "System Fake-IP".to_string(),
                            mihomo_target: None,
                            action: RuleAction::Proxy {
                                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                            },
                            kill_switch: false,
                            allow_quic: false,
                            bypass_tailscale: false,
                            bypass_lan_direct: false,
                            target_exempt_direct: false,
                            preset_id: state.current_active_preset_id(),
                            process_creation_time: 0,
                            event_logged: false,
                            roots_epoch,
                            created_at: Instant::now(),
                            last_active_ms: now_ms,
                        }
                    } else {
                        if can_cache_unmatched_udp_direct(state, pid, dst_port, fake_ip_hit) {
                            insert_udp_policy_bounded(
                                state,
                                policy_key,
                                make_direct_udp_bypass_policy(pid, roots_epoch, now_ms, true),
                            );
                        } else {
                            state.udp_policies.remove(&policy_key);
                        }
                        return false;
                    }
                } else {
                    match &cfg.default_app_policy {
                        DefaultAppPolicy::Direct => {
                            if fake_ip_hit {
                                state.udp_policies.remove(&policy_key);
                                UdpBindPolicy {
                                    pid,
                                    process_name: id.exe_name,
                                    process_path: id.exe_path,
                                    root_process_name: None,
                                    rule_id: Uuid::nil(),
                                    rule_name: "System Fake-IP".to_string(),
                                    mihomo_target: None,
                                    action: RuleAction::Proxy {
                                        proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                                    },
                                    kill_switch: false,
                                    allow_quic: false,
                                    bypass_tailscale: false,
                                    bypass_lan_direct: false,
                                    target_exempt_direct: false,
                                    preset_id: state.current_active_preset_id(),
                                    process_creation_time: 0,
                                    event_logged: false,
                                    roots_epoch,
                                    created_at: Instant::now(),
                                    last_active_ms: now_ms,
                                }
                            } else {
                                let socket_key = UdpSocketKey {
                                    client_ip: src_ip,
                                    client_port: src_port,
                                    pid,
                                };
                                prune_udp_relay_for_direct_packet(
                                    state,
                                    &socket_key,
                                    Uuid::nil(),
                                    roots_epoch,
                                );
                                if can_cache_unmatched_udp_direct(state, pid, dst_port, false) {
                                    insert_udp_policy_bounded(
                                        state,
                                        policy_key,
                                        make_direct_udp_bypass_policy(pid, roots_epoch, now_ms, false),
                                    );
                                } else {
                                    state.udp_policies.remove(&policy_key);
                                }
                                return false;
                            }
                        }
                        DefaultAppPolicy::Block => {
                            let new_policy = UdpBindPolicy {
                                pid,
                                process_name: id.exe_name,
                                process_path: id.exe_path,
                                root_process_name: None,
                                rule_id: DEFAULT_POLICY_RULE_ID,
                                rule_name: DEFAULT_POLICY_RULE_NAME.to_string(),
                                mihomo_target: None,
                                action: RuleAction::Block,
                                kill_switch: false,
                                allow_quic: false,
                                bypass_tailscale: false,
                                bypass_lan_direct: false,
                                target_exempt_direct: false,
                                preset_id: state.current_active_preset_id(),
                                process_creation_time: 0,
                                event_logged: false,
                                roots_epoch,
                                created_at: Instant::now(),
                                last_active_ms: now_ms,
                            };
                            insert_udp_policy_bounded(state, policy_key, new_policy.clone());
                            new_policy
                        }
                        DefaultAppPolicy::Proxy {
                            mihomo_target,
                            allow_quic,
                        } => {
                            let new_policy = UdpBindPolicy {
                                pid,
                                process_name: id.exe_name,
                                process_path: id.exe_path,
                                root_process_name: None,
                                rule_id: DEFAULT_POLICY_RULE_ID,
                                rule_name: DEFAULT_POLICY_RULE_NAME.to_string(),
                                mihomo_target: mihomo_target.clone(),
                                action: RuleAction::Proxy {
                                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                                },
                                kill_switch: false,
                                allow_quic: *allow_quic,
                                bypass_tailscale: false,
                                bypass_lan_direct: false,
                                target_exempt_direct: false,
                                preset_id: state.current_active_preset_id(),
                                process_creation_time: 0,
                                event_logged: false,
                                roots_epoch,
                                created_at: Instant::now(),
                                last_active_ms: now_ms,
                            };
                            cache_resolved_udp_policy(state, policy_key, pid, &new_policy);
                            new_policy
                        }
                    }
                }
            }
        }
    };

    let is_fake_ip_relay = fake_ip_hit && (matches!(policy.action, RuleAction::Direct) || policy.rule_id.is_nil());
    if fake_ip_hit && matches!(policy.action, RuleAction::Direct) {
        policy.action = RuleAction::Proxy {
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
        };
        policy.rule_name = format!("{} (Fake-IP)", policy.rule_name);
        policy.mihomo_target = None;
    }

    let socket_key = UdpSocketKey {
        client_ip: src_ip,
        client_port: src_port,
        pid: policy.pid,
    };

    match &policy.action {
        RuleAction::Direct => {
            prune_udp_relay_for_direct_packet(
                state,
                &socket_key,
                policy.rule_id,
                policy.roots_epoch,
            );
            false
        }
        RuleAction::Block => {
            remove_udp_relays_for_socket(state, &socket_key);
            state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
            if !policy.event_logged {
                let (decision, reason) = if policy.rule_id == DEFAULT_POLICY_RULE_ID {
                    (
                        "DEFAULT_BLOCK",
                        Some("Blocked by default application policy".to_string()),
                    )
                } else {
                    ("BLOCK", None)
                };
                emit_udp_policy_event_dedup(
                    state,
                    policy_key,
                    &policy,
                    dst_ip,
                    dst_port,
                    None,
                    decision,
                    Some(policy.rule_name.clone()),
                    reason,
                );
            }
            true
        }
        RuleAction::Proxy { proxy_id } => {
            // Snapshot revocation epochs BEFORE reading Exit Guard / Split-Lane / proxy route policy
            // so any concurrent revocation during route resolution is fenced at registration time.
            let created_udp_epochs = state.snapshot_udp_revoke_epochs(policy.rule_id);
            if policy.rule_id == SYSTEM_UPDATER_RULE_ID {
                if is_non_global_ipv4(dst_ip) {
                    return false;
                }
                let updater_healthy = cfg.system_updater.enabled
                    && state.mihomo_system_updater_port.read().unwrap().is_some()
                    && state
                        .health
                        .read()
                        .unwrap()
                        .get(&BUILTIN_MIHOMO_PROXY_ID)
                        .map(|h| h.healthy)
                        .unwrap_or(false);
                if !updater_healthy {
                    return false;
                }
                if dst_port == 443 {
                    state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                    if !policy.event_logged {
                        emit_udp_policy_event_dedup(
                            state,
                            policy_key,
                            &policy,
                            dst_ip,
                            dst_port,
                            None,
                            "QUIC_FALLBACK_DROP",
                            Some(policy.rule_name.clone()),
                            Some("System updater QUIC blocked to enforce TCP SNI proxy fallback".into()),
                        );
                    }
                    return true;
                }
                return false;
            }
            if let Some(eg_reason) = state.exit_guard_block_reason(policy.rule_id) {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                let eg_meta = ConnectionEventMeta {
                    rule_id: (!policy.rule_id.is_nil()).then_some(policy.rule_id),
                    preset_id: policy.preset_id,
                    process_creation_time: policy.process_creation_time,
                    diagnostic_code: Some(ConnectionDiagnosticCode::ExitGuardTripped),
                    ..Default::default()
                };
                state.emit_exit_guard_block_event_rate_limited(
                    policy.pid,
                    policy.process_name,
                    policy.process_path,
                    policy.root_process_name,
                    "UDP",
                    dst_ip.to_string(),
                    dst_port,
                    None,
                    Some(policy.rule_name),
                    eg_reason,
                    eg_meta,
                );
                return true;
            }
            let direct_reason = if policy.kill_switch {
                state.effective_direct_block_reason(policy.rule_id)
            } else {
                None
            };
            let healthy = state
                .health
                .read()
                .unwrap()
                .get(proxy_id)
                .map(|h| h.healthy)
                .unwrap_or(false);
            if let Some(matched) = state.check_direct_bypass(
                &cfg,
                policy.bypass_tailscale,
                policy.bypass_lan_direct,
                IpAddr::V4(dst_ip),
                dst_port,
            ) {
                if direct_bypass_permitted_in_state(
                    &cfg,
                    policy.kill_switch,
                    healthy,
                    direct_reason.is_some(),
                ) {
                    state.emit_direct_bypass_event_rate_limited(
                        policy.pid,
                        policy.process_name,
                        policy.process_path,
                        policy.root_process_name,
                        "UDP",
                        dst_ip.to_string(),
                        dst_port,
                        Some(policy.rule_name),
                        Some(direct_bypass_reason(matched).into()),
                    );
                    return false;
                }
            }
            if let Some(direct_reason) = direct_reason {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                if !policy.event_logged {
                    emit_udp_policy_event_dedup(
                        state,
                        policy_key,
                        &policy,
                        dst_ip,
                        dst_port,
                        None,
                        "KILL_SWITCH_DROP",
                        Some(policy.rule_name.clone()),
                        Some(direct_reason),
                    );
                }
                return true;
            }
            if !healthy && policy.kill_switch {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                if !policy.event_logged {
                    emit_udp_policy_event_dedup(
                        state,
                        policy_key,
                        &policy,
                        dst_ip,
                        dst_port,
                        None,
                        "KILL_SWITCH_DROP",
                        Some(policy.rule_name.clone()),
                        Some("Upstream proxy unhealthy with Kill Switch enabled".into()),
                    );
                }
                return true;
            }
            let mut effective_rule_name = policy.rule_name.clone();
            let mut effective_mihomo_target = policy.mihomo_target.clone();
            let mut effective_split_lane_id: Option<Uuid> = None;
            let mut effective_split_lane_name: Option<String> = None;
            let udp_domain = if policy.rule_id != SYSTEM_UPDATER_RULE_ID
                && policy.rule_id != DEFAULT_POLICY_RULE_ID
                && !is_run_session_id(policy.rule_id)
                && !is_fake_ip_relay
                && !policy.rule_id.is_nil()
                && *proxy_id == BUILTIN_MIHOMO_PROXY_ID
            {
                state.dns_ech_cache.lookup_domain_for_ip(dst_ip)
            } else {
                None
            };
            let (proxy, default_fallback_warning) = if policy.rule_id == DEFAULT_POLICY_RULE_ID {
                match state.resolve_proxy_for_default_policy(
                    policy.mihomo_target.as_deref(),
                    policy.allow_quic,
                ) {
                    DefaultProxyResolution::FailOpenDirect { reason } => {
                        remove_udp_relays_for_socket(state, &socket_key);
                        state.emit_default_policy_event_rate_limited(
                            policy.pid,
                            policy.process_name,
                            policy.process_path,
                            "UDP",
                            dst_ip.to_string(),
                            dst_port,
                            "DEFAULT_PROXY_FALLBACK",
                            Some(policy.rule_name),
                            Some(reason),
                        );
                        return false;
                    }
                    DefaultProxyResolution::Ready {
                        proxy,
                        target_fallback_warning,
                    } => {
                        if let Some(ref warn_msg) = target_fallback_warning {
                            state.emit_default_policy_event_rate_limited(
                                policy.pid,
                                policy.process_name.clone(),
                                policy.process_path.clone(),
                                "UDP",
                                dst_ip.to_string(),
                                dst_port,
                                "DEFAULT_PROXY_FALLBACK",
                                Some(policy.rule_name.clone()),
                                Some(warn_msg.clone()),
                            );
                        }
                        (proxy, target_fallback_warning.is_some())
                    }
                }
            } else {
                let split_res = if !is_fake_ip_relay
                    && !policy.rule_id.is_nil()
                    && !is_run_session_id(policy.rule_id)
                    && *proxy_id == BUILTIN_MIHOMO_PROXY_ID
                {
                    cfg.rules
                        .iter()
                        .find(|r| r.id == policy.rule_id && r.enabled)
                        .map(|rule| {
                            resolve_split_lane_for_flow(
                                state,
                                &cfg,
                                rule,
                                &policy.process_name,
                                policy.root_process_name.is_some(),
                                udp_domain.as_deref(),
                                dst_port,
                            )
                        })
                        .unwrap_or(SplitLaneResolution::Primary)
                } else {
                    SplitLaneResolution::Primary
                };
                match split_res {
                    SplitLaneResolution::Matched {
                        lane_id,
                        lane_name,
                        proxy: split_proxy,
                        traffic_target,
                        ..
                    } => {
                        effective_rule_name = format!("{} · {}", policy.rule_name, lane_name);
                        effective_mihomo_target = traffic_target;
                        effective_split_lane_id = Some(lane_id);
                        effective_split_lane_name = Some(lane_name);
                        (split_proxy, false)
                    }
                    SplitLaneResolution::Blocked {
                        lane_id,
                        lane_name,
                        reason,
                        is_kill_switch_drop,
                        ..
                    } => {
                        state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                        if !policy.event_logged {
                            let decision = if is_kill_switch_drop {
                                "KILL_SWITCH_DROP"
                            } else {
                                "PROXY_ERROR"
                            };
                            emit_udp_policy_event_dedup_diag(
                                state,
                                policy_key,
                                &policy,
                                dst_ip,
                                dst_port,
                                udp_domain,
                                decision,
                                Some(format!("{} · {}", policy.rule_name, lane_name)),
                                Some(reason),
                                None,
                                Some(lane_id),
                                Some(lane_name),
                            );
                        }
                        return true;
                    }
                    SplitLaneResolution::Primary => {
                        if let Some(fb) = state.exit_guard_failover_target(policy.rule_id) {
                            effective_mihomo_target = Some(fb);
                        }
                        let proxy_opt = state.resolve_proxy_for_rule(
                            *proxy_id,
                            policy.mihomo_target.as_deref(),
                            policy.rule_id,
                            policy.kill_switch,
                            policy.allow_quic,
                            &cfg,
                        );
                        let Some(proxy) = proxy_opt else {
                            state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                            return true;
                        };
                        (proxy, false)
                    }
                }
            };
            if let Some((diag_code, reason)) = classify_udp_outbound_drop_code(
                &proxy,
                default_fallback_warning,
                effective_mihomo_target.as_deref(),
                dst_port,
                policy.allow_quic,
                &cfg,
            ) {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                if !policy.event_logged {
                    emit_udp_policy_event_dedup_diag(
                        state,
                        policy_key,
                        &policy,
                        dst_ip,
                        dst_port,
                        udp_domain,
                        "QUIC_FALLBACK_DROP",
                        Some(effective_rule_name),
                        Some(reason.into()),
                        Some(diag_code),
                        effective_split_lane_id,
                        effective_split_lane_name.clone(),
                    );
                }
                return true;
            }

            let payload = packet[ihl + 8..].to_vec();
            let expected_route = UdpRelayRouteKey {
                pid: policy.pid,
                is_fake_ip: is_fake_ip_relay,
                rule_id: policy.rule_id,
                roots_epoch: policy.roots_epoch,
                ks_strict_epoch: state.mihomo_ks_strict_epoch.load(Ordering::Acquire),
                proxy_id: proxy.id,
                proxy_host: proxy.host.clone(),
                proxy_port: proxy.port,
                proxy_username: proxy.username.clone(),
                proxy_password: proxy.password.clone(),
            };
            let key = UdpSessionKey {
                socket: socket_key,
                lane: UdpOutboundLaneKey {
                    proxy_id: proxy.id,
                    proxy_port: proxy.port,
                },
            };

            if state.snapshot_udp_revoke_epochs(policy.rule_id) != created_udp_epochs {
                return true;
            }

            let payload = match try_reuse_udp_relay(
                state,
                &key,
                &expected_route,
                (dst_ip, dst_port, payload),
            ) {
                Ok(()) => return true,
                Err((_, _, pkt)) => pkt,
            };

            let (tx, mut rx) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(128);
            let _ = tx.try_send((dst_ip, dst_port, payload));
            let relay_id = state.next_flow_id.fetch_add(1, Ordering::Relaxed) + 1;
            let (udp_channel, mut cancel_rx) = UdpRelayChannel::new(relay_id, expected_route, tx);
            let Some(task_reg_guard) = state.register_udp_relay_task(
                relay_id,
                policy.rule_id,
                udp_channel.cancel_sender(),
                created_udp_epochs,
            ) else {
                // Policy/route changed concurrently since routing decision; drop stale packet
                // without inserting into `udp_relays` or spawning a relay task.
                return true;
            };
            insert_udp_relay(state, key, udp_channel);

            let handle_ref = Arc::clone(net_handle);
            let api_ref = Arc::clone(api);
            let state_ref = Arc::clone(state);
            let base_addr = *addr;
            let if_idx = addr.network().if_idx;
            let sub_if_idx = addr.network().sub_if_idx;

            let udp_rule_id = policy.rule_id;
            let udp_rule_name = policy.rule_name.clone();
            let udp_process_name = policy.process_name.clone();
            let udp_process_path = policy.process_path.clone();
            let udp_mihomo_target = effective_mihomo_target;
            let udp_kill_switch = policy.kill_switch;

            let udp_event_id = state.emit_event_with_meta(
                policy.pid,
                policy.process_name.clone(),
                policy.process_path.clone(),
                policy.root_process_name.clone(),
                "UDP",
                dst_ip.to_string(),
                dst_port,
                udp_domain,
                "PROXY",
                Some(effective_rule_name),
                None,
                ConnectionEventMeta {
                    rule_id: Some(policy.rule_id),
                    preset_id: policy.preset_id,
                    process_creation_time: policy.process_creation_time,
                    split_lane_id: effective_split_lane_id,
                    split_lane_name: effective_split_lane_name,
                    ..Default::default()
                },
            );

            rt.spawn(async move {
                let _task_reg_guard = task_reg_guard;
                let relay = tokio::select! {
                    biased;
                    _ = wait_udp_relay_cancelled(&mut cancel_rx) => {
                        remove_udp_relay_if_matching(&state_ref, &key, relay_id);
                        return;
                    }
                    res = Socks5UdpRelay::establish(&proxy, Duration::from_secs(4)) => {
                        match res {
                            Ok(r) => r,
                            Err(e) => {
                                if proxy.id == BUILTIN_MIHOMO_PROXY_ID {
                                    state_ref
                                        .counters
                                        .mihomo_proxy_connect_errors
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                debug!("SOCKS5 UDP ASSOCIATE failed: {}", e);
                                remove_udp_relay_if_matching(&state_ref, &key, relay_id);
                                return;
                            }
                        }
                    }
                };
                if *cancel_rx.borrow() {
                    remove_udp_relay_if_matching(&state_ref, &key, relay_id);
                    return;
                }
                if proxy.id == BUILTIN_MIHOMO_PROXY_ID {
                    if let Some(udp_port) = relay.local_udp_port().filter(|&p| p > 0) {
                        state_ref.event_sink.register_mihomo_flow_event(
                            "udp",
                            udp_port,
                            relay.relay_addr().port(),
                            udp_event_id,
                        );
                    }
                }
                let (rule_key, rule_name) = traffic_rule_identity(udp_rule_id, &udp_rule_name);
                let app_key = traffic_app_key(&udp_process_name, &udp_process_path);
                let traffic_target =
                    if udp_rule_id == SYSTEM_UPDATER_RULE_ID || default_fallback_warning {
                        None
                    } else {
                        udp_mihomo_target
                    };
                let traffic_guard = state_ref.traffic_stats.register_flow(
                    FlowProto::Udp,
                    relay.local_udp_port(),
                    rule_key,
                    rule_name,
                    app_key,
                    udp_process_name,
                    udp_process_path,
                    traffic_target,
                    udp_kill_switch,
                    None,
                );
                let mut recv_raw_buf = vec![0u8; 65535 + SOCKS5_UDP_HEADER_MAX_LEN];
                let mut send_scratch = Vec::with_capacity(1536);
                let mut inject_pkt_buf = Vec::with_capacity(1536);
                let mut recent_targets = std::collections::HashMap::<u16, Ipv4Addr>::new();
                recent_targets.insert(dst_port, dst_ip);
                let mut last_target_ip = Some(dst_ip);
                let mut prefer_inbound = false;
                loop {
                    match next_udp_relay_step_fair(
                        &mut cancel_rx,
                        &mut rx,
                        relay.wait_control_closed(),
                        tokio::time::timeout(
                            Duration::from_secs(60),
                            relay.recv_from_into_raw(&mut recv_raw_buf),
                        ),
                        &mut prefer_inbound,
                    )
                    .await
                    {
                        UdpRelayStep::Cancelled | UdpRelayStep::ControlClosed => break,
                        UdpRelayStep::Outbound(maybe_pkt) => match maybe_pkt {
                            Some((d_ip, d_port, data)) => {
                                if *cancel_rx.borrow() {
                                    break;
                                }
                                if recent_targets.len() >= 256 {
                                    recent_targets.clear();
                                }
                                recent_targets.insert(d_port, d_ip);
                                last_target_ip = Some(d_ip);
                                if relay
                                    .send_to_with_buf(
                                        &TargetAddr::Ip(IpAddr::V4(d_ip), d_port),
                                        &data,
                                        &mut send_scratch,
                                    )
                                    .await
                                    .is_ok()
                                {
                                    traffic_guard.add_up(data.len() as u64);
                                }
                            }
                            None => break,
                        },
                        UdpRelayStep::Inbound(res) => match res {
                            Ok(Ok((target_addr, payload_range))) => {
                                let payload = &recv_raw_buf[payload_range];
                                if 28 + payload.len() > u16::MAX as usize {
                                    continue;
                                }
                                traffic_guard.add_down(payload.len() as u64);
                                let remote_pair = match target_addr {
                                    TargetAddr::Ip(IpAddr::V4(remote_ip), remote_port) => {
                                        Some((remote_ip, remote_port))
                                    }
                                    TargetAddr::Domain(_, remote_port) => recent_targets
                                        .get(&remote_port)
                                        .copied()
                                        .or(last_target_ip)
                                        .map(|ip| (ip, remote_port)),
                                    _ => None,
                                };
                                if let Some((remote_ip, remote_port)) = remote_pair {
                                    build_ipv4_udp_packet_into(
                                        &mut inject_pkt_buf,
                                        remote_ip,
                                        remote_port,
                                        key.socket.client_ip,
                                        key.socket.client_port,
                                        payload,
                                    );
                                    let mut inject_addr = base_addr;
                                    inject_addr.set_outbound(false);
                                    inject_addr.set_impostor(true);
                                    inject_addr.network_mut().if_idx = if_idx;
                                    inject_addr.network_mut().sub_if_idx = sub_if_idx;
                                    api_ref.calc_checksums(
                                        &mut inject_pkt_buf,
                                        Some(&mut inject_addr),
                                        0,
                                    );
                                    if handle_ref.send(&inject_pkt_buf, &inject_addr).is_err() {
                                        state_ref
                                            .counters
                                            .network_send_errors
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                            Ok(Err(_)) | Err(_) => break,
                        },
                    }
                }
                remove_udp_relay_if_matching(&state_ref, &key, relay_id);
            });

            true
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn try_handle_ipv4_udp_dns(
    packet: &[u8],
    addr: &WinDivertAddress,
    ihl: usize,
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    dns_state: &RuntimeDnsState,
    cfg: &AppConfig,
    state: &Arc<SharedInterceptorState>,
    cached_udp_pid: &mut Option<UdpPidResolution>,
) -> Option<bool> {
    let payload = &packet[ihl + 8..];
    // Only intercept standard DNS queries (QR == 0); ignore DNS response packets
    if payload.len() < 12 || (payload[2] & 0x80) != 0 {
        return None;
    }

    let resolution = get_or_resolve_ipv4_udp_pid(cached_udp_pid, || {
        state.resolve_ipv4_udp_pid(src_ip, src_port, dst_ip, dst_port)
    });
    let UdpPidResolution::Resolved(pid) = resolution else {
        if should_drop_unknown_pid_dns(dns_state, IpAddr::V4(dst_ip), dst_port)
            || should_drop_unknown_pid_ipv4_udp(
                cfg,
                dns_state,
                dst_ip,
                dst_port,
                state.flow_layer_active.load(Ordering::Acquire),
                resolution,
                state.process_tree.active_run_protection(),
            )
        {
            state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
            state.emit_dns_event_rate_limited(
                0,
                "system".to_string(),
                String::new(),
                None,
                "UDP",
                dst_ip.to_string(),
                dst_port,
                parse_dns_query_name(payload),
                "KILL_SWITCH_DROP",
                Some("System DNS".to_string()),
                Some(
                    "Managed UDP/53 DNS query dropped: strict fail-closed on unresolved socket PID"
                        .into(),
                ),
            );
            return Some(true);
        }
        return None;
    };
    if state.is_ignored_pid(pid) {
        return Some(false);
    }

    let resolved_opt = state.resolve_pid_with_system_updater(pid, cfg, None);
    let eff_dns = evaluate_effective_dns_policy(state, cfg, pid, resolved_opt.as_ref());

    if let Some(RuleAction::Block) = eff_dns.action.as_ref() {
        state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
        if let Some(r) = resolved_opt {
            state.emit_dns_event_rate_limited(
                pid,
                r.exe_name,
                r.exe_path,
                r.root_process_name,
                "UDP",
                dst_ip.to_string(),
                dst_port,
                parse_dns_query_name(payload),
                "BLOCK",
                Some(r.rule.name),
                None,
            );
        } else if eff_dns.is_default_policy {
            let id = state.process_tree.get_cached_process_identity(pid);
            state.emit_default_policy_event_rate_limited(
                pid,
                id.exe_name,
                id.exe_path,
                "UDP",
                dst_ip.to_string(),
                dst_port,
                "DEFAULT_BLOCK",
                Some(DEFAULT_POLICY_RULE_NAME.to_string()),
                Some("Blocked by default application policy".into()),
            );
        }
        return Some(true);
    }

    let dns_port = match decide_ipv4_dns_53(
        dns_state,
        eff_dns.action.as_ref(),
        eff_dns.kill_switch,
        eff_dns.rule_direct_blocked,
    ) {
        DnsPort53Decision::PassThrough => {
            return if matches!(eff_dns.action, Some(RuleAction::Proxy { .. })) {
                None
            } else {
                Some(false)
            };
        }
        DnsPort53Decision::BlockKillSwitch => {
            let (proc_name, proc_path, root_proc, rule_name) = match resolved_opt {
                Some(r) => (
                    r.exe_name,
                    r.exe_path,
                    r.root_process_name,
                    Some(r.rule.name),
                ),
                None => (
                    "system".to_string(),
                    String::new(),
                    None,
                    Some("System DNS".to_string()),
                ),
            };
            state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
            state.emit_dns_event_rate_limited(
                pid,
                proc_name,
                proc_path,
                root_proc,
                "UDP",
                dst_ip.to_string(),
                dst_port,
                parse_dns_query_name(payload),
                "KILL_SWITCH_DROP",
                rule_name,
                Some("Managed UDP/53 DNS query dropped by Fail-Closed DNS Kill Switch".into()),
            );
            return Some(true);
        }
        DnsPort53Decision::Proxy(port) => port,
    };

    let drop_managed_dns = |detail: &str| -> Option<bool> {
        state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
        let (proc_name, proc_path, root_proc, rule_name) = match resolved_opt.as_ref() {
            Some(r) => (
                r.exe_name.clone(),
                r.exe_path.clone(),
                r.root_process_name.clone(),
                Some(r.rule.name.clone()),
            ),
            None if eff_dns.is_default_policy => {
                let id = state.process_tree.get_cached_process_identity(pid);
                (
                    id.exe_name,
                    id.exe_path,
                    None,
                    Some(DEFAULT_POLICY_RULE_NAME.to_string()),
                )
            }
            None => (
                "system".to_string(),
                String::new(),
                None,
                Some("System DNS".to_string()),
            ),
        };
        state.emit_dns_event_rate_limited(
            pid,
            proc_name,
            proc_path,
            root_proc,
            "UDP",
            dst_ip.to_string(),
            dst_port,
            parse_dns_query_name(payload),
            "PROXY_ERROR",
            rule_name,
            Some(detail.to_string()),
        );
        Some(true)
    };

    if state.dns_inflight.len() >= 4096 {
        return drop_managed_dns("Managed UDP/53 DNS query dropped: inflight table full");
    }

    let tx_guard = state.dns_forward_tx.read().unwrap();
    let Some(sender) = tx_guard.as_ref() else {
        return drop_managed_dns("Managed UDP/53 DNS query dropped: DNS forwarder unavailable");
    };

    let orig_tx_id = u16::from_be_bytes([payload[0], payload[1]]);
    let net = addr.network();
    let entry_data = DnsInflightEntry {
        orig_tx_id,
        expected_dns_port: dns_port,
        client_ip: src_ip,
        client_port: src_port,
        orig_dns_ip: dst_ip,
        orig_dns_port: dst_port,
        if_idx: net.if_idx,
        sub_if_idx: net.sub_if_idx,
        reply_outbound: false,
        rule_id: resolved_opt.as_ref().map(|r| r.rule.id),
        created_at: Instant::now(),
    };
    let mut allocated_tx_id = None;
    for _ in 0..64 {
        let candidate = state.next_dns_tx_id.fetch_add(1, Ordering::Relaxed);
        if let Entry::Vacant(vacant) = state.dns_inflight.entry(candidate) {
            vacant.insert(entry_data);
            allocated_tx_id = Some(candidate);
            break;
        }
    }
    let Some(proxy_tx_id) = allocated_tx_id else {
        return drop_managed_dns("Managed UDP/53 DNS query dropped: no vacant DNS transaction ID");
    };

    if sender
        .try_send(PendingDnsUdpQuery {
            proxy_tx_id,
            dns_port,
            payload: payload.to_vec(),
        })
        .is_err()
    {
        state.dns_inflight.remove(&proxy_tx_id);
        return drop_managed_dns(
            "Managed UDP/53 DNS query dropped: DNS forwarding queue full or closed",
        );
    }

    state.counters.total_connections.fetch_add(1, Ordering::Relaxed);
    state.counters.total_proxied.fetch_add(1, Ordering::Relaxed);

    let (proc_name, proc_path, root_proc, rule_name) = match resolved_opt {
        Some(r) => (
            r.exe_name,
            r.exe_path,
            r.root_process_name,
            Some(r.rule.name),
        ),
        None if eff_dns.is_default_policy => {
            let id = state.process_tree.get_cached_process_identity(pid);
            (
                id.exe_name,
                id.exe_path,
                None,
                Some(DEFAULT_POLICY_RULE_NAME.to_string()),
            )
        }
        None => (
            "system".to_string(),
            String::new(),
            None,
            Some("System DNS".to_string()),
        ),
    };
    state.emit_dns_event_rate_limited(
        pid,
        proc_name,
        proc_path,
        root_proc,
        "UDP",
        dst_ip.to_string(),
        dst_port,
        parse_dns_query_name(payload),
        "DNS_PROXY",
        rule_name,
        None,
    );
    Some(true)
}

#[allow(clippy::too_many_arguments)]
fn try_handle_ipv4_udp_doq_block(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    dns_state: &RuntimeDnsState,
    cfg: &AppConfig,
    state: &Arc<SharedInterceptorState>,
    cached_udp_pid: &mut Option<UdpPidResolution>,
) -> Option<bool> {
    let resolution = get_or_resolve_ipv4_udp_pid(cached_udp_pid, || {
        state.resolve_ipv4_udp_pid(src_ip, src_port, dst_ip, dst_port)
    });
    let UdpPidResolution::Resolved(pid) = resolution else {
        if should_drop_unknown_pid_dns(dns_state, IpAddr::V4(dst_ip), dst_port)
            || should_drop_unknown_pid_ipv4_udp(
                cfg,
                dns_state,
                dst_ip,
                dst_port,
                state.flow_layer_active.load(Ordering::Acquire),
                resolution,
                state.process_tree.active_run_protection(),
            )
        {
            state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
            state.emit_dns_event_rate_limited(
                0,
                "system".to_string(),
                String::new(),
                None,
                "UDP",
                dst_ip.to_string(),
                dst_port,
                None,
                "KILL_SWITCH_DROP",
                Some("System DNS".to_string()),
                Some("DoQ (UDP/853) blocked: strict fail-closed on unresolved socket PID".into()),
            );
            return Some(true);
        }
        return None;
    };
    if state.is_ignored_pid(pid) {
        return Some(false);
    }
    let resolved_opt = state.resolve_pid_with_system_updater(pid, cfg, None);
    let eff_dns = evaluate_effective_dns_policy(state, cfg, pid, resolved_opt.as_ref());
    let decision = should_block_dot_853(
        dns_state,
        eff_dns.action.as_ref(),
        eff_dns.kill_switch,
        eff_dns.rule_direct_blocked,
    )?;
    let (proc_name, proc_path, root_proc, rule_name) = match resolved_opt {
        Some(r) => (
            r.exe_name,
            r.exe_path,
            r.root_process_name,
            Some(r.rule.name),
        ),
        None if eff_dns.is_default_policy => {
            let id = state.process_tree.get_cached_process_identity(pid);
            (
                id.exe_name,
                id.exe_path,
                None,
                Some(DEFAULT_POLICY_RULE_NAME.to_string()),
            )
        }
        None => (
            "system".to_string(),
            String::new(),
            None,
            Some("System DNS".to_string()),
        ),
    };
    let reason = if decision == "KILL_SWITCH_DROP" {
        "DoQ (UDP/853) blocked by Fail-Closed DNS Kill Switch"
    } else {
        "DoQ (UDP/853) blocked to enforce managed DNS proxy"
    };
    state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
    state.emit_dns_event_rate_limited(
        pid,
        proc_name,
        proc_path,
        root_proc,
        "UDP",
        dst_ip.to_string(),
        dst_port,
        None,
        decision,
        rule_name,
        Some(reason.into()),
    );
    Some(true)
}

fn match_tcp_v4_rows<I>(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    rows: I,
) -> TcpV4TableMatch
where
    I: IntoIterator<Item = (Ipv4Addr, u16, Ipv4Addr, u16, u32, u32)>,
{
    const MIB_TCP_STATE_CLOSED: u32 = 1;
    const MIB_TCP_STATE_LISTEN: u32 = 2;
    const MIB_TCP_STATE_TIME_WAIT: u32 = 11;

    let mut exact_local_pid: Option<u32> = None;
    let mut exact_local_ambiguous = false;
    let mut exact_wildcard_pid: Option<u32> = None;
    let mut exact_wildcard_ambiguous = false;
    let mut local_only_pid: Option<u32> = None;
    let mut local_only_ambiguous = false;

    for (l_ip, l_port, r_ip, r_port, tcp_state, pid) in rows {
        if pid == 0 || l_port != src_port {
            continue;
        }
        let exact_local = l_ip == src_ip;
        if !exact_local && !l_ip.is_unspecified() {
            continue;
        }
        if r_ip == dst_ip && r_port == dst_port {
            if exact_local {
                match exact_local_pid {
                    None => exact_local_pid = Some(pid),
                    Some(prev) if prev != pid => exact_local_ambiguous = true,
                    Some(_) => {}
                }
            } else {
                match exact_wildcard_pid {
                    None => exact_wildcard_pid = Some(pid),
                    Some(prev) if prev != pid => exact_wildcard_ambiguous = true,
                    Some(_) => {}
                }
            }
        } else if r_ip.is_unspecified()
            && r_port == 0
            && tcp_state != MIB_TCP_STATE_CLOSED
            && tcp_state != MIB_TCP_STATE_LISTEN
            && tcp_state != MIB_TCP_STATE_TIME_WAIT
        {
            match local_only_pid {
                None => local_only_pid = Some(pid),
                Some(prev) if prev != pid => local_only_ambiguous = true,
                Some(_) => {}
            }
        }
    }

    if exact_local_ambiguous {
        return TcpV4TableMatch::Ambiguous;
    }
    if let Some(pid) = exact_local_pid {
        return TcpV4TableMatch::Exact(pid);
    }
    if exact_wildcard_ambiguous {
        return TcpV4TableMatch::Ambiguous;
    }
    if let Some(pid) = exact_wildcard_pid {
        return TcpV4TableMatch::Wildcard(pid);
    }
    if local_only_ambiguous {
        return TcpV4TableMatch::Ambiguous;
    }
    if let Some(pid) = local_only_pid {
        return TcpV4TableMatch::LocalOnly(pid);
    }
    TcpV4TableMatch::NotFound
}

fn lookup_tcp_pid_v4_with<F>(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    fetch: F,
) -> TcpV4TableMatch
where
    F: FnMut(*mut c_void, &mut u32) -> u32,
{
    let Ok(buf) = query_win32_table_with_retry(fetch) else {
        return TcpV4TableMatch::TableQueryFailed;
    };
    if buf.is_empty() {
        return TcpV4TableMatch::NotFound;
    }
    let buf_bytes = buf.len() * std::mem::size_of::<u32>();
    if buf_bytes < std::mem::size_of::<u32>() {
        return TcpV4TableMatch::TableQueryFailed;
    }
    let count = buf[0] as usize;
    if count == 0 {
        return TcpV4TableMatch::NotFound;
    }
    let max_rows =
        (buf_bytes - std::mem::size_of::<u32>()) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    if count > max_rows {
        return TcpV4TableMatch::TableQueryFailed;
    }
    unsafe {
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);

        match_tcp_v4_rows(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            rows.iter().map(|row| {
                (
                    Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()),
                    u16::from_be(row.dwLocalPort as u16),
                    Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()),
                    u16::from_be(row.dwRemotePort as u16),
                    row.dwState,
                    row.dwOwningPid,
                )
            }),
        )
    }
}

fn lookup_tcp_pid_v4(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> TcpV4TableMatch {
    lookup_tcp_pid_v4_with(src_ip, src_port, dst_ip, dst_port, |ptr, size| unsafe {
        GetExtendedTcpTable(
            ptr,
            size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    })
}

fn match_tcp_v6_rows<I>(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    rows: I,
) -> Ipv6PidResolution
where
    I: IntoIterator<Item = (Ipv6Addr, u16, Ipv6Addr, u16, u32)>,
{
    let mut exact_pid: Option<u32> = None;
    let mut exact_ambiguous = false;
    let mut wildcard_pid: Option<u32> = None;
    let mut wildcard_ambiguous = false;

    for (l_ip, l_port, r_ip, r_port, pid) in rows {
        if pid == 0 || l_port != src_port || r_ip != dst_ip || r_port != dst_port {
            continue;
        }
        if l_ip == src_ip {
            match exact_pid {
                None => exact_pid = Some(pid),
                Some(prev) if prev != pid => exact_ambiguous = true,
                Some(_) => {}
            }
        } else if l_ip.is_unspecified() {
            match wildcard_pid {
                None => wildcard_pid = Some(pid),
                Some(prev) if prev != pid => wildcard_ambiguous = true,
                Some(_) => {}
            }
        }
    }

    if exact_ambiguous {
        Ipv6PidResolution::Ambiguous
    } else if let Some(pid) = exact_pid {
        Ipv6PidResolution::Resolved(pid)
    } else if wildcard_ambiguous {
        Ipv6PidResolution::Ambiguous
    } else if let Some(pid) = wildcard_pid {
        Ipv6PidResolution::Resolved(pid)
    } else {
        Ipv6PidResolution::NotFound
    }
}

fn lookup_tcp_pid_v6_with<F>(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    fetch: F,
) -> Ipv6PidResolution
where
    F: FnMut(*mut c_void, &mut u32) -> u32,
{
    let Ok(buf) = query_win32_table_with_retry(fetch) else {
        return Ipv6PidResolution::TableQueryFailed;
    };
    if buf.is_empty() {
        return Ipv6PidResolution::NotFound;
    }
    let buf_bytes = buf.len() * std::mem::size_of::<u32>();
    if buf_bytes < std::mem::size_of::<u32>() {
        return Ipv6PidResolution::TableQueryFailed;
    }
    let count = buf[0] as usize;
    if count == 0 {
        return Ipv6PidResolution::NotFound;
    }
    let max_rows =
        (buf_bytes - std::mem::size_of::<u32>()) / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
    if count > max_rows {
        return Ipv6PidResolution::TableQueryFailed;
    }
    unsafe {
        let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);
        match_tcp_v6_rows(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            rows.iter().map(|row| {
                (
                    Ipv6Addr::from(row.ucLocalAddr),
                    u16::from_be(row.dwLocalPort as u16),
                    Ipv6Addr::from(row.ucRemoteAddr),
                    u16::from_be(row.dwRemotePort as u16),
                    row.dwOwningPid,
                )
            }),
        )
    }
}

fn lookup_tcp_pid_v6(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
) -> Ipv6PidResolution {
    lookup_tcp_pid_v6_with(src_ip, src_port, dst_ip, dst_port, |ptr, size_ptr| unsafe {
        GetExtendedTcpTable(
            ptr,
            size_ptr,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    })
}

const MAX_WIN32_TABLE_RETRIES: usize = 5;
const WIN32_TABLE_HEADROOM_BYTES: usize = 1024;
const MAX_WIN32_TABLE_BYTES: usize = 64 * 1024 * 1024;

/// Calls a Windows `GetExtended*Table` API with bounded retries on `ERROR_INSUFFICIENT_BUFFER`.
///
/// Returns `Ok(Vec::new())` when the API reports `ERROR_NO_DATA` (confirmed empty table),
/// `Ok(buf)` (4-byte aligned `u32` buffer) on `NO_ERROR`, or `Err(win32_error)` on any failure.
fn query_win32_table_with_retry<F>(mut fetch: F) -> std::result::Result<Vec<u32>, u32>
where
    F: FnMut(*mut c_void, &mut u32) -> u32,
{
    let mut size: u32 = 0;
    let first_res = fetch(std::ptr::null_mut(), &mut size);
    if first_res == ERROR_NO_DATA {
        return Ok(Vec::new());
    }
    if first_res != ERROR_INSUFFICIENT_BUFFER || size == 0 {
        return Err(if first_res == NO_ERROR {
            ERROR_INVALID_DATA
        } else {
            first_res
        });
    }

    for _attempt in 0..MAX_WIN32_TABLE_RETRIES {
        let alloc_bytes = (size as usize).saturating_add(WIN32_TABLE_HEADROOM_BYTES);
        if alloc_bytes > MAX_WIN32_TABLE_BYTES {
            return Err(ERROR_NOT_ENOUGH_MEMORY);
        }
        let word_count = alloc_bytes.div_ceil(std::mem::size_of::<u32>());
        let mut buf = vec![0u32; word_count];
        let buf_bytes = buf.len() * std::mem::size_of::<u32>();
        let mut buf_size = u32::try_from(buf_bytes).map_err(|_| ERROR_NOT_ENOUGH_MEMORY)?;

        let res = fetch(buf.as_mut_ptr() as *mut c_void, &mut buf_size);
        match res {
            NO_ERROR => return Ok(buf),
            ERROR_NO_DATA => return Ok(Vec::new()),
            ERROR_INSUFFICIENT_BUFFER => {
                if buf_size == 0 {
                    return Err(ERROR_INSUFFICIENT_BUFFER);
                }
                size = buf_size.max(size.saturating_add(WIN32_TABLE_HEADROOM_BYTES as u32));
            }
            other => return Err(other),
        }
    }

    Err(ERROR_INSUFFICIENT_BUFFER)
}

fn collect_kernel_v4_udp_candidates_with<F>(
    src_ip: Ipv4Addr,
    src_port: u16,
    fetch: F,
) -> std::result::Result<UdpCandidateSet, u32>
where
    F: FnMut(*mut c_void, &mut u32) -> u32,
{
    let buf = query_win32_table_with_retry(fetch)?;
    let mut candidates = UdpCandidateSet::default();
    if buf.is_empty() {
        return Ok(candidates);
    }
    let buf_bytes = buf.len() * std::mem::size_of::<u32>();
    if buf_bytes < std::mem::size_of::<u32>() {
        return Err(ERROR_INVALID_DATA);
    }
    let count = buf[0] as usize;
    if count == 0 {
        return Ok(candidates);
    }
    let max_rows =
        (buf_bytes - std::mem::size_of::<u32>()) / std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
    if count > max_rows {
        return Err(ERROR_INVALID_DATA);
    }
    unsafe {
        let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);

        for row in rows {
            let l_port = u16::from_be(row.dwLocalPort as u16);
            if l_port != src_port {
                continue;
            }
            let l_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            if l_ip == src_ip || l_ip.is_unspecified() {
                candidates.record_v4_pid(row.dwOwningPid);
            }
        }
    }
    Ok(candidates)
}

fn collect_kernel_v4_udp_candidates(
    src_ip: Ipv4Addr,
    src_port: u16,
) -> std::result::Result<UdpCandidateSet, u32> {
    collect_kernel_v4_udp_candidates_with(src_ip, src_port, |ptr, size_ptr| unsafe {
        GetExtendedUdpTable(ptr, size_ptr, 0, AF_INET as u32, UDP_TABLE_OWNER_PID, 0)
    })
}

fn aggregate_kernel_ipv4_udp_tables(
    v4_res: std::result::Result<UdpCandidateSet, u32>,
    v6_res: std::result::Result<UdpCandidateSet, u32>,
) -> UdpPidResolution {
    let (Ok(mut v4), Ok(v6)) = (v4_res, v6_res) else {
        return UdpPidResolution::TableQueryFailed;
    };
    v4.merge(v6);
    v4.finalize()
}

fn lookup_kernel_ipv4_udp_pid(src_ip: Ipv4Addr, src_port: u16) -> UdpPidResolution {
    let v4_res = collect_kernel_v4_udp_candidates(src_ip, src_port);
    let v6_res = collect_kernel_v6_udp_candidates_for_v4(src_ip, src_port);
    aggregate_kernel_ipv4_udp_tables(v4_res, v6_res)
}

fn match_udp_v6_rows<I>(src_ip: Ipv6Addr, src_port: u16, rows: I) -> Ipv6PidResolution
where
    I: IntoIterator<Item = (Ipv6Addr, u16, u32)>,
{
    let mut candidate_pid: Option<u32> = None;
    let mut ambiguous = false;
    for (l_ip, l_port, pid) in rows {
        if pid == 0 || l_port != src_port {
            continue;
        }
        if l_ip == src_ip || l_ip.is_unspecified() {
            match candidate_pid {
                None => candidate_pid = Some(pid),
                Some(prev) if prev != pid => ambiguous = true,
                Some(_) => {}
            }
        }
    }
    if ambiguous {
        Ipv6PidResolution::Ambiguous
    } else if let Some(pid) = candidate_pid {
        Ipv6PidResolution::Resolved(pid)
    } else {
        Ipv6PidResolution::NotFound
    }
}

fn lookup_udp_pid_v6_with<F>(src_ip: Ipv6Addr, src_port: u16, fetch: F) -> Ipv6PidResolution
where
    F: FnMut(*mut c_void, &mut u32) -> u32,
{
    let Ok(buf) = query_win32_table_with_retry(fetch) else {
        return Ipv6PidResolution::TableQueryFailed;
    };
    if buf.is_empty() {
        return Ipv6PidResolution::NotFound;
    }
    let buf_bytes = buf.len() * std::mem::size_of::<u32>();
    if buf_bytes < std::mem::size_of::<u32>() {
        return Ipv6PidResolution::TableQueryFailed;
    }
    let count = buf[0] as usize;
    if count == 0 {
        return Ipv6PidResolution::NotFound;
    }
    let max_rows =
        (buf_bytes - std::mem::size_of::<u32>()) / std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
    if count > max_rows {
        return Ipv6PidResolution::TableQueryFailed;
    }
    unsafe {
        let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);
        match_udp_v6_rows(
            src_ip,
            src_port,
            rows.iter().map(|row| {
                (
                    Ipv6Addr::from(row.ucLocalAddr),
                    u16::from_be(row.dwLocalPort as u16),
                    row.dwOwningPid,
                )
            }),
        )
    }
}

fn lookup_udp_pid_v6(src_ip: Ipv6Addr, src_port: u16) -> Ipv6PidResolution {
    lookup_udp_pid_v6_with(src_ip, src_port, |ptr, size_ptr| unsafe {
        GetExtendedUdpTable(ptr, size_ptr, 0, AF_INET6 as u32, UDP_TABLE_OWNER_PID, 0)
    })
}

fn match_dual_stack_tcp_v4_rows<I>(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    rows: I,
) -> DualStackTcpTableMatch
where
    I: IntoIterator<Item = (Ipv6Addr, u16, Ipv6Addr, u16, u32)>,
{
    let mut exact_pid: Option<u32> = None;
    let mut exact_ambiguous = false;
    let mut wildcard_pid: Option<u32> = None;
    let mut wildcard_ambiguous = false;

    for (l_ip6, l_port, r_ip6, r_port, pid) in rows {
        if pid == 0 || l_port != src_port || r_port != dst_port {
            continue;
        }
        if r_ip6.to_ipv4_mapped() != Some(dst_ip) {
            continue;
        }
        if l_ip6.to_ipv4_mapped() == Some(src_ip) {
            match exact_pid {
                None => exact_pid = Some(pid),
                Some(prev) if prev != pid => exact_ambiguous = true,
                Some(_) => {}
            }
        } else if l_ip6.is_unspecified() {
            match wildcard_pid {
                None => wildcard_pid = Some(pid),
                Some(prev) if prev != pid => wildcard_ambiguous = true,
                Some(_) => {}
            }
        }
    }
    if exact_ambiguous {
        DualStackTcpTableMatch::Ambiguous
    } else if let Some(pid) = exact_pid {
        DualStackTcpTableMatch::Exact(pid)
    } else if wildcard_ambiguous {
        DualStackTcpTableMatch::Ambiguous
    } else if let Some(pid) = wildcard_pid {
        DualStackTcpTableMatch::Wildcard(pid)
    } else {
        DualStackTcpTableMatch::NotFound
    }
}

fn lookup_dual_stack_tcp_pid_for_v4_with<F>(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    fetch: F,
) -> DualStackTcpTableMatch
where
    F: FnMut(*mut c_void, &mut u32) -> u32,
{
    let Ok(buf) = query_win32_table_with_retry(fetch) else {
        return DualStackTcpTableMatch::TableQueryFailed;
    };
    if buf.is_empty() {
        return DualStackTcpTableMatch::NotFound;
    }
    let buf_bytes = buf.len() * std::mem::size_of::<u32>();
    if buf_bytes < std::mem::size_of::<u32>() {
        return DualStackTcpTableMatch::TableQueryFailed;
    }
    let count = buf[0] as usize;
    if count == 0 {
        return DualStackTcpTableMatch::NotFound;
    }
    let max_rows =
        (buf_bytes - std::mem::size_of::<u32>()) / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
    if count > max_rows {
        return DualStackTcpTableMatch::TableQueryFailed;
    }
    unsafe {
        let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);

        match_dual_stack_tcp_v4_rows(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            rows.iter().map(|row| {
                (
                    Ipv6Addr::from(row.ucLocalAddr),
                    u16::from_be(row.dwLocalPort as u16),
                    Ipv6Addr::from(row.ucRemoteAddr),
                    u16::from_be(row.dwRemotePort as u16),
                    row.dwOwningPid,
                )
            }),
        )
    }
}

fn lookup_dual_stack_tcp_pid_for_v4(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> DualStackTcpTableMatch {
    lookup_dual_stack_tcp_pid_for_v4_with(src_ip, src_port, dst_ip, dst_port, |ptr, size| unsafe {
        GetExtendedTcpTable(
            ptr,
            size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    })
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DualStackUdpLookup {
    Found(u32),
    Ambiguous,
    UnverifiedWildcardV6,
    TableQueryFailed,
    NotFound,
}

fn collect_kernel_v6_udp_candidates_for_v4_with<F>(
    src_ip: Ipv4Addr,
    src_port: u16,
    fetch: F,
) -> std::result::Result<UdpCandidateSet, u32>
where
    F: FnMut(*mut c_void, &mut u32) -> u32,
{
    let buf = query_win32_table_with_retry(fetch)?;
    let mut candidates = UdpCandidateSet::default();
    if buf.is_empty() {
        return Ok(candidates);
    }
    let buf_bytes = buf.len() * std::mem::size_of::<u32>();
    if buf_bytes < std::mem::size_of::<u32>() {
        return Err(ERROR_INVALID_DATA);
    }
    let count = buf[0] as usize;
    if count == 0 {
        return Ok(candidates);
    }
    let max_rows =
        (buf_bytes - std::mem::size_of::<u32>()) / std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
    if count > max_rows {
        return Err(ERROR_INVALID_DATA);
    }
    unsafe {
        let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);

        for row in rows {
            let l_port = u16::from_be(row.dwLocalPort as u16);
            if l_port != src_port {
                continue;
            }
            let l_ip6 = Ipv6Addr::from(row.ucLocalAddr);
            if l_ip6.is_unspecified() {
                candidates.record_wildcard_v6_pid(row.dwOwningPid);
                continue;
            }
            // Only accept explicit IPv4-mapped addresses (`::ffff:v4` or `::ffff:0.0.0.0`).
            // Specific pure-IPv6 addresses (`::1`, `fe80::...`, etc.) cannot emit IPv4 packets.
            let Some(mapped_v4) = l_ip6.to_ipv4_mapped() else {
                continue;
            };
            if mapped_v4 == src_ip || mapped_v4.is_unspecified() {
                candidates.record_v4_pid(row.dwOwningPid);
            }
        }
    }
    Ok(candidates)
}

fn collect_kernel_v6_udp_candidates_for_v4(
    src_ip: Ipv4Addr,
    src_port: u16,
) -> std::result::Result<UdpCandidateSet, u32> {
    collect_kernel_v6_udp_candidates_for_v4_with(src_ip, src_port, |ptr, size_ptr| unsafe {
        GetExtendedUdpTable(ptr, size_ptr, 0, AF_INET6 as u32, UDP_TABLE_OWNER_PID, 0)
    })
}

#[cfg(test)]
fn lookup_dual_stack_udp_pid_for_v4(src_ip: Ipv4Addr, src_port: u16) -> DualStackUdpLookup {
    match collect_kernel_v6_udp_candidates_for_v4(src_ip, src_port) {
        Err(_) => DualStackUdpLookup::TableQueryFailed,
        Ok(candidates) => match candidates.finalize() {
            UdpPidResolution::Resolved(pid) => DualStackUdpLookup::Found(pid),
            UdpPidResolution::Ambiguous => DualStackUdpLookup::Ambiguous,
            UdpPidResolution::UnverifiedWildcardV6 => DualStackUdpLookup::UnverifiedWildcardV6,
            UdpPidResolution::TableQueryFailed => DualStackUdpLookup::TableQueryFailed,
            UdpPidResolution::NotFound => DualStackUdpLookup::NotFound,
        },
    }
}

fn build_ipv4_udp_packet_into(
    out: &mut Vec<u8>,
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    out.clear();
    out.reserve(total_len);
    out.resize(28, 0);
    out[0] = 0x45;
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[8] = 64;
    out[9] = 17;
    out[12..16].copy_from_slice(&src_ip.octets());
    out[16..20].copy_from_slice(&dst_ip.octets());
    out[20..22].copy_from_slice(&src_port.to_be_bytes());
    out[22..24].copy_from_slice(&dst_port.to_be_bytes());
    out[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    out.extend_from_slice(payload);
    recalc_ipv4_checksums_in_place(out);
}

fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(28 + payload.len());
    build_ipv4_udp_packet_into(&mut pkt, src_ip, src_port, dst_ip, dst_port, payload);
    pkt
}

async fn run_tcp_relay_acceptor(
    listener: TcpListener,
    relay_port: u16,
    state: Arc<SharedInterceptorState>,
    running: Arc<AtomicBool>,
) {
    while running.load(Ordering::Relaxed) {
        let Ok((stream, peer)) = listener.accept().await else {
            break;
        };
        let state_ref = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(e) = handle_relayed_tcp(stream, peer, relay_port, state_ref).await {
                debug!("Relayed TCP flow ended with error: {}", e);
            }
        });
    }
}

const NAT_CLEANUP_DROP_DELAY: Duration = Duration::from_secs(3);

struct NatFlowCleanupGuard {
    nat_table: Arc<NatTable>,
    key: NatKey,
    flow_id: u64,
    lifecycle: Arc<FlowLifecycleState>,
    my_gen: u64,
    drop_delay: Duration,
    armed: bool,
}

impl NatFlowCleanupGuard {
    fn try_attach(nat_table: Arc<NatTable>, key: NatKey, flow: &NatFlowEntry) -> Option<Self> {
        let my_gen = flow.lifecycle.try_attach()?;
        Some(Self {
            nat_table,
            key,
            flow_id: flow.flow_id,
            lifecycle: Arc::clone(&flow.lifecycle),
            my_gen,
            drop_delay: NAT_CLEANUP_DROP_DELAY,
            armed: true,
        })
    }

    fn finish_with_delay(mut self, delay: Duration) {
        self.armed = false;
        if !self.lifecycle.mark_closing_if_gen(self.my_gen) {
            return;
        }
        let nat_ref = Arc::clone(&self.nat_table);
        let key = self.key;
        let flow_id = self.flow_id;
        let lifecycle = Arc::clone(&self.lifecycle);
        let my_gen = self.my_gen;
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            if !nat_ref.finish_close_and_remove_if_flow_id(&key, flow_id, my_gen) {
                let _ = lifecycle.finish_close_if_gen(my_gen);
            }
        });
    }
}

impl Drop for NatFlowCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            if !self.lifecycle.mark_closing_if_gen(self.my_gen) {
                return;
            }
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                let nat_ref = Arc::clone(&self.nat_table);
                let key = self.key;
                let flow_id = self.flow_id;
                let lifecycle = Arc::clone(&self.lifecycle);
                let my_gen = self.my_gen;
                let delay = self.drop_delay;
                rt.spawn(async move {
                    tokio::time::sleep(delay).await;
                    if !nat_ref.finish_close_and_remove_if_flow_id(&key, flow_id, my_gen) {
                        let _ = lifecycle.finish_close_if_gen(my_gen);
                    }
                });
            } else if !self
                .nat_table
                .finish_close_and_remove_if_flow_id(&self.key, self.flow_id, self.my_gen)
            {
                let _ = self.lifecycle.finish_close_if_gen(self.my_gen);
            }
        }
    }
}

fn traffic_rule_identity(rule_id: Uuid, rule_name: &str) -> (String, String) {
    if rule_id == SYSTEM_UPDATER_RULE_ID {
        (
            TRAFFIC_SYSTEM_UPDATER_KEY.to_string(),
            TRAFFIC_SYSTEM_UPDATER_KEY.to_string(),
        )
    } else if is_run_session_id(rule_id) {
        (
            TRAFFIC_RUN_SESSION_KEY.to_string(),
            TRAFFIC_RUN_SESSION_KEY.to_string(),
        )
    } else if rule_id == DEFAULT_POLICY_RULE_ID {
        (
            TRAFFIC_DEFAULT_POLICY_KEY.to_string(),
            TRAFFIC_DEFAULT_POLICY_KEY.to_string(),
        )
    } else {
        (rule_id.to_string(), rule_name.to_string())
    }
}

fn traffic_app_key(process_name: &str, process_path: &str) -> String {
    let trimmed_path = process_path.trim();
    if !trimmed_path.is_empty() {
        trimmed_path.replace('/', "\\").to_ascii_lowercase()
    } else {
        process_name.trim().to_ascii_lowercase()
    }
}

struct CountingStream<S> {
    inner: S,
    counters: Arc<FlowByteCounters>,
}

impl<S> CountingStream<S> {
    fn new(inner: S, counters: Arc<FlowByteCounters>) -> Self {
        Self { inner, counters }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, std::task::Poll::Ready(Ok(()))) {
            let delta = buf.filled().len().saturating_sub(before);
            self.counters.add_down(delta as u64);
        }
        res
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let res = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &res {
            self.counters.add_up(*n as u64);
        }
        res
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let res = std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let std::task::Poll::Ready(Ok(n)) = &res {
            self.counters.add_up(*n as u64);
        }
        res
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct WslFlowCleanupGuard {
    state: Arc<SharedInterceptorState>,
    flow: WslNatFlowEntry,
    my_gen: u64,
    drop_delay: Duration,
    armed: bool,
}

impl WslFlowCleanupGuard {
    fn try_attach(state: Arc<SharedInterceptorState>, flow: &WslNatFlowEntry) -> Option<Self> {
        let my_gen = flow.lifecycle.try_attach()?;
        Some(Self {
            state,
            flow: flow.clone(),
            my_gen,
            drop_delay: NAT_CLEANUP_DROP_DELAY,
            armed: true,
        })
    }

    fn finish_with_delay(mut self, delay: Duration) {
        self.armed = false;
        if !self.flow.lifecycle.mark_closing_if_gen(self.my_gen) {
            return;
        }
        let state = Arc::clone(&self.state);
        let flow = self.flow.clone();
        let my_gen = self.my_gen;
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let _ = state
                .wsl
                .nat_table
                .finish_close_and_remove_if_flow_id(&flow, my_gen);
        });
    }
}

impl Drop for WslFlowCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            if !self.flow.lifecycle.mark_closing_if_gen(self.my_gen) {
                return;
            }
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                let state = Arc::clone(&self.state);
                let flow = self.flow.clone();
                let my_gen = self.my_gen;
                let delay = self.drop_delay;
                rt.spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = state
                        .wsl
                        .nat_table
                        .finish_close_and_remove_if_flow_id(&flow, my_gen);
                });
            } else {
                let _ = self
                    .state
                    .wsl
                    .nat_table
                    .finish_close_and_remove_if_flow_id(&self.flow, self.my_gen);
            }
        }
    }
}

fn wsl_runtime_signature_matches(
    engine_enabled: bool,
    wsl_enabled: bool,
    current_port: Option<u16>,
    expected_port: Option<u16>,
    current_route: Option<SystemUpdaterRuntimeRoute>,
    expected_route: Option<SystemUpdaterRuntimeRoute>,
    healthy: bool,
) -> bool {
    engine_enabled
        && wsl_enabled
        && current_port == expected_port
        && current_route == expected_route
        && healthy
}

fn is_wsl_runtime_authorized(
    state: &SharedInterceptorState,
    expected_port: Option<u16>,
    expected_route: Option<SystemUpdaterRuntimeRoute>,
) -> bool {
    let (engine_enabled, wsl_enabled) = {
        let cfg = state.config.read().unwrap();
        (cfg.engine_enabled, cfg.wsl_proxy.enabled)
    };
    let current_port = *state.wsl.mihomo_port.read().unwrap();
    let current_route = *state.wsl.mihomo_route.read().unwrap();
    let healthy = state
        .health
        .read()
        .unwrap()
        .get(&BUILTIN_MIHOMO_PROXY_ID)
        .map(|h| h.healthy)
        .unwrap_or(false);
    wsl_runtime_signature_matches(
        engine_enabled,
        wsl_enabled,
        current_port,
        expected_port,
        current_route,
        expected_route,
        healthy,
    )
}

fn is_wsl_flow_still_authorized(
    state: &SharedInterceptorState,
    flow: &crate::nat_table::WslNatFlowEntry,
    expected_port: Option<u16>,
    expected_route: Option<SystemUpdaterRuntimeRoute>,
) -> bool {
    if flow.direct_dns_port.is_some() {
        let (engine_enabled, wsl_enabled) = {
            let cfg = state.config.read().unwrap();
            (cfg.engine_enabled, cfg.wsl_proxy.enabled)
        };
        if !engine_enabled || !wsl_enabled {
            return false;
        }
        let dns = state.dns_state.read().unwrap().clone();
        return dns.scope != DnsProxyScope::Off
            && dns.mihomo_healthy
            && dns.dns_port == flow.direct_dns_port;
    }
    is_wsl_runtime_authorized(state, expected_port, expected_route)
}

const TCP_HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(10);

async fn copy_direction_with_half_close_idle<R, W>(
    reader: &mut R,
    writer: &mut W,
    peer_eof: &AtomicBool,
    peer_eof_notify: &tokio::sync::Notify,
    half_close_idle_timeout: Duration,
) -> std::io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 8192];
    loop {
        let n = if peer_eof.load(Ordering::Acquire) {
            tokio::time::timeout(half_close_idle_timeout, reader.read(&mut buf))
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "TCP half-close read idle timeout",
                    )
                })??
        } else {
            let notified = peer_eof_notify.notified();
            tokio::pin!(notified);
            if peer_eof.load(Ordering::Acquire) {
                tokio::time::timeout(half_close_idle_timeout, reader.read(&mut buf))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "TCP half-close read idle timeout",
                        )
                    })??
            } else {
                let read_fut = reader.read(&mut buf);
                tokio::pin!(read_fut);
                let fired_eof = tokio::select! {
                    res = &mut read_fut => return_or_continue_read(res)?,
                    _ = &mut notified => None,
                };
                match fired_eof {
                    Some(n) => n,
                    None => tokio::time::timeout(half_close_idle_timeout, &mut read_fut)
                        .await
                        .map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "TCP half-close read idle timeout",
                            )
                        })??,
                }
            }
        };

        if n == 0 {
            let _ = writer.shutdown().await;
            return Ok(());
        }

        let mut written = 0usize;
        while written < n {
            let wrote = if peer_eof.load(Ordering::Acquire) {
                tokio::time::timeout(half_close_idle_timeout, writer.write(&buf[written..n]))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "TCP half-close write idle timeout",
                        )
                    })??
            } else {
                let notified = peer_eof_notify.notified();
                tokio::pin!(notified);
                if peer_eof.load(Ordering::Acquire) {
                    tokio::time::timeout(half_close_idle_timeout, writer.write(&buf[written..n]))
                        .await
                        .map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "TCP half-close write idle timeout",
                            )
                        })??
                } else {
                    let write_fut = writer.write(&buf[written..n]);
                    tokio::pin!(write_fut);
                    let fired_eof = tokio::select! {
                        res = &mut write_fut => return_or_continue_read(res)?,
                        _ = &mut notified => None,
                    };
                    match fired_eof {
                        Some(wrote) => wrote,
                        None => tokio::time::timeout(half_close_idle_timeout, &mut write_fut)
                            .await
                            .map_err(|_| {
                                std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "TCP half-close write idle timeout",
                                )
                            })??,
                    }
                }
            };
            if wrote == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            written += wrote;
        }
    }
}

#[inline]
fn return_or_continue_read(res: std::io::Result<usize>) -> std::io::Result<Option<usize>> {
    res.map(Some)
}

async fn relay_bidirectional_with_half_close_timeout<A, B>(
    a: &mut A,
    b: &mut B,
    half_close_idle_timeout: Duration,
) where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut a_rd, mut a_wr) = tokio::io::split(a);
    let (mut b_rd, mut b_wr) = tokio::io::split(b);

    let a_eof = AtomicBool::new(false);
    let b_eof = AtomicBool::new(false);
    let a_eof_notify = tokio::sync::Notify::new();
    let b_eof_notify = tokio::sync::Notify::new();

    let a_to_b = async {
        let res = copy_direction_with_half_close_idle(
            &mut a_rd,
            &mut b_wr,
            &b_eof,
            &b_eof_notify,
            half_close_idle_timeout,
        )
        .await;
        if res.is_ok() {
            a_eof.store(true, Ordering::Release);
            a_eof_notify.notify_waiters();
        }
        res
    };
    let b_to_a = async {
        let res = copy_direction_with_half_close_idle(
            &mut b_rd,
            &mut a_wr,
            &a_eof,
            &a_eof_notify,
            half_close_idle_timeout,
        )
        .await;
        if res.is_ok() {
            b_eof.store(true, Ordering::Release);
            b_eof_notify.notify_waiters();
        }
        res
    };

    tokio::pin!(a_to_b);
    tokio::pin!(b_to_a);

    tokio::select! {
        res_ab = &mut a_to_b => {
            if res_ab.is_ok() {
                let _ = (&mut b_to_a).await;
            }
        }
        res_ba = &mut b_to_a => {
            if res_ba.is_ok() {
                let _ = (&mut a_to_b).await;
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InitialSniffRead {
    bytes_read: usize,
    peer_closed_before_data: bool,
    sniffed: Option<SniffedHost>,
    tls_client_hello_incomplete: bool,
}

async fn read_initial_sniff_payload<S: tokio::io::AsyncRead + Unpin>(
    client_stream: &mut S,
    first_buf: &mut [u8],
    read_timeout: Duration,
) -> Result<InitialSniffRead> {
    let mut first_len = 0usize;
    let mut peer_eof = false;
    let mut sniffed_info: Option<SniffedHost> = None;

    let read_res = tokio::time::timeout(read_timeout, async {
        loop {
            if first_len >= first_buf.len() {
                break;
            }
            match client_stream.read(&mut first_buf[first_len..]).await {
                Ok(0) => {
                    peer_eof = true;
                    break;
                }
                Ok(n) => {
                    first_len += n;
                    if let Some(expected) = tls_client_hello_expected_len(&first_buf[..first_len]) {
                        if first_len < expected {
                            // Keep reading until ClientHello completes so trailing ECH (0xfe0d)
                            // extensions arriving after SNI (0x0000) in later segments are not missed.
                            continue;
                        }
                        sniffed_info = sniff_domain_info(&first_buf[..first_len]);
                        break;
                    }
                    sniffed_info = sniff_domain_info(&first_buf[..first_len]);
                    break;
                }
                Err(e) => return Err::<(), anyhow::Error>(e.into()),
            }
        }
        Ok(())
    })
    .await;

    let tls_client_hello_incomplete =
        first_len > 0 && is_tls_client_hello_incomplete(&first_buf[..first_len]);
    match read_res {
        Ok(Err(e)) => return Err(e),
        Ok(Ok(())) if peer_eof && first_len == 0 => {
            return Ok(InitialSniffRead {
                bytes_read: 0,
                peer_closed_before_data: true,
                sniffed: None,
                tls_client_hello_incomplete: false,
            });
        }
        Ok(Ok(())) | Err(_) => {
            if first_len > 0 && sniffed_info.is_none() {
                sniffed_info = sniff_domain_info(&first_buf[..first_len]);
            }
        }
    }

    Ok(InitialSniffRead {
        bytes_read: first_len,
        peer_closed_before_data: false,
        sniffed: sniffed_info,
        tls_client_hello_incomplete,
    })
}

async fn handle_relayed_wsl_tcp(
    mut client_stream: TcpStream,
    flow: WslNatFlowEntry,
    state: Arc<SharedInterceptorState>,
) -> Result<()> {
    let _ = client_stream.set_nodelay(true);
    configure_tcp_keepalive(&client_stream);
    let flow_guard = WslFlowCleanupGuard::try_attach(Arc::clone(&state), &flow).ok_or_else(|| {
        anyhow!(
            "WSL NAT flow {} already closing or forward-disabled",
            flow.flow_id
        )
    })?;
    let orig_dst_ip = flow.orig_dst_ip;
    let expected_port = *state.wsl.mihomo_port.read().unwrap();
    let expected_route = *state.wsl.mihomo_route.read().unwrap();

    if !is_wsl_flow_still_authorized(&state, &flow, expected_port, expected_route) {
        return Ok(());
    }

    if let Some(dns_port) = flow.direct_dns_port {
        let mut first_buf = vec![0u8; 4096];
        let first_len = match tokio::time::timeout(
            Duration::from_millis(500),
            client_stream.read(&mut first_buf),
        )
        .await
        {
            Ok(Ok(0)) => return Ok(()),
            Ok(Ok(n)) => n,
            Err(_) => 0,
            Ok(Err(e)) => return Err(e.into()),
        };
        let qname = if first_len > 14 {
            parse_dns_query_name(&first_buf[2..first_len])
        } else {
            None
        };
        let mut policy_rx = state.policy_tx.subscribe();
        match tokio::time::timeout(
            Duration::from_secs(4),
            TcpStream::connect(("127.0.0.1", dns_port)),
        )
        .await
        {
            Ok(Ok(mut upstream)) => {
                configure_tcp_keepalive(&upstream);
                if !is_wsl_flow_still_authorized(
                    &state,
                    &flow,
                    expected_port,
                    expected_route,
                ) {
                    return Ok(());
                }
                state.emit_dns_event_rate_limited(
                    0,
                    "WSL 2".to_string(),
                    String::new(),
                    None,
                    "TCP",
                    orig_dst_ip.to_string(),
                    flow.orig_dst_port,
                    qname,
                    "DNS_PROXY",
                    Some("WSL 代理".to_string()),
                    None,
                );
                if first_len > 0 {
                    upstream.write_all(&first_buf[..first_len]).await?;
                }
                let wait_revoked = async {
                    while policy_rx.changed().await.is_ok() {
                        if !is_wsl_flow_still_authorized(
                            &state,
                            &flow,
                            expected_port,
                            expected_route,
                        ) {
                            break;
                        }
                    }
                };
                tokio::select! {
                    _ = relay_bidirectional_with_half_close_timeout(&mut client_stream, &mut upstream, TCP_HALF_CLOSE_TIMEOUT) => {}
                    _ = wait_revoked => {}
                }
            }
            Ok(Err(e)) => {
                state.emit_dns_event_rate_limited(
                    0,
                    "WSL 2".to_string(),
                    String::new(),
                    None,
                    "TCP",
                    orig_dst_ip.to_string(),
                    flow.orig_dst_port,
                    qname,
                    "PROXY_ERROR",
                    Some("WSL 代理".to_string()),
                    Some(e.to_string()),
                );
                return Err(e.into());
            }
            Err(_) => {
                return Err(anyhow!("Timed out connecting to mihomo DNS loopback port {dns_port}"));
            }
        }
        flow_guard.finish_with_delay(Duration::from_secs(3));
        return Ok(());
    }

    let Some(mihomo_port) = expected_port else {
        return Err(anyhow!("Mihomo WSL listener is not ready"));
    };
    let proxy = state
        .mihomo_proxy
        .read()
        .unwrap()
        .clone()
        .map(|mut p| {
            p.host = "127.0.0.1".to_string();
            p.port = mihomo_port;
            p
        })
        .ok_or_else(|| anyhow!("WSL proxy listener is not available"))?;

    let mut first_buf = vec![0u8; MAX_TLS_CLIENT_HELLO_SNIFF_LEN];
    let initial =
        read_initial_sniff_payload(&mut client_stream, &mut first_buf, Duration::from_millis(120))
            .await?;
    if initial.peer_closed_before_data {
        return Ok(());
    }
    let first_len = initial.bytes_read;
    let sniffed_info = initial.sniffed;

    let is_ech_pub = sniffed_info.as_ref().is_some_and(|s| {
        (s.has_tls_ech_outer || initial.tls_client_hello_incomplete)
            && state.dns_ech_cache.is_ech_public_name(&s.domain)
    });
    let dns_cached =
        if is_fake_ip_v4(orig_dst_ip) || (is_ech_pub && !initial.tls_client_hello_incomplete) {
            state.dns_ech_cache.lookup_domain_for_ip(orig_dst_ip)
        } else {
            None
        };
    let (target, display_domain) = resolve_relayed_tcp_target(
        orig_dst_ip,
        flow.orig_dst_port,
        proxy.id,
        sniffed_info.as_ref(),
        is_ech_pub,
        initial.tls_client_hello_incomplete,
        dns_cached.as_deref(),
    );
    let mut policy_rx = state.policy_tx.subscribe();
    match connect_via_proxy(&proxy, &target, Duration::from_secs(10)).await {
        Ok(mut upstream) => {
            if !is_wsl_flow_still_authorized(&state, &flow, expected_port, expected_route) {
                return Ok(());
            }
            let event_id = state.emit_event(
                0,
                "WSL 2".to_string(),
                String::new(),
                None,
                "TCP",
                orig_dst_ip.to_string(),
                flow.orig_dst_port,
                display_domain.clone(),
                "PROXY",
                Some("WSL 代理".to_string()),
                None,
            );
            let local_port = upstream.local_addr().ok().map(|a| a.port());
            if proxy.id == BUILTIN_MIHOMO_PROXY_ID {
                if let Some(port) = local_port.filter(|&p| p > 0) {
                    state
                        .event_sink
                        .register_mihomo_flow_event("tcp", port, proxy.port, event_id);
                }
            }
            let cfg = state.config.read().unwrap().clone();
            let traffic_guard = state.traffic_stats.register_flow(
                FlowProto::Tcp,
                local_port,
                TRAFFIC_WSL_PROXY_KEY.to_string(),
                "WSL 代理".to_string(),
                TRAFFIC_WSL_PROXY_KEY.to_string(),
                "WSL 2".to_string(),
                String::new(),
                cfg.wsl_proxy.target_override.clone(),
                false,
                display_domain.clone(),
            );
            if first_len > 0 {
                upstream.write_all(&first_buf[..first_len]).await?;
                traffic_guard.add_up(first_len as u64);
            }
            let mut counted_upstream = CountingStream::new(upstream, traffic_guard.counters());
            let wait_revoked = async {
                while policy_rx.changed().await.is_ok() {
                    if !is_wsl_flow_still_authorized(
                        &state,
                        &flow,
                        expected_port,
                        expected_route,
                    ) {
                        break;
                    }
                }
            };
            tokio::select! {
                _ = relay_bidirectional_with_half_close_timeout(&mut client_stream, &mut counted_upstream, TCP_HALF_CLOSE_TIMEOUT) => {}
                _ = wait_revoked => {}
            }
        }
        Err(e) => {
            if proxy.id == BUILTIN_MIHOMO_PROXY_ID {
                state
                    .counters
                    .mihomo_proxy_connect_errors
                    .fetch_add(1, Ordering::Relaxed);
            }
            state.emit_event(
                0,
                "WSL 2".to_string(),
                String::new(),
                None,
                "TCP",
                orig_dst_ip.to_string(),
                flow.orig_dst_port,
                display_domain,
                "PROXY_ERROR",
                Some("WSL 代理".to_string()),
                Some(e.to_string()),
            );
            return Err(e);
        }
    }
    flow_guard.finish_with_delay(Duration::from_secs(3));
    Ok(())
}

async fn handle_relayed_tcp(
    mut client_stream: TcpStream,
    peer_addr: SocketAddr,
    _relay_port: u16,
    state: Arc<SharedInterceptorState>,
) -> Result<()> {
    let _ = client_stream.set_nodelay(true);
    configure_tcp_keepalive(&client_stream);
    let local_addr = client_stream.local_addr()?;

    let (IpAddr::V4(client_ip), IpAddr::V4(orig_dst_ip)) = (local_addr.ip(), peer_addr.ip())
    else {
        return Err(anyhow!("Unexpected non-IPv4 address in TCP relay"));
    };

    // WSL 2 DNAT keeps the guest source tuple; the relay sees
    // peer=(wsl_ip, wsl_port) and local=(wsl_host_ip, relay_port).
    if let IpAddr::V4(wsl_ip) = peer_addr.ip() {
        let relay_key = WslRelayNatKey {
            wsl_ip,
            translated_src_port: peer_addr.port(),
        };
        if let Some(flow) = state.wsl.nat_table.get_by_relay(&relay_key) {
            if local_addr.ip() == IpAddr::V4(flow.wsl_host_ip) {
                return handle_relayed_wsl_tcp(client_stream, flow, state).await;
            }
        }
    }

    let key = NatKey {
        client_ip,
        client_port: peer_addr.port(),
        orig_dst_ip,
    };

    let flow = state
        .nat_table
        .get(&key)
        .ok_or_else(|| anyhow!("No NAT flow found for {:?}", key))?;
    let flow_guard = NatFlowCleanupGuard::try_attach(Arc::clone(&state.nat_table), key, &flow)
        .ok_or_else(|| {
            anyhow!(
                "NAT flow {:?} already closing or forward-disabled",
                key
            )
        })?;

    if let Some(dns_port) = flow.direct_dns_port {
        let mut first_buf = vec![0u8; 4096];
        let first_len = match tokio::time::timeout(
            Duration::from_millis(500),
            client_stream.read(&mut first_buf),
        )
        .await
        {
            Ok(Ok(0)) => {
                return Ok(());
            }
            Ok(Ok(n)) => n,
            Err(_) => 0,
            Ok(Err(e)) => {
                return Err(e.into());
            }
        };

        let qname = if first_len > 14 {
            parse_dns_query_name(&first_buf[2..first_len])
        } else {
            None
        };
        let mut policy_rx = state.policy_tx.subscribe();
        match tokio::time::timeout(
            Duration::from_secs(4),
            TcpStream::connect(("127.0.0.1", dns_port)),
        )
        .await
        {
            Ok(Ok(mut upstream)) => {
                configure_tcp_keepalive(&upstream);
                if !is_tcp_flow_still_authorized(&state, &flow, orig_dst_ip) {
                    return Ok(());
                }
                let dns_meta = ConnectionEventMeta {
                    rule_id: Some(flow.rule_id),
                    preset_id: flow.preset_id,
                    process_creation_time: flow.process_creation_time,
                    ..Default::default()
                };
                state.emit_dns_event_rate_limited_with_meta(
                    flow.pid,
                    flow.process_name.clone(),
                    flow.process_path.clone(),
                    flow.root_process_name.clone(),
                    "TCP",
                    orig_dst_ip.to_string(),
                    flow.orig_dst_port,
                    qname,
                    "DNS_PROXY",
                    Some(flow.rule_name.clone()),
                    None,
                    dns_meta,
                );
                if first_len > 0 {
                    upstream.write_all(&first_buf[..first_len]).await?;
                }
                let wait_revoked = async {
                    while policy_rx.changed().await.is_ok() {
                        if !is_tcp_flow_still_authorized(&state, &flow, orig_dst_ip) {
                            break;
                        }
                    }
                };
                tokio::select! {
                    _ = relay_bidirectional_with_half_close_timeout(&mut client_stream, &mut upstream, TCP_HALF_CLOSE_TIMEOUT) => {}
                    _ = wait_revoked => {
                        debug!("Revoked active TCP DNS flow {} after policy/DNS update", flow.flow_id);
                    }
                }
            }
            Ok(Err(e)) => {
                let dns_meta = ConnectionEventMeta {
                    rule_id: Some(flow.rule_id),
                    preset_id: flow.preset_id,
                    process_creation_time: flow.process_creation_time,
                    ..Default::default()
                };
                state.emit_dns_event_rate_limited_with_meta(
                    flow.pid,
                    flow.process_name.clone(),
                    flow.process_path.clone(),
                    flow.root_process_name.clone(),
                    "TCP",
                    orig_dst_ip.to_string(),
                    flow.orig_dst_port,
                    qname,
                    "PROXY_ERROR",
                    Some(flow.rule_name.clone()),
                    Some(e.to_string()),
                    dns_meta,
                );
                return Err(e.into());
            }
            Err(_) => {
                return Err(anyhow!("Timed out connecting to mihomo DNS loopback port {dns_port}"));
            }
        }

        flow_guard.finish_with_delay(Duration::from_secs(3));
        return Ok(());
    }

    if let Some(eg_reason) = state.exit_guard_block_reason(flow.rule_id) {
        return Err(anyhow!("Flow blocked by Exit Guard: {eg_reason}"));
    }

    if flow.kill_switch
        && (state.effective_direct_block_reason(flow.rule_id).is_some()
            || flow.ks_strict_epoch != state.mihomo_ks_strict_epoch.load(Ordering::Acquire))
    {
        return Err(anyhow!("Flow blocked by strict Kill Switch policy"));
    }

    let (proxy, default_fallback_warning): (ProxyServerConfig, bool) = {
        let cfg = state.config.read().unwrap();
        if flow.rule_id == DEFAULT_POLICY_RULE_ID && !flow.is_fake_ip_fallback {
            match &cfg.default_app_policy {
                DefaultAppPolicy::Proxy {
                    mihomo_target,
                    allow_quic,
                } => match state.resolve_proxy_for_default_policy(
                    mihomo_target.as_deref(),
                    *allow_quic,
                ) {
                    DefaultProxyResolution::Ready {
                        proxy,
                        target_fallback_warning,
                    } => (proxy, target_fallback_warning.is_some()),
                    DefaultProxyResolution::FailOpenDirect { reason } => {
                        return Err(anyhow!("Default policy proxy unavailable: {reason}"));
                    }
                },
                _ => return Err(anyhow!("Default policy is no longer Proxy")),
            }
        } else {
            let allow_quic = !flow.is_fake_ip_fallback
                && cfg
                    .rules
                    .iter()
                    .find(|r| r.id == flow.rule_id)
                    .map(|r| r.allow_quic)
                    .unwrap_or(false);
            let p = state
                .resolve_proxy_for_rule(
                    flow.proxy_id,
                    flow.mihomo_target.as_deref(),
                    flow.rule_id,
                    flow.kill_switch,
                    allow_quic,
                    &cfg,
                )
                .ok_or_else(|| anyhow!("Configured proxy {} not found", flow.proxy_id))?;
            (p, false)
        }
    };

    // Read initial bytes (looping if TLS ClientHello is split across TCP segments or records, e.g., MLKEM768)
    let mut first_buf = vec![0u8; MAX_TLS_CLIENT_HELLO_SNIFF_LEN];
    let initial =
        read_initial_sniff_payload(&mut client_stream, &mut first_buf, Duration::from_millis(120))
            .await?;
    if initial.peer_closed_before_data {
        return Ok(());
    }
    let first_len = initial.bytes_read;
    let sniffed_info = initial.sniffed;

    let is_ech_pub = sniffed_info.as_ref().is_some_and(|s| {
        (s.has_tls_ech_outer || initial.tls_client_hello_incomplete)
            && state.dns_ech_cache.is_ech_public_name(&s.domain)
    });
    let dns_cached =
        if is_fake_ip_v4(orig_dst_ip) || (is_ech_pub && !initial.tls_client_hello_incomplete) {
            state.dns_ech_cache.lookup_domain_for_ip(orig_dst_ip)
        } else {
            None
        };
    let (target, display_domain) = resolve_relayed_tcp_target(
        orig_dst_ip,
        flow.orig_dst_port,
        proxy.id,
        sniffed_info.as_ref(),
        is_ech_pub,
        initial.tls_client_hello_incomplete,
        dns_cached.as_deref(),
    );

    let mut proxy = proxy;
    let mut event_rule_name = flow.rule_name.clone();
    let mut effective_traffic_target =
        if flow.rule_id == SYSTEM_UPDATER_RULE_ID || default_fallback_warning {
            None
        } else {
            flow.mihomo_target.clone()
        };
    let mut active_split_lane: Option<ActiveSplitLaneState> = None;
    let mut active_split_lane_id: Option<Uuid> = None;
    let mut active_split_lane_name: Option<String> = None;

    if flow.rule_id != DEFAULT_POLICY_RULE_ID
        && flow.rule_id != SYSTEM_UPDATER_RULE_ID
        && !is_run_session_id(flow.rule_id)
        && !flow.is_fake_ip_fallback
        && !flow.rule_id.is_nil()
        && flow.proxy_id == BUILTIN_MIHOMO_PROXY_ID
    {
        let split_res = {
            let cfg = state.config.read().unwrap();
            cfg.rules
                .iter()
                .find(|r| r.id == flow.rule_id && r.enabled)
                .map(|rule| {
                    resolve_split_lane_for_flow(
                        &state,
                        &cfg,
                        rule,
                        &flow.process_name,
                        flow.root_process_name.is_some(),
                        display_domain.as_deref(),
                        flow.orig_dst_port,
                    )
                })
                .unwrap_or(SplitLaneResolution::Primary)
        };
        match split_res {
            SplitLaneResolution::Primary => {}
            SplitLaneResolution::Matched {
                lane_id,
                lane_name,
                target: lane_target,
                proxy: split_proxy,
                traffic_target,
                upstream_fingerprint,
            } => {
                let effective_port = split_proxy.port;
                proxy = split_proxy;
                event_rule_name = format!("{} · {}", flow.rule_name, lane_name);
                effective_traffic_target = traffic_target;
                active_split_lane_id = Some(lane_id);
                active_split_lane_name = Some(lane_name);
                active_split_lane = Some(ActiveSplitLaneState {
                    lane_id,
                    target: lane_target,
                    proxy_port: effective_port,
                    upstream_fingerprint,
                });
            }
            SplitLaneResolution::Blocked {
                lane_id,
                lane_name,
                reason,
                is_kill_switch_drop,
                ..
            } => {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                let decision = if is_kill_switch_drop {
                    "KILL_SWITCH_DROP"
                } else {
                    "PROXY_ERROR"
                };
                state.emit_event_with_meta(
                    flow.pid,
                    flow.process_name.clone(),
                    flow.process_path.clone(),
                    flow.root_process_name.clone(),
                    "TCP",
                    orig_dst_ip.to_string(),
                    flow.orig_dst_port,
                    display_domain,
                    decision,
                    Some(format!("{} · {}", flow.rule_name, lane_name)),
                    Some(reason.clone()),
                    ConnectionEventMeta {
                        rule_id: Some(flow.rule_id),
                        split_lane_id: Some(lane_id),
                        split_lane_name: Some(lane_name),
                        preset_id: flow.preset_id,
                        process_creation_time: flow.process_creation_time,
                        ..Default::default()
                    },
                );
                return Err(anyhow!(reason));
            }
        }
    }

    let mut policy_rx = state.policy_tx.subscribe();

    match connect_via_proxy(&proxy, &target, Duration::from_secs(10)).await {
        Ok(mut upstream) => {
            if !is_relayed_tcp_flow_still_authorized(
                &state,
                &flow,
                orig_dst_ip,
                display_domain.as_deref(),
                active_split_lane.as_ref(),
            ) {
                return Ok(());
            }
            let event_id = state.emit_event_with_meta(
                flow.pid,
                flow.process_name.clone(),
                flow.process_path.clone(),
                flow.root_process_name.clone(),
                "TCP",
                orig_dst_ip.to_string(),
                flow.orig_dst_port,
                display_domain.clone(),
                "PROXY",
                Some(event_rule_name),
                None,
                ConnectionEventMeta {
                    rule_id: Some(flow.rule_id),
                    split_lane_id: active_split_lane_id,
                    split_lane_name: active_split_lane_name.clone(),
                    preset_id: flow.preset_id,
                    process_creation_time: flow.process_creation_time,
                    ..Default::default()
                },
            );
            let local_port = upstream.local_addr().ok().map(|a| a.port());
            if proxy.id == BUILTIN_MIHOMO_PROXY_ID {
                if let Some(port) = local_port.filter(|&p| p > 0) {
                    state
                        .event_sink
                        .register_mihomo_flow_event("tcp", port, proxy.port, event_id);
                }
            }
            let (rule_key, rule_name) = traffic_rule_identity(flow.rule_id, &flow.rule_name);
            let app_key = traffic_app_key(&flow.process_name, &flow.process_path);
            let traffic_guard = state.traffic_stats.register_flow(
                FlowProto::Tcp,
                local_port,
                rule_key,
                rule_name,
                app_key,
                flow.process_name.clone(),
                flow.process_path.clone(),
                effective_traffic_target,
                flow.kill_switch,
                display_domain.clone(),
            );
            if first_len > 0 {
                upstream.write_all(&first_buf[..first_len]).await?;
                traffic_guard.add_up(first_len as u64);
            }
            let mut counted_upstream = CountingStream::new(upstream, traffic_guard.counters());
            let wait_revoked = async {
                while policy_rx.changed().await.is_ok() {
                    if !is_relayed_tcp_flow_still_authorized(
                        &state,
                        &flow,
                        orig_dst_ip,
                        display_domain.as_deref(),
                        active_split_lane.as_ref(),
                    ) {
                        break;
                    }
                }
            };
            tokio::select! {
                _ = relay_bidirectional_with_half_close_timeout(&mut client_stream, &mut counted_upstream, TCP_HALF_CLOSE_TIMEOUT) => {}
                _ = wait_revoked => {
                    debug!("Revoked active relayed TCP flow {} after policy/health update", flow.flow_id);
                }
            }
        }
        Err(e) => {
            if proxy.id == BUILTIN_MIHOMO_PROXY_ID {
                state
                    .counters
                    .mihomo_proxy_connect_errors
                    .fetch_add(1, Ordering::Relaxed);
            }
            state.emit_event_with_meta(
                flow.pid,
                flow.process_name.clone(),
                flow.process_path.clone(),
                flow.root_process_name.clone(),
                "TCP",
                orig_dst_ip.to_string(),
                flow.orig_dst_port,
                display_domain,
                "PROXY_ERROR",
                Some(event_rule_name),
                Some(e.to_string()),
                ConnectionEventMeta {
                    rule_id: Some(flow.rule_id),
                    split_lane_id: active_split_lane_id,
                    split_lane_name: active_split_lane_name.clone(),
                    preset_id: flow.preset_id,
                    process_creation_time: flow.process_creation_time,
                    ..Default::default()
                },
            );
            return Err(e);
        }
    }

    flow_guard.finish_with_delay(Duration::from_secs(3));
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActiveSplitLaneState {
    pub lane_id: Uuid,
    pub target: SplitLaneTarget,
    pub proxy_port: u16,
    pub upstream_fingerprint: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SplitLaneResolution {
    Primary,
    Matched {
        lane_id: Uuid,
        lane_name: String,
        target: SplitLaneTarget,
        proxy: ProxyServerConfig,
        traffic_target: Option<String>,
        upstream_fingerprint: Option<u64>,
    },
    Blocked {
        lane_id: Uuid,
        lane_name: String,
        reason: String,
        is_kill_switch_drop: bool,
    },
}

pub(crate) fn resolve_split_lane_for_flow(
    state: &SharedInterceptorState,
    cfg: &AppConfig,
    rule: &AppRule,
    process_name: &str,
    is_child_process: bool,
    domain: Option<&str>,
    dst_port: u16,
) -> SplitLaneResolution {
    if !matches!(
        rule.action,
        RuleAction::Proxy { proxy_id } if proxy_id == BUILTIN_MIHOMO_PROXY_ID
    ) {
        return SplitLaneResolution::Primary;
    }
    if let Some(eg_reason) = state.exit_guard_block_reason(rule.id) {
        return SplitLaneResolution::Blocked {
            lane_id: rule.id,
            lane_name: "Exit Guard".to_string(),
            reason: eg_reason,
            is_kill_switch_drop: true,
        };
    }
    for lane in rule.split_lanes.iter().filter(|l| l.enabled) {
        if !lane
            .criteria
            .matches(process_name, is_child_process, domain)
        {
            continue;
        }
        // Security redline: port 53 and 853 MUST NEVER route via SplitLaneTarget::Direct.
        if matches!(lane.target, SplitLaneTarget::Direct) && matches!(dst_port, 53 | 853) {
            continue;
        }
        let Some(mut base_proxy) = state.mihomo_proxy.read().unwrap().clone() else {
            return SplitLaneResolution::Blocked {
                lane_id: lane.id,
                lane_name: lane.name.clone(),
                reason: "Built-in Mihomo proxy listener unavailable for split lane".to_string(),
                is_kill_switch_drop: rule.kill_switch,
            };
        };
        match &lane.target {
            SplitLaneTarget::Direct => {
                let Some(port) = (*state.mihomo_split_direct_port.read().unwrap())
                    .filter(|&p| p > 0)
                else {
                    return SplitLaneResolution::Blocked {
                        lane_id: lane.id,
                        lane_name: lane.name.clone(),
                        reason: "Split-lane DIRECT listener port unavailable".to_string(),
                        is_kill_switch_drop: rule.kill_switch,
                    };
                };
                base_proxy.port = port;
                return SplitLaneResolution::Matched {
                    lane_id: lane.id,
                    lane_name: lane.name.clone(),
                    target: lane.target.clone(),
                    proxy: base_proxy,
                    traffic_target: Some("DIRECT".to_string()),
                    upstream_fingerprint: None,
                };
            }
            SplitLaneTarget::BuiltinAuto => {
                if rule.allow_quic {
                    if let Some(qp) = (*state.mihomo_quic_rules_port.read().unwrap())
                        .filter(|&p| p > 0)
                    {
                        base_proxy.port = qp;
                    }
                }
                return SplitLaneResolution::Matched {
                    lane_id: lane.id,
                    lane_name: lane.name.clone(),
                    target: lane.target.clone(),
                    proxy: base_proxy,
                    traffic_target: None,
                    upstream_fingerprint: None,
                };
            }
            SplitLaneTarget::Proxy { mihomo_target } => {
                let target_str = mihomo_target.trim();
                if target_str.is_empty() {
                    return SplitLaneResolution::Blocked {
                        lane_id: lane.id,
                        lane_name: lane.name.clone(),
                        reason: "Split-lane Proxy target is empty".to_string(),
                        is_kill_switch_drop: rule.kill_switch,
                    };
                }
                if rule.kill_switch {
                    if let Some(reason) = state.direct_block_reason(lane.id) {
                        return SplitLaneResolution::Blocked {
                            lane_id: lane.id,
                            lane_name: lane.name.clone(),
                            reason,
                            is_kill_switch_drop: true,
                        };
                    }
                    if is_direct_like_outbound(target_str) {
                        return SplitLaneResolution::Blocked {
                            lane_id: lane.id,
                            lane_name: lane.name.clone(),
                            reason: format!(
                                "Kill Switch fail-closed: split-lane Proxy target '{target_str}' resolves to direct outbound"
                            ),
                            is_kill_switch_drop: true,
                        };
                    }
                    let Some(port) = state
                        .mihomo_ks_target_ports
                        .read()
                        .unwrap()
                        .get(target_str)
                        .copied()
                        .filter(|&p| p > 0)
                    else {
                        return SplitLaneResolution::Blocked {
                            lane_id: lane.id,
                            lane_name: lane.name.clone(),
                            reason: format!(
                                "Kill Switch fail-closed: split-lane target '{target_str}' is missing, stale, or blocked"
                            ),
                            is_kill_switch_drop: true,
                        };
                    };
                    base_proxy.port = port;
                    let fp = SharedInterceptorState::custom_proxy_fingerprint_for_target(
                        Some(target_str),
                        cfg,
                    );
                    return SplitLaneResolution::Matched {
                        lane_id: lane.id,
                        lane_name: lane.name.clone(),
                        target: lane.target.clone(),
                        proxy: base_proxy,
                        traffic_target: Some(target_str.to_string()),
                        upstream_fingerprint: fp,
                    };
                }
                if let Some(port) = state
                    .mihomo_target_ports
                    .read()
                    .unwrap()
                    .get(target_str)
                    .copied()
                    .filter(|&p| p > 0)
                {
                    base_proxy.port = port;
                } else if parse_custom_proxy_mihomo_name(target_str).is_some()
                    || parse_cross_profile_node_mihomo_name(target_str).is_some()
                {
                    return SplitLaneResolution::Blocked {
                        lane_id: lane.id,
                        lane_name: lane.name.clone(),
                        reason: format!(
                            "Split-lane custom or cross-profile target '{target_str}' is unavailable"
                        ),
                        is_kill_switch_drop: false,
                    };
                }
                let fp = SharedInterceptorState::custom_proxy_fingerprint_for_target(
                    Some(target_str),
                    cfg,
                );
                return SplitLaneResolution::Matched {
                    lane_id: lane.id,
                    lane_name: lane.name.clone(),
                    target: lane.target.clone(),
                    proxy: base_proxy,
                    traffic_target: Some(target_str.to_string()),
                    upstream_fingerprint: fp,
                };
            }
        }
    }
    SplitLaneResolution::Primary
}

pub(crate) fn is_relayed_tcp_flow_still_authorized(
    state: &SharedInterceptorState,
    flow: &NatFlowEntry,
    orig_dst_ip: Ipv4Addr,
    display_domain: Option<&str>,
    active_split: Option<&ActiveSplitLaneState>,
) -> bool {
    if !is_tcp_flow_still_authorized_inner(state, flow, orig_dst_ip, active_split.is_none()) {
        return false;
    }
    if flow.direct_dns_port.is_some()
        || flow.is_fake_ip_fallback
        || flow.rule_id.is_nil()
        || flow.rule_id == SYSTEM_UPDATER_RULE_ID
        || flow.rule_id == DEFAULT_POLICY_RULE_ID
        || is_run_session_id(flow.rule_id)
        || flow.proxy_id != BUILTIN_MIHOMO_PROXY_ID
    {
        return active_split.is_none();
    }
    let cfg = state.config.read().unwrap().clone();
    let Some(rule) = cfg.rules.iter().find(|r| r.id == flow.rule_id && r.enabled) else {
        return false;
    };
    let current = resolve_split_lane_for_flow(
        state,
        &cfg,
        rule,
        &flow.process_name,
        flow.root_process_name.is_some(),
        display_domain,
        flow.orig_dst_port,
    );
    match (active_split, current) {
        (None, SplitLaneResolution::Primary) => true,
        (
            Some(expected),
            SplitLaneResolution::Matched {
                lane_id,
                target,
                proxy,
                upstream_fingerprint,
                ..
            },
        ) => {
            expected.lane_id == lane_id
                && expected.target == target
                && expected.proxy_port == proxy.port
                && expected.upstream_fingerprint == upstream_fingerprint
        }
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn is_proxy_rule_flow_active(
    cfg: &AppConfig,
    state: &SharedInterceptorState,
    rule: &AppRule,
    expected_kill_switch: bool,
    expected_ks_strict_epoch: u64,
    expected_proxy_id: Uuid,
    expected_rule_id: Uuid,
    expected_mihomo_target: Option<&str>,
    expected_upstream_fingerprint: Option<u64>,
    orig_dst_ip: Ipv4Addr,
    orig_dst_port: u16,
    check_primary_target: bool,
) -> bool {
    if rule.kill_switch != expected_kill_switch {
        return false;
    }
    if state.exit_guard_block_reason(expected_rule_id).is_some() {
        return false;
    }
    let rule_direct_blocked =
        rule.kill_switch && state.effective_direct_block_reason(expected_rule_id).is_some();
    if rule.kill_switch
        && (rule_direct_blocked
            || expected_ks_strict_epoch != state.mihomo_ks_strict_epoch.load(Ordering::Acquire))
    {
        return false;
    }
    let effective_primary_target = state
        .exit_guard_failover_target(expected_rule_id)
        .or_else(|| rule.mihomo_target.clone());
    match &rule.action {
        RuleAction::Proxy { proxy_id }
            if *proxy_id == expected_proxy_id
                && (!check_primary_target
                    || effective_primary_target.as_deref() == expected_mihomo_target) =>
        {
            let healthy = state
                .health
                .read()
                .unwrap()
                .get(proxy_id)
                .map(|h| h.healthy)
                .unwrap_or(false);
            if state
                .check_direct_bypass(
                    cfg,
                    rule.bypass_tailscale,
                    rule.bypass_lan_direct,
                    IpAddr::V4(orig_dst_ip),
                    orig_dst_port,
                )
                .is_some()
                && direct_bypass_permitted_in_state(
                    cfg,
                    rule.kill_switch,
                    healthy,
                    rule_direct_blocked,
                )
            {
                return false;
            }
            if check_primary_target {
                if state
                    .resolve_proxy_for_rule(
                        *proxy_id,
                        rule.mihomo_target.as_deref(),
                        expected_rule_id,
                        rule.kill_switch,
                        rule.allow_quic,
                        cfg,
                    )
                    .is_none()
                {
                    return false;
                }
                if SharedInterceptorState::custom_proxy_fingerprint_for_target(
                    effective_primary_target.as_deref(),
                    cfg,
                ) != expected_upstream_fingerprint
                {
                    return false;
                }
            }
            healthy || !rule.kill_switch
        }
        _ => false,
    }
}

fn is_tcp_flow_still_authorized(
    state: &SharedInterceptorState,
    flow: &NatFlowEntry,
    orig_dst_ip: Ipv4Addr,
) -> bool {
    is_tcp_flow_still_authorized_inner(state, flow, orig_dst_ip, true)
}

fn is_tcp_flow_still_authorized_inner(
    state: &SharedInterceptorState,
    flow: &NatFlowEntry,
    orig_dst_ip: Ipv4Addr,
    check_primary_target: bool,
) -> bool {
    let cfg = state.config.read().unwrap().clone();
    if !cfg.engine_enabled {
        return false;
    }
    if flow.direct_dns_port.is_some() {
        if !flow.rule_id.is_nil()
            && flow.rule_id != DEFAULT_POLICY_RULE_ID
            && (state.effective_direct_block_reason(flow.rule_id).is_some()
                || state.exit_guard_block_reason(flow.rule_id).is_some())
        {
            return false;
        }
        if let Some(resolved) = state.process_tree.resolve_pid(flow.pid) {
            if matches!(resolved.rule.action, RuleAction::Block)
                || flow.rule_id == DEFAULT_POLICY_RULE_ID
            {
                return false;
            }
        } else if flow.rule_id == DEFAULT_POLICY_RULE_ID {
            if !matches!(cfg.default_app_policy, DefaultAppPolicy::Proxy { .. })
                || state.process_tree.is_windows_system_process(flow.pid)
            {
                return false;
            }
        }
        let dns = state.dns_state.read().unwrap().clone();
        return dns.scope != DnsProxyScope::Off
            && dns.mihomo_healthy
            && dns.dns_port == flow.direct_dns_port
            && (!flow.rule_id.is_nil() || dns.scope == DnsProxyScope::SystemTransparent);
    }
    if flow.is_fake_ip_fallback {
        let is_blocked_now = state
            .process_tree
            .resolve_pid(flow.pid)
            .map(|r| {
                matches!(r.rule.action, RuleAction::Block)
                    || state.exit_guard_block_reason(r.rule.id).is_some()
            })
            .unwrap_or_else(|| {
                matches!(cfg.default_app_policy, DefaultAppPolicy::Block)
                    && !state.process_tree.is_windows_system_process(flow.pid)
            });
        if is_blocked_now {
            return false;
        }
        let dns = state.dns_state.read().unwrap().clone();
        return dns.scope != DnsProxyScope::Off
            && dns.enhanced_mode == DnsEnhancedMode::FakeIp
            && dns.mihomo_healthy
            && state.resolve_proxy(BUILTIN_MIHOMO_PROXY_ID, &cfg).is_some();
    }
    if flow.rule_id == SYSTEM_UPDATER_RULE_ID {
        if state.process_tree.resolve_pid(flow.pid).is_some() {
            return false;
        }
        let target_ready = state.mihomo_system_updater_port.read().unwrap().is_some();
        let healthy = state
            .health
            .read()
            .unwrap()
            .get(&BUILTIN_MIHOMO_PROXY_ID)
            .map(|h| h.healthy)
            .unwrap_or(false);
        return cfg.system_updater.enabled
            && target_ready
            && healthy
            && flow.upstream_fingerprint
                == SharedInterceptorState::system_updater_fingerprint(
                    &cfg,
                    *state.mihomo_system_updater_route.read().unwrap(),
                );
    }
    if flow.rule_id == DEFAULT_POLICY_RULE_ID {
        if state.process_tree.resolve_pid(flow.pid).is_some() {
            return false;
        }
        if cfg.system_updater.enabled
            && state
                .resolve_pid_with_system_updater(flow.pid, &cfg, None)
                .is_some()
        {
            return false;
        }
        if state.process_tree.is_windows_system_process(flow.pid) {
            return false;
        }
        if !matches!(flow.orig_dst_port, 53 | 853) && is_non_global_ipv4(orig_dst_ip) {
            return false;
        }
        return match &cfg.default_app_policy {
            DefaultAppPolicy::Proxy {
                mihomo_target,
                allow_quic,
            } => {
                mihomo_target.as_deref() == flow.mihomo_target.as_deref()
                    && SharedInterceptorState::custom_proxy_fingerprint_for_target(
                        mihomo_target.as_deref(),
                        &cfg,
                    ) == flow.upstream_fingerprint
                    && matches!(
                        state.resolve_proxy_for_default_policy(
                            mihomo_target.as_deref(),
                            *allow_quic,
                        ),
                        DefaultProxyResolution::Ready { .. }
                    )
            }
            _ => false,
        };
    }
    if let Some(resolved) = state.process_tree.resolve_pid(flow.pid) {
        if resolved.rule.id != flow.rule_id {
            return false;
        }
        return is_proxy_rule_flow_active(
            &cfg,
            state,
            &resolved.rule,
            flow.kill_switch,
            flow.ks_strict_epoch,
            flow.proxy_id,
            flow.rule_id,
            flow.mihomo_target.as_deref(),
            flow.upstream_fingerprint,
            orig_dst_ip,
            flow.orig_dst_port,
            check_primary_target,
        );
    }

    // If the process is still alive and no longer matches any rule, revoke immediately.
    if crate::process_tree::query_live_process(flow.pid).is_some() {
        return false;
    }

    let Some(rule) = cfg.rules.iter().find(|r| {
        r.id == flow.rule_id
            && r.enabled
            && r.match_mode == flow.rule_match_mode
            && AppConfig::normalize_pattern(r.match_mode, &r.pattern) == flow.rule_pattern
    }) else {
        return false;
    };
    is_proxy_rule_flow_active(
        &cfg,
        state,
        rule,
        flow.kill_switch,
        flow.ks_strict_epoch,
        flow.proxy_id,
        flow.rule_id,
        flow.mihomo_target.as_deref(),
        flow.upstream_fingerprint,
        orig_dst_ip,
        flow.orig_dst_port,
        check_primary_target,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_forward_test_state() -> Arc<SharedInterceptorState> {
        struct DummySink;
        impl EventSink for DummySink {
            fn emit(&self, _event: ConnectionEvent) {}
        }
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        Arc::new(SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(DummySink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        })
    }

    #[test]
    fn forward_active_reset_guard_clears_state_on_drop_and_panic() {
        let state = make_forward_test_state();
        state.wsl.forward_active.store(true, Ordering::Release);
        {
            let _guard = ForwardActiveResetGuard {
                state: Arc::clone(&state),
                running: Arc::new(AtomicBool::new(false)),
            };
        }
        assert!(!state.wsl.forward_active.load(Ordering::Acquire));

        state.wsl.forward_active.store(true, Ordering::Release);
        state.wsl.nat_table.clear();
        let state_for_panic = Arc::clone(&state);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = ForwardActiveResetGuard {
                state: state_for_panic,
                running: Arc::new(AtomicBool::new(true)),
            };
            panic!("simulated forward worker panic");
        }));
        assert!(result.is_err());
        assert!(!state.wsl.forward_active.load(Ordering::Acquire));
        assert!(state.wsl.nat_table.is_empty());
    }

    #[test]
    fn forward_worker_liveness_requires_handle_unfinished_thread_and_active_flag() {
        assert!(is_wsl_forward_worker_alive(true, false, true));
        assert!(!is_wsl_forward_worker_alive(false, false, true));
        assert!(!is_wsl_forward_worker_alive(true, true, true));
        assert!(!is_wsl_forward_worker_alive(true, false, false));
    }

    #[test]
    fn verify_interceptor_filters_compile_in_windivert_dll() {
        let Ok(api) = WinDivertApi::load() else {
            return;
        };
        api.compile_filter(SOCKET_LAYER_FILTER, WINDIVERT_LAYER_SOCKET)
            .expect("SOCKET_LAYER_FILTER must compile cleanly");
        api.compile_filter(FLOW_LAYER_FILTER, WINDIVERT_LAYER_FLOW)
            .expect("FLOW_LAYER_FILTER must compile cleanly");
        api.compile_filter(NETWORK_LAYER_FILTER, WINDIVERT_LAYER_NETWORK)
            .expect("NETWORK_LAYER_FILTER must compile cleanly");
        api.compile_filter(
            &build_network_layer_filter(DEFAULT_RELAY_PORT),
            WINDIVERT_LAYER_NETWORK,
        )
        .expect("build_network_layer_filter(DEFAULT_RELAY_PORT) must compile cleanly");
        api.compile_filter(&build_network_layer_filter(29081), WINDIVERT_LAYER_NETWORK)
            .expect("build_network_layer_filter(29081) must compile cleanly");
        api.compile_filter(FORWARD_LAYER_FILTER, WINDIVERT_LAYER_NETWORK_FORWARD)
            .expect("FORWARD_LAYER_FILTER must compile cleanly");
    }

    #[test]
    fn filters_do_not_globally_exclude_third_party_impostor_traffic() {
        assert!(!NETWORK_LAYER_FILTER.contains("impostor"));
        assert!(!build_network_layer_filter(DEFAULT_RELAY_PORT).contains("impostor"));
        assert!(!build_network_layer_filter(29081).contains("impostor"));
        assert!(!FORWARD_LAYER_FILTER.contains("impostor"));
    }

    fn wsl_test_flow(created_at: Instant, dns: Option<u16>) -> crate::nat_table::WslNatFlowEntry {
        crate::nat_table::WslNatFlowEntry {
            flow_id: 1,
            wsl_ip: Ipv4Addr::new(172, 20, 118, 42),
            orig_wsl_port: 51000,
            translated_src_port: 40000,
            orig_dst_ip: Ipv4Addr::new(1, 1, 1, 1),
            orig_dst_port: 443,
            wsl_host_ip: Ipv4Addr::new(172, 20, 112, 1),
            wsl_if_idx: 17,
            wsl_sub_if_idx: 0,
            direct_dns_port: dns,
            is_fake_ip_fallback: false,
            created_at,
            lifecycle: Arc::new(FlowLifecycleState::new()),
            forward_key: WslForwardNatKey {
                wsl_ip: Ipv4Addr::new(172, 20, 118, 42),
                wsl_port: 51000,
                orig_dst_ip: Ipv4Addr::new(1, 1, 1, 1),
                orig_dst_port: 443,
            },
        }
    }

    #[test]
    fn wsl_flow_tuple_helpers_validate_mismatched_flows() {
        let now = Instant::now();
        let entry = wsl_test_flow(now, None);
        assert!(wsl_flow_tuple_matches(
            &entry,
            Ipv4Addr::new(1, 1, 1, 1),
            443,
            false
        ));
        assert!(!wsl_flow_tuple_matches(
            &entry,
            Ipv4Addr::new(1, 1, 1, 2),
            443,
            false
        ));
        assert!(!wsl_flow_tuple_matches(
            &entry,
            Ipv4Addr::new(1, 1, 1, 1),
            8443,
            false
        ));
        assert!(!wsl_flow_tuple_matches(
            &entry,
            Ipv4Addr::new(1, 1, 1, 1),
            443,
            true
        ));

        let dns_entry = wsl_test_flow(now, Some(5353));
        assert!(wsl_flow_tuple_matches(
            &dns_entry,
            Ipv4Addr::new(1, 1, 1, 1),
            443,
            true
        ));
    }

    #[test]
    fn wsl_runtime_signature_revokes_on_engine_port_route_or_health_changes() {
        let route = Some(SystemUpdaterRuntimeRoute::ProfileRules(7));
        assert!(wsl_runtime_signature_matches(
            true,
            true,
            Some(31000),
            Some(31000),
            route,
            route,
            true
        ));
        assert!(!wsl_runtime_signature_matches(
            false,
            true,
            Some(31000),
            Some(31000),
            route,
            route,
            true
        ));
        assert!(!wsl_runtime_signature_matches(
            true,
            false,
            Some(31000),
            Some(31000),
            route,
            route,
            true
        ));
        assert!(!wsl_runtime_signature_matches(
            true,
            true,
            Some(31001),
            Some(31000),
            route,
            route,
            true
        ));
        assert!(!wsl_runtime_signature_matches(
            true,
            true,
            Some(31000),
            Some(31000),
            Some(SystemUpdaterRuntimeRoute::ProfileRules(8)),
            route,
            true
        ));
        assert!(!wsl_runtime_signature_matches(
            true,
            true,
            Some(31000),
            Some(31000),
            route,
            route,
            false
        ));
    }

    #[test]
    fn wsl_bypass_lan_keeps_gateway_dns_proxied_but_directs_other_lan_hosts() {
        let host_ip = Ipv4Addr::new(172, 20, 112, 1);
        assert!(should_bypass_wsl_lan(
            true,
            Ipv4Addr::new(192, 168, 1, 10),
            443,
            host_ip,
            true
        ));
        assert!(!should_bypass_wsl_lan(
            true,
            host_ip,
            53,
            host_ip,
            true
        ));
        assert!(should_bypass_wsl_lan(
            true,
            host_ip,
            53,
            host_ip,
            false
        ));
        assert!(!should_bypass_wsl_lan(
            false,
            Ipv4Addr::new(192, 168, 1, 10),
            443,
            host_ip,
            true
        ));
        assert!(!should_bypass_wsl_lan(
            true,
            Ipv4Addr::new(1, 1, 1, 1),
            443,
            host_ip,
            true
        ));
    }

    #[test]
    fn prepare_wsl_udp_reply_populates_ipv4_and_udp_checksums() {
        let Ok(api) = WinDivertApi::load() else {
            return;
        };
        let payload = [0x12, 0x34, 0x01, 0x00];
        let (packet, inject) = prepare_wsl_udp_reply(
            &api,
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            Ipv4Addr::new(172, 20, 118, 42),
            51000,
            17,
            &payload,
        );
        assert!(inject.outbound());
        assert!(inject.impostor());
        assert_eq!(inject.network().if_idx, 17);
        assert!(ipv4_udp_checksums_valid(&packet));
    }

    #[test]
    fn handle_inbound_wsl_udp_ignores_dns_when_forward_layer_is_inactive() {
        let state = make_forward_test_state();
        {
            let mut cfg = state.config.write().unwrap();
            cfg.engine_enabled = true;
            cfg.wsl_proxy.enabled = true;
            cfg.wsl_proxy.proxy_dns = true;
        }
        *state.wsl.adapters.write().unwrap() = vec![
            crate::wsl::subnet_from_ip_prefix(
                "vEthernet (WSL)",
                17,
                Ipv4Addr::new(172, 20, 112, 1),
                20,
            )
            .unwrap(),
        ];
        *state.dns_state.write().unwrap() = RuntimeDnsState {
            scope: DnsProxyScope::SystemTransparent,
            enhanced_mode: DnsEnhancedMode::FakeIp,
            block_dot_853: false,
            fail_closed: false,
            dns_port: Some(15353),
            mihomo_healthy: true,
            bootstrap_ips: Vec::new(),
        };
        assert!(!state.wsl.forward_active.load(Ordering::Acquire));

        let mut pkt = vec![0u8; 28 + 12];
        pkt[0] = 0x45;
        pkt[3] = pkt.len() as u8;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[172, 20, 118, 42]);
        pkt[16..20].copy_from_slice(&[172, 20, 112, 1]);
        pkt[20..22].copy_from_slice(&51000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&(8u16 + 12u16).to_be_bytes());
        let addr = WinDivertAddress::default();

        assert!(
            !handle_inbound_wsl_udp(&pkt, &addr, &state),
            "UDP/53 to WSL host IP must not be hijacked when forward layer is inactive"
        );
        assert_eq!(state.counters.total_connections.load(Ordering::Relaxed), 0);
        assert_eq!(state.counters.total_proxied.load(Ordering::Relaxed), 0);
    }

    fn ipv4_udp_checksums_valid(packet: &[u8]) -> bool {
        fn sum16(data: &[u8]) -> u32 {
            let mut sum = 0u32;
            for chunk in data.chunks(2) {
                let word = if chunk.len() == 2 {
                    u16::from_be_bytes([chunk[0], chunk[1]]) as u32
                } else {
                    (chunk[0] as u32) << 8
                };
                sum = sum.wrapping_add(word);
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            sum & 0xFFFF
        }
        if packet.len() < 28 {
            return false;
        }
        let ihl = ((packet[0] & 0x0F) as usize) * 4;
        if ihl < 20 || packet.len() < ihl + 8 {
            return false;
        }
        if sum16(&packet[..ihl]) != 0xFFFF {
            return false;
        }
        let udp = &packet[ihl..];
        let mut pseudo = Vec::with_capacity(12 + udp.len());
        pseudo.extend_from_slice(&packet[12..20]);
        pseudo.push(0);
        pseudo.push(17);
        pseudo.extend_from_slice(&(udp.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(udp);
        sum16(&pseudo) == 0xFFFF
    }

    #[test]
    fn parses_ipv6_hop_by_hop_fragment_and_excessive_headers() {
        let mut pkt = vec![0u8; 40 + 8 + 20];
        pkt[0] = 0x60; // IPv6
        pkt[6] = 0; // Hop-by-Hop Options next header
        pkt[40] = 6; // Next header = TCP
        pkt[41] = 0; // Length = (0 + 1) * 8 = 8 bytes
        pkt[48..50].copy_from_slice(&51234u16.to_be_bytes());
        pkt[50..52].copy_from_slice(&443u16.to_be_bytes());
        assert_eq!(
            parse_ipv6_transport(&pkt),
            Ipv6ParseOutcome::Transport {
                proto: 6,
                src_port: 51234,
                dst_port: 443,
                transport_offset: 48,
            }
        );

        // Build RST|ACK for SYN packet preceded by Hop-by-Hop extension header
        pkt[48 + 4..48 + 8].copy_from_slice(&0x12345678u32.to_be_bytes());
        pkt[48 + 13] = 0x02; // SYN
        pkt[8..24].copy_from_slice(&[0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        pkt[24..40].copy_from_slice(&[0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let rst_syn = build_ipv6_tcp_rst_packet(&pkt, 48).expect("valid IPv6 SYN RST");
        assert_eq!(rst_syn.len(), 60);
        assert_eq!(&rst_syn[8..24], &pkt[24..40]);
        assert_eq!(&rst_syn[24..40], &pkt[8..24]);
        assert_eq!(u16::from_be_bytes([rst_syn[40], rst_syn[41]]), 443);
        assert_eq!(u16::from_be_bytes([rst_syn[42], rst_syn[43]]), 51234);
        assert_eq!(rst_syn[53], 0x14); // RST | ACK
        assert_eq!(
            u32::from_be_bytes([rst_syn[48], rst_syn[49], rst_syn[50], rst_syn[51]]),
            0x12345679
        );

        // Build plain RST for ACK packet
        pkt[48 + 13] = 0x10; // ACK
        pkt[48 + 8..48 + 12].copy_from_slice(&0x0badc0deu32.to_be_bytes());
        let rst_ack = build_ipv6_tcp_rst_packet(&pkt, 48).expect("valid IPv6 ACK RST");
        assert_eq!(rst_ack[53], 0x04); // RST
        assert_eq!(
            u32::from_be_bytes([rst_ack[44], rst_ack[45], rst_ack[46], rst_ack[47]]),
            0x0badc0de
        );

        // RFC 9293: never respond to an outbound RST with another RST
        pkt[48 + 13] = 0x04;
        assert!(build_ipv6_tcp_rst_packet(&pkt, 48).is_none());

        // Non-initial IPv6 fragment must be flagged rather than treated as unknown pass-through
        let mut frag_pkt = vec![0u8; 40 + 8 + 20];
        frag_pkt[0] = 0x60;
        frag_pkt[6] = 44; // Fragment header
        frag_pkt[40] = 6; // Next header = TCP
        frag_pkt[42..44].copy_from_slice(&0x0010u16.to_be_bytes()); // offset != 0
        assert_eq!(
            parse_ipv6_transport(&frag_pkt),
            Ipv6ParseOutcome::NonInitialFragment
        );

        // Excessive (>32) extension headers must return MalformedOrExcessive
        let mut chain_pkt = vec![0u8; 40 + 34 * 8 + 20];
        chain_pkt[0] = 0x60;
        chain_pkt[6] = 60;
        for i in 0..34 {
            let off = 40 + i * 8;
            chain_pkt[off] = if i == 33 { 6 } else { 60 };
            chain_pkt[off + 1] = 0;
        }
        assert_eq!(
            parse_ipv6_transport(&chain_pkt),
            Ipv6ParseOutcome::MalformedOrExcessive
        );
    }

    #[test]
    fn dns_query_name_and_fake_ip_helpers() {
        assert!(is_fake_ip_v4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_fake_ip_v4(Ipv4Addr::new(198, 18, 255, 254)));
        assert!(!is_fake_ip_v4(Ipv4Addr::new(198, 19, 0, 1)));
        assert!(!is_fake_ip_v4(Ipv4Addr::new(8, 8, 8, 8)));

        let mut query = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        query.push(3);
        query.extend_from_slice(b"API");
        query.push(6);
        query.extend_from_slice(b"GitHub");
        query.push(3);
        query.extend_from_slice(b"com");
        query.push(0);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        assert_eq!(
            parse_dns_query_name(&query).as_deref(),
            Some("api.github.com")
        );

        // Short / malformed / compressed pointer packets must safely return None
        assert_eq!(parse_dns_query_name(&query[..8]), None);
        let compressed = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
        ];
        assert_eq!(parse_dns_query_name(&compressed), None);

        // UDP DNS reply validation against loopback source port spoofing & QR=0 injection
        let mut reply = query.clone();
        reply[2] |= 0x80; // QR = 1 (response)
        assert!(is_valid_dns_udp_reply(
            &reply,
            SocketAddr::from(([127, 0, 0, 1], 19053)),
            19053
        ));
        assert!(!is_valid_dns_udp_reply(
            &query, // QR = 0 (not a response)
            SocketAddr::from(([127, 0, 0, 1], 19053)),
            19053
        ));
        assert!(!is_valid_dns_udp_reply(
            &reply,
            SocketAddr::from(([127, 0, 0, 1], 49999)), // wrong local port
            19053
        ));
    }

    #[test]
    fn ipv6_dns_53_gating_respects_mode_uniformly_for_proxy_rules() {
        let controlled_redir = RuntimeDnsState {
            scope: DnsProxyScope::ControlledApps,
            enhanced_mode: DnsEnhancedMode::RedirHost,
            dns_port: Some(19053),
            mihomo_healthy: true,
            block_dot_853: true,
            ..RuntimeDnsState::default()
        };
        let controlled_fakeip = RuntimeDnsState {
            enhanced_mode: DnsEnhancedMode::FakeIp,
            ..controlled_redir.clone()
        };
        let off_state = RuntimeDnsState {
            scope: DnsProxyScope::Off,
            ..controlled_fakeip.clone()
        };
        let no_port_state = RuntimeDnsState {
            dns_port: None,
            ..controlled_redir.clone()
        };
        let builtin_action = RuleAction::Proxy {
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
        };
        let other_action = RuleAction::Proxy {
            proxy_id: Uuid::new_v4(),
        };

        assert!(should_block_ipv6_dns_53(&controlled_redir, Some(&builtin_action)));
        assert!(should_block_ipv6_dns_53(&controlled_redir, Some(&other_action)));
        assert!(should_block_ipv6_dns_53(&controlled_fakeip, Some(&builtin_action)));
        assert!(should_block_ipv6_dns_53(&controlled_fakeip, Some(&other_action)));
        assert!(!should_block_ipv6_dns_53(&controlled_fakeip, None));
        assert!(!should_block_ipv6_dns_53(&controlled_redir, Some(&RuleAction::Direct)));
        assert!(!should_block_ipv6_dns_53(&no_port_state, Some(&builtin_action)));
        assert!(!should_block_ipv6_dns_53(&off_state, Some(&builtin_action)));
    }

    #[test]
    fn dns_fail_closed_and_bootstrap_exemption_decisions() {
        let bootstrap = extract_bootstrap_ips(&[
            "223.5.5.5".into(),
            "udp://119.29.29.29:53".into(),
            "https://1.1.1.1/dns-query#DIRECT".into(),
            "https://dns.google/dns-query".into(),
            "[2400:3200::1]:53".into(),
            "2400:3200:baba::1".into(),
        ]);
        assert_eq!(
            bootstrap,
            vec![
                IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
                IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29)),
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V6("2400:3200::1".parse().unwrap()),
                IpAddr::V6("2400:3200:baba::1".parse().unwrap()),
            ]
        );

        let proxy_action = RuleAction::Proxy {
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
        };

        let unhealthy_controlled = RuntimeDnsState {
            scope: DnsProxyScope::ControlledApps,
            enhanced_mode: DnsEnhancedMode::RedirHost,
            block_dot_853: true,
            fail_closed: false,
            dns_port: Some(19053),
            mihomo_healthy: false,
            bootstrap_ips: bootstrap.clone(),
        };
        assert_eq!(
            decide_ipv4_dns_53(&unhealthy_controlled, Some(&proxy_action), true, false),
            DnsPort53Decision::BlockKillSwitch
        );
        assert_eq!(
            decide_ipv4_dns_53(&unhealthy_controlled, Some(&proxy_action), false, false),
            DnsPort53Decision::PassThrough
        );
        assert_eq!(
            should_block_dot_853(&unhealthy_controlled, Some(&proxy_action), true, false),
            Some("KILL_SWITCH_DROP")
        );
        assert_eq!(
            should_block_dot_853(&unhealthy_controlled, Some(&proxy_action), false, false),
            None
        );
        assert_eq!(
            should_block_ipv6_dns_53_decision(&unhealthy_controlled, Some(&proxy_action), true, false),
            Some("KILL_SWITCH_DROP")
        );
        assert_eq!(
            should_block_ipv6_dns_53_decision(&unhealthy_controlled, Some(&proxy_action), false, false),
            None
        );

        // No-port healthy edge behaves same as unhealthy for Fail-Closed
        let no_port_state = RuntimeDnsState {
            mihomo_healthy: true,
            dns_port: None,
            ..unhealthy_controlled.clone()
        };
        assert_eq!(
            decide_ipv4_dns_53(&no_port_state, Some(&proxy_action), true, false),
            DnsPort53Decision::BlockKillSwitch
        );

        // SystemTransparent unmatched (svchost.exe) respects fail_closed toggle
        let sys_fail_open = RuntimeDnsState {
            scope: DnsProxyScope::SystemTransparent,
            fail_closed: false,
            ..unhealthy_controlled.clone()
        };
        assert_eq!(
            decide_ipv4_dns_53(&sys_fail_open, None, false, false),
            DnsPort53Decision::PassThrough
        );
        assert_eq!(should_block_dot_853(&sys_fail_open, None, false, false), None);
        assert_eq!(
            should_block_ipv6_dns_53_decision(&sys_fail_open, None, false, false),
            None
        );
        assert!(!should_drop_unknown_pid_dns(
            &sys_fail_open,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            53
        ));
        assert!(!should_drop_unknown_pid_dns(
            &sys_fail_open,
            IpAddr::V6("2001:4860:4860::8888".parse().unwrap()),
            853
        ));

        let sys_fail_closed = RuntimeDnsState {
            fail_closed: true,
            ..sys_fail_open
        };
        assert_eq!(
            decide_ipv4_dns_53(&sys_fail_closed, None, false, false),
            DnsPort53Decision::BlockKillSwitch
        );
        assert_eq!(
            should_block_dot_853(&sys_fail_closed, None, false, false),
            Some("KILL_SWITCH_DROP")
        );
        assert_eq!(
            should_block_ipv6_dns_53_decision(&sys_fail_closed, None, false, false),
            Some("KILL_SWITCH_DROP")
        );
        assert!(should_drop_unknown_pid_dns(
            &sys_fail_closed,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            53
        ));
        assert!(should_drop_unknown_pid_dns(
            &sys_fail_closed,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            53
        ) == false);
        assert!(should_drop_unknown_pid_dns(
            &sys_fail_closed,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            853
        ));
        assert!(should_drop_unknown_pid_dns(
            &sys_fail_closed,
            IpAddr::V6("2001:4860:4860::8888".parse().unwrap()),
            53
        ));
        assert!(should_drop_unknown_pid_dns(
            &sys_fail_closed,
            IpAddr::V6("2001:4860:4860::8888".parse().unwrap()),
            853
        ));
        assert!(!should_drop_unknown_pid_dns(
            &sys_fail_closed,
            IpAddr::V6("2400:3200::1".parse().unwrap()),
            53
        ));
        assert!(!should_drop_unknown_pid_dns(
            &sys_fail_closed,
            IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
            53
        ));

        let sys_fail_closed_no_dot = RuntimeDnsState {
            block_dot_853: false,
            ..sys_fail_closed
        };
        assert!(!should_drop_unknown_pid_dns(
            &sys_fail_closed_no_dot,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            853
        ));
        assert!(should_drop_unknown_pid_dns(
            &sys_fail_closed_no_dot,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            53
        ));
    }

    #[test]
    fn custom_target_disallows_udp_and_resolve_proxy_fail_closed() {
        use antlane_common::custom_proxy_mihomo_name;

        let http_id = Uuid::new_v4();
        let socks_tcp_only_id = Uuid::new_v4();
        let socks_udp_id = Uuid::new_v4();

        let mut cfg = AppConfig::default();
        cfg.proxies = vec![
            ProxyServerConfig {
                id: http_id,
                name: "HTTP".into(),
                protocol: ProxyProtocol::Http,
                host: "10.0.0.1".into(),
                port: 8080,
                username: None,
                password: None,
                udp_enabled: false,
                probe_target: None,
                tls: false,
                tls_server_name: None,
            },
            ProxyServerConfig {
                id: socks_tcp_only_id,
                name: "SOCKS-TCP".into(),
                protocol: ProxyProtocol::Socks5,
                host: "10.0.0.2".into(),
                port: 1080,
                username: None,
                password: None,
                udp_enabled: false,
                probe_target: None,
                tls: false,
                tls_server_name: None,
            },
            ProxyServerConfig {
                id: socks_udp_id,
                name: "SOCKS-UDP".into(),
                protocol: ProxyProtocol::Socks5,
                host: "10.0.0.3".into(),
                port: 1081,
                username: None,
                password: None,
                udp_enabled: true,
                probe_target: None,
                tls: false,
                tls_server_name: None,
            },
        ];

        assert!(custom_target_disallows_udp(
            Some(&custom_proxy_mihomo_name(http_id)),
            &cfg
        ));
        assert!(custom_target_disallows_udp(
            Some(&custom_proxy_mihomo_name(socks_tcp_only_id)),
            &cfg
        ));
        assert!(!custom_target_disallows_udp(
            Some(&custom_proxy_mihomo_name(socks_udp_id)),
            &cfg
        ));
        assert!(!custom_target_disallows_udp(Some("ProxyGroup"), &cfg));
        assert!(!custom_target_disallows_udp(None, &cfg));

        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        struct DummySink;
        impl EventSink for DummySink {
            fn emit(&self, _event: ConnectionEvent) {}
        }
        let state = SharedInterceptorState {
            config: RwLock::new(cfg.clone()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(DummySink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(Some(cfg.proxies[2].clone())),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };
        assert!(state.resolve_proxy(http_id, &cfg).is_none());
        assert!(state.resolve_proxy(BUILTIN_MIHOMO_PROXY_ID, &cfg).is_some());

        let custom_target = custom_proxy_mihomo_name(socks_udp_id);
        let rule_id = Uuid::new_v4();
        // Missing custom target in mihomo_target_ports must fail closed (None)
        assert!(state
            .resolve_proxy_for_rule(
                BUILTIN_MIHOMO_PROXY_ID,
                Some(&custom_target),
                rule_id,
                false,
                false,
                &cfg,
            )
            .is_none());
        // Subscription target missing from mihomo_target_ports still falls back to default internal port for non-KS
        let fallback_sub = state
            .resolve_proxy_for_rule(
                BUILTIN_MIHOMO_PROXY_ID,
                Some("HK-Group"),
                rule_id,
                false,
                false,
                &cfg,
            )
            .unwrap();
        assert_eq!(fallback_sub.port, 1081);

        // Once target port is registered, custom target resolves to that dedicated listener port
        state
            .mihomo_target_ports
            .write()
            .unwrap()
            .insert(custom_target.clone(), 31005);
        let resolved_custom = state
            .resolve_proxy_for_rule(
                BUILTIN_MIHOMO_PROXY_ID,
                Some(&custom_target),
                rule_id,
                false,
                false,
                &cfg,
            )
            .unwrap();
        assert_eq!(resolved_custom.port, 31005);
    }

    #[test]
    fn tcp_flow_authorization_revokes_existing_flow_when_rule_retargeted() {
        use antlane_common::AppRule;

        struct DummySink;
        impl EventSink for DummySink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let helper = crate::process_tree::test_support::IsolatedTestExe::spawn_idle("tcp_retarget");
        let live_pid = helper.pid();

        let proxy_id = BUILTIN_MIHOMO_PROXY_ID;
        let rule_id = Uuid::new_v4();
        let proxy = ProxyServerConfig {
            id: proxy_id,
            name: "BuiltIn".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 19080,
            username: Some("antlane".into()),
            password: Some("secret".into()),
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        let rule = AppRule {
            id: rule_id,
            name: "IsolatedRule".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: helper.normalized_path(),
            include_children: true,
            kill_switch: true,
            mihomo_target: None,
            action: RuleAction::Proxy { proxy_id },
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        };
        let mut cfg = AppConfig::default();
        cfg.rules.push(rule.clone());

        let process_tree = Arc::new(ProcessTreeTracker::new());
        process_tree.update_rules(&cfg.rules);
        let mut health = std::collections::HashMap::new();
        health.insert(
            proxy_id,
            ProxyHealthStatus {
                proxy_id,
                healthy: true,
                latency_ms: Some(10),
                last_checked_ms: 100,
                last_error: None,
            },
        );
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(cfg),
            health: RwLock::new(health),
            process_tree,
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(DummySink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(Some(proxy)),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(Some(19080)),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        let live_flow = NatFlowEntry {
            flow_id: 1,
            orig_dst_port: 443,
            if_idx: 1,
            sub_if_idx: 0,
            proxy_id,
            rule_id,
            rule_name: rule.name.clone(),
            mihomo_target: None,
            upstream_fingerprint: None,
            rule_match_mode: rule.match_mode,
            rule_pattern: AppConfig::normalize_pattern(rule.match_mode, &rule.pattern),
            pid: live_pid,
            process_name: helper.file_name(),
            process_path: helper.normalized_path(),
            root_process_name: None,
            direct_dns_port: None,
            is_fake_ip_fallback: false,
            preset_id: None,
            process_creation_time: 0,
            kill_switch: true,
            ks_strict_epoch: 0,
            created_at: Instant::now(),
            lifecycle: Arc::new(FlowLifecycleState::new_attached()),
        };
        let dst = Ipv4Addr::new(93, 184, 216, 34);
        assert!(is_tcp_flow_still_authorized(&state, &live_flow, dst));

        let mut exited_flow = live_flow.clone();
        exited_flow.pid = u32::MAX - 1;
        assert!(is_tcp_flow_still_authorized(&state, &exited_flow, dst));

        // Retarget the same rule_id from the isolated helper exe -> other-app.exe
        let mut retargeted = rule;
        retargeted.pattern = r"c:\nonexistent\other-app.exe".into();
        {
            let mut cfg_guard = state.config.write().unwrap();
            cfg_guard.rules[0] = retargeted.clone();
        }
        state
            .process_tree
            .update_rules(std::slice::from_ref(&retargeted));

        assert!(!is_tcp_flow_still_authorized(&state, &live_flow, dst));
        assert!(!is_tcp_flow_still_authorized(&state, &exited_flow, dst));
    }

    #[test]
    fn tcp_flow_authorization_revokes_custom_proxy_on_missing_port_or_upstream_edit() {
        use antlane_common::{custom_proxy_mihomo_name, AppRule};

        struct DummySink;
        impl EventSink for DummySink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let custom_id = Uuid::new_v4();
        let custom_target = custom_proxy_mihomo_name(custom_id);
        let rule_id = Uuid::new_v4();

        let builtin_proxy = ProxyServerConfig {
            id: BUILTIN_MIHOMO_PROXY_ID,
            name: "BuiltIn".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 19080,
            username: Some("antlane".into()),
            password: Some("secret".into()),
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        let custom_proxy = ProxyServerConfig {
            id: custom_id,
            name: "DedicatedVPS".into(),
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.10".into(),
            port: 1080,
            username: Some("alice".into()),
            password: Some("pw1".into()),
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        let rule = AppRule {
            id: rule_id,
            name: "CustomRule".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "nonexistent-custom-flow-app.exe".into(),
            include_children: true,
            kill_switch: true,
            mihomo_target: Some(custom_target.clone()),
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        };
        let mut cfg = AppConfig::default();
        cfg.proxies.push(custom_proxy);
        cfg.rules.push(rule.clone());

        let initial_fp =
            SharedInterceptorState::custom_proxy_fingerprint_for_target(Some(&custom_target), &cfg);
        assert!(initial_fp.is_some());

        let mut health = std::collections::HashMap::new();
        health.insert(
            BUILTIN_MIHOMO_PROXY_ID,
            ProxyHealthStatus {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                healthy: true,
                latency_ms: Some(10),
                last_checked_ms: 100,
                last_error: None,
            },
        );
        let mut target_ports = std::collections::HashMap::new();
        target_ports.insert(custom_target.clone(), 31009);

        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(cfg),
            health: RwLock::new(health),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(DummySink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(Some(builtin_proxy)),
            mihomo_target_ports: RwLock::new(target_ports.clone()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(target_ports),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        let flow = NatFlowEntry {
            flow_id: 7,
            orig_dst_port: 443,
            if_idx: 1,
            sub_if_idx: 0,
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            rule_id,
            rule_name: rule.name.clone(),
            mihomo_target: Some(custom_target.clone()),
            upstream_fingerprint: initial_fp,
            rule_match_mode: rule.match_mode,
            rule_pattern: AppConfig::normalize_pattern(rule.match_mode, &rule.pattern),
            pid: u32::MAX - 2,
            process_name: "nonexistent-custom-flow-app.exe".into(),
            process_path: String::new(),
            root_process_name: None,
            direct_dns_port: None,
            is_fake_ip_fallback: false,
            preset_id: None,
            process_creation_time: 0,
            kill_switch: true,
            ks_strict_epoch: 0,
            created_at: Instant::now(),
            lifecycle: Arc::new(FlowLifecycleState::new_attached()),
        };

        let dst = Ipv4Addr::new(93, 184, 216, 34);
        assert!(is_tcp_flow_still_authorized(&state, &flow, dst));

        // Cosmetic display name edit keeps the flow authorized
        {
            let mut cfg_guard = state.config.write().unwrap();
            cfg_guard.proxies[0].name = "RenamedVPS".into();
        }
        assert!(is_tcp_flow_still_authorized(&state, &flow, dst));

        // Changing host/port/password/udp_enabled/tls revokes the flow
        for mutate in [
            Box::new(|p: &mut ProxyServerConfig| p.host = "198.51.100.11".into())
                as Box<dyn FnOnce(&mut ProxyServerConfig)>,
            Box::new(|p: &mut ProxyServerConfig| p.port = 1081),
            Box::new(|p: &mut ProxyServerConfig| p.password = Some("pw2".into())),
            Box::new(|p: &mut ProxyServerConfig| p.udp_enabled = false),
            Box::new(|p: &mut ProxyServerConfig| p.tls = true),
        ] {
            let prev = state.config.read().unwrap().proxies[0].clone();
            {
                let mut cfg_guard = state.config.write().unwrap();
                mutate(&mut cfg_guard.proxies[0]);
            }
            assert!(!is_tcp_flow_still_authorized(&state, &flow, dst));
            state.config.write().unwrap().proxies[0] = prev;
            assert!(is_tcp_flow_still_authorized(&state, &flow, dst));
        }

        // Changing HTTP+TLS SNI revokes the flow, while cosmetic case/whitespace does not
        {
            let mut cfg_guard = state.config.write().unwrap();
            cfg_guard.proxies[0].protocol = ProxyProtocol::Http;
            cfg_guard.proxies[0].tls = true;
            cfg_guard.proxies[0].tls_server_name = Some("sni-a.example.com".into());
        }
        let mut tls_flow = flow.clone();
        tls_flow.upstream_fingerprint = {
            let cfg_guard = state.config.read().unwrap();
            SharedInterceptorState::custom_proxy_fingerprint_for_target(
                Some(&custom_target),
                &cfg_guard,
            )
        };
        assert!(is_tcp_flow_still_authorized(&state, &tls_flow, dst));

        state.config.write().unwrap().proxies[0].tls_server_name =
            Some("  SNI-A.Example.Com  ".into());
        assert!(is_tcp_flow_still_authorized(&state, &tls_flow, dst));

        state.config.write().unwrap().proxies[0].tls_server_name =
            Some("sni-b.example.com".into());
        assert!(!is_tcp_flow_still_authorized(&state, &tls_flow, dst));

        // Removing the mihomo_target_ports / mihomo_ks_target_ports entry revokes the flow
        state.mihomo_target_ports.write().unwrap().clear();
        state.mihomo_ks_target_ports.write().unwrap().clear();
        assert!(!is_tcp_flow_still_authorized(&state, &flow, dst));
    }

    #[test]
    fn system_updater_rule_proxy_resolution_and_flow_revocation() {
        struct DummySink;
        impl EventSink for DummySink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let builtin_proxy = ProxyServerConfig {
            id: BUILTIN_MIHOMO_PROXY_ID,
            name: "BuiltIn".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 19080,
            username: Some("antlane".into()),
            password: Some("secret".into()),
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        let mut cfg = AppConfig::default();
        cfg.system_updater.enabled = true;
        let initial_route = Some(SystemUpdaterRuntimeRoute::ProfileRules(0x1010));
        let fp = SharedInterceptorState::system_updater_fingerprint(&cfg, initial_route);
        assert!(fp.is_some());

        let mut health = std::collections::HashMap::new();
        health.insert(
            BUILTIN_MIHOMO_PROXY_ID,
            ProxyHealthStatus {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                healthy: true,
                latency_ms: Some(10),
                last_checked_ms: 100,
                last_error: None,
            },
        );
        let target_ports = std::collections::HashMap::new();
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(cfg),
            health: RwLock::new(health),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(DummySink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(Some(builtin_proxy)),
            mihomo_target_ports: RwLock::new(target_ports),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(Some(31020)),
            mihomo_system_updater_route: RwLock::new(initial_route),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        let cfg_snap = state.config.read().unwrap().clone();
        let resolved = state
            .resolve_proxy_for_rule(
                BUILTIN_MIHOMO_PROXY_ID,
                Some(SYSTEM_UPDATER_LISTENER_NAME),
                SYSTEM_UPDATER_RULE_ID,
                false,
                false,
                &cfg_snap,
            )
            .expect("updater listener port must resolve");
        assert_eq!(resolved.port, 31020);

        let flow = NatFlowEntry {
            flow_id: 99,
            orig_dst_port: 443,
            if_idx: 1,
            sub_if_idx: 0,
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            rule_id: SYSTEM_UPDATER_RULE_ID,
            rule_name: "系统应用更新通道".into(),
            mihomo_target: Some(SYSTEM_UPDATER_LISTENER_NAME.into()),
            upstream_fingerprint: fp,
            rule_match_mode: MatchMode::ProcessName,
            rule_pattern: SYSTEM_UPDATER_LISTENER_NAME.into(),
            pid: 9999,
            process_name: "svchost.exe [AppXSvc]".into(),
            process_path: r"c:\windows\system32\svchost.exe".into(),
            root_process_name: Some("AppXSvc".into()),
            direct_dns_port: None,
            is_fake_ip_fallback: false,
            preset_id: None,
            process_creation_time: 0,
            kill_switch: false,
            ks_strict_epoch: 0,
            created_at: Instant::now(),
            lifecycle: Arc::new(FlowLifecycleState::new_attached()),
        };
        let dst = Ipv4Addr::new(93, 184, 216, 34);
        assert!(is_tcp_flow_still_authorized(&state, &flow, dst));

        // Switching mode (e.g. Global -> Rule updates runtime_route) must revoke active updater flows.
        *state.mihomo_system_updater_route.write().unwrap() =
            Some(SystemUpdaterRuntimeRoute::ProfileRules(0x2020));
        assert!(!is_tcp_flow_still_authorized(&state, &flow, dst));
        *state.mihomo_system_updater_route.write().unwrap() = initial_route;
        assert!(is_tcp_flow_still_authorized(&state, &flow, dst));

        // Disabling system_updater revokes active flows immediately
        state.config.write().unwrap().system_updater.enabled = false;
        assert!(!is_tcp_flow_still_authorized(&state, &flow, dst));
        state.config.write().unwrap().system_updater.enabled = true;

        // Explicit higher-priority app rule matching the PID must revoke active updater flows
        let self_pid = std::process::id();
        let self_exe = std::env::current_exe()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let mut self_flow = flow.clone();
        self_flow.pid = self_pid;
        assert!(is_tcp_flow_still_authorized(&state, &self_flow, dst));
        state.process_tree.update_rules(&[AppRule {
            id: Uuid::new_v4(),
            name: "BlockSelf".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: self_exe,
            include_children: false,
            kill_switch: false,
            action: RuleAction::Block,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        }]);
        assert!(!is_tcp_flow_still_authorized(&state, &self_flow, dst));
        state.process_tree.update_rules(&[]);

        // Missing system_updater_port fails closed (None) and revokes flow
        *state.mihomo_system_updater_port.write().unwrap() = None;
        assert!(state
            .resolve_proxy_for_rule(
                BUILTIN_MIHOMO_PROXY_ID,
                Some(SYSTEM_UPDATER_LISTENER_NAME),
                SYSTEM_UPDATER_RULE_ID,
                false,
                false,
                &cfg_snap,
            )
            .is_none());
        assert!(!is_tcp_flow_still_authorized(&state, &flow, dst));
    }

    #[test]
    fn non_global_ip_helpers_classify_lan_and_public_addresses() {
        assert!(is_non_global_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_non_global_ipv4(Ipv4Addr::new(172, 16, 0, 1)));
        assert!(is_non_global_ipv4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(is_non_global_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(is_non_global_ipv4(Ipv4Addr::new(169, 254, 1, 1)));
        assert!(is_non_global_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(is_non_global_ipv4(Ipv4Addr::new(224, 0, 0, 251)));
        assert!(is_non_global_ipv4(Ipv4Addr::new(255, 255, 255, 255)));
        assert!(!is_non_global_ipv4(Ipv4Addr::new(1, 1, 1, 1)));

        assert!(is_non_global_ipv6("fe80::1".parse().unwrap()));
        assert!(is_non_global_ipv6("fd00::1".parse().unwrap()));
        assert!(is_non_global_ipv6("::1".parse().unwrap()));
        assert!(is_non_global_ipv6("ff02::1".parse().unwrap()));
        assert!(!is_non_global_ipv6("2606:4700::1".parse().unwrap()));
    }

    #[test]
    fn system_updater_fingerprint_ignores_unused_fallback_proxy_when_subscription_active() {
        let p1_id = Uuid::new_v4();
        let p2_id = Uuid::new_v4();
        let mut cfg = AppConfig {
            system_updater: antlane_common::SystemUpdaterProxyConfig {
                enabled: true,
                target_override: None,
                fallback_proxy_id: Some(p2_id),
                bypass_microsoft_update: true,
            },
            proxies: vec![
                ProxyServerConfig {
                    id: p1_id,
                    name: "P1".into(),
                    protocol: ProxyProtocol::Socks5,
                    host: "198.51.100.1".into(),
                    port: 1080,
                    username: None,
                    password: None,
                    udp_enabled: true,
                    probe_target: None,
                    tls: false,
                    tls_server_name: None,
                },
                ProxyServerConfig {
                    id: p2_id,
                    name: "P2".into(),
                    protocol: ProxyProtocol::Socks5,
                    host: "198.51.100.2".into(),
                    port: 1080,
                    username: None,
                    password: Some("old-pass".into()),
                    udp_enabled: true,
                    probe_target: None,
                    tls: false,
                    tls_server_name: None,
                },
            ],
            ..AppConfig::default()
        };

        let fp_sub_a_before = SharedInterceptorState::system_updater_fingerprint(
            &cfg,
            Some(SystemUpdaterRuntimeRoute::ProfileRules(0x1111)),
        );
        let fp_sub_b = SharedInterceptorState::system_updater_fingerprint(
            &cfg,
            Some(SystemUpdaterRuntimeRoute::ProfileRules(0x2222)),
        );
        let fp_custom_before = SharedInterceptorState::system_updater_fingerprint(
            &cfg,
            Some(SystemUpdaterRuntimeRoute::PinnedCustomProxy(0x3333)),
        );
        assert_ne!(fp_sub_a_before, fp_custom_before);
        assert_ne!(
            fp_sub_a_before, fp_sub_b,
            "switching active subscription profile A -> B must change updater flow fingerprint"
        );

        // Switching mode (e.g. Global -> Rule) or switching subscription under a pinned subscription node HK
        // must also change the flow fingerprint even with the same target_override string.
        cfg.system_updater.target_override = Some("HK".into());
        let fp_pinned_sub_a = SharedInterceptorState::system_updater_fingerprint(
            &cfg,
            Some(SystemUpdaterRuntimeRoute::PinnedSubscriptionTarget(0xaaaa)),
        );
        let fp_pinned_sub_b = SharedInterceptorState::system_updater_fingerprint(
            &cfg,
            Some(SystemUpdaterRuntimeRoute::PinnedSubscriptionTarget(0xbbbb)),
        );
        assert_ne!(
            fp_pinned_sub_a, fp_pinned_sub_b,
            "pinned subscription node HK across different subscriptions/modes must revoke old flows"
        );
        cfg.system_updater.target_override = None;

        // Editing the unused fallback custom proxy must NOT invalidate flows routed via ProfileRules.
        cfg.proxies[1].port = 2080;
        cfg.proxies[1].password = Some("new-pass".into());
        let fp_sub_a_after = SharedInterceptorState::system_updater_fingerprint(
            &cfg,
            Some(SystemUpdaterRuntimeRoute::ProfileRules(0x1111)),
        );
        let fp_custom_after = SharedInterceptorState::system_updater_fingerprint(
            &cfg,
            Some(SystemUpdaterRuntimeRoute::PinnedCustomProxy(0x3333)),
        );
        assert_eq!(fp_sub_a_before, fp_sub_a_after);
        assert_ne!(fp_custom_before, fp_custom_after);
    }

    #[test]
    fn udp_policy_cache_invalidates_when_registered_package_volumes_change() {
        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        let old_epoch = crate::process_tree::registered_windowsapps_roots_epoch();
        let policy_key = UdpPolicyKey {
            local_ip: Ipv4Addr::new(192, 168, 1, 10),
            local_port: 54321,
            remote_ip: Ipv4Addr::new(1, 1, 1, 1),
            remote_port: 443,
        };
        let other_local_key = UdpPolicyKey {
            local_ip: Ipv4Addr::new(10, 0, 0, 2),
            ..policy_key
        };
        let other_remote_key = UdpPolicyKey {
            remote_ip: Ipv4Addr::new(8, 8, 8, 8),
            ..policy_key
        };
        state.udp_policies.insert(
            policy_key,
            UdpBindPolicy {
                pid: 4242,
                process_name: "app.exe".into(),
                process_path: r"d:\wpsystem\windowsapps\app_1.0_x64__abc\app.exe".into(),
                root_process_name: None,
                rule_id: Uuid::new_v4(),
                rule_name: "DirectFallback".into(),
                mihomo_target: None,
                action: RuleAction::Direct,
                kill_switch: false,
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                target_exempt_direct: false,
            preset_id: None,
            process_creation_time: 0,
                event_logged: true,
                roots_epoch: old_epoch,
                created_at: Instant::now(),
                last_active_ms: monotonic_now_ms(),
            },
        );

        assert!(lookup_cached_udp_policy(&state, policy_key, 4242, old_epoch).is_some());
        assert!(lookup_cached_udp_policy(&state, policy_key, 9999, old_epoch).is_none());
        assert!(lookup_cached_udp_policy(&state, other_local_key, 4242, old_epoch).is_none());
        assert!(lookup_cached_udp_policy(&state, other_remote_key, 4242, old_epoch).is_none());

        crate::process_tree::bump_registered_windowsapps_roots_epoch_for_test();
        let new_epoch = crate::process_tree::registered_windowsapps_roots_epoch();
        assert_ne!(new_epoch, old_epoch);
        assert!(lookup_cached_udp_policy(&state, policy_key, 4242, new_epoch).is_none());
    }

    #[test]
    fn udp_relay_reuse_requires_matching_route_and_safe_removal() {
        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        let key = UdpSessionKey {
            socket: UdpSocketKey {
                client_ip: Ipv4Addr::new(192, 168, 1, 10),
                client_port: 55555,
                pid: 4242,
            },
            lane: UdpOutboundLaneKey {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                proxy_port: 31001,
            },
        };
        let route_a = UdpRelayRouteKey {
            pid: 4242,
            is_fake_ip: false,
            rule_id: Uuid::new_v4(),
            roots_epoch: 1,
            ks_strict_epoch: 0,
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            proxy_host: "127.0.0.1".into(),
            proxy_port: 31001,
            proxy_username: Some("u".into()),
            proxy_password: Some("p".into()),
        };
        let (tx_a, mut rx_a) = mpsc::channel(8);
        insert_udp_relay(
            &state,
            key,
            UdpRelayChannel::new(10, route_a.clone(), tx_a).0,
        );

        // Matching route reuses relay A.
        assert!(try_reuse_udp_relay(
            &state,
            &key,
            &route_a,
            (Ipv4Addr::new(1, 1, 1, 1), 443, b"pkt1".to_vec())
        )
        .is_ok());
        assert_eq!(rx_a.try_recv().unwrap().2, b"pkt1");

        // Changed proxy port / rule / roots_epoch rejects reuse so datagrams never go to stale relay A.
        let mut route_b = route_a.clone();
        route_b.proxy_port = 31002;
        route_b.roots_epoch = 2;
        let rejected = try_reuse_udp_relay(
            &state,
            &key,
            &route_b,
            (Ipv4Addr::new(1, 1, 1, 1), 443, b"pkt2".to_vec()),
        );
        assert_eq!(
            rejected.unwrap_err().2,
            b"pkt2".to_vec(),
            "stale relay must not swallow packet meant for new route"
        );
        assert!(rx_a.try_recv().is_err());

        // Replacing with relay B (id 11) and letting old relay A exit must keep relay B intact,
        // and removing relay B cleans up the outer socket bucket with zero empty-bucket leak.
        let (tx_b, _rx_b) = mpsc::channel(8);
        insert_udp_relay(
            &state,
            key,
            UdpRelayChannel::new(11, route_b, tx_b).0,
        );
        remove_udp_relay_if_matching(&state, &key, 10);
        assert!(state
            .udp_relays
            .get(&key.socket)
            .is_some_and(|m| m.contains_key(&key.lane)));
        remove_udp_relay_if_matching(&state, &key, 11);
        assert!(!state.udp_relays.contains_key(&key.socket));
    }

    #[test]
    fn direct_packet_preserves_same_rule_fake_ip_udp_relay_on_same_socket() {
        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        let client_ip = Ipv4Addr::new(192, 168, 1, 10);
        let socket_key = UdpSocketKey {
            client_ip,
            client_port: 55666,
            pid: 4343,
        };
        let key = UdpSessionKey {
            socket: socket_key,
            lane: UdpOutboundLaneKey {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                proxy_port: 19080,
            },
        };
        let direct_rule_id = Uuid::new_v4();
        let fake_ip_route = UdpRelayRouteKey {
            pid: 4343,
            is_fake_ip: true,
            rule_id: direct_rule_id,
            roots_epoch: 5,
            ks_strict_epoch: 0,
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            proxy_host: "127.0.0.1".into(),
            proxy_port: 19080,
            proxy_username: None,
            proxy_password: None,
        };
        let (tx, _rx) = mpsc::channel(4);
        insert_udp_relay(
            &state,
            key,
            UdpRelayChannel::new(1, fake_ip_route.clone(), tx.clone()).0,
        );

        // Regular LAN/direct packet matching the exact same Direct rule at the same roots_epoch
        // must preserve the Fake-IP SOCKS5 relay on that socket.
        prune_udp_relay_for_direct_packet(&state, &socket_key, direct_rule_id, 5);
        assert!(state
            .udp_relays
            .get(&socket_key)
            .is_some_and(|m| m.contains_key(&key.lane)));

        // Rule change or package-volume epoch change DOES prune the old relay and removes the empty bucket.
        prune_udp_relay_for_direct_packet(&state, &socket_key, direct_rule_id, 6);
        assert!(!state.udp_relays.contains_key(&socket_key));

        // Normal non-Fake-IP proxy relay transition to Direct also prunes the relay and removes the empty bucket.
        let mut normal_proxy_route = fake_ip_route;
        normal_proxy_route.is_fake_ip = false;
        insert_udp_relay(
            &state,
            key,
            UdpRelayChannel::new(2, normal_proxy_route, tx).0,
        );
        prune_udp_relay_for_direct_packet(&state, &socket_key, direct_rule_id, 5);
        assert!(!state.udp_relays.contains_key(&socket_key));
    }

    #[test]
    fn strict_resolve_proxy_for_rule_never_falls_back_to_antlane_mixed_when_ks_listener_missing() {
        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let mut cfg = AppConfig::default();
        let mut builtin = ProxyServerConfig {
            id: BUILTIN_MIHOMO_PROXY_ID,
            name: "BuiltIn".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 19080,
            username: Some("antlane".into()),
            password: Some("secret".into()),
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        cfg.proxies.push(builtin.clone());

        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(cfg.clone()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(Some(builtin.clone())),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        let rule_id = Uuid::new_v4();
        // Non-KS falls back to antlane-mixed port 19080
        assert_eq!(
            state
                .resolve_proxy_for_rule(BUILTIN_MIHOMO_PROXY_ID, None, rule_id, false, false, &cfg)
                .map(|p| p.port),
            Some(19080)
        );
        // KS must fail closed (None) until strict listener port is published
        assert!(state
            .resolve_proxy_for_rule(BUILTIN_MIHOMO_PROXY_ID, None, rule_id, true, false, &cfg)
            .is_none());
        assert!(state
            .resolve_proxy_for_rule(
                BUILTIN_MIHOMO_PROXY_ID,
                Some("Proxy"),
                rule_id,
                true,
                false,
                &cfg
            )
            .is_none());

        *state.mihomo_ks_rules_port.write().unwrap() = Some(31050);
        state
            .mihomo_ks_target_ports
            .write()
            .unwrap()
            .insert("Proxy".into(), 31051);

        builtin.port = 31050;
        assert_eq!(
            state
                .resolve_proxy_for_rule(BUILTIN_MIHOMO_PROXY_ID, None, rule_id, true, false, &cfg)
                .map(|p| p.port),
            Some(31050)
        );
        assert_eq!(
            state
                .resolve_proxy_for_rule(
                    BUILTIN_MIHOMO_PROXY_ID,
                    Some("Proxy"),
                    rule_id,
                    true,
                    false,
                    &cfg
                )
                .map(|p| p.port),
            Some(31051)
        );
    }

    #[test]
    fn strict_dns_and_tcp_flow_auth_revoke_on_direct_block_and_epoch_bump() {
        use antlane_common::AppRule;

        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let proxy_action = RuleAction::Proxy {
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
        };
        let healthy_dns = RuntimeDnsState {
            scope: DnsProxyScope::ControlledApps,
            enhanced_mode: DnsEnhancedMode::RedirHost,
            block_dot_853: true,
            fail_closed: true,
            dns_port: Some(19053),
            mihomo_healthy: true,
            bootstrap_ips: Vec::new(),
        };
        // Even with healthy DNS, rule_direct_blocked forces BlockKillSwitch / KILL_SWITCH_DROP
        assert_eq!(
            decide_ipv4_dns_53(&healthy_dns, Some(&proxy_action), true, true),
            DnsPort53Decision::BlockKillSwitch
        );
        assert_eq!(
            should_block_dot_853(&healthy_dns, Some(&proxy_action), true, true),
            Some("KILL_SWITCH_DROP")
        );
        assert_eq!(
            should_block_ipv6_dns_53_decision(&healthy_dns, Some(&proxy_action), true, true),
            Some("KILL_SWITCH_DROP")
        );

        let off_dns = RuntimeDnsState {
            scope: DnsProxyScope::Off,
            ..healthy_dns
        };
        assert_eq!(
            decide_ipv4_dns_53(&off_dns, Some(&proxy_action), true, true),
            DnsPort53Decision::BlockKillSwitch
        );

        let helper = crate::process_tree::test_support::IsolatedTestExe::spawn_idle("ks_revoke");
        let rule_id = Uuid::new_v4();
        let rule = AppRule {
            id: rule_id,
            name: "StrictRule".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: helper.normalized_path(),
            include_children: true,
            kill_switch: true,
            mihomo_target: None,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        };
        let mut cfg = AppConfig::default();
        cfg.rules.push(rule.clone());
        let process_tree = Arc::new(ProcessTreeTracker::new());
        process_tree.update_rules(&cfg.rules);
        let mut health = std::collections::HashMap::new();
        health.insert(
            BUILTIN_MIHOMO_PROXY_ID,
            ProxyHealthStatus {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                healthy: true,
                latency_ms: Some(10),
                last_checked_ms: 100,
                last_error: None,
            },
        );
        let builtin = ProxyServerConfig {
            id: BUILTIN_MIHOMO_PROXY_ID,
            name: "BuiltIn".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 19080,
            username: Some("antlane".into()),
            password: Some("secret".into()),
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(cfg),
            health: RwLock::new(health),
            process_tree,
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(Some(builtin)),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(Some(31050)),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(1),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };
        let flow = NatFlowEntry {
            flow_id: 1,
            orig_dst_port: 443,
            if_idx: 1,
            sub_if_idx: 0,
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            rule_id,
            rule_name: rule.name,
            mihomo_target: None,
            upstream_fingerprint: None,
            rule_match_mode: rule.match_mode,
            rule_pattern: AppConfig::normalize_pattern(rule.match_mode, &rule.pattern),
            pid: helper.pid(),
            process_name: helper.file_name(),
            process_path: helper.normalized_path(),
            root_process_name: None,
            direct_dns_port: None,
            is_fake_ip_fallback: false,
            preset_id: None,
            process_creation_time: 0,
            kill_switch: true,
            ks_strict_epoch: 1,
            created_at: Instant::now(),
            lifecycle: Arc::new(FlowLifecycleState::new_attached()),
        };
        let dst = Ipv4Addr::new(93, 184, 216, 34);
        assert!(is_tcp_flow_still_authorized(&state, &flow, dst));

        // Direct block revokes active flow immediately
        state
            .mihomo_direct_blocked_rules
            .write()
            .unwrap()
            .insert(rule_id, "blocked".into());
        assert!(!is_tcp_flow_still_authorized(&state, &flow, dst));
        state.mihomo_direct_blocked_rules.write().unwrap().clear();
        assert!(is_tcp_flow_still_authorized(&state, &flow, dst));

        // Epoch bump revokes active flow
        state.mihomo_ks_strict_epoch.fetch_add(1, Ordering::AcqRel);
        assert!(!is_tcp_flow_still_authorized(&state, &flow, dst));
    }

    #[test]
    fn ipv4_pid_resolution_falls_back_to_dual_stack_ipv6_sockets() {
        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(1),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        let loop_ip = Ipv4Addr::new(127, 0, 0, 1);
        let other_ip = Ipv4Addr::new(192, 168, 1, 50);
        let probe_dst = Ipv4Addr::new(203, 0, 113, 1);
        let wrong_dst = Ipv4Addr::new(203, 0, 113, 2);

        // Classification rejects pure IPv6 addresses and narrows [::] / ::ffff:v4 / NativeV4 safely
        assert_eq!(
            classify_socket_v4_eligibility(
                true,
                6,
                WINDIVERT_EVENT_SOCKET_CONNECT,
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V6("2001:4860:4860::8888".parse().unwrap()),
                443,
            ),
            DualStackV4Eligibility::PureV6Only {
                local_ip: Ipv6Addr::LOCALHOST,
                remote_ip: Some("2001:4860:4860::8888".parse().unwrap()),
                remote_port: 443,
            }
        );
        assert_eq!(
            classify_socket_v4_eligibility(
                true,
                17,
                WINDIVERT_EVENT_SOCKET_BIND,
                IpAddr::V6("fe80::1".parse().unwrap()),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                0,
            ),
            DualStackV4Eligibility::PureV6Only {
                local_ip: "fe80::1".parse().unwrap(),
                remote_ip: None,
                remote_port: 0,
            }
        );
        assert_eq!(
            classify_socket_v4_eligibility(
                true,
                17,
                WINDIVERT_EVENT_SOCKET_BIND,
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                0,
            ),
            DualStackV4Eligibility::PureV6Only {
                local_ip: Ipv6Addr::UNSPECIFIED,
                remote_ip: None,
                remote_port: 0,
            }
        );
        assert_eq!(
            classify_socket_v4_eligibility(
                true,
                6,
                WINDIVERT_EVENT_SOCKET_CONNECT,
                IpAddr::V4(loop_ip),
                IpAddr::V4(probe_dst),
                443,
            ),
            DualStackV4Eligibility::MappedV4 {
                local_v4: Some(loop_ip),
                remote_v4: Some(probe_dst),
                remote_port: 443,
            }
        );

        // Pure IPv6 socket on same local port NEVER hijacks IPv4 TCP or UDP attribution
        state.record_socket_pid(
            true,
            6,
            61001,
            SocketPidEntry {
                pid: 4242,
                v4_eligibility: DualStackV4Eligibility::PureV6Only {
                    local_ip: Ipv6Addr::UNSPECIFIED,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        let no_v4_table = |_, _, _, _| TcpV4TableMatch::NotFound;
        let no_v6_table = |_, _, _, _| DualStackTcpTableMatch::NotFound;
        let resolve_udp_no_kernel = |ip, port, dst, dport| {
            state.resolve_ipv4_udp_pid_with_kernel(ip, port, dst, dport, |_, _| {
                UdpPidResolution::NotFound
            })
        };
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(loop_ip, 61001, probe_dst, 443, no_v4_table, no_v6_table),
            TcpPidResolution::NotFound
        );

        // Dual-stack IPv4-mapped TCP matches ONLY exact local + remote IPv4/port tuple
        state.record_socket_pid(
            true,
            6,
            61001,
            SocketPidEntry {
                pid: 4242,
                v4_eligibility: DualStackV4Eligibility::MappedV4 {
                    local_v4: Some(loop_ip),
                    remote_v4: Some(probe_dst),
                    remote_port: 443,
                },
            },
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(loop_ip, 61001, probe_dst, 443, no_v4_table, no_v6_table),
            TcpPidResolution::Resolved(4242)
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(loop_ip, 61001, wrong_dst, 443, no_v4_table, no_v6_table),
            TcpPidResolution::NotFound
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(loop_ip, 61001, probe_dst, 8443, no_v4_table, no_v6_table),
            TcpPidResolution::NotFound
        );

        // Local-only native AF_INET BIND entry (remote_ip = None) is a weak candidate:
        // full 4-tuple matches (dual-stack cache or IPv4 kernel table) must win over it.
        state.record_socket_pid(
            false,
            6,
            61001,
            SocketPidEntry {
                pid: 1337,
                v4_eligibility: DualStackV4Eligibility::NativeV4 {
                    local_ip: loop_ip,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(loop_ip, 61001, probe_dst, 443, no_v4_table, no_v6_table),
            TcpPidResolution::Resolved(4242)
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                loop_ip,
                61001,
                wrong_dst,
                443,
                |_, _, _, _| TcpV4TableMatch::Exact(8888),
                no_v6_table,
            ),
            TcpPidResolution::Resolved(8888)
        );
        // When no full 4-tuple exists anywhere, the local-only native BIND acts as weak fallback.
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(loop_ip, 61001, wrong_dst, 443, no_v4_table, no_v6_table),
            TcpPidResolution::Resolved(1337)
        );

        // Full 4-tuple native AF_INET CONNECT entry wins over dual-stack AF_INET6 on the same 4-tuple
        state.record_socket_pid(
            false,
            6,
            61001,
            SocketPidEntry {
                pid: 1337,
                v4_eligibility: DualStackV4Eligibility::NativeV4 {
                    local_ip: loop_ip,
                    remote_ip: Some(probe_dst),
                    remote_port: 443,
                },
            },
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(loop_ip, 61001, probe_dst, 443, no_v4_table, no_v6_table),
            TcpPidResolution::Resolved(1337)
        );

        // Pure IPv6 / wildcard `[::]:port` UDP socket returns UnverifiedWildcardV6 (never Resolved)
        state.record_socket_pid(
            true,
            17,
            61002,
            SocketPidEntry {
                pid: 5151,
                v4_eligibility: DualStackV4Eligibility::PureV6Only {
                    local_ip: Ipv6Addr::UNSPECIFIED,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        assert_eq!(
            resolve_udp_no_kernel(loop_ip, 61002, probe_dst, 443),
            UdpPidResolution::UnverifiedWildcardV6
        );

        // Connected MappedV4 UDP (local_v4 = None, remote_v4 = Some(dst)) matches ONLY exact dst/port
        state.remove_socket_pid(true, 17, 61002, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 5151);
        state.record_socket_pid(
            true,
            17,
            61002,
            SocketPidEntry {
                pid: 5153,
                v4_eligibility: DualStackV4Eligibility::MappedV4 {
                    local_v4: None,
                    remote_v4: Some(probe_dst),
                    remote_port: 443,
                },
            },
        );
        assert_eq!(
            resolve_udp_no_kernel(loop_ip, 61002, probe_dst, 443),
            UdpPidResolution::Resolved(5153)
        );
        assert_eq!(
            resolve_udp_no_kernel(loop_ip, 61002, wrong_dst, 443),
            UdpPidResolution::NotFound
        );
        assert_eq!(
            resolve_udp_no_kernel(loop_ip, 61002, probe_dst, 8443),
            UdpPidResolution::NotFound
        );

        // Same local port bound on DIFFERENT local IPv4 addresses never bleeds PID across local IPs
        state.record_socket_pid(
            false,
            17,
            61004,
            SocketPidEntry {
                pid: 7001,
                v4_eligibility: DualStackV4Eligibility::NativeV4 {
                    local_ip: loop_ip,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        state.record_socket_pid(
            false,
            17,
            61004,
            SocketPidEntry {
                pid: 7002,
                v4_eligibility: DualStackV4Eligibility::NativeV4 {
                    local_ip: other_ip,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        assert_eq!(
            resolve_udp_no_kernel(loop_ip, 61004, probe_dst, 443),
            UdpPidResolution::Resolved(7001)
        );
        assert_eq!(
            resolve_udp_no_kernel(other_ip, 61004, probe_dst, 443),
            UdpPidResolution::Resolved(7002)
        );
        assert_eq!(
            resolve_udp_no_kernel(Ipv4Addr::new(10, 0, 0, 9), 61004, probe_dst, 443),
            UdpPidResolution::NotFound
        );

        // Exact local IPv4 (PID 7001) + wildcard 0.0.0.0 (different PID 7003) on same port is Ambiguous
        // because 0.0.0.0 can also emit outbound packets from loop_ip; 5-tuple FLOW resolves cleanly.
        state.record_socket_pid(
            false,
            17,
            61004,
            SocketPidEntry {
                pid: 7003,
                v4_eligibility: DualStackV4Eligibility::NativeV4 {
                    local_ip: Ipv4Addr::UNSPECIFIED,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        assert_eq!(
            resolve_udp_no_kernel(loop_ip, 61004, probe_dst, 443),
            UdpPidResolution::Ambiguous
        );
        state.record_ipv4_udp_flow(loop_ip, 61004, probe_dst, 443, 7003);
        assert_eq!(
            resolve_udp_no_kernel(loop_ip, 61004, probe_dst, 443),
            UdpPidResolution::Resolved(7003)
        );

        // Cross-family conflict: AF_INET 0.0.0.0 (PID 8001) + AF_INET6 [::] (different PID 8003) -> Ambiguous;
        // same PID on both families -> Resolved; specific pure-IPv6 [::1] (different PID) does NOT conflict.
        state.record_socket_pid(
            false,
            17,
            61007,
            SocketPidEntry {
                pid: 8001,
                v4_eligibility: DualStackV4Eligibility::NativeV4 {
                    local_ip: Ipv4Addr::UNSPECIFIED,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        state.record_socket_pid(
            true,
            17,
            61007,
            SocketPidEntry {
                pid: 8001,
                v4_eligibility: DualStackV4Eligibility::PureV6Only {
                    local_ip: Ipv6Addr::UNSPECIFIED,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        state.record_socket_pid(
            true,
            17,
            61007,
            SocketPidEntry {
                pid: 8099,
                v4_eligibility: DualStackV4Eligibility::PureV6Only {
                    local_ip: Ipv6Addr::LOCALHOST,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        assert_eq!(
            resolve_udp_no_kernel(loop_ip, 61007, probe_dst, 443),
            UdpPidResolution::Resolved(8001),
            "same-PID dual-socket and unrelated specific pure-IPv6 socket must not cause ambiguity"
        );
        state.record_socket_pid(
            true,
            17,
            61007,
            SocketPidEntry {
                pid: 8003,
                v4_eligibility: DualStackV4Eligibility::PureV6Only {
                    local_ip: Ipv6Addr::UNSPECIFIED,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        assert_eq!(
            resolve_udp_no_kernel(loop_ip, 61007, probe_dst, 443),
            UdpPidResolution::Ambiguous,
            "AF_INET 0.0.0.0 and different-PID AF_INET6 [::] on same port must be Ambiguous until FLOW arrives"
        );
        state.record_ipv4_udp_flow(loop_ip, 61007, probe_dst, 443, 8003);
        assert_eq!(
            resolve_udp_no_kernel(loop_ip, 61007, probe_dst, 443),
            UdpPidResolution::Resolved(8003)
        );

        // 5-tuple FLOW evidence ALWAYS takes precedence over 2-tuple SOCKET cache (even native wildcard)
        state.record_socket_pid(
            false,
            17,
            61005,
            SocketPidEntry {
                pid: 8001,
                v4_eligibility: DualStackV4Eligibility::NativeV4 {
                    local_ip: Ipv4Addr::UNSPECIFIED,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        state.record_ipv4_udp_flow(loop_ip, 61005, probe_dst, 443, 8002);
        assert_eq!(
            resolve_udp_no_kernel(loop_ip, 61005, probe_dst, 443),
            UdpPidResolution::Resolved(8002)
        );
        // Unmatched destination still falls back safely to wildcard native IPv4 socket
        assert_eq!(
            resolve_udp_no_kernel(loop_ip, 61005, wrong_dst, 443),
            UdpPidResolution::Resolved(8001)
        );

        // First-packet race & fail-closed degradation on unresolved / wildcard / FLOW-unavailable
        state.record_socket_pid(
            true,
            17,
            61003,
            SocketPidEntry {
                pid: 9999,
                v4_eligibility: DualStackV4Eligibility::PureV6Only {
                    local_ip: Ipv6Addr::UNSPECIFIED,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        let mut protected_cfg = AppConfig::default();
        protected_cfg.rules.push(antlane_common::AppRule {
            id: Uuid::new_v4(),
            name: "ProxyApp".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "app.exe".into(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        });
        let dns_with_bootstrap = RuntimeDnsState {
            scope: DnsProxyScope::ControlledApps,
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))],
            ..RuntimeDnsState::default()
        };
        let pre_flow_res = resolve_udp_no_kernel(loop_ip, 61003, probe_dst, 443);
        assert_eq!(pre_flow_res, UdpPidResolution::UnverifiedWildcardV6);
        assert!(should_drop_unknown_pid_ipv4_udp(
            &protected_cfg,
            &dns_with_bootstrap,
            probe_dst,
            443,
            true,
            pre_flow_res,
            ActiveRunProtection::default(),
        ));
        // Once FLOW_ESTABLISHED arrives, exact 5-tuple resolves cleanly to PID 6161
        state.record_ipv4_udp_flow(loop_ip, 61003, probe_dst, 443, 6161);
        let post_flow_res = resolve_udp_no_kernel(loop_ip, 61003, probe_dst, 443);
        assert_eq!(post_flow_res, UdpPidResolution::Resolved(6161));
        assert!(!should_drop_unknown_pid_ipv4_udp(
            &protected_cfg,
            &dns_with_bootstrap,
            probe_dst,
            443,
            true,
            post_flow_res,
            ActiveRunProtection::default(),
        ));
        // NotFound when FLOW layer is unavailable also fails closed under protective rules,
        // except bootstrap DNS on port 53.
        assert!(should_drop_unknown_pid_ipv4_udp(
            &protected_cfg,
            &dns_with_bootstrap,
            probe_dst,
            443,
            false,
            UdpPidResolution::NotFound,
            ActiveRunProtection::default(),
        ));
        assert!(!should_drop_unknown_pid_ipv4_udp(
            &protected_cfg,
            &dns_with_bootstrap,
            Ipv4Addr::new(223, 5, 5, 5),
            53,
            false,
            UdpPidResolution::NotFound,
            ActiveRunProtection::default(),
        ));

        // Close cleanup only removes matching PID + local IP (including PID-scoped udp_relays)
        let (tx_6161, _rx_6161) = mpsc::channel(4);
        let (tx_9999, _rx_9999) = mpsc::channel(4);
        let key_6161 = UdpSessionKey {
            socket: UdpSocketKey {
                client_ip: loop_ip,
                client_port: 61003,
                pid: 6161,
            },
            lane: UdpOutboundLaneKey {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                proxy_port: 19080,
            },
        };
        let key_9999 = UdpSessionKey {
            socket: UdpSocketKey {
                client_ip: loop_ip,
                client_port: 61003,
                pid: 9999,
            },
            lane: UdpOutboundLaneKey {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                proxy_port: 19080,
            },
        };
        let dummy_route = |pid: u32| UdpRelayRouteKey {
            pid,
            is_fake_ip: false,
            rule_id: Uuid::new_v4(),
            roots_epoch: 0,
            ks_strict_epoch: 0,
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            proxy_host: "127.0.0.1".into(),
            proxy_port: 19080,
            proxy_username: None,
            proxy_password: None,
        };
        insert_udp_relay(
            &state,
            key_6161,
            UdpRelayChannel::new(1, dummy_route(6161), tx_6161).0,
        );
        insert_udp_relay(
            &state,
            key_9999,
            UdpRelayChannel::new(2, dummy_route(9999), tx_9999).0,
        );
        state.remove_udp_flows_for_socket(61003, IpAddr::V4(loop_ip), 9999);
        assert_eq!(
            state.lookup_ipv4_udp_flow_pid(loop_ip, 61003, probe_dst, 443),
            Some(6161)
        );
        assert!(!state.udp_relays.contains_key(&key_9999.socket));
        assert!(
            state
                .udp_relays
                .get(&key_6161.socket)
                .is_some_and(|m| m.contains_key(&key_6161.lane)),
            "closing PID 9999 socket must not evict PID 6161 relay on same local port"
        );
        state.remove_ipv4_udp_flow(loop_ip, 61003, probe_dst, 443, 6161);
        assert_eq!(
            resolve_udp_no_kernel(loop_ip, 61003, probe_dst, 443),
            UdpPidResolution::UnverifiedWildcardV6
        );

        // Continuously active flows (>5 min total lifetime) survive idle pruning, while idle flows expire
        state.record_ipv4_udp_flow_at(loop_ip, 61006, probe_dst, 443, 9001, 1_000);
        state.record_ipv4_udp_flow_at(loop_ip, 61006, wrong_dst, 443, 9002, 1_000);
        assert_eq!(
            state.lookup_ipv4_udp_flow_pid_at(loop_ip, 61006, probe_dst, 443, 350_000),
            Some(9001)
        );
        state.prune_idle_udp_flows_at(400_000, 300_000);
        assert_eq!(
            state.lookup_ipv4_udp_flow_pid_at(loop_ip, 61006, probe_dst, 443, 400_001),
            Some(9001)
        );
        assert_eq!(
            state.lookup_ipv4_udp_flow_pid_at(loop_ip, 61006, wrong_dst, 443, 400_001),
            None
        );

        state.reset_attribution_caches();
        assert!(state.socket_pids.is_empty());
        assert!(state.udp_flow_pids.is_empty());
        assert!(state.udp_policies.is_empty());
        assert!(state.udp_relays.is_empty());
    }

    #[test]
    fn evaluate_direct_bypass_tailscale_lan_gateway_dns_and_ipv6_rules() {
        use antlane_common::compile_valid_lan_targets;

        let compiled = compile_valid_lan_targets(&[
            "192.168.8.0/24".to_string(),
            "192.168.8.1:80".to_string(),
            "10.10.0.5:5000-5001".to_string(),
            "10.20.0.0/16:1-1024".to_string(),
            "[fd00::10]:445".to_string(),
            "fd00:1::/64".to_string(),
        ]);
        let gateways = vec![Ipv4Addr::new(192, 168, 8, 1)];
        let mut cfg = AppConfig::default();
        assert!(cfg.block_ipv6_on_proxy);
        assert!(cfg.direct_bypass.exclude_default_gateway);

        // Tailscale IPv4
        let ts_v4 = IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100));
        assert_eq!(
            evaluate_direct_bypass(&cfg, true, false, ts_v4, 445, &compiled, Some(&gateways)),
            Some(DirectBypassMatch::Tailscale)
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, ts_v4, 445, &compiled, Some(&gateways)),
            None
        );
        // DNS ports 53 and 853 are NEVER bypassed (even for Tailscale MagicDNS)
        assert_eq!(
            evaluate_direct_bypass(&cfg, true, true, ts_v4, 53, &compiled, Some(&gateways)),
            None
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, true, true, ts_v4, 853, &compiled, Some(&gateways)),
            None
        );

        // Tailscale & LAN IPv6 NEVER bypass while block_ipv6_on_proxy = true
        let ts_v6: IpAddr = "fd7a:115c:a1e0::1".parse().unwrap();
        let lan_v6_host: IpAddr = "fd00::10".parse().unwrap();
        let lan_v6_cidr: IpAddr = "fd00:1::42".parse().unwrap();
        assert_eq!(
            evaluate_direct_bypass(&cfg, true, true, ts_v6, 445, &compiled, Some(&gateways)),
            None
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, true, true, lan_v6_host, 445, &compiled, Some(&gateways)),
            None
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, true, true, lan_v6_cidr, 8080, &compiled, Some(&gateways)),
            None
        );

        // Disabling block_ipv6_on_proxy permits IPv6 Tailscale and LAN direct bypass (except 53/853)
        cfg.block_ipv6_on_proxy = false;
        assert_eq!(
            evaluate_direct_bypass(&cfg, true, false, ts_v6, 445, &compiled, Some(&gateways)),
            Some(DirectBypassMatch::Tailscale)
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, true, false, ts_v6, 53, &compiled, Some(&gateways)),
            None
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, lan_v6_host, 445, &compiled, Some(&gateways)),
            Some(DirectBypassMatch::LanAllowlist)
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, lan_v6_host, 446, &compiled, Some(&gateways)),
            None
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, lan_v6_cidr, 8080, &compiled, Some(&gateways)),
            Some(DirectBypassMatch::LanAllowlist)
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, lan_v6_cidr, 853, &compiled, Some(&gateways)),
            None
        );

        // LAN CIDR vs default gateway exclusion vs explicit /32 override
        let gw_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 8, 1));
        let nas_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 8, 100));
        // Non-gateway host inside 192.168.8.0/24 bypasses
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, nas_ip, 445, &compiled, Some(&gateways)),
            Some(DirectBypassMatch::LanAllowlist)
        );
        // Explicit host 192.168.8.1:80 overrides default gateway CIDR exclusion
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, gw_ip, 80, &compiled, Some(&gateways)),
            Some(DirectBypassMatch::LanAllowlist)
        );
        // Non-matching port on default gateway falls back to 192.168.8.0/24 CIDR -> excluded!
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, gw_ip, 443, &compiled, Some(&gateways)),
            None
        );
        // When default_gateways is None (startup route-table query failed) and exclude_default_gateway=true:
        // wide IPv4 CIDR bypass MUST be deferred, while explicit /32 host, IPv6, and Tailscale remain allowed!
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, nas_ip, 445, &compiled, None),
            None
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, gw_ip, 443, &compiled, None),
            None
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, gw_ip, 80, &compiled, None),
            Some(DirectBypassMatch::LanAllowlist)
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, lan_v6_cidr, 8080, &compiled, None),
            Some(DirectBypassMatch::LanAllowlist)
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, true, true, ts_v4, 445, &compiled, None),
            Some(DirectBypassMatch::Tailscale)
        );
        // Confirmed empty gateways (Some(&[])) unlocks wide IPv4 CIDR bypass cleanly
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, nas_ip, 445, &compiled, Some(&[])),
            Some(DirectBypassMatch::LanAllowlist)
        );
        // Turning exclude_default_gateway off allows CIDR match on gateway IP (even when gateways unknown; never 53/853)
        cfg.direct_bypass.exclude_default_gateway = false;
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, gw_ip, 443, &compiled, Some(&gateways)),
            Some(DirectBypassMatch::LanAllowlist)
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, nas_ip, 445, &compiled, None),
            Some(DirectBypassMatch::LanAllowlist)
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, gw_ip, 53, &compiled, Some(&gateways)),
            None
        );
        cfg.direct_bypass.exclude_default_gateway = true;

        // Port range matching and DNS redline even inside 1-1024 range
        let range_host = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 5));
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, range_host, 5000, &compiled, Some(&gateways)),
            Some(DirectBypassMatch::LanAllowlist)
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, range_host, 5001, &compiled, Some(&gateways)),
            Some(DirectBypassMatch::LanAllowlist)
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, range_host, 5002, &compiled, Some(&gateways)),
            None
        );
        let wide_range_host = IpAddr::V4(Ipv4Addr::new(10, 20, 1, 2));
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, wide_range_host, 443, &compiled, Some(&gateways)),
            Some(DirectBypassMatch::LanAllowlist)
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, wide_range_host, 53, &compiled, Some(&gateways)),
            None
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, true, wide_range_host, 853, &compiled, Some(&gateways)),
            None
        );

        // Public IP and disabled LAN toggle never bypass
        assert_eq!(
            evaluate_direct_bypass(
                &cfg,
                true,
                true,
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                443,
                &compiled,
                Some(&gateways),
            ),
            None
        );
        assert_eq!(
            evaluate_direct_bypass(&cfg, false, false, nas_ip, 445, &compiled, Some(&gateways)),
            None
        );
    }

    #[test]
    fn direct_bypass_permitted_in_state_enforces_scheme_a_and_scheme_b() {
        let scheme_b = AppConfig::default();
        assert!(!scheme_b.direct_bypass.allow_during_kill_switch);
        let mut scheme_a = AppConfig::default();
        scheme_a.direct_bypass.allow_during_kill_switch = true;

        // Without Kill Switch, always permitted regardless of proxy health or direct_blocked
        for healthy in [false, true] {
            for blocked in [false, true] {
                assert!(direct_bypass_permitted_in_state(
                    &scheme_b, false, healthy, blocked
                ));
                assert!(direct_bypass_permitted_in_state(
                    &scheme_a, false, healthy, blocked
                ));
            }
        }

        // With Kill Switch + healthy + not direct-blocked: both Scheme B and Scheme A permit
        assert!(direct_bypass_permitted_in_state(&scheme_b, true, true, false));
        assert!(direct_bypass_permitted_in_state(&scheme_a, true, true, false));

        // With Kill Switch + unhealthy or direct-blocked: Scheme B blocks, Scheme A permits
        assert!(!direct_bypass_permitted_in_state(&scheme_b, true, false, false));
        assert!(!direct_bypass_permitted_in_state(&scheme_b, true, true, true));
        assert!(!direct_bypass_permitted_in_state(&scheme_b, true, false, true));

        assert!(direct_bypass_permitted_in_state(&scheme_a, true, false, false));
        assert!(direct_bypass_permitted_in_state(&scheme_a, true, true, true));
        assert!(direct_bypass_permitted_in_state(&scheme_a, true, false, true));
    }

    #[test]
    fn resolve_proxy_for_rule_routes_quic_listeners_and_fails_closed_for_ks() {
        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let cfg = AppConfig::default();
        let builtin = ProxyServerConfig {
            id: BUILTIN_MIHOMO_PROXY_ID,
            name: "BuiltIn".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 19080,
            username: Some("antlane".into()),
            password: Some("secret".into()),
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(cfg.clone()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(Some(builtin)),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(Some(31050)),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        let rule_id = Uuid::new_v4();

        // Non-KS: when mihomo_quic_rules_port is None (e.g. Global/Direct mode), falls back to default port
        assert_eq!(
            state
                .resolve_proxy_for_rule(BUILTIN_MIHOMO_PROXY_ID, None, rule_id, false, true, &cfg)
                .map(|p| p.port),
            Some(19080)
        );
        // Non-KS: once mihomo_quic_rules_port is published (Rule mode), allow_quic=true routes there
        *state.mihomo_quic_rules_port.write().unwrap() = Some(31060);
        assert_eq!(
            state
                .resolve_proxy_for_rule(BUILTIN_MIHOMO_PROXY_ID, None, rule_id, false, true, &cfg)
                .map(|p| p.port),
            Some(31060)
        );
        assert_eq!(
            state
                .resolve_proxy_for_rule(BUILTIN_MIHOMO_PROXY_ID, None, rule_id, false, false, &cfg)
                .map(|p| p.port),
            Some(19080)
        );
        // Non-KS: explicit mihomo_target still uses mihomo_target_ports even with allow_quic=true
        state
            .mihomo_target_ports
            .write()
            .unwrap()
            .insert("HK".into(), 31070);
        assert_eq!(
            state
                .resolve_proxy_for_rule(
                    BUILTIN_MIHOMO_PROXY_ID,
                    Some("HK"),
                    rule_id,
                    false,
                    true,
                    &cfg,
                )
                .map(|p| p.port),
            Some(31070)
        );

        // KS: allow_quic=true MUST fail closed (None) if mihomo_ks_quic_rules_port is None,
        // NEVER falling back to mihomo_ks_rules_port!
        assert!(state
            .resolve_proxy_for_rule(BUILTIN_MIHOMO_PROXY_ID, None, rule_id, true, true, &cfg)
            .is_none());
        assert_eq!(
            state
                .resolve_proxy_for_rule(BUILTIN_MIHOMO_PROXY_ID, None, rule_id, true, false, &cfg)
                .map(|p| p.port),
            Some(31050)
        );

        // KS: once mihomo_ks_quic_rules_port is published, allow_quic=true routes to it cleanly
        *state.mihomo_ks_quic_rules_port.write().unwrap() = Some(31061);
        assert_eq!(
            state
                .resolve_proxy_for_rule(BUILTIN_MIHOMO_PROXY_ID, None, rule_id, true, true, &cfg)
                .map(|p| p.port),
            Some(31061)
        );
        assert_eq!(
            state
                .resolve_proxy_for_rule(BUILTIN_MIHOMO_PROXY_ID, None, rule_id, true, false, &cfg)
                .map(|p| p.port),
            Some(31050)
        );
        // KS: explicit target still routes through mihomo_ks_target_ports (fail-closed if missing)
        assert!(state
            .resolve_proxy_for_rule(
                BUILTIN_MIHOMO_PROXY_ID,
                Some("Proxy"),
                rule_id,
                true,
                true,
                &cfg,
            )
            .is_none());
        state
            .mihomo_ks_target_ports
            .write()
            .unwrap()
            .insert("Proxy".into(), 31071);
        assert_eq!(
            state
                .resolve_proxy_for_rule(
                    BUILTIN_MIHOMO_PROXY_ID,
                    Some("Proxy"),
                    rule_id,
                    true,
                    true,
                    &cfg,
                )
                .map(|p| p.port),
            Some(31071)
        );
    }

    #[test]
    fn direct_bypass_runtime_helpers_rate_limiting_and_tcp_flow_revocation() {
        use antlane_common::compile_valid_lan_targets;
        use std::sync::Mutex;

        struct CollectingSink(Mutex<Vec<ConnectionEvent>>);
        impl EventSink for CollectingSink {
            fn emit(&self, event: ConnectionEvent) {
                self.0.lock().unwrap().push(event);
            }
        }

        let sink = Arc::new(CollectingSink(Mutex::new(Vec::new())));
        let rule_id = Uuid::new_v4();
        let builtin = ProxyServerConfig {
            id: BUILTIN_MIHOMO_PROXY_ID,
            name: "BuiltIn".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 19080,
            username: Some("antlane".into()),
            password: Some("secret".into()),
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        let mut rule = AppRule {
            id: rule_id,
            name: "NasApp".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "nonexistent-nas-client.exe".into(),
            include_children: true,
            kill_switch: true,
            mihomo_target: None,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            allow_quic: true,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        };
        let mut cfg = AppConfig::default();
        cfg.rules.push(rule.clone());

        let mut health = std::collections::HashMap::new();
        health.insert(
            BUILTIN_MIHOMO_PROXY_ID,
            ProxyHealthStatus {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                healthy: true,
                latency_ms: Some(8),
                last_checked_ms: 100,
                last_error: None,
            },
        );
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(cfg),
            health: RwLock::new(health),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: sink.clone(),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(Some(builtin)),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(Some(31088)),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(1),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        // Gateway runtime helpers sort, dedup, and accurately report changes
        let gw1 = Ipv4Addr::new(192, 168, 8, 1);
        let gw2 = Ipv4Addr::new(10, 0, 0, 1);
        state.update_direct_bypass_runtime(
            compile_valid_lan_targets(&["192.168.8.0/24".to_string()]),
            vec![gw1, gw2, gw1],
        );
        assert_eq!(state.current_default_gateways(), vec![gw2, gw1]);
        assert!(!state.update_default_gateways(vec![gw1, gw2]));
        assert!(state.update_default_gateways(vec![gw1]));
        assert_eq!(state.current_default_gateways(), vec![gw1]);

        // Rate-limited DIRECT_BYPASS event logging deduplicates same (pid, proto:ip:port) within 2s
        state.emit_direct_bypass_event_rate_limited(
            4242,
            "nas.exe".into(),
            String::new(),
            None,
            "UDP",
            "192.168.8.100".into(),
            445,
            Some("NasApp".into()),
            Some("LAN direct bypass".into()),
        );
        state.emit_direct_bypass_event_rate_limited(
            4242,
            "nas.exe".into(),
            String::new(),
            None,
            "UDP",
            "192.168.8.100".into(),
            445,
            Some("NasApp".into()),
            Some("LAN direct bypass".into()),
        );
        state.emit_direct_bypass_event_rate_limited(
            4242,
            "nas.exe".into(),
            String::new(),
            None,
            "UDP",
            "100.64.0.5".into(),
            445,
            Some("NasApp".into()),
            Some("Tailscale direct bypass".into()),
        );
        {
            let events = sink.0.lock().unwrap();
            assert_eq!(events.len(), 2);
            assert_eq!(events[0].decision, "DIRECT_BYPASS");
            assert_eq!(events[0].error.as_deref(), Some("LAN direct bypass"));
            assert_eq!(events[1].decision, "DIRECT_BYPASS");
            assert_eq!(events[1].error.as_deref(), Some("Tailscale direct bypass"));
        }
        state.prune_direct_bypass_log_last(Duration::ZERO);
        assert!(state.direct_bypass_log_last.is_empty());

        // Active proxied TCP flow uses allow_quic=true KS QUIC port (31088) cleanly
        let nas_ip = Ipv4Addr::new(192, 168, 8, 100);
        let ts_ip = Ipv4Addr::new(100, 64, 0, 5);
        let public_ip = Ipv4Addr::new(93, 184, 216, 34);
        let flow = NatFlowEntry {
            flow_id: 55,
            orig_dst_port: 445,
            if_idx: 1,
            sub_if_idx: 0,
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            rule_id,
            rule_name: rule.name.clone(),
            mihomo_target: None,
            upstream_fingerprint: None,
            rule_match_mode: rule.match_mode,
            rule_pattern: AppConfig::normalize_pattern(rule.match_mode, &rule.pattern),
            pid: u32::MAX - 3,
            process_name: "nonexistent-nas-client.exe".into(),
            process_path: String::new(),
            root_process_name: None,
            direct_dns_port: None,
            is_fake_ip_fallback: false,
            preset_id: None,
            process_creation_time: 0,
            kill_switch: true,
            ks_strict_epoch: 1,
            created_at: Instant::now(),
            lifecycle: Arc::new(FlowLifecycleState::new_attached()),
        };
        assert!(is_tcp_flow_still_authorized(&state, &flow, nas_ip));
        assert!(is_tcp_flow_still_authorized(&state, &flow, ts_ip));
        assert!(is_tcp_flow_still_authorized(&state, &flow, public_ip));

        // Enabling bypass_tailscale + bypass_lan_direct immediately revokes stale proxied NAS/Tailscale
        // TCP flows so the app reconnects directly, while keeping public & excluded-gateway flows active!
        rule.bypass_tailscale = true;
        rule.bypass_lan_direct = true;
        state.config.write().unwrap().rules[0] = rule;
        assert!(!is_tcp_flow_still_authorized(&state, &flow, nas_ip));
        assert!(!is_tcp_flow_still_authorized(&state, &flow, ts_ip));
        assert!(is_tcp_flow_still_authorized(&state, &flow, public_ip));
        assert!(is_tcp_flow_still_authorized(&state, &flow, gw1));

        // Dropping mihomo_ks_quic_rules_port revokes the KS allow_quic=true public TCP flow (fail-closed)
        *state.mihomo_ks_quic_rules_port.write().unwrap() = None;
        assert!(!is_tcp_flow_still_authorized(&state, &flow, public_ip));
    }

    #[test]
    fn dual_stack_udp_table_partial_failure_retries_and_blocks_cache_fallback() {
        let src_ip = Ipv4Addr::new(192, 168, 1, 50);
        let dst_ip = Ipv4Addr::new(1, 1, 1, 1);
        let src_port = 55123u16;

        let mut v4_single = UdpCandidateSet::default();
        v4_single.record_v4_pid(1001);
        let mut v6_single_mapped = UdpCandidateSet::default();
        v6_single_mapped.record_v4_pid(1001);
        let mut v6_conflict_mapped = UdpCandidateSet::default();
        v6_conflict_mapped.record_v4_pid(2002);
        let mut v6_wildcard_same = UdpCandidateSet::default();
        v6_wildcard_same.record_wildcard_v6_pid(1001);
        let mut v6_wildcard_other = UdpCandidateSet::default();
        v6_wildcard_other.record_wildcard_v6_pid(2002);

        // 1. Only IPv4 table failed while IPv6 table returned unique mapped-v4 candidate -> MUST fail closed!
        assert_eq!(
            aggregate_kernel_ipv4_udp_tables(Err(ERROR_INSUFFICIENT_BUFFER), Ok(v6_single_mapped.clone())),
            UdpPidResolution::TableQueryFailed
        );
        // 2. Only IPv6 table failed while IPv4 table returned unique candidate -> MUST fail closed!
        assert_eq!(
            aggregate_kernel_ipv4_udp_tables(Ok(v4_single.clone()), Err(ERROR_INSUFFICIENT_BUFFER)),
            UdpPidResolution::TableQueryFailed
        );
        // 3. One table failed and other is empty -> TableQueryFailed (never NotFound)
        assert_eq!(
            aggregate_kernel_ipv4_udp_tables(Err(5), Ok(UdpCandidateSet::default())),
            UdpPidResolution::TableQueryFailed
        );
        assert_eq!(
            aggregate_kernel_ipv4_udp_tables(Ok(UdpCandidateSet::default()), Err(5)),
            UdpPidResolution::TableQueryFailed
        );
        // 4. Both tables succeeded: unique, cross-family same/conflict, wildcard-only, and confirmed empty
        assert_eq!(
            aggregate_kernel_ipv4_udp_tables(Ok(v4_single.clone()), Ok(UdpCandidateSet::default())),
            UdpPidResolution::Resolved(1001)
        );
        assert_eq!(
            aggregate_kernel_ipv4_udp_tables(Ok(UdpCandidateSet::default()), Ok(v6_single_mapped)),
            UdpPidResolution::Resolved(1001)
        );
        assert_eq!(
            aggregate_kernel_ipv4_udp_tables(Ok(v4_single.clone()), Ok(v6_wildcard_same)),
            UdpPidResolution::Resolved(1001)
        );
        assert_eq!(
            aggregate_kernel_ipv4_udp_tables(Ok(v4_single.clone()), Ok(v6_conflict_mapped)),
            UdpPidResolution::Ambiguous
        );
        assert_eq!(
            aggregate_kernel_ipv4_udp_tables(Ok(v4_single), Ok(v6_wildcard_other.clone())),
            UdpPidResolution::Ambiguous
        );
        assert_eq!(
            aggregate_kernel_ipv4_udp_tables(Ok(UdpCandidateSet::default()), Ok(v6_wildcard_other)),
            UdpPidResolution::UnverifiedWildcardV6
        );
        assert_eq!(
            aggregate_kernel_ipv4_udp_tables(
                Ok(UdpCandidateSet::default()),
                Ok(UdpCandidateSet::default())
            ),
            UdpPidResolution::NotFound
        );

        // 5. Bounded retry on ERROR_INSUFFICIENT_BUFFER succeeds for both IPv4 & IPv6 UDP tables
        let mut v4_calls = 0usize;
        let v4_retried = collect_kernel_v4_udp_candidates_with(src_ip, src_port, |ptr, size_ptr| {
            v4_calls += 1;
            let needed =
                std::mem::size_of::<u32>() + std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
            if v4_calls == 1 {
                *size_ptr = needed as u32;
                return ERROR_INSUFFICIENT_BUFFER;
            }
            if v4_calls == 2 {
                *size_ptr = (needed + 4096) as u32;
                return ERROR_INSUFFICIENT_BUFFER;
            }
            unsafe {
                let table = &mut *(ptr as *mut MIB_UDPTABLE_OWNER_PID);
                table.dwNumEntries = 1;
                table.table[0] = MIB_UDPROW_OWNER_PID {
                    dwLocalAddr: u32::from_ne_bytes(src_ip.octets()),
                    dwLocalPort: src_port.to_be() as u32,
                    dwOwningPid: 4242,
                };
            }
            NO_ERROR
        })
        .expect("v4 UDP table query should succeed after buffer growth retry");
        assert_eq!(v4_calls, 3);
        assert_eq!(v4_retried.finalize(), UdpPidResolution::Resolved(4242));

        let mut v6_calls = 0usize;
        let v6_retried =
            collect_kernel_v6_udp_candidates_for_v4_with(src_ip, src_port, |ptr, size_ptr| {
                v6_calls += 1;
                let needed =
                    std::mem::size_of::<u32>() + std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
                if v6_calls == 1 {
                    *size_ptr = needed as u32;
                    return ERROR_INSUFFICIENT_BUFFER;
                }
                if v6_calls == 2 {
                    *size_ptr = (needed + 4096) as u32;
                    return ERROR_INSUFFICIENT_BUFFER;
                }
                unsafe {
                    let table = &mut *(ptr as *mut MIB_UDP6TABLE_OWNER_PID);
                    table.dwNumEntries = 1;
                    table.table[0] = MIB_UDP6ROW_OWNER_PID {
                        ucLocalAddr: src_ip.to_ipv6_mapped().octets(),
                        dwLocalScopeId: 0,
                        dwLocalPort: src_port.to_be() as u32,
                        dwOwningPid: 4242,
                    };
                }
                NO_ERROR
            })
            .expect("v6 UDP table query should succeed after buffer growth retry");
        assert_eq!(v6_calls, 3);
        assert_eq!(v6_retried.finalize(), UdpPidResolution::Resolved(4242));

        // ERROR_NO_DATA is confirmed empty; exhausted retries fail with ERROR_INSUFFICIENT_BUFFER
        let no_data = collect_kernel_v4_udp_candidates_with(src_ip, src_port, |_, _| ERROR_NO_DATA)
            .expect("ERROR_NO_DATA must yield empty candidate set");
        assert_eq!(no_data.finalize(), UdpPidResolution::NotFound);
        let exhausted = collect_kernel_v4_udp_candidates_with(src_ip, src_port, |_, size_ptr| {
            *size_ptr = size_ptr.saturating_add(2048);
            ERROR_INSUFFICIENT_BUFFER
        });
        assert_eq!(exhausted, Err(ERROR_INSUFFICIENT_BUFFER));

        // 6. Without FLOW evidence, TableQueryFailed MUST NOT fall back to SOCKET cache,
        //    whereas confirmed NotFound allows cache fallback and FLOW still takes precedence.
        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(true),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: 1,
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(None),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };
        // Populate clean single-PID SOCKET cache entry
        state.record_socket_pid(
            false,
            17,
            src_port,
            SocketPidEntry {
                pid: 7777,
                v4_eligibility: DualStackV4Eligibility::NativeV4 {
                    local_ip: src_ip,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        // Kernel query failed -> MUST return TableQueryFailed, NOT Resolved(7777) from cache!
        assert_eq!(
            state.resolve_ipv4_udp_pid_with_kernel(src_ip, src_port, dst_ip, 443, |_, _| {
                UdpPidResolution::TableQueryFailed
            }),
            UdpPidResolution::TableQueryFailed
        );
        // Both kernel tables confirmed empty -> cache fallback resolves 7777
        assert_eq!(
            state.resolve_ipv4_udp_pid_with_kernel(src_ip, src_port, dst_ip, 443, |_, _| {
                UdpPidResolution::NotFound
            }),
            UdpPidResolution::Resolved(7777)
        );
        // Exact 5-tuple FLOW overrides even when kernel table queries fail
        state.record_ipv4_udp_flow(src_ip, src_port, dst_ip, 443, 8888);
        assert_eq!(
            state.resolve_ipv4_udp_pid_with_kernel(src_ip, src_port, dst_ip, 443, |_, _| {
                UdpPidResolution::TableQueryFailed
            }),
            UdpPidResolution::Resolved(8888)
        );

        // 7. should_drop_unknown_pid_ipv4_udp drops TableQueryFailed under any protective rule
        let mut proxy_cfg = AppConfig::default();
        proxy_cfg.engine_enabled = true;
        proxy_cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "NonKsProxy".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "app.exe".into(),
            include_children: false,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            kill_switch: false,
            mihomo_target: None,
            allow_quic: true,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        });
        let dns_with_bootstrap = RuntimeDnsState {
            scope: DnsProxyScope::ControlledApps,
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))],
            ..RuntimeDnsState::default()
        };
        assert!(should_drop_unknown_pid_ipv4_udp(
            &proxy_cfg,
            &dns_with_bootstrap,
            dst_ip,
            443,
            true,
            UdpPidResolution::TableQueryFailed,
            ActiveRunProtection::default(),
        ));
        assert!(!should_drop_unknown_pid_ipv4_udp(
            &proxy_cfg,
            &dns_with_bootstrap,
            Ipv4Addr::new(223, 5, 5, 5),
            53,
            true,
            UdpPidResolution::TableQueryFailed,
            ActiveRunProtection::default(),
        ));

        // 8. State transition from None (unknown startup gateways) -> Some([]) reports change
        assert_eq!(state.current_default_gateways_opt(), None);
        assert!(state.update_default_gateways(Vec::new()));
        assert_eq!(state.current_default_gateways_opt(), Some(Vec::new()));
        assert!(!state.update_default_gateways(Vec::new()));
        // update_direct_bypass_runtime_opt(targets, None) preserves confirmed gateways
        assert!(state.update_default_gateways(vec![Ipv4Addr::new(192, 168, 1, 1)]));
        state.update_direct_bypass_runtime_opt(Vec::new(), None);
        assert_eq!(
            state.current_default_gateways_opt(),
            Some(vec![Ipv4Addr::new(192, 168, 1, 1)])
        );
    }

    #[test]
    fn live_windows_socket_attribution_respects_kernel_tables() {
        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(1),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        let loop_ip = Ipv4Addr::new(127, 0, 0, 1);
        let probe_dst = Ipv4Addr::new(203, 0, 113, 1);

        // Real Windows AF_INET6 `[::]:port` socket (default IPV6_V6ONLY = 1) must NOT resolve as IPv4 PID
        let pure_v6_udp = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).unwrap();
        let live_v6_port = pure_v6_udp.local_addr().unwrap().port();
        assert_eq!(
            lookup_dual_stack_udp_pid_for_v4(loop_ip, live_v6_port),
            DualStackUdpLookup::UnverifiedWildcardV6
        );
        assert_eq!(
            state.resolve_ipv4_udp_pid(loop_ip, live_v6_port, probe_dst, 443),
            UdpPidResolution::UnverifiedWildcardV6
        );
        drop(pure_v6_udp);

        // Live kernel AF_INET UDP socket beats stale Exact entry in SOCKET cache on FLOW miss
        let live_v4_udp = std::net::UdpSocket::bind((loop_ip, 0)).unwrap();
        let live_v4_port = live_v4_udp.local_addr().unwrap().port();
        state.record_socket_pid(
            false,
            17,
            live_v4_port,
            SocketPidEntry {
                pid: 99991,
                v4_eligibility: DualStackV4Eligibility::NativeV4 {
                    local_ip: loop_ip,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        assert_eq!(
            state.resolve_ipv4_udp_pid(loop_ip, live_v4_port, probe_dst, 443),
            UdpPidResolution::Resolved(std::process::id()),
            "live kernel UDP table must override stale SOCKET cache on FLOW miss"
        );
        drop(live_v4_udp);

        // Live loopback TCP connection resolves via GetExtendedTcpTable to the current process PID
        let listener = std::net::TcpListener::bind((loop_ip, 0)).unwrap();
        let server_addr = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(server_addr).unwrap();
        let _accepted = listener.accept().unwrap();
        let client_addr = client.local_addr().unwrap();
        let client_ip = match client_addr.ip() {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => unreachable!("loopback listener bound IPv4"),
        };
        assert_eq!(
            state.resolve_ipv4_tcp_pid(
                client_ip,
                client_addr.port(),
                loop_ip,
                server_addr.port(),
                true,
            ),
            TcpPidResolution::Resolved(std::process::id())
        );
    }

    #[test]
    fn tcp_bypass_cache_clears_on_new_syn_and_isolates_src_ip() {
        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(1),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        let src_ip_a = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let src_ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10));
        let dst_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let key_a = (src_ip_a, 50123, dst_ip, 443);
        let key_b = (src_ip_b, 50123, dst_ip, 443);

        state.tcp_bypass.insert(key_a, Instant::now());

        // Subsequent non-SYN packets on the bypassed connection hit the cache
        assert!(state.check_or_clear_tcp_bypass(key_a, false));
        // Different local IP with same (src_port, dst_ip, dst_port) must NOT hit
        assert!(!state.check_or_clear_tcp_bypass(key_b, false));
        // New SYN on the same 4-tuple must bypass the cache and evict the stale entry
        assert!(!state.check_or_clear_tcp_bypass(key_a, true));
        assert!(!state.check_or_clear_tcp_bypass(key_a, false));
    }

    #[test]
    fn ipv4_udp_direct_policy_fast_bypass_caches_unmatched_and_respects_redlines() {
        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(1),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        let key_direct = UdpPolicyKey {
            local_ip: Ipv4Addr::new(192, 168, 1, 20),
            local_port: 41641,
            remote_ip: Ipv4Addr::new(192, 168, 1, 50),
            remote_port: 41641,
        };
        let key_proxy = UdpPolicyKey {
            local_ip: Ipv4Addr::new(192, 168, 1, 20),
            local_port: 51234,
            remote_ip: Ipv4Addr::new(1, 1, 1, 1),
            remote_port: 443,
        };
        let key_block = UdpPolicyKey {
            local_ip: Ipv4Addr::new(192, 168, 1, 20),
            local_port: 51235,
            remote_ip: Ipv4Addr::new(8, 8, 8, 8),
            remote_port: 443,
        };

        let roots_epoch = 7u64;
        let old_ms = u64::MAX;
        insert_udp_policy_bounded(
            &state,
            key_direct,
            make_direct_udp_bypass_policy(4242, roots_epoch, old_ms, false),
        );
        assert_eq!(
            try_fast_direct_udp_policy(&state, key_direct, 4242, roots_epoch),
            Some((Uuid::nil(), false))
        );
        assert_ne!(
            state.udp_policies.get(&key_direct).unwrap().last_active_ms,
            u64::MAX,
            "fast direct hit must refresh last_active_ms"
        );
        // PID mismatch and roots_epoch mismatch must miss
        assert_eq!(
            try_fast_direct_udp_policy(&state, key_direct, 9999, roots_epoch),
            None
        );
        assert_eq!(
            try_fast_direct_udp_policy(&state, key_direct, 4242, roots_epoch + 1),
            None
        );

        // DNS ports and Fake-IP must never be cached as unmatched direct UDP
        assert!(!can_cache_unmatched_udp_direct(&state, 4242, 53, false));
        assert!(!can_cache_unmatched_udp_direct(&state, 4242, 853, false));
        assert!(!can_cache_unmatched_udp_direct(&state, 4242, 443, true));
        assert!(can_cache_unmatched_udp_direct(&state, 4242, 443, false));

        // When a PackageFamily rule is active, processes with unconfirmed PFN must NOT be cached
        state.process_tree.update_rules(&[AppRule {
            id: Uuid::new_v4(),
            name: "MSIX Proxy".into(),
            enabled: true,
            match_mode: MatchMode::PackageFamily,
            pattern: "claude_pzs8sxrjxfjjc".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        }]);
        state.process_tree.seed_process_for_test(crate::process_tree::ProcessRecord {
            pid: 4242,
            creation_time: 555_666,
            parent_pid: 4,
            exe_path: r"c:\tools\desktop.exe".into(),
            exe_name: "desktop.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            exited: false,
            exited_at_ms: None,
        });
        assert!(!can_cache_unmatched_udp_direct(&state, 4242, 443, false));
        state
            .process_tree
            .mark_confirmed_unpackaged_for_test(4242, 555_666);
        assert!(can_cache_unmatched_udp_direct(&state, 4242, 443, false));

        // Proxy and Block policies must never take the direct fast-bypass path
        let mut proxy_policy = make_direct_udp_bypass_policy(4242, roots_epoch, old_ms, false);
        proxy_policy.action = RuleAction::Proxy {
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
        };
        insert_udp_policy_bounded(&state, key_proxy, proxy_policy);
        assert_eq!(
            try_fast_direct_udp_policy(&state, key_proxy, 4242, roots_epoch),
            None
        );

        let mut block_policy = make_direct_udp_bypass_policy(4242, roots_epoch, old_ms, false);
        block_policy.action = RuleAction::Block;
        insert_udp_policy_bounded(&state, key_block, block_policy);
        assert_eq!(
            try_fast_direct_udp_policy(&state, key_block, 4242, roots_epoch),
            None
        );
    }

    #[test]
    fn ipv4_udp_target_exempt_direct_does_not_prune_active_proxy_relay_on_same_socket() {
        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(1),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        let client_ip = Ipv4Addr::new(192, 168, 1, 20);
        let client_port = 55001u16;
        let pid = 4242u32;
        let roots_epoch = 5u64;
        let socket_key = UdpSocketKey {
            client_ip,
            client_port,
            pid,
        };
        let session_key = UdpSessionKey {
            socket: socket_key,
            lane: UdpOutboundLaneKey {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                proxy_port: 17890,
            },
        };
        let (tx, _rx) = mpsc::channel(4);
        insert_udp_relay(
            &state,
            session_key,
            UdpRelayChannel::new(
                1,
                UdpRelayRouteKey {
                    pid,
                    is_fake_ip: false,
                    rule_id: DEFAULT_POLICY_RULE_ID,
                    roots_epoch,
                    ks_strict_epoch: 1,
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                    proxy_host: "127.0.0.1".into(),
                    proxy_port: 17890,
                    proxy_username: None,
                    proxy_password: None,
                },
                tx,
            )
            .0,
        );

        let lan_key = UdpPolicyKey {
            local_ip: client_ip,
            local_port: client_port,
            remote_ip: Ipv4Addr::new(192, 168, 1, 99),
            remote_port: 5353,
        };
        insert_udp_policy_bounded(
            &state,
            lan_key,
            make_direct_udp_bypass_policy(pid, roots_epoch, monotonic_now_ms(), true),
        );
        let (rule_id, target_exempt) =
            try_fast_direct_udp_policy(&state, lan_key, pid, roots_epoch).expect("LAN direct hit");
        assert!(target_exempt);
        if !target_exempt {
            prune_udp_relay_for_direct_packet(&state, &socket_key, rule_id, roots_epoch);
        }
        assert!(
            state.udp_relays.contains_key(&socket_key),
            "target-exempt LAN direct hit must preserve active proxy relay on the same socket"
        );

        // Whole-socket DefaultAppPolicy::Direct entry reports target_exempt_direct == false and prunes non-Fake-IP relay
        let direct_key = UdpPolicyKey {
            local_ip: client_ip,
            local_port: client_port,
            remote_ip: Ipv4Addr::new(8, 8, 4, 4),
            remote_port: 443,
        };
        insert_udp_policy_bounded(
            &state,
            direct_key,
            make_direct_udp_bypass_policy(pid, roots_epoch, monotonic_now_ms(), false),
        );
        let (direct_rule_id, direct_exempt) =
            try_fast_direct_udp_policy(&state, direct_key, pid, roots_epoch)
                .expect("whole-socket direct hit");
        assert!(!direct_exempt);
        if !direct_exempt {
            prune_udp_relay_for_direct_packet(&state, &socket_key, direct_rule_id, roots_epoch);
        }
        assert!(
            !state.udp_relays.contains_key(&socket_key),
            "whole-socket Direct policy hit must prune non-Fake-IP proxy relay"
        );
    }

    #[test]
    fn bypass_caches_skip_insertion_without_evicting_active_entries_at_capacity() {
        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(1),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        // TCP bypass cap = 2
        let k1 = (
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
            10001,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            443,
        );
        let k2 = (
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
            10002,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            443,
        );
        let k3 = (
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
            10003,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            443,
        );
        state.insert_tcp_bypass_with_cap(k1, 2);
        state.insert_tcp_bypass_with_cap(k2, 2);
        state.insert_tcp_bypass_with_cap(k3, 2);
        assert_eq!(state.tcp_bypass.len(), 2);
        assert!(state.tcp_bypass.contains_key(&k1));
        assert!(state.tcp_bypass.contains_key(&k2));
        assert!(!state.tcp_bypass.contains_key(&k3));
        // Updating existing key is still allowed at capacity
        state.insert_tcp_bypass_with_cap(k1, 2);
        assert_eq!(state.tcp_bypass.len(), 2);

        // IPv6 UDP bypass cap = 2
        let src_v6: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
        let dst_v6: Ipv6Addr = "fd7a:115c:a1e0::2".parse().unwrap();
        state.insert_ipv6_udp_bypass_with_cap(src_v6, 40001, dst_v6, 41641, 5000, 1, 2);
        state.insert_ipv6_udp_bypass_with_cap(src_v6, 40002, dst_v6, 41641, 5000, 1, 2);
        state.insert_ipv6_udp_bypass_with_cap(src_v6, 40003, dst_v6, 41641, 5000, 1, 2);
        assert_eq!(state.ipv6_udp_bypass.len(), 2);
        assert!(state.ipv6_udp_bypass.contains_key(&(src_v6, 40001, dst_v6, 41641)));
        assert!(state.ipv6_udp_bypass.contains_key(&(src_v6, 40002, dst_v6, 41641)));
        assert!(!state.ipv6_udp_bypass.contains_key(&(src_v6, 40003, dst_v6, 41641)));
        state.insert_ipv6_udp_bypass_with_cap(src_v6, 40001, dst_v6, 41641, 5001, 1, 2);
        assert_eq!(
            state
                .ipv6_udp_bypass
                .get(&(src_v6, 40001, dst_v6, 41641))
                .unwrap()
                .0,
            5001
        );

        // IPv4 UDP policies cap = 2
        let uk1 = UdpPolicyKey {
            local_ip: Ipv4Addr::new(192, 168, 1, 2),
            local_port: 50001,
            remote_ip: Ipv4Addr::new(192, 168, 1, 9),
            remote_port: 5000,
        };
        let uk2 = UdpPolicyKey {
            local_port: 50002,
            ..uk1
        };
        let uk3 = UdpPolicyKey {
            local_port: 50003,
            ..uk1
        };
        insert_udp_policy_bounded_with_cap(
            &state,
            uk1,
            make_direct_udp_bypass_policy(5000, 1, monotonic_now_ms(), true),
            2,
        );
        insert_udp_policy_bounded_with_cap(
            &state,
            uk2,
            make_direct_udp_bypass_policy(5000, 1, monotonic_now_ms(), true),
            2,
        );
        insert_udp_policy_bounded_with_cap(
            &state,
            uk3,
            make_direct_udp_bypass_policy(5000, 1, monotonic_now_ms(), true),
            2,
        );
        assert_eq!(state.udp_policies.len(), 2);
        assert!(state.udp_policies.contains_key(&uk1));
        assert!(state.udp_policies.contains_key(&uk2));
        assert!(!state.udp_policies.contains_key(&uk3));
        insert_udp_policy_bounded_with_cap(
            &state,
            uk1,
            make_direct_udp_bypass_policy(5001, 1, monotonic_now_ms(), true),
            2,
        );
        assert_eq!(state.udp_policies.get(&uk1).unwrap().pid, 5001);
    }

    #[test]
    fn pfn_recheck_blocks_caching_lower_priority_direct_and_failopen_bypass() {
        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(1),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        let block_rule_id = Uuid::new_v4();
        let direct_rule_id = Uuid::new_v4();
        state.process_tree.update_rules(&[
            AppRule {
                id: block_rule_id,
                name: "PackageFamily Block".into(),
                enabled: true,
                match_mode: MatchMode::PackageFamily,
                pattern: "claude_pzs8sxrjxfjjc".into(),
                include_children: true,
                kill_switch: false,
                action: RuleAction::Block,
                mihomo_target: None,
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: Vec::new(),
                exit_guard: None,
                process_filter: None,
            },
            AppRule {
                id: direct_rule_id,
                name: "ProcessName Direct".into(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "claude.exe".into(),
                include_children: false,
                kill_switch: false,
                action: RuleAction::Direct,
                mihomo_target: None,
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: Vec::new(),
                exit_guard: None,
                process_filter: None,
            },
        ]);

        let pid = 42424u32;
        state.process_tree.seed_process_for_test(crate::process_tree::ProcessRecord {
            pid,
            creation_time: 777_999,
            parent_pid: 4,
            exe_path: r"c:\custom\claude.exe".into(),
            exe_name: "claude.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: Some(direct_rule_id),
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            exited: false,
            exited_at_ms: None,
        });

        let tcp_key = (
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            55555,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            443,
        );
        // Stale entry must be evicted and new direct/fail-open bypass must NOT be cached while PFN is unconfirmed.
        state.tcp_bypass.insert(tcp_key, Instant::now());
        state.insert_tcp_bypass_for_pid(pid, tcp_key);
        assert!(!state.tcp_bypass.contains_key(&tcp_key));
        assert!(!can_cache_resolved_udp_policy(&state, pid, &RuleAction::Direct));
        assert!(!can_cache_resolved_udp_policy(
            &state,
            pid,
            &RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID
            }
        ));
        assert!(can_cache_resolved_udp_policy(&state, pid, &RuleAction::Block));

        // DefaultAppPolicy::Proxy must also refuse caching (and evict stale entry) while PFN is unconfirmed.
        let udp_key = UdpPolicyKey {
            local_ip: Ipv4Addr::new(192, 168, 1, 20),
            local_port: 55555,
            remote_ip: Ipv4Addr::new(1, 1, 1, 1),
            remote_port: 443,
        };
        let default_proxy_policy = UdpBindPolicy {
            pid,
            process_name: "claude.exe".into(),
            process_path: r"c:\custom\claude.exe".into(),
            root_process_name: None,
            rule_id: DEFAULT_POLICY_RULE_ID,
            rule_name: DEFAULT_POLICY_RULE_NAME.to_string(),
            mihomo_target: None,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            kill_switch: false,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            target_exempt_direct: false,
            preset_id: None,
            process_creation_time: 0,
            event_logged: false,
            roots_epoch: 0,
            created_at: Instant::now(),
            last_active_ms: 0,
        };
        state
            .udp_policies
            .insert(udp_key, default_proxy_policy.clone());
        cache_resolved_udp_policy(&state, udp_key, pid, &default_proxy_policy);
        assert!(!state.udp_policies.contains_key(&udp_key));

        // Once confirmed unpackaged, caching resumes normally.
        state
            .process_tree
            .mark_confirmed_unpackaged_for_test(pid, 777_999);
        state.insert_tcp_bypass_for_pid(pid, tcp_key);
        assert!(state.tcp_bypass.contains_key(&tcp_key));
        assert!(can_cache_resolved_udp_policy(&state, pid, &RuleAction::Direct));
        cache_resolved_udp_policy(&state, udp_key, pid, &default_proxy_policy);
        assert!(state.udp_policies.contains_key(&udp_key));
    }

    #[test]
    fn emit_udp_policy_event_dedup_rate_limits_uncached_and_dedups_cached() {
        struct CountingSink(Arc<std::sync::atomic::AtomicUsize>);
        impl EventSink for CountingSink {
            fn emit(&self, _event: ConnectionEvent) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(CountingSink(Arc::clone(&count))),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(1),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        let dst_ip = Ipv4Addr::new(1, 1, 1, 1);
        let key = UdpPolicyKey {
            local_ip: Ipv4Addr::new(192, 168, 1, 20),
            local_port: 50000,
            remote_ip: dst_ip,
            remote_port: 443,
        };
        let policy = UdpBindPolicy {
            pid: 5151,
            process_name: "app.exe".into(),
            process_path: r"c:\app\app.exe".into(),
            root_process_name: None,
            rule_id: DEFAULT_POLICY_RULE_ID,
            rule_name: DEFAULT_POLICY_RULE_NAME.to_string(),
            mihomo_target: None,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            kill_switch: false,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            target_exempt_direct: false,
            preset_id: None,
            process_creation_time: 0,
            event_logged: false,
            roots_epoch: 1,
            created_at: Instant::now(),
            last_active_ms: 0,
        };

        // Uncached policy (e.g. PFN unconfirmed): repeated calls within 2s emit only once.
        for _ in 0..5 {
            emit_udp_policy_event_dedup(
                &state,
                key,
                &policy,
                dst_ip,
                443,
                None,
                "QUIC_FALLBACK_DROP",
                Some(policy.rule_name.clone()),
                Some("blocked".into()),
            );
        }
        assert_eq!(count.load(Ordering::SeqCst), 1);

        // Distinct decision emits independently.
        emit_udp_policy_event_dedup(
            &state,
            key,
            &policy,
            dst_ip,
            443,
            None,
            "KILL_SWITCH_DROP",
            Some(policy.rule_name.clone()),
            Some("blocked".into()),
        );
        assert_eq!(count.load(Ordering::SeqCst), 2);

        // clear_caches resets the rate-limit map.
        state.clear_caches();
        emit_udp_policy_event_dedup(
            &state,
            key,
            &policy,
            dst_ip,
            443,
            None,
            "QUIC_FALLBACK_DROP",
            Some(policy.rule_name.clone()),
            Some("blocked".into()),
        );
        assert_eq!(count.load(Ordering::SeqCst), 3);

        // Cached policy deduplicates via udp_policies.event_logged even with stale local copy.
        state.clear_caches();
        state.udp_policies.insert(key, policy.clone());
        emit_udp_policy_event_dedup(
            &state,
            key,
            &policy,
            dst_ip,
            443,
            None,
            "QUIC_FALLBACK_DROP",
            Some(policy.rule_name.clone()),
            Some("blocked".into()),
        );
        emit_udp_policy_event_dedup(
            &state,
            key,
            &policy,
            dst_ip,
            443,
            None,
            "QUIC_FALLBACK_DROP",
            Some(policy.rule_name.clone()),
            Some("blocked".into()),
        );
        assert!(state.udp_policies.get(&key).unwrap().event_logged);
        assert_eq!(count.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn ipv6_tcp_and_udp_bypass_cache_respects_syn_dns_pid_and_eviction() {
        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(1),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        let src_v6: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
        let dst_v6: Ipv6Addr = "fd7a:115c:a1e0::2".parse().unwrap();
        let tcp_key = (IpAddr::V6(src_v6), 22u16, IpAddr::V6(dst_v6), 54321u16);
        let tcp_key_v4 = (
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            22u16,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
            54321u16,
        );

        // IPv6 TCP bypass: non-SYN hits, SYN clears, and SYN+ACK (0x12) also clears
        state.insert_tcp_bypass(tcp_key);
        assert!(state.check_or_clear_tcp_bypass(tcp_key, false));
        let syn_ack_has_syn = (0x12u8 & 0x02) != 0;
        assert!(!state.check_or_clear_tcp_bypass(tcp_key, syn_ack_has_syn));
        assert!(!state.check_or_clear_tcp_bypass(tcp_key, false));

        state.insert_tcp_bypass(tcp_key_v4);
        assert!(state.check_or_clear_tcp_bypass(tcp_key_v4, false));
        assert!(!state.check_or_clear_tcp_bypass(tcp_key_v4, syn_ack_has_syn));
        assert!(!state.check_or_clear_tcp_bypass(tcp_key_v4, false));

        // remove_tcp_bypass_for_socket: exact 4-tuple removal on connected close
        state.insert_tcp_bypass(tcp_key);
        state.insert_tcp_bypass(tcp_key_v4);
        state.remove_tcp_bypass_for_socket(IpAddr::V6(src_v6), 22, IpAddr::V6(dst_v6), 54321);
        assert!(!state.tcp_bypass.contains_key(&tcp_key));
        assert!(state.tcp_bypass.contains_key(&tcp_key_v4));

        // remove_tcp_bypass_for_socket: listener/wildcard close (remote_port == 0)
        state.insert_tcp_bypass(tcp_key);
        state.remove_tcp_bypass_for_socket(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            22,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            0,
        );
        assert!(!state.tcp_bypass.contains_key(&tcp_key));
        assert!(!state.tcp_bypass.contains_key(&tcp_key_v4));

        let roots_epoch = 3u64;
        // DNS redline (53/853) and PID 0 must never be cached in ipv6_udp_bypass
        state.insert_ipv6_udp_bypass(src_v6, 41641, dst_v6, 53, 5000, roots_epoch);
        state.insert_ipv6_udp_bypass(src_v6, 41641, dst_v6, 853, 5000, roots_epoch);
        state.insert_ipv6_udp_bypass(src_v6, 41641, dst_v6, 41641, 0, roots_epoch);
        assert!(state.ipv6_udp_bypass.is_empty());

        // Socket cache NotFound MUST return false and MUST NOT refresh last_active_ms
        state.insert_ipv6_udp_bypass(src_v6, 41641, dst_v6, 41641, 5000, roots_epoch);
        state
            .ipv6_udp_bypass
            .get_mut(&(src_v6, 41641, dst_v6, 41641))
            .unwrap()
            .2 = u64::MAX;
        assert!(!state.check_ipv6_udp_bypass(src_v6, 41641, dst_v6, 41641, roots_epoch));
        assert_eq!(
            state
                .ipv6_udp_bypass
                .get(&(src_v6, 41641, dst_v6, 41641))
                .unwrap()
                .2,
            u64::MAX
        );

        // Authoritative PID confirmation hits for matching PID, refreshes timestamp, and evicts on PID mismatch
        assert!(state.confirm_ipv6_udp_bypass_for_pid(
            src_v6,
            41641,
            dst_v6,
            41641,
            5000,
            roots_epoch
        ));
        assert_ne!(
            state
                .ipv6_udp_bypass
                .get(&(src_v6, 41641, dst_v6, 41641))
                .unwrap()
                .2,
            u64::MAX
        );
        assert!(!state.confirm_ipv6_udp_bypass_for_pid(
            src_v6,
            41641,
            dst_v6,
            41641,
            9999,
            roots_epoch
        ));
        assert!(state.ipv6_udp_bypass.is_empty());
        // Absent entry (e.g. concurrently cleared) MUST return false
        assert!(!state.confirm_ipv6_udp_bypass_for_pid(
            src_v6,
            41641,
            dst_v6,
            41641,
            5000,
            roots_epoch
        ));

        // Matching socket cache PID keeps fast bypass active
        state.insert_ipv6_udp_bypass(src_v6, 41641, dst_v6, 41641, 5000, roots_epoch);
        state.record_socket_pid(
            true,
            17,
            41641,
            SocketPidEntry {
                pid: 5000,
                v4_eligibility: DualStackV4Eligibility::PureV6Only {
                    local_ip: src_v6,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        assert!(state.check_ipv6_udp_bypass(src_v6, 41641, dst_v6, 41641, roots_epoch));

        // Conflicting PID in socket cache must evict the bypass entry and return false
        state.remove_socket_pid(true, 17, 41641, IpAddr::V6(src_v6), 5000);
        state.record_socket_pid(
            true,
            17,
            41641,
            SocketPidEntry {
                pid: 6000,
                v4_eligibility: DualStackV4Eligibility::PureV6Only {
                    local_ip: src_v6,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        assert!(!state.check_ipv6_udp_bypass(src_v6, 41641, dst_v6, 41641, roots_epoch));
        assert!(state.ipv6_udp_bypass.is_empty());

        // roots_epoch change invalidates and evicts
        state.remove_socket_pid(true, 17, 41641, IpAddr::V6(src_v6), 6000);
        state.insert_ipv6_udp_bypass(src_v6, 41641, dst_v6, 41641, 5000, roots_epoch);
        assert!(!state.check_ipv6_udp_bypass(src_v6, 41641, dst_v6, 41641, roots_epoch + 1));
        assert!(state.ipv6_udp_bypass.is_empty());

        // remove_udp_flows_for_socket evicts matching IPv6 socket entries
        state.insert_ipv6_udp_bypass(src_v6, 41641, dst_v6, 41641, 5000, roots_epoch);
        state.remove_udp_flows_for_socket(41641, IpAddr::V6(src_v6), 5000);
        assert!(state.ipv6_udp_bypass.is_empty());

        // prune_idle_udp_flows_at evicts idle entries
        state.insert_ipv6_udp_bypass(src_v6, 41641, dst_v6, 41641, 5000, roots_epoch);
        let future_ms = monotonic_now_ms().saturating_add(400_000);
        state.prune_idle_udp_flows_at(future_ms, 300_000);
        assert!(state.ipv6_udp_bypass.is_empty());

        // clear_caches and reset_attribution_caches clear ipv6_udp_bypass
        state.insert_ipv6_udp_bypass(src_v6, 41641, dst_v6, 41641, 5000, roots_epoch);
        state.clear_caches();
        assert!(state.ipv6_udp_bypass.is_empty());

        state.insert_ipv6_udp_bypass(src_v6, 41641, dst_v6, 41641, 5000, roots_epoch);
        state.reset_attribution_caches();
        assert!(state.ipv6_udp_bypass.is_empty());
    }

    #[test]
    fn ipv4_tcp_table_matching_rejects_pid_zero_remote_mismatch_and_defers_to_dual_stack() {
        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(1),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        let src_ip = Ipv4Addr::new(127, 0, 0, 1);
        let dst_ip = Ipv4Addr::new(203, 0, 113, 10);
        let other_dst = Ipv4Addr::new(198, 51, 100, 99);
        let unspec = Ipv4Addr::UNSPECIFIED;

        // PID 0 (including TIME_WAIT) and remote-mismatched rows must never be returned as fallback
        assert_eq!(
            match_tcp_v4_rows(
                src_ip,
                61001,
                dst_ip,
                443,
                [
                    (src_ip, 61001, other_dst, 443, 11, 0),
                    (src_ip, 61001, other_dst, 8443, 5, 9001),
                    (src_ip, 61001, unspec, 0, 2, 9002),  // LISTEN
                    (src_ip, 61001, unspec, 0, 11, 9003), // TIME_WAIT
                    (src_ip, 61001, unspec, 0, 1, 9004),  // CLOSED
                ],
            ),
            TcpV4TableMatch::NotFound
        );

        // Exact 4-tuple beats local-only or wildcard matches
        assert_eq!(
            match_tcp_v4_rows(
                src_ip,
                61001,
                dst_ip,
                443,
                [
                    (src_ip, 61001, unspec, 0, 3, 7001),
                    (unspec, 61001, dst_ip, 443, 5, 7002),
                    (src_ip, 61001, dst_ip, 443, 5, 7003),
                ],
            ),
            TcpV4TableMatch::Exact(7003)
        );

        // Unconnected non-LISTEN/non-TIME_WAIT row returns LocalOnly (never Exact)
        assert_eq!(
            match_tcp_v4_rows(
                src_ip,
                61001,
                dst_ip,
                443,
                [(src_ip, 61001, unspec, 0, 3, 7001)],
            ),
            TcpV4TableMatch::LocalOnly(7001)
        );
        // Wildcard-local (0.0.0.0) row returns Wildcard (never Exact)
        assert_eq!(
            match_tcp_v4_rows(
                src_ip,
                61001,
                dst_ip,
                443,
                [(unspec, 61001, dst_ip, 443, 5, 7002)],
            ),
            TcpV4TableMatch::Wildcard(7002)
        );
        assert_eq!(
            match_tcp_v4_rows(
                src_ip,
                61001,
                dst_ip,
                443,
                [
                    (unspec, 61001, dst_ip, 443, 5, 7002),
                    (unspec, 61001, dst_ip, 443, 5, 7003),
                ],
            ),
            TcpV4TableMatch::Ambiguous
        );

        // Dual-stack cache and dual-stack table beat LocalOnly IPv4 fallback
        state.record_socket_pid(
            true,
            6,
            61010,
            SocketPidEntry {
                pid: 4242,
                v4_eligibility: DualStackV4Eligibility::MappedV4 {
                    local_v4: Some(src_ip),
                    remote_v4: Some(dst_ip),
                    remote_port: 443,
                },
            },
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61010,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::LocalOnly(7001),
                |_, _, _, _| DualStackTcpTableMatch::NotFound,
            ),
            TcpPidResolution::Resolved(4242)
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61011,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::LocalOnly(7001),
                |_, _, _, _| DualStackTcpTableMatch::Exact(5252),
            ),
            TcpPidResolution::Resolved(5252)
        );
        // Only when dual-stack also has no match does LocalOnly apply
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61011,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::LocalOnly(7001),
                |_, _, _, _| DualStackTcpTableMatch::NotFound,
            ),
            TcpPidResolution::Resolved(7001)
        );

        // Ambiguous native v4 cache uses Exact v4 or Exact dual-stack, never weak LocalOnly or Ambiguous
        state.record_socket_pid(
            false,
            6,
            61012,
            SocketPidEntry {
                pid: 1001,
                v4_eligibility: DualStackV4Eligibility::NativeV4 {
                    local_ip: src_ip,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        state.record_socket_pid(
            false,
            6,
            61012,
            SocketPidEntry {
                pid: 1002,
                v4_eligibility: DualStackV4Eligibility::NativeV4 {
                    local_ip: src_ip,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61012,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::LocalOnly(7001),
                |_, _, _, _| DualStackTcpTableMatch::NotFound,
            ),
            TcpPidResolution::Ambiguous
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61012,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::Exact(1002),
                |_, _, _, _| DualStackTcpTableMatch::NotFound,
            ),
            TcpPidResolution::Resolved(1002)
        );
        // Ambiguous native v4 cache must NOT be resolved by IPv4 Wildcard (0.0.0.0);
        // instead check dual-stack Exact 4-tuple, or remain Ambiguous on Wildcard/NotFound.
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61012,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::Wildcard(7002),
                |_, _, _, _| DualStackTcpTableMatch::Exact(6262),
            ),
            TcpPidResolution::Resolved(6262),
            "ambiguous native cache + IPv4 Wildcard should still consult dual-stack Exact"
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61012,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::Wildcard(7002),
                |_, _, _, _| DualStackTcpTableMatch::Wildcard(5252),
            ),
            TcpPidResolution::Ambiguous,
            "wildcard rows must not resolve an ambiguous native v4 cache"
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61012,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::Wildcard(7002),
                |_, _, _, _| DualStackTcpTableMatch::NotFound,
            ),
            TcpPidResolution::Ambiguous,
            "IPv4 Wildcard alone must not resolve an ambiguous native v4 cache"
        );

        // Wildcard-local (0.0.0.0) native cache entry with matching remote IP/port is Weak:
        // exact kernel IPv4 table match or exact dual-stack cache entry must win over it.
        state.record_socket_pid(
            false,
            6,
            61013,
            SocketPidEntry {
                pid: 1337,
                v4_eligibility: DualStackV4Eligibility::NativeV4 {
                    local_ip: unspec,
                    remote_ip: Some(dst_ip),
                    remote_port: 443,
                },
            },
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61013,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::Exact(2468),
                |_, _, _, _| DualStackTcpTableMatch::NotFound,
            ),
            TcpPidResolution::Resolved(2468)
        );
        state.record_socket_pid(
            true,
            6,
            61013,
            SocketPidEntry {
                pid: 4242,
                v4_eligibility: DualStackV4Eligibility::MappedV4 {
                    local_v4: Some(src_ip),
                    remote_v4: Some(dst_ip),
                    remote_port: 443,
                },
            },
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61013,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::NotFound,
                |_, _, _, _| DualStackTcpTableMatch::NotFound,
            ),
            TcpPidResolution::Resolved(4242)
        );
        // Without exact kernel or dual-stack match, wildcard-local native entry acts as weak fallback.
        state.record_socket_pid(
            false,
            6,
            61014,
            SocketPidEntry {
                pid: 1337,
                v4_eligibility: DualStackV4Eligibility::NativeV4 {
                    local_ip: unspec,
                    remote_ip: Some(dst_ip),
                    remote_port: 443,
                },
            },
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61014,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::NotFound,
                |_, _, _, _| DualStackTcpTableMatch::NotFound,
            ),
            TcpPidResolution::Resolved(1337)
        );

        // Dual-stack wildcard-local cache (local_v4 = None or Some(0.0.0.0)) is Weak:
        // full 4-tuple dual-stack kernel table match (6262) must win over it, and Ambiguous or
        // TableQueryFailed must be preserved instead of falling back to Weak cache.
        for (port, local_v4) in [(61015, None), (61016, Some(unspec))] {
            state.record_socket_pid(
                true,
                6,
                port,
                SocketPidEntry {
                    pid: 4242,
                    v4_eligibility: DualStackV4Eligibility::MappedV4 {
                        local_v4,
                        remote_v4: Some(dst_ip),
                        remote_port: 443,
                    },
                },
            );
            assert_eq!(
                state.resolve_ipv4_tcp_pid_with(
                    src_ip,
                    port,
                    dst_ip,
                    443,
                    |_, _, _, _| TcpV4TableMatch::NotFound,
                    |_, _, _, _| DualStackTcpTableMatch::Exact(6262),
                ),
                TcpPidResolution::Resolved(6262)
            );
            assert_eq!(
                state.resolve_ipv4_tcp_pid_with(
                    src_ip,
                    port,
                    dst_ip,
                    443,
                    |_, _, _, _| TcpV4TableMatch::NotFound,
                    |_, _, _, _| DualStackTcpTableMatch::Ambiguous,
                ),
                TcpPidResolution::Ambiguous,
                "kernel dual-stack conflict must NOT fall back to weak dual-stack cache"
            );
            assert_eq!(
                state.resolve_ipv4_tcp_pid_with(
                    src_ip,
                    port,
                    dst_ip,
                    443,
                    |_, _, _, _| TcpV4TableMatch::Ambiguous,
                    |_, _, _, _| DualStackTcpTableMatch::NotFound,
                ),
                TcpPidResolution::Ambiguous,
                "kernel IPv4 conflict must NOT fall back to weak dual-stack cache"
            );
            assert_eq!(
                state.resolve_ipv4_tcp_pid_with(
                    src_ip,
                    port,
                    dst_ip,
                    443,
                    |_, _, _, _| TcpV4TableMatch::Ambiguous,
                    |_, _, _, _| DualStackTcpTableMatch::Wildcard(5252),
                ),
                TcpPidResolution::Ambiguous,
                "dual-stack Wildcard (::) must NOT override IPv4 exact conflict"
            );
            assert_eq!(
                state.resolve_ipv4_tcp_pid_with(
                    src_ip,
                    port,
                    dst_ip,
                    443,
                    |_, _, _, _| TcpV4TableMatch::Ambiguous,
                    |_, _, _, _| DualStackTcpTableMatch::Exact(6262),
                ),
                TcpPidResolution::Resolved(6262),
                "dual-stack Exact 4-tuple may resolve when IPv4 table is ambiguous"
            );
            assert_eq!(
                state.resolve_ipv4_tcp_pid_with(
                    src_ip,
                    port,
                    dst_ip,
                    443,
                    |_, _, _, _| TcpV4TableMatch::TableQueryFailed,
                    |_, _, _, _| DualStackTcpTableMatch::NotFound,
                ),
                TcpPidResolution::TableQueryFailed,
                "IPv4 table query failure must NOT fall back to weak dual-stack cache"
            );
            assert_eq!(
                state.resolve_ipv4_tcp_pid_with(
                    src_ip,
                    port,
                    dst_ip,
                    443,
                    |_, _, _, _| TcpV4TableMatch::TableQueryFailed,
                    |_, _, _, _| DualStackTcpTableMatch::Wildcard(5252),
                ),
                TcpPidResolution::TableQueryFailed,
                "dual-stack Wildcard (::) must NOT override IPv4 table query failure"
            );
            assert_eq!(
                state.resolve_ipv4_tcp_pid_with(
                    src_ip,
                    port,
                    dst_ip,
                    443,
                    |_, _, _, _| TcpV4TableMatch::NotFound,
                    |_, _, _, _| DualStackTcpTableMatch::TableQueryFailed,
                ),
                TcpPidResolution::TableQueryFailed,
                "dual-stack table query failure must NOT fall back to weak dual-stack cache"
            );
            assert_eq!(
                state.resolve_ipv4_tcp_pid_with(
                    src_ip,
                    port,
                    dst_ip,
                    443,
                    |_, _, _, _| TcpV4TableMatch::NotFound,
                    |_, _, _, _| DualStackTcpTableMatch::NotFound,
                ),
                TcpPidResolution::Resolved(4242)
            );
        }

        // Kernel dual-stack conflict or table failure also blocks fallback to weak native cache (1337)
        // and IPv4 LocalOnly (7001).
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61014,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::NotFound,
                |_, _, _, _| DualStackTcpTableMatch::Ambiguous,
            ),
            TcpPidResolution::Ambiguous
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61014,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::NotFound,
                |_, _, _, _| DualStackTcpTableMatch::TableQueryFailed,
            ),
            TcpPidResolution::TableQueryFailed
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61019,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::LocalOnly(7001),
                |_, _, _, _| DualStackTcpTableMatch::TableQueryFailed,
            ),
            TcpPidResolution::TableQueryFailed
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61019,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::Ambiguous,
                |_, _, _, _| DualStackTcpTableMatch::Wildcard(5252),
            ),
            TcpPidResolution::Ambiguous
        );
        // Native v4 cache NotFound + IPv4 table Wildcard: exact dual-stack wins, conflicting
        // dual-stack Wildcard stays Ambiguous, and dual-stack NotFound falls back to IPv4 Wildcard.
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61019,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::Wildcard(7002),
                |_, _, _, _| DualStackTcpTableMatch::Exact(6262),
            ),
            TcpPidResolution::Resolved(6262)
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61019,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::Wildcard(7002),
                |_, _, _, _| DualStackTcpTableMatch::Wildcard(5252),
            ),
            TcpPidResolution::Ambiguous
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61019,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::Wildcard(7002),
                |_, _, _, _| DualStackTcpTableMatch::NotFound,
            ),
            TcpPidResolution::Resolved(7002)
        );

        // Dual-stack cache Ambiguous: dual-stack Wildcard (::) must NOT resolve it,
        // whereas dual-stack Exact 4-tuple may disambiguate it.
        state.record_socket_pid(
            true,
            6,
            61020,
            SocketPidEntry {
                pid: 4101,
                v4_eligibility: DualStackV4Eligibility::MappedV4 {
                    local_v4: None,
                    remote_v4: Some(dst_ip),
                    remote_port: 443,
                },
            },
        );
        state.record_socket_pid(
            true,
            6,
            61020,
            SocketPidEntry {
                pid: 4102,
                v4_eligibility: DualStackV4Eligibility::MappedV4 {
                    local_v4: Some(unspec),
                    remote_v4: Some(dst_ip),
                    remote_port: 443,
                },
            },
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61020,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::NotFound,
                |_, _, _, _| DualStackTcpTableMatch::Wildcard(5252),
            ),
            TcpPidResolution::Ambiguous,
            "dual-stack Wildcard (::) must NOT override ambiguous dual-stack cache"
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61020,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::NotFound,
                |_, _, _, _| DualStackTcpTableMatch::Exact(6262),
            ),
            TcpPidResolution::Resolved(6262),
            "dual-stack Exact 4-tuple may resolve ambiguous dual-stack cache"
        );

        // Symmetrical cross-family wildcard conflict checks:
        // 1. Native IPv4 cache Wildcard(101) + IPv4 table NotFound + Dual-stack Wildcard(202) => Ambiguous.
        state.record_socket_pid(
            false,
            6,
            61021,
            SocketPidEntry {
                pid: 101,
                v4_eligibility: DualStackV4Eligibility::NativeV4 {
                    local_ip: unspec,
                    remote_ip: Some(dst_ip),
                    remote_port: 443,
                },
            },
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61021,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::NotFound,
                |_, _, _, _| DualStackTcpTableMatch::Wildcard(202),
            ),
            TcpPidResolution::Ambiguous,
            "native IPv4 cache Wildcard(101) vs dual-stack table Wildcard(202) must be Ambiguous"
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61021,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::NotFound,
                |_, _, _, _| DualStackTcpTableMatch::Wildcard(101),
            ),
            TcpPidResolution::Resolved(101)
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61021,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::NotFound,
                |_, _, _, _| DualStackTcpTableMatch::Exact(303),
            ),
            TcpPidResolution::Resolved(303)
        );

        // 2. Symmetric direction: Dual-stack cache Wildcard(202) + Dual-stack table NotFound + IPv4 table Wildcard(101) => Ambiguous.
        state.record_socket_pid(
            true,
            6,
            61022,
            SocketPidEntry {
                pid: 202,
                v4_eligibility: DualStackV4Eligibility::MappedV4 {
                    local_v4: None,
                    remote_v4: Some(dst_ip),
                    remote_port: 443,
                },
            },
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61022,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::Wildcard(101),
                |_, _, _, _| DualStackTcpTableMatch::NotFound,
            ),
            TcpPidResolution::Ambiguous,
            "IPv4 table Wildcard(101) vs dual-stack cache Wildcard(202) must be Ambiguous"
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61022,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::Wildcard(202),
                |_, _, _, _| DualStackTcpTableMatch::NotFound,
            ),
            TcpPidResolution::Resolved(202)
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61022,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::Exact(303),
                |_, _, _, _| DualStackTcpTableMatch::NotFound,
            ),
            TcpPidResolution::Resolved(303)
        );

        // 3. Both caches hold conflicting Wildcard entries (NativeV4 101 vs MappedV4 202) + both kernel tables NotFound => Ambiguous.
        state.record_socket_pid(
            false,
            6,
            61023,
            SocketPidEntry {
                pid: 101,
                v4_eligibility: DualStackV4Eligibility::NativeV4 {
                    local_ip: unspec,
                    remote_ip: Some(dst_ip),
                    remote_port: 443,
                },
            },
        );
        state.record_socket_pid(
            true,
            6,
            61023,
            SocketPidEntry {
                pid: 202,
                v4_eligibility: DualStackV4Eligibility::MappedV4 {
                    local_v4: Some(unspec),
                    remote_v4: Some(dst_ip),
                    remote_port: 443,
                },
            },
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61023,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::NotFound,
                |_, _, _, _| DualStackTcpTableMatch::NotFound,
            ),
            TcpPidResolution::Ambiguous,
            "conflicting NativeV4 Wildcard(101) and MappedV4 Wildcard(202) caches must be Ambiguous"
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61023,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::NotFound,
                |_, _, _, _| DualStackTcpTableMatch::Exact(303),
            ),
            TcpPidResolution::Resolved(303)
        );

        // 4. Native IPv4 cache LocalOnly(101) (no remote tuple) still defers to Dual-stack Wildcard(202).
        state.record_socket_pid(
            false,
            6,
            61024,
            SocketPidEntry {
                pid: 101,
                v4_eligibility: DualStackV4Eligibility::NativeV4 {
                    local_ip: src_ip,
                    remote_ip: None,
                    remote_port: 0,
                },
            },
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61024,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::NotFound,
                |_, _, _, _| DualStackTcpTableMatch::Wildcard(202),
            ),
            TcpPidResolution::Resolved(202)
        );

        // match_tcp_v4_rows and match_dual_stack_tcp_v4_rows distinguish Exact, Wildcard, and Ambiguous
        assert_eq!(
            match_tcp_v4_rows(
                src_ip,
                61018,
                dst_ip,
                443,
                [
                    (src_ip, 61018, dst_ip, 443, 5, 7101),
                    (src_ip, 61018, dst_ip, 443, 5, 7102),
                ],
            ),
            TcpV4TableMatch::Ambiguous
        );
        assert_eq!(
            match_tcp_v4_rows(
                src_ip,
                61018,
                dst_ip,
                443,
                [
                    (src_ip, 61018, unspec, 0, 3, 7101),
                    (src_ip, 61018, unspec, 0, 3, 7102),
                ],
            ),
            TcpV4TableMatch::Ambiguous
        );
        let mapped_src = src_ip.to_ipv6_mapped();
        let mapped_dst = dst_ip.to_ipv6_mapped();
        assert_eq!(
            match_dual_stack_tcp_v4_rows(
                src_ip,
                61018,
                dst_ip,
                443,
                [
                    (mapped_src, 61018, mapped_dst, 443, 0),
                    (Ipv6Addr::UNSPECIFIED, 61018, mapped_dst, 443, 8101),
                    (mapped_src, 61018, mapped_dst, 443, 8102),
                ],
            ),
            DualStackTcpTableMatch::Exact(8102)
        );
        assert_eq!(
            match_dual_stack_tcp_v4_rows(
                src_ip,
                61018,
                dst_ip,
                443,
                [(Ipv6Addr::UNSPECIFIED, 61018, mapped_dst, 443, 8101)],
            ),
            DualStackTcpTableMatch::Wildcard(8101)
        );
        assert_eq!(
            match_dual_stack_tcp_v4_rows(
                src_ip,
                61018,
                dst_ip,
                443,
                [
                    (Ipv6Addr::UNSPECIFIED, 61018, mapped_dst, 443, 8101),
                    (Ipv6Addr::UNSPECIFIED, 61018, mapped_dst, 443, 8102),
                ],
            ),
            DualStackTcpTableMatch::Ambiguous
        );

        // Bounded retry on ERROR_INSUFFICIENT_BUFFER and TableQueryFailed on persistent errors
        let mut v4_attempts = 0usize;
        let v4_retry_ok = lookup_tcp_pid_v4_with(src_ip, 61018, dst_ip, 443, |ptr, size| {
            v4_attempts += 1;
            if ptr.is_null() {
                *size = std::mem::size_of::<u32>() as u32;
                return ERROR_INSUFFICIENT_BUFFER;
            }
            if v4_attempts == 2 {
                *size = (std::mem::size_of::<u32>() + std::mem::size_of::<MIB_TCPROW_OWNER_PID>())
                    as u32;
                return ERROR_INSUFFICIENT_BUFFER;
            }
            let row = MIB_TCPROW_OWNER_PID {
                dwState: 5,
                dwLocalAddr: u32::from_ne_bytes(src_ip.octets()),
                dwLocalPort: u32::from(61018u16.to_be()),
                dwRemoteAddr: u32::from_ne_bytes(dst_ip.octets()),
                dwRemotePort: u32::from(443u16.to_be()),
                dwOwningPid: 7373,
            };
            unsafe {
                let table = &mut *(ptr as *mut MIB_TCPTABLE_OWNER_PID);
                table.dwNumEntries = 1;
                *table.table.as_mut_ptr() = row;
            }
            NO_ERROR
        });
        assert_eq!(v4_retry_ok, TcpV4TableMatch::Exact(7373));
        assert_eq!(v4_attempts, 3);
        assert_eq!(
            lookup_tcp_pid_v4_with(src_ip, 61018, dst_ip, 443, |ptr, size| {
                if ptr.is_null() {
                    *size = 64;
                } else {
                    *size = 128;
                }
                ERROR_INSUFFICIENT_BUFFER
            }),
            TcpV4TableMatch::TableQueryFailed
        );
        assert_eq!(
            lookup_tcp_pid_v4_with(src_ip, 61018, dst_ip, 443, |_, _| ERROR_NO_DATA),
            TcpV4TableMatch::NotFound
        );

        let mut v6_attempts = 0usize;
        let v6_retry_ok =
            lookup_dual_stack_tcp_pid_for_v4_with(src_ip, 61018, dst_ip, 443, |ptr, size| {
                v6_attempts += 1;
                if ptr.is_null() {
                    *size = std::mem::size_of::<u32>() as u32;
                    return ERROR_INSUFFICIENT_BUFFER;
                }
                if v6_attempts == 2 {
                    *size = (std::mem::size_of::<u32>()
                        + std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>())
                        as u32;
                    return ERROR_INSUFFICIENT_BUFFER;
                }
                let row = MIB_TCP6ROW_OWNER_PID {
                    ucLocalAddr: mapped_src.octets(),
                    dwLocalScopeId: 0,
                    dwLocalPort: u32::from(61018u16.to_be()),
                    ucRemoteAddr: mapped_dst.octets(),
                    dwRemoteScopeId: 0,
                    dwRemotePort: u32::from(443u16.to_be()),
                    dwState: 5,
                    dwOwningPid: 8383,
                };
                unsafe {
                    let table = &mut *(ptr as *mut MIB_TCP6TABLE_OWNER_PID);
                    table.dwNumEntries = 1;
                    *table.table.as_mut_ptr() = row;
                }
                NO_ERROR
            });
        assert_eq!(v6_retry_ok, DualStackTcpTableMatch::Exact(8383));
        assert_eq!(v6_attempts, 3);
        assert_eq!(
            lookup_dual_stack_tcp_pid_for_v4_with(src_ip, 61018, dst_ip, 443, |_, _| {
                windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED
            }),
            DualStackTcpTableMatch::TableQueryFailed
        );
        assert_eq!(
            lookup_dual_stack_tcp_pid_for_v4_with(src_ip, 61018, dst_ip, 443, |_, _| {
                ERROR_NO_DATA
            }),
            DualStackTcpTableMatch::NotFound
        );

        // Exact-local dual-stack cache entry (local_v4 = Some(src_ip)) returns immediately without
        // falling back to kernel dual-stack table.
        state.record_socket_pid(
            true,
            6,
            61017,
            SocketPidEntry {
                pid: 4242,
                v4_eligibility: DualStackV4Eligibility::MappedV4 {
                    local_v4: Some(src_ip),
                    remote_v4: Some(dst_ip),
                    remote_port: 443,
                },
            },
        );
        assert_eq!(
            state.resolve_ipv4_tcp_pid_with(
                src_ip,
                61017,
                dst_ip,
                443,
                |_, _, _, _| TcpV4TableMatch::NotFound,
                |_, _, _, _| panic!("exact-local dual-stack cache must not query kernel dual-stack table"),
            ),
            TcpPidResolution::Resolved(4242)
        );
    }

    #[test]
    fn unresolved_ipv4_tcp_packet_fails_closed_on_ambiguous_or_query_failed_under_protective_rules()
    {
        let emitted = Arc::new(std::sync::Mutex::new(Vec::<ConnectionEvent>::new()));
        struct RecordingSink(Arc<std::sync::Mutex<Vec<ConnectionEvent>>>);
        impl EventSink for RecordingSink {
            fn emit(&self, event: ConnectionEvent) {
                self.0.lock().unwrap().push(event);
            }
        }

        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(RecordingSink(Arc::clone(&emitted))),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(1),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState {
                scope: DnsProxyScope::SystemTransparent,
                fail_closed: true,
                bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))],
                ..RuntimeDnsState::default()
            }),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        };

        let dst_ip = Ipv4Addr::new(93, 184, 216, 34);
        let mut protected_cfg = AppConfig::default();
        protected_cfg.engine_enabled = true;
        protected_cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "ProxyBrowser".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "browser.exe".into(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        });

        // Ambiguous and TableQueryFailed must drop ordinary outbound TCP SYN when protective rules exist
        assert!(handle_unresolved_ipv4_tcp_resolution(
            &state,
            &protected_cfg,
            dst_ip,
            443,
            true,
            TcpPidResolution::Ambiguous,
        ));
        assert!(handle_unresolved_ipv4_tcp_resolution(
            &state,
            &protected_cfg,
            dst_ip,
            8443,
            true,
            TcpPidResolution::TableQueryFailed,
        ));
        assert_eq!(state.counters.total_blocked.load(Ordering::Relaxed), 2);
        {
            let events = emitted.lock().unwrap();
            assert_eq!(events.len(), 2);
            assert_eq!(events[0].decision, "KILL_SWITCH_DROP");
            assert_eq!(events[0].rule_name.as_deref(), Some("System TCP Guard"));
            assert_eq!(events[1].decision, "KILL_SWITCH_DROP");
            assert_eq!(events[1].rule_name.as_deref(), Some("System TCP Guard"));
        }

        // NotFound on ordinary port passes through; NotFound on managed DNS TCP/53 drops fail-closed;
        // bootstrap DNS IP on port 53 always passes through.
        assert!(!handle_unresolved_ipv4_tcp_resolution(
            &state,
            &protected_cfg,
            dst_ip,
            443,
            true,
            TcpPidResolution::NotFound,
        ));
        assert!(handle_unresolved_ipv4_tcp_resolution(
            &state,
            &protected_cfg,
            dst_ip,
            53,
            true,
            TcpPidResolution::NotFound,
        ));
        assert!(!handle_unresolved_ipv4_tcp_resolution(
            &state,
            &protected_cfg,
            Ipv4Addr::new(223, 5, 5, 5),
            53,
            true,
            TcpPidResolution::Ambiguous,
        ));

        // Direct-only or disabled engine does not drop ambiguous non-DNS TCP
        let mut direct_only_cfg = AppConfig::default();
        direct_only_cfg.engine_enabled = true;
        direct_only_cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "DirectOnly".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "direct.exe".into(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        });
        assert_eq!(
            classify_unresolved_ipv4_tcp_packet(
                &direct_only_cfg,
                &RuntimeDnsState::default(),
                dst_ip,
                443,
                true,
                TcpPidResolution::Ambiguous,
                ActiveRunProtection::default(),
            ),
            UnresolvedTcpAction::PassThrough
        );
        protected_cfg.engine_enabled = false;
        assert_eq!(
            classify_unresolved_ipv4_tcp_packet(
                &protected_cfg,
                &RuntimeDnsState::default(),
                dst_ip,
                443,
                true,
                TcpPidResolution::Ambiguous,
                ActiveRunProtection::default(),
            ),
            UnresolvedTcpAction::PassThrough
        );
    }

    #[test]
    fn traffic_rule_identity_groups_ephemeral_run_sessions_separately() {
        assert_eq!(
            traffic_rule_identity(SYSTEM_UPDATER_RULE_ID, "sys"),
            (
                TRAFFIC_SYSTEM_UPDATER_KEY.to_string(),
                TRAFFIC_SYSTEM_UPDATER_KEY.to_string(),
            )
        );
        let run_id = antlane_common::new_run_session_id();
        assert_eq!(
            traffic_rule_identity(run_id, "run: curl.exe"),
            (
                TRAFFIC_RUN_SESSION_KEY.to_string(),
                TRAFFIC_RUN_SESSION_KEY.to_string(),
            )
        );
        let normal_id = Uuid::new_v4();
        assert_eq!(
            traffic_rule_identity(normal_id, "MyApp"),
            (normal_id.to_string(), "MyApp".to_string())
        );
    }

    #[test]
    fn unknown_pid_ipv4_udp_respects_active_cli_run_session_protection_and_recovers_on_exit() {
        let tracker = ProcessTreeTracker::new();
        let mut cfg = AppConfig::default();
        cfg.engine_enabled = true;
        cfg.rules.clear();
        cfg.system_updater.enabled = false;

        let dns_with_bootstrap = RuntimeDnsState {
            scope: DnsProxyScope::ControlledApps,
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))],
            ..RuntimeDnsState::default()
        };
        let remote_ip = Ipv4Addr::new(1, 1, 1, 1);

        // Baseline: no persistent rules and no active run sessions => unknown PID UDP is allowed
        assert_eq!(
            tracker.active_run_protection(),
            ActiveRunProtection::default()
        );
        assert!(!should_drop_unknown_pid_ipv4_udp(
            &cfg,
            &dns_with_bootstrap,
            remote_ip,
            443,
            true,
            UdpPidResolution::NotFound,
            tracker.active_run_protection(),
        ));

        // 1. Register non-strict proxy CLI run session
        let proxy_sid = antlane_common::new_run_session_id();
        tracker.register_run_session(crate::process_tree::EphemeralRunSession {
            session_id: proxy_sid,
            root_pid: 900_001,
            root_creation_time: 100,
            root_exe_path: r"c:\windows\system32\curl.exe".into(),
            root_exe_name: "curl.exe".into(),
            rule: AppRule {
                id: proxy_sid,
                name: "run: curl.exe".into(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "curl.exe".into(),
                include_children: true,
                kill_switch: false,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: None,
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: Vec::new(),
                exit_guard: None,
                process_filter: None,
            },
            owner_client_pid: 900_000,
            owner_client_creation_time: 50,
            owner_sid: vec![1, 2],
            detached: false,
            shim_name: None,
            created_at: Instant::now(),
        });
        let prot = tracker.active_run_protection();
        assert!(prot.has_proxy && !prot.has_strict);
        assert!(should_drop_unknown_pid_ipv4_udp(
            &cfg,
            &dns_with_bootstrap,
            remote_ip,
            443,
            true,
            UdpPidResolution::Ambiguous,
            prot,
        ));
        assert!(should_drop_unknown_pid_ipv4_udp(
            &cfg,
            &dns_with_bootstrap,
            remote_ip,
            443,
            true,
            UdpPidResolution::UnverifiedWildcardV6,
            prot,
        ));
        assert!(should_drop_unknown_pid_ipv4_udp(
            &cfg,
            &dns_with_bootstrap,
            remote_ip,
            443,
            true,
            UdpPidResolution::TableQueryFailed,
            prot,
        ));
        assert!(should_drop_unknown_pid_ipv4_udp(
            &cfg,
            &dns_with_bootstrap,
            remote_ip,
            443,
            false,
            UdpPidResolution::NotFound,
            prot,
        ));
        assert!(!should_drop_unknown_pid_ipv4_udp(
            &cfg,
            &dns_with_bootstrap,
            remote_ip,
            443,
            true,
            UdpPidResolution::NotFound,
            prot,
        ));

        // 2. Register strict (--fail-closed) CLI run session
        let strict_sid = antlane_common::new_run_session_id();
        tracker.register_run_session(crate::process_tree::EphemeralRunSession {
            session_id: strict_sid,
            root_pid: 900_002,
            root_creation_time: 200,
            root_exe_path: r"c:\windows\system32\curl.exe".into(),
            root_exe_name: "curl.exe".into(),
            rule: AppRule {
                id: strict_sid,
                name: "run: curl.exe".into(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "curl.exe".into(),
                include_children: true,
                kill_switch: true,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: None,
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: Vec::new(),
                exit_guard: None,
                process_filter: None,
            },
            owner_client_pid: 900_000,
            owner_client_creation_time: 50,
            owner_sid: vec![1, 2],
            detached: false,
            shim_name: None,
            created_at: Instant::now(),
        });
        let strict_prot = tracker.active_run_protection();
        assert!(strict_prot.has_proxy && strict_prot.has_strict);
        for res in [
            UdpPidResolution::NotFound,
            UdpPidResolution::Ambiguous,
            UdpPidResolution::UnverifiedWildcardV6,
            UdpPidResolution::TableQueryFailed,
        ] {
            assert!(
                should_drop_unknown_pid_ipv4_udp(
                    &cfg,
                    &dns_with_bootstrap,
                    remote_ip,
                    443,
                    true,
                    res,
                    strict_prot,
                ),
                "expected unknown PID UDP drop for {res:?} under strict CLI session"
            );
            assert!(should_drop_unknown_pid_ipv4_udp(
                &cfg,
                &dns_with_bootstrap,
                remote_ip,
                443,
                false,
                res,
                strict_prot,
            ));
        }
        // Bootstrap DNS remains exempted even under strict CLI run session
        assert!(!should_drop_unknown_pid_ipv4_udp(
            &cfg,
            &dns_with_bootstrap,
            Ipv4Addr::new(223, 5, 5, 5),
            53,
            false,
            UdpPidResolution::NotFound,
            strict_prot,
        ));

        // 3. Reap/remove strict session -> returns to non-strict; remove proxy session -> returns to clear
        tracker.remove_run_session_internal(strict_sid);
        let after_strict = tracker.active_run_protection();
        assert!(after_strict.has_proxy && !after_strict.has_strict);
        assert!(!should_drop_unknown_pid_ipv4_udp(
            &cfg,
            &dns_with_bootstrap,
            remote_ip,
            443,
            true,
            UdpPidResolution::NotFound,
            after_strict,
        ));

        tracker.remove_run_session_internal(proxy_sid);
        let after_all = tracker.active_run_protection();
        assert!(!after_all.has_proxy && !after_all.has_strict);
        assert!(!should_drop_unknown_pid_ipv4_udp(
            &cfg,
            &dns_with_bootstrap,
            remote_ip,
            443,
            false,
            UdpPidResolution::TableQueryFailed,
            after_all,
        ));
    }

    #[test]
    fn strict_cli_run_session_blocks_ipv6_even_when_global_ipv6_block_disabled() {
        let mut cfg = AppConfig::default();
        cfg.engine_enabled = true;
        cfg.block_ipv6_on_proxy = false;

        let strict_run_id = antlane_common::new_run_session_id();
        let strict_rule = AppRule {
            id: strict_run_id,
            name: "run: curl.exe".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "curl.exe".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: true,
            bypass_lan_direct: true,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        };
        assert!(should_force_block_ipv6_for_proxy_rule(&cfg, &strict_rule));
        assert_eq!(
            decide_ipv6_proxy_rule_action(
                &cfg,
                &strict_rule,
                true,
                None,
                Some(DirectBypassMatch::Tailscale),
            ),
            Ipv6ProxyRuleAction::DropIpv6Block(
                "IPv6 blocked to enforce strict CLI session IPv4 proxy fallback"
            )
        );
        assert_eq!(
            decide_ipv6_proxy_rule_action(&cfg, &strict_rule, false, None, None),
            Ipv6ProxyRuleAction::DropKillSwitch(
                "Upstream proxy unhealthy with Kill Switch enabled".into()
            )
        );

        let non_strict_rule = AppRule {
            kill_switch: false,
            ..strict_rule.clone()
        };
        assert!(!should_force_block_ipv6_for_proxy_rule(&cfg, &non_strict_rule));
        assert_eq!(
            decide_ipv6_proxy_rule_action(&cfg, &non_strict_rule, true, None, None),
            Ipv6ProxyRuleAction::Allow
        );
        assert_eq!(
            decide_ipv6_proxy_rule_action(
                &cfg,
                &non_strict_rule,
                true,
                None,
                Some(DirectBypassMatch::LanAllowlist),
            ),
            Ipv6ProxyRuleAction::DirectBypass(DirectBypassMatch::LanAllowlist)
        );
    }

    #[test]
    fn unknown_pid_ipv4_tcp_respects_active_cli_run_session_protection_and_recovers_on_exit() {
        let tracker = ProcessTreeTracker::new();
        let mut cfg = AppConfig::default();
        cfg.engine_enabled = true;
        cfg.rules.clear();
        cfg.system_updater.enabled = false;

        let dns_with_bootstrap = RuntimeDnsState {
            scope: DnsProxyScope::ControlledApps,
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))],
            ..RuntimeDnsState::default()
        };
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);

        assert_eq!(
            classify_unresolved_ipv4_tcp_packet(
                &cfg,
                &dns_with_bootstrap,
                remote_ip,
                443,
                true,
                TcpPidResolution::Ambiguous,
                tracker.active_run_protection(),
            ),
            UnresolvedTcpAction::PassThrough
        );

        // 1. Non-strict proxy CLI session drops Ambiguous & TableQueryFailed, allows NotFound
        let proxy_sid = antlane_common::new_run_session_id();
        tracker.register_run_session(crate::process_tree::EphemeralRunSession {
            session_id: proxy_sid,
            root_pid: 901_001,
            root_creation_time: 100,
            root_exe_path: r"c:\windows\system32\curl.exe".into(),
            root_exe_name: "curl.exe".into(),
            rule: AppRule {
                id: proxy_sid,
                name: "run: curl.exe".into(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "curl.exe".into(),
                include_children: true,
                kill_switch: false,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: None,
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: Vec::new(),
                exit_guard: None,
                process_filter: None,
            },
            owner_client_pid: 901_000,
            owner_client_creation_time: 50,
            owner_sid: vec![1, 2],
            detached: false,
            shim_name: None,
            created_at: Instant::now(),
        });
        let prot = tracker.active_run_protection();
        assert_eq!(
            classify_unresolved_ipv4_tcp_packet(
                &cfg,
                &dns_with_bootstrap,
                remote_ip,
                443,
                true,
                TcpPidResolution::Ambiguous,
                prot,
            ),
            UnresolvedTcpAction::DropProtectedAmbiguous
        );
        assert_eq!(
            classify_unresolved_ipv4_tcp_packet(
                &cfg,
                &dns_with_bootstrap,
                remote_ip,
                443,
                true,
                TcpPidResolution::TableQueryFailed,
                prot,
            ),
            UnresolvedTcpAction::DropProtectedTableQueryFailed
        );
        assert_eq!(
            classify_unresolved_ipv4_tcp_packet(
                &cfg,
                &dns_with_bootstrap,
                remote_ip,
                443,
                true,
                TcpPidResolution::NotFound,
                prot,
            ),
            UnresolvedTcpAction::PassThrough
        );

        // 2. Strict CLI session drops NotFound on SYN, allows NotFound on non-SYN, exempts bootstrap DNS
        let strict_sid = antlane_common::new_run_session_id();
        tracker.register_run_session(crate::process_tree::EphemeralRunSession {
            session_id: strict_sid,
            root_pid: 901_002,
            root_creation_time: 200,
            root_exe_path: r"c:\windows\system32\curl.exe".into(),
            root_exe_name: "curl.exe".into(),
            rule: AppRule {
                id: strict_sid,
                name: "run: curl.exe".into(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "curl.exe".into(),
                include_children: true,
                kill_switch: true,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: None,
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: Vec::new(),
                exit_guard: None,
                process_filter: None,
            },
            owner_client_pid: 901_000,
            owner_client_creation_time: 50,
            owner_sid: vec![1, 2],
            detached: false,
            shim_name: None,
            created_at: Instant::now(),
        });
        let strict_prot = tracker.active_run_protection();
        assert_eq!(
            classify_unresolved_ipv4_tcp_packet(
                &cfg,
                &dns_with_bootstrap,
                remote_ip,
                443,
                true,
                TcpPidResolution::NotFound,
                strict_prot,
            ),
            UnresolvedTcpAction::DropStrictNotFound
        );
        assert_eq!(
            classify_unresolved_ipv4_tcp_packet(
                &cfg,
                &dns_with_bootstrap,
                remote_ip,
                443,
                false,
                TcpPidResolution::NotFound,
                strict_prot,
            ),
            UnresolvedTcpAction::PassThrough
        );
        assert_eq!(
            classify_unresolved_ipv4_tcp_packet(
                &cfg,
                &dns_with_bootstrap,
                Ipv4Addr::new(223, 5, 5, 5),
                53,
                true,
                TcpPidResolution::NotFound,
                strict_prot,
            ),
            UnresolvedTcpAction::PassThrough
        );

        tracker.remove_run_session_internal(strict_sid);
        tracker.remove_run_session_internal(proxy_sid);
        assert_eq!(
            classify_unresolved_ipv4_tcp_packet(
                &cfg,
                &dns_with_bootstrap,
                remote_ip,
                443,
                true,
                TcpPidResolution::Ambiguous,
                tracker.active_run_protection(),
            ),
            UnresolvedTcpAction::PassThrough
        );
    }

    #[test]
    fn unknown_pid_ipv6_tcp_and_udp_respect_strict_cli_and_table_resolution() {
        let mut cfg = AppConfig::default();
        cfg.engine_enabled = true;
        cfg.block_ipv6_on_proxy = false;
        cfg.rules.clear();
        cfg.system_updater.enabled = false;

        let dns_state = RuntimeDnsState {
            scope: DnsProxyScope::ControlledApps,
            bootstrap_ips: vec![IpAddr::V6("2400:3200::1".parse().unwrap())],
            ..RuntimeDnsState::default()
        };
        let remote_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let local_v6: Ipv6Addr = "2001:db8::10".parse().unwrap();

        // Baseline: no rules, no CLI sessions -> PassThrough
        assert_eq!(
            classify_unresolved_ipv6_packet(
                &cfg,
                &dns_state,
                6,
                remote_v6,
                443,
                true,
                true,
                Ipv6PidResolution::Ambiguous,
                ActiveRunProtection::default(),
            ),
            UnresolvedIpv6Action::PassThrough
        );

        // Strict CLI session active even with block_ipv6_on_proxy = false:
        let strict_prot = ActiveRunProtection {
            has_proxy: true,
            has_strict: true,
        };
        assert_eq!(
            classify_unresolved_ipv6_packet(
                &cfg,
                &dns_state,
                6,
                remote_v6,
                443,
                true,
                true,
                Ipv6PidResolution::Ambiguous,
                strict_prot,
            ),
            UnresolvedIpv6Action::DropProtectedAmbiguous
        );
        assert_eq!(
            classify_unresolved_ipv6_packet(
                &cfg,
                &dns_state,
                6,
                remote_v6,
                443,
                true,
                true,
                Ipv6PidResolution::TableQueryFailed,
                strict_prot,
            ),
            UnresolvedIpv6Action::DropProtectedTableQueryFailed
        );
        assert_eq!(
            classify_unresolved_ipv6_packet(
                &cfg,
                &dns_state,
                6,
                remote_v6,
                443,
                true,
                true,
                Ipv6PidResolution::NotFound,
                strict_prot,
            ),
            UnresolvedIpv6Action::DropStrictNotFound
        );
        assert_eq!(
            classify_unresolved_ipv6_packet(
                &cfg,
                &dns_state,
                6,
                remote_v6,
                443,
                false,
                true,
                Ipv6PidResolution::NotFound,
                strict_prot,
            ),
            UnresolvedIpv6Action::PassThrough
        );
        // IPv6 UDP NotFound drops under strict CLI session even when flow_layer_active = true
        assert_eq!(
            classify_unresolved_ipv6_packet(
                &cfg,
                &dns_state,
                17,
                remote_v6,
                443,
                false,
                true,
                Ipv6PidResolution::NotFound,
                strict_prot,
            ),
            UnresolvedIpv6Action::DropStrictNotFound
        );
        // Bootstrap IPv6 DNS remains exempted
        assert_eq!(
            classify_unresolved_ipv6_packet(
                &cfg,
                &dns_state,
                17,
                "2400:3200::1".parse().unwrap(),
                53,
                false,
                false,
                Ipv6PidResolution::NotFound,
                strict_prot,
            ),
            UnresolvedIpv6Action::PassThrough
        );

        // Verify match_tcp_v6_rows and match_udp_v6_rows ambiguity + exact preference
        assert_eq!(
            match_tcp_v6_rows(
                local_v6,
                50000,
                remote_v6,
                443,
                vec![
                    (Ipv6Addr::UNSPECIFIED, 50000, remote_v6, 443, 100),
                    (local_v6, 50000, remote_v6, 443, 200),
                ],
            ),
            Ipv6PidResolution::Resolved(200)
        );
        assert_eq!(
            match_tcp_v6_rows(
                local_v6,
                50000,
                remote_v6,
                443,
                vec![
                    (local_v6, 50000, remote_v6, 443, 200),
                    (local_v6, 50000, remote_v6, 443, 300),
                ],
            ),
            Ipv6PidResolution::Ambiguous
        );
        assert_eq!(
            match_tcp_v6_rows(
                local_v6,
                50000,
                remote_v6,
                443,
                vec![(Ipv6Addr::UNSPECIFIED, 50000, remote_v6, 443, 100)],
            ),
            Ipv6PidResolution::Resolved(100)
        );
        assert_eq!(
            match_tcp_v6_rows(
                local_v6,
                50000,
                remote_v6,
                443,
                vec![
                    (Ipv6Addr::UNSPECIFIED, 50000, remote_v6, 443, 100),
                    (Ipv6Addr::UNSPECIFIED, 50000, remote_v6, 443, 101),
                ],
            ),
            Ipv6PidResolution::Ambiguous
        );
        // Partial address/port mismatches MUST NOT guess a PID (must return NotFound for fail-closed handling)
        let other_remote_v6: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
        let other_local_v6: Ipv6Addr = "2001:db8::99".parse().unwrap();
        assert_eq!(
            match_tcp_v6_rows(
                local_v6,
                50000,
                remote_v6,
                443,
                vec![
                    (local_v6, 50000, other_remote_v6, 443, 200),
                    (Ipv6Addr::UNSPECIFIED, 50000, other_remote_v6, 443, 201),
                    (other_local_v6, 50000, remote_v6, 443, 202),
                ],
            ),
            Ipv6PidResolution::NotFound
        );
        assert_eq!(
            match_udp_v6_rows(
                local_v6,
                5353,
                vec![
                    (local_v6, 5353, 101),
                    (Ipv6Addr::UNSPECIFIED, 5353, 202),
                ],
            ),
            Ipv6PidResolution::Ambiguous
        );
        assert_eq!(
            match_udp_v6_rows(
                local_v6,
                5353,
                vec![(Ipv6Addr::UNSPECIFIED, 5353, 202)],
            ),
            Ipv6PidResolution::Resolved(202)
        );
        assert_eq!(
            lookup_tcp_pid_v6_with(local_v6, 50000, remote_v6, 443, |_, _| 5),
            Ipv6PidResolution::TableQueryFailed
        );
        assert_eq!(
            lookup_udp_pid_v6_with(local_v6, 5353, |_, _| ERROR_NO_DATA),
            Ipv6PidResolution::NotFound
        );
    }

    fn seed_test_process(
        state: &SharedInterceptorState,
        pid: u32,
        exe_path: &str,
        exe_name: &str,
    ) {
        state.process_tree.seed_process_for_test(crate::process_tree::ProcessRecord {
            pid,
            creation_time: 1000 + pid as u64,
            parent_pid: 4,
            exe_path: exe_path.to_string(),
            exe_name: exe_name.to_string(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            strict_conflict_blocked: false,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        });
    }

    fn make_default_policy_test_state(
        emitted: Arc<std::sync::Mutex<Vec<ConnectionEvent>>>,
    ) -> Arc<SharedInterceptorState> {
        struct CaptureSink(Arc<std::sync::Mutex<Vec<ConnectionEvent>>>);
        impl EventSink for CaptureSink {
            fn emit(&self, event: ConnectionEvent) {
                self.0.lock().unwrap().push(event);
            }
        }
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        Arc::new(SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(true),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(CaptureSink(emitted)),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(None),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
        })
    }

    #[test]
    fn default_policy_three_tier_proxy_resolution_and_traffic_identity() {
        assert_eq!(
            traffic_rule_identity(DEFAULT_POLICY_RULE_ID, DEFAULT_POLICY_RULE_NAME),
            (
                TRAFFIC_DEFAULT_POLICY_KEY.to_string(),
                TRAFFIC_DEFAULT_POLICY_KEY.to_string(),
            )
        );

        let emitted = Arc::new(std::sync::Mutex::new(Vec::new()));
        let state = make_default_policy_test_state(emitted);

        // Tier 1: core down / unhealthy -> FailOpenDirect
        assert!(matches!(
            state.resolve_proxy_for_default_policy(Some("HK-01"), false),
            DefaultProxyResolution::FailOpenDirect { .. }
        ));

        // Healthy core without default listener -> still FailOpenDirect
        state.health.write().unwrap().insert(
            BUILTIN_MIHOMO_PROXY_ID,
            ProxyHealthStatus {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                healthy: true,
                latency_ms: Some(12),
                last_error: None,
                last_checked_ms: 1,
            },
        );
        assert!(matches!(
            state.resolve_proxy_for_default_policy(None, false),
            DefaultProxyResolution::FailOpenDirect { .. }
        ));

        // Base default listener ready + target ports populated
        *state.mihomo_proxy.write().unwrap() = Some(ProxyServerConfig {
            id: BUILTIN_MIHOMO_PROXY_ID,
            name: "Mihomo".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 17890,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        });
        *state.mihomo_quic_rules_port.write().unwrap() = Some(17895);
        state
            .mihomo_target_ports
            .write()
            .unwrap()
            .insert("HK-01".to_string(), 17891);

        // Tier 2: explicit mihomo_target missing/stale while core healthy -> fallback to default listener + warning
        match state.resolve_proxy_for_default_policy(Some("DeletedNode"), false) {
            DefaultProxyResolution::Ready {
                proxy,
                target_fallback_warning,
            } => {
                assert_eq!(proxy.port, 17890);
                assert!(target_fallback_warning.is_some());
            }
            other => panic!("expected Tier 2 Ready fallback, got {other:?}"),
        }

        // Valid target -> target port, no warning
        match state.resolve_proxy_for_default_policy(Some("HK-01"), false) {
            DefaultProxyResolution::Ready {
                proxy,
                target_fallback_warning,
            } => {
                assert_eq!(proxy.port, 17891);
                assert!(target_fallback_warning.is_none());
            }
            other => panic!("expected Ready target port, got {other:?}"),
        }

        // Default auto-routing with allow_quic = true uses QUIC rules listener when ready
        match state.resolve_proxy_for_default_policy(None, true) {
            DefaultProxyResolution::Ready {
                proxy,
                target_fallback_warning,
            } => {
                assert_eq!(proxy.port, 17895);
                assert!(target_fallback_warning.is_none());
            }
            other => panic!("expected QUIC auto-routing port, got {other:?}"),
        }
    }

    #[test]
    fn default_policy_four_level_priority_and_matrix_cases() {
        let emitted = Arc::new(std::sync::Mutex::new(Vec::new()));
        let state = make_default_policy_test_state(Arc::clone(&emitted));

        let sys_pid = 910_001;
        let user_pid = 910_002;
        let curl_pid = 910_003;
        seed_test_process(
            &state,
            sys_pid,
            r"C:\Windows\System32\svchost.exe",
            "svchost.exe",
        );
        seed_test_process(
            &state,
            user_pid,
            r"C:\Program Files\WindowsApps\Claude_1.1.799.0_x64__pzs8sxrjxfjjc\app\Claude.exe",
            "claude.exe",
        );
        seed_test_process(
            &state,
            curl_pid,
            r"C:\Windows\System32\curl.exe",
            "curl.exe",
        );

        let public_v4 = Ipv4Addr::new(93, 184, 216, 34);
        let lan_v4 = Ipv4Addr::new(192, 168, 1, 1);
        let tailscale_v4 = Ipv4Addr::new(100, 64, 0, 1);
        let fake_v4 = Ipv4Addr::new(198, 18, 0, 42);
        let public_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let ula_v6: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();

        // 1. Default Block: system process exempt; non-system blocked; LAN/Tailscale exempt on 443 but NOT on 53/853
        let mut cfg = AppConfig::default();
        cfg.engine_enabled = true;
        cfg.default_app_policy = DefaultAppPolicy::Block;
        assert!(matches!(
            evaluate_unmatched_ipv4_tcp_decision(&state, &cfg, sys_pid, public_v4, 443, true),
            UnmatchedTcpDecision::BypassAllow
        ));
        assert!(matches!(
            evaluate_unmatched_ipv4_tcp_decision(&state, &cfg, user_pid, public_v4, 443, true),
            UnmatchedTcpDecision::DefaultBlock
        ));
        assert!(matches!(
            evaluate_unmatched_ipv4_tcp_decision(&state, &cfg, user_pid, fake_v4, 443, true),
            UnmatchedTcpDecision::DefaultBlock
        ));
        assert!(matches!(
            evaluate_unmatched_ipv4_tcp_decision(&state, &cfg, user_pid, lan_v4, 443, true),
            UnmatchedTcpDecision::BypassAllow
        ));
        assert!(matches!(
            evaluate_unmatched_ipv4_tcp_decision(&state, &cfg, user_pid, tailscale_v4, 443, true),
            UnmatchedTcpDecision::BypassAllow
        ));
        // DNS ports 53/853 MUST NOT bypass via LAN exemption under Default Block
        assert!(matches!(
            evaluate_unmatched_ipv4_tcp_decision(&state, &cfg, user_pid, lan_v4, 53, true),
            UnmatchedTcpDecision::DefaultBlock
        ));
        assert!(matches!(
            evaluate_unmatched_ipv4_tcp_decision(&state, &cfg, user_pid, lan_v4, 853, true),
            UnmatchedTcpDecision::DefaultBlock
        ));

        // Default Block + SystemTransparent DNS: non-system process must NOT be forwarded via DNS_PROXY
        let dns_sys_trans = RuntimeDnsState {
            scope: DnsProxyScope::SystemTransparent,
            enhanced_mode: DnsEnhancedMode::FakeIp,
            block_dot_853: true,
            fail_closed: false,
            dns_port: Some(15353),
            mihomo_healthy: true,
            bootstrap_ips: Vec::new(),
        };
        let user_block_dns = evaluate_effective_dns_policy(&state, &cfg, user_pid, None);
        assert_eq!(user_block_dns.action, Some(RuleAction::Block));
        assert!(user_block_dns.is_default_policy);
        assert_eq!(
            decide_ipv4_dns_53(&dns_sys_trans, user_block_dns.action.as_ref(), false, false),
            DnsPort53Decision::PassThrough
        );
        assert_eq!(
            should_block_dot_853(&dns_sys_trans, user_block_dns.action.as_ref(), false, false),
            None
        );
        assert_eq!(
            should_block_ipv6_dns_53_decision(
                &dns_sys_trans,
                user_block_dns.action.as_ref(),
                false,
                false
            ),
            None
        );
        // Meanwhile, system process under Default Block + SystemTransparent retains normal system DNS handling
        let sys_dns = evaluate_effective_dns_policy(&state, &cfg, sys_pid, None);
        assert_eq!(sys_dns.action, None);
        assert_eq!(
            decide_ipv4_dns_53(&dns_sys_trans, sys_dns.action.as_ref(), false, false),
            DnsPort53Decision::Proxy(15353)
        );

        // 2. Default Proxy + DnsProxyScope::ControlledApps: non-system process enters DNS proxy & DoT/IPv6 DNS blocking
        cfg.default_app_policy = DefaultAppPolicy::Proxy {
            mihomo_target: None,
            allow_quic: false,
        };
        let dns_controlled = RuntimeDnsState {
            scope: DnsProxyScope::ControlledApps,
            enhanced_mode: DnsEnhancedMode::RedirHost,
            block_dot_853: true,
            fail_closed: false,
            dns_port: Some(15353),
            mihomo_healthy: true,
            bootstrap_ips: Vec::new(),
        };
        let user_proxy_dns = evaluate_effective_dns_policy(&state, &cfg, user_pid, None);
        assert!(matches!(
            user_proxy_dns.action,
            Some(RuleAction::Proxy { proxy_id }) if proxy_id == BUILTIN_MIHOMO_PROXY_ID
        ));
        assert_eq!(
            decide_ipv4_dns_53(&dns_controlled, user_proxy_dns.action.as_ref(), false, false),
            DnsPort53Decision::Proxy(15353)
        );
        assert_eq!(
            should_block_dot_853(&dns_controlled, user_proxy_dns.action.as_ref(), false, false),
            Some("DOT_BLOCK")
        );
        assert_eq!(
            should_block_ipv6_dns_53_decision(
                &dns_controlled,
                user_proxy_dns.action.as_ref(),
                false,
                false
            ),
            Some("IPV6_BLOCK")
        );
        // Core down under Default Proxy -> DNS fails open (non-strict)
        let mut dns_controlled_down = dns_controlled.clone();
        dns_controlled_down.mihomo_healthy = false;
        assert_eq!(
            decide_ipv4_dns_53(
                &dns_controlled_down,
                user_proxy_dns.action.as_ref(),
                false,
                false
            ),
            DnsPort53Decision::PassThrough
        );
        assert_eq!(
            should_block_dot_853(
                &dns_controlled_down,
                user_proxy_dns.action.as_ref(),
                false,
                false
            ),
            None
        );

        // 3. Default Proxy + IPv6 (block_ipv6_on_proxy == false vs true, healthy vs unhealthy)
        cfg.block_ipv6_on_proxy = false;
        assert_eq!(
            evaluate_unmatched_ipv6_decision(&state, &cfg, user_pid, public_v6, 443),
            UnmatchedIpv6Decision::AllowDirect
        );
        cfg.block_ipv6_on_proxy = true;
        // Core unhealthy -> Fail-Open IPv6 direct
        assert_eq!(
            evaluate_unmatched_ipv6_decision(&state, &cfg, user_pid, public_v6, 443),
            UnmatchedIpv6Decision::AllowDirect
        );
        // Core healthy -> IPV6_BLOCK for global IPv6, AllowDirect for ULA/non-global IPv6 (non-DNS)
        state.health.write().unwrap().insert(
            BUILTIN_MIHOMO_PROXY_ID,
            ProxyHealthStatus {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                healthy: true,
                latency_ms: Some(10),
                last_error: None,
                last_checked_ms: 1,
            },
        );
        assert_eq!(
            evaluate_unmatched_ipv6_decision(&state, &cfg, user_pid, public_v6, 443),
            UnmatchedIpv6Decision::ProxyIpv6Block
        );
        assert_eq!(
            evaluate_unmatched_ipv6_decision(&state, &cfg, user_pid, ula_v6, 443),
            UnmatchedIpv6Decision::AllowDirect
        );
        assert_eq!(
            evaluate_unmatched_ipv6_decision(&state, &cfg, sys_pid, public_v6, 443),
            UnmatchedIpv6Decision::AllowDirect
        );
        // Default Block always blocks IPv6 for non-system even if block_ipv6_on_proxy == false
        cfg.default_app_policy = DefaultAppPolicy::Block;
        cfg.block_ipv6_on_proxy = false;
        assert_eq!(
            evaluate_unmatched_ipv6_decision(&state, &cfg, user_pid, public_v6, 443),
            UnmatchedIpv6Decision::DefaultBlock
        );

        // 4. Default Block + unknown PID: Ambiguous/TableQueryFailed drop; NotFound passes through with rate-limited log
        cfg.rules.clear();
        assert_eq!(
            handle_unresolved_ipv4_tcp_resolution_action(
                &state,
                &cfg,
                public_v4,
                443,
                true,
                TcpPidResolution::Ambiguous
            ),
            UnresolvedTcpAction::DropProtectedAmbiguous
        );
        assert_eq!(
            handle_unresolved_ipv4_tcp_resolution_action(
                &state,
                &cfg,
                public_v4,
                443,
                true,
                TcpPidResolution::TableQueryFailed
            ),
            UnresolvedTcpAction::DropProtectedTableQueryFailed
        );
        assert_eq!(
            handle_unresolved_ipv4_tcp_resolution_action(
                &state,
                &cfg,
                public_v4,
                443,
                true,
                TcpPidResolution::NotFound
            ),
            UnresolvedTcpAction::PassThrough
        );
        assert!(!should_drop_unknown_pid_ipv4_udp(
            &cfg,
            &RuntimeDnsState::default(),
            public_v4,
            443,
            false,
            UdpPidResolution::NotFound,
            ActiveRunProtection::default(),
        ));
        assert!(should_drop_unknown_pid_ipv4_udp(
            &cfg,
            &RuntimeDnsState::default(),
            public_v4,
            443,
            true,
            UdpPidResolution::Ambiguous,
            ActiveRunProtection::default(),
        ));
        assert_eq!(
            classify_unresolved_ipv6_packet(
                &cfg,
                &RuntimeDnsState::default(),
                6,
                public_v6,
                443,
                true,
                false,
                Ipv6PidResolution::NotFound,
                ActiveRunProtection::default(),
            ),
            UnresolvedIpv6Action::PassThrough
        );

        // 5. antlane run session (Level 1) overrides Default Block (even on system curl.exe)
        let run_sid = antlane_common::new_run_session_id();
        state
            .process_tree
            .register_run_session(crate::process_tree::EphemeralRunSession {
                session_id: run_sid,
                root_pid: curl_pid,
                root_creation_time: 1000 + curl_pid as u64,
                root_exe_path: r"C:\Windows\System32\curl.exe".into(),
                root_exe_name: "curl.exe".into(),
                rule: AppRule {
                    id: run_sid,
                    name: "run: curl.exe".into(),
                    enabled: true,
                    match_mode: MatchMode::ExecutablePath,
                    pattern: r"C:\Windows\System32\curl.exe".into(),
                    include_children: true,
                    kill_switch: false,
                    action: RuleAction::Proxy {
                        proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                    },
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                    split_lanes: Vec::new(),
                    exit_guard: None,
                    process_filter: None,
                },
                owner_client_pid: 1234,
                owner_client_creation_time: 100,
                owner_sid: vec![1, 2, 3],
                detached: false,
                shim_name: None,
                created_at: Instant::now(),
            });
        let curl_live = crate::process_tree::ProcessRecord {
            pid: curl_pid,
            creation_time: 1000 + curl_pid as u64,
            parent_pid: 4,
            exe_path: r"c:\windows\system32\curl.exe".into(),
            exe_name: "curl.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            strict_conflict_blocked: false,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        };
        let resolved_run = state
            .process_tree
            .resolve_record(curl_live)
            .expect("antlane run session must resolve over system path & default Block");
        assert_eq!(resolved_run.rule.id, run_sid);

        // 6. Rate-limiting per PID for default policy events resets on clear_caches()
        emitted.lock().unwrap().clear();
        state.emit_default_policy_event_rate_limited(
            user_pid,
            "claude.exe".into(),
            r"C:\Program Files\WindowsApps\Claude.exe".into(),
            "TCP",
            public_v4.to_string(),
            443,
            "DEFAULT_BLOCK",
            Some(DEFAULT_POLICY_RULE_NAME.into()),
            None,
        );
        state.emit_default_policy_event_rate_limited(
            user_pid,
            "claude.exe".into(),
            r"C:\Program Files\WindowsApps\Claude.exe".into(),
            "TCP",
            public_v4.to_string(),
            8443,
            "DEFAULT_BLOCK",
            Some(DEFAULT_POLICY_RULE_NAME.into()),
            None,
        );
        assert_eq!(emitted.lock().unwrap().len(), 1);
        state.clear_caches();
        state.emit_default_policy_event_rate_limited(
            user_pid,
            "claude.exe".into(),
            r"C:\Program Files\WindowsApps\Claude.exe".into(),
            "TCP",
            public_v4.to_string(),
            8443,
            "DEFAULT_BLOCK",
            Some(DEFAULT_POLICY_RULE_NAME.into()),
            None,
        );
        assert_eq!(emitted.lock().unwrap().len(), 2);

        // 7. is_tcp_flow_still_authorized tracks DefaultAppPolicy::Proxy lifecycle
        *state.mihomo_proxy.write().unwrap() = Some(ProxyServerConfig {
            id: BUILTIN_MIHOMO_PROXY_ID,
            name: "Mihomo".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 17890,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        });
        {
            let mut c = state.config.write().unwrap();
            c.engine_enabled = true;
            c.default_app_policy = DefaultAppPolicy::Proxy {
                mihomo_target: None,
                allow_quic: false,
            };
        }
        let default_flow = NatFlowEntry {
            flow_id: 42,
            orig_dst_port: 443,
            if_idx: 1,
            sub_if_idx: 0,
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            rule_id: DEFAULT_POLICY_RULE_ID,
            rule_name: DEFAULT_POLICY_RULE_NAME.into(),
            mihomo_target: None,
            upstream_fingerprint: None,
            rule_match_mode: MatchMode::ProcessName,
            rule_pattern: String::new(),
            pid: user_pid,
            process_name: "claude.exe".into(),
            process_path: r"C:\Program Files\WindowsApps\Claude.exe".into(),
            root_process_name: None,
            direct_dns_port: None,
            is_fake_ip_fallback: false,
            preset_id: None,
            process_creation_time: 0,
            kill_switch: false,
            ks_strict_epoch: 0,
            created_at: Instant::now(),
            lifecycle: Arc::new(FlowLifecycleState::new()),
        };
        assert!(is_tcp_flow_still_authorized(&state, &default_flow, public_v4));
        // LAN destination is not authorized on default proxy relay
        assert!(!is_tcp_flow_still_authorized(&state, &default_flow, lan_v4));
        // Switching to Direct or Block revokes the flow immediately
        state.config.write().unwrap().default_app_policy = DefaultAppPolicy::Block;
        assert!(!is_tcp_flow_still_authorized(&state, &default_flow, public_v4));
    }

    #[test]
    fn should_drop_impostor_packet_checks_ttl_and_hop_limit() {
        let mut v4 = vec![0u8; 40];
        v4[0] = 0x45;
        v4[8] = 64;

        let mut non_impostor = WinDivertAddress::default();
        non_impostor.set_impostor(false);
        assert!(!should_drop_impostor_packet(&v4, &non_impostor));

        v4[8] = 0;
        assert!(!should_drop_impostor_packet(&v4, &non_impostor));

        let mut impostor = WinDivertAddress::default();
        impostor.set_impostor(true);
        v4[8] = 64;
        assert!(!should_drop_impostor_packet(&v4, &impostor));
        v4[8] = 1;
        assert!(should_drop_impostor_packet(&v4, &impostor));
        v4[8] = 0;
        assert!(should_drop_impostor_packet(&v4, &impostor));

        let mut v6 = vec![0u8; 60];
        v6[0] = 0x60;
        v6[7] = 64;
        assert!(!should_drop_impostor_packet(&v6, &impostor));
        v6[7] = 1;
        assert!(should_drop_impostor_packet(&v6, &impostor));
        v6[7] = 0;
        assert!(should_drop_impostor_packet(&v6, &impostor));

        assert!(should_drop_impostor_packet(&[0x45; 10], &impostor));
    }

    #[test]
    fn resolve_ipv4_tcp_pid_fast_paths_exact_dual_stack_cache_without_kernel_table_calls() {
        let state = make_forward_test_state();
        let src_ip = Ipv4Addr::new(192, 168, 1, 50);
        let dst_ip = Ipv4Addr::new(104, 18, 1, 1);

        state.record_socket_pid(
            true,
            6,
            61234,
            SocketPidEntry {
                pid: 4242,
                v4_eligibility: DualStackV4Eligibility::MappedV4 {
                    local_v4: Some(src_ip),
                    remote_v4: Some(dst_ip),
                    remote_port: 443,
                },
            },
        );

        let v4_calls = std::sync::atomic::AtomicUsize::new(0);
        let ds_calls = std::sync::atomic::AtomicUsize::new(0);
        // Non-SYN established packet fast-paths exact dual-stack cache without kernel table calls.
        let res = state.resolve_ipv4_tcp_pid_with_syn(
            src_ip,
            61234,
            dst_ip,
            443,
            false,
            |_, _, _, _| {
                v4_calls.fetch_add(1, Ordering::Relaxed);
                TcpV4TableMatch::NotFound
            },
            |_, _, _, _| {
                ds_calls.fetch_add(1, Ordering::Relaxed);
                DualStackTcpTableMatch::NotFound
            },
        );
        assert_eq!(res, TcpPidResolution::Resolved(4242));
        assert_eq!(v4_calls.load(Ordering::Relaxed), 0);
        assert_eq!(ds_calls.load(Ordering::Relaxed), 0);

        // Fresh SYN must still consult live kernel IPv4 table so stale dual-stack cache cannot hijack a reused tuple.
        let syn_res = state.resolve_ipv4_tcp_pid_with_syn(
            src_ip,
            61234,
            dst_ip,
            443,
            true,
            |_, _, _, _| {
                v4_calls.fetch_add(1, Ordering::Relaxed);
                TcpV4TableMatch::Exact(9999)
            },
            |_, _, _, _| {
                ds_calls.fetch_add(1, Ordering::Relaxed);
                DualStackTcpTableMatch::NotFound
            },
        );
        assert_eq!(syn_res, TcpPidResolution::Resolved(9999));
        assert_eq!(v4_calls.load(Ordering::Relaxed), 1);
        assert_eq!(ds_calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn socket_accept_event_records_relay_socket_pid() {
        let state = make_forward_test_state();
        let client_ip = Ipv4Addr::new(192, 168, 1, 50);
        let orig_dst = Ipv4Addr::new(104, 18, 1, 1);

        let mut addr = WinDivertAddress::default();
        addr.bitfield = ((WINDIVERT_EVENT_SOCKET_ACCEPT as u32) << 8)
            | (WINDIVERT_LAYER_SOCKET as u32);
        addr.data.socket = crate::windivert_ffi::WinDivertDataSocket {
            endpoint_id: 1,
            parent_endpoint_id: 0,
            process_id: 9001,
            local_addr: [u32::from(client_ip), 0, 0, 0],
            remote_addr: [u32::from(orig_dst), 0, 0, 0],
            local_port: DEFAULT_RELAY_PORT,
            remote_port: 55123,
            protocol: 6,
        };

        handle_socket_event(&state, &addr);

        let v4_calls = std::sync::atomic::AtomicUsize::new(0);
        let ds_calls = std::sync::atomic::AtomicUsize::new(0);
        let res = state.resolve_ipv4_tcp_pid_with(
            client_ip,
            DEFAULT_RELAY_PORT,
            orig_dst,
            55123,
            |_, _, _, _| {
                v4_calls.fetch_add(1, Ordering::Relaxed);
                TcpV4TableMatch::NotFound
            },
            |_, _, _, _| {
                ds_calls.fetch_add(1, Ordering::Relaxed);
                DualStackTcpTableMatch::NotFound
            },
        );
        assert_eq!(res, TcpPidResolution::Resolved(9001));
        assert_eq!(v4_calls.load(Ordering::Relaxed), 0);
        assert_eq!(ds_calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn get_or_resolve_ipv4_udp_pid_memoizes_single_lookup() {
        let mut cached = None;
        let mut calls = 0usize;
        let first = get_or_resolve_ipv4_udp_pid(&mut cached, || {
            calls += 1;
            UdpPidResolution::NotFound
        });
        let second = get_or_resolve_ipv4_udp_pid(&mut cached, || {
            calls += 1;
            UdpPidResolution::Resolved(999)
        });
        assert_eq!(first, UdpPidResolution::NotFound);
        assert_eq!(second, UdpPidResolution::NotFound);
        assert_eq!(calls, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn nat_flow_cleanup_guard_drop_delays_removal_and_respects_flow_id() {
        let nat = Arc::new(NatTable::new());
        let key = NatKey {
            client_ip: Ipv4Addr::new(192, 168, 1, 50),
            client_port: 55100,
            orig_dst_ip: Ipv4Addr::new(104, 18, 1, 1),
        };
        let flow1 = NatFlowEntry {
            flow_id: 101,
            orig_dst_port: 443,
            if_idx: 1,
            sub_if_idx: 0,
            proxy_id: Uuid::new_v4(),
            rule_id: Uuid::new_v4(),
            rule_name: "Test".into(),
            mihomo_target: None,
            kill_switch: false,
            ks_strict_epoch: 0,
            upstream_fingerprint: None,
            rule_match_mode: MatchMode::ProcessName,
            rule_pattern: "curl.exe".into(),
            pid: 1234,
            process_name: "curl.exe".into(),
            process_path: "c:\\windows\\system32\\curl.exe".into(),
            root_process_name: None,
            direct_dns_port: None,
            is_fake_ip_fallback: false,
            preset_id: None,
            process_creation_time: 0,
            created_at: Instant::now(),
            lifecycle: Arc::new(FlowLifecycleState::new()),
        };
        nat.insert(key, flow1.clone());

        {
            let _guard = NatFlowCleanupGuard::try_attach(Arc::clone(&nat), key, &flow1).unwrap();
            assert!(flow1.is_relay_attached());
            assert!(!flow1.is_closing());
        }

        // Immediately marked closing after armed Drop, while NatKey remains during grace window.
        assert!(nat.get(&key).is_some());
        assert!(flow1.is_closing());
        assert!(flow1.is_relay_attached());

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(nat.get(&key).is_some());

        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(nat.get(&key).is_none());
        assert!(!flow1.is_relay_attached());

        // If a newer flow_id replaces the key before delayed cleanup fires, the newer entry survives.
        let flow1b = NatFlowEntry {
            flow_id: 101,
            lifecycle: Arc::new(FlowLifecycleState::new()),
            ..flow1.clone()
        };
        let flow2 = NatFlowEntry {
            flow_id: 102,
            lifecycle: Arc::new(FlowLifecycleState::new()),
            ..flow1
        };
        nat.insert(key, flow1b.clone());
        {
            let _guard = NatFlowCleanupGuard::try_attach(Arc::clone(&nat), key, &flow1b).unwrap();
        }
        nat.insert(key, flow2.clone());

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;
        assert_eq!(nat.get(&key).map(|e| e.flow_id), Some(102));
    }

    #[tokio::test(start_paused = true)]
    async fn cleanup_guards_reject_stale_attach_when_closing_or_forward_disabled() {
        let nat = Arc::new(NatTable::new());
        let client_ip = Ipv4Addr::new(192, 168, 1, 50);
        let orig_dst_ip = Ipv4Addr::new(104, 18, 1, 2);
        let client_port = 55101u16;
        let orig_dst_port = 443u16;
        let relay_port = 19081u16;
        let key = NatKey {
            client_ip,
            client_port,
            orig_dst_ip,
        };
        let flow = NatFlowEntry {
            flow_id: 201,
            orig_dst_port,
            if_idx: 1,
            sub_if_idx: 0,
            proxy_id: Uuid::new_v4(),
            rule_id: Uuid::new_v4(),
            rule_name: "Test".into(),
            mihomo_target: None,
            kill_switch: false,
            ks_strict_epoch: 0,
            upstream_fingerprint: None,
            rule_match_mode: MatchMode::ProcessName,
            rule_pattern: "curl.exe".into(),
            pid: 1234,
            process_name: "curl.exe".into(),
            process_path: "c:\\windows\\system32\\curl.exe".into(),
            root_process_name: None,
            direct_dns_port: None,
            is_fake_ip_fallback: false,
            preset_id: None,
            process_creation_time: 0,
            created_at: Instant::now(),
            lifecycle: Arc::new(FlowLifecycleState::new()),
        };
        nat.insert(key, flow.clone());

        // Guard 1 drops and enters the closing grace window.
        {
            let _g1 = NatFlowCleanupGuard::try_attach(Arc::clone(&nat), key, &flow).unwrap();
        }
        tokio::task::yield_now().await;
        assert!(flow.is_closing());

        // Simulate concurrent direct reconnect SYN disabling forward NAT before stale relay attaches.
        assert!(disable_closing_nat_forward_on_outbound_syn(
            &nat,
            client_ip,
            client_port,
            orig_dst_ip,
            orig_dst_port,
            true,
        ));
        assert!(flow.is_forward_disabled());

        // Stale relay attempt to attach MUST fail atomically without clearing forward_disabled/closing.
        assert!(NatFlowCleanupGuard::try_attach(Arc::clone(&nat), key, &flow).is_none());
        assert!(flow.is_forward_disabled());
        assert!(flow.is_closing());

        // Subsequent direct-reconnect client ACK MUST remain Untouched (never ReflectedToRelay).
        let mut ack = vec![0u8; 40];
        ack[0] = 0x45;
        ack[2..4].copy_from_slice(&40u16.to_be_bytes());
        ack[8] = 64;
        ack[9] = 6;
        ack[12..16].copy_from_slice(&client_ip.octets());
        ack[16..20].copy_from_slice(&orig_dst_ip.octets());
        ack[20..22].copy_from_slice(&client_port.to_be_bytes());
        ack[22..24].copy_from_slice(&orig_dst_port.to_be_bytes());
        ack[32] = 0x50;
        ack[33] = 0x10; // ACK
        ack[34..36].copy_from_slice(&65535u16.to_be_bytes());
        assert!(recalc_ipv4_checksums_in_place(&mut ack));
        assert_eq!(
            rewrite_ipv4_tcp_packet(&mut ack, true, relay_port, &nat),
            PacketRewriteOutcome::Untouched
        );

        // Even before forward_disabled is set, a merely closing flow rejects stale attach as well.
        let closing_only_key = NatKey {
            client_ip,
            client_port: 55109,
            orig_dst_ip,
        };
        let closing_only_flow = NatFlowEntry {
            flow_id: 202,
            lifecycle: Arc::new(FlowLifecycleState::new()),
            ..flow.clone()
        };
        nat.insert(closing_only_key, closing_only_flow.clone());
        {
            let _g_closing =
                NatFlowCleanupGuard::try_attach(Arc::clone(&nat), closing_only_key, &closing_only_flow)
                    .unwrap();
        }
        tokio::task::yield_now().await;
        assert!(closing_only_flow.is_closing());
        assert!(
            NatFlowCleanupGuard::try_attach(Arc::clone(&nat), closing_only_key, &closing_only_flow)
                .is_none()
        );
        assert!(closing_only_flow.is_closing());

        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;
        assert!(nat.get(&key).is_none());
        assert!(nat.get(&closing_only_key).is_none());

        // Verify WslFlowCleanupGuard also rejects stale attach once closing.
        let state = make_forward_test_state();
        let wsl_key = WslForwardNatKey {
            wsl_ip: Ipv4Addr::new(172, 20, 118, 42),
            wsl_port: 51000,
            orig_dst_ip: Ipv4Addr::new(1, 1, 1, 1),
            orig_dst_port: 443,
        };
        let (wsl_flow, _) = state
            .wsl
            .nat_table
            .allocate_or_reuse_syn(
                wsl_key,
                None,
                Ipv4Addr::new(172, 20, 112, 1),
                17,
                0,
                false,
                301,
            )
            .unwrap();
        {
            let _wg1 = WslFlowCleanupGuard::try_attach(Arc::clone(&state), &wsl_flow).unwrap();
        }
        tokio::task::yield_now().await;
        assert!(wsl_flow.is_closing());

        assert!(WslFlowCleanupGuard::try_attach(Arc::clone(&state), &wsl_flow).is_none());
        assert!(wsl_flow.is_closing());

        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;
        assert!(state.wsl.nat_table.get_forward(&wsl_key).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn stale_guard_drop_and_finish_do_not_mark_reattached_flow_closing() {
        // 1. NatFlowCleanupGuard: Guard A attaches, Guard B re-attaches BEFORE Guard A drops/finishes.
        let nat = Arc::new(NatTable::new());
        let key = NatKey {
            client_ip: Ipv4Addr::new(192, 168, 1, 50),
            client_port: 55102,
            orig_dst_ip: Ipv4Addr::new(104, 18, 1, 3),
        };
        let flow = NatFlowEntry {
            flow_id: 401,
            orig_dst_port: 443,
            if_idx: 1,
            sub_if_idx: 0,
            proxy_id: Uuid::new_v4(),
            rule_id: Uuid::new_v4(),
            rule_name: "Test".into(),
            mihomo_target: None,
            kill_switch: false,
            ks_strict_epoch: 0,
            upstream_fingerprint: None,
            rule_match_mode: MatchMode::ProcessName,
            rule_pattern: "curl.exe".into(),
            pid: 1234,
            process_name: "curl.exe".into(),
            process_path: "c:\\windows\\system32\\curl.exe".into(),
            root_process_name: None,
            direct_dns_port: None,
            is_fake_ip_fallback: false,
            preset_id: None,
            process_creation_time: 0,
            created_at: Instant::now(),
            lifecycle: Arc::new(FlowLifecycleState::new()),
        };
        nat.insert(key, flow.clone());

        // Stale Drop path
        let ga = NatFlowCleanupGuard::try_attach(Arc::clone(&nat), key, &flow).unwrap();
        let gb = NatFlowCleanupGuard::try_attach(Arc::clone(&nat), key, &flow).unwrap();
        drop(ga);
        assert!(!flow.is_closing());
        assert!(flow.is_relay_attached());
        // Active flow must still reject a colliding :8443 insertion.
        let colliding = NatFlowEntry {
            flow_id: 402,
            orig_dst_port: 8443,
            lifecycle: Arc::new(FlowLifecycleState::new()),
            ..flow.clone()
        };
        assert!(!nat.try_insert_flow(key, colliding.clone()));

        // Stale finish_with_delay path
        let gc = NatFlowCleanupGuard::try_attach(Arc::clone(&nat), key, &flow).unwrap();
        gb.finish_with_delay(Duration::from_secs(3));
        assert!(!flow.is_closing());
        assert!(flow.is_relay_attached());
        assert!(!nat.try_insert_flow(key, colliding));

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;
        assert!(nat.get(&key).is_some());
        assert!(!flow.is_closing());
        assert!(flow.is_relay_attached());

        drop(gc);
        assert!(flow.is_closing());
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;
        assert!(nat.get(&key).is_none());

        // 2. WslFlowCleanupGuard: Guard A attaches, Guard B re-attaches BEFORE Guard A drops/finishes.
        let state = make_forward_test_state();
        let wsl_key = WslForwardNatKey {
            wsl_ip: Ipv4Addr::new(172, 20, 118, 42),
            wsl_port: 51001,
            orig_dst_ip: Ipv4Addr::new(1, 1, 1, 2),
            orig_dst_port: 443,
        };
        let (wsl_flow, _) = state
            .wsl
            .nat_table
            .allocate_or_reuse_syn(
                wsl_key,
                None,
                Ipv4Addr::new(172, 20, 112, 1),
                17,
                0,
                false,
                501,
            )
            .unwrap();

        let wga = WslFlowCleanupGuard::try_attach(Arc::clone(&state), &wsl_flow).unwrap();
        let wgb = WslFlowCleanupGuard::try_attach(Arc::clone(&state), &wsl_flow).unwrap();
        drop(wga);
        assert!(!wsl_flow.is_closing());
        assert!(wsl_flow.is_relay_attached());

        let wgc = WslFlowCleanupGuard::try_attach(Arc::clone(&state), &wsl_flow).unwrap();
        wgb.finish_with_delay(Duration::from_secs(3));
        assert!(!wsl_flow.is_closing());
        assert!(wsl_flow.is_relay_attached());

        // Since closing is still false, allocate_or_reuse_syn must reuse the live flow.
        let (_, reused) = state
            .wsl
            .nat_table
            .allocate_or_reuse_syn(
                wsl_key,
                None,
                Ipv4Addr::new(172, 20, 112, 1),
                17,
                0,
                false,
                502,
            )
            .unwrap();
        assert!(reused);

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;
        assert!(state.wsl.nat_table.get_forward(&wsl_key).is_some());
        assert!(!wsl_flow.is_closing());
        assert!(wsl_flow.is_relay_attached());

        drop(wgc);
        assert!(wsl_flow.is_closing());
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;
        assert!(state.wsl.nat_table.get_forward(&wsl_key).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn direct_reconnect_disables_forward_without_dropping_closing_reverse_guard() {
        let nat = Arc::new(NatTable::new());
        let client_ip = Ipv4Addr::new(192, 168, 1, 50);
        let orig_dst_ip = Ipv4Addr::new(104, 18, 1, 1);
        let client_port = 54321u16;
        let orig_dst_port = 443u16;
        let relay_port = 19081u16;
        let key = NatKey {
            client_ip,
            client_port,
            orig_dst_ip,
        };

        let flow = NatFlowEntry {
            flow_id: 601,
            orig_dst_port,
            if_idx: 1,
            sub_if_idx: 0,
            proxy_id: Uuid::new_v4(),
            rule_id: Uuid::new_v4(),
            rule_name: "Test".into(),
            mihomo_target: None,
            kill_switch: false,
            ks_strict_epoch: 0,
            upstream_fingerprint: None,
            rule_match_mode: MatchMode::ProcessName,
            rule_pattern: "curl.exe".into(),
            pid: 1234,
            process_name: "curl.exe".into(),
            process_path: "c:\\windows\\system32\\curl.exe".into(),
            root_process_name: None,
            direct_dns_port: None,
            is_fake_ip_fallback: false,
            preset_id: None,
            process_creation_time: 0,
            created_at: Instant::now(),
            lifecycle: Arc::new(FlowLifecycleState::new()),
        };
        assert!(nat.try_insert_flow(key, flow.clone()));
        {
            let _guard = NatFlowCleanupGuard::try_attach(Arc::clone(&nat), key, &flow).unwrap();
        }
        tokio::task::yield_now().await;
        assert!(flow.is_closing());

        let build_tcp = |src_port: u16, dst_port: u16, flags: u8| {
            let mut pkt = vec![0u8; 40];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 6;
            pkt[12..16].copy_from_slice(&client_ip.octets());
            pkt[16..20].copy_from_slice(&orig_dst_ip.octets());
            pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
            pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
            pkt[32] = 0x50;
            pkt[33] = flags;
            pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
            assert!(recalc_ipv4_checksums_in_place(&mut pkt));
            pkt
        };

        // 1. Direct/blocked reconnect SYN on :443 sees Untouched and forward-disables the closing
        // slot WITHOUT removing its NatKey reverse-port reservation.
        let mut syn = build_tcp(client_port, orig_dst_port, 0x02);
        assert_eq!(
            rewrite_ipv4_tcp_packet(&mut syn, true, relay_port, &nat),
            PacketRewriteOutcome::Untouched
        );
        assert!(disable_closing_nat_forward_on_outbound_syn(
            &nat,
            client_ip,
            client_port,
            orig_dst_ip,
            orig_dst_port,
            true,
        ));
        let reserved = nat.get(&key).expect("closing reservation must remain");
        assert!(reserved.is_closing());
        assert!(reserved.is_forward_disabled());

        // 2. Subsequent client ACK (after server SYN-ACK) stays Untouched rather than ReflectedToRelay.
        let mut ack = build_tcp(client_port, orig_dst_port, 0x10);
        assert_eq!(
            rewrite_ipv4_tcp_packet(&mut ack, true, relay_port, &nat),
            PacketRewriteOutcome::Untouched
        );

        // 3. Colliding proxied flow reusing client_port=54321 -> :8443 is still rejected during
        // the 3s closing grace window.
        let colliding_8443 = NatFlowEntry {
            flow_id: 602,
            orig_dst_port: 8443,
            lifecycle: Arc::new(FlowLifecycleState::new()),
            ..flow.clone()
        };
        assert!(!nat.try_insert_flow(key, colliding_8443.clone()));

        // 4. Delayed FIN from old relay (src_port == relay_port) is NOT rewritten to src_port=8443
        // (Untouched here causes handle_ipv4_tcp_packet to drop it as orphaned_relay_drops).
        let mut old_relay_fin = build_tcp(relay_port, client_port, 0x11);
        assert_eq!(
            rewrite_ipv4_tcp_packet(&mut old_relay_fin, true, relay_port, &nat),
            PacketRewriteOutcome::Untouched
        );
        assert_ne!(
            u16::from_be_bytes([old_relay_fin[20], old_relay_fin[21]]),
            8443
        );

        // 5. After the 3s guard timer expires, the reservation is released and :8443 succeeds.
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;
        assert!(nat.get(&key).is_none());
        assert!(nat.try_insert_flow(key, colliding_8443));
    }

    #[tokio::test]
    async fn relay_bidirectional_delivers_normal_half_close_reply() {
        let (mut client_ext, mut client_relay) = tokio::io::duplex(1024);
        let (mut server_relay, mut server_ext) = tokio::io::duplex(1024);

        let relay_task = tokio::spawn(async move {
            relay_bidirectional_with_half_close_timeout(
                &mut client_relay,
                &mut server_relay,
                Duration::from_secs(2),
            )
            .await;
        });

        let server_task = tokio::spawn(async move {
            let mut req = Vec::new();
            server_ext.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"ping-half-close");
            server_ext.write_all(b"pong-after-eof").await.unwrap();
            server_ext.shutdown().await.unwrap();
        });

        client_ext.write_all(b"ping-half-close").await.unwrap();
        client_ext.shutdown().await.unwrap();

        let mut resp = Vec::new();
        client_ext.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"pong-after-eof");

        server_task.await.unwrap();
        relay_task.await.unwrap();
    }

    #[tokio::test]
    async fn relay_bidirectional_times_out_stalled_half_close() {
        let (mut client_ext, mut client_relay) = tokio::io::duplex(1024);
        let (mut server_relay, mut server_ext) = tokio::io::duplex(1024);

        let started = Instant::now();
        let relay_task = tokio::spawn(async move {
            relay_bidirectional_with_half_close_timeout(
                &mut client_relay,
                &mut server_relay,
                Duration::from_millis(50),
            )
            .await;
        });

        // Client closes write side; server reads EOF but intentionally stalls its write side open.
        client_ext.write_all(b"bye").await.unwrap();
        client_ext.shutdown().await.unwrap();
        let mut req = Vec::new();
        server_ext.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"bye");

        tokio::time::timeout(Duration::from_secs(2), relay_task)
            .await
            .expect("stalled half-close must terminate promptly")
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn relay_bidirectional_streams_beyond_half_close_idle_timeout_while_active() {
        let (mut client_ext, mut client_relay) = tokio::io::duplex(1024);
        let (mut server_relay, mut server_ext) = tokio::io::duplex(1024);

        let relay_task = tokio::spawn(async move {
            relay_bidirectional_with_half_close_timeout(
                &mut client_relay,
                &mut server_relay,
                Duration::from_secs(10),
            )
            .await;
        });

        let server_task = tokio::spawn(async move {
            let mut req = Vec::new();
            server_ext.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"req");
            for i in 0u8..15 {
                tokio::time::sleep(Duration::from_secs(1)).await;
                server_ext.write_all(&[i]).await.unwrap();
            }
            server_ext.shutdown().await.unwrap();
        });

        client_ext.write_all(b"req").await.unwrap();
        client_ext.shutdown().await.unwrap();

        let mut resp = Vec::new();
        client_ext.read_to_end(&mut resp).await.unwrap();
        let expected: Vec<u8> = (0u8..15).collect();
        assert_eq!(resp, expected);

        server_task.await.unwrap();
        relay_task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn relay_bidirectional_resets_half_close_idle_timer_on_progress_then_times_out_on_stall() {
        let (mut client_ext, mut client_relay) = tokio::io::duplex(1024);
        let (mut server_relay, mut server_ext) = tokio::io::duplex(1024);

        let start = tokio::time::Instant::now();
        let relay_task = tokio::spawn(async move {
            relay_bidirectional_with_half_close_timeout(
                &mut client_relay,
                &mut server_relay,
                Duration::from_secs(10),
            )
            .await;
        });

        let server_task = tokio::spawn(async move {
            let mut req = Vec::new();
            server_ext.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"go");
            server_ext.write_all(&[1]).await.unwrap();
            tokio::time::sleep(Duration::from_secs(6)).await;
            server_ext.write_all(&[2]).await.unwrap();
            tokio::time::sleep(Duration::from_secs(6)).await;
            server_ext.write_all(&[3]).await.unwrap();
            // Intentionally keep write side open and stall indefinitely after t=12s.
            std::future::pending::<()>().await;
        });

        client_ext.write_all(b"go").await.unwrap();
        client_ext.shutdown().await.unwrap();

        let mut resp = Vec::new();
        client_ext.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, vec![1, 2, 3]);

        relay_task.await.unwrap();
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_secs(21) && elapsed <= Duration::from_secs(23),
            "expected idle timeout ~10s after last byte at t=12s, got {elapsed:?}"
        );
        server_task.abort();
    }

    fn encode_dns_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn build_dns_a_response_with_ttl(domain: &str, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
        let mut pkt = vec![
            0x12, 0x34, // ID
            0x81, 0x80, // QR=1, RCODE=0
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x01, // ANCOUNT=1
            0x00, 0x00, 0x00, 0x00,
        ];
        pkt.extend_from_slice(&encode_dns_name(domain));
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
        pkt.extend_from_slice(&[0xC0, 0x0C]); // Name ptr to offset 12
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // TYPE=A, CLASS=IN
        pkt.extend_from_slice(&ttl.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&ip.octets());
        pkt
    }

    fn build_dns_a_response(domain: &str, ip: Ipv4Addr) -> Vec<u8> {
        build_dns_a_response_with_ttl(domain, ip, 60)
    }

    fn build_dns_https_ech_response(domain: &str, hint_ip: Ipv4Addr, ech_public_name: &str) -> Vec<u8> {
        let mut pkt = vec![
            0xAB, 0xCD, // ID
            0x81, 0x80, // QR=1, RCODE=0
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x01, // ANCOUNT=1
            0x00, 0x00, 0x00, 0x00,
        ];
        pkt.extend_from_slice(&encode_dns_name(domain));
        pkt.extend_from_slice(&[0x00, 65, 0x00, 0x01]); // QTYPE=HTTPS, QCLASS=IN

        // Build ECHConfigContents for version 0xfe0d
        let mut ech_contents = Vec::new();
        ech_contents.push(0x01); // config_id
        ech_contents.extend_from_slice(&0x0020u16.to_be_bytes()); // kem_id
        ech_contents.extend_from_slice(&4u16.to_be_bytes()); // public_key len
        ech_contents.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]); // public_key
        ech_contents.extend_from_slice(&4u16.to_be_bytes()); // cipher_suites len
        ech_contents.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // 1 suite
        ech_contents.push(64); // maximum_name_length
        ech_contents.push(ech_public_name.len() as u8);
        ech_contents.extend_from_slice(ech_public_name.as_bytes());
        ech_contents.extend_from_slice(&0u16.to_be_bytes()); // extensions len

        let mut ech_cfg = Vec::new();
        ech_cfg.extend_from_slice(&0xfe0du16.to_be_bytes());
        ech_cfg.extend_from_slice(&(ech_contents.len() as u16).to_be_bytes());
        ech_cfg.extend_from_slice(&ech_contents);

        let mut ech_list = Vec::new();
        ech_list.extend_from_slice(&(ech_cfg.len() as u16).to_be_bytes());
        ech_list.extend_from_slice(&ech_cfg);

        let mut rdata = Vec::new();
        rdata.extend_from_slice(&1u16.to_be_bytes()); // SvcPriority=1
        rdata.push(0x00); // TargetName="."
        // ipv4hint (key=4)
        rdata.extend_from_slice(&4u16.to_be_bytes());
        rdata.extend_from_slice(&4u16.to_be_bytes());
        rdata.extend_from_slice(&hint_ip.octets());
        // ech (key=5)
        rdata.extend_from_slice(&5u16.to_be_bytes());
        rdata.extend_from_slice(&(ech_list.len() as u16).to_be_bytes());
        rdata.extend_from_slice(&ech_list);

        pkt.extend_from_slice(&[0xC0, 0x0C]); // Name ptr
        pkt.extend_from_slice(&[0x00, 65, 0x00, 0x01]); // TYPE=HTTPS, CLASS=IN
        pkt.extend_from_slice(&300u32.to_be_bytes());
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);
        pkt
    }

    #[test]
    fn parse_dns_response_info_handles_a_https_ech_and_malformed_packets() {
        let a_pkt = build_dns_a_response("cdk.hybgzs.com", Ipv4Addr::new(104, 26, 3, 109));
        let a_info = parse_dns_response_info(&a_pkt);
        assert_eq!(a_info.qname.as_deref(), Some("cdk.hybgzs.com"));
        assert_eq!(a_info.ipv4_records, vec![(Ipv4Addr::new(104, 26, 3, 109), 60)]);
        assert!(a_info.ech_public_names.is_empty());

        let https_pkt = build_dns_https_ech_response(
            "cdk.hybgzs.com",
            Ipv4Addr::new(172, 67, 68, 210),
            "custom-ech.example.net",
        );
        let https_info = parse_dns_response_info(&https_pkt);
        assert_eq!(https_info.qname.as_deref(), Some("cdk.hybgzs.com"));
        assert_eq!(
            https_info.ipv4_records,
            vec![(Ipv4Addr::new(172, 67, 68, 210), 300)]
        );
        assert_eq!(https_info.ech_public_names, vec!["custom-ech.example.net"]);

        let cache = DnsEchCache::default();
        cache.record_dns_response(&https_pkt);
        assert_eq!(
            cache.lookup_domain_for_ip(Ipv4Addr::new(172, 67, 68, 210)).as_deref(),
            Some("cdk.hybgzs.com")
        );
        assert!(cache.is_ech_public_name("custom-ech.example.net"));
        assert!(cache.is_ech_public_name("cloudflare-ech.com"));
        assert!(!cache.is_ech_public_name("github.com"));

        // Truncated/malformed payloads never panic
        for len in 0..https_pkt.len() {
            let _ = parse_dns_response_info(&https_pkt[..len]);
        }
    }

    #[test]
    fn resolve_relayed_tcp_target_preserves_fake_ip_and_recovers_ech_domains() {
        let cf_ech = SniffedHost {
            domain: "cloudflare-ech.com".to_string(),
            has_tls_ech_outer: true,
        };
        let normal = SniffedHost {
            domain: "cdk.hybgzs.com".to_string(),
            has_tls_ech_outer: false,
        };
        let grease = SniffedHost {
            domain: "github.com".to_string(),
            has_tls_ech_outer: true,
        };
        let fake_ip = Ipv4Addr::new(198, 18, 0, 42);
        let real_ip = Ipv4Addr::new(104, 26, 3, 109);

        // Fake-IP + built-in Mihomo + ECH outer SNI -> ALWAYS pass Fake-IP to Mihomo
        let (target, display) = resolve_relayed_tcp_target(
            fake_ip,
            443,
            BUILTIN_MIHOMO_PROXY_ID,
            Some(&cf_ech),
            true,
            false,
            Some("cdk.hybgzs.com"),
        );
        assert_eq!(target, TargetAddr::Ip(IpAddr::V4(fake_ip), 443));
        assert_eq!(display.as_deref(), Some("cdk.hybgzs.com"));

        // Fake-IP + built-in Mihomo + normal SNI -> still pass Fake-IP to Mihomo
        let (target, display) = resolve_relayed_tcp_target(
            fake_ip,
            443,
            BUILTIN_MIHOMO_PROXY_ID,
            Some(&normal),
            false,
            false,
            None,
        );
        assert_eq!(target, TargetAddr::Ip(IpAddr::V4(fake_ip), 443));
        assert_eq!(display.as_deref(), Some("cdk.hybgzs.com"));

        // RedirHost + ECH outer SNI + DNS cache hit -> recover real domain
        let (target, display) = resolve_relayed_tcp_target(
            real_ip,
            443,
            BUILTIN_MIHOMO_PROXY_ID,
            Some(&cf_ech),
            true,
            false,
            Some("cdk.hybgzs.com"),
        );
        assert_eq!(target, TargetAddr::Domain("cdk.hybgzs.com".to_string(), 443));
        assert_eq!(display.as_deref(), Some("cdk.hybgzs.com"));

        // RedirHost + ECH outer SNI + DNS cache miss -> exact IP, keep ECH name for diagnostics
        let (target, display) = resolve_relayed_tcp_target(
            real_ip,
            443,
            BUILTIN_MIHOMO_PROXY_ID,
            Some(&cf_ech),
            true,
            false,
            None,
        );
        assert_eq!(target, TargetAddr::Ip(IpAddr::V4(real_ip), 443));
        assert_eq!(display.as_deref(), Some("cloudflare-ech.com"));

        // Chrome GREASE ECH on real domain -> keep real domain
        let (target, display) = resolve_relayed_tcp_target(
            Ipv4Addr::new(140, 82, 112, 4),
            443,
            BUILTIN_MIHOMO_PROXY_ID,
            Some(&grease),
            false,
            false,
            None,
        );
        assert_eq!(target, TargetAddr::Domain("github.com".to_string(), 443));
        assert_eq!(display.as_deref(), Some("github.com"));

        // No sniffed host -> IP fallback
        let (target, display) = resolve_relayed_tcp_target(
            real_ip,
            443,
            BUILTIN_MIHOMO_PROXY_ID,
            None,
            false,
            false,
            None,
        );
        assert_eq!(target, TargetAddr::Ip(IpAddr::V4(real_ip), 443));
        assert_eq!(display, None);
    }

    #[test]
    fn dns_ech_cache_eviction_does_not_deadlock_when_full() {
        let cache = DnsEchCache::default();
        for i in 0..(DNS_ECH_IP_CACHE_MAX_ENTRIES + 64) {
            let ip = Ipv4Addr::new(10, ((i >> 16) & 0xFF) as u8, ((i >> 8) & 0xFF) as u8, (i & 0xFF) as u8);
            let pkt = build_dns_a_response(&format!("host-{i}.example.com"), ip);
            cache.record_dns_response(&pkt);
        }
        assert!(cache.ip_to_domain.len() <= DNS_ECH_IP_CACHE_MAX_ENTRIES);

        for i in 0..(DNS_ECH_PUBLIC_NAME_MAX_ENTRIES + 32) {
            let pkt = build_dns_https_ech_response(
                "site.example.com",
                Ipv4Addr::new(198, 51, 100, 1),
                &format!("ech-{i}.example.net"),
            );
            cache.record_dns_response(&pkt);
        }
        assert!(cache.ech_public_names.len() <= DNS_ECH_PUBLIC_NAME_MAX_ENTRIES);
    }

    #[test]
    fn dns_ech_cache_falls_back_on_ambiguous_shared_ip() {
        let cache = DnsEchCache::default();
        let shared_ip = Ipv4Addr::new(104, 26, 3, 109);
        let first_pkt = build_dns_a_response_with_ttl("first.example", shared_ip, 60);
        let second_pkt = build_dns_a_response_with_ttl("second.example", shared_ip, 60);

        let t0 = Instant::now();
        cache.record_dns_response_at(&first_pkt, t0);
        assert_eq!(
            cache.lookup_domain_for_ip_at(shared_ip, t0).as_deref(),
            Some("first.example")
        );

        // Re-recording the same domain stays unambiguous
        cache.record_dns_response_at(&first_pkt, t0 + Duration::from_secs(1));
        assert_eq!(
            cache
                .lookup_domain_for_ip_at(shared_ip, t0 + Duration::from_secs(1))
                .as_deref(),
            Some("first.example")
        );

        // A second distinct domain sharing the same IP makes lookup ambiguous -> None
        cache.record_dns_response_at(&second_pkt, t0 + Duration::from_secs(2));
        assert_eq!(
            cache.lookup_domain_for_ip_at(shared_ip, t0 + Duration::from_secs(2)),
            None
        );

        let cf_ech = SniffedHost {
            domain: "cloudflare-ech.com".to_string(),
            has_tls_ech_outer: true,
        };
        let (target, display) = resolve_relayed_tcp_target(
            shared_ip,
            443,
            BUILTIN_MIHOMO_PROXY_ID,
            Some(&cf_ech),
            true,
            false,
            cache
                .lookup_domain_for_ip_at(shared_ip, t0 + Duration::from_secs(2))
                .as_deref(),
        );
        assert_eq!(target, TargetAddr::Ip(IpAddr::V4(shared_ip), 443));
        assert_eq!(display.as_deref(), Some("cloudflare-ech.com"));
    }

    #[test]
    fn dns_ech_cache_respects_record_ttl_and_skips_zero_ttl() {
        let cache = DnsEchCache::default();
        let t0 = Instant::now();

        // Public IP with TTL=0 must not be cached
        let zero_ip = Ipv4Addr::new(104, 26, 2, 109);
        let zero_pkt = build_dns_a_response_with_ttl("ephemeral.example", zero_ip, 0);
        cache.record_dns_response_at(&zero_pkt, t0);
        assert_eq!(cache.lookup_domain_for_ip_at(zero_ip, t0), None);

        // Fake-IP with TTL=1 still respects minimum TTL floor for display stability
        let fake_ip = Ipv4Addr::new(198, 18, 0, 99);
        let fake_pkt = build_dns_a_response_with_ttl("cdk.hybgzs.com", fake_ip, 1);
        cache.record_dns_response_at(&fake_pkt, t0);
        assert_eq!(
            cache
                .lookup_domain_for_ip_at(fake_ip, t0 + Duration::from_secs(5))
                .as_deref(),
            Some("cdk.hybgzs.com")
        );
        assert_eq!(
            cache.lookup_domain_for_ip_at(fake_ip, t0 + DNS_ECH_FAKE_IP_MIN_TTL),
            None
        );

        // Shared IP becomes unambiguous again once the shorter-TTL candidate expires
        let shared_ip = Ipv4Addr::new(172, 67, 68, 210);
        let long_pkt = build_dns_a_response_with_ttl("long.example", shared_ip, 60);
        let short_pkt = build_dns_a_response_with_ttl("short.example", shared_ip, 5);
        cache.record_dns_response_at(&long_pkt, t0);
        cache.record_dns_response_at(&short_pkt, t0);
        assert_eq!(
            cache.lookup_domain_for_ip_at(shared_ip, t0 + Duration::from_secs(2)),
            None
        );
        assert_eq!(
            cache
                .lookup_domain_for_ip_at(shared_ip, t0 + Duration::from_secs(6))
                .as_deref(),
            Some("long.example")
        );
        assert_eq!(
            cache.lookup_domain_for_ip_at(shared_ip, t0 + Duration::from_secs(60)),
            None
        );
    }

    #[tokio::test]
    async fn read_initial_sniff_payload_waits_for_segmented_tls_ech_extension() {
        let sni = "cloudflare-ech.com";
        let mut sni_ext_data = Vec::new();
        let list_len = (1 + 2 + sni.len()) as u16;
        sni_ext_data.extend_from_slice(&list_len.to_be_bytes());
        sni_ext_data.push(0x00);
        sni_ext_data.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext_data.extend_from_slice(sni.as_bytes());

        let mut extensions = Vec::new();
        // SNI (0x0000) placed BEFORE ECH (0xfe0d, outer=0x00)
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext_data);
        let sni_end_offset_in_exts = extensions.len();

        let ech_payload = [0x00u8, 0x00, 0x01, 0x00, 0x01];
        extensions.extend_from_slice(&0xfe0du16.to_be_bytes());
        extensions.extend_from_slice(&(ech_payload.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&ech_payload);

        let mut hello_body = Vec::new();
        hello_body.extend_from_slice(&[0x03, 0x03]);
        hello_body.extend_from_slice(&[0xCC; 32]);
        hello_body.push(0x00);
        hello_body.extend_from_slice(&2u16.to_be_bytes());
        hello_body.extend_from_slice(&[0x13, 0x01]);
        hello_body.push(0x01);
        hello_body.push(0x00);
        let exts_start_in_hello = hello_body.len() + 2;
        hello_body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello_body.extend_from_slice(&extensions);

        let mut hs = Vec::new();
        hs.push(0x01);
        let hs_len = hello_body.len() as u32;
        hs.push(((hs_len >> 16) & 0xFF) as u8);
        hs.push(((hs_len >> 8) & 0xFF) as u8);
        hs.push((hs_len & 0xFF) as u8);
        hs.extend_from_slice(&hello_body);

        let mut pkt = Vec::new();
        pkt.push(0x16);
        pkt.extend_from_slice(&[0x03, 0x01]);
        pkt.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&hs);

        let split_at = 5 + 4 + exts_start_in_hello + sni_end_offset_in_exts;
        assert_eq!(split_at, 79);
        assert_eq!(pkt.len(), 88);
        // Confirm first segment alone would misclassify as non-ECH if read stopped early
        assert_eq!(
            sniff_domain_info(&pkt[..split_at]),
            Some(SniffedHost {
                domain: "cloudflare-ech.com".to_string(),
                has_tls_ech_outer: false,
            })
        );

        let (mut writer, mut reader) = tokio::io::duplex(256);
        let first_part = pkt[..split_at].to_vec();
        let second_part = pkt[split_at..].to_vec();
        tokio::spawn(async move {
            writer.write_all(&first_part).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            writer.write_all(&second_part).await.unwrap();
        });

        let mut buf = vec![0u8; MAX_TLS_CLIENT_HELLO_SNIFF_LEN];
        let initial =
            read_initial_sniff_payload(&mut reader, &mut buf, Duration::from_millis(120))
                .await
                .unwrap();
        assert_eq!(initial.bytes_read, pkt.len());
        assert!(!initial.peer_closed_before_data);
        assert!(!initial.tls_client_hello_incomplete);
        assert_eq!(
            initial.sniffed,
            Some(SniffedHost {
                domain: "cloudflare-ech.com".to_string(),
                has_tls_ech_outer: true,
            })
        );
    }

    #[tokio::test]
    async fn read_initial_sniff_payload_distinguishes_timeout_from_eof() {
        let (_writer_open, mut reader_timeout) = tokio::io::duplex(128);
        let mut buf = vec![0u8; 256];
        let timed_out =
            read_initial_sniff_payload(&mut reader_timeout, &mut buf, Duration::from_millis(20))
                .await
                .unwrap();
        assert_eq!(timed_out.bytes_read, 0);
        assert!(!timed_out.peer_closed_before_data);
        assert_eq!(timed_out.sniffed, None);
        assert!(!timed_out.tls_client_hello_incomplete);

        let (writer_eof, mut reader_eof) = tokio::io::duplex(128);
        drop(writer_eof);
        let eof =
            read_initial_sniff_payload(&mut reader_eof, &mut buf, Duration::from_millis(50))
                .await
                .unwrap();
        assert_eq!(eof.bytes_read, 0);
        assert!(eof.peer_closed_before_data);
        assert_eq!(eof.sniffed, None);
        assert!(!eof.tls_client_hello_incomplete);
    }

    #[tokio::test]
    async fn read_initial_sniff_payload_timeout_on_incomplete_tls_client_hello_avoids_ech_placeholder_domain() {
        let sni = "cloudflare-ech.com";
        let mut sni_ext_data = Vec::new();
        let list_len = (1 + 2 + sni.len()) as u16;
        sni_ext_data.extend_from_slice(&list_len.to_be_bytes());
        sni_ext_data.push(0x00);
        sni_ext_data.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext_data.extend_from_slice(sni.as_bytes());

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext_data);
        let sni_end_offset_in_exts = extensions.len();

        let ech_payload = [0x00u8, 0x00, 0x01, 0x00, 0x01];
        extensions.extend_from_slice(&0xfe0du16.to_be_bytes());
        extensions.extend_from_slice(&(ech_payload.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&ech_payload);

        let mut hello_body = Vec::new();
        hello_body.extend_from_slice(&[0x03, 0x03]);
        hello_body.extend_from_slice(&[0xDD; 32]);
        hello_body.push(0x00);
        hello_body.extend_from_slice(&2u16.to_be_bytes());
        hello_body.extend_from_slice(&[0x13, 0x01]);
        hello_body.push(0x01);
        hello_body.push(0x00);
        let exts_start_in_hello = hello_body.len() + 2;
        hello_body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello_body.extend_from_slice(&extensions);

        let mut hs = Vec::new();
        hs.push(0x01);
        let hs_len = hello_body.len() as u32;
        hs.push(((hs_len >> 16) & 0xFF) as u8);
        hs.push(((hs_len >> 8) & 0xFF) as u8);
        hs.push((hs_len & 0xFF) as u8);
        hs.extend_from_slice(&hello_body);

        let mut pkt = Vec::new();
        pkt.push(0x16);
        pkt.extend_from_slice(&[0x03, 0x01]);
        pkt.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&hs);

        let split_at = 5 + 4 + exts_start_in_hello + sni_end_offset_in_exts;
        let (mut writer, mut reader) = tokio::io::duplex(256);
        let first_part = pkt[..split_at].to_vec();
        tokio::spawn(async move {
            writer.write_all(&first_part).await.unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
        });

        let mut buf = vec![0u8; MAX_TLS_CLIENT_HELLO_SNIFF_LEN];
        let initial =
            read_initial_sniff_payload(&mut reader, &mut buf, Duration::from_millis(20))
                .await
                .unwrap();
        assert_eq!(initial.bytes_read, split_at);
        assert!(!initial.peer_closed_before_data);
        assert!(initial.tls_client_hello_incomplete);
        assert_eq!(
            initial.sniffed,
            Some(SniffedHost {
                domain: "cloudflare-ech.com".to_string(),
                has_tls_ech_outer: false,
            })
        );

        let real_ip = Ipv4Addr::new(104, 26, 3, 109);
        let (target, display) = resolve_relayed_tcp_target(
            real_ip,
            443,
            BUILTIN_MIHOMO_PROXY_ID,
            initial.sniffed.as_ref(),
            true,
            initial.tls_client_hello_incomplete,
            Some("cdk.hybgzs.com"),
        );
        assert_eq!(target, TargetAddr::Ip(IpAddr::V4(real_ip), 443));
        assert_eq!(display.as_deref(), Some("cloudflare-ech.com"));
    }

    #[test]
    fn dns_ech_cache_overflow_preserves_ambiguity_until_overflow_expires() {
        let cache = DnsEchCache::default();
        let shared_ip = Ipv4Addr::new(104, 26, 3, 109);
        let t0 = Instant::now();

        // Domain #1 (TTL 60s), Domains #2..#8 (TTL 5s), Domain #9 (TTL 60s, overflows 8-entry cap)
        cache.record_dns_response_at(&build_dns_a_response_with_ttl("d1.example", shared_ip, 60), t0);
        for i in 2..=8 {
            cache.record_dns_response_at(
                &build_dns_a_response_with_ttl(&format!("d{i}.example"), shared_ip, 5),
                t0,
            );
        }
        cache.record_dns_response_at(&build_dns_a_response_with_ttl("d9.example", shared_ip, 60), t0);

        // At t0 + 6s, #2..#8 expired, but #1 and overflowed #9 are both still live -> must return None
        assert_eq!(
            cache.lookup_domain_for_ip_at(shared_ip, t0 + Duration::from_secs(6)),
            None
        );

        // After t0 + 61s, all expired; recording a fresh single domain resolves cleanly again
        assert_eq!(
            cache.lookup_domain_for_ip_at(shared_ip, t0 + Duration::from_secs(61)),
            None
        );
        cache.record_dns_response_at(
            &build_dns_a_response_with_ttl("fresh.example", shared_ip, 60),
            t0 + Duration::from_secs(61),
        );
        assert_eq!(
            cache
                .lookup_domain_for_ip_at(shared_ip, t0 + Duration::from_secs(62))
                .as_deref(),
            Some("fresh.example")
        );
    }

    #[test]
    fn dns_ech_cache_zero_ttl_conflicting_record_invalidates_prior_unique_domain() {
        let cache = DnsEchCache::default();
        let shared_ip = Ipv4Addr::new(104, 26, 2, 109);
        let t0 = Instant::now();

        cache.record_dns_response_at(
            &build_dns_a_response_with_ttl("first.example", shared_ip, 60),
            t0,
        );
        assert_eq!(
            cache.lookup_domain_for_ip_at(shared_ip, t0).as_deref(),
            Some("first.example")
        );

        // A conflicting TTL=0 domain on the same IP must prevent returning `first.example`
        cache.record_dns_response_at(
            &build_dns_a_response_with_ttl("ephemeral.example", shared_ip, 0),
            t0 + Duration::from_secs(1),
        );
        assert_eq!(
            cache.lookup_domain_for_ip_at(shared_ip, t0 + Duration::from_secs(2)),
            None
        );

        // Same-domain TTL=0 invalidates the cached domain
        let single_ip = Ipv4Addr::new(104, 26, 3, 200);
        cache.record_dns_response_at(
            &build_dns_a_response_with_ttl("solo.example", single_ip, 60),
            t0,
        );
        assert_eq!(
            cache.lookup_domain_for_ip_at(single_ip, t0).as_deref(),
            Some("solo.example")
        );
        cache.record_dns_response_at(
            &build_dns_a_response_with_ttl("solo.example", single_ip, 0),
            t0 + Duration::from_secs(1),
        );
        assert_eq!(
            cache.lookup_domain_for_ip_at(single_ip, t0 + Duration::from_secs(2)),
            None
        );

        // Both arrival orders recorded at t0 must produce identical results at every timestamp
        let ip_ab = Ipv4Addr::new(104, 26, 4, 109);
        let ip_ba = Ipv4Addr::new(104, 26, 4, 110);
        cache.record_dns_response_at(
            &build_dns_a_response_with_ttl("a.example", ip_ab, 60),
            t0,
        );
        cache.record_dns_response_at(
            &build_dns_a_response_with_ttl("b.example", ip_ab, 0),
            t0,
        );
        cache.record_dns_response_at(
            &build_dns_a_response_with_ttl("b.example", ip_ba, 0),
            t0,
        );
        cache.record_dns_response_at(
            &build_dns_a_response_with_ttl("a.example", ip_ba, 60),
            t0,
        );
        for (secs, expected) in [
            (1u64, None),
            (29, None),
            (31, Some("a.example")),
            (59, Some("a.example")),
            (60, None),
        ] {
            let at = t0 + Duration::from_secs(secs);
            let res_ab = cache.lookup_domain_for_ip_at(ip_ab, at);
            let res_ba = cache.lookup_domain_for_ip_at(ip_ba, at);
            assert_eq!(res_ab.as_deref(), expected, "A->B mismatch at t+{secs}s");
            assert_eq!(res_ba.as_deref(), expected, "B->A mismatch at t+{secs}s");
        }

        // TTL=0 insertions respect capacity limit without deadlocking
        let cap_cache = DnsEchCache::default();
        for i in 0..(DNS_ECH_IP_CACHE_MAX_ENTRIES + 32) {
            let ip = Ipv4Addr::new(10, ((i >> 16) & 0xFF) as u8, ((i >> 8) & 0xFF) as u8, (i & 0xFF) as u8);
            cap_cache.record_dns_response_at(
                &build_dns_a_response_with_ttl(&format!("z{i}.example"), ip, 0),
                t0,
            );
        }
        assert!(cap_cache.ip_to_domain.len() <= DNS_ECH_IP_CACHE_MAX_ENTRIES);
    }

    #[tokio::test]
    async fn read_initial_sniff_payload_marks_oversized_multi_record_client_hello_incomplete_and_falls_back_to_ip() {
        let sni = "cloudflare-ech.com";
        let mut sni_ext_data = Vec::new();
        let list_len = (1 + 2 + sni.len()) as u16;
        sni_ext_data.extend_from_slice(&list_len.to_be_bytes());
        sni_ext_data.push(0x00);
        sni_ext_data.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext_data.extend_from_slice(sni.as_bytes());

        let ech_payload = [0x00u8, 0x00, 0x01, 0x00, 0x01]; // 5B -> ext total 9B
        let sni_ext_total_len = 4 + sni_ext_data.len();
        let padding_data_len = 16384 - 47 - sni_ext_total_len - 4;
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext_data);
        extensions.extend_from_slice(&0x0033u16.to_be_bytes());
        extensions.extend_from_slice(&(padding_data_len as u16).to_be_bytes());
        extensions.extend_from_slice(&vec![0x55u8; padding_data_len]);
        extensions.extend_from_slice(&0xfe0du16.to_be_bytes());
        extensions.extend_from_slice(&(ech_payload.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&ech_payload);

        let mut hello_body = Vec::new();
        hello_body.extend_from_slice(&[0x03, 0x03]);
        hello_body.extend_from_slice(&[0xEE; 32]);
        hello_body.push(0x00);
        hello_body.extend_from_slice(&2u16.to_be_bytes());
        hello_body.extend_from_slice(&[0x13, 0x01]);
        hello_body.push(0x01);
        hello_body.push(0x00);
        hello_body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello_body.extend_from_slice(&extensions);

        let mut hs = Vec::new();
        hs.push(0x01);
        let hs_len = hello_body.len() as u32;
        hs.push(((hs_len >> 16) & 0xFF) as u8);
        hs.push(((hs_len >> 8) & 0xFF) as u8);
        hs.push((hs_len & 0xFF) as u8);
        hs.extend_from_slice(&hello_body);

        let mut wire = Vec::new();
        wire.push(0x16);
        wire.extend_from_slice(&[0x03, 0x01]);
        wire.extend_from_slice(&16384u16.to_be_bytes());
        wire.extend_from_slice(&hs[..16384]);
        wire.push(0x16);
        wire.extend_from_slice(&[0x03, 0x01]);
        wire.extend_from_slice(&9u16.to_be_bytes());
        wire.extend_from_slice(&hs[16384..]);
        assert_eq!(wire.len(), MAX_TLS_CLIENT_HELLO_SNIFF_LEN + 14);

        let (mut writer, mut reader) = tokio::io::duplex(32768);
        tokio::spawn(async move {
            writer.write_all(&wire).await.unwrap();
        });

        let mut buf = vec![0u8; MAX_TLS_CLIENT_HELLO_SNIFF_LEN];
        let initial =
            read_initial_sniff_payload(&mut reader, &mut buf, Duration::from_millis(120))
                .await
                .unwrap();
        assert_eq!(initial.bytes_read, MAX_TLS_CLIENT_HELLO_SNIFF_LEN);
        assert!(!initial.peer_closed_before_data);
        assert!(initial.tls_client_hello_incomplete);
        assert_eq!(
            initial.sniffed,
            Some(SniffedHost {
                domain: "cloudflare-ech.com".to_string(),
                has_tls_ech_outer: false,
            })
        );

        let real_ip = Ipv4Addr::new(104, 26, 3, 109);
        let (target, display) = resolve_relayed_tcp_target(
            real_ip,
            443,
            BUILTIN_MIHOMO_PROXY_ID,
            initial.sniffed.as_ref(),
            true,
            initial.tls_client_hello_incomplete,
            Some("cdk.hybgzs.com"),
        );
        assert_eq!(target, TargetAddr::Ip(IpAddr::V4(real_ip), 443));
        assert_eq!(display.as_deref(), Some("cloudflare-ech.com"));
    }

    #[test]
    fn split_lane_resolution_enforces_child_process_port_53_853_redline_and_ks_fail_closed() {
        use antlane_common::{AppSplitLaneRule, SplitLaneCombineMode, SplitLaneMatchCriteria};

        let state = make_forward_test_state();
        let base_proxy = ProxyServerConfig {
            id: BUILTIN_MIHOMO_PROXY_ID,
            name: "Mihomo".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 31000,
            username: Some("antlane".into()),
            password: Some("secret".into()),
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        *state.mihomo_proxy.write().unwrap() = Some(base_proxy);
        *state.mihomo_split_direct_port.write().unwrap() = Some(31050);
        *state.mihomo_quic_rules_port.write().unwrap() = Some(31060);
        state
            .mihomo_ks_target_ports
            .write()
            .unwrap()
            .insert("BulkProxy".into(), 31070);
        state
            .mihomo_ks_target_ports
            .write()
            .unwrap()
            .insert("PrimaryGroup".into(), 31010);

        let lane_direct_id = Uuid::new_v4();
        let lane_ks_good_id = Uuid::new_v4();
        let lane_ks_stale_id = Uuid::new_v4();
        let lane_auto_id = Uuid::new_v4();
        let rule_id = Uuid::new_v4();

        let rule = AppRule {
            id: rule_id,
            name: "Cursor".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "cursor.exe".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: Some("PrimaryGroup".into()),
            allow_quic: true,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: vec![
                AppSplitLaneRule {
                    id: lane_direct_id,
                    name: "Git Direct".into(),
                    enabled: true,
                    criteria: SplitLaneMatchCriteria {
                        child_processes: vec!["git.exe".into()],
                        domains: vec![],
                        domain_presets: vec![],
                        combine_mode: SplitLaneCombineMode::Any,
                    },
                    target: SplitLaneTarget::Direct,
                },
                AppSplitLaneRule {
                    id: lane_ks_good_id,
                    name: "Bulk Downloads".into(),
                    enabled: true,
                    criteria: SplitLaneMatchCriteria {
                        child_processes: vec![],
                        domains: vec![],
                        domain_presets: vec!["dev_packages".into()],
                        combine_mode: SplitLaneCombineMode::Any,
                    },
                    target: SplitLaneTarget::Proxy {
                        mihomo_target: "BulkProxy".into(),
                    },
                },
                AppSplitLaneRule {
                    id: lane_ks_stale_id,
                    name: "Stale KS Proxy".into(),
                    enabled: true,
                    criteria: SplitLaneMatchCriteria {
                        child_processes: vec![],
                        domains: vec!["+.stale.example.com".into()],
                        domain_presets: vec![],
                        combine_mode: SplitLaneCombineMode::Any,
                    },
                    target: SplitLaneTarget::Proxy {
                        mihomo_target: "MissingGroup".into(),
                    },
                },
                AppSplitLaneRule {
                    id: lane_auto_id,
                    name: "Auto Fallback".into(),
                    enabled: true,
                    criteria: SplitLaneMatchCriteria {
                        child_processes: vec!["curl.exe".into()],
                        domains: vec![],
                        domain_presets: vec![],
                        combine_mode: SplitLaneCombineMode::Any,
                    },
                    target: SplitLaneTarget::BuiltinAuto,
                },
            ],
            exit_guard: None,
            process_filter: None,
        };
        let cfg = AppConfig {
            rules: vec![rule.clone()],
            ..AppConfig::default()
        };

        // 1. Child process matches Direct split lane on port 443
        match resolve_split_lane_for_flow(&state, &cfg, &rule, "git.exe", true, Some("github.com"), 443) {
            SplitLaneResolution::Matched { lane_id, proxy, traffic_target, .. } => {
                assert_eq!(lane_id, lane_direct_id);
                assert_eq!(proxy.port, 31050);
                assert_eq!(traffic_target.as_deref(), Some("DIRECT"));
            }
            other => panic!("expected Matched Direct, got {other:?}"),
        }

        // 2. Root process (is_child_process == false) MUST NOT match child_processes
        assert_eq!(
            resolve_split_lane_for_flow(&state, &cfg, &rule, "git.exe", false, Some("github.com"), 443),
            SplitLaneResolution::Primary
        );

        // 3. Port 53 and 853 REDLINE: MUST NEVER route via SplitLaneTarget::Direct
        assert_eq!(
            resolve_split_lane_for_flow(&state, &cfg, &rule, "git.exe", true, Some("dns.google"), 53),
            SplitLaneResolution::Primary
        );
        assert_eq!(
            resolve_split_lane_for_flow(&state, &cfg, &rule, "git.exe", true, Some("dns.google"), 853),
            SplitLaneResolution::Primary
        );

        // 4. Built-in domain preset routes to KS split target port
        match resolve_split_lane_for_flow(&state, &cfg, &rule, "cursor.exe", false, Some("static.crates.io"), 443) {
            SplitLaneResolution::Matched { lane_id, proxy, traffic_target, .. } => {
                assert_eq!(lane_id, lane_ks_good_id);
                assert_eq!(proxy.port, 31070);
                assert_eq!(traffic_target.as_deref(), Some("BulkProxy"));
            }
            other => panic!("expected Matched BulkProxy, got {other:?}"),
        }

        // 5. KS fail-closed when matched Proxy target is missing/stale
        match resolve_split_lane_for_flow(&state, &cfg, &rule, "cursor.exe", false, Some("dl.stale.example.com"), 443) {
            SplitLaneResolution::Blocked { lane_id, is_kill_switch_drop, .. } => {
                assert_eq!(lane_id, lane_ks_stale_id);
                assert!(is_kill_switch_drop);
            }
            other => panic!("expected KS Blocked, got {other:?}"),
        }

        // 6. KS fail-closed when split lane is in mihomo_direct_blocked_rules (group switched to DIRECT)
        state
            .mihomo_direct_blocked_rules
            .write()
            .unwrap()
            .insert(lane_ks_good_id, "Group selected DIRECT".into());
        match resolve_split_lane_for_flow(&state, &cfg, &rule, "cursor.exe", false, Some("static.crates.io"), 443) {
            SplitLaneResolution::Blocked { lane_id, is_kill_switch_drop, .. } => {
                assert_eq!(lane_id, lane_ks_good_id);
                assert!(is_kill_switch_drop);
            }
            other => panic!("expected KS Blocked on direct_blocked_rules, got {other:?}"),
        }
        state.mihomo_direct_blocked_rules.write().unwrap().clear();

        // 7. BuiltinAuto with allow_quic=true routes to mihomo_quic_rules_port
        match resolve_split_lane_for_flow(&state, &cfg, &rule, "curl.exe", true, Some("example.com"), 443) {
            SplitLaneResolution::Matched { lane_id, proxy, traffic_target, .. } => {
                assert_eq!(lane_id, lane_auto_id);
                assert_eq!(proxy.port, 31060);
                assert_eq!(traffic_target, None);
            }
            other => panic!("expected Matched BuiltinAuto, got {other:?}"),
        }

        // 8. TCP flow revocation when split_lanes change
        *state.config.write().unwrap() = cfg.clone();
        state.health.write().unwrap().insert(
            BUILTIN_MIHOMO_PROXY_ID,
            ProxyHealthStatus {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                healthy: true,
                latency_ms: Some(10),
                last_checked_ms: 1,
                last_error: None,
            },
        );
        let fake_flow = NatFlowEntry {
            flow_id: 1,
            orig_dst_port: 443,
            pid: 999_999, // non-live PID falls back to cfg.rules check
            process_name: "git.exe".into(),
            process_path: "c:\\git\\git.exe".into(),
            root_process_name: Some("cursor.exe".into()),
            rule_id,
            rule_name: "Cursor".into(),
            rule_match_mode: MatchMode::ProcessName,
            rule_pattern: "cursor.exe".into(),
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            mihomo_target: Some("PrimaryGroup".into()),
            upstream_fingerprint: None,
            kill_switch: true,
            ks_strict_epoch: 0,
            direct_dns_port: None,
            is_fake_ip_fallback: false,
            preset_id: None,
            process_creation_time: 0,
            if_idx: 0,
            sub_if_idx: 0,
            created_at: Instant::now(),
            lifecycle: Arc::new(FlowLifecycleState::new_attached()),
        };
        let active_split = ActiveSplitLaneState {
            lane_id: lane_direct_id,
            target: SplitLaneTarget::Direct,
            proxy_port: 31050,
            upstream_fingerprint: None,
        };
        assert!(is_relayed_tcp_flow_still_authorized(
            &state,
            &fake_flow,
            Ipv4Addr::new(1, 1, 1, 1),
            Some("github.com"),
            Some(&active_split),
        ));
        // Changing split_direct port revokes active split flow immediately
        *state.mihomo_split_direct_port.write().unwrap() = Some(31051);
        assert!(!is_relayed_tcp_flow_still_authorized(
            &state,
            &fake_flow,
            Ipv4Addr::new(1, 1, 1, 1),
            Some("github.com"),
            Some(&active_split),
        ));
    }

    #[test]
    fn run_session_tcp_flow_remains_authorized_under_relayed_split_lane_check() {
        let state = make_forward_test_state();
        let mut cfg = AppConfig::default();
        cfg.engine_enabled = true;
        *state.config.write().unwrap() = cfg;
        *state.mihomo_proxy.write().unwrap() = Some(ProxyServerConfig {
            id: BUILTIN_MIHOMO_PROXY_ID,
            name: "Mihomo".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 31000,
            username: Some("u".into()),
            password: Some("p".into()),
            udp_enabled: true,
            tls: false,
            tls_server_name: None,
            probe_target: None,
        });
        state.health.write().unwrap().insert(
            BUILTIN_MIHOMO_PROXY_ID,
            ProxyHealthStatus {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                healthy: true,
                latency_ms: Some(5),
                last_checked_ms: 1,
                last_error: None,
            },
        );

        let cur_pid = std::process::id();
        let live = crate::process_tree::query_live_process(cur_pid)
            .expect("query current process for run session test");
        let sid = antlane_common::new_run_session_id();
        assert!(is_run_session_id(sid));
        let run_rule = AppRule {
            id: sid,
            name: "RunSession".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: live.exe_name.clone(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: vec![],
            exit_guard: None,
            process_filter: None,
        };
        state.process_tree.register_run_session(
            crate::process_tree::EphemeralRunSession {
                session_id: sid,
                root_pid: cur_pid,
                root_creation_time: live.creation_time,
                root_exe_path: live.exe_path.clone(),
                root_exe_name: live.exe_name.clone(),
                rule: run_rule,
                owner_client_pid: cur_pid,
                owner_client_creation_time: live.creation_time,
                owner_sid: vec![1, 2, 3, 4],
                detached: false,
                shim_name: None,
                created_at: Instant::now(),
            },
        );

        let flow = NatFlowEntry {
            flow_id: 99,
            orig_dst_port: 443,
            pid: cur_pid,
            process_name: live.exe_name.clone(),
            process_path: live.exe_path.clone(),
            root_process_name: None,
            rule_id: sid,
            rule_name: "RunSession".into(),
            rule_match_mode: MatchMode::ProcessName,
            rule_pattern: live.exe_name.to_ascii_lowercase(),
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            mihomo_target: None,
            upstream_fingerprint: None,
            kill_switch: false,
            ks_strict_epoch: 0,
            direct_dns_port: None,
            is_fake_ip_fallback: false,
            preset_id: None,
            process_creation_time: 0,
            if_idx: 0,
            sub_if_idx: 0,
            created_at: Instant::now(),
            lifecycle: Arc::new(FlowLifecycleState::new_attached()),
        };

        // Ephemeral run session is NOT in cfg.rules, yet active TCP flow MUST stay authorized.
        assert!(is_relayed_tcp_flow_still_authorized(
            &state,
            &flow,
            Ipv4Addr::new(1, 1, 1, 1),
            Some("example.com"),
            None,
        ));

        // Unexpected split-lane metadata on a run-session flow is rejected.
        let bogus_split = ActiveSplitLaneState {
            lane_id: Uuid::new_v4(),
            target: SplitLaneTarget::Direct,
            proxy_port: 31050,
            upstream_fingerprint: None,
        };
        assert!(!is_relayed_tcp_flow_still_authorized(
            &state,
            &flow,
            Ipv4Addr::new(1, 1, 1, 1),
            Some("example.com"),
            Some(&bogus_split),
        ));

        // A flow referencing a different / ended run session ID is rejected.
        let mut ended_flow = flow.clone();
        ended_flow.rule_id = antlane_common::new_run_session_id();
        assert!(!is_relayed_tcp_flow_still_authorized(
            &state,
            &ended_flow,
            Ipv4Addr::new(1, 1, 1, 1),
            Some("example.com"),
            None,
        ));

        // Disabling the engine immediately revokes the active run-session flow.
        state.config.write().unwrap().engine_enabled = false;
        assert!(!is_relayed_tcp_flow_still_authorized(
            &state,
            &flow,
            Ipv4Addr::new(1, 1, 1, 1),
            Some("example.com"),
            None,
        ));
    }

    #[test]
    fn udp_relays_coexist_across_primary_and_split_lane_ports_on_same_socket() {
        let state = make_forward_test_state();
        let client_ip = Ipv4Addr::new(192, 168, 1, 20);
        let client_port = 54321u16;
        let pid = 7777u32;
        let rule_id = Uuid::new_v4();

        let socket_7777 = UdpSocketKey {
            client_ip,
            client_port,
            pid,
        };
        let socket_8888 = UdpSocketKey {
            client_ip,
            client_port,
            pid: 8888,
        };
        let primary_key = UdpSessionKey {
            socket: socket_7777,
            lane: UdpOutboundLaneKey {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                proxy_port: 31001,
            },
        };
        let split_key = UdpSessionKey {
            socket: socket_7777,
            lane: UdpOutboundLaneKey {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                proxy_port: 31050,
            },
        };
        let other_pid_key = UdpSessionKey {
            socket: socket_8888,
            lane: UdpOutboundLaneKey {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                proxy_port: 31001,
            },
        };

        let make_route = |p_pid: u32, port: u16| UdpRelayRouteKey {
            pid: p_pid,
            is_fake_ip: false,
            rule_id,
            roots_epoch: 1,
            ks_strict_epoch: 0,
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            proxy_host: "127.0.0.1".into(),
            proxy_port: port,
            proxy_username: Some("u".into()),
            proxy_password: Some("p".into()),
        };

        let (tx_primary, mut rx_primary) = mpsc::channel(4);
        let (tx_split, mut rx_split) = mpsc::channel(4);
        let (tx_other, _rx_other) = mpsc::channel(4);

        insert_udp_relay(
            &state,
            primary_key,
            UdpRelayChannel::new(1, make_route(pid, 31001), tx_primary).0,
        );
        insert_udp_relay(
            &state,
            split_key,
            UdpRelayChannel::new(2, make_route(pid, 31050), tx_split).0,
        );
        insert_udp_relay(
            &state,
            other_pid_key,
            UdpRelayChannel::new(3, make_route(8888, 31001), tx_other).0,
        );

        // Two-level index stores both lanes under ONE outer socket bucket for PID 7777.
        assert_eq!(state.udp_relays.len(), 2);
        assert_eq!(state.udp_relays.get(&socket_7777).unwrap().len(), 2);

        // Both primary and split-lane relays reuse independently on the same socket.
        assert!(try_reuse_udp_relay(
            &state,
            &primary_key,
            &make_route(pid, 31001),
            (Ipv4Addr::new(1, 1, 1, 1), 443, b"primary".to_vec())
        )
        .is_ok());
        assert!(try_reuse_udp_relay(
            &state,
            &split_key,
            &make_route(pid, 31050),
            (Ipv4Addr::new(8, 8, 8, 8), 443, b"split".to_vec())
        )
        .is_ok());
        assert_eq!(rx_primary.try_recv().unwrap().2, b"primary");
        assert_eq!(rx_split.try_recv().unwrap().2, b"split");

        // Removing a single lane preserves the sibling lane; removing the last lane drops the outer bucket.
        remove_udp_relay_if_matching(&state, &split_key, 2);
        assert_eq!(state.udp_relays.get(&socket_7777).unwrap().len(), 1);
        assert!(state
            .udp_relays
            .get(&socket_7777)
            .unwrap()
            .contains_key(&primary_key.lane));
        remove_udp_relay_if_matching(&state, &primary_key, 1);
        assert!(
            !state.udp_relays.contains_key(&socket_7777),
            "emptied outer socket bucket must be removed immediately"
        );
        assert!(state.udp_relays.contains_key(&socket_8888));

        // Re-insert both lanes on socket_7777 and verify O(1) socket-level removal leaves other sockets intact.
        let (tx_p2, _rx_p2) = mpsc::channel(4);
        let (tx_s2, _rx_s2) = mpsc::channel(4);
        insert_udp_relay(
            &state,
            primary_key,
            UdpRelayChannel::new(4, make_route(pid, 31001), tx_p2).0,
        );
        insert_udp_relay(
            &state,
            split_key,
            UdpRelayChannel::new(5, make_route(pid, 31050), tx_s2).0,
        );
        remove_udp_relays_for_socket(&state, &socket_7777);
        assert!(!state.udp_relays.contains_key(&socket_7777));
        assert!(state.udp_relays.contains_key(&socket_8888));

        // Background idle pruning removes expired lanes and drops emptied buckets cleanly.
        let stale_ts = Instant::now() - Duration::from_secs(120);
        if let Some(mut bucket) = state.udp_relays.get_mut(&socket_8888) {
            bucket.get_mut(&other_pid_key.lane).unwrap().last_active = stale_ts;
        }
        state.prune_idle_udp_relays(Instant::now(), Duration::from_secs(65));
        assert!(state.udp_relays.is_empty());
    }

    #[test]
    fn exit_guard_failover_block_split_lane_dns_and_cache_invalidation() {
        use antlane_common::{
            AppSplitLaneRule, SplitLaneCombineMode, SplitLaneMatchCriteria, SplitLaneTarget,
        };
        struct LocalNoopSink;
        impl EventSink for LocalNoopSink {
            fn emit(&self, _ev: ConnectionEvent) {}
        }
        let rule_id = Uuid::new_v4();
        let lane_id = Uuid::new_v4();
        let rule = AppRule {
            id: rule_id,
            name: "Cursor".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "cursor.exe".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: Some("US-Primary".into()),
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: vec![AppSplitLaneRule {
                id: lane_id,
                name: "Crates".into(),
                enabled: true,
                criteria: SplitLaneMatchCriteria {
                    child_processes: vec![],
                    domains: vec!["+.crates.io".into()],
                    domain_presets: vec![],
                    combine_mode: SplitLaneCombineMode::Any,
                },
                target: SplitLaneTarget::Direct,
            }],
            exit_guard: None,
            process_filter: None,
        };
        let cfg = AppConfig {
            engine_enabled: true,
            rules: vec![rule.clone()],
            ..AppConfig::default()
        };
        let (policy_tx, policy_rx) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(cfg.clone()),
            health: RwLock::new(std::collections::HashMap::from([(
                BUILTIN_MIHOMO_PROXY_ID,
                ProxyHealthStatus {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                    healthy: true,
                    latency_ms: Some(10),
                    last_checked_ms: 1,
                    last_error: None,
                },
            )])),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(LocalNoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(Some(ProxyServerConfig {
                id: BUILTIN_MIHOMO_PROXY_ID,
                name: "Mihomo".into(),
                protocol: ProxyProtocol::Socks5,
                host: "127.0.0.1".into(),
                port: 30000,
                username: None,
                password: None,
                udp_enabled: true,
                probe_target: None,
                tls: false,
                tls_server_name: None,
            })),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::from([
                ("US-Primary".to_string(), 30001),
                ("JP-Backup".to_string(), 30002),
            ])),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(Some(30010)),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::from([
                ("US-Primary".to_string(), 30101),
                ("JP-Backup".to_string(), 30102),
            ])),
            mihomo_split_direct_port: RwLock::new(Some(30200)),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(1),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(None),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
        };

        let pid_a = u32::MAX - 1;
        let pid_b = u32::MAX - 5;
        let pid_non_ks = u32::MAX - 9;

        // Pre-populate bypass caches to verify set_exit_guard_effects invalidates them
        state.tcp_bypass.insert(
            (
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                10000,
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                443,
            ),
            Instant::now(),
        );
        state.ipv6_udp_bypass.insert(
            (Ipv6Addr::LOCALHOST, 10001, Ipv6Addr::LOCALHOST, 443),
            (pid_a, 0, 1000),
        );

        // 1. Allow -> primary resolves to US-Primary KS port 30101
        let p_allow = state
            .resolve_proxy_for_rule(
                BUILTIN_MIHOMO_PROXY_ID,
                rule.mihomo_target.as_deref(),
                rule_id,
                true,
                false,
                &cfg,
            )
            .unwrap();
        assert_eq!(p_allow.port, 30101);

        // 2. Transition to Failover { JP-Backup } -> clears bypass caches, bumps policy_tx, routes primary to 30102,
        //    while Split-Lane continues using its own secondary lane (30200)!
        let changed = state.set_exit_guard_effects(std::collections::HashMap::from([(
            rule_id,
            RuleExitGuardRuntimeEffect::Failover {
                target: "JP-Backup".into(),
            },
        )]));
        assert_eq!(changed, vec![rule_id]);
        assert!(state.tcp_bypass.is_empty());
        assert!(state.ipv6_udp_bypass.is_empty());
        assert_eq!(*policy_rx.borrow(), 1);

        let p_failover = state
            .resolve_proxy_for_rule(
                BUILTIN_MIHOMO_PROXY_ID,
                rule.mihomo_target.as_deref(),
                rule_id,
                true,
                false,
                &cfg,
            )
            .unwrap();
        assert_eq!(p_failover.port, 30102);

        let split_during_failover = resolve_split_lane_for_flow(
            &state,
            &cfg,
            &rule,
            "cargo.exe",
            true,
            Some("static.crates.io"),
            443,
        );
        assert!(matches!(
            split_during_failover,
            SplitLaneResolution::Matched { proxy, .. } if proxy.port == 30200
        ));

        // 3. Transition to Block -> blocks primary proxy (None), blocks Split-Lane, AND forces DNS 53/853 rule_direct_blocked!
        let changed_block = state.set_exit_guard_effects(std::collections::HashMap::from([(
            rule_id,
            RuleExitGuardRuntimeEffect::Block {
                reason: "IP risk too high".into(),
            },
        )]));
        assert_eq!(changed_block, vec![rule_id]);
        assert_eq!(*policy_rx.borrow(), 2);

        assert!(state
            .resolve_proxy_for_rule(
                BUILTIN_MIHOMO_PROXY_ID,
                rule.mihomo_target.as_deref(),
                rule_id,
                true,
                false,
                &cfg,
            )
            .is_none());

        let split_during_block = resolve_split_lane_for_flow(
            &state,
            &cfg,
            &rule,
            "cargo.exe",
            true,
            Some("static.crates.io"),
            443,
        );
        assert!(matches!(split_during_block, SplitLaneResolution::Blocked { .. }));

        let resolved_proc = ResolvedProcess {
            pid: pid_a,
            exe_path: r"C:\Apps\cursor.exe".into(),
            exe_name: "cursor.exe".into(),
            rule: rule.clone(),
            preset_id: None,
            root_process_name: None,
            root_pid: None,
            root_process_path: None,
            shim_name: None,
            inheritance_source: LineageInheritanceSource::DirectMatch,
            creation_time: 0,
        };
        let dns_pol = evaluate_effective_dns_policy(&state, &cfg, pid_a, Some(&resolved_proc));
        assert!(dns_pol.rule_direct_blocked);
        assert!(dns_pol.kill_switch);

        // 4. Non-KS rule with Exit Guard Block MUST ALSO hard-block DNS 53 (IPv4 & IPv6) and DoT 853!
        let mut non_ks_rule = rule.clone();
        non_ks_rule.kill_switch = false;
        let non_ks_proc = ResolvedProcess {
            pid: pid_non_ks,
            exe_path: r"C:\Apps\cursor.exe".into(),
            exe_name: "cursor.exe".into(),
            rule: non_ks_rule,
            preset_id: None,
            root_process_name: None,
            root_pid: None,
            root_process_path: None,
            shim_name: None,
            inheritance_source: LineageInheritanceSource::DirectMatch,
            creation_time: 0,
        };
        let non_ks_dns_pol =
            evaluate_effective_dns_policy(&state, &cfg, pid_non_ks, Some(&non_ks_proc));
        assert!(non_ks_dns_pol.rule_direct_blocked);
        assert!(non_ks_dns_pol.kill_switch);
        let healthy_dns_state = RuntimeDnsState {
            scope: DnsProxyScope::ControlledApps,
            enhanced_mode: DnsEnhancedMode::RedirHost,
            block_dot_853: true,
            fail_closed: false,
            dns_port: Some(15353),
            mihomo_healthy: true,
            bootstrap_ips: Default::default(),
        };
        assert_eq!(
            decide_ipv4_dns_53(
                &healthy_dns_state,
                non_ks_dns_pol.action.as_ref(),
                non_ks_dns_pol.kill_switch,
                non_ks_dns_pol.rule_direct_blocked,
            ),
            DnsPort53Decision::BlockKillSwitch
        );
        assert_eq!(
            should_block_dot_853(
                &healthy_dns_state,
                non_ks_dns_pol.action.as_ref(),
                non_ks_dns_pol.kill_switch,
                non_ks_dns_pol.rule_direct_blocked,
            ),
            Some("KILL_SWITCH_DROP")
        );
        assert_eq!(
            should_block_ipv6_dns_53_decision(
                &healthy_dns_state,
                non_ks_dns_pol.action.as_ref(),
                non_ks_dns_pol.kill_switch,
                non_ks_dns_pol.rule_direct_blocked,
            ),
            Some("KILL_SWITCH_DROP")
        );

        // 5. Block.reason churn MUST update stored reason in place WITHOUT bumping policy_tx or clearing caches!
        state.tcp_bypass.insert(
            (
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                20000,
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                443,
            ),
            Instant::now(),
        );
        let policy_epoch_before_churn = *policy_rx.borrow();
        let churn_changed = state.set_exit_guard_effects(std::collections::HashMap::from([(
            rule_id,
            RuleExitGuardRuntimeEffect::Block {
                reason: "IP risk too high (attempt 3)".into(),
            },
        )]));
        assert!(churn_changed.is_empty());
        assert_eq!(*policy_rx.borrow(), policy_epoch_before_churn);
        assert!(!state.tcp_bypass.is_empty());
        assert_eq!(
            state.exit_guard_block_reason(rule_id).as_deref(),
            Some("IP risk too high (attempt 3)")
        );

        // 6. Per-rule revocation isolation: Rule A Allow -> Failover / Block revokes ONLY Rule A's TCP & UDP
        //    flows while Rule B's active TCP & UDP flows stay authorized and untouched!
        let rule_b_id = Uuid::new_v4();
        let rule_b = AppRule {
            id: rule_b_id,
            name: "OtherApp".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "other.exe".into(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: Some("US-Primary".into()),
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        };
        {
            let mut w = state.config.write().unwrap();
            w.rules.push(rule_b.clone());
        }
        state.set_exit_guard_effects(std::collections::HashMap::new());

        let dst_ip = Ipv4Addr::new(93, 184, 216, 34);
        let flow_a = NatFlowEntry {
            flow_id: 101,
            orig_dst_port: 443,
            if_idx: 1,
            sub_if_idx: 0,
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            rule_id,
            rule_name: rule.name.clone(),
            mihomo_target: Some("US-Primary".into()),
            upstream_fingerprint: None,
            rule_match_mode: MatchMode::ProcessName,
            rule_pattern: "cursor.exe".into(),
            pid: pid_a,
            process_name: "cursor.exe".into(),
            process_path: r"C:\Apps\cursor.exe".into(),
            root_process_name: None,
            direct_dns_port: None,
            is_fake_ip_fallback: false,
            preset_id: None,
            process_creation_time: 0,
            kill_switch: true,
            ks_strict_epoch: 1,
            created_at: Instant::now(),
            lifecycle: Arc::new(FlowLifecycleState::new()),
        };
        let flow_b = NatFlowEntry {
            flow_id: 102,
            orig_dst_port: 443,
            if_idx: 1,
            sub_if_idx: 0,
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            rule_id: rule_b_id,
            rule_name: rule_b.name.clone(),
            mihomo_target: Some("US-Primary".into()),
            upstream_fingerprint: None,
            rule_match_mode: MatchMode::ProcessName,
            rule_pattern: "other.exe".into(),
            pid: pid_b,
            process_name: "other.exe".into(),
            process_path: r"C:\Apps\other.exe".into(),
            root_process_name: None,
            direct_dns_port: None,
            is_fake_ip_fallback: false,
            preset_id: None,
            process_creation_time: 0,
            kill_switch: false,
            ks_strict_epoch: 1,
            created_at: Instant::now(),
            lifecycle: Arc::new(FlowLifecycleState::new()),
        };

        // Insert UDP policies & relays for both Rule A and Rule B
        let udp_key_a = UdpPolicyKey {
            local_ip: Ipv4Addr::LOCALHOST,
            local_port: 51001,
            remote_ip: dst_ip,
            remote_port: 443,
        };
        let udp_key_b = UdpPolicyKey {
            local_ip: Ipv4Addr::LOCALHOST,
            local_port: 51002,
            remote_ip: dst_ip,
            remote_port: 443,
        };
        let make_udp_pol = |rid: Uuid, pid: u32, name: &str| UdpBindPolicy {
            pid,
            process_name: name.into(),
            process_path: format!(r"C:\Apps\{name}"),
            root_process_name: None,
            rule_id: rid,
            rule_name: name.into(),
            mihomo_target: Some("US-Primary".into()),
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            kill_switch: false,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            target_exempt_direct: false,
            preset_id: None,
            process_creation_time: 0,
            event_logged: false,
            roots_epoch: 0,
            created_at: Instant::now(),
            last_active_ms: 0,
        };
        state
            .udp_policies
            .insert(udp_key_a, make_udp_pol(rule_id, pid_a, "cursor.exe"));
        state
            .udp_policies
            .insert(udp_key_b, make_udp_pol(rule_b_id, pid_b, "other.exe"));
        let (tx_a, _rx_a) = mpsc::channel(1);
        let (tx_b, _rx_b) = mpsc::channel(1);
        let sock_a = UdpSocketKey {
            client_ip: Ipv4Addr::LOCALHOST,
            client_port: 51001,
            pid: pid_a,
        };
        let sock_b = UdpSocketKey {
            client_ip: Ipv4Addr::LOCALHOST,
            client_port: 51002,
            pid: pid_b,
        };
        let lane_key = UdpOutboundLaneKey {
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            proxy_port: 30001,
        };
        let make_relay = |rid: Uuid, pid: u32, tx| {
            UdpRelayChannel::new(
                pid as u64,
                UdpRelayRouteKey {
                    pid,
                    is_fake_ip: false,
                    rule_id: rid,
                    roots_epoch: 0,
                    ks_strict_epoch: 1,
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                    proxy_host: "127.0.0.1".into(),
                    proxy_port: 30001,
                    proxy_username: None,
                    proxy_password: None,
                },
                tx,
            )
            .0
        };
        state.udp_relays.insert(
            sock_a,
            std::collections::HashMap::from([(lane_key, make_relay(rule_id, pid_a, tx_a))]),
        );
        state.udp_relays.insert(
            sock_b,
            std::collections::HashMap::from([(lane_key, make_relay(rule_b_id, pid_b, tx_b))]),
        );

        // Insert per-rule dns_inflight entries + global dns_ech_cache entry to verify selective eviction
        let make_dns_inflight = |rid: Option<Uuid>| DnsInflightEntry {
            orig_tx_id: 42,
            expected_dns_port: 15353,
            client_ip: Ipv4Addr::LOCALHOST,
            client_port: 53000,
            orig_dns_ip: Ipv4Addr::new(8, 8, 8, 8),
            orig_dns_port: 53,
            if_idx: 1,
            sub_if_idx: 0,
            reply_outbound: false,
            rule_id: rid,
            created_at: Instant::now(),
        };
        state.dns_inflight.insert(1001, make_dns_inflight(Some(rule_id)));
        state
            .dns_inflight
            .insert(1002, make_dns_inflight(Some(rule_b_id)));
        state.dns_inflight.insert(1003, make_dns_inflight(None));
        state.dns_ech_cache.ech_public_names.insert(
            "cloudflare-ech.com".into(),
            Instant::now() + Duration::from_secs(60),
        );

        assert!(is_tcp_flow_still_authorized(&state, &flow_a, dst_ip));
        assert!(is_tcp_flow_still_authorized(&state, &flow_b, dst_ip));

        // Rule A Allow -> Failover: ONLY Rule A's TCP flow, UDP relay/policy & dns_inflight are revoked;
        // Rule B's TCP/UDP/dns_inflight, system dns_inflight, and global dns_ech_cache stay untouched!
        let fail_changed = state.set_exit_guard_effects(std::collections::HashMap::from([(
            rule_id,
            RuleExitGuardRuntimeEffect::Failover {
                target: "JP-Backup".into(),
            },
        )]));
        assert_eq!(fail_changed, vec![rule_id]);
        assert!(!is_tcp_flow_still_authorized(&state, &flow_a, dst_ip));
        assert!(!is_relayed_tcp_flow_still_authorized(
            &state, &flow_a, dst_ip, None, None
        ));
        assert!(is_tcp_flow_still_authorized(&state, &flow_b, dst_ip));
        assert!(is_relayed_tcp_flow_still_authorized(
            &state, &flow_b, dst_ip, None, None
        ));
        assert!(!state.udp_policies.contains_key(&udp_key_a));
        assert!(state.udp_policies.contains_key(&udp_key_b));
        assert!(!state.udp_relays.contains_key(&sock_a));
        assert!(state.udp_relays.contains_key(&sock_b));
        assert!(!state.dns_inflight.contains_key(&1001));
        assert!(state.dns_inflight.contains_key(&1002));
        assert!(state.dns_inflight.contains_key(&1003));
        assert!(state.dns_ech_cache.is_ech_public_name("cloudflare-ech.com"));

        // Rule A Failover -> Block: Rule A stays revoked while Rule B STILL stays authorized & untouched!
        let blk_changed = state.set_exit_guard_effects(std::collections::HashMap::from([(
            rule_id,
            RuleExitGuardRuntimeEffect::Block {
                reason: "tripped".into(),
            },
        )]));
        assert_eq!(blk_changed, vec![rule_id]);
        assert!(!is_tcp_flow_still_authorized(&state, &flow_a, dst_ip));
        assert!(!is_relayed_tcp_flow_still_authorized(
            &state, &flow_a, dst_ip, None, None
        ));
        assert!(is_tcp_flow_still_authorized(&state, &flow_b, dst_ip));
        assert!(is_relayed_tcp_flow_still_authorized(
            &state, &flow_b, dst_ip, None, None
        ));
        assert!(state.udp_policies.contains_key(&udp_key_b));
        assert!(state.udp_relays.contains_key(&sock_b));
        assert!(state.dns_inflight.contains_key(&1002));
        assert!(state.dns_inflight.contains_key(&1003));
        assert!(state.dns_ech_cache.is_ech_public_name("cloudflare-ech.com"));
    }

    #[tokio::test]
    async fn udp_relay_cancellation_discards_queued_packets_immediately() {
        let (tx, mut rx) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(128);
        let rule_id = Uuid::new_v4();
        let (channel, mut cancel_rx) = UdpRelayChannel::new(
            77,
            UdpRelayRouteKey {
                pid: u32::MAX - 13,
                is_fake_ip: false,
                rule_id,
                roots_epoch: 0,
                ks_strict_epoch: 1,
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                proxy_host: "127.0.0.1".into(),
                proxy_port: 30101,
                proxy_username: None,
                proxy_password: None,
            },
            tx.clone(),
        );

        // Enqueue multiple datagrams into the bounded MPSC queue before cancellation
        for i in 0..5u8 {
            tx.try_send((Ipv4Addr::new(1, 1, 1, 1), 443, vec![i; 16]))
                .unwrap();
        }
        // Keep a clone of `tx` alive to prove termination comes from explicit cancellation,
        // NOT from `rx.recv()` returning `None` after draining!
        let _keep_tx_alive = tx;

        // Explicit policy revocation calls `cancel()` before dropping the channel
        channel.cancel();
        drop(channel);

        let forwarded = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let forwarded_task = Arc::clone(&forwarded);
        let worker = tokio::spawn(async move {
            let mut prefer_inbound = false;
            loop {
                match next_udp_relay_step_fair(
                    &mut cancel_rx,
                    &mut rx,
                    std::future::pending::<()>(),
                    std::future::pending::<()>(),
                    &mut prefer_inbound,
                )
                .await
                {
                    UdpRelayStep::Cancelled | UdpRelayStep::ControlClosed => break,
                    UdpRelayStep::Outbound(Some(_)) => {
                        forwarded_task.fetch_add(1, Ordering::SeqCst);
                    }
                    UdpRelayStep::Outbound(None) => break,
                    UdpRelayStep::Inbound(()) => {}
                }
            }
        });

        tokio::time::timeout(Duration::from_millis(500), worker)
            .await
            .expect("cancelled UDP relay worker must exit immediately")
            .unwrap();
        assert_eq!(
            forwarded.load(Ordering::SeqCst),
            0,
            "queued MPSC packets must be discarded immediately on explicit policy revocation"
        );
    }

    #[tokio::test]
    async fn udp_relay_graceful_close_drains_queued_packets_before_exit() {
        let (tx, mut rx) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(128);
        let rule_id = Uuid::new_v4();
        let (channel, mut cancel_rx) = UdpRelayChannel::new(
            78,
            UdpRelayRouteKey {
                pid: u32::MAX - 17,
                is_fake_ip: false,
                rule_id,
                roots_epoch: 0,
                ks_strict_epoch: 1,
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                proxy_host: "127.0.0.1".into(),
                proxy_port: 30101,
                proxy_username: None,
                proxy_password: None,
            },
            tx.clone(),
        );

        // Enqueue 5 datagrams before graceful socket close (e.g. remove_udp_flows_for_socket)
        for i in 0..5u8 {
            tx.try_send((Ipv4Addr::new(1, 1, 1, 1), 443, vec![i]))
                .unwrap();
        }
        // Drop both `tx` and `channel` WITHOUT calling `channel.cancel()`
        drop(tx);
        drop(channel);

        let forwarded = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let forwarded_task = Arc::clone(&forwarded);
        let worker = tokio::spawn(async move {
            let mut prefer_inbound = false;
            loop {
                match next_udp_relay_step_fair(
                    &mut cancel_rx,
                    &mut rx,
                    std::future::pending::<()>(),
                    std::future::pending::<()>(),
                    &mut prefer_inbound,
                )
                .await
                {
                    UdpRelayStep::Cancelled | UdpRelayStep::ControlClosed => break,
                    UdpRelayStep::Outbound(Some((_, _, data))) => {
                        forwarded_task.lock().unwrap().push(data[0]);
                    }
                    UdpRelayStep::Outbound(None) => break,
                    UdpRelayStep::Inbound(()) => {}
                }
            }
        });

        tokio::time::timeout(Duration::from_millis(500), worker)
            .await
            .expect("gracefully closed UDP relay worker must exit after draining queue")
            .unwrap();
        assert_eq!(
            *forwarded.lock().unwrap(),
            vec![0, 1, 2, 3, 4],
            "graceful socket close must drain and forward all 5 queued datagrams before exiting"
        );
    }

    #[tokio::test]
    async fn udp_relay_close_then_exit_guard_block_and_global_clear_cancel_draining_tasks() {
        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let rule_id = Uuid::new_v4();
        let cfg = AppConfig::default();
        let (policy_tx, _policy_rx) = tokio::sync::watch::channel(0u64);
        let state = Arc::new(SharedInterceptorState {
            config: RwLock::new(cfg),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(true),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(1),
            next_flow_id: AtomicU64::new(1),
            self_pid: 1,
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(1),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(None),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(None),
            dns_ech_cache: DnsEchCache::default(),
        });

        let make_route = |rid: Uuid, pid: u32| UdpRelayRouteKey {
            pid,
            is_fake_ip: false,
            rule_id: rid,
            roots_epoch: 0,
            ks_strict_epoch: 1,
            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            proxy_host: "127.0.0.1".into(),
            proxy_port: 30101,
            proxy_username: None,
            proxy_password: None,
        };

        // 1. Graceful socket close WITHOUT revocation: drains all 5 packets and cleans up active_udp_relay_tasks (zero leak)
        {
            let client_ip = Ipv4Addr::LOCALHOST;
            let client_port = 52001;
            let pid = u32::MAX - 21;
            let key = UdpSessionKey {
                socket: UdpSocketKey {
                    client_ip,
                    client_port,
                    pid,
                },
                lane: UdpOutboundLaneKey {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                    proxy_port: 30101,
                },
            };
            let created = state.snapshot_udp_revoke_epochs(rule_id);
            let (tx, mut rx) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(128);
            for i in 0..5u8 {
                tx.try_send((Ipv4Addr::new(1, 1, 1, 1), 443, vec![i]))
                    .unwrap();
            }
            let (ch, mut cancel_rx) = UdpRelayChannel::new(501, make_route(rule_id, pid), tx);
            let reg_guard = state
                .register_udp_relay_task(501, rule_id, ch.cancel_sender(), created)
                .expect("fresh registration should succeed");
            insert_udp_relay(&state, key, ch);
            assert!(state.active_udp_relay_tasks.contains_key(&501));

            // Normal socket close removes from udp_relays without cancelling
            state.remove_udp_flows_for_socket(client_port, IpAddr::V4(client_ip), pid);
            assert!(!state.udp_relays.contains_key(&key.socket));
            assert!(state.active_udp_relay_tasks.contains_key(&501));

            let forwarded = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
            let forwarded_task = Arc::clone(&forwarded);
            let worker = tokio::spawn(async move {
                let _guard = reg_guard;
                let mut prefer_inbound = false;
                loop {
                    match next_udp_relay_step_fair(
                        &mut cancel_rx,
                        &mut rx,
                        std::future::pending::<()>(),
                        std::future::pending::<()>(),
                        &mut prefer_inbound,
                    )
                    .await
                    {
                        UdpRelayStep::Cancelled | UdpRelayStep::ControlClosed => break,
                        UdpRelayStep::Outbound(Some((_, _, data))) => {
                            forwarded_task.lock().unwrap().push(data[0]);
                        }
                        UdpRelayStep::Outbound(None) => break,
                        UdpRelayStep::Inbound(()) => {}
                    }
                }
            });
            tokio::time::timeout(Duration::from_millis(500), worker)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(*forwarded.lock().unwrap(), vec![0, 1, 2, 3, 4]);
            assert!(
                state.active_udp_relay_tasks.is_empty(),
                "RAII guard must remove task from active_udp_relay_tasks on exit"
            );
        }

        // 2. Close-then-block: normal socket close detaches from udp_relays, then Exit Guard Block
        //    revokes the draining task via active_udp_relay_tasks so 0 remaining packets are forwarded!
        {
            let client_ip = Ipv4Addr::LOCALHOST;
            let client_port = 52002;
            let pid = u32::MAX - 25;
            let key = UdpSessionKey {
                socket: UdpSocketKey {
                    client_ip,
                    client_port,
                    pid,
                },
                lane: UdpOutboundLaneKey {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                    proxy_port: 30101,
                },
            };
            let created = state.snapshot_udp_revoke_epochs(rule_id);
            let (tx, mut rx) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(128);
            for i in 0..5u8 {
                tx.try_send((Ipv4Addr::new(1, 1, 1, 1), 443, vec![i]))
                    .unwrap();
            }
            let (ch, mut cancel_rx) = UdpRelayChannel::new(502, make_route(rule_id, pid), tx);
            let reg_guard = state
                .register_udp_relay_task(502, rule_id, ch.cancel_sender(), created)
                .expect("fresh registration should succeed");
            insert_udp_relay(&state, key, ch);

            // Step A: normal socket close removes channel from udp_relays (draining begins)
            state.remove_udp_flows_for_socket(client_port, IpAddr::V4(client_ip), pid);
            assert!(!state.udp_relays.contains_key(&key.socket));
            assert!(state.active_udp_relay_tasks.contains_key(&502));

            // Step B: Exit Guard trips Block BEFORE the draining task forwards queued packets!
            let changed = state.set_exit_guard_effects(std::collections::HashMap::from([(
                rule_id,
                RuleExitGuardRuntimeEffect::Block {
                    reason: "tripped while draining".into(),
                },
            )]));
            assert_eq!(changed, vec![rule_id]);

            let forwarded = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let forwarded_task = Arc::clone(&forwarded);
            let worker = tokio::spawn(async move {
                let _guard = reg_guard;
                let mut prefer_inbound = false;
                loop {
                    match next_udp_relay_step_fair(
                        &mut cancel_rx,
                        &mut rx,
                        std::future::pending::<()>(),
                        std::future::pending::<()>(),
                        &mut prefer_inbound,
                    )
                    .await
                    {
                        UdpRelayStep::Cancelled | UdpRelayStep::ControlClosed => break,
                        UdpRelayStep::Outbound(Some(_)) => {
                            forwarded_task.fetch_add(1, Ordering::SeqCst);
                        }
                        UdpRelayStep::Outbound(None) => break,
                        UdpRelayStep::Inbound(()) => {}
                    }
                }
            });
            tokio::time::timeout(Duration::from_millis(500), worker)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                forwarded.load(Ordering::SeqCst),
                0,
                "close-then-block must cancel draining task immediately with 0 queued packets forwarded"
            );
            assert!(state.active_udp_relay_tasks.is_empty());
        }

        // 3. Global clear_caches() / rule revocation between route snapshot and registration:
        //    - cancels detached draining tasks atomically;
        //    - register_udp_relay_task returns None (never inserted into udp_relays or active_udp_relay_tasks).
        {
            let other_rule = Uuid::new_v4();
            let pre_clear_epochs = state.snapshot_udp_revoke_epochs(other_rule);

            // Detached draining task
            let (tx1, mut rx1) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(128);
            tx1.try_send((Ipv4Addr::new(8, 8, 8, 8), 443, vec![9]))
                .unwrap();
            let (ch1, mut cancel_rx1) =
                UdpRelayChannel::new(503, make_route(other_rule, u32::MAX - 29), tx1);
            let reg_guard1 = state
                .register_udp_relay_task(503, other_rule, ch1.cancel_sender(), pre_clear_epochs)
                .expect("registration before clear should succeed");
            drop(ch1); // detached from udp_relays, draining

            state.clear_caches();
            assert!(*cancel_rx1.borrow());
            let mut prefer_inbound1 = false;
            assert!(matches!(
                next_udp_relay_step_fair(
                    &mut cancel_rx1,
                    &mut rx1,
                    std::future::pending::<()>(),
                    std::future::pending::<()>(),
                    &mut prefer_inbound1,
                )
                .await,
                UdpRelayStep::Cancelled
            ));
            drop(reg_guard1);

            // Task registering AFTER clear_caches() with stale pre_clear_epochs MUST be rejected (None)!
            let (tx2, _rx2) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(128);
            tx2.try_send((Ipv4Addr::new(8, 8, 8, 8), 443, vec![7]))
                .unwrap();
            let (ch2, cancel_rx2) =
                UdpRelayChannel::new(504, make_route(other_rule, u32::MAX - 33), tx2);
            let reg_res2 = state.register_udp_relay_task(
                504,
                other_rule,
                ch2.cancel_sender(),
                pre_clear_epochs,
            );
            assert!(
                reg_res2.is_none(),
                "stale registration after global clear must return None"
            );
            assert!(ch2.is_cancelled());
            assert!(*cancel_rx2.borrow());
            assert!(!state.active_udp_relay_tasks.contains_key(&504));
            assert!(state.udp_relays.is_empty());

            // Same when per-rule Exit Guard policy changes between route snapshot and registration!
            let pre_rule_block_epochs = state.snapshot_udp_revoke_epochs(other_rule);
            let _ = state.set_exit_guard_effects(std::collections::HashMap::from([(
                other_rule,
                RuleExitGuardRuntimeEffect::Block {
                    reason: "blocked mid-route".into(),
                },
            )]));
            let (tx3, _rx3) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(128);
            let (ch3, cancel_rx3) =
                UdpRelayChannel::new(505, make_route(other_rule, u32::MAX - 37), tx3);
            let reg_res3 = state.register_udp_relay_task(
                505,
                other_rule,
                ch3.cancel_sender(),
                pre_rule_block_epochs,
            );
            assert!(
                reg_res3.is_none(),
                "stale registration after per-rule Exit Guard trip must return None"
            );
            assert!(ch3.is_cancelled());
            assert!(*cancel_rx3.borrow());
            assert!(!state.active_udp_relay_tasks.contains_key(&505));
            assert!(state.udp_relays.is_empty());
        }

        // 4. try_reuse_udp_relay rejects cancelled and closed relays (evicting them) and handles Full cleanly
        {
            let reuse_rule = Uuid::new_v4();
            let reuse_pid = u32::MAX - 41;
            let route = make_route(reuse_rule, reuse_pid);
            let key = UdpSessionKey {
                socket: UdpSocketKey {
                    client_ip: Ipv4Addr::LOCALHOST,
                    client_port: 52010,
                    pid: reuse_pid,
                },
                lane: UdpOutboundLaneKey {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                    proxy_port: 30101,
                },
            };

            // (a) Cancelled relay: rejected, evicted, and packet is NOT queued!
            let (tx_c, mut rx_c) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(4);
            let (ch_c, _cancel_rx_c) = UdpRelayChannel::new(601, route.clone(), tx_c);
            ch_c.cancel();
            insert_udp_relay(&state, key, ch_c);
            let res_c = try_reuse_udp_relay(
                &state,
                &key,
                &route,
                (Ipv4Addr::new(1, 1, 1, 1), 443, b"no-reuse-cancelled".to_vec()),
            );
            assert_eq!(res_c.unwrap_err().2, b"no-reuse-cancelled".to_vec());
            assert!(rx_c.try_recv().is_err());
            assert!(!state.udp_relays.contains_key(&key.socket));

            // (b) Closed relay (receiver dropped): rejected (NOT false Ok), evicted!
            let (tx_closed, rx_closed) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(4);
            let (ch_closed, _cancel_rx_closed) = UdpRelayChannel::new(602, route.clone(), tx_closed);
            insert_udp_relay(&state, key, ch_closed);
            drop(rx_closed);
            let res_closed = try_reuse_udp_relay(
                &state,
                &key,
                &route,
                (Ipv4Addr::new(1, 1, 1, 1), 443, b"no-reuse-closed".to_vec()),
            );
            assert_eq!(res_closed.unwrap_err().2, b"no-reuse-closed".to_vec());
            assert!(!state.udp_relays.contains_key(&key.socket));

            // (c) Full relay (backpressure): returns Ok(()) without spawning duplicate relay, keeps lane intact!
            let (tx_full, mut rx_full) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(1);
            tx_full
                .try_send((Ipv4Addr::new(1, 1, 1, 1), 443, b"first".to_vec()))
                .unwrap();
            let (ch_full, _cancel_rx_full) = UdpRelayChannel::new(603, route.clone(), tx_full);
            insert_udp_relay(&state, key, ch_full);
            assert!(try_reuse_udp_relay(
                &state,
                &key,
                &route,
                (Ipv4Addr::new(1, 1, 1, 1), 443, b"second-dropped".to_vec()),
            )
            .is_ok());
            assert!(state.udp_relays.contains_key(&key.socket));
            assert_eq!(rx_full.try_recv().unwrap().2, b"first".to_vec());
            assert!(rx_full.try_recv().is_err());
            assert!(state.active_udp_relay_tasks.is_empty());
        }
    }

    #[test]
    fn send_batch_fast_path_lazy_spill_replace_and_no_duplicate_retry() {
        let mut recv_buf = Vec::new();
        let make_pkt = |tag: u8, len: usize| -> Vec<u8> {
            let mut p = vec![tag; len];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            p
        };
        let p0 = make_pkt(0xA0, 40);
        let p1 = make_pkt(0xB1, 48);
        let p2 = make_pkt(0xC2, 44);
        recv_buf.extend_from_slice(&p0);
        recv_buf.extend_from_slice(&p1);
        recv_buf.extend_from_slice(&p2);
        let mut addrs = [WinDivertAddress::default(); 3];
        addrs[0].network_mut().if_idx = 10;
        addrs[1].network_mut().if_idx = 11;
        addrs[2].network_mut().if_idx = 12;

        // 1. All in-place -> zero copy fast path, spill_buf remains empty
        let mut batch = SendBatch::new(256, 8);
        batch.push_in_place(&recv_buf, &addrs, 0, 40, 0);
        batch.push_in_place(&recv_buf, &addrs, 40, 48, 1);
        batch.push_in_place(&recv_buf, &addrs, 88, 44, 2);
        assert!(batch.is_in_place());
        assert!(batch.spill_buf.is_empty());
        let mut sent_data = Vec::new();
        let mut sent_if = Vec::new();
        let out = batch.flush_with(&recv_buf, &addrs, |data, a| {
            sent_data.extend_from_slice(data);
            sent_if.extend(a.iter().map(|x| x.network().if_idx));
            Ok(data.len())
        });
        assert_eq!(out.sent_packets, Some(3));
        assert_eq!(out.send_errors, 0);
        assert_eq!(sent_data, recv_buf);
        assert_eq!(sent_if, vec![10, 11, 12]);

        // 2. Drop middle packet -> spills prefix once and omits dropped packet
        batch.reset();
        batch.push_in_place(&recv_buf, &addrs, 0, 40, 0);
        batch.drop_current(&recv_buf, &addrs);
        batch.push_in_place(&recv_buf, &addrs, 88, 44, 2);
        assert!(!batch.is_in_place());
        sent_data.clear();
        sent_if.clear();
        let out = batch.flush_with(&recv_buf, &addrs, |data, a| {
            sent_data.extend_from_slice(data);
            sent_if.extend(a.iter().map(|x| x.network().if_idx));
            Ok(data.len())
        });
        assert_eq!(out.sent_packets, Some(2));
        assert_eq!(sent_data.len(), 84);
        assert_eq!(&sent_data[..40], p0.as_slice());
        assert_eq!(&sent_data[40..], p2.as_slice());
        assert_eq!(sent_if, vec![10, 12]);

        // 3. Partial batch failure (WinDivert 2.2.2 injects A & C, fails B, returns Err):
        //    must NOT retry the batch and duplicate A or C.
        batch.reset();
        batch.push_in_place(&recv_buf, &addrs, 0, 40, 0);
        batch.push_in_place(&recv_buf, &addrs, 40, 48, 1);
        batch.push_in_place(&recv_buf, &addrs, 88, 44, 2);
        let mut call_count = 0usize;
        let mut injected_if = Vec::new();
        let out = batch.flush_with(&recv_buf, &addrs, |_data, a| {
            call_count += 1;
            for addr in a {
                if addr.network().if_idx != 11 {
                    injected_if.push(addr.network().if_idx);
                }
            }
            Err(1214)
        });
        assert_eq!(call_count, 1);
        assert_eq!(injected_if, vec![10, 12]);
        assert_eq!(out.sent_packets, None);
        assert_eq!(out.send_errors, 1);
        assert_eq!(out.last_err, Some(1214));

        // 4. Drop first packet, replace second with RST, keep third in-place
        batch.reset();
        batch.drop_current(&recv_buf, &addrs);
        let rst = make_pkt(0xEE, 40);
        let mut rst_addr = WinDivertAddress::default();
        rst_addr.network_mut().if_idx = 99;
        batch.push_replaced(&recv_buf, &addrs, &rst, rst_addr);
        batch.push_in_place(&recv_buf, &addrs, 88, 44, 2);
        sent_data.clear();
        sent_if.clear();
        let out = batch.flush_with(&recv_buf, &addrs, |data, a| {
            sent_data.extend_from_slice(data);
            sent_if.extend(a.iter().map(|x| x.network().if_idx));
            Ok(data.len())
        });
        assert_eq!(out.sent_packets, Some(2));
        assert_eq!(&sent_data[..40], rst.as_slice());
        assert_eq!(&sent_data[40..], p2.as_slice());
        assert_eq!(sent_if, vec![99, 12]);

        // 5. All dropped -> flush_with never invokes send_batch
        batch.reset();
        batch.drop_current(&recv_buf, &addrs);
        let out = batch.flush_with(&recv_buf, &addrs, |_, _| panic!("empty batch must not send"));
        assert_eq!(out, FlushOutcome::default());
    }

    #[test]
    fn stack_rst_builders_set_checksums_and_flags() {
        let mut syn = vec![0u8; 40];
        syn[0] = 0x45;
        syn[2..4].copy_from_slice(&40u16.to_be_bytes());
        syn[8] = 64;
        syn[9] = 6;
        syn[12..16].copy_from_slice(&[192, 168, 1, 10]);
        syn[16..20].copy_from_slice(&[1, 1, 1, 1]);
        syn[20..22].copy_from_slice(&50000u16.to_be_bytes());
        syn[22..24].copy_from_slice(&443u16.to_be_bytes());
        syn[24..28].copy_from_slice(&100u32.to_be_bytes());
        syn[32] = 0x50;
        syn[33] = 0x02; // SYN

        let mut addr = WinDivertAddress::default();
        addr.set_outbound(true);
        addr.network_mut().if_idx = 5;

        match build_ipv4_tcp_rst_action(&syn, &addr) {
            PacketAction::ReplaceWith { packet, len, addr } => {
                assert_eq!(len, 40);
                assert!(!addr.outbound());
                assert!(addr.impostor());
                assert_eq!(packet[33], 0x14); // RST | ACK
                assert_eq!(u32::from_be_bytes(packet[28..32].try_into().unwrap()), 101);
                assert_eq!(&packet[12..16], &[1, 1, 1, 1]);
                assert_eq!(&packet[16..20], &[192, 168, 1, 10]);
                // Checksum is already populated and non-zero
                assert_ne!(&packet[10..12], &[0, 0]);
                assert_ne!(&packet[36..38], &[0, 0]);
            }
            _ => panic!("expected ReplaceWith for IPv4 SYN"),
        }

        // Already-RST packet drops instead of synthesizing RST loop
        let mut already_rst = syn.clone();
        already_rst[33] = 0x04;
        assert!(matches!(
            build_ipv4_tcp_rst_action(&already_rst, &addr),
            PacketAction::Drop
        ));

        // WSL RST targets outbound on the specified interface
        let (wsl_rst, wsl_len, wsl_addr) = build_wsl_ipv4_tcp_rst_packet(&syn, 17).unwrap();
        assert_eq!(wsl_len, 40);
        assert!(wsl_addr.outbound());
        assert!(wsl_addr.impostor());
        assert_eq!(wsl_addr.network().if_idx, 17);
        assert_eq!(wsl_rst[33], 0x14);
        assert_ne!(&wsl_rst[10..12], &[0, 0]);
    }

    #[test]
    fn rate_limited_log_dedup_evicts_expired_then_oldest_and_bounds_all_maps() {
        let base = Instant::now();
        let cache: BoundedLogDedupCache<u32> = BoundedLogDedupCache::new();
        // Insert 8 entries in chronological order:
        // 0 is expired (t - 40s), 1 is oldest fresh (t - 10s), 2..=7 are newest (t - 1s)
        assert!(cache.check_and_record_at(
            0,
            base - Duration::from_secs(40),
            Duration::from_secs(2),
            Duration::from_secs(30),
            8,
        ));
        assert!(cache.check_and_record_at(
            1,
            base - Duration::from_secs(10),
            Duration::from_secs(2),
            Duration::from_secs(30),
            8,
        ));
        for k in 2..8u32 {
            assert!(cache.check_and_record_at(
                k,
                base - Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(30),
                8,
            ));
        }

        // Expired entry 0 should be evicted before fresh entry 1
        assert!(cache.check_and_record_at(
            100,
            base,
            Duration::from_secs(2),
            Duration::from_secs(30),
            8,
        ));
        assert!(!cache.contains_key(&0));
        assert!(cache.contains_key(&1));
        assert!(cache.len() <= 8);

        // When none are expired, oldest entry 1 should be evicted
        assert!(cache.check_and_record_at(
            101,
            base,
            Duration::from_secs(2),
            Duration::from_secs(30),
            8,
        ));
        assert!(!cache.contains_key(&1));
        assert!(cache.contains_key(&100));
        assert!(cache.contains_key(&101));
        assert!(cache.len() <= 8);

        // Existing key inside dedup window is suppressed without changing len
        assert!(!cache.check_and_record_at(
            101,
            base + Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_secs(30),
            8,
        ));
        // Existing key past dedup window updates timestamp in-place
        assert!(cache.check_and_record_at(
            101,
            base + Duration::from_secs(3),
            Duration::from_secs(2),
            Duration::from_secs(30),
            8,
        ));
        assert!(cache.len() <= 8);

        // Repeated refreshes of a single key keep internal FIFO queue bounded
        for step in 1..400u64 {
            assert!(cache.check_and_record_at(
                101,
                base + Duration::from_secs(3 + step * 3),
                Duration::from_secs(2),
                Duration::from_secs(30),
                8,
            ));
        }
        assert!(cache.queue_len() <= 256);

        // Verify all 5 emitter paths keep SharedInterceptorState maps bounded at LOG_DEDUP_MAX_ENTRIES
        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(true),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: 1,
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(None),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
            active_preset_id: RwLock::new(None),
        };

        for i in 0..5100u32 {
            state.emit_direct_bypass_event_rate_limited(
                i,
                "app.exe".into(),
                String::new(),
                None,
                "TCP",
                "192.168.1.1".into(),
                443,
                None,
                None,
            );
            assert!(state.direct_bypass_log_last.len() <= LOG_DEDUP_MAX_ENTRIES);

            state.emit_default_policy_event_rate_limited(
                i,
                "app.exe".into(),
                String::new(),
                "TCP",
                "1.1.1.1".into(),
                443,
                "DEFAULT_BLOCK",
                None,
                None,
            );
            assert!(state.direct_bypass_log_last.len() <= LOG_DEDUP_MAX_ENTRIES);

            state.emit_exit_guard_block_event_rate_limited(
                i,
                "app.exe".into(),
                String::new(),
                None,
                "TCP",
                "8.8.8.8".into(),
                443,
                None,
                None,
                "guard".into(),
                ConnectionEventMeta::default(),
            );
            assert!(state.direct_bypass_log_last.len() <= LOG_DEDUP_MAX_ENTRIES);

            state.emit_dns_event_rate_limited(
                i,
                "app.exe".into(),
                String::new(),
                None,
                "UDP",
                "8.8.8.8".into(),
                53,
                Some(format!("host-{i}.example")),
                "PROXY",
                None,
                None,
            );
            assert!(state.dns_log_last.len() <= LOG_DEDUP_MAX_ENTRIES);

            emit_ipv6_block_event_rate_limited(
                &state,
                i,
                "app.exe".into(),
                String::new(),
                None,
                "TCP",
                Ipv6Addr::LOCALHOST,
                443,
                "BLOCK",
                "rule".into(),
                None,
                ConnectionEventMeta::default(),
            );
            assert!(state.ipv6_log_last.len() <= LOG_DEDUP_MAX_ENTRIES);
        }

        state.clear_caches();
        assert!(state.direct_bypass_log_last.is_empty());
        assert!(state.dns_log_last.is_empty());
        assert!(state.ipv6_log_last.is_empty());
    }

    #[test]
    fn build_ipv4_udp_packet_into_matches_and_reuses_capacity() {
        let src_ip = Ipv4Addr::new(10, 0, 0, 1);
        let dst_ip = Ipv4Addr::new(192, 168, 1, 5);
        let mut reusable = Vec::with_capacity(1536);
        let cap_before = reusable.capacity();

        for size in [0usize, 1, 64, 512, 1200] {
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let expected = build_ipv4_udp_packet(src_ip, 5353, dst_ip, 45000, &payload);
            build_ipv4_udp_packet_into(&mut reusable, src_ip, 5353, dst_ip, 45000, &payload);
            assert_eq!(reusable, expected);
            assert_eq!(reusable.capacity(), cap_before);
        }
    }

    #[test]
    fn rate_limited_log_dedup_fifo_eviction_preserves_all_recent_keys() {
        let base = Instant::now();
        let cache: BoundedLogDedupCache<u32> = BoundedLogDedupCache::new();
        let dedup_window = Duration::from_secs(2);
        let ttl = Duration::from_secs(30);

        // Fill 4,096 initial entries at 1 ms spacing (1,000 keys/s)
        let mut tick = 0u64;
        for k in 0..LOG_DEDUP_MAX_ENTRIES as u32 {
            let now = base + Duration::from_millis(tick);
            tick += 1;
            assert!(cache.check_and_record_at(
                k,
                now,
                dedup_window,
                ttl,
                LOG_DEDUP_MAX_ENTRIES,
            ));
        }
        assert_eq!(cache.len(), LOG_DEDUP_MAX_ENTRIES);

        // Stream 16,384 additional unique keys at 1 ms spacing (4x capacity turnover)
        let extra = 16_384u32;
        let total = LOG_DEDUP_MAX_ENTRIES as u32 + extra;
        for k in LOG_DEDUP_MAX_ENTRIES as u32..total {
            let now = base + Duration::from_millis(tick);
            tick += 1;
            assert!(cache.check_and_record_at(
                k,
                now,
                dedup_window,
                ttl,
                LOG_DEDUP_MAX_ENTRIES,
            ));
            assert!(cache.len() <= LOG_DEDUP_MAX_ENTRIES);
        }

        // Exact FIFO leaves zero initial keys and preserves exact capacity
        assert_eq!(cache.len(), LOG_DEDUP_MAX_ENTRIES);
        let remaining_initial = (0..LOG_DEDUP_MAX_ENTRIES as u32)
            .filter(|k| cache.contains_key(k))
            .count();
        assert_eq!(remaining_initial, 0);

        // Re-probe the most recent 1,000 keys (all within the 2s dedup window)
        let probe_now = base + Duration::from_millis(tick);
        let mut duplicates = 0usize;
        for k in (total - 1000)..total {
            if cache.check_and_record_at(
                k,
                probe_now,
                dedup_window,
                ttl,
                LOG_DEDUP_MAX_ENTRIES,
            ) {
                duplicates += 1;
            }
        }
        assert_eq!(
            duplicates, 0,
            "expected 0% duplicate emissions on recent 1,000 keys, got {duplicates}"
        );

        // Periodic expiry sweeps the whole cache once TTL elapses
        cache.prune_expired_at(probe_now + Duration::from_secs(31), ttl);
        assert!(cache.is_empty());
    }

    #[tokio::test]
    async fn udp_relay_fair_scheduler_alternates_outbound_and_inbound_under_load() {
        let (tx, mut rx) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(128);
        for i in 0..128u8 {
            tx.try_send((Ipv4Addr::new(1, 1, 1, 1), 443, vec![i]))
                .unwrap();
        }
        let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
        let mut prefer_inbound = false;
        let mut outbound_count = 0usize;
        let mut inbound_count = 0usize;
        let mut first_inbound_at_outbound = None;
        let mut seq = Vec::with_capacity(64);

        for _ in 0..64 {
            match next_udp_relay_step_fair(
                &mut cancel_rx,
                &mut rx,
                std::future::pending::<()>(),
                std::future::ready(()),
                &mut prefer_inbound,
            )
            .await
            {
                UdpRelayStep::Outbound(Some(_)) => {
                    outbound_count += 1;
                    seq.push('O');
                }
                UdpRelayStep::Inbound(()) => {
                    if first_inbound_at_outbound.is_none() {
                        first_inbound_at_outbound = Some(outbound_count);
                    }
                    inbound_count += 1;
                    seq.push('I');
                }
                other => panic!(
                    "unexpected step: {:?}",
                    std::mem::discriminant(&other)
                ),
            }
        }
        assert!(first_inbound_at_outbound.unwrap() <= 1);
        assert_eq!(outbound_count, 32);
        assert_eq!(inbound_count, 32);
        for pair in seq.windows(2) {
            assert_ne!(pair[0], pair[1], "expected strict alternation, got {seq:?}");
        }

        // Control closure and cancellation always preempt regardless of prefer_inbound
        for start_pref in [false, true] {
            let mut pref = start_pref;
            assert!(matches!(
                next_udp_relay_step_fair(
                    &mut cancel_rx,
                    &mut rx,
                    std::future::ready(()),
                    std::future::ready(()),
                    &mut pref,
                )
                .await,
                UdpRelayStep::ControlClosed
            ));
        }
        let _ = cancel_tx.send(true);
        for start_pref in [false, true] {
            let mut pref = start_pref;
            assert!(matches!(
                next_udp_relay_step_fair(
                    &mut cancel_rx,
                    &mut rx,
                    std::future::pending::<()>(),
                    std::future::ready(()),
                    &mut pref,
                )
                .await,
                UdpRelayStep::Cancelled
            ));
        }
    }

    #[tokio::test]
    async fn wsl_udp_relay_fair_scheduler_alternates_and_respects_revocation() {
        let (tx, mut rx) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(128);
        for i in 0..128u8 {
            tx.try_send((Ipv4Addr::new(8, 8, 8, 8), 53, vec![i]))
                .unwrap();
        }
        let mut prefer_inbound = false;
        let mut outbound_count = 0usize;
        let mut inbound_count = 0usize;
        let mut first_inbound_at_outbound = None;
        let mut seq = Vec::with_capacity(64);

        for _ in 0..64 {
            match next_wsl_udp_relay_step_fair(
                std::future::pending::<()>(),
                std::future::pending::<()>(),
                &mut rx,
                std::future::ready(()),
                &mut prefer_inbound,
            )
            .await
            {
                WslUdpRelayStep::Outbound(Some(_)) => {
                    outbound_count += 1;
                    seq.push('O');
                }
                WslUdpRelayStep::Inbound(()) => {
                    if first_inbound_at_outbound.is_none() {
                        first_inbound_at_outbound = Some(outbound_count);
                    }
                    inbound_count += 1;
                    seq.push('I');
                }
                other => panic!(
                    "unexpected WSL step: {:?}",
                    std::mem::discriminant(&other)
                ),
            }
        }
        assert!(first_inbound_at_outbound.unwrap() <= 1);
        assert_eq!(outbound_count, 32);
        assert_eq!(inbound_count, 32);
        for pair in seq.windows(2) {
            assert_ne!(pair[0], pair[1], "expected strict alternation, got {seq:?}");
        }

        // Control closure and revocation preempt regardless of prefer_inbound
        for start_pref in [false, true] {
            let mut pref = start_pref;
            assert!(matches!(
                next_wsl_udp_relay_step_fair(
                    std::future::ready(()),
                    std::future::pending::<()>(),
                    &mut rx,
                    std::future::ready(()),
                    &mut pref,
                )
                .await,
                WslUdpRelayStep::ControlClosed
            ));
            let mut pref = start_pref;
            assert!(matches!(
                next_wsl_udp_relay_step_fair(
                    std::future::pending::<()>(),
                    std::future::ready(()),
                    &mut rx,
                    std::future::ready(()),
                    &mut pref,
                )
                .await,
                WslUdpRelayStep::Revoked
            ));
        }
    }

    #[tokio::test]
    async fn udp_relay_graceful_close_drains_all_packets_even_when_inbound_errors() {
        let (tx, mut rx) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(16);
        for i in 0..5u8 {
            tx.try_send((Ipv4Addr::new(1, 1, 1, 1), 443, vec![i]))
                .unwrap();
        }
        drop(tx);
        let (_cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
        let mut prefer_inbound = true; // even starting with prefer_inbound=true
        let mut forwarded = Vec::new();
        let mut inbound_seen = 0usize;

        loop {
            match next_udp_relay_step_fair(
                &mut cancel_rx,
                &mut rx,
                std::future::pending::<()>(),
                std::future::ready(Err::<(), ()>(())),
                &mut prefer_inbound,
            )
            .await
            {
                UdpRelayStep::Cancelled | UdpRelayStep::ControlClosed => break,
                UdpRelayStep::Outbound(Some((_, _, data))) => forwarded.push(data[0]),
                UdpRelayStep::Outbound(None) => break,
                UdpRelayStep::Inbound(Err(())) => {
                    inbound_seen += 1;
                    break;
                }
                UdpRelayStep::Inbound(Ok(())) => inbound_seen += 1,
            }
        }
        assert_eq!(forwarded, vec![0, 1, 2, 3, 4]);
        assert_eq!(inbound_seen, 0);
    }

    #[tokio::test]
    async fn wsl_udp_relay_graceful_close_drains_all_packets_even_when_inbound_errors() {
        let (tx, mut rx) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(16);
        for i in 0..5u8 {
            tx.try_send((Ipv4Addr::new(8, 8, 8, 8), 53, vec![i]))
                .unwrap();
        }
        drop(tx);
        let mut prefer_inbound = true;
        let mut forwarded = Vec::new();
        let mut inbound_seen = 0usize;

        loop {
            match next_wsl_udp_relay_step_fair(
                std::future::pending::<()>(),
                std::future::pending::<()>(),
                &mut rx,
                std::future::ready(Err::<(), ()>(())),
                &mut prefer_inbound,
            )
            .await
            {
                WslUdpRelayStep::ControlClosed | WslUdpRelayStep::Revoked => break,
                WslUdpRelayStep::Outbound(Some((_, _, data))) => forwarded.push(data[0]),
                WslUdpRelayStep::Outbound(None) => break,
                WslUdpRelayStep::Inbound(Err(())) => {
                    inbound_seen += 1;
                    break;
                }
                WslUdpRelayStep::Inbound(Ok(())) => inbound_seen += 1,
            }
        }
        assert_eq!(forwarded, vec![0, 1, 2, 3, 4]);
        assert_eq!(inbound_seen, 0);
    }

    #[tokio::test]
    async fn udp_relay_graceful_close_while_waiting_drains_all_packets_despite_inbound_error() {
        let (tx, mut rx) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(16);
        let (_cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
        let (inbound_tx, inbound_rx) = tokio::sync::oneshot::channel::<Result<(), ()>>();

        let worker = tokio::spawn(async move {
            let mut prefer_inbound = true;
            let mut inbound_rx = Some(inbound_rx);
            let mut forwarded = Vec::new();
            let mut inbound_seen = 0usize;
            loop {
                let first_wait = inbound_rx.take();
                let step = if let Some(rx_once) = first_wait {
                    next_udp_relay_step_fair(
                        &mut cancel_rx,
                        &mut rx,
                        std::future::pending::<()>(),
                        async move { rx_once.await.unwrap_or(Err(())) },
                        &mut prefer_inbound,
                    )
                    .await
                } else {
                    next_udp_relay_step_fair(
                        &mut cancel_rx,
                        &mut rx,
                        std::future::pending::<()>(),
                        std::future::ready(Err::<(), ()>(())),
                        &mut prefer_inbound,
                    )
                    .await
                };
                match step {
                    UdpRelayStep::Cancelled | UdpRelayStep::ControlClosed => break,
                    UdpRelayStep::Outbound(Some((_, _, data))) => forwarded.push(data[0]),
                    UdpRelayStep::Outbound(None) => break,
                    UdpRelayStep::Inbound(Err(())) => {
                        inbound_seen += 1;
                        break;
                    }
                    UdpRelayStep::Inbound(Ok(())) => inbound_seen += 1,
                }
            }
            (forwarded, inbound_seen)
        });

        // Ensure worker enters Pending on the prefer_inbound==true select arm
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;

        // While worker is awaiting, enqueue 5 packets, close tx, and trigger inbound error
        for i in 0..5u8 {
            tx.try_send((Ipv4Addr::new(1, 1, 1, 1), 443, vec![i]))
                .unwrap();
        }
        drop(tx);
        let _ = inbound_tx.send(Err(()));

        let (forwarded, inbound_seen) = tokio::time::timeout(Duration::from_millis(500), worker)
            .await
            .expect("worker should drain and exit")
            .unwrap();
        assert_eq!(forwarded, vec![0, 1, 2, 3, 4]);
        assert_eq!(inbound_seen, 0);
    }

    #[tokio::test]
    async fn wsl_udp_relay_graceful_close_while_waiting_drains_all_packets_despite_inbound_error() {
        let (tx, mut rx) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(16);
        let (inbound_tx, inbound_rx) = tokio::sync::oneshot::channel::<Result<(), ()>>();

        let worker = tokio::spawn(async move {
            let mut prefer_inbound = true;
            let mut inbound_rx = Some(inbound_rx);
            let mut forwarded = Vec::new();
            let mut inbound_seen = 0usize;
            loop {
                let first_wait = inbound_rx.take();
                let step = if let Some(rx_once) = first_wait {
                    next_wsl_udp_relay_step_fair(
                        std::future::pending::<()>(),
                        std::future::pending::<()>(),
                        &mut rx,
                        async move { rx_once.await.unwrap_or(Err(())) },
                        &mut prefer_inbound,
                    )
                    .await
                } else {
                    next_wsl_udp_relay_step_fair(
                        std::future::pending::<()>(),
                        std::future::pending::<()>(),
                        &mut rx,
                        std::future::ready(Err::<(), ()>(())),
                        &mut prefer_inbound,
                    )
                    .await
                };
                match step {
                    WslUdpRelayStep::ControlClosed | WslUdpRelayStep::Revoked => break,
                    WslUdpRelayStep::Outbound(Some((_, _, data))) => forwarded.push(data[0]),
                    WslUdpRelayStep::Outbound(None) => break,
                    WslUdpRelayStep::Inbound(Err(())) => {
                        inbound_seen += 1;
                        break;
                    }
                    WslUdpRelayStep::Inbound(Ok(())) => inbound_seen += 1,
                }
            }
            (forwarded, inbound_seen)
        });

        tokio::task::yield_now().await;
        tokio::task::yield_now().await;

        for i in 0..5u8 {
            tx.try_send((Ipv4Addr::new(8, 8, 8, 8), 53, vec![i]))
                .unwrap();
        }
        drop(tx);
        let _ = inbound_tx.send(Err(()));

        let (forwarded, inbound_seen) = tokio::time::timeout(Duration::from_millis(500), worker)
            .await
            .expect("WSL worker should drain and exit")
            .unwrap();
        assert_eq!(forwarded, vec![0, 1, 2, 3, 4]);
        assert_eq!(inbound_seen, 0);
    }

    #[test]
    fn classify_connection_diagnostic_code_and_emit_event_with_meta() {
        assert_eq!(
            classify_connection_diagnostic_code("QUIC_FALLBACK_DROP", None),
            Some(ConnectionDiagnosticCode::QuicFallbackDrop)
        );
        assert_eq!(
            classify_connection_diagnostic_code("IPV6_BLOCK", None),
            Some(ConnectionDiagnosticCode::Ipv6AntiLeakDrop)
        );
        assert_eq!(
            classify_connection_diagnostic_code("EXIT_GUARD_BLOCK", Some("IP mismatch")),
            Some(ConnectionDiagnosticCode::ExitGuardTripped)
        );
        assert_eq!(
            classify_connection_diagnostic_code("KILL_SWITCH_DROP", Some("Strict Kill Switch proxy listener unavailable")),
            Some(ConnectionDiagnosticCode::KillSwitchCoreOffline)
        );
        assert_eq!(
            classify_connection_diagnostic_code("KILL_SWITCH_DROP", Some("节点选择为直连，已阻断")),
            Some(ConnectionDiagnosticCode::KillSwitchDirectBlocked)
        );
        assert_eq!(
            classify_connection_diagnostic_code("KILL_SWITCH_DROP", Some("跨订阅目标已失效")),
            Some(ConnectionDiagnosticCode::StaleCrossProfileTarget)
        );
        assert_eq!(
            classify_connection_diagnostic_code("PROXY_ERROR", Some("dial timeout")),
            Some(ConnectionDiagnosticCode::UpstreamProxyError)
        );
        assert_eq!(
            classify_connection_diagnostic_code("BLOCK", Some("DNS fail-closed active")),
            Some(ConnectionDiagnosticCode::DnsFailClosedDrop)
        );
        assert_eq!(
            classify_connection_diagnostic_code("DEFAULT_DIRECT", None),
            Some(ConnectionDiagnosticCode::UnmatchedDirect)
        );
        assert_eq!(classify_connection_diagnostic_code("PROXY", None), None);
        // P1-3 & P2-6 & P2-7 regressions
        assert_eq!(
            classify_connection_diagnostic_code_ctx(
                "IPV6_BLOCK",
                Some("IPv6 DNS (53) blocked to force IPv4 transparent DNS proxy"),
                53,
                Some("System DNS"),
            ),
            Some(ConnectionDiagnosticCode::Ipv6DnsRedirectDrop)
        );
        assert_eq!(
            classify_connection_diagnostic_code_ctx(
                "IPV6_BLOCK",
                Some("IPv6 blocked to enforce strict CLI session IPv4 proxy fallback"),
                443,
                Some("run: curl.exe"),
            ),
            Some(ConnectionDiagnosticCode::Ipv6StrictSessionDrop)
        );
        assert_eq!(
            classify_connection_diagnostic_code_ctx(
                "KILL_SWITCH_DROP",
                Some("TCP/53 DNS blocked by Fail-Closed DNS Kill Switch"),
                53,
                Some("System DNS"),
            ),
            Some(ConnectionDiagnosticCode::DnsFailClosedDrop)
        );
        assert_eq!(
            classify_connection_diagnostic_code_ctx(
                "KILL_SWITCH_DROP",
                Some("IPv6 DNS (53) blocked by Fail-Closed DNS Kill Switch"),
                53,
                Some("System DNS"),
            ),
            Some(ConnectionDiagnosticCode::DnsFailClosedDrop)
        );
        assert_eq!(
            classify_connection_diagnostic_code_ctx(
                "QUIC_FALLBACK_DROP",
                Some("UDP blocked to enforce TCP fallback over proxy"),
                443,
                Some("App"),
            ),
            Some(ConnectionDiagnosticCode::UpstreamUdpUnsupported)
        );
        assert_eq!(
            classify_connection_diagnostic_code_ctx(
                "QUIC_FALLBACK_DROP",
                Some("QUIC blocked"),
                123,
                Some("App"),
            ),
            Some(ConnectionDiagnosticCode::UpstreamUdpUnsupported)
        );
        assert_eq!(
            classify_connection_diagnostic_code_ctx(
                "QUIC_FALLBACK_DROP",
                Some("QUIC (UDP/443) blocked by default"),
                443,
                Some("App"),
            ),
            Some(ConnectionDiagnosticCode::QuicFallbackDrop)
        );
    }

    #[test]
    fn emitted_connection_event_tracks_active_preset_id_across_switches() {
        let preset_a = Uuid::new_v4();
        let preset_b = Uuid::new_v4();
        let emitted = Arc::new(std::sync::Mutex::new(Vec::<ConnectionEvent>::new()));
        struct Capture(Arc<std::sync::Mutex<Vec<ConnectionEvent>>>);
        impl EventSink for Capture {
            fn emit(&self, event: ConnectionEvent) {
                self.0.lock().unwrap().push(event);
            }
        }
        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx: tokio::sync::watch::channel(0).0,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(Capture(Arc::clone(&emitted))),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: 0,
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(None),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(Some(preset_a)),
            dns_ech_cache: DnsEchCache::default(),
        };

        state.emit_event(
            1234,
            "app.exe".into(),
            r"C:\app.exe".into(),
            None,
            "TCP",
            "1.1.1.1".into(),
            443,
            None,
            "PROXY",
            Some("App".into()),
            None,
        );
        state.set_active_preset_id(preset_b);
        state.emit_event(
            1234,
            "app.exe".into(),
            r"C:\app.exe".into(),
            None,
            "UDP",
            "1.1.1.1".into(),
            443,
            None,
            "QUIC_FALLBACK_DROP",
            Some("App".into()),
            Some("QUIC blocked".into()),
        );
        {
            let list = emitted.lock().unwrap();
            assert_eq!(list.len(), 2);
            assert_eq!(list[0].preset_id, Some(preset_a));
            assert_eq!(list[1].preset_id, Some(preset_b));
            assert_eq!(
                list[1].diagnostic_code,
                Some(ConnectionDiagnosticCode::QuicFallbackDrop)
            );
        }

        // Round 2 P2-4: meta.preset_id preserved even after active preset changes
        state.emit_event_with_meta(
            1234,
            "app.exe".into(),
            r"C:\app.exe".into(),
            None,
            "TCP",
            "1.1.1.1".into(),
            443,
            None,
            "PROXY_ERROR",
            Some("App".into()),
            Some("timeout".into()),
            ConnectionEventMeta {
                preset_id: Some(preset_a),
                process_creation_time: 133_999_000_000_000_000,
                ..Default::default()
            },
        );
        let list = emitted.lock().unwrap();
        assert_eq!(list[2].preset_id, Some(preset_a));
        assert_eq!(list[2].process_creation_time, Some(133_999_000_000_000_000));

        // Round 2 P2-3: DNS_PROXY (and allow decisions) NEVER diagnose as DnsFailClosedDrop
        for allow_dec in [
            "DNS_PROXY",
            "PROXY",
            "DIRECT",
            "DEFAULT_PROXY",
            "LOCAL_BYPASS",
            "LAN_DIRECT",
            "DIRECT_BYPASS",
            "MIHOMO_BYPASS",
            "UNKNOWN_PID_BYPASS",
        ] {
            assert_eq!(
                classify_connection_diagnostic_code_ctx(allow_dec, None, 53, Some("System DNS")),
                None,
                "decision {allow_dec} must never emit a failure diagnostic"
            );
        }

        // Round 2 P1-2: strict CLI session IPv6 block wins even when block_ipv6_on_proxy == true
        let mut cfg_v6_on = AppConfig::default();
        cfg_v6_on.block_ipv6_on_proxy = true;
        let strict_sid = antlane_common::new_run_session_id();
        let strict_rule = AppRule {
            id: strict_sid,
            name: "run: curl.exe".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "curl.exe".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        };
        assert_eq!(
            decide_ipv6_proxy_rule_action(&cfg_v6_on, &strict_rule, true, None, None),
            Ipv6ProxyRuleAction::DropIpv6Block(
                "IPv6 blocked to enforce strict CLI session IPv4 proxy fallback"
            )
        );
        assert_eq!(
            classify_connection_diagnostic_code_ctx(
                "IPV6_BLOCK",
                Some("IPv6 blocked to enforce strict CLI session IPv4 proxy fallback"),
                443,
                Some("run: curl.exe"),
            ),
            Some(ConnectionDiagnosticCode::Ipv6StrictSessionDrop)
        );
    }

    #[test]
    fn classify_udp_outbound_drop_checks_upstream_and_split_lane_before_allow_quic() {
        let http_id = Uuid::new_v4();
        let socks_no_udp_id = Uuid::new_v4();
        let mihomo_proxy = ProxyServerConfig {
            id: BUILTIN_MIHOMO_PROXY_ID,
            name: "Mihomo".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 17890,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        let http_proxy = ProxyServerConfig {
            id: http_id,
            name: "SplitHTTP".into(),
            protocol: ProxyProtocol::Http,
            host: "10.0.0.1".into(),
            port: 8080,
            username: None,
            password: None,
            udp_enabled: false,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        let socks_no_udp = ProxyServerConfig {
            id: socks_no_udp_id,
            name: "SplitSocksNoUdp".into(),
            protocol: ProxyProtocol::Socks5,
            host: "10.0.0.2".into(),
            port: 1080,
            username: None,
            password: None,
            udp_enabled: false,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        let mut cfg = AppConfig::default();
        cfg.proxies = vec![http_proxy.clone(), socks_no_udp];

        let http_target = antlane_common::custom_proxy_mihomo_name(http_id);
        let socks_no_udp_target = antlane_common::custom_proxy_mihomo_name(socks_no_udp_id);

        // Split-lane HTTP proxy via Mihomo on UDP/443 with allow_quic=false -> UpstreamUdpUnsupported
        assert_eq!(
            classify_udp_outbound_drop_code(&mihomo_proxy, false, Some(&http_target), 443, false, &cfg)
                .map(|(code, _)| code),
            Some(ConnectionDiagnosticCode::UpstreamUdpUnsupported)
        );
        // Split-lane SOCKS5 (!udp_enabled) via Mihomo on UDP/443 with allow_quic=false -> UpstreamUdpUnsupported
        assert_eq!(
            classify_udp_outbound_drop_code(&mihomo_proxy, false, Some(&socks_no_udp_target), 443, false, &cfg)
                .map(|(code, _)| code),
            Some(ConnectionDiagnosticCode::UpstreamUdpUnsupported)
        );
        // Direct HTTP proxy on UDP/443 with allow_quic=false -> UpstreamUdpUnsupported
        assert_eq!(
            classify_udp_outbound_drop_code(&http_proxy, false, None, 443, false, &cfg)
                .map(|(code, _)| code),
            Some(ConnectionDiagnosticCode::UpstreamUdpUnsupported)
        );
        // UDP-capable target on UDP/443 with allow_quic=false -> QuicFallbackDrop
        assert_eq!(
            classify_udp_outbound_drop_code(&mihomo_proxy, false, Some("US"), 443, false, &cfg)
                .map(|(code, _)| code),
            Some(ConnectionDiagnosticCode::QuicFallbackDrop)
        );
        // UDP-capable target on UDP/443 with allow_quic=true -> None (allowed)
        assert_eq!(
            classify_udp_outbound_drop_code(&mihomo_proxy, false, Some("US"), 443, true, &cfg),
            None
        );
    }

    #[test]
    fn round3_preset_snapshot_atomicity_dns_meta_and_udp_split_lane() {
        struct Capture(Arc<std::sync::Mutex<Vec<ConnectionEvent>>>);
        impl EventSink for Capture {
            fn emit(&self, ev: ConnectionEvent) {
                self.0.lock().unwrap().push(ev);
            }
        }

        let preset_a = Uuid::new_v4();
        let preset_b = Uuid::new_v4();
        let rule_a_id = Uuid::new_v4();
        let rule_b_id = Uuid::new_v4();
        let emitted = Arc::new(std::sync::Mutex::new(Vec::new()));
        let process_tree = Arc::new(ProcessTreeTracker::new());

        let make_rule = |id: Uuid, name: &str| AppRule {
            id,
            name: name.into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "atomic.exe".into(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        };

        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::clone(&process_tree),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx: tokio::sync::watch::channel(0).0,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(Capture(Arc::clone(&emitted))),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: 0,
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(None),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(Some(preset_a)),
            dns_ech_cache: DnsEchCache::default(),
        };

        // 1. Load Preset A rules into ProcessTreeTracker, then move active_preset_id to Preset B
        //    BEFORE ProcessTreeTracker swaps. Resolved process + event MUST keep preset_a!
        process_tree.update_rules_with_preset(&[make_rule(rule_a_id, "RuleA")], Some(preset_a));
        state.set_active_preset_id(preset_b);
        let pid = 9001u32;
        let ct = 134_000_000_000_000_000u64;
        let resolved_a = process_tree
            .resolve_record_with_runtime_query(
                crate::process_tree::ProcessRecord {
                    pid,
                    creation_time: ct,
                    parent_pid: 4,
                    exe_path: r"C:\Apps\atomic.exe".into(),
                    exe_name: "atomic.exe".into(),
                    package_family_name: None,
                    kernel_package_family: false,
                    cmdline: None,
                    cwd: None,
                    runtime_info_queried: false,
                    matched_rule_id: None,
                    matched_preset_id: None,
                    matched_rules_epoch: 0,
                    strict_conflict_blocked: false,
                    root_process_name: None,
                    evaluated_epoch: 0,
                    evaluated_roots_epoch: 0,
                    last_seen: Instant::now(),
                    exited: false,
                    exited_at_ms: None,
                },
                |_, _| (None, None),
            )
            .expect("resolved against preset A snapshot");
        assert_eq!(resolved_a.rule.id, rule_a_id);
        assert_eq!(resolved_a.preset_id, Some(preset_a));

        state.emit_event_with_meta(
            pid,
            resolved_a.exe_name.clone(),
            resolved_a.exe_path.clone(),
            None,
            "TCP",
            "1.1.1.1".into(),
            443,
            None,
            "PROXY",
            Some(resolved_a.rule.name.clone()),
            None,
            ConnectionEventMeta::from_resolved(&resolved_a),
        );

        // Now swap ProcessTreeTracker to Preset B -> carries preset_b
        process_tree.update_rules_with_preset(&[make_rule(rule_b_id, "RuleB")], Some(preset_b));
        let resolved_b = process_tree
            .resolve_record_with_runtime_query(
                crate::process_tree::ProcessRecord {
                    pid,
                    creation_time: ct,
                    parent_pid: 4,
                    exe_path: r"C:\Apps\atomic.exe".into(),
                    exe_name: "atomic.exe".into(),
                    package_family_name: None,
                    kernel_package_family: false,
                    cmdline: None,
                    cwd: None,
                    runtime_info_queried: false,
                    matched_rule_id: None,
                    matched_preset_id: None,
                    matched_rules_epoch: 0,
                    strict_conflict_blocked: false,
                    root_process_name: None,
                    evaluated_epoch: 0,
                    evaluated_roots_epoch: 0,
                    last_seen: Instant::now(),
                    exited: false,
                    exited_at_ms: None,
                },
                |_, _| (None, None),
            )
            .expect("resolved against preset B snapshot");
        assert_eq!(resolved_b.rule.id, rule_b_id);
        assert_eq!(resolved_b.preset_id, Some(preset_b));

        // Rule-matched event with preset_id=None and uncached PID must NOT fall back to current_active_preset_id()
        state.emit_event_with_meta(
            9999,
            "legacy.exe".into(),
            r"C:\legacy.exe".into(),
            None,
            "TCP",
            "1.1.1.1".into(),
            443,
            None,
            "PROXY_ERROR",
            Some("LegacyRule".into()),
            Some("err".into()),
            ConnectionEventMeta {
                rule_id: Some(Uuid::new_v4()),
                preset_id: None,
                ..Default::default()
            },
        );

        // 2. TCP DNS flow metadata retains original preset_id + process_creation_time across preset switch
        state.emit_dns_event_rate_limited_with_meta(
            9002,
            "dnsapp.exe".into(),
            r"C:\dnsapp.exe".into(),
            None,
            "TCP",
            "8.8.8.8".into(),
            53,
            Some("example.com".into()),
            "DNS_PROXY",
            Some("RuleA".into()),
            None,
            ConnectionEventMeta {
                rule_id: Some(rule_a_id),
                preset_id: Some(preset_a),
                process_creation_time: ct,
                ..Default::default()
            },
        );

        // 3. UDP split-lane event populates structured split_lane_name
        let udp_policy = UdpBindPolicy {
            pid: 9003,
            process_name: "udpapp.exe".into(),
            process_path: r"C:\udpapp.exe".into(),
            root_process_name: None,
            rule_id: rule_b_id,
            rule_name: "RuleB".into(),
            mihomo_target: None,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            kill_switch: false,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            target_exempt_direct: false,
            preset_id: Some(preset_b),
            process_creation_time: ct,
            event_logged: false,
            roots_epoch: 0,
            created_at: Instant::now(),
            last_active_ms: 0,
        };
        let udp_key = UdpPolicyKey {
            local_ip: Ipv4Addr::new(127, 0, 0, 1),
            local_port: 54321,
            remote_ip: Ipv4Addr::new(1, 1, 1, 1),
            remote_port: 443,
        };
        emit_udp_policy_event_dedup_diag(
            &state,
            udp_key,
            &udp_policy,
            Ipv4Addr::new(1, 1, 1, 1),
            443,
            Some("api.openai.com".into()),
            "QUIC_FALLBACK_DROP",
            Some("RuleB · OpenAI".into()),
            Some("UDP blocked to enforce TCP fallback over proxy".into()),
            Some(ConnectionDiagnosticCode::UpstreamUdpUnsupported),
            None,
            Some("OpenAI".into()),
        );

        let list = emitted.lock().unwrap();
        assert_eq!(list.len(), 4);
        assert_eq!(list[0].rule_id, Some(rule_a_id));
        assert_eq!(list[0].preset_id, Some(preset_a));
        assert_eq!(list[1].preset_id, None);
        assert_eq!(list[2].decision, "DNS_PROXY");
        assert_eq!(list[2].preset_id, Some(preset_a));
        assert_eq!(list[2].process_creation_time, Some(ct));
        assert_eq!(list[3].split_lane_name.as_deref(), Some("OpenAI"));
        assert_eq!(list[3].preset_id, Some(preset_b));
        assert_eq!(
            list[3].diagnostic_code,
            Some(ConnectionDiagnosticCode::UpstreamUdpUnsupported)
        );
    }

    #[test]
    fn round4_atomic_pair_rules_epoch_and_udp_split_lane_id() {
        struct Capture(Arc<std::sync::Mutex<Vec<ConnectionEvent>>>);
        impl EventSink for Capture {
            fn emit(&self, ev: ConnectionEvent) {
                self.0.lock().unwrap().push(ev);
            }
        }

        let preset_a = Uuid::new_v4();
        let preset_b = Uuid::new_v4();
        let shared_rule_id = Uuid::new_v4();
        let lane_id = Uuid::new_v4();
        let emitted = Arc::new(std::sync::Mutex::new(Vec::new()));
        let process_tree = Arc::new(ProcessTreeTracker::new());

        let rule = AppRule {
            id: shared_rule_id,
            name: "SharedApp".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "r4app.exe".into(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        };

        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::clone(&process_tree),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx: tokio::sync::watch::channel(0).0,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(Capture(Arc::clone(&emitted))),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: 0,
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(None),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(Some(preset_a)),
            dns_ech_cache: DnsEchCache::default(),
        };

        // P2-2: Resolve PID under Preset A, then bump policy_epoch via IPv6 toggle & CLI run session
        // add/remove (without changing rules). Both fast-cache re-resolve AND cached lineage lookup MUST
        // preserve preset_id == Some(preset_a)!
        process_tree.update_rules_with_preset(std::slice::from_ref(&rule), Some(preset_a));
        let pid = 9401u32;
        let ct = 134_111_000_000_000_000u64;
        let r0 = process_tree
            .resolve_record_with_runtime_query(
                crate::process_tree::ProcessRecord {
                    pid,
                    creation_time: ct,
                    parent_pid: 4,
                    exe_path: r"C:\Apps\r4app.exe".into(),
                    exe_name: "r4app.exe".into(),
                    package_family_name: None,
                    kernel_package_family: false,
                    cmdline: None,
                    cwd: None,
                    runtime_info_queried: false,
                    matched_rule_id: None,
                    matched_preset_id: None,
                    matched_rules_epoch: 0,
                    strict_conflict_blocked: false,
                    root_process_name: None,
                    evaluated_epoch: 0,
                    evaluated_roots_epoch: 0,
                    last_seen: Instant::now(),
                    exited: false,
                    exited_at_ms: None,
                },
                |_, _| (None, None),
            )
            .expect("initial resolve under preset A");
        assert_eq!(r0.rule.id, shared_rule_id);
        assert_eq!(r0.preset_id, Some(preset_a));

        // Bump policy_epoch via IPv6 toggle
        process_tree.set_block_ipv6_on_proxy(false);
        let r_after_v6 = process_tree
            .resolve_record_with_runtime_query(
                crate::process_tree::ProcessRecord {
                    pid,
                    creation_time: ct,
                    parent_pid: 4,
                    exe_path: r"C:\Apps\r4app.exe".into(),
                    exe_name: "r4app.exe".into(),
                    package_family_name: None,
                    kernel_package_family: false,
                    cmdline: None,
                    cwd: None,
                    runtime_info_queried: false,
                    matched_rule_id: None,
                    matched_preset_id: None,
                    matched_rules_epoch: 0,
                    strict_conflict_blocked: false,
                    root_process_name: None,
                    evaluated_epoch: 0,
                    evaluated_roots_epoch: 0,
                    last_seen: Instant::now(),
                    exited: false,
                    exited_at_ms: None,
                },
                |_, _| (None, None),
            )
            .expect("re-resolve after IPv6 toggle");
        assert_eq!(r_after_v6.preset_id, Some(preset_a));
        let cached_after_v6 = process_tree.lookup_cached_lineage_for_event_with_ct(pid, ct);
        assert_eq!(cached_after_v6.0, Some(shared_rule_id));
        assert_eq!(cached_after_v6.1, Some(preset_a));

        // Register & remove an unrelated CLI run session -> bumps policy_epoch, NOT rules_epoch
        let sid = antlane_common::new_run_session_id();
        process_tree.register_run_session(crate::process_tree::EphemeralRunSession {
            session_id: sid,
            root_pid: 9999,
            root_creation_time: 123,
            root_exe_path: r"C:\Windows\System32\curl.exe".into(),
            root_exe_name: "curl.exe".into(),
            rule: AppRule {
                id: sid,
                name: "run: curl.exe".into(),
                enabled: true,
                match_mode: MatchMode::ExecutablePath,
                pattern: r"C:\Windows\System32\curl.exe".into(),
                include_children: false,
                kill_switch: false,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: None,
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: Vec::new(),
                exit_guard: None,
                process_filter: None,
            },
            owner_client_pid: 1,
            owner_client_creation_time: 1,
            owner_sid: Vec::new(),
            detached: false,
            shim_name: None,
            created_at: Instant::now(),
        });
        assert!(process_tree
            .unregister_run_session(sid, 1, 1, true)
            .expect("unregister CLI run session succeeds")
            .is_some());
        let r_after_sess = process_tree
            .resolve_record_with_runtime_query(
                crate::process_tree::ProcessRecord {
                    pid,
                    creation_time: ct,
                    parent_pid: 4,
                    exe_path: r"C:\Apps\r4app.exe".into(),
                    exe_name: "r4app.exe".into(),
                    package_family_name: None,
                    kernel_package_family: false,
                    cmdline: None,
                    cwd: None,
                    runtime_info_queried: false,
                    matched_rule_id: None,
                    matched_preset_id: None,
                    matched_rules_epoch: 0,
                    strict_conflict_blocked: false,
                    root_process_name: None,
                    evaluated_epoch: 0,
                    evaluated_roots_epoch: 0,
                    last_seen: Instant::now(),
                    exited: false,
                    exited_at_ms: None,
                },
                |_, _| (None, None),
            )
            .expect("re-resolve after session add/remove");
        assert_eq!(r_after_sess.preset_id, Some(preset_a));
        let cached_after_sess = process_tree.lookup_cached_lineage_for_event_with_ct(pid, ct);
        assert_eq!(cached_after_sess.0, Some(shared_rule_id));
        assert_eq!(cached_after_sess.1, Some(preset_a));

        // P1-1: Switch to Preset B with duplicate rule UUID; re-evaluate same PID under Preset B.
        // Delayed emit_event_with_meta with meta.rule_id = Some(shared_rule_id) and meta.preset_id = None
        // MUST emit preset_id == None (NEVER borrow Preset B from cache!).
        process_tree.update_rules_with_preset(std::slice::from_ref(&rule), Some(preset_b));
        state.set_active_preset_id(preset_b);
        let r_b = process_tree
            .resolve_record_with_runtime_query(
                crate::process_tree::ProcessRecord {
                    pid,
                    creation_time: ct,
                    parent_pid: 4,
                    exe_path: r"C:\Apps\r4app.exe".into(),
                    exe_name: "r4app.exe".into(),
                    package_family_name: None,
                    kernel_package_family: false,
                    cmdline: None,
                    cwd: None,
                    runtime_info_queried: false,
                    matched_rule_id: None,
                    matched_preset_id: None,
                    matched_rules_epoch: 0,
                    strict_conflict_blocked: false,
                    root_process_name: None,
                    evaluated_epoch: 0,
                    evaluated_roots_epoch: 0,
                    last_seen: Instant::now(),
                    exited: false,
                    exited_at_ms: None,
                },
                |_, _| (None, None),
            )
            .expect("resolve under preset B");
        assert_eq!(r_b.preset_id, Some(preset_b));

        state.emit_event_with_meta(
            pid,
            "r4app.exe".into(),
            r"C:\Apps\r4app.exe".into(),
            None,
            "TCP",
            "1.1.1.1".into(),
            443,
            None,
            "PROXY_ERROR",
            Some("SharedApp".into()),
            Some("delayed".into()),
            ConnectionEventMeta {
                rule_id: Some(shared_rule_id),
                preset_id: None,
                process_creation_time: ct,
                ..Default::default()
            },
        );

        // P2-3 & P2-5: UDP split-lane event populates split_lane_id, split_lane_name, preset_id, process_creation_time
        let udp_policy = UdpBindPolicy {
            pid,
            process_name: "r4app.exe".into(),
            process_path: r"C:\Apps\r4app.exe".into(),
            root_process_name: None,
            rule_id: shared_rule_id,
            rule_name: "SharedApp".into(),
            mihomo_target: None,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            kill_switch: false,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            target_exempt_direct: false,
            preset_id: Some(preset_b),
            process_creation_time: ct,
            event_logged: false,
            roots_epoch: 0,
            created_at: Instant::now(),
            last_active_ms: 0,
        };
        let udp_key = UdpPolicyKey {
            local_ip: Ipv4Addr::new(127, 0, 0, 1),
            local_port: 55000,
            remote_ip: Ipv4Addr::new(1, 1, 1, 1),
            remote_port: 443,
        };
        emit_udp_policy_event_dedup_diag(
            &state,
            udp_key,
            &udp_policy,
            Ipv4Addr::new(1, 1, 1, 1),
            443,
            Some("api.example.com".into()),
            "QUIC_FALLBACK_DROP",
            Some("SharedApp · AutoLane".into()),
            Some("QUIC blocked".into()),
            Some(ConnectionDiagnosticCode::QuicFallbackDrop),
            Some(lane_id),
            Some("AutoLane".into()),
        );

        let list = emitted.lock().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].rule_id, Some(shared_rule_id));
        assert_eq!(
            list[0].preset_id, None,
            "P1-1: delayed event with rule_id and preset_id=None must NEVER borrow cached Preset B"
        );
        assert_eq!(list[1].split_lane_id, Some(lane_id));
        assert_eq!(list[1].split_lane_name.as_deref(), Some("AutoLane"));
        assert_eq!(list[1].preset_id, Some(preset_b));
        assert_eq!(list[1].process_creation_time, Some(ct));
    }

    #[test]
    fn round5_exit_guard_block_retains_explicit_rule_and_preset_meta_after_switch() {
        struct Capture(Arc<std::sync::Mutex<Vec<ConnectionEvent>>>);
        impl EventSink for Capture {
            fn emit(&self, ev: ConnectionEvent) {
                self.0.lock().unwrap().push(ev);
            }
        }

        let preset_a = Uuid::new_v4();
        let preset_b = Uuid::new_v4();
        let rule_a_id = Uuid::new_v4();
        let rule_b_id = Uuid::new_v4();
        let emitted = Arc::new(std::sync::Mutex::new(Vec::new()));
        let process_tree = Arc::new(ProcessTreeTracker::new());

        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::clone(&process_tree),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx: tokio::sync::watch::channel(0).0,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(Capture(Arc::clone(&emitted))),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: 0,
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(None),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
            wsl: WslState::default(),
            active_preset_id: RwLock::new(Some(preset_b)),
            dns_ech_cache: DnsEchCache::default(),
        };

        // Switch ProcessTreeTracker to Preset B / Rule B and cache PID under Rule B
        let rule_b = AppRule {
            id: rule_b_id,
            name: "RuleB".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "r5app.exe".into(),
            include_children: false,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        };
        process_tree.update_rules_with_preset(&[rule_b], Some(preset_b));
        let pid = 9501u32;
        let ct = 134_222_000_000_000_000u64;
        let resolved_b = process_tree
            .resolve_record_with_runtime_query(
                crate::process_tree::ProcessRecord {
                    pid,
                    creation_time: ct,
                    parent_pid: 4,
                    exe_path: r"C:\Apps\r5app.exe".into(),
                    exe_name: "r5app.exe".into(),
                    package_family_name: None,
                    kernel_package_family: false,
                    cmdline: None,
                    cwd: None,
                    runtime_info_queried: false,
                    matched_rule_id: None,
                    matched_preset_id: None,
                    matched_rules_epoch: 0,
                    strict_conflict_blocked: false,
                    root_process_name: None,
                    evaluated_epoch: 0,
                    evaluated_roots_epoch: 0,
                    last_seen: Instant::now(),
                    exited: false,
                    exited_at_ms: None,
                },
                |_, _| (None, None),
            )
            .expect("cached under Preset B / Rule B");
        assert_eq!(resolved_b.rule.id, rule_b_id);
        assert_eq!(resolved_b.preset_id, Some(preset_b));

        // Older UDP policy for Preset A / Rule A fires EXIT_GUARD_BLOCK
        state.emit_exit_guard_block_event_rate_limited(
            pid,
            "r5app.exe".into(),
            r"C:\Apps\r5app.exe".into(),
            None,
            "UDP",
            "1.1.1.1".into(),
            443,
            None,
            Some("RuleA".into()),
            "Exit Guard tripped".into(),
            ConnectionEventMeta {
                rule_id: Some(rule_a_id),
                preset_id: Some(preset_a),
                process_creation_time: ct,
                diagnostic_code: Some(ConnectionDiagnosticCode::ExitGuardTripped),
                ..Default::default()
            },
        );

        let list = emitted.lock().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].decision, "EXIT_GUARD_BLOCK");
        assert_eq!(list[0].rule_id, Some(rule_a_id));
        assert_eq!(list[0].preset_id, Some(preset_a));
        assert_eq!(list[0].process_creation_time, Some(ct));
        assert_eq!(
            list[0].diagnostic_code,
            Some(ConnectionDiagnosticCode::ExitGuardTripped)
        );
    }

    #[test]
    fn udp_socket_close_reverse_index_removes_targeted_entries_without_leaks() {
        struct NoopSink;
        impl EventSink for NoopSink {
            fn emit(&self, _event: ConnectionEvent) {}
        }
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = SharedInterceptorState {
            config: RwLock::new(AppConfig::default()),
            health: RwLock::new(std::collections::HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            udp_flow_pids: DashMap::new(),
            flow_layer_active: AtomicBool::new(true),
            tcp_bypass: DashMap::new(),
            ipv6_udp_bypass: Ipv6UdpBypassCache::new(),
            udp_policies: UdpPolicyCache::new(),
            udp_relays: UdpRelayCache::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(NoopSink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: 1,
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(std::collections::HashMap::new()),
            mihomo_split_direct_port: RwLock::new(None),
            exit_guard_states: RwLock::new(std::collections::HashMap::new()),
            active_udp_relay_tasks: DashMap::new(),
            udp_global_revoke_epoch: AtomicU64::new(0),
            udp_rule_revoke_epochs: DashMap::new(),
            mihomo_direct_blocked_rules: RwLock::new(std::collections::HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(None),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: BoundedLogDedupCache::new(),
            ipv6_log_last: BoundedLogDedupCache::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: BoundedLogDedupCache::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            dns_ech_cache: DnsEchCache::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
            active_preset_id: RwLock::new(None),
        };

        let make_policy = |pid: u32, last_ms: u64| UdpBindPolicy {
            pid,
            process_name: "app.exe".into(),
            process_path: String::new(),
            root_process_name: None,
            rule_id: Uuid::new_v4(),
            rule_name: "r".into(),
            action: RuleAction::Direct,
            mihomo_target: None,
            kill_switch: false,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            target_exempt_direct: false,
            preset_id: None,
            process_creation_time: 0,
            event_logged: false,
            roots_epoch: 1,
            created_at: Instant::now(),
            last_active_ms: last_ms,
        };
        let make_channel = move |id: u64, pid: u32| {
            let (tx, _rx) = mpsc::channel(4);
            UdpRelayChannel::new(
                id,
                UdpRelayRouteKey {
                    pid,
                    is_fake_ip: false,
                    rule_id: Uuid::new_v4(),
                    roots_epoch: 1,
                    ks_strict_epoch: 1,
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                    proxy_host: "127.0.0.1".into(),
                    proxy_port: 17890,
                    proxy_username: None,
                    proxy_password: None,
                },
                tx,
            )
            .0
        };

        let now_ms = monotonic_now_ms();
        // Seed 1,000 unrelated entries
        for i in 0..1000u32 {
            let port = 20000 + (i % 1000) as u16;
            let k = UdpPolicyKey {
                local_ip: Ipv4Addr::new(10, 0, (i / 256) as u8, (i % 256) as u8),
                local_port: port,
                remote_ip: Ipv4Addr::new(1, 1, 1, 1),
                remote_port: 443,
            };
            state.udp_policies.insert(k, make_policy(10_000 + i, now_ms));
        }

        let ip1 = Ipv4Addr::new(192, 168, 1, 10);
        let ip2 = Ipv4Addr::new(192, 168, 1, 20);
        let v6_a = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
        let v6_b = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2);

        let pk1 = UdpPolicyKey { local_ip: ip1, local_port: 55000, remote_ip: Ipv4Addr::new(8, 8, 8, 8), remote_port: 53 };
        let pk2 = UdpPolicyKey { local_ip: ip2, local_port: 55000, remote_ip: Ipv4Addr::new(8, 8, 8, 8), remote_port: 53 };
        state.udp_policies.insert(pk1, make_policy(5001, now_ms));
        state.udp_policies.insert(pk2, make_policy(5001, now_ms));

        let bk_a = (v6_a, 55000, Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1), 443);
        let bk_b = (v6_b, 55000, Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1), 443);
        state.ipv6_udp_bypass.insert(bk_a, (5001, 1, now_ms));
        state.ipv6_udp_bypass.insert(bk_b, (5001, 1, now_ms));

        let sk1 = UdpSocketKey { client_ip: ip1, client_port: 55000, pid: 5001 };
        let sk2 = UdpSocketKey { client_ip: ip2, client_port: 55000, pid: 5001 };
        let lane = UdpOutboundLaneKey { proxy_id: BUILTIN_MIHOMO_PROXY_ID, proxy_port: 17890 };
        state.udp_relays.insert_lane(UdpSessionKey { socket: sk1, lane }, make_channel(1, 5001));
        state.udp_relays.insert_lane(UdpSessionKey { socket: sk2, lane }, make_channel(2, 5001));

        assert_eq!(state.udp_policies.len(), state.udp_policies.reverse_index_len());
        assert_eq!(state.ipv6_udp_bypass.len(), state.ipv6_udp_bypass.reverse_index_len());
        assert_eq!(state.udp_relays.len(), state.udp_relays.reverse_index_len());

        // Closing unrelated socket removes nothing
        state.remove_udp_flows_for_socket(59999, IpAddr::V4(ip1), 9999);
        assert_eq!(state.udp_policies.len(), 1002);
        assert_eq!(state.ipv6_udp_bypass.len(), 2);
        assert_eq!(state.udp_relays.len(), 2);

        // Specific IPv4 close removes ONLY ip1 policy and relay; leaves ip2 and IPv6 bypasses intact
        state.remove_udp_flows_for_socket(55000, IpAddr::V4(ip1), 5001);
        assert!(!state.udp_policies.contains_key(&pk1));
        assert!(state.udp_policies.contains_key(&pk2));
        assert!(state.ipv6_udp_bypass.contains_key(&bk_a));
        assert!(state.ipv6_udp_bypass.contains_key(&bk_b));
        assert!(!state.udp_relays.contains_key(&sk1));
        assert!(state.udp_relays.contains_key(&sk2));

        // Specific IPv6 close removes ONLY bk_a among IPv6 bypasses (leaving bk_b intact),
        // and treats local_v4_filter as None (dual-stack) so pk2 and sk2 are removed too.
        state.remove_udp_flows_for_socket(55000, IpAddr::V6(v6_a), 5001);
        assert!(!state.ipv6_udp_bypass.contains_key(&bk_a));
        assert!(state.ipv6_udp_bypass.contains_key(&bk_b));
        assert!(!state.udp_policies.contains_key(&pk2));
        assert!(!state.udp_relays.contains_key(&sk2));

        // Wildcard :: close removes remaining bk_b
        state.remove_udp_flows_for_socket(55000, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 5001);
        assert!(!state.ipv6_udp_bypass.contains_key(&bk_b));
        assert_eq!(state.udp_policies.len(), state.udp_policies.reverse_index_len());
        assert_eq!(state.ipv6_udp_bypass.reverse_index_len(), 0);
        assert_eq!(state.udp_relays.reverse_index_len(), 0);

        // prune_idle_udp_flows_at cleans reverse indexes without leaks
        state.prune_idle_udp_flows_at(now_ms + 5000, 100);
        assert_eq!(state.udp_policies.len(), 0);
        assert_eq!(state.udp_policies.reverse_index_len(), 0);

        // clear_caches cleans everything cleanly
        state.udp_policies.insert(pk1, make_policy(5001, now_ms));
        state.ipv6_udp_bypass.insert(bk_a, (5001, 1, now_ms));
        state.udp_relays.insert_lane(UdpSessionKey { socket: sk1, lane }, make_channel(3, 5001));
        state.clear_caches();
        assert_eq!(state.udp_policies.len(), 0);
        assert_eq!(state.udp_policies.reverse_index_len(), 0);
        assert_eq!(state.ipv6_udp_bypass.len(), 0);
        assert_eq!(state.ipv6_udp_bypass.reverse_index_len(), 0);
        assert_eq!(state.udp_relays.len(), 0);
        assert_eq!(state.udp_relays.reverse_index_len(), 0);
    }

    #[test]
    fn udp_reverse_index_concurrent_insert_remove_and_port_reuse_stays_consistent() {
        let policy_cache = Arc::new(UdpPolicyCache::new());
        let bypass_cache = Arc::new(Ipv6UdpBypassCache::new());
        let relay_cache = Arc::new(UdpRelayCache::new());
        let ports: [u16; 4] = [40000, 40001, 40002, 40003];
        let pids: [u32; 4] = [1001, 1002, 1003, 1004];
        let now_ms = monotonic_now_ms();
        let rule_id = Uuid::new_v4();

        let make_policy = move |pid: u32| UdpBindPolicy {
            pid,
            process_name: "app.exe".into(),
            process_path: "C:\\app.exe".into(),
            root_process_name: None,
            rule_id,
            rule_name: "r".into(),
            mihomo_target: None,
            action: RuleAction::Direct,
            kill_switch: false,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            target_exempt_direct: false,
            preset_id: None,
            process_creation_time: 0,
            event_logged: false,
            roots_epoch: 1,
            created_at: Instant::now(),
            last_active_ms: now_ms,
        };
        let make_channel = move |id: u64, pid: u32| {
            let (tx, _rx) = mpsc::channel(2);
            UdpRelayChannel::new(
                id,
                UdpRelayRouteKey {
                    pid,
                    is_fake_ip: false,
                    rule_id,
                    roots_epoch: 1,
                    ks_strict_epoch: 1,
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                    proxy_host: "127.0.0.1".into(),
                    proxy_port: 17890,
                    proxy_username: None,
                    proxy_password: None,
                },
                tx,
            )
            .0
        };

        let mut handles = Vec::new();
        for tid in 0..6u32 {
            let p_cache = Arc::clone(&policy_cache);
            let b_cache = Arc::clone(&bypass_cache);
            let r_cache = Arc::clone(&relay_cache);
            handles.push(std::thread::spawn(move || {
                let v4_a = Ipv4Addr::new(192, 168, 1, 10);
                let v4_b = Ipv4Addr::new(192, 168, 1, 20);
                let v6_a = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
                let v6_b = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2);
                let remote_v4 = Ipv4Addr::new(8, 8, 8, 8);
                let remote_v6 = Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1);
                let lane = UdpOutboundLaneKey {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                    proxy_port: 17890,
                };
                for iter in 0..4000u32 {
                    let seed = iter.wrapping_mul(31).wrapping_add(tid.wrapping_mul(97));
                    let port = ports[(seed as usize) % ports.len()];
                    let pid = pids[((seed >> 2) as usize) % pids.len()];
                    let local_v4 = if (seed & 16) == 0 { v4_a } else { v4_b };
                    let local_v6 = if (seed & 16) == 0 { v6_a } else { v6_b };

                    let pk = UdpPolicyKey {
                        local_ip: local_v4,
                        local_port: port,
                        remote_ip: remote_v4,
                        remote_port: 443,
                    };
                    let bk = (local_v6, port, remote_v6, 443);
                    let sk = UdpSocketKey {
                        client_ip: local_v4,
                        client_port: port,
                        pid,
                    };
                    let session_key = UdpSessionKey { socket: sk, lane };

                    match (seed >> 5) % 10 {
                        0..=3 => {
                            p_cache.insert(pk, make_policy(pid));
                            b_cache.insert(bk, (pid, 1, now_ms));
                            r_cache.insert_lane(
                                session_key,
                                make_channel((tid as u64) << 32 | iter as u64, pid),
                            );
                        }
                        4..=5 => {
                            p_cache.remove(&pk);
                            b_cache.remove(&bk);
                            r_cache.remove(&sk);
                        }
                        6..=7 => {
                            p_cache.remove_for_socket(pid, port, Some(local_v4));
                            b_cache.remove_for_socket(pid, port, IpAddr::V6(local_v6));
                            r_cache.remove_for_pid_port(pid, port);
                        }
                        8 => {
                            let target_pid = pids[(iter as usize) % pids.len()];
                            p_cache.retain(|_, p| p.pid != target_pid);
                            b_cache.retain(|_, v| v.0 != target_pid);
                            r_cache.retain(|k, _| k.pid != target_pid);
                        }
                        _ => {
                            if iter % 40 == 0 {
                                p_cache.clear();
                                b_cache.clear();
                            }
                            let _ = r_cache.remove_lane_if_matching(
                                &session_key,
                                (tid as u64) << 32 | iter as u64,
                            );
                        }
                    }
                }
            }));
        }
        for handle in handles {
            handle.join().expect("worker thread panicked");
        }

        assert_eq!(policy_cache.len(), policy_cache.reverse_index_len());
        assert_eq!(bypass_cache.len(), bypass_cache.reverse_index_len());
        assert_eq!(relay_cache.len(), relay_cache.reverse_index_len());

        for &pid in &pids {
            for &port in &ports {
                policy_cache.remove_for_socket(pid, port, None);
                bypass_cache.remove_for_socket(pid, port, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
                relay_cache.remove_for_pid_port(pid, port);
            }
        }
        assert_eq!(policy_cache.len(), 0);
        assert_eq!(policy_cache.reverse_index_len(), 0);
        assert_eq!(bypass_cache.len(), 0);
        assert_eq!(bypass_cache.reverse_index_len(), 0);
        assert_eq!(relay_cache.len(), 0);
        assert_eq!(relay_cache.reverse_index_len(), 0);
    }
}
