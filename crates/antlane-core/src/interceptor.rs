use crate::nat_table::{rewrite_ipv4_tcp_packet, NatFlowEntry, NatKey, NatTable, PacketRewriteOutcome};
use crate::process_tree::ProcessTreeTracker;
use crate::proxy_client::{connect_via_proxy, Socks5UdpRelay, TargetAddr};
use crate::sniffer::{sniff_domain, tls_client_hello_expected_len};
use crate::windivert_ffi::{
    recalc_ipv4_checksums_in_place, WinDivertAddress, WinDivertApi, WinDivertHandle,
    WINDIVERT_EVENT_SOCKET_BIND, WINDIVERT_EVENT_SOCKET_CLOSE, WINDIVERT_EVENT_SOCKET_CONNECT,
    WINDIVERT_FLAG_RECV_ONLY, WINDIVERT_FLAG_SNIFF, WINDIVERT_LAYER_NETWORK,
    WINDIVERT_LAYER_SOCKET, WINDIVERT_MTU_MAX, WINDIVERT_PARAM_QUEUE_LENGTH,
    WINDIVERT_PARAM_QUEUE_SIZE, WINDIVERT_PARAM_QUEUE_TIME,
};
use antlane_common::{
    AppConfig, ConnectionEvent, ProxyHealthStatus, ProxyProtocol, ProxyServerConfig, RuleAction,
};
use anyhow::{anyhow, Result};
use dashmap::DashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use uuid::Uuid;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

pub const SOCKET_LAYER_FILTER: &str = "!loopback and (tcp or udp)";
pub const NETWORK_LAYER_FILTER: &str =
    "!loopback and ((ip and (tcp or udp)) or (ipv6 and outbound and (tcp or udp)))";

#[derive(Debug, Clone)]
pub struct UdpBindPolicy {
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub root_process_name: Option<String>,
    #[allow(dead_code)]
    pub rule_id: Uuid,
    pub rule_name: String,
    pub action: RuleAction,
    pub kill_switch: bool,
    pub event_logged: bool,
    #[allow(dead_code)]
    pub created_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpSessionKey {
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
}

pub struct UdpRelayChannel {
    tx: mpsc::Sender<(Ipv4Addr, u16, Vec<u8>)>,
    last_active: Instant,
}

impl UdpRelayChannel {
    pub fn is_recent(&self, now: Instant, max_idle: Duration) -> bool {
        now.duration_since(self.last_active) < max_idle
    }
}

pub trait EventSink: Send + Sync + 'static {
    fn emit(&self, event: ConnectionEvent);
}

pub struct InterceptorCounters {
    pub total_connections: AtomicU64,
    pub total_blocked: AtomicU64,
    pub total_proxied: AtomicU64,
}

impl Default for InterceptorCounters {
    fn default() -> Self {
        Self {
            total_connections: AtomicU64::new(0),
            total_blocked: AtomicU64::new(0),
            total_proxied: AtomicU64::new(0),
        }
    }
}

pub struct SharedInterceptorState {
    pub config: RwLock<AppConfig>,
    pub health: RwLock<std::collections::HashMap<Uuid, ProxyHealthStatus>>,
    pub proxy_ips: RwLock<std::collections::HashMap<Uuid, Vec<IpAddr>>>,
    pub process_tree: Arc<ProcessTreeTracker>,
    pub nat_table: Arc<NatTable>,
    pub socket_pids: DashMap<(bool, u8, u16), u32>,
    pub tcp_bypass: DashMap<(u16, IpAddr, u16), Instant>,
    pub udp_policies: DashMap<u16, UdpBindPolicy>,
    pub udp_relays: DashMap<UdpSessionKey, UdpRelayChannel>,
    pub policy_tx: tokio::sync::watch::Sender<u64>,
    pub counters: InterceptorCounters,
    pub event_sink: Arc<dyn EventSink>,
    pub next_event_id: AtomicU64,
    pub next_flow_id: AtomicU64,
    pub self_pid: u32,
}

impl SharedInterceptorState {
    pub fn clear_caches(&self) {
        self.tcp_bypass.clear();
        self.udp_policies.clear();
        self.udp_relays.clear();
        let _ = self.policy_tx.send_modify(|v| *v = v.wrapping_add(1));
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
        if proxy.host.eq_ignore_ascii_case("localhost") && dst_ip.is_loopback() {
            return true;
        }
        self.proxy_ips
            .read()
            .unwrap()
            .get(&proxy.id)
            .map(|ips| ips.contains(&IpAddr::V4(dst_ip)))
            .unwrap_or(false)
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
    ) {
        let id = self.next_event_id.fetch_add(1, Ordering::Relaxed) + 1;
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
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
        });
    }
}

pub struct WinDivertInterceptor {
    relay_port: u16,
    running: Arc<AtomicBool>,
    socket_handle: Arc<WinDivertHandle>,
    network_handle: Arc<WinDivertHandle>,
    socket_thread: Option<JoinHandle<()>>,
    network_thread: Option<JoinHandle<()>>,
    relay_task: Option<tokio::task::JoinHandle<()>>,
}

impl WinDivertInterceptor {
    pub async fn start(
        api: Arc<WinDivertApi>,
        state: Arc<SharedInterceptorState>,
    ) -> Result<Self> {
        let listener = match TcpListener::bind("0.0.0.0:19081").await {
            Ok(l) => l,
            Err(_) => TcpListener::bind("0.0.0.0:0").await?,
        };
        let relay_port = listener.local_addr()?.port();

        // WINDIVERT_LAYER_SOCKET requires WINDIVERT_FLAG_RECV_ONLY; we open with SNIFF | RECV_ONLY
        // to track (protocol, local_port) -> PID in real time while NETWORK layer enforces blocking & NAT.
        let socket_handle = Arc::new(api.open(
            SOCKET_LAYER_FILTER,
            WINDIVERT_LAYER_SOCKET,
            100,
            WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
        )?);
        let _ = socket_handle.set_param(WINDIVERT_PARAM_QUEUE_LENGTH, 8192);
        let _ = socket_handle.set_param(WINDIVERT_PARAM_QUEUE_TIME, 2000);

        let network_handle = Arc::new(api.open(
            NETWORK_LAYER_FILTER,
            WINDIVERT_LAYER_NETWORK,
            90,
            0,
        )?);
        let _ = network_handle.set_param(WINDIVERT_PARAM_QUEUE_LENGTH, 16384);
        let _ = network_handle.set_param(WINDIVERT_PARAM_QUEUE_SIZE, 16 * 1024 * 1024);

        let running = Arc::new(AtomicBool::new(true));
        let rt_handle = tokio::runtime::Handle::current();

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
            "WinDivert dual-layer interceptor started (TCP relay port {})",
            relay_port
        );
        Ok(Self {
            relay_port,
            running,
            socket_handle,
            network_handle,
            socket_thread: Some(socket_thread),
            network_thread: Some(network_thread),
            relay_task: Some(relay_task),
        })
    }

    pub fn relay_port(&self) -> u16 {
        self.relay_port
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        self.socket_handle.shutdown_both();
        self.network_handle.shutdown_both();
        if let Some(task) = self.relay_task.take() {
            task.abort();
        }
        if let Some(t) = self.socket_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.network_thread.take() {
            let _ = t.join();
        }
        info!("WinDivert interceptor stopped");
    }
}

impl Drop for WinDivertInterceptor {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_socket_loop(
    handle: Arc<WinDivertHandle>,
    state: Arc<SharedInterceptorState>,
    running: Arc<AtomicBool>,
) {
    let mut addr = WinDivertAddress::default();
    while running.load(Ordering::Relaxed) {
        match handle.recv(&mut [], &mut addr) {
            Ok(_) => {}
            Err(e) => {
                if running.load(Ordering::Relaxed) {
                    warn!("WinDivert SOCKET recv exited: {}", e);
                }
                break;
            }
        }

        let sock = addr.socket();
        let event = addr.event();
        let pid = sock.process_id;
        if pid <= 4 || pid == state.self_pid {
            continue;
        }
        if event == WINDIVERT_EVENT_SOCKET_BIND || event == WINDIVERT_EVENT_SOCKET_CONNECT {
            if sock.local_port != 0 {
                state
                    .socket_pids
                    .insert((addr.ipv6(), sock.protocol, sock.local_port), pid);
            }
        } else if event == WINDIVERT_EVENT_SOCKET_CLOSE && sock.local_port != 0 {
            state
                .socket_pids
                .remove(&(addr.ipv6(), sock.protocol, sock.local_port));
            if !addr.ipv6() && sock.protocol == 17 {
                state.udp_policies.remove(&sock.local_port);
            }
        }
    }
}

fn run_network_loop(
    api: Arc<WinDivertApi>,
    handle: Arc<WinDivertHandle>,
    relay_port: u16,
    state: Arc<SharedInterceptorState>,
    running: Arc<AtomicBool>,
    rt: tokio::runtime::Handle,
) {
    let mut packet = vec![0u8; WINDIVERT_MTU_MAX];
    let mut addr = WinDivertAddress::default();

    while running.load(Ordering::Relaxed) {
        let len = match handle.recv(&mut packet, &mut addr) {
            Ok(n) => n,
            Err(e) => {
                if running.load(Ordering::Relaxed) {
                    warn!("WinDivert NETWORK recv exited: {}", e);
                }
                break;
            }
        };

        let pkt_slice = &mut packet[..len];
        if pkt_slice.len() >= 20 {
            let version = pkt_slice[0] >> 4;
            if version == 4 {
                let proto = pkt_slice[9];
                if proto == 6 {
                    if handle_ipv4_tcp_packet(
                        pkt_slice,
                        &mut addr,
                        relay_port,
                        &api,
                        &handle,
                        &state,
                    ) {
                        continue;
                    }
                } else if proto == 17 && addr.outbound() {
                    if handle_outbound_ipv4_udp(
                        pkt_slice,
                        &addr,
                        &handle,
                        &api,
                        &state,
                        &rt,
                    ) {
                        continue;
                    }
                }
            } else if version == 6 && addr.outbound() && handle_outbound_ipv6_packet(pkt_slice, &state) {
                continue;
            }
        }

        let _ = handle.send(pkt_slice, &addr);
    }
}

/// Returns `true` if the packet was already handled (dropped or reflected+reinjected),
/// or `false` if the caller should pass it through untouched.
fn handle_ipv4_tcp_packet(
    pkt_slice: &mut [u8],
    addr: &mut WinDivertAddress,
    relay_port: u16,
    api: &Arc<WinDivertApi>,
    handle: &Arc<WinDivertHandle>,
    state: &SharedInterceptorState,
) -> bool {
    match rewrite_ipv4_tcp_packet(pkt_slice, addr.outbound(), relay_port, &state.nat_table) {
        PacketRewriteOutcome::DropInboundToRelay => return true,
        PacketRewriteOutcome::ReflectedToRelay => {
            addr.set_outbound(false);
            addr.set_impostor(false);
            addr.set_ip_checksum(true);
            addr.set_tcp_checksum(true);
            let _ = api.calc_checksums(pkt_slice, Some(addr), 0);
            let _ = handle.send(pkt_slice, addr);
            return true;
        }
        PacketRewriteOutcome::ReflectedToClient { if_idx, sub_if_idx } => {
            addr.set_outbound(false);
            addr.set_impostor(false);
            addr.set_ip_checksum(true);
            addr.set_tcp_checksum(true);
            addr.network_mut().if_idx = if_idx;
            addr.network_mut().sub_if_idx = sub_if_idx;
            let _ = api.calc_checksums(pkt_slice, Some(addr), 0);
            let _ = handle.send(pkt_slice, addr);
            return true;
        }
        PacketRewriteOutcome::Untouched => {}
    }

    if !addr.outbound() {
        return false;
    }

    let ihl = ((pkt_slice[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt_slice.len() < ihl + 20 {
        return false;
    }

    let src_ip = Ipv4Addr::new(pkt_slice[12], pkt_slice[13], pkt_slice[14], pkt_slice[15]);
    let dst_ip = Ipv4Addr::new(pkt_slice[16], pkt_slice[17], pkt_slice[18], pkt_slice[19]);
    let src_port = u16::from_be_bytes([pkt_slice[ihl], pkt_slice[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt_slice[ihl + 2], pkt_slice[ihl + 3]]);

    if dst_ip.is_loopback() || dst_ip.is_unspecified() {
        return false;
    }

    let bypass_key = (src_port, IpAddr::V4(dst_ip), dst_port);
    if state.tcp_bypass.contains_key(&bypass_key) {
        return false;
    }

    let cfg = state.config.read().unwrap().clone();
    if !cfg.engine_enabled {
        return false;
    }

    let tcp_flags = pkt_slice[ihl + 13];
    let is_syn = (tcp_flags & 0x02) != 0 && (tcp_flags & 0x10) == 0;

    let Some(pid) = state
        .socket_pids
        .get(&(false, 6, src_port))
        .map(|v| *v)
        .or_else(|| lookup_tcp_pid_v4(src_ip, src_port, dst_ip, dst_port))
    else {
        return false;
    };

    if pid <= 4 || pid == state.self_pid {
        return false;
    }

    let Some(resolved) = state.process_tree.resolve_pid(pid) else {
        if !is_syn {
            state.tcp_bypass.insert(bypass_key, Instant::now());
        }
        return false;
    };

    // For pre-existing established connections (non-SYN) belonging to Proxy/Block rules,
    // send RST to the local socket and drop the packet so it cannot bypass via old flows.
    if !is_syn {
        match resolved.rule.action {
            RuleAction::Direct => {
                state.tcp_bypass.insert(bypass_key, Instant::now());
                return false;
            }
            RuleAction::Block | RuleAction::Proxy { .. } => {
                if let RuleAction::Proxy { proxy_id } = resolved.rule.action {
                    if let Some(proxy) = cfg.find_proxy(proxy_id) {
                        if state.is_proxy_endpoint(proxy, dst_ip, dst_port) {
                            state.tcp_bypass.insert(bypass_key, Instant::now());
                            return false;
                        }
                    }
                }
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                state.emit_event(
                    pid,
                    resolved.exe_name,
                    resolved.exe_path,
                    resolved.root_process_name,
                    "TCP",
                    dst_ip.to_string(),
                    dst_port,
                    None,
                    "RESET_STALE_DIRECT",
                    Some(resolved.rule.name),
                    Some("Reset pre-existing direct connection to enforce rule".into()),
                );
                inject_ipv4_tcp_rst_to_client(pkt_slice, addr, api, handle);
                return true;
            }
        }
    }

    state.counters.total_connections.fetch_add(1, Ordering::Relaxed);

    match &resolved.rule.action {
        RuleAction::Direct => {
            state.tcp_bypass.insert(bypass_key, Instant::now());
            state.emit_event(
                pid,
                resolved.exe_name,
                resolved.exe_path,
                resolved.root_process_name,
                "TCP",
                dst_ip.to_string(),
                dst_port,
                None,
                "DIRECT",
                Some(resolved.rule.name),
                None,
            );
            false
        }
        RuleAction::Block => {
            state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
            state.emit_event(
                pid,
                resolved.exe_name,
                resolved.exe_path,
                resolved.root_process_name,
                "TCP",
                dst_ip.to_string(),
                dst_port,
                None,
                "BLOCK",
                Some(resolved.rule.name),
                None,
            );
            inject_ipv4_tcp_rst_to_client(pkt_slice, addr, api, handle);
            true
        }
        RuleAction::Proxy { proxy_id } => {
            let Some(proxy) = cfg.find_proxy(*proxy_id).cloned() else {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                state.emit_event(
                    pid,
                    resolved.exe_name,
                    resolved.exe_path,
                    resolved.root_process_name,
                    "TCP",
                    dst_ip.to_string(),
                    dst_port,
                    None,
                    "PROXY_ERROR",
                    Some(resolved.rule.name),
                    Some("Configured upstream proxy not found".into()),
                );
                inject_ipv4_tcp_rst_to_client(pkt_slice, addr, api, handle);
                return true;
            };
            let is_healthy = state
                .health
                .read()
                .unwrap()
                .get(proxy_id)
                .map(|h| h.healthy)
                .unwrap_or(false);

            if !is_healthy && resolved.rule.kill_switch {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                state.emit_event(
                    pid,
                    resolved.exe_name,
                    resolved.exe_path,
                    resolved.root_process_name,
                    "TCP",
                    dst_ip.to_string(),
                    dst_port,
                    None,
                    "KILL_SWITCH_DROP",
                    Some(resolved.rule.name),
                    Some("Upstream proxy unhealthy with Kill Switch enabled".into()),
                );
                inject_ipv4_tcp_rst_to_client(pkt_slice, addr, api, handle);
                return true;
            }

            if state.is_proxy_endpoint(&proxy, dst_ip, dst_port) {
                state.tcp_bypass.insert(bypass_key, Instant::now());
                return false;
            }

            let flow_id = state.next_flow_id.fetch_add(1, Ordering::Relaxed) + 1;
            let orig_net = *addr.network();

            state.nat_table.insert(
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
                    rule_name: resolved.rule.name.clone(),
                    rule_match_mode: resolved.rule.match_mode,
                    rule_pattern: AppConfig::normalize_pattern(
                        resolved.rule.match_mode,
                        &resolved.rule.pattern,
                    ),
                    pid,
                    process_name: resolved.exe_name,
                    process_path: resolved.exe_path,
                    root_process_name: resolved.root_process_name,
                    created_at: Instant::now(),
                    relay_attached: Arc::new(AtomicBool::new(false)),
                },
            );
            state.counters.total_proxied.fetch_add(1, Ordering::Relaxed);

            match rewrite_ipv4_tcp_packet(pkt_slice, true, relay_port, &state.nat_table) {
                PacketRewriteOutcome::ReflectedToRelay => {
                    addr.set_outbound(false);
                    addr.set_impostor(false);
                    addr.set_ip_checksum(true);
                    addr.set_tcp_checksum(true);
                    let _ = api.calc_checksums(pkt_slice, Some(addr), 0);
                    let _ = handle.send(pkt_slice, addr);
                    true
                }
                _ => false,
            }
        }
    }
}

fn inject_ipv4_tcp_rst_to_client(
    pkt: &[u8],
    orig_addr: &WinDivertAddress,
    api: &WinDivertApi,
    handle: &WinDivertHandle,
) {
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return;
    }
    let tcp_flags = pkt[ihl + 13];
    let is_ack = (tcp_flags & 0x10) != 0;

    let mut rst = vec![0u8; 40];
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

    let mut reply_addr = *orig_addr;
    reply_addr.set_outbound(false);
    reply_addr.set_impostor(true);
    recalc_ipv4_checksums_in_place(&mut rst);
    api.calc_checksums(&mut rst, Some(&mut reply_addr), 0);
    let _ = handle.send(&rst, &reply_addr);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ipv6ParseOutcome {
    Transport(u8, u16, u16),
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
                return Ipv6ParseOutcome::Transport(next_hdr, src_port, dst_port);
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

fn handle_outbound_ipv6_packet(pkt_slice: &[u8], state: &SharedInterceptorState) -> bool {
    let (next_hdr, src_port, dst_port) = match parse_ipv6_transport(pkt_slice) {
        Ipv6ParseOutcome::Transport(proto, s, d) => (proto, s, d),
        Ipv6ParseOutcome::NonInitialFragment | Ipv6ParseOutcome::MalformedOrExcessive => {
            let cfg = state.config.read().unwrap();
            return cfg.engine_enabled
                && cfg.block_ipv6_on_proxy
                && cfg
                    .rules
                    .iter()
                    .any(|r| r.enabled && !matches!(r.action, RuleAction::Direct));
        }
    };

    let cfg = state.config.read().unwrap().clone();
    if !cfg.engine_enabled {
        return false;
    }

    let pid = state
        .socket_pids
        .get(&(true, next_hdr, src_port))
        .map(|v| *v)
        .or_else(|| {
            if next_hdr == 6 {
                lookup_tcp_pid_v6(src_port, dst_port)
            } else {
                lookup_udp_pid_v6(src_port)
            }
        });

    let Some(pid) = pid else {
        return false;
    };
    if pid <= 4 || pid == state.self_pid {
        return false;
    }

    let Some(resolved) = state.process_tree.resolve_pid(pid) else {
        return false;
    };

    match &resolved.rule.action {
        RuleAction::Direct => false,
        RuleAction::Block => {
            state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
            true
        }
        RuleAction::Proxy { proxy_id } => {
            let healthy = state
                .health
                .read()
                .unwrap()
                .get(proxy_id)
                .map(|h| h.healthy)
                .unwrap_or(false);
            if !healthy && resolved.rule.kill_switch {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            // Drop IPv6 when configured so apps fall back via Happy Eyeballs to IPv4 transparent proxy
            cfg.block_ipv6_on_proxy
        }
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
        || dst_ip.is_multicast()
        || dst_ip.is_broadcast()
        || dst_port == 67
        || dst_port == 68
    {
        return false;
    }

    let cfg = state.config.read().unwrap().clone();
    if !cfg.engine_enabled {
        return false;
    }

    let live_udp_pid = state.socket_pids.get(&(false, 17, src_port)).map(|v| *v);
    let cached_valid = state
        .udp_policies
        .get(&src_port)
        .filter(|existing| live_udp_pid.map(|p| p == existing.pid).unwrap_or(true))
        .map(|existing| existing.clone());

    let policy_opt = if let Some(existing) = cached_valid {
        Some(existing)
    } else {
        let pid_opt = live_udp_pid.or_else(|| lookup_udp_pid_v4(src_ip, src_port));
        let Some(pid) = pid_opt else {
            return false;
        };
        if pid <= 4 || pid == state.self_pid {
            return false;
        }
        let Some(resolved) = state.process_tree.resolve_pid(pid) else {
            return false;
        };
        let new_policy = UdpBindPolicy {
            pid,
            process_name: resolved.exe_name,
            process_path: resolved.exe_path,
            root_process_name: resolved.root_process_name,
            rule_id: resolved.rule.id,
            rule_name: resolved.rule.name,
            action: resolved.rule.action,
            kill_switch: resolved.rule.kill_switch,
            event_logged: false,
            created_at: Instant::now(),
        };
        state.udp_policies.insert(src_port, new_policy.clone());
        Some(new_policy)
    };

    let Some(policy) = policy_opt else {
        return false;
    };

    match &policy.action {
        RuleAction::Direct => false,
        RuleAction::Block => {
            state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
            if !policy.event_logged {
                if let Some(mut entry) = state.udp_policies.get_mut(&src_port) {
                    entry.event_logged = true;
                }
                state.emit_event(
                    policy.pid,
                    policy.process_name,
                    policy.process_path,
                    policy.root_process_name,
                    "UDP",
                    dst_ip.to_string(),
                    dst_port,
                    None,
                    "BLOCK",
                    Some(policy.rule_name),
                    None,
                );
            }
            true
        }
        RuleAction::Proxy { proxy_id } => {
            let proxy_opt = cfg.find_proxy(*proxy_id).cloned();
            let healthy = state
                .health
                .read()
                .unwrap()
                .get(proxy_id)
                .map(|h| h.healthy)
                .unwrap_or(false);
            let Some(proxy) = proxy_opt else {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                return true;
            };
            if !healthy && policy.kill_switch {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                if !policy.event_logged {
                    if let Some(mut entry) = state.udp_policies.get_mut(&src_port) {
                        entry.event_logged = true;
                    }
                    state.emit_event(
                        policy.pid,
                        policy.process_name,
                        policy.process_path,
                        policy.root_process_name,
                        "UDP",
                        dst_ip.to_string(),
                        dst_port,
                        None,
                        "KILL_SWITCH_DROP",
                        Some(policy.rule_name),
                        Some("Upstream proxy unhealthy with Kill Switch enabled".into()),
                    );
                }
                return true;
            }
            if proxy.protocol == ProxyProtocol::Http || !proxy.udp_enabled {
                state.counters.total_blocked.fetch_add(1, Ordering::Relaxed);
                if !policy.event_logged {
                    if let Some(mut entry) = state.udp_policies.get_mut(&src_port) {
                        entry.event_logged = true;
                    }
                    state.emit_event(
                        policy.pid,
                        policy.process_name,
                        policy.process_path,
                        policy.root_process_name,
                        "UDP",
                        dst_ip.to_string(),
                        dst_port,
                        None,
                        "QUIC_FALLBACK_DROP",
                        Some(policy.rule_name),
                        Some("UDP blocked to enforce TCP fallback over proxy".into()),
                    );
                }
                return true;
            }

            let payload = packet[ihl + 8..].to_vec();
            let key = UdpSessionKey {
                client_ip: src_ip,
                client_port: src_port,
            };

            if let Some(mut existing) = state.udp_relays.get_mut(&key) {
                existing.last_active = Instant::now();
                let _ = existing.tx.try_send((dst_ip, dst_port, payload));
                return true;
            }

            let (tx, mut rx) = mpsc::channel::<(Ipv4Addr, u16, Vec<u8>)>(128);
            let _ = tx.try_send((dst_ip, dst_port, payload));
            state.udp_relays.insert(
                key,
                UdpRelayChannel {
                    tx,
                    last_active: Instant::now(),
                },
            );

            let handle_ref = Arc::clone(net_handle);
            let api_ref = Arc::clone(api);
            let state_ref = Arc::clone(state);
            let base_addr = *addr;
            let if_idx = addr.network().if_idx;
            let sub_if_idx = addr.network().sub_if_idx;

            state.emit_event(
                policy.pid,
                policy.process_name.clone(),
                policy.process_path.clone(),
                policy.root_process_name.clone(),
                "UDP",
                dst_ip.to_string(),
                dst_port,
                None,
                "PROXY",
                Some(policy.rule_name.clone()),
                None,
            );

            rt.spawn(async move {
                let relay = match Socks5UdpRelay::establish(&proxy, Duration::from_secs(4)).await {
                    Ok(r) => r,
                    Err(e) => {
                        debug!("SOCKS5 UDP ASSOCIATE failed: {}", e);
                        state_ref.udp_relays.remove(&key);
                        return;
                    }
                };
                let mut recv_buf = vec![0u8; 65535];
                let mut recent_targets = std::collections::HashMap::<u16, Ipv4Addr>::new();
                recent_targets.insert(dst_port, dst_ip);
                let mut last_target_ip = Some(dst_ip);
                loop {
                    tokio::select! {
                        biased;
                        _ = relay.wait_control_closed() => {
                            break;
                        }
                        maybe_pkt = rx.recv() => {
                            match maybe_pkt {
                                Some((d_ip, d_port, data)) => {
                                    if recent_targets.len() >= 256 {
                                        recent_targets.clear();
                                    }
                                    recent_targets.insert(d_port, d_ip);
                                    last_target_ip = Some(d_ip);
                                    let _ = relay.send_to(&TargetAddr::Ip(IpAddr::V4(d_ip), d_port), &data).await;
                                }
                                None => break,
                            }
                        }
                        res = tokio::time::timeout(Duration::from_secs(60), relay.recv_from(&mut recv_buf)) => {
                            match res {
                                Ok(Ok((target_addr, n))) => {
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
                                        let mut raw = build_ipv4_udp_packet(
                                            remote_ip,
                                            remote_port,
                                            key.client_ip,
                                            key.client_port,
                                            &recv_buf[..n],
                                        );
                                        let mut inject_addr = base_addr;
                                        inject_addr.set_outbound(false);
                                        inject_addr.set_impostor(false);
                                        inject_addr.network_mut().if_idx = if_idx;
                                        inject_addr.network_mut().sub_if_idx = sub_if_idx;
                                        api_ref.calc_checksums(&mut raw, Some(&mut inject_addr), 0);
                                        let _ = handle_ref.send(&raw, &inject_addr);
                                    }
                                }
                                Ok(Err(_)) | Err(_) => break,
                            }
                        }
                    }
                }
                state_ref.udp_relays.remove(&key);
            });

            true
        }
    }
}

fn lookup_tcp_pid_v4(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> Option<u32> {
    let mut size: u32 = 0;
    unsafe {
        let res = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if res != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        let mut buf_size = buf.len() as u32;
        if GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut buf_size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        ) != NO_ERROR
        {
            return None;
        }
        if buf.len() < std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>() {
            return None;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let max_rows = (buf.len() - std::mem::size_of::<u32>())
            / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows));

        let mut port_fallback = None;
        for row in rows {
            let l_port = u16::from_be(row.dwLocalPort as u16);
            if l_port != src_port {
                continue;
            }
            let l_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            let r_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
            let r_port = u16::from_be(row.dwRemotePort as u16);
            if (l_ip == src_ip || l_ip.is_unspecified()) && r_ip == dst_ip && r_port == dst_port {
                return Some(row.dwOwningPid);
            }
            if l_ip == src_ip || l_ip.is_unspecified() {
                port_fallback = Some(row.dwOwningPid);
            }
        }
        port_fallback
    }
}

fn lookup_tcp_pid_v6(src_port: u16, dst_port: u16) -> Option<u32> {
    let mut size: u32 = 0;
    unsafe {
        let res = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if res != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        let mut buf_size = buf.len() as u32;
        if GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut buf_size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        ) != NO_ERROR
        {
            return None;
        }
        if buf.len() < std::mem::size_of::<MIB_TCP6TABLE_OWNER_PID>() {
            return None;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let max_rows = (buf.len() - std::mem::size_of::<u32>())
            / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows));

        let mut port_fallback = None;
        for row in rows {
            let l_port = u16::from_be(row.dwLocalPort as u16);
            if l_port != src_port {
                continue;
            }
            let r_port = u16::from_be(row.dwRemotePort as u16);
            if r_port == dst_port {
                return Some(row.dwOwningPid);
            }
            port_fallback = Some(row.dwOwningPid);
        }
        port_fallback
    }
}

fn lookup_udp_pid_v4(src_ip: Ipv4Addr, src_port: u16) -> Option<u32> {
    let mut size: u32 = 0;
    unsafe {
        let res = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if res != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        let mut buf_size = buf.len() as u32;
        if GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut buf_size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        ) != NO_ERROR
        {
            return None;
        }
        if buf.len() < std::mem::size_of::<MIB_UDPTABLE_OWNER_PID>() {
            return None;
        }
        let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let max_rows = (buf.len() - std::mem::size_of::<u32>())
            / std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows));

        let mut wildcard = None;
        for row in rows {
            let l_port = u16::from_be(row.dwLocalPort as u16);
            if l_port != src_port {
                continue;
            }
            let l_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            if l_ip == src_ip {
                return Some(row.dwOwningPid);
            }
            if l_ip.is_unspecified() {
                wildcard = Some(row.dwOwningPid);
            }
        }
        wildcard
    }
}

fn lookup_udp_pid_v6(src_port: u16) -> Option<u32> {
    let mut size: u32 = 0;
    unsafe {
        let res = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if res != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        let mut buf_size = buf.len() as u32;
        if GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut buf_size,
            0,
            AF_INET6 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        ) != NO_ERROR
        {
            return None;
        }
        if buf.len() < std::mem::size_of::<MIB_UDP6TABLE_OWNER_PID>() {
            return None;
        }
        let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let max_rows = (buf.len() - std::mem::size_of::<u32>())
            / std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows));

        for row in rows {
            let l_port = u16::from_be(row.dwLocalPort as u16);
            if l_port == src_port {
                return Some(row.dwOwningPid);
            }
        }
        None
    }
}

fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    recalc_ipv4_checksums_in_place(&mut pkt);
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

struct NatFlowCleanupGuard {
    nat_table: Arc<NatTable>,
    key: NatKey,
    flow_id: u64,
    relay_attached: Arc<AtomicBool>,
    armed: bool,
}

impl NatFlowCleanupGuard {
    fn attach(nat_table: Arc<NatTable>, key: NatKey, flow: &NatFlowEntry) -> Self {
        flow.relay_attached.store(true, Ordering::Release);
        Self {
            nat_table,
            key,
            flow_id: flow.flow_id,
            relay_attached: Arc::clone(&flow.relay_attached),
            armed: true,
        }
    }

    fn finish_with_delay(mut self, delay: Duration) {
        self.armed = false;
        let nat_ref = Arc::clone(&self.nat_table);
        let key = self.key;
        let flow_id = self.flow_id;
        let relay_attached = Arc::clone(&self.relay_attached);
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            relay_attached.store(false, Ordering::Release);
            nat_ref.remove_if_flow_id(&key, flow_id);
        });
    }
}

impl Drop for NatFlowCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            self.relay_attached.store(false, Ordering::Release);
            self.nat_table.remove_if_flow_id(&self.key, self.flow_id);
        }
    }
}

async fn handle_relayed_tcp(
    mut client_stream: TcpStream,
    peer_addr: SocketAddr,
    _relay_port: u16,
    state: Arc<SharedInterceptorState>,
) -> Result<()> {
    let _ = client_stream.set_nodelay(true);
    let local_addr = client_stream.local_addr()?;

    let (IpAddr::V4(client_ip), IpAddr::V4(orig_dst_ip)) = (local_addr.ip(), peer_addr.ip())
    else {
        return Err(anyhow!("Unexpected non-IPv4 address in TCP relay"));
    };
    let key = NatKey {
        client_ip,
        client_port: peer_addr.port(),
        orig_dst_ip,
    };

    let flow = state
        .nat_table
        .get(&key)
        .ok_or_else(|| anyhow!("No NAT flow found for {:?}", key))?;
    let flow_guard = NatFlowCleanupGuard::attach(Arc::clone(&state.nat_table), key, &flow);

    let proxy: ProxyServerConfig = {
        let cfg = state.config.read().unwrap();
        cfg.find_proxy(flow.proxy_id)
            .cloned()
            .ok_or_else(|| anyhow!("Configured proxy {} not found", flow.proxy_id))?
    };

    // Read initial bytes (looping if TLS ClientHello is split across TCP segments, e.g., MLKEM768)
    let mut first_buf = vec![0u8; 8192];
    let mut first_len = 0usize;
    let mut sniffed_domain = None;

    let read_res = tokio::time::timeout(Duration::from_millis(120), async {
        loop {
            if first_len >= first_buf.len() {
                break;
            }
            match client_stream.read(&mut first_buf[first_len..]).await {
                Ok(0) => break,
                Ok(n) => {
                    first_len += n;
                    sniffed_domain = sniff_domain(&first_buf[..first_len]);
                    if sniffed_domain.is_some() {
                        break;
                    }
                    if let Some(expected) = tls_client_hello_expected_len(&first_buf[..first_len]) {
                        if first_len < expected {
                            continue;
                        }
                    }
                    break;
                }
                Err(e) => return Err::<(), anyhow::Error>(e.into()),
            }
        }
        Ok(())
    })
    .await;

    match read_res {
        Ok(Err(e)) => {
            return Err(e);
        }
        Ok(Ok(())) if first_len == 0 => {
            return Ok(());
        }
        Ok(Ok(())) | Err(_) => {
            if first_len > 0 && sniffed_domain.is_none() {
                sniffed_domain = sniff_domain(&first_buf[..first_len]);
            }
        }
    }

    let target = match &sniffed_domain {
        Some(domain) => TargetAddr::Domain(domain.clone(), flow.orig_dst_port),
        None => TargetAddr::Ip(IpAddr::V4(orig_dst_ip), flow.orig_dst_port),
    };

    let mut policy_rx = state.policy_tx.subscribe();

    match connect_via_proxy(&proxy, &target, Duration::from_secs(10)).await {
        Ok(mut upstream) => {
            if !is_tcp_flow_still_authorized(&state, &flow) {
                return Ok(());
            }
            state.emit_event(
                flow.pid,
                flow.process_name.clone(),
                flow.process_path.clone(),
                flow.root_process_name.clone(),
                "TCP",
                orig_dst_ip.to_string(),
                flow.orig_dst_port,
                sniffed_domain,
                "PROXY",
                Some(flow.rule_name.clone()),
                None,
            );
            if first_len > 0 {
                upstream.write_all(&first_buf[..first_len]).await?;
            }
            let wait_revoked = async {
                while policy_rx.changed().await.is_ok() {
                    if !is_tcp_flow_still_authorized(&state, &flow) {
                        break;
                    }
                }
            };
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream) => {}
                _ = wait_revoked => {
                    debug!("Revoked active relayed TCP flow {} after policy/health update", flow.flow_id);
                }
            }
        }
        Err(e) => {
            state.emit_event(
                flow.pid,
                flow.process_name.clone(),
                flow.process_path.clone(),
                flow.root_process_name.clone(),
                "TCP",
                orig_dst_ip.to_string(),
                flow.orig_dst_port,
                sniffed_domain,
                "PROXY_ERROR",
                Some(flow.rule_name.clone()),
                Some(e.to_string()),
            );
            return Err(e);
        }
    }

    flow_guard.finish_with_delay(Duration::from_secs(3));
    Ok(())
}

fn is_proxy_rule_flow_active(
    cfg: &AppConfig,
    state: &SharedInterceptorState,
    action: &RuleAction,
    kill_switch: bool,
    expected_proxy_id: Uuid,
) -> bool {
    match action {
        RuleAction::Proxy { proxy_id } if *proxy_id == expected_proxy_id => {
            if cfg.find_proxy(*proxy_id).is_none() {
                return false;
            }
            let healthy = state
                .health
                .read()
                .unwrap()
                .get(proxy_id)
                .map(|h| h.healthy)
                .unwrap_or(false);
            healthy || !kill_switch
        }
        _ => false,
    }
}

fn is_tcp_flow_still_authorized(state: &SharedInterceptorState, flow: &NatFlowEntry) -> bool {
    let cfg = state.config.read().unwrap().clone();
    if !cfg.engine_enabled {
        return false;
    }
    if let Some(resolved) = state.process_tree.resolve_pid(flow.pid) {
        return is_proxy_rule_flow_active(
            &cfg,
            state,
            &resolved.rule.action,
            resolved.rule.kill_switch,
            flow.proxy_id,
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
    is_proxy_rule_flow_active(&cfg, state, &rule.action, rule.kill_switch, flow.proxy_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_interceptor_filters_compile_in_windivert_dll() {
        let Ok(api) = WinDivertApi::load() else {
            return;
        };
        api.compile_filter(SOCKET_LAYER_FILTER, WINDIVERT_LAYER_SOCKET)
            .expect("SOCKET_LAYER_FILTER must compile cleanly");
        api.compile_filter(NETWORK_LAYER_FILTER, WINDIVERT_LAYER_NETWORK)
            .expect("NETWORK_LAYER_FILTER must compile cleanly");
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
            Ipv6ParseOutcome::Transport(6, 51234, 443)
        );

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
    fn tcp_flow_authorization_revokes_existing_flow_when_rule_retargeted() {
        use antlane_common::{AppRule, MatchMode};

        struct DummySink;
        impl EventSink for DummySink {
            fn emit(&self, _event: ConnectionEvent) {}
        }

        let helper = crate::process_tree::test_support::IsolatedTestExe::spawn("tcp_retarget", 3000);
        let live_pid = helper.pid();

        let proxy_id = Uuid::new_v4();
        let rule_id = Uuid::new_v4();
        let proxy = ProxyServerConfig {
            id: proxy_id,
            name: "Local".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 7890,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
        };
        let rule = AppRule {
            id: rule_id,
            name: "IsolatedRule".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: helper.normalized_path(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy { proxy_id },
        };
        let mut cfg = AppConfig::default();
        cfg.proxies.push(proxy);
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
            proxy_ips: RwLock::new(std::collections::HashMap::new()),
            process_tree,
            nat_table: Arc::new(NatTable::new()),
            socket_pids: DashMap::new(),
            tcp_bypass: DashMap::new(),
            udp_policies: DashMap::new(),
            udp_relays: DashMap::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(DummySink),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
        };

        let live_flow = NatFlowEntry {
            flow_id: 1,
            orig_dst_port: 443,
            if_idx: 1,
            sub_if_idx: 0,
            proxy_id,
            rule_id,
            rule_name: rule.name.clone(),
            rule_match_mode: rule.match_mode,
            rule_pattern: AppConfig::normalize_pattern(rule.match_mode, &rule.pattern),
            pid: live_pid,
            process_name: helper.file_name(),
            process_path: helper.normalized_path(),
            root_process_name: None,
            created_at: Instant::now(),
            relay_attached: Arc::new(AtomicBool::new(true)),
        };
        assert!(is_tcp_flow_still_authorized(&state, &live_flow));

        let mut exited_flow = live_flow.clone();
        exited_flow.pid = u32::MAX - 1;
        assert!(is_tcp_flow_still_authorized(&state, &exited_flow));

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

        assert!(!is_tcp_flow_still_authorized(&state, &live_flow));
        assert!(!is_tcp_flow_still_authorized(&state, &exited_flow));
    }
}
