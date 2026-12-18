use crate::windivert_ffi::recalc_ipv4_checksums_in_place;
use antlane_common::MatchMode;
use dashmap::{mapref::entry::Entry, DashMap};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NatKey {
    pub client_ip: Ipv4Addr,
    pub client_port: u16,
    pub orig_dst_ip: Ipv4Addr,
}

#[derive(Debug, Clone)]
pub struct NatFlowEntry {
    pub flow_id: u64,
    pub orig_dst_port: u16,
    pub if_idx: u32,
    pub sub_if_idx: u32,
    pub proxy_id: Uuid,
    pub rule_id: Uuid,
    pub rule_name: String,
    pub mihomo_target: Option<String>,
    pub kill_switch: bool,
    pub ks_strict_epoch: u64,
    pub upstream_fingerprint: Option<u64>,
    pub rule_match_mode: MatchMode,
    pub rule_pattern: String,
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub root_process_name: Option<String>,
    pub direct_dns_port: Option<u16>,
    pub is_fake_ip_fallback: bool,
    pub created_at: Instant,
    pub relay_attached: Arc<AtomicBool>,
    pub closing: Arc<AtomicBool>,
    pub attach_gen: Arc<AtomicU64>,
}

pub struct NatTable {
    flows: DashMap<NatKey, NatFlowEntry>,
}

impl Default for NatTable {
    fn default() -> Self {
        Self::new()
    }
}

impl NatTable {
    pub fn new() -> Self {
        Self {
            flows: DashMap::new(),
        }
    }

    pub fn insert(&self, key: NatKey, entry: NatFlowEntry) {
        self.flows.insert(key, entry);
    }

    /// Inserts a new NAT flow unless `key` is already occupied by a non-closing active
    /// flow targeting a different original destination port.
    pub fn try_insert_flow(&self, key: NatKey, entry: NatFlowEntry) -> bool {
        match self.flows.entry(key) {
            Entry::Vacant(v) => {
                v.insert(entry);
                true
            }
            Entry::Occupied(mut o) => {
                let existing = o.get();
                let active_port_conflict = existing.orig_dst_port != entry.orig_dst_port
                    && !existing.closing.load(Ordering::Acquire)
                    && (existing.relay_attached.load(Ordering::Acquire)
                        || existing.created_at.elapsed() < Duration::from_secs(5));
                if active_port_conflict {
                    return false;
                }
                o.insert(entry);
                true
            }
        }
    }

    pub fn get(&self, key: &NatKey) -> Option<NatFlowEntry> {
        if let Some(v) = self.flows.get(key) {
            return Some(v.clone());
        }
        if !key.client_ip.is_unspecified() {
            let fallback = NatKey {
                client_ip: Ipv4Addr::UNSPECIFIED,
                client_port: key.client_port,
                orig_dst_ip: key.orig_dst_ip,
            };
            if let Some(v) = self.flows.get(&fallback) {
                return Some(v.clone());
            }
        }
        None
    }

    pub fn remove_if_flow_id(&self, key: &NatKey, flow_id: u64) {
        self.flows.remove_if(key, |_, v| v.flow_id == flow_id);
        if !key.client_ip.is_unspecified() {
            let fallback = NatKey {
                client_ip: Ipv4Addr::UNSPECIFIED,
                client_port: key.client_port,
                orig_dst_ip: key.orig_dst_ip,
            };
            self.flows.remove_if(&fallback, |_, v| v.flow_id == flow_id);
        }
    }

    pub fn remove(&self, key: &NatKey) {
        self.flows.remove(key);
        if !key.client_ip.is_unspecified() {
            let fallback = NatKey {
                client_ip: Ipv4Addr::UNSPECIFIED,
                client_port: key.client_port,
                orig_dst_ip: key.orig_dst_ip,
            };
            self.flows.remove(&fallback);
        }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn prune_expired(&self, max_age: Duration) {
        let now = Instant::now();
        self.flows.retain(|_, v| {
            v.relay_attached.load(Ordering::Acquire) || now.duration_since(v.created_at) < max_age
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WslNatKey {
    pub wsl_ip: Ipv4Addr,
    pub wsl_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WslForwardNatKey {
    pub wsl_ip: Ipv4Addr,
    pub wsl_port: u16,
    pub orig_dst_ip: Ipv4Addr,
    pub orig_dst_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WslRelayNatKey {
    pub wsl_ip: Ipv4Addr,
    pub translated_src_port: u16,
}

#[derive(Debug, Clone)]
pub struct WslNatFlowEntry {
    pub flow_id: u64,
    pub wsl_ip: Ipv4Addr,
    pub orig_wsl_port: u16,
    pub translated_src_port: u16,
    pub orig_dst_ip: Ipv4Addr,
    pub orig_dst_port: u16,
    pub wsl_host_ip: Ipv4Addr,
    pub wsl_if_idx: u32,
    pub wsl_sub_if_idx: u32,
    pub direct_dns_port: Option<u16>,
    pub is_fake_ip_fallback: bool,
    pub created_at: Instant,
    pub relay_attached: Arc<AtomicBool>,
    pub closing: Arc<AtomicBool>,
    pub attach_gen: Arc<AtomicU64>,
    pub forward_key: WslForwardNatKey,
}

pub struct WslNatTable {
    forward: DashMap<WslForwardNatKey, WslNatFlowEntry>,
    reverse: DashMap<WslRelayNatKey, WslNatFlowEntry>,
    next_translated_port: AtomicU64,
}

const WSL_TRANSLATED_PORT_START: u16 = 40000;
const WSL_TRANSLATED_PORT_END: u16 = 65000;
const WSL_TRANSLATED_PORT_SPAN: u16 = WSL_TRANSLATED_PORT_END - WSL_TRANSLATED_PORT_START;

impl Default for WslNatTable {
    fn default() -> Self {
        Self::new()
    }
}

impl WslNatTable {
    pub fn new() -> Self {
        Self {
            forward: DashMap::new(),
            reverse: DashMap::new(),
            next_translated_port: AtomicU64::new(0),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn allocate_or_reuse_syn(
        &self,
        key: WslForwardNatKey,
        direct_dns_port: Option<u16>,
        wsl_host_ip: Ipv4Addr,
        wsl_if_idx: u32,
        wsl_sub_if_idx: u32,
        is_fake_ip_fallback: bool,
        flow_id: u64,
    ) -> Option<(WslNatFlowEntry, bool)> {
        if let Some(existing) = self.forward.get(&key) {
            if !existing.closing.load(Ordering::Acquire)
                && existing.direct_dns_port == direct_dns_port
                && existing.created_at.elapsed() < Duration::from_secs(5)
            {
                return Some((existing.clone(), true));
            }
        }

        if let Some((_, old)) = self.forward.remove(&key) {
            self.reverse.remove_if(
                &WslRelayNatKey {
                    wsl_ip: old.wsl_ip,
                    translated_src_port: old.translated_src_port,
                },
                |_, v| v.flow_id == old.flow_id,
            );
        }

        let span = WSL_TRANSLATED_PORT_SPAN as usize;
        let start = (self.next_translated_port.fetch_add(1, Ordering::Relaxed)
            % (span as u64)) as usize;
        let mut reservation = None;
        for step in 0..span {
            let candidate = WSL_TRANSLATED_PORT_START + ((start + step) % span) as u16;
            let relay_key = WslRelayNatKey {
                wsl_ip: key.wsl_ip,
                translated_src_port: candidate,
            };
            if let Entry::Vacant(v) = self.reverse.entry(relay_key) {
                reservation = Some((candidate, v));
                break;
            }
        }
        let (translated_src_port, reverse_slot) = reservation?;
        let entry = WslNatFlowEntry {
            flow_id,
            wsl_ip: key.wsl_ip,
            orig_wsl_port: key.wsl_port,
            translated_src_port,
            orig_dst_ip: key.orig_dst_ip,
            orig_dst_port: key.orig_dst_port,
            wsl_host_ip,
            wsl_if_idx,
            wsl_sub_if_idx,
            direct_dns_port,
            is_fake_ip_fallback,
            created_at: Instant::now(),
            relay_attached: Arc::new(AtomicBool::new(false)),
            closing: Arc::new(AtomicBool::new(false)),
            attach_gen: Arc::new(AtomicU64::new(0)),
            forward_key: key,
        };
        // Reserve the reverse mapping before publishing the forward entry so concurrent
        // allocators can never observe a half-installed translation.
        reverse_slot.insert(entry.clone());

        if let Some(replaced) = self.forward.insert(key, entry.clone()) {
            self.reverse.remove_if(
                &WslRelayNatKey {
                    wsl_ip: replaced.wsl_ip,
                    translated_src_port: replaced.translated_src_port,
                },
                |_, v| v.flow_id == replaced.flow_id,
            );
        }
        Some((entry, false))
    }

    pub fn get_forward(&self, key: &WslForwardNatKey) -> Option<WslNatFlowEntry> {
        self.forward.get(key).map(|v| v.clone())
    }

    pub fn get_by_relay(&self, key: &WslRelayNatKey) -> Option<WslNatFlowEntry> {
        self.reverse.get(key).map(|v| v.clone())
    }

    pub fn remove_if_flow_id(&self, flow: &WslNatFlowEntry) {
        self.forward
            .remove_if(&flow.forward_key, |_, v| v.flow_id == flow.flow_id);
        self.reverse.remove_if(
            &WslRelayNatKey {
                wsl_ip: flow.wsl_ip,
                translated_src_port: flow.translated_src_port,
            },
            |_, v| v.flow_id == flow.flow_id,
        );
    }

    pub fn len(&self) -> usize {
        self.forward.len()
    }

    pub fn is_empty(&self) -> bool {
        self.forward.is_empty()
    }

    pub fn clear(&self) {
        self.forward.clear();
        self.reverse.clear();
    }

    pub fn prune_expired(&self, max_age: Duration) {
        let now = Instant::now();
        let keep = |v: &WslNatFlowEntry| {
            v.relay_attached.load(Ordering::Acquire) || now.duration_since(v.created_at) < max_age
        };
        self.forward.retain(|_, v| keep(v));
        self.reverse.retain(|_, v| keep(v));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslForwardRewriteOutcome {
    Untouched,
    Matched {
        wsl_if_idx: u32,
        wsl_sub_if_idx: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslReplyRewriteOutcome {
    Untouched,
    ReflectedToWsl { if_idx: u32, sub_if_idx: u32 },
}

/// Rewrites an IPv4 TCP packet arriving on the WinDivert FORWARD layer from a WSL 2
/// guest so it appears as an inbound connection from a unique translated source port
/// to the Windows relay listener (`wsl_host_ip:relay_port`).
pub fn rewrite_wsl_forward_ipv4_tcp_to_relay(
    packet: &mut [u8],
    relay_port: u16,
    wsl_nat: &WslNatTable,
) -> WslForwardRewriteOutcome {
    if packet.len() < 20 || (packet[0] >> 4) != 4 || packet[9] != 6 {
        return WslForwardRewriteOutcome::Untouched;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < 20 || packet.len() < ihl + 20 {
        return WslForwardRewriteOutcome::Untouched;
    }
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
    let key = WslForwardNatKey {
        wsl_ip: src_ip,
        wsl_port: src_port,
        orig_dst_ip: dst_ip,
        orig_dst_port: dst_port,
    };
    let Some(entry) = wsl_nat.get_forward(&key) else {
        return WslForwardRewriteOutcome::Untouched;
    };
    packet[ihl..ihl + 2].copy_from_slice(&entry.translated_src_port.to_be_bytes());
    packet[16..20].copy_from_slice(&entry.wsl_host_ip.octets());
    packet[ihl + 2..ihl + 4].copy_from_slice(&relay_port.to_be_bytes());
    recalc_ipv4_checksums_in_place(packet);
    WslForwardRewriteOutcome::Matched {
        wsl_if_idx: entry.wsl_if_idx,
        wsl_sub_if_idx: entry.wsl_sub_if_idx,
    }
}

/// Rewrites an outbound IPv4 TCP reply from the local relay back towards the WSL guest,
/// restoring the original server tuple and the original WSL source port.
pub fn rewrite_wsl_relay_reply_ipv4_tcp(
    packet: &mut [u8],
    relay_port: u16,
    wsl_nat: &WslNatTable,
) -> WslReplyRewriteOutcome {
    if packet.len() < 20 || (packet[0] >> 4) != 4 || packet[9] != 6 {
        return WslReplyRewriteOutcome::Untouched;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < 20 || packet.len() < ihl + 20 {
        return WslReplyRewriteOutcome::Untouched;
    }
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
    let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
    if src_port != relay_port {
        return WslReplyRewriteOutcome::Untouched;
    }
    let key = WslRelayNatKey {
        wsl_ip: dst_ip,
        translated_src_port: dst_port,
    };
    let Some(entry) = wsl_nat.get_by_relay(&key) else {
        return WslReplyRewriteOutcome::Untouched;
    };
    if src_ip != entry.wsl_host_ip {
        return WslReplyRewriteOutcome::Untouched;
    }
    packet[12..16].copy_from_slice(&entry.orig_dst_ip.octets());
    packet[ihl..ihl + 2].copy_from_slice(&entry.orig_dst_port.to_be_bytes());
    packet[ihl + 2..ihl + 4].copy_from_slice(&entry.orig_wsl_port.to_be_bytes());
    recalc_ipv4_checksums_in_place(packet);
    WslReplyRewriteOutcome::ReflectedToWsl {
        if_idx: entry.wsl_if_idx,
        sub_if_idx: entry.wsl_sub_if_idx,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketRewriteOutcome {
    Untouched,
    ReflectedToRelay,
    ReflectedToClient { if_idx: u32, sub_if_idx: u32 },
    DropInboundToRelay,
}

/// Pure packet-rewriting engine modeled after WinDivert `streamdump.c` reflection.
///
/// Rewrites packets in-place so outbound client packets targeting `(orig_dst_ip, orig_dst_port)`
/// are reflected back into the local Windows TCP stack (`Outbound = false`) targeting
/// `(orig_client_ip, relay_port)` with `SrcAddr = orig_dst_ip`.
/// Conversely, outbound packets from the local relay `(src_port == relay_port)` are reflected
/// back to the client with `SrcPort = orig_dst_port` and swapped IPs.
pub fn rewrite_ipv4_tcp_packet(
    packet: &mut [u8],
    outbound: bool,
    relay_port: u16,
    nat: &NatTable,
) -> PacketRewriteOutcome {
    if packet.len() < 20 || (packet[0] >> 4) != 4 || packet[9] != 6 {
        return PacketRewriteOutcome::Untouched;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < 20 || packet.len() < ihl + 20 {
        return PacketRewriteOutcome::Untouched;
    }

    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
    let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);

    if !outbound {
        if dst_port == relay_port {
            return PacketRewriteOutcome::DropInboundToRelay;
        }
        return PacketRewriteOutcome::Untouched;
    }

    // 1. Outbound reply from our local transparent relay back to the local app
    if src_port == relay_port {
        let key = NatKey {
            client_ip: src_ip,
            client_port: dst_port,
            orig_dst_ip: dst_ip,
        };
        if let Some(entry) = nat.get(&key) {
            // Swap IPv4 src <-> dst and restore original server port
            packet[12..16].copy_from_slice(&dst_ip.octets());
            packet[16..20].copy_from_slice(&src_ip.octets());
            packet[ihl..ihl + 2].copy_from_slice(&entry.orig_dst_port.to_be_bytes());
            recalc_ipv4_checksums_in_place(packet);
            return PacketRewriteOutcome::ReflectedToClient {
                if_idx: entry.if_idx,
                sub_if_idx: entry.sub_if_idx,
            };
        }
        return PacketRewriteOutcome::Untouched;
    }

    // 2. Outbound packet from a tracked client socket -> reflect to local relay
    let key = NatKey {
        client_ip: src_ip,
        client_port: src_port,
        orig_dst_ip: dst_ip,
    };
    if let Some(entry) = nat.get(&key) {
        let tcp_flags = packet[ihl + 13];
        let is_syn = (tcp_flags & 0x02) != 0 && (tcp_flags & 0x10) == 0;
        if entry.orig_dst_port != dst_port || (is_syn && entry.closing.load(Ordering::Acquire)) {
            return PacketRewriteOutcome::Untouched;
        }
        packet[12..16].copy_from_slice(&dst_ip.octets());
        packet[16..20].copy_from_slice(&src_ip.octets());
        packet[ihl + 2..ihl + 4].copy_from_slice(&relay_port.to_be_bytes());
        recalc_ipv4_checksums_in_place(packet);
        return PacketRewriteOutcome::ReflectedToRelay;
    }

    PacketRewriteOutcome::Untouched
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ipv4_tcp_syn(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45; // v4, ihl=5
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64; // TTL
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[32] = 0x50; // data offset 5
        pkt[33] = 0x02; // SYN
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        assert!(recalc_ipv4_checksums_in_place(&mut pkt));
        pkt
    }

    #[test]
    fn bidirectional_nat_reflection_and_checksums() {
        let nat = NatTable::new();
        let client_ip = Ipv4Addr::new(192, 168, 1, 50);
        let orig_dst_ip = Ipv4Addr::new(104, 18, 1, 1);
        let client_port = 54321u16;
        let orig_dst_port = 443u16;
        let relay_port = 19081u16;

        nat.insert(
            NatKey {
                client_ip,
                client_port,
                orig_dst_ip,
            },
            NatFlowEntry {
                flow_id: 42,
                orig_dst_port,
                if_idx: 7,
                sub_if_idx: 0,
                proxy_id: Uuid::new_v4(),
                rule_id: Uuid::new_v4(),
                rule_name: "Cursor".into(),
                mihomo_target: None,
                kill_switch: false,
                ks_strict_epoch: 0,
                upstream_fingerprint: None,
                rule_match_mode: MatchMode::ProcessName,
                rule_pattern: "curl.exe".into(),
                pid: 1234,
                process_name: "curl.exe".into(),
                process_path: "c:\\windows\\system32\\curl.exe".into(),
                root_process_name: Some("cursor.exe".into()),
                direct_dns_port: None,
                is_fake_ip_fallback: false,
                created_at: Instant::now(),
                relay_attached: Arc::new(AtomicBool::new(false)),
                closing: Arc::new(AtomicBool::new(false)),
                attach_gen: Arc::new(AtomicU64::new(0)),
            },
        );

        // Outbound client SYN -> reflected to relay
        let mut syn = make_ipv4_tcp_syn(
            [192, 168, 1, 50],
            [104, 18, 1, 1],
            client_port,
            orig_dst_port,
        );
        let outcome = rewrite_ipv4_tcp_packet(&mut syn, true, relay_port, &nat);
        assert_eq!(outcome, PacketRewriteOutcome::ReflectedToRelay);
        assert_eq!(&syn[12..16], &[104, 18, 1, 1]);
        assert_eq!(&syn[16..20], &[192, 168, 1, 50]);
        assert_eq!(u16::from_be_bytes([syn[20], syn[21]]), client_port);
        assert_eq!(u16::from_be_bytes([syn[22], syn[23]]), relay_port);

        // Outbound relay SYN-ACK -> reflected back to client with orig_dst_port
        let mut syn_ack =
            make_ipv4_tcp_syn([192, 168, 1, 50], [104, 18, 1, 1], relay_port, client_port);
        let outcome2 = rewrite_ipv4_tcp_packet(&mut syn_ack, true, relay_port, &nat);
        assert_eq!(
            outcome2,
            PacketRewriteOutcome::ReflectedToClient {
                if_idx: 7,
                sub_if_idx: 0
            }
        );
        assert_eq!(&syn_ack[12..16], &[104, 18, 1, 1]);
        assert_eq!(&syn_ack[16..20], &[192, 168, 1, 50]);
        assert_eq!(
            u16::from_be_bytes([syn_ack[20], syn_ack[21]]),
            orig_dst_port
        );
        assert_eq!(u16::from_be_bytes([syn_ack[22], syn_ack[23]]), client_port);

        // Generation-safe removal must ignore mismatched flow_id
        let key = NatKey {
            client_ip,
            client_port,
            orig_dst_ip,
        };
        nat.remove_if_flow_id(&key, 999);
        assert!(nat.get(&key).is_some());
        nat.remove_if_flow_id(&key, 42);
        assert!(nat.get(&key).is_none());

        // Inbound probe to relay port from LAN must be dropped
        let mut probe = make_ipv4_tcp_syn([10, 0, 0, 9], [192, 168, 1, 50], 40000, relay_port);
        assert_eq!(
            rewrite_ipv4_tcp_packet(&mut probe, false, relay_port, &nat),
            PacketRewriteOutcome::DropInboundToRelay
        );
    }

    #[test]
    fn prune_expired_keeps_active_relayed_flow_and_reaps_unattached_flow() {
        let nat = NatTable::new();
        let client_ip = Ipv4Addr::new(192, 168, 1, 50);
        let active_dst_ip = Ipv4Addr::new(104, 18, 1, 1);
        let stale_dst_ip = Ipv4Addr::new(104, 18, 1, 2);
        let relay_port = 19081u16;
        let old_created_at = Instant::now() - Duration::from_secs(601);

        let active_key = NatKey {
            client_ip,
            client_port: 55001,
            orig_dst_ip: active_dst_ip,
        };
        let stale_key = NatKey {
            client_ip,
            client_port: 55002,
            orig_dst_ip: stale_dst_ip,
        };

        let attached_flag = Arc::new(AtomicBool::new(true));
        nat.insert(
            active_key,
            NatFlowEntry {
                flow_id: 1,
                orig_dst_port: 443,
                if_idx: 7,
                sub_if_idx: 0,
                proxy_id: Uuid::new_v4(),
                rule_id: Uuid::new_v4(),
                rule_name: "LongFlow".into(),
                mihomo_target: None,
                kill_switch: false,
                ks_strict_epoch: 0,
                upstream_fingerprint: None,
                rule_match_mode: MatchMode::ExecutablePath,
                rule_pattern: "c:\\windows\\system32\\openssh\\ssh.exe".into(),
                pid: 1234,
                process_name: "ssh.exe".into(),
                process_path: "c:\\windows\\system32\\openssh\\ssh.exe".into(),
                root_process_name: None,
                direct_dns_port: None,
                is_fake_ip_fallback: false,
                created_at: old_created_at,
                relay_attached: Arc::clone(&attached_flag),
                closing: Arc::new(AtomicBool::new(false)),
                attach_gen: Arc::new(AtomicU64::new(0)),
            },
        );
        nat.insert(
            stale_key,
            NatFlowEntry {
                flow_id: 2,
                orig_dst_port: 443,
                if_idx: 7,
                sub_if_idx: 0,
                proxy_id: Uuid::new_v4(),
                rule_id: Uuid::new_v4(),
                rule_name: "OrphanSyn".into(),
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
                created_at: old_created_at,
                relay_attached: Arc::new(AtomicBool::new(false)),
                closing: Arc::new(AtomicBool::new(false)),
                attach_gen: Arc::new(AtomicU64::new(0)),
            },
        );

        nat.prune_expired(Duration::from_secs(600));

        assert!(nat.get(&active_key).is_some());
        assert!(nat.get(&stale_key).is_none());

        let mut pkt = make_ipv4_tcp_syn([192, 168, 1, 50], [104, 18, 1, 1], 55001, 443);
        assert_eq!(
            rewrite_ipv4_tcp_packet(&mut pkt, true, relay_port, &nat),
            PacketRewriteOutcome::ReflectedToRelay
        );

        attached_flag.store(false, Ordering::Release);
        nat.prune_expired(Duration::from_secs(600));
        assert!(nat.get(&active_key).is_none());
    }

    fn make_wsl_flow(
        table: &WslNatTable,
        wsl_ip: Ipv4Addr,
        wsl_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        direct_dns_port: Option<u16>,
        flow_id: u64,
    ) -> WslNatFlowEntry {
        table
            .allocate_or_reuse_syn(
                WslForwardNatKey {
                    wsl_ip,
                    wsl_port,
                    orig_dst_ip: dst_ip,
                    orig_dst_port: dst_port,
                },
                direct_dns_port,
                Ipv4Addr::new(172, 20, 112, 1),
                17,
                0,
                false,
                flow_id,
            )
            .expect("translated port allocation should succeed")
            .0
    }

    fn ipv4_tcp_checksums_valid(pkt: &[u8]) -> bool {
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
        if pkt.len() < 40 {
            return false;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl + 20 {
            return false;
        }
        if sum16(&pkt[..ihl]) & 0xFFFF != 0xFFFF {
            return false;
        }
        let tcp = &pkt[ihl..];
        let mut pseudo = Vec::with_capacity(12 + tcp.len());
        pseudo.extend_from_slice(&pkt[12..20]);
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(tcp);
        sum16(&pseudo) & 0xFFFF == 0xFFFF
    }

    #[test]
    fn wsl_forward_dnat_and_reply_snat_roundtrip_with_checksums() {
        let table = WslNatTable::new();
        let wsl_ip = Ipv4Addr::new(172, 20, 118, 42);
        let wsl_port = 51000u16;
        let dst_ip = Ipv4Addr::new(104, 18, 1, 1);
        let entry = make_wsl_flow(&table, wsl_ip, wsl_port, dst_ip, 443, None, 7);

        let mut pkt = make_ipv4_tcp_syn(wsl_ip.octets(), dst_ip.octets(), wsl_port, 443);
        let outcome = rewrite_wsl_forward_ipv4_tcp_to_relay(&mut pkt, 19081, &table);
        assert_eq!(
            outcome,
            WslForwardRewriteOutcome::Matched {
                wsl_if_idx: 17,
                wsl_sub_if_idx: 0
            }
        );
        assert_eq!(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]), wsl_ip);
        assert_eq!(
            u16::from_be_bytes([pkt[20], pkt[21]]),
            entry.translated_src_port
        );
        assert_eq!(
            Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
            Ipv4Addr::new(172, 20, 112, 1)
        );
        assert_eq!(u16::from_be_bytes([pkt[22], pkt[23]]), 19081);
        assert!(ipv4_tcp_checksums_valid(&pkt));

        let mut reply = make_ipv4_tcp_syn(
            [172, 20, 112, 1],
            wsl_ip.octets(),
            19081,
            entry.translated_src_port,
        );
        let outcome = rewrite_wsl_relay_reply_ipv4_tcp(&mut reply, 19081, &table);
        assert_eq!(
            outcome,
            WslReplyRewriteOutcome::ReflectedToWsl {
                if_idx: 17,
                sub_if_idx: 0
            }
        );
        assert_eq!(
            Ipv4Addr::new(reply[12], reply[13], reply[14], reply[15]),
            dst_ip
        );
        assert_eq!(u16::from_be_bytes([reply[20], reply[21]]), 443);
        assert_eq!(
            Ipv4Addr::new(reply[16], reply[17], reply[18], reply[19]),
            wsl_ip
        );
        assert_eq!(u16::from_be_bytes([reply[22], reply[23]]), wsl_port);
        assert!(ipv4_tcp_checksums_valid(&reply));

        // Reply must be ignored when the local source does not match the WSL host IP.
        let mut wrong_reply = make_ipv4_tcp_syn(
            [127, 0, 0, 1],
            wsl_ip.octets(),
            19081,
            entry.translated_src_port,
        );
        assert_eq!(
            rewrite_wsl_relay_reply_ipv4_tcp(&mut wrong_reply, 19081, &table),
            WslReplyRewriteOutcome::Untouched
        );

        // Non-SYN forwarding for an established flow must still match by 4-tuple.
        let mut ack = make_ipv4_tcp_syn(wsl_ip.octets(), dst_ip.octets(), wsl_port, 443);
        ack[33] = 0x10;
        assert!(matches!(
            rewrite_wsl_forward_ipv4_tcp_to_relay(&mut ack, 19081, &table),
            WslForwardRewriteOutcome::Matched { .. }
        ));

        let mut wrong_dst = make_ipv4_tcp_syn(wsl_ip.octets(), [104, 18, 1, 2], wsl_port, 443);
        assert_eq!(
            rewrite_wsl_forward_ipv4_tcp_to_relay(&mut wrong_dst, 19081, &table),
            WslForwardRewriteOutcome::Untouched
        );
        let mut wrong_port = make_ipv4_tcp_syn(wsl_ip.octets(), dst_ip.octets(), wsl_port, 8443);
        assert_eq!(
            rewrite_wsl_forward_ipv4_tcp_to_relay(&mut wrong_port, 19081, &table),
            WslForwardRewriteOutcome::Untouched
        );
    }

    #[test]
    fn wsl_same_source_tuple_to_two_destinations_gets_unique_translated_ports() {
        let table = WslNatTable::new();
        let wsl_ip = Ipv4Addr::new(172, 20, 118, 42);
        let wsl_port = 51000u16;
        let dst1 = (Ipv4Addr::new(104, 18, 1, 1), 443u16);
        let dst2 = (Ipv4Addr::new(104, 18, 1, 2), 8443u16);
        let e1 = make_wsl_flow(&table, wsl_ip, wsl_port, dst1.0, dst1.1, None, 1);
        let e2 = make_wsl_flow(&table, wsl_ip, wsl_port, dst2.0, dst2.1, None, 2);
        assert_ne!(e1.translated_src_port, e2.translated_src_port);
        assert_eq!(table.len(), 2);

        for (entry, dst) in [(&e1, dst1), (&e2, dst2)] {
            let mut pkt = make_ipv4_tcp_syn(wsl_ip.octets(), dst.0.octets(), wsl_port, dst.1);
            assert!(matches!(
                rewrite_wsl_forward_ipv4_tcp_to_relay(&mut pkt, 19081, &table),
                WslForwardRewriteOutcome::Matched { .. }
            ));
            assert_eq!(
                u16::from_be_bytes([pkt[20], pkt[21]]),
                entry.translated_src_port
            );
            assert!(ipv4_tcp_checksums_valid(&pkt));

            let mut reply = make_ipv4_tcp_syn(
                [172, 20, 112, 1],
                wsl_ip.octets(),
                19081,
                entry.translated_src_port,
            );
            assert!(matches!(
                rewrite_wsl_relay_reply_ipv4_tcp(&mut reply, 19081, &table),
                WslReplyRewriteOutcome::ReflectedToWsl { .. }
            ));
            assert_eq!(u16::from_be_bytes([reply[20], reply[21]]), dst.1);
            assert_eq!(u16::from_be_bytes([reply[22], reply[23]]), wsl_port);
            assert!(ipv4_tcp_checksums_valid(&reply));
        }

        // Same forward tuple within the retransmit window reuses the existing mapping.
        let reused = make_wsl_flow(&table, wsl_ip, wsl_port, dst1.0, dst1.1, None, 999);
        assert_eq!(reused.flow_id, e1.flow_id);
        assert_eq!(reused.translated_src_port, e1.translated_src_port);

        table.remove_if_flow_id(&e1);
        assert!(table.get_forward(&e1.forward_key).is_none());
        assert!(table.get_by_relay(&WslRelayNatKey {
            wsl_ip,
            translated_src_port: e1.translated_src_port,
        })
        .is_none());
        assert!(table.get_forward(&e2.forward_key).is_some());
        assert!(table.get_by_relay(&WslRelayNatKey {
            wsl_ip,
            translated_src_port: e2.translated_src_port,
        })
        .is_some());
    }

    #[test]
    fn wsl_port_allocator_wraps_and_reports_exhaustion_only_when_pool_is_full() {
        let table = WslNatTable::new();
        let wsl_ip = Ipv4Addr::new(172, 20, 118, 42);
        table
            .next_translated_port
            .store(65530, std::sync::atomic::Ordering::Relaxed);
        for port in 40000u16..56000u16 {
            let entry = WslNatFlowEntry {
                flow_id: port as u64,
                wsl_ip,
                orig_wsl_port: 51000,
                translated_src_port: port,
                orig_dst_ip: Ipv4Addr::new(1, 1, 1, 1),
                orig_dst_port: 443,
                wsl_host_ip: Ipv4Addr::new(172, 20, 112, 1),
                wsl_if_idx: 17,
                wsl_sub_if_idx: 0,
                direct_dns_port: None,
                is_fake_ip_fallback: false,
                created_at: Instant::now(),
                relay_attached: Arc::new(AtomicBool::new(false)),
                closing: Arc::new(AtomicBool::new(false)),
                attach_gen: Arc::new(AtomicU64::new(0)),
                forward_key: WslForwardNatKey {
                    wsl_ip,
                    wsl_port: 51000,
                    orig_dst_ip: Ipv4Addr::new(1, 1, 1, 1),
                    orig_dst_port: 443,
                },
            };
            table.reverse.insert(
                WslRelayNatKey {
                    wsl_ip,
                    translated_src_port: port,
                },
                entry,
            );
        }

        let mut allocated = std::collections::HashSet::new();
        for i in 0..9000u64 {
            let key = WslForwardNatKey {
                wsl_ip,
                wsl_port: 51000,
                orig_dst_ip: Ipv4Addr::new(104, 18, 1, 1),
                orig_dst_port: 443 + i as u16,
            };
            let (entry, reused) = table
                .allocate_or_reuse_syn(key, None, Ipv4Addr::new(172, 20, 112, 1), 17, 0, false, i + 1)
                .expect("remaining WSL ports must be allocatable after wrap");
            assert!(!reused);
            assert!(entry.translated_src_port >= 56000);
            assert!(allocated.insert(entry.translated_src_port));
        }
        assert_eq!(allocated.len(), 9000);

        let full_key = WslForwardNatKey {
            wsl_ip,
            wsl_port: 51000,
            orig_dst_ip: Ipv4Addr::new(104, 18, 9, 9),
            orig_dst_port: 443,
        };
        assert!(table
            .allocate_or_reuse_syn(
                full_key,
                None,
                Ipv4Addr::new(172, 20, 112, 1),
                17,
                0,
                false,
                999_999,
            )
            .is_none());

        // Near-u64 overflow must not panic and must still allocate.
        let fresh = WslNatTable::new();
        fresh
            .next_translated_port
            .store(u64::MAX - 3, std::sync::atomic::Ordering::Relaxed);
        assert!(fresh
            .allocate_or_reuse_syn(
                WslForwardNatKey {
                    wsl_ip,
                    wsl_port: 52000,
                    orig_dst_ip: Ipv4Addr::new(1, 1, 1, 1),
                    orig_dst_port: 443,
                },
                None,
                Ipv4Addr::new(172, 20, 112, 1),
                17,
                0,
                false,
                1,
            )
            .is_some());
    }

    #[test]
    fn wsl_nat_table_generation_safe_cleanup_and_prune() {
        let table = WslNatTable::new();
        let wsl_ip = Ipv4Addr::new(172, 20, 118, 42);
        let mut entry = make_wsl_flow(
            &table,
            wsl_ip,
            51000,
            Ipv4Addr::new(104, 18, 1, 1),
            443,
            None,
            42,
        );
        entry.created_at = Instant::now() - Duration::from_secs(601);
        table.forward.insert(entry.forward_key, entry.clone());
        table.reverse.insert(
            WslRelayNatKey {
                wsl_ip,
                translated_src_port: entry.translated_src_port,
            },
            entry.clone(),
        );
        assert_eq!(table.len(), 1);

        let wrong_generation = WslNatFlowEntry {
            flow_id: 999,
            ..entry.clone()
        };
        table.remove_if_flow_id(&wrong_generation);
        assert!(table.get_forward(&entry.forward_key).is_some());
        table.remove_if_flow_id(&entry);
        assert!(table.get_forward(&entry.forward_key).is_none());
        assert!(table
            .get_by_relay(&WslRelayNatKey {
                wsl_ip,
                translated_src_port: entry.translated_src_port,
            })
            .is_none());

        let attached_flag = Arc::new(AtomicBool::new(true));
        let mut attached = make_wsl_flow(
            &table,
            wsl_ip,
            51000,
            Ipv4Addr::new(104, 18, 1, 1),
            443,
            None,
            43,
        );
        attached.created_at = Instant::now() - Duration::from_secs(601);
        attached.relay_attached = Arc::clone(&attached_flag);
        table.forward.insert(attached.forward_key, attached.clone());
        table.reverse.insert(
            WslRelayNatKey {
                wsl_ip,
                translated_src_port: attached.translated_src_port,
            },
            attached.clone(),
        );
        table.prune_expired(Duration::from_secs(600));
        assert!(table.get_forward(&attached.forward_key).is_some());

        attached_flag.store(false, Ordering::Release);
        table.prune_expired(Duration::from_secs(600));
        assert!(table.get_forward(&attached.forward_key).is_none());
        assert!(table.reverse.is_empty());

        let mut udp = make_ipv4_tcp_syn([10, 0, 0, 1], [1, 1, 1, 1], 1000, 2000);
        udp[9] = 17;
        assert_eq!(
            rewrite_wsl_forward_ipv4_tcp_to_relay(&mut udp, 19081, &table),
            WslForwardRewriteOutcome::Untouched
        );
        let mut short = vec![0u8; 19];
        assert_eq!(
            rewrite_wsl_forward_ipv4_tcp_to_relay(&mut short, 19081, &table),
            WslForwardRewriteOutcome::Untouched
        );
    }

    #[test]
    fn outbound_client_reflection_requires_matching_orig_dst_port() {
        let nat = NatTable::new();
        let client_ip = Ipv4Addr::new(192, 168, 1, 50);
        let orig_dst_ip = Ipv4Addr::new(104, 18, 1, 1);
        let client_port = 54321u16;
        let orig_dst_port = 443u16;
        let relay_port = 19081u16;

        nat.insert(
            NatKey {
                client_ip,
                client_port,
                orig_dst_ip,
            },
            NatFlowEntry {
                flow_id: 77,
                orig_dst_port,
                if_idx: 7,
                sub_if_idx: 0,
                proxy_id: Uuid::new_v4(),
                rule_id: Uuid::new_v4(),
                rule_name: "TestRule".into(),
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
                created_at: Instant::now(),
                relay_attached: Arc::new(AtomicBool::new(false)),
                closing: Arc::new(AtomicBool::new(false)),
                attach_gen: Arc::new(AtomicU64::new(0)),
            },
        );

        let mut mismatch_pkt =
            make_ipv4_tcp_syn(client_ip.octets(), orig_dst_ip.octets(), client_port, 8443);
        let snapshot = mismatch_pkt.clone();
        assert_eq!(
            rewrite_ipv4_tcp_packet(&mut mismatch_pkt, true, relay_port, &nat),
            PacketRewriteOutcome::Untouched
        );
        assert_eq!(mismatch_pkt, snapshot);

        let mut match_pkt = make_ipv4_tcp_syn(
            client_ip.octets(),
            orig_dst_ip.octets(),
            client_port,
            orig_dst_port,
        );
        assert_eq!(
            rewrite_ipv4_tcp_packet(&mut match_pkt, true, relay_port, &nat),
            PacketRewriteOutcome::ReflectedToRelay
        );
    }

    fn make_test_nat_entry(flow_id: u64, orig_dst_port: u16) -> NatFlowEntry {
        NatFlowEntry {
            flow_id,
            orig_dst_port,
            if_idx: 7,
            sub_if_idx: 0,
            proxy_id: Uuid::new_v4(),
            rule_id: Uuid::new_v4(),
            rule_name: "TestRule".into(),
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
            created_at: Instant::now(),
            relay_attached: Arc::new(AtomicBool::new(false)),
            closing: Arc::new(AtomicBool::new(false)),
            attach_gen: Arc::new(AtomicU64::new(0)),
        }
    }

    #[test]
    fn try_insert_flow_refuses_to_overwrite_active_different_dst_port_but_allows_closing_or_same_port()
    {
        let nat = NatTable::new();
        let key = NatKey {
            client_ip: Ipv4Addr::new(192, 168, 1, 50),
            client_port: 54321,
            orig_dst_ip: Ipv4Addr::new(1, 2, 3, 4),
        };

        let active = make_test_nat_entry(1, 443);
        active.relay_attached.store(true, Ordering::Release);
        assert!(nat.try_insert_flow(key, active.clone()));

        // Active flow on :443 must NOT be overwritten by a colliding SYN to :8443.
        let conflict = make_test_nat_entry(2, 8443);
        assert!(!nat.try_insert_flow(key, conflict));
        assert_eq!(nat.get(&key).map(|e| (e.flow_id, e.orig_dst_port)), Some((1, 443)));

        // Reconnecting SYN to the SAME :443 is permitted.
        let same_port = make_test_nat_entry(3, 443);
        assert!(nat.try_insert_flow(key, same_port.clone()));
        assert_eq!(nat.get(&key).map(|e| e.flow_id), Some(3));

        // Once closing=true, even a different dst_port can replace the closing slot.
        same_port.closing.store(true, Ordering::Release);
        let replacement = make_test_nat_entry(4, 8443);
        assert!(nat.try_insert_flow(key, replacement));
        assert_eq!(nat.get(&key).map(|e| (e.flow_id, e.orig_dst_port)), Some((4, 8443)));
    }

    #[test]
    fn rewrite_ipv4_tcp_packet_does_not_reuse_closing_entry_for_new_syn_but_reflects_teardown_ack()
    {
        let nat = NatTable::new();
        let client_ip = Ipv4Addr::new(192, 168, 1, 50);
        let orig_dst_ip = Ipv4Addr::new(104, 18, 1, 1);
        let client_port = 54321u16;
        let orig_dst_port = 443u16;
        let relay_port = 19081u16;

        let entry = make_test_nat_entry(10, orig_dst_port);
        entry.closing.store(true, Ordering::Release);
        nat.insert(
            NatKey {
                client_ip,
                client_port,
                orig_dst_ip,
            },
            entry,
        );

        let mut new_syn =
            make_ipv4_tcp_syn(client_ip.octets(), orig_dst_ip.octets(), client_port, orig_dst_port);
        assert_eq!(
            rewrite_ipv4_tcp_packet(&mut new_syn, true, relay_port, &nat),
            PacketRewriteOutcome::Untouched
        );

        // Non-SYN teardown packet (ACK/FIN) on the closing entry still reflects to relay.
        let mut teardown_ack =
            make_ipv4_tcp_syn(client_ip.octets(), orig_dst_ip.octets(), client_port, orig_dst_port);
        teardown_ack[33] = 0x11; // FIN | ACK
        assert_eq!(
            rewrite_ipv4_tcp_packet(&mut teardown_ack, true, relay_port, &nat),
            PacketRewriteOutcome::ReflectedToRelay
        );
    }

    #[test]
    fn wsl_allocate_or_reuse_syn_allocates_fresh_flow_when_existing_is_closing() {
        let table = WslNatTable::new();
        let wsl_ip = Ipv4Addr::new(172, 20, 118, 42);
        let dst_ip = Ipv4Addr::new(104, 18, 1, 1);
        let key = WslForwardNatKey {
            wsl_ip,
            wsl_port: 51000,
            orig_dst_ip: dst_ip,
            orig_dst_port: 443,
        };

        let (first, reused1) = table
            .allocate_or_reuse_syn(
                key,
                None,
                Ipv4Addr::new(172, 20, 112, 1),
                17,
                0,
                false,
                1,
            )
            .unwrap();
        assert!(!reused1);

        let (_, reused_same) = table
            .allocate_or_reuse_syn(
                key,
                None,
                Ipv4Addr::new(172, 20, 112, 1),
                17,
                0,
                false,
                2,
            )
            .unwrap();
        assert!(reused_same);

        first.closing.store(true, Ordering::Release);
        let (second, reused2) = table
            .allocate_or_reuse_syn(
                key,
                None,
                Ipv4Addr::new(172, 20, 112, 1),
                17,
                0,
                false,
                3,
            )
            .unwrap();
        assert!(!reused2);
        assert_eq!(second.flow_id, 3);
        assert_ne!(second.translated_src_port, first.translated_src_port);
    }
}
