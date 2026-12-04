use crate::windivert_ffi::recalc_ipv4_checksums_in_place;
use antlane_common::MatchMode;
use dashmap::DashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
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
    if nat.get(&key).is_some() {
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

    fn make_ipv4_tcp_syn(src_ip: [u8; 4], dst_ip: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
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
            },
        );

        // Outbound client SYN -> reflected to relay
        let mut syn = make_ipv4_tcp_syn([192, 168, 1, 50], [104, 18, 1, 1], client_port, orig_dst_port);
        let outcome = rewrite_ipv4_tcp_packet(&mut syn, true, relay_port, &nat);
        assert_eq!(outcome, PacketRewriteOutcome::ReflectedToRelay);
        assert_eq!(&syn[12..16], &[104, 18, 1, 1]);
        assert_eq!(&syn[16..20], &[192, 168, 1, 50]);
        assert_eq!(u16::from_be_bytes([syn[20], syn[21]]), client_port);
        assert_eq!(u16::from_be_bytes([syn[22], syn[23]]), relay_port);

        // Outbound relay SYN-ACK -> reflected back to client with orig_dst_port
        let mut syn_ack = make_ipv4_tcp_syn([192, 168, 1, 50], [104, 18, 1, 1], relay_port, client_port);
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
        assert_eq!(u16::from_be_bytes([syn_ack[20], syn_ack[21]]), orig_dst_port);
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
}
