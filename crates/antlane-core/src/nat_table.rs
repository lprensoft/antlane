use crate::windivert_ffi::recalc_ipv4_checksums_in_place;
use antlane_common::MatchMode;
use dashmap::{mapref::entry::Entry, DashMap};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

const LIFECYCLE_RELAY_ATTACHED_BIT: u64 = 1 << 0;
const LIFECYCLE_CLOSING_BIT: u64 = 1 << 1;
const LIFECYCLE_FORWARD_DISABLED_BIT: u64 = 1 << 2;
const LIFECYCLE_GEN_SHIFT: u32 = 3;

/// Atomic bit-packed lifecycle state shared between a NAT table entry and its relay cleanup guard.
///
/// Layout:
/// - bit 0: `relay_attached`
/// - bit 1: `closing` (within delayed cleanup grace window)
/// - bit 2: `forward_disabled` (forward/stale reverse rewrite stopped while retaining `NatKey` reservation)
/// - bits 3..63: monotonically increasing `attach_gen`
#[derive(Debug, Default)]
pub struct FlowLifecycleState(AtomicU64);

impl FlowLifecycleState {
    pub fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub fn new_attached() -> Self {
        Self(AtomicU64::new(
            (1u64 << LIFECYCLE_GEN_SHIFT) | LIFECYCLE_RELAY_ATTACHED_BIT,
        ))
    }

    /// Atomically increments the attachment generation and sets `relay_attached = true` ONLY if
    /// the lifecycle has not entered `closing` or `forward_disabled`.
    ///
    /// Once a flow enters `closing` or `forward_disabled`, no stale relay task may reactivate
    /// this lifecycle; any new proxied connection allocates a fresh `NatFlowEntry` with its own
    /// `FlowLifecycleState`.
    pub fn try_attach(&self) -> Option<u64> {
        let mut cur = self.0.load(Ordering::Acquire);
        loop {
            if (cur & (LIFECYCLE_CLOSING_BIT | LIFECYCLE_FORWARD_DISABLED_BIT)) != 0 {
                return None;
            }
            let next_gen = (cur >> LIFECYCLE_GEN_SHIFT).wrapping_add(1);
            let next = (next_gen << LIFECYCLE_GEN_SHIFT) | LIFECYCLE_RELAY_ATTACHED_BIT;
            match self
                .0
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(next_gen),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically transitions to `closing = true` only if the current generation still matches
    /// `expected_gen` and a relay is attached. Keeps `relay_attached = true` during the grace
    /// window so `prune_expired` does not evict the entry prematurely.
    pub fn mark_closing_if_gen(&self, expected_gen: u64) -> bool {
        let mut cur = self.0.load(Ordering::Acquire);
        loop {
            if (cur >> LIFECYCLE_GEN_SHIFT) != expected_gen
                || (cur & LIFECYCLE_RELAY_ATTACHED_BIT) == 0
            {
                return false;
            }
            let next = cur | LIFECYCLE_CLOSING_BIT;
            if next == cur {
                return true;
            }
            match self
                .0
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically detaches the relay (`relay_attached = false`) while leaving `closing = true`
    /// only if the current generation still matches `expected_gen` and `relay_attached` is set.
    pub fn finish_close_if_gen(&self, expected_gen: u64) -> bool {
        let mut cur = self.0.load(Ordering::Acquire);
        loop {
            if (cur >> LIFECYCLE_GEN_SHIFT) != expected_gen
                || (cur & LIFECYCLE_RELAY_ATTACHED_BIT) == 0
            {
                return false;
            }
            let next = (cur & !LIFECYCLE_RELAY_ATTACHED_BIT) | LIFECYCLE_CLOSING_BIT;
            match self
                .0
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically disables forward (and stale reverse) NAT rewriting for a flow that is
    /// already in its `closing` grace window, without removing the `NatKey` reservation.
    pub fn disable_forward_if_closing(&self) -> bool {
        let mut cur = self.0.load(Ordering::Acquire);
        loop {
            if (cur & LIFECYCLE_CLOSING_BIT) == 0 {
                return false;
            }
            let next = cur | LIFECYCLE_FORWARD_DISABLED_BIT;
            if next == cur {
                return true;
            }
            match self
                .0
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn is_relay_attached(&self) -> bool {
        (self.0.load(Ordering::Acquire) & LIFECYCLE_RELAY_ATTACHED_BIT) != 0
    }

    pub fn is_closing(&self) -> bool {
        (self.0.load(Ordering::Acquire) & LIFECYCLE_CLOSING_BIT) != 0
    }

    pub fn is_forward_disabled(&self) -> bool {
        (self.0.load(Ordering::Acquire) & LIFECYCLE_FORWARD_DISABLED_BIT) != 0
    }

    pub fn generation(&self) -> u64 {
        self.0.load(Ordering::Acquire) >> LIFECYCLE_GEN_SHIFT
    }

    #[cfg(test)]
    pub(crate) fn set_relay_attached(&self, attached: bool) {
        if attached {
            self.0
                .fetch_or(LIFECYCLE_RELAY_ATTACHED_BIT, Ordering::AcqRel);
        } else {
            self.0
                .fetch_and(!LIFECYCLE_RELAY_ATTACHED_BIT, Ordering::AcqRel);
        }
    }

    #[cfg(test)]
    pub(crate) fn set_closing(&self, closing: bool) {
        if closing {
            self.0.fetch_or(LIFECYCLE_CLOSING_BIT, Ordering::AcqRel);
        } else {
            self.0.fetch_and(!LIFECYCLE_CLOSING_BIT, Ordering::AcqRel);
        }
    }
}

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
    pub is_conditional_direct_fake_ip: bool,
    pub pending_conditional_sniff: bool,
    pub matched_scope_domain: Option<String>,
    pub preset_id: Option<Uuid>,
    pub process_creation_time: u64,
    pub created_at: Instant,
    pub lifecycle: Arc<FlowLifecycleState>,
}

impl NatFlowEntry {
    pub fn is_relay_attached(&self) -> bool {
        self.lifecycle.is_relay_attached()
    }

    pub fn is_closing(&self) -> bool {
        self.lifecycle.is_closing()
    }

    pub fn is_forward_disabled(&self) -> bool {
        self.lifecycle.is_forward_disabled()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatRewriteMeta {
    pub orig_dst_port: u16,
    pub if_idx: u32,
    pub sub_if_idx: u32,
    pub is_closing: bool,
    pub is_forward_disabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WslForwardRewriteMeta {
    pub translated_src_port: u16,
    pub wsl_host_ip: Ipv4Addr,
    pub wsl_if_idx: u32,
    pub wsl_sub_if_idx: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WslReplyRewriteMeta {
    pub orig_dst_ip: Ipv4Addr,
    pub orig_dst_port: u16,
    pub orig_wsl_port: u16,
    pub wsl_host_ip: Ipv4Addr,
    pub wsl_if_idx: u32,
    pub wsl_sub_if_idx: u32,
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

    /// Inserts a new NAT flow unless `key` is already occupied by a flow targeting a different
    /// original destination port that is still active or within its closing grace window.
    pub fn try_insert_flow(&self, key: NatKey, entry: NatFlowEntry) -> bool {
        match self.flows.entry(key) {
            Entry::Vacant(v) => {
                v.insert(entry);
                true
            }
            Entry::Occupied(mut o) => {
                let existing = o.get();
                let port_conflict = existing.orig_dst_port != entry.orig_dst_port
                    && (existing.is_closing()
                        || existing.is_relay_attached()
                        || existing.created_at.elapsed() < Duration::from_secs(5));
                if port_conflict {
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

    /// Zero-clone lookup returning only the fields needed for packet NAT rewriting.
    pub fn get_rewrite_meta(&self, key: &NatKey) -> Option<NatRewriteMeta> {
        let extract = |v: &NatFlowEntry| NatRewriteMeta {
            orig_dst_port: v.orig_dst_port,
            if_idx: v.if_idx,
            sub_if_idx: v.sub_if_idx,
            is_closing: v.is_closing(),
            is_forward_disabled: v.is_forward_disabled(),
        };
        if let Some(v) = self.flows.get(key) {
            return Some(extract(&v));
        }
        if !key.client_ip.is_unspecified() {
            let fallback = NatKey {
                client_ip: Ipv4Addr::UNSPECIFIED,
                client_port: key.client_port,
                orig_dst_ip: key.orig_dst_ip,
            };
            if let Some(v) = self.flows.get(&fallback) {
                return Some(extract(&v));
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

    /// Disables forward (and stale reverse) NAT rewriting on a `closing` entry whose
    /// `orig_dst_port == dst_port` while keeping the `NatKey` reserved until the original
    /// closing grace window completes.
    pub fn disable_closing_forward_for_dst_port(&self, key: &NatKey, dst_port: u16) -> bool {
        let mut disabled = false;
        if let Some(entry) = self.flows.get(key) {
            if entry.orig_dst_port == dst_port && entry.lifecycle.disable_forward_if_closing() {
                disabled = true;
            }
        }
        if !key.client_ip.is_unspecified() {
            let fallback = NatKey {
                client_ip: Ipv4Addr::UNSPECIFIED,
                client_port: key.client_port,
                orig_dst_ip: key.orig_dst_ip,
            };
            if let Some(entry) = self.flows.get(&fallback) {
                if entry.orig_dst_port == dst_port && entry.lifecycle.disable_forward_if_closing()
                {
                    disabled = true;
                }
            }
        }
        disabled
    }

    pub fn finish_close_and_remove_if_flow_id(
        &self,
        key: &NatKey,
        flow_id: u64,
        expected_gen: u64,
    ) -> bool {
        let mut closed = self
            .flows
            .remove_if(key, |_, v| {
                v.flow_id == flow_id && v.lifecycle.finish_close_if_gen(expected_gen)
            })
            .is_some();
        if !closed && !key.client_ip.is_unspecified() {
            let fallback = NatKey {
                client_ip: Ipv4Addr::UNSPECIFIED,
                client_port: key.client_port,
                orig_dst_ip: key.orig_dst_ip,
            };
            closed = self
                .flows
                .remove_if(&fallback, |_, v| {
                    v.flow_id == flow_id && v.lifecycle.finish_close_if_gen(expected_gen)
                })
                .is_some();
        }
        closed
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

    pub fn active_connection_counts_by_pid(&self) -> std::collections::HashMap<u32, usize> {
        let mut counts = std::collections::HashMap::new();
        for entry in self.flows.iter() {
            let flow = entry.value();
            if flow.pid > 4 && !flow.is_closing() {
                *counts.entry(flow.pid).or_insert(0) += 1;
            }
        }
        counts
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub fn prune_expired(&self, max_age: Duration) {
        let now = Instant::now();
        self.flows
            .retain(|_, v| v.is_relay_attached() || now.duration_since(v.created_at) < max_age);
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
    pub lifecycle: Arc<FlowLifecycleState>,
    pub forward_key: WslForwardNatKey,
}

impl WslNatFlowEntry {
    pub fn is_relay_attached(&self) -> bool {
        self.lifecycle.is_relay_attached()
    }

    pub fn is_closing(&self) -> bool {
        self.lifecycle.is_closing()
    }

    pub fn is_forward_disabled(&self) -> bool {
        self.lifecycle.is_forward_disabled()
    }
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
            if !existing.is_closing()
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
            lifecycle: Arc::new(FlowLifecycleState::new()),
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

    pub fn has_forward(&self, key: &WslForwardNatKey) -> bool {
        self.forward.contains_key(key)
    }

    pub fn forward_matches_tuple(
        &self,
        key: &WslForwardNatKey,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        require_dns: bool,
    ) -> bool {
        self.forward.get(key).is_some_and(|entry| {
            entry.orig_dst_ip == dst_ip
                && entry.orig_dst_port == dst_port
                && (!require_dns || entry.direct_dns_port.is_some())
        })
    }

    pub fn get_forward_rewrite_meta(
        &self,
        key: &WslForwardNatKey,
    ) -> Option<WslForwardRewriteMeta> {
        self.forward.get(key).map(|v| WslForwardRewriteMeta {
            translated_src_port: v.translated_src_port,
            wsl_host_ip: v.wsl_host_ip,
            wsl_if_idx: v.wsl_if_idx,
            wsl_sub_if_idx: v.wsl_sub_if_idx,
        })
    }

    pub fn get_by_relay(&self, key: &WslRelayNatKey) -> Option<WslNatFlowEntry> {
        self.reverse.get(key).map(|v| v.clone())
    }

    pub fn get_reply_rewrite_meta(&self, key: &WslRelayNatKey) -> Option<WslReplyRewriteMeta> {
        self.reverse.get(key).map(|v| WslReplyRewriteMeta {
            orig_dst_ip: v.orig_dst_ip,
            orig_dst_port: v.orig_dst_port,
            orig_wsl_port: v.orig_wsl_port,
            wsl_host_ip: v.wsl_host_ip,
            wsl_if_idx: v.wsl_if_idx,
            wsl_sub_if_idx: v.wsl_sub_if_idx,
        })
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

    pub fn remove_if_closing(&self, key: &WslForwardNatKey) -> bool {
        if let Some((_, old)) = self.forward.remove_if(key, |_, v| v.is_closing()) {
            self.reverse.remove_if(
                &WslRelayNatKey {
                    wsl_ip: old.wsl_ip,
                    translated_src_port: old.translated_src_port,
                },
                |_, v| v.flow_id == old.flow_id,
            );
            return true;
        }
        false
    }

    pub fn finish_close_and_remove_if_flow_id(
        &self,
        flow: &WslNatFlowEntry,
        expected_gen: u64,
    ) -> bool {
        let removed_forward = self
            .forward
            .remove_if(&flow.forward_key, |_, v| {
                v.flow_id == flow.flow_id && v.lifecycle.finish_close_if_gen(expected_gen)
            })
            .is_some();
        let closed = removed_forward || flow.lifecycle.finish_close_if_gen(expected_gen);
        if closed {
            self.reverse.remove_if(
                &WslRelayNatKey {
                    wsl_ip: flow.wsl_ip,
                    translated_src_port: flow.translated_src_port,
                },
                |_, v| v.flow_id == flow.flow_id,
            );
        }
        closed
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
            v.is_relay_attached() || now.duration_since(v.created_at) < max_age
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
    rewrite_wsl_forward_ipv4_tcp_to_relay_inner(packet, relay_port, wsl_nat, true)
}

/// Hot-path variant skipping pure-Rust checksum calculation so the caller can invoke
/// `WinDivertHelperCalcChecksums` once (handles NIC TX offload cleanly).
pub fn rewrite_wsl_forward_ipv4_tcp_to_relay_without_checksum(
    packet: &mut [u8],
    relay_port: u16,
    wsl_nat: &WslNatTable,
) -> WslForwardRewriteOutcome {
    rewrite_wsl_forward_ipv4_tcp_to_relay_inner(packet, relay_port, wsl_nat, false)
}

fn rewrite_wsl_forward_ipv4_tcp_to_relay_inner(
    packet: &mut [u8],
    relay_port: u16,
    wsl_nat: &WslNatTable,
    recalc_checksums: bool,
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
    let Some(entry) = wsl_nat.get_forward_rewrite_meta(&key) else {
        return WslForwardRewriteOutcome::Untouched;
    };
    packet[ihl..ihl + 2].copy_from_slice(&entry.translated_src_port.to_be_bytes());
    packet[16..20].copy_from_slice(&entry.wsl_host_ip.octets());
    packet[ihl + 2..ihl + 4].copy_from_slice(&relay_port.to_be_bytes());
    if recalc_checksums {
        recalc_ipv4_checksums_in_place(packet);
    }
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
    rewrite_wsl_relay_reply_ipv4_tcp_inner(packet, relay_port, wsl_nat, true)
}

/// Hot-path variant skipping pure-Rust checksum calculation so the caller can invoke
/// `WinDivertHelperCalcChecksums` once.
pub fn rewrite_wsl_relay_reply_ipv4_tcp_without_checksum(
    packet: &mut [u8],
    relay_port: u16,
    wsl_nat: &WslNatTable,
) -> WslReplyRewriteOutcome {
    rewrite_wsl_relay_reply_ipv4_tcp_inner(packet, relay_port, wsl_nat, false)
}

fn rewrite_wsl_relay_reply_ipv4_tcp_inner(
    packet: &mut [u8],
    relay_port: u16,
    wsl_nat: &WslNatTable,
    recalc_checksums: bool,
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
    let Some(entry) = wsl_nat.get_reply_rewrite_meta(&key) else {
        return WslReplyRewriteOutcome::Untouched;
    };
    if src_ip != entry.wsl_host_ip {
        return WslReplyRewriteOutcome::Untouched;
    }
    packet[12..16].copy_from_slice(&entry.orig_dst_ip.octets());
    packet[ihl..ihl + 2].copy_from_slice(&entry.orig_dst_port.to_be_bytes());
    packet[ihl + 2..ihl + 4].copy_from_slice(&entry.orig_wsl_port.to_be_bytes());
    if recalc_checksums {
        recalc_ipv4_checksums_in_place(packet);
    }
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
    rewrite_ipv4_tcp_packet_inner(packet, outbound, relay_port, nat, true)
}

/// Hot-path variant skipping pure-Rust checksum calculation so the caller can invoke
/// `WinDivertHelperCalcChecksums` once.
pub fn rewrite_ipv4_tcp_packet_without_checksum(
    packet: &mut [u8],
    outbound: bool,
    relay_port: u16,
    nat: &NatTable,
) -> PacketRewriteOutcome {
    rewrite_ipv4_tcp_packet_inner(packet, outbound, relay_port, nat, false)
}

fn rewrite_ipv4_tcp_packet_inner(
    packet: &mut [u8],
    outbound: bool,
    relay_port: u16,
    nat: &NatTable,
    recalc_checksums: bool,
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
        if let Some(entry) = nat.get_rewrite_meta(&key) {
            if entry.is_forward_disabled {
                return PacketRewriteOutcome::Untouched;
            }
            // Swap IPv4 src <-> dst and restore original server port
            packet[12..16].copy_from_slice(&dst_ip.octets());
            packet[16..20].copy_from_slice(&src_ip.octets());
            packet[ihl..ihl + 2].copy_from_slice(&entry.orig_dst_port.to_be_bytes());
            if recalc_checksums {
                recalc_ipv4_checksums_in_place(packet);
            }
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
    if let Some(entry) = nat.get_rewrite_meta(&key) {
        let tcp_flags = packet[ihl + 13];
        let is_syn = (tcp_flags & 0x02) != 0 && (tcp_flags & 0x10) == 0;
        if entry.orig_dst_port != dst_port
            || entry.is_forward_disabled
            || (is_syn && entry.is_closing)
        {
            return PacketRewriteOutcome::Untouched;
        }
        packet[12..16].copy_from_slice(&dst_ip.octets());
        packet[16..20].copy_from_slice(&src_ip.octets());
        packet[ihl + 2..ihl + 4].copy_from_slice(&relay_port.to_be_bytes());
        if recalc_checksums {
            recalc_ipv4_checksums_in_place(packet);
        }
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
                is_conditional_direct_fake_ip: false,
                pending_conditional_sniff: false,
                matched_scope_domain: None,
                preset_id: None,
                process_creation_time: 0,
                created_at: Instant::now(),
                lifecycle: Arc::new(FlowLifecycleState::new()),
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

        let attached_flag = Arc::new(FlowLifecycleState::new_attached());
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
                is_conditional_direct_fake_ip: false,
                pending_conditional_sniff: false,
                matched_scope_domain: None,
                preset_id: None,
                process_creation_time: 0,
                created_at: old_created_at,
                lifecycle: Arc::clone(&attached_flag),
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
                is_conditional_direct_fake_ip: false,
                pending_conditional_sniff: false,
                matched_scope_domain: None,
                preset_id: None,
                process_creation_time: 0,
                created_at: old_created_at,
                lifecycle: Arc::new(FlowLifecycleState::new()),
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

        attached_flag.set_relay_attached(false);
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
                lifecycle: Arc::new(FlowLifecycleState::new()),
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

        let attached_flag = Arc::new(FlowLifecycleState::new_attached());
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
        attached.lifecycle = Arc::clone(&attached_flag);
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

        attached_flag.set_relay_attached(false);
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
                is_conditional_direct_fake_ip: false,
                pending_conditional_sniff: false,
                matched_scope_domain: None,
                preset_id: None,
                process_creation_time: 0,
                created_at: Instant::now(),
                lifecycle: Arc::new(FlowLifecycleState::new()),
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
                is_conditional_direct_fake_ip: false,
                pending_conditional_sniff: false,
                matched_scope_domain: None,
            preset_id: None,
            process_creation_time: 0,
            created_at: Instant::now(),
            lifecycle: Arc::new(FlowLifecycleState::new()),
        }
    }

    #[test]
    fn try_insert_flow_preserves_closing_different_dst_port_until_removed() {
        let nat = NatTable::new();
        let client_ip = Ipv4Addr::new(192, 168, 1, 50);
        let orig_dst_ip = Ipv4Addr::new(1, 2, 3, 4);
        let client_port = 54321;
        let relay_port = 19081;
        let key = NatKey {
            client_ip,
            client_port,
            orig_dst_ip,
        };

        let active = make_test_nat_entry(1, 443);
        let gen1 = active.lifecycle.try_attach().unwrap();
        assert!(nat.try_insert_flow(key, active.clone()));

        // Active flow on :443 must NOT be overwritten by a colliding SYN to :8443.
        let conflict = make_test_nat_entry(2, 8443);
        assert!(!nat.try_insert_flow(key, conflict));
        assert_eq!(nat.get(&key).map(|e| (e.flow_id, e.orig_dst_port)), Some((1, 443)));

        // Reconnecting SYN to the SAME :443 is permitted.
        let same_port = make_test_nat_entry(3, 443);
        let gen3 = same_port.lifecycle.try_attach().unwrap();
        assert!(nat.try_insert_flow(key, same_port.clone()));
        assert_eq!(nat.get(&key).map(|e| e.flow_id), Some(3));
        let _ = gen1;

        // While closing=true during the 3s grace window, a different dst_port (:8443) MUST NOT
        // overwrite the slot, so delayed FIN packets from the old relay keep src_port == 443.
        assert!(same_port.lifecycle.mark_closing_if_gen(gen3));
        let conflict_during_closing = make_test_nat_entry(4, 8443);
        assert!(!nat.try_insert_flow(key, conflict_during_closing));
        assert_eq!(nat.get(&key).map(|e| (e.flow_id, e.orig_dst_port)), Some((3, 443)));

        let mut relay_fin = make_ipv4_tcp_syn(
            client_ip.octets(),
            orig_dst_ip.octets(),
            relay_port,
            client_port,
        );
        relay_fin[33] = 0x11; // FIN | ACK
        assert!(matches!(
            rewrite_ipv4_tcp_packet(&mut relay_fin, true, relay_port, &nat),
            PacketRewriteOutcome::ReflectedToClient { .. }
        ));
        assert_eq!(u16::from_be_bytes([relay_fin[20], relay_fin[21]]), 443);

        // Once the closing entry actually finishes closing and is removed, :8443 is allowed.
        assert!(nat.finish_close_and_remove_if_flow_id(&key, 3, gen3));
        let replacement = make_test_nat_entry(5, 8443);
        assert!(nat.try_insert_flow(key, replacement));
        assert_eq!(nat.get(&key).map(|e| (e.flow_id, e.orig_dst_port)), Some((5, 8443)));
    }

    #[test]
    fn disable_closing_forward_stops_ack_hijack_while_preserving_reverse_port_exclusivity() {
        let nat = NatTable::new();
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

        // Active (non-closing) flow must never be forward-disabled or evicted.
        let active = make_test_nat_entry(10, orig_dst_port);
        let gen = active.lifecycle.try_attach().unwrap();
        nat.insert(key, active.clone());
        assert!(!nat.disable_closing_forward_for_dst_port(&key, orig_dst_port));
        assert!(!active.is_forward_disabled());
        assert!(nat.get(&key).is_some());

        // Closing flow for :443 must ignore a SYN targeting :8443.
        assert!(active.lifecycle.mark_closing_if_gen(gen));
        assert!(!nat.disable_closing_forward_for_dst_port(&key, 8443));
        assert!(!active.is_forward_disabled());
        assert!(nat.get(&key).is_some());

        // Closing flow for :443 disables forward rewriting when a SYN targets :443, while
        // retaining the NatKey reservation until the closing grace window expires.
        assert!(nat.disable_closing_forward_for_dst_port(&key, orig_dst_port));
        let reserved = nat.get(&key).expect("NatKey reservation must stay intact");
        assert!(reserved.is_closing());
        assert!(reserved.is_forward_disabled());

        // Subsequent direct-reconnect client ACK is untouched rather than hijacked to relay.
        let mut direct_ack = make_ipv4_tcp_syn(
            client_ip.octets(),
            orig_dst_ip.octets(),
            client_port,
            orig_dst_port,
        );
        direct_ack[33] = 0x10; // ACK
        assert_eq!(
            rewrite_ipv4_tcp_packet(&mut direct_ack, true, relay_port, &nat),
            PacketRewriteOutcome::Untouched
        );

        // Colliding proxied flow on :8443 MUST still be rejected during the closing window.
        let colliding_8443 = make_test_nat_entry(11, 8443);
        assert!(!nat.try_insert_flow(key, colliding_8443.clone()));
        assert_eq!(
            nat.get(&key).map(|e| (e.flow_id, e.orig_dst_port)),
            Some((10, 443))
        );

        // Delayed FIN from old relay (src_port == relay_port) stays Untouched (dropped by
        // handle_ipv4_tcp_packet) and is never rewritten with src_port == 8443.
        let mut old_relay_fin = make_ipv4_tcp_syn(
            client_ip.octets(),
            orig_dst_ip.octets(),
            relay_port,
            client_port,
        );
        old_relay_fin[33] = 0x11; // FIN | ACK
        assert_eq!(
            rewrite_ipv4_tcp_packet(&mut old_relay_fin, true, relay_port, &nat),
            PacketRewriteOutcome::Untouched
        );
        assert_ne!(u16::from_be_bytes([old_relay_fin[20], old_relay_fin[21]]), 8443);

        // Once the original closing grace window finishes and removes flow 10, :8443 succeeds.
        assert!(nat.finish_close_and_remove_if_flow_id(&key, 10, gen));
        assert!(nat.try_insert_flow(key, colliding_8443));
        assert_eq!(
            nat.get(&key).map(|e| (e.flow_id, e.orig_dst_port)),
            Some((11, 8443))
        );

        // Separate check: a proxied reconnect on the SAME :443 can still replace a disabled slot.
        let key2 = NatKey {
            client_ip,
            client_port: 54322,
            orig_dst_ip,
        };
        let flow2 = make_test_nat_entry(20, 443);
        let gen2 = flow2.lifecycle.try_attach().unwrap();
        nat.insert(key2, flow2.clone());
        assert!(flow2.lifecycle.mark_closing_if_gen(gen2));
        assert!(nat.disable_closing_forward_for_dst_port(&key2, 443));
        let same_port_new = make_test_nat_entry(21, 443);
        assert!(nat.try_insert_flow(key2, same_port_new));
        assert_eq!(nat.get(&key2).map(|e| e.flow_id), Some(21));
    }

    #[test]
    fn flow_lifecycle_state_atomic_generation_fences_stale_closing_and_finish() {
        let state = FlowLifecycleState::new();
        assert!(!state.is_relay_attached());
        assert!(!state.is_closing());
        assert!(!state.is_forward_disabled());
        assert_eq!(state.generation(), 0);

        let g1 = state.try_attach().unwrap();
        assert_eq!(g1, 1);
        assert!(state.is_relay_attached());
        assert!(!state.is_closing());
        assert!(!state.is_forward_disabled());
        assert!(!state.disable_forward_if_closing());

        let g2 = state.try_attach().unwrap();
        assert_eq!(g2, 2);
        assert!(state.is_relay_attached());
        assert!(!state.is_closing());
        assert!(!state.is_forward_disabled());

        // Stale generation g1 cannot mark closing or finish close.
        assert!(!state.mark_closing_if_gen(g1));
        assert!(!state.is_closing());
        assert!(state.is_relay_attached());
        assert!(!state.finish_close_if_gen(g1));
        assert!(!state.is_closing());
        assert!(state.is_relay_attached());

        // Current generation g2 marks closing, can forward-disable while preserving gen/attach,
        // permanently rejects further try_attach calls, and transitions cleanly through detached.
        assert!(state.mark_closing_if_gen(g2));
        assert!(state.is_closing());
        assert!(state.is_relay_attached());
        assert!(state.try_attach().is_none());
        assert!(state.disable_forward_if_closing());
        assert!(state.is_forward_disabled());
        assert!(state.try_attach().is_none());
        assert_eq!(state.generation(), g2);
        assert!(state.is_relay_attached());
        assert!(state.finish_close_if_gen(g2));
        assert!(!state.is_relay_attached());
        assert!(state.is_closing());
        assert!(state.is_forward_disabled());
        assert!(state.try_attach().is_none());
        assert!(!state.finish_close_if_gen(g2));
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
        entry.lifecycle.set_closing(true);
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

        first.lifecycle.set_closing(true);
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

    #[test]
    fn zero_clone_rewrite_meta_and_without_checksum_helpers_match_semantics() {
        let nat = NatTable::new();
        assert!(nat.is_empty());
        let client_ip = Ipv4Addr::new(192, 168, 1, 20);
        let orig_dst_ip = Ipv4Addr::new(1, 1, 1, 1);
        let key = NatKey {
            client_ip,
            client_port: 50000,
            orig_dst_ip,
        };
        assert_eq!(nat.get_rewrite_meta(&key), None);

        // Fallback to UNSPECIFIED client_ip works
        let fallback_key = NatKey {
            client_ip: Ipv4Addr::UNSPECIFIED,
            client_port: 50000,
            orig_dst_ip,
        };
        nat.insert(fallback_key, make_test_nat_entry(7, 443));
        assert!(!nat.is_empty());
        let meta = nat.get_rewrite_meta(&key).expect("fallback meta expected");
        assert_eq!(meta.orig_dst_port, 443);
        assert!(!meta.is_closing);
        assert!(!meta.is_forward_disabled);

        // Without-checksum rewrite mutates IP/port identically while leaving checksum untouched
        let mut pkt_no_csum = make_ipv4_tcp_syn(client_ip.octets(), orig_dst_ip.octets(), 50000, 443);
        let orig_ip_csum = [pkt_no_csum[10], pkt_no_csum[11]];
        let orig_tcp_csum = [pkt_no_csum[36], pkt_no_csum[37]];
        assert_eq!(
            rewrite_ipv4_tcp_packet_without_checksum(&mut pkt_no_csum, true, 19081, &nat),
            PacketRewriteOutcome::ReflectedToRelay
        );
        assert_eq!(&pkt_no_csum[12..16], &orig_dst_ip.octets());
        assert_eq!(&pkt_no_csum[16..20], &client_ip.octets());
        assert_eq!(u16::from_be_bytes([pkt_no_csum[22], pkt_no_csum[23]]), 19081);
        assert_eq!([pkt_no_csum[10], pkt_no_csum[11]], orig_ip_csum);
        assert_eq!([pkt_no_csum[36], pkt_no_csum[37]], orig_tcp_csum);

        // Closing + forward_disabled semantics match
        nat.disable_closing_forward_for_dst_port(&key, 443); // not closing yet
        assert!(!nat.get_rewrite_meta(&key).unwrap().is_forward_disabled);
        let e = nat.get(&fallback_key).unwrap();
        e.lifecycle.set_closing(true);
        assert!(nat.get_rewrite_meta(&key).unwrap().is_closing);
        assert!(nat.disable_closing_forward_for_dst_port(&key, 443));
        assert!(nat.get_rewrite_meta(&key).unwrap().is_forward_disabled);

        // WSL helpers
        let wsl_table = WslNatTable::new();
        let wsl_key = WslForwardNatKey {
            wsl_ip: Ipv4Addr::new(172, 20, 10, 2),
            wsl_port: 51111,
            orig_dst_ip: Ipv4Addr::new(8, 8, 8, 8),
            orig_dst_port: 53,
        };
        assert!(!wsl_table.has_forward(&wsl_key));
        let (wsl_entry, _) = wsl_table
            .allocate_or_reuse_syn(
                wsl_key,
                Some(1053),
                Ipv4Addr::new(172, 20, 10, 1),
                9,
                0,
                false,
                42,
            )
            .unwrap();
        assert!(wsl_table.has_forward(&wsl_key));
        assert!(wsl_table.forward_matches_tuple(&wsl_key, wsl_key.orig_dst_ip, 53, true));
        assert!(!wsl_table.forward_matches_tuple(&wsl_key, wsl_key.orig_dst_ip, 443, true));
        let mut wsl_pkt =
            make_ipv4_tcp_syn(wsl_key.wsl_ip.octets(), wsl_key.orig_dst_ip.octets(), 51111, 53);
        let wsl_orig_ip_csum = [wsl_pkt[10], wsl_pkt[11]];
        assert_eq!(
            rewrite_wsl_forward_ipv4_tcp_to_relay_without_checksum(&mut wsl_pkt, 19081, &wsl_table),
            WslForwardRewriteOutcome::Matched {
                wsl_if_idx: 9,
                wsl_sub_if_idx: 0,
            }
        );
        assert_eq!(
            u16::from_be_bytes([wsl_pkt[20], wsl_pkt[21]]),
            wsl_entry.translated_src_port
        );
        assert_eq!(u16::from_be_bytes([wsl_pkt[22], wsl_pkt[23]]), 19081);
        assert_eq!([wsl_pkt[10], wsl_pkt[11]], wsl_orig_ip_csum);

        let mut wsl_reply = make_ipv4_tcp_syn(
            Ipv4Addr::new(172, 20, 10, 1).octets(),
            wsl_key.wsl_ip.octets(),
            19081,
            wsl_entry.translated_src_port,
        );
        assert_eq!(
            rewrite_wsl_relay_reply_ipv4_tcp_without_checksum(&mut wsl_reply, 19081, &wsl_table),
            WslReplyRewriteOutcome::ReflectedToWsl {
                if_idx: 9,
                sub_if_idx: 0,
            }
        );
        assert_eq!(&wsl_reply[12..16], &wsl_key.orig_dst_ip.octets());
        assert_eq!(u16::from_be_bytes([wsl_reply[20], wsl_reply[21]]), 53);
        assert_eq!(u16::from_be_bytes([wsl_reply[22], wsl_reply[23]]), 51111);
    }
}
