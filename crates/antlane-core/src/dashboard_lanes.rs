//! Supplement the administrator's dashboard with observed loopback TCP clients
//! of Mihomo's Mixed and enabled custom listeners.
//! Operates in Antlane's machine-wide administrator scope (consistent with `GetStatus`),
//! without per-session filtering. PIDs, socket endpoints, and full paths used for
//! matching stay inside the service.
use crate::mihomo::LoopbackIpFamily;
use crate::process_tree::ProcessTreeTracker;
use crate::traffic_stats::LocalFlow;
use antlane_common::{EngineStatus, LiveAppLane, LiveLaneOutboundKind as Kind};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use windows_sys::Win32::{
    Foundation::ERROR_INSUFFICIENT_BUFFER,
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCP_STATE_ESTAB,
        TCP_TABLE_OWNER_PID_CONNECTIONS,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
};

type Pair = (SocketAddr, SocketAddr, u32);

fn tcp_rows(family: u16, ports: &HashSet<u16>) -> Vec<Pair> {
    let mut buf = vec![0u32; 4096];
    for _ in 0..3 {
        let mut size = (buf.len() * 4) as u32;
        // SAFETY: DWORD aligned buffer with exactly size writable bytes.
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                family.into(),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        if rc == ERROR_INSUFFICIENT_BUFFER && size <= 32 * 1024 * 1024 {
            buf.resize((size as usize).div_ceil(4) + 256, 0);
            continue;
        }
        if rc != 0 {
            return vec![];
        }
        let mut pairs = Vec::new();
        let mut collect = |a: IpAddr, b: IpAddr, ap: u32, bp: u32, state: u32, pid: u32| {
            let (ap, bp) = (u16::from_be(ap as u16), u16::from_be(bp as u16));
            // Keep both halves for verifying the listener PID, never external sockets.
            if state == MIB_TCP_STATE_ESTAB as u32
                && pid != 0
                && a.is_loopback()
                && b.is_loopback()
                && (ports.contains(&ap) || ports.contains(&bp))
            {
                pairs.push((SocketAddr::new(a, ap), SocketAddr::new(b, bp), pid));
            }
        };
        let rows = &buf[1..];
        let count = buf[0] as usize;
        if family == AF_INET {
            for chunk in rows
                .chunks_exact(size_of::<MIB_TCPROW_OWNER_PID>() / 4)
                .take(count)
            {
                // SAFETY: each chunk is one complete integer-only Windows row.
                let r = unsafe {
                    chunk
                        .as_ptr()
                        .cast::<MIB_TCPROW_OWNER_PID>()
                        .read_unaligned()
                };
                collect(
                    Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()).into(),
                    Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes()).into(),
                    r.dwLocalPort,
                    r.dwRemotePort,
                    r.dwState,
                    r.dwOwningPid,
                );
            }
        } else {
            for chunk in rows
                .chunks_exact(size_of::<MIB_TCP6ROW_OWNER_PID>() / 4)
                .take(count)
            {
                // SAFETY: as above, using the IPv6 row layout.
                let r = unsafe {
                    chunk
                        .as_ptr()
                        .cast::<MIB_TCP6ROW_OWNER_PID>()
                        .read_unaligned()
                };
                collect(
                    Ipv6Addr::from(r.ucLocalAddr).to_canonical(),
                    Ipv6Addr::from(r.ucRemoteAddr).to_canonical(),
                    r.dwLocalPort,
                    r.dwRemotePort,
                    r.dwState,
                    r.dwOwningPid,
                );
            }
        }
        return pairs;
    }
    vec![]
}

#[derive(Default)]
pub(crate) struct Observations {
    apps: BTreeMap<String, LiveAppLane>,
}

impl Observations {
    fn record(&mut self, name: &str, kind: Kind, outbound: Option<&str>) {
        let key = name.to_lowercase();
        let lane = self.apps.entry(key.clone()).or_insert_with(|| LiveAppLane {
            id: format!("observed:{key}"),
            rule_key: "__observed__".into(),
            rule_name: String::new(),
            app_name: name.to_owned(),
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
            outbound_kind: Some(Kind::Unknown),
        });
        lane.active_connections += 1;
        match kind {
            Kind::Direct => *lane.direct_connections.get_or_insert(0) += 1,
            Kind::Proxy => {
                // Only advertise a single node when all proxy connections agree.
                let count = lane.proxied_connections.get_or_insert(0);
                if *count == 0 {
                    lane.outbound = outbound.map(str::to_owned);
                } else if lane.outbound.as_deref() != outbound {
                    lane.outbound = None;
                }
                *count += 1;
            }
            Kind::Block => *lane.blocked_connections.get_or_insert(0) += 1,
            Kind::Unknown => return,
        }
        // The primary line has one color; the split counts retain every outcome.
        if lane.outbound_kind == Some(Kind::Unknown) || kind == Kind::Proxy {
            lane.outbound_kind = Some(kind);
        }
    }

    pub(crate) fn append_to(self, status: &mut EngineStatus) {
        // Mixed and custom listener connections are already counted by live_counts.
        let mut extra_apps = self.apps.len();
        let mut represented = HashSet::new();
        for lane in &status.live_apps {
            let name = Path::new(&lane.exe_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&lane.app_name)
                .to_lowercase();
            if self.apps.contains_key(&name) && represented.insert(name) {
                extra_apps -= 1;
            }
        }
        if let Some(total) = &mut status.active_apps {
            *total += extra_apps;
        }
        // Keep unruled observations separate from actual rule hits. Otherwise
        // a rule override could change the displayed outcome of unrelated sockets.
        status.live_apps.extend(self.apps.into_values());
        status
            .live_apps
            .sort_by_key(|lane| std::cmp::Reverse(lane.active_connections));
    }
}

pub(crate) fn sample(
    core: Option<u32>,
    mixed: Option<u16>,
    mut ports: HashSet<u16>,
    flows: Vec<LocalFlow>,
    processes: &ProcessTreeTracker,
) -> Observations {
    let Some(core) = core.filter(|pid| *pid > 4) else {
        return Observations::default();
    };
    ports.extend(mixed);
    ports.remove(&0);
    if ports.is_empty() {
        return Observations::default();
    }
    let mut rows = tcp_rows(AF_INET, &ports);
    rows.extend(tcp_rows(AF_INET6, &ports));
    collect(core, mixed, &ports, &flows, &rows, |pid| {
        let name = processes
            .get_cached_exe_name(pid)
            .or_else(|| crate::process_tree::query_live_process_exe_name(pid))?;
        let file = Path::new(&name).file_name()?.to_str()?;
        (!file.eq_ignore_ascii_case("antlane.exe")).then(|| file.to_owned())
    })
}

fn collect(
    core: u32,
    mixed: Option<u16>,
    ports: &HashSet<u16>,
    flows: &[LocalFlow],
    rows: &[Pair],
    mut resolve: impl FnMut(u32) -> Option<String>,
) -> Observations {
    let mut routes = HashMap::new();
    for flow in flows {
        if let Some(port) = flow.listener.or(mixed) {
            let route = (flow.kind, flow.outbound.as_deref());
            routes
                .entry((flow.family, flow.source, port))
                .and_modify(|previous| {
                    if *previous != route {
                        *previous = (Kind::Unknown, None);
                    }
                })
                .or_insert(route);
        }
    }
    let accepted: HashSet<_> = rows
        .iter()
        .filter(|(a, b, pid)| {
            *pid == core
                && ports.contains(&a.port())
                && a.ip().is_loopback()
                && b.ip().is_loopback()
        })
        .map(|(a, b, _)| (*b, *a))
        .collect();

    let mut seen_key_endpoints: HashMap<(LoopbackIpFamily, u16, u16), (SocketAddr, SocketAddr)> =
        HashMap::new();
    let mut ambiguous_keys: HashSet<(LoopbackIpFamily, u16, u16)> = HashSet::new();
    for &(client, listener) in &accepted {
        let Some(family) = LoopbackIpFamily::from_canonical_ip(client.ip()) else {
            continue;
        };
        if LoopbackIpFamily::from_canonical_ip(listener.ip()) != Some(family) {
            continue;
        }
        let key = (family, client.port(), listener.port());
        match seen_key_endpoints.entry(key) {
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert((client, listener));
            }
            std::collections::hash_map::Entry::Occupied(o) => {
                if *o.get() != (client, listener) {
                    ambiguous_keys.insert(key);
                }
            }
        }
    }

    let mut result = Observations::default();
    let mut names = HashMap::new();
    for &(a, b, pid) in rows {
        if pid <= 4 || pid == core || pid == std::process::id() {
            continue;
        }
        if !accepted.contains(&(a, b)) {
            continue;
        }
        let Some(family) = LoopbackIpFamily::from_canonical_ip(a.ip()) else {
            continue;
        };
        if LoopbackIpFamily::from_canonical_ip(b.ip()) != Some(family) {
            continue;
        }
        let key = (family, a.port(), b.port());
        let (kind, outbound) = if ambiguous_keys.contains(&key) {
            (Kind::Unknown, None)
        } else {
            routes.get(&key).copied().unwrap_or((Kind::Unknown, None))
        };
        let Some(name) = names.entry(pid).or_insert_with(|| resolve(pid)).as_deref() else {
            continue;
        };
        result.record(name, kind, outbound);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use antlane_common::UserEngineStatus;

    fn local(port: u16) -> SocketAddr {
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)
    }

    #[test]
    fn keeps_mixed_and_custom_outcomes_separate_and_does_not_guess() {
        let mut rows = Vec::new();
        for port in [7890, 18001] {
            rows.push((local(50001), local(port), 33));
            rows.push((local(port), local(50001), 90));
        }
        let observe = |flows: &[LocalFlow]| {
            collect(
                90,
                Some(7890),
                &HashSet::from([7890, 18001]),
                flows,
                &rows,
                |_| Some("Example.exe".into()),
            )
        };
        let mut flows = vec![
            LocalFlow {
                family: LoopbackIpFamily::V4,
                source: 50001,
                listener: None,
                kind: Kind::Direct,
                outbound: None,
            },
            LocalFlow {
                family: LoopbackIpFamily::V4,
                source: 50001,
                listener: Some(18001),
                kind: Kind::Proxy,
                outbound: Some("Node A".into()),
            },
        ];
        let mut status = EngineStatus::from_user_status(UserEngineStatus::default());
        status.active_connections = Some(2);
        status.active_apps = Some(0);
        observe(&flows).append_to(&mut status);
        assert_eq!(status.active_connections, Some(2));
        assert_eq!(status.active_apps, Some(1));
        let lane = &status.live_apps[0];
        assert_eq!(lane.proxied_connections, Some(1));
        assert_eq!(lane.outbound.as_deref(), Some("Node A"));
        assert_eq!(lane.direct_connections, Some(1));
        flows.push(LocalFlow {
            family: LoopbackIpFamily::V4,
            source: 50001,
            listener: Some(18001),
            kind: Kind::Direct,
            outbound: None,
        });
        let conflict = observe(&flows);
        let lane = &conflict.apps["example.exe"];
        assert_eq!(lane.active_connections, 2);
        assert_eq!(lane.proxied_connections, Some(0));
        assert_eq!(lane.outbound, None);
        assert_eq!(lane.direct_connections, Some(1));
        assert_eq!(
            observe(&[]).apps["example.exe"].outbound_kind,
            Some(Kind::Unknown)
        );
    }

    #[test]
    fn unrelated_sockets_never_resolve_processes_or_change_dashboard_counts() {
        let remote = |n, p| SocketAddr::new(Ipv4Addr::new(192, 0, 2, n).into(), p);
        let rows = [
            (remote(1, 3000), remote(2, 443), 33),
            (remote(1, 3001), remote(2, 443), 33),
            (remote(1, 3002), remote(2, 443), 90),
            (local(3100), local(7890), 33),
            (local(7890), local(3100), 91),
        ];
        let result = collect(90, Some(7890), &HashSet::from([7890]), &[], &rows, |_| {
            panic!("unexpected process lookup")
        });
        assert!(result.apps.is_empty());
        let mut status = EngineStatus::from_user_status(UserEngineStatus::default());
        status.active_connections = Some(0);
        status.active_apps = Some(0);
        result.append_to(&mut status);
        assert_eq!(status.active_apps, Some(0));
        assert_eq!(status.active_connections, Some(0));
        assert!(status.live_apps.is_empty());
    }

    #[test]
    fn sorts_by_activity_without_double_counting_or_guessing_a_single_proxy() {
        let mut result = Observations::default();
        result.record("Another.exe", Kind::Direct, None);
        result.record("Client.exe", Kind::Proxy, Some("Node A"));
        result.record("Client.exe", Kind::Proxy, Some("Node B"));
        result.record("Client.exe", Kind::Proxy, Some("Node A"));
        let mut status = EngineStatus::from_user_status(UserEngineStatus::default());
        status.active_connections = Some(5);
        status.active_apps = Some(1);
        status.live_apps.push(
            serde_json::from_value(serde_json::json!({
                "id":"sample","rule_key":"test","rule_name":"Example","app_name":"CLIENT.EXE",
                "active_connections":1,"proxied_connections":1
            }))
            .unwrap(),
        );
        result.append_to(&mut status);
        assert_eq!(status.active_apps, Some(2));
        assert_eq!(status.active_connections, Some(5));
        assert_eq!(status.live_apps[0].app_name, "Client.exe");
        assert_eq!(status.live_apps[0].proxied_connections, Some(3));
        assert_eq!(status.live_apps[0].outbound, None);
        assert!(status.live_apps[0].exe_path.is_empty());
        assert_eq!(status.live_apps[1].id, "sample");
    }

    #[test]
    fn separates_ipv4_and_ipv6_clients_sharing_source_port() {
        let local6 = |port: u16| SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port);
        let rows = [
            (local(50001), local(7890), 33),
            (local(7890), local(50001), 90),
            (local6(50001), local6(7890), 44),
            (local6(7890), local6(50001), 90),
        ];
        let flows = [LocalFlow {
            family: LoopbackIpFamily::V4,
            source: 50001,
            listener: Some(7890),
            kind: Kind::Proxy,
            outbound: Some("Node A".into()),
        }];
        let result = collect(90, Some(7890), &HashSet::from([7890]), &flows, &rows, |pid| {
            match pid {
                33 => Some("a.exe".into()),
                44 => Some("b.exe".into()),
                _ => None,
            }
        });
        let a = &result.apps["a.exe"];
        assert_eq!(a.outbound_kind, Some(Kind::Proxy));
        assert_eq!(a.outbound.as_deref(), Some("Node A"));
        assert_eq!(a.proxied_connections, Some(1));
        let b = &result.apps["b.exe"];
        assert_eq!(b.outbound_kind, Some(Kind::Unknown));
        assert_eq!(b.outbound, None);
        assert_eq!(b.proxied_connections, Some(0));
    }

    #[test]
    fn degrades_ambiguous_same_family_loopback_endpoints_to_unknown() {
        let local_alt = |port: u16| SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), port);
        let local6 = |port: u16| SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port);
        let rows = [
            (local(50001), local(7890), 33),
            (local(7890), local(50001), 90),
            (local_alt(50001), local(7890), 44),
            (local(7890), local_alt(50001), 90),
            (local6(50001), local6(7890), 55),
            (local6(7890), local6(50001), 90),
        ];
        let flows = [
            LocalFlow {
                family: LoopbackIpFamily::V4,
                source: 50001,
                listener: Some(7890),
                kind: Kind::Proxy,
                outbound: Some("Node A".into()),
            },
            LocalFlow {
                family: LoopbackIpFamily::V6,
                source: 50001,
                listener: Some(7890),
                kind: Kind::Direct,
                outbound: None,
            },
        ];
        let result = collect(90, Some(7890), &HashSet::from([7890]), &flows, &rows, |pid| {
            match pid {
                33 => Some("a.exe".into()),
                44 => Some("b.exe".into()),
                55 => Some("c.exe".into()),
                _ => None,
            }
        });
        for name in ["a.exe", "b.exe"] {
            let lane = &result.apps[name];
            assert_eq!(lane.outbound_kind, Some(Kind::Unknown));
            assert_eq!(lane.outbound, None);
            assert_eq!(lane.proxied_connections, Some(0));
        }
        assert_eq!(result.apps["c.exe"].outbound_kind, Some(Kind::Direct));
    }

    #[test]
    fn decodes_real_local_tcp_rows() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).unwrap();
        let (_peer, _) = listener.accept().unwrap();
        let local = client.local_addr().unwrap();
        let pairs = tcp_rows(AF_INET, &HashSet::from([addr.port()]));
        assert!(pairs.contains(&(local, addr, std::process::id())));
        assert!(pairs.contains(&(addr, local, std::process::id())));
    }
}
