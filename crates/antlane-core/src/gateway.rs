use std::net::Ipv4Addr;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetIpForwardTable, MIB_IPFORWARDROW, MIB_IPFORWARDTABLE,
};

/// Filters raw IPv4 forwarding-table tuples `(dwForwardDest, dwForwardMask, dwForwardNextHop)`
/// (in Windows `MIB_IPFORWARDROW` network-byte-order `u32` representation), returning deduplicated,
/// sorted default gateway IPv4 addresses while ignoring unspecified (`0.0.0.0`) and loopback
/// (`127.0.0.0/8`) next-hops.
fn extract_default_ipv4_gateways_from_raw(entries: &[(u32, u32, u32)]) -> Vec<Ipv4Addr> {
    let mut gateways = Vec::new();
    for &(dest, mask, next_hop) in entries {
        if dest != 0 || mask != 0 {
            continue;
        }
        let gw = Ipv4Addr::from(next_hop.to_ne_bytes());
        if gw.is_unspecified() || gw.is_loopback() {
            continue;
        }
        gateways.push(gw);
    }
    gateways.sort_unstable();
    gateways.dedup();
    gateways
}

/// Detects all active Windows IPv4 default gateways (`0.0.0.0/0` routes) via `GetIpForwardTable`.
///
/// Returns a sorted, deduplicated list of non-unspecified, non-loopback IPv4 gateway addresses.
/// Never panics on Win32 errors (returns an empty `Vec` instead).
pub fn detect_default_ipv4_gateways() -> Vec<Ipv4Addr> {
    let mut size: u32 = 0;
    unsafe {
        let first_res = GetIpForwardTable(std::ptr::null_mut(), &mut size, 0);
        if first_res != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return Vec::new();
        }

        // Allocate a u32-aligned buffer with headroom to accommodate concurrent route updates.
        let padded_bytes = (size as usize).saturating_add(1024);
        let word_count = padded_bytes.div_ceil(std::mem::size_of::<u32>());
        let mut buf = vec![0u32; word_count];
        let mut buf_size = match u32::try_from(buf.len() * std::mem::size_of::<u32>()) {
            Ok(v) => v,
            Err(_) => return Vec::new(),
        };

        let second_res = GetIpForwardTable(
            buf.as_mut_ptr() as *mut MIB_IPFORWARDTABLE,
            &mut buf_size,
            0,
        );
        if second_res != NO_ERROR {
            return Vec::new();
        }

        let buf_bytes = buf.len() * std::mem::size_of::<u32>();
        if buf_bytes < std::mem::size_of::<MIB_IPFORWARDTABLE>() {
            return Vec::new();
        }

        let table = &*(buf.as_ptr() as *const MIB_IPFORWARDTABLE);
        let count = table.dwNumEntries as usize;
        let max_rows =
            (buf_bytes - std::mem::size_of::<u32>()) / std::mem::size_of::<MIB_IPFORWARDROW>();
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows));

        let raw_entries: Vec<(u32, u32, u32)> = rows
            .iter()
            .map(|row| (row.dwForwardDest, row.dwForwardMask, row.dwForwardNextHop))
            .collect();
        extract_default_ipv4_gateways_from_raw(&raw_entries)
    }
}

/// Formats detected IPv4 gateways as strings for status reporting and diagnostics.
pub fn format_ipv4_gateways(gateways: &[Ipv4Addr]) -> Vec<String> {
    gateways.iter().map(ToString::to_string).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip_to_win32_u32(ip: Ipv4Addr) -> u32 {
        u32::from_ne_bytes(ip.octets())
    }

    #[test]
    fn filters_non_default_unspecified_and_loopback_routes_and_sorts_dedups() {
        let entries = vec![
            // Non-default route (dest != 0)
            (
                ip_to_win32_u32(Ipv4Addr::new(192, 168, 1, 0)),
                ip_to_win32_u32(Ipv4Addr::new(255, 255, 255, 0)),
                ip_to_win32_u32(Ipv4Addr::new(192, 168, 1, 1)),
            ),
            // Non-default mask (mask != 0)
            (
                0,
                ip_to_win32_u32(Ipv4Addr::new(128, 0, 0, 0)),
                ip_to_win32_u32(Ipv4Addr::new(10, 0, 0, 1)),
            ),
            // Default route with unspecified next hop (on-link) -> ignored
            (0, 0, ip_to_win32_u32(Ipv4Addr::UNSPECIFIED)),
            // Default route with loopback next hop -> ignored
            (0, 0, ip_to_win32_u32(Ipv4Addr::LOCALHOST)),
            (0, 0, ip_to_win32_u32(Ipv4Addr::new(127, 0, 1, 1))),
            // Valid default gateways (unsorted, with duplicates)
            (0, 0, ip_to_win32_u32(Ipv4Addr::new(192, 168, 8, 1))),
            (0, 0, ip_to_win32_u32(Ipv4Addr::new(10, 0, 0, 1))),
            (0, 0, ip_to_win32_u32(Ipv4Addr::new(192, 168, 8, 1))),
            (0, 0, ip_to_win32_u32(Ipv4Addr::new(172, 16, 0, 1))),
        ];

        let detected = extract_default_ipv4_gateways_from_raw(&entries);
        assert_eq!(
            detected,
            vec![
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(172, 16, 0, 1),
                Ipv4Addr::new(192, 168, 8, 1),
            ]
        );
        assert_eq!(
            format_ipv4_gateways(&detected),
            vec!["10.0.0.1", "172.16.0.1", "192.168.8.1"]
        );
    }

    #[test]
    fn empty_entries_and_formatting() {
        assert!(extract_default_ipv4_gateways_from_raw(&[]).is_empty());
        assert!(format_ipv4_gateways(&[]).is_empty());
    }

    #[test]
    fn live_detect_default_ipv4_gateways_is_sorted_unique_and_valid() {
        let gateways = detect_default_ipv4_gateways();
        for gw in &gateways {
            assert!(!gw.is_unspecified());
            assert!(!gw.is_loopback());
        }
        let mut sorted = gateways.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(gateways, sorted);
    }
}
