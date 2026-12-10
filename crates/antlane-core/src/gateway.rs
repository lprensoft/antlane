use std::net::Ipv4Addr;
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_DATA, ERROR_NOT_ENOUGH_MEMORY, ERROR_NO_DATA, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetIpForwardTable, MIB_IPFORWARDROW, MIB_IPFORWARDTABLE,
};

const MAX_ROUTE_TABLE_RETRIES: usize = 5;
const ROUTE_TABLE_HEADROOM_BYTES: usize = 1024;
const MAX_ROUTE_TABLE_BYTES: usize = 64 * 1024 * 1024;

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

fn query_ip_forward_table_with_retry<F>(mut fetch: F) -> Result<Vec<Ipv4Addr>, u32>
where
    F: FnMut(*mut MIB_IPFORWARDTABLE, &mut u32) -> u32,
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

    for _attempt in 0..MAX_ROUTE_TABLE_RETRIES {
        let alloc_bytes = (size as usize).saturating_add(ROUTE_TABLE_HEADROOM_BYTES);
        if alloc_bytes > MAX_ROUTE_TABLE_BYTES {
            return Err(ERROR_NOT_ENOUGH_MEMORY);
        }
        let word_count = alloc_bytes.div_ceil(std::mem::size_of::<u32>());
        let mut buf = vec![0u32; word_count];
        let buf_bytes = buf.len() * std::mem::size_of::<u32>();
        let mut buf_size = u32::try_from(buf_bytes).map_err(|_| ERROR_NOT_ENOUGH_MEMORY)?;

        let res = fetch(buf.as_mut_ptr() as *mut MIB_IPFORWARDTABLE, &mut buf_size);
        match res {
            NO_ERROR => {
                if buf_bytes < std::mem::size_of::<u32>() {
                    return Err(ERROR_INVALID_DATA);
                }
                let count = buf[0] as usize;
                if count == 0 {
                    return Ok(Vec::new());
                }
                let max_rows = (buf_bytes - std::mem::size_of::<u32>())
                    / std::mem::size_of::<MIB_IPFORWARDROW>();
                if count > max_rows {
                    return Err(ERROR_INVALID_DATA);
                }
                let rows = unsafe {
                    let table = &*(buf.as_ptr() as *const MIB_IPFORWARDTABLE);
                    std::slice::from_raw_parts(table.table.as_ptr(), count)
                };
                let raw_entries: Vec<(u32, u32, u32)> = rows
                    .iter()
                    .map(|row| (row.dwForwardDest, row.dwForwardMask, row.dwForwardNextHop))
                    .collect();
                return Ok(extract_default_ipv4_gateways_from_raw(&raw_entries));
            }
            ERROR_NO_DATA => return Ok(Vec::new()),
            ERROR_INSUFFICIENT_BUFFER => {
                if buf_size == 0 {
                    return Err(ERROR_INSUFFICIENT_BUFFER);
                }
                size = buf_size.max(size.saturating_add(ROUTE_TABLE_HEADROOM_BYTES as u32));
            }
            other => return Err(other),
        }
    }

    Err(ERROR_INSUFFICIENT_BUFFER)
}

/// Detects all active Windows IPv4 default gateways (`0.0.0.0/0` routes) via `GetIpForwardTable`.
///
/// Distinguishes a confirmed-empty routing table (`Ok(Vec::new())`, including `ERROR_NO_DATA` or
/// zero default routes) from Win32 API query failures (`Err(win32_error)`), retrying boundedly on
/// `ERROR_INSUFFICIENT_BUFFER`.
pub fn try_detect_default_ipv4_gateways() -> Result<Vec<Ipv4Addr>, u32> {
    query_ip_forward_table_with_retry(|table_ptr, size_ptr| unsafe {
        GetIpForwardTable(table_ptr, size_ptr, 0)
    })
}

/// Best-effort wrapper around [`try_detect_default_ipv4_gateways`] that never fails.
/// Callers enforcing default-gateway exclusion MUST use [`try_detect_default_ipv4_gateways`]
/// so transient route-table read errors never revoke gateway protection.
pub fn detect_default_ipv4_gateways() -> Vec<Ipv4Addr> {
    try_detect_default_ipv4_gateways().unwrap_or_default()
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
        let gateways = try_detect_default_ipv4_gateways()
            .expect("live GetIpForwardTable query should succeed");
        for gw in &gateways {
            assert!(!gw.is_unspecified());
            assert!(!gw.is_loopback());
        }
        let mut sorted = gateways.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(gateways, sorted);
    }

    fn write_mock_forward_table(
        ptr: *mut MIB_IPFORWARDTABLE,
        buf_size: u32,
        entries: &[(Ipv4Addr, Ipv4Addr, Ipv4Addr)],
    ) -> u32 {
        let required = std::mem::size_of::<u32>()
            + entries.len() * std::mem::size_of::<MIB_IPFORWARDROW>();
        if ptr.is_null() || (buf_size as usize) < required {
            return ERROR_INSUFFICIENT_BUFFER;
        }
        unsafe {
            let table = &mut *ptr;
            table.dwNumEntries = entries.len() as u32;
            let rows = std::slice::from_raw_parts_mut(table.table.as_mut_ptr(), entries.len());
            for (slot, &(dest, mask, next_hop)) in rows.iter_mut().zip(entries.iter()) {
                *slot = std::mem::zeroed();
                slot.dwForwardDest = ip_to_win32_u32(dest);
                slot.dwForwardMask = ip_to_win32_u32(mask);
                slot.dwForwardNextHop = ip_to_win32_u32(next_hop);
            }
        }
        NO_ERROR
    }

    #[test]
    fn query_ip_forward_table_retries_insufficient_buffer_and_distinguishes_empty_vs_error() {
        let rows = vec![
            (
                Ipv4Addr::UNSPECIFIED,
                Ipv4Addr::UNSPECIFIED,
                Ipv4Addr::new(192, 168, 10, 1),
            ),
            (
                Ipv4Addr::new(192, 168, 10, 0),
                Ipv4Addr::new(255, 255, 255, 0),
                Ipv4Addr::new(192, 168, 10, 1),
            ),
        ];
        // 1. Grows buffer on transient ERROR_INSUFFICIENT_BUFFER and succeeds on retry
        let mut calls = 0usize;
        let gws = query_ip_forward_table_with_retry(|ptr, size_ptr| {
            calls += 1;
            if calls == 1 {
                *size_ptr = 64;
                return ERROR_INSUFFICIENT_BUFFER;
            }
            if calls == 2 {
                // Simulate concurrent route table growth exceeding initial headroom
                *size_ptr = 4096;
                return ERROR_INSUFFICIENT_BUFFER;
            }
            write_mock_forward_table(ptr, *size_ptr, &rows)
        })
        .expect("bounded retry should succeed when table stops growing");
        assert_eq!(calls, 3);
        assert_eq!(gws, vec![Ipv4Addr::new(192, 168, 10, 1)]);

        // 2. ERROR_NO_DATA is confirmed empty (Ok([])), NOT a query error
        let empty = query_ip_forward_table_with_retry(|_, _| ERROR_NO_DATA)
            .expect("ERROR_NO_DATA must be treated as confirmed empty");
        assert!(empty.is_empty());

        // 3. NO_ERROR with dwNumEntries == 0 is confirmed empty
        let mut zero_calls = 0usize;
        let zero = query_ip_forward_table_with_retry(|ptr, size_ptr| {
            zero_calls += 1;
            if zero_calls == 1 {
                *size_ptr = std::mem::size_of::<u32>() as u32;
                return ERROR_INSUFFICIENT_BUFFER;
            }
            write_mock_forward_table(ptr, *size_ptr, &[])
        })
        .expect("zero-row table must succeed");
        assert!(zero.is_empty());

        // 4. Exhausting retry budget returns Err(ERROR_INSUFFICIENT_BUFFER)
        let exhausted = query_ip_forward_table_with_retry(|_, size_ptr| {
            *size_ptr = size_ptr.saturating_add(2048);
            ERROR_INSUFFICIENT_BUFFER
        });
        assert_eq!(exhausted, Err(ERROR_INSUFFICIENT_BUFFER));

        // 5. Non-retryable Win32 error propagates as Err(code)
        let failed = query_ip_forward_table_with_retry(|_, _| 5);
        assert_eq!(failed, Err(5));

        // 6. Truncated dwNumEntries > max_rows is rejected as Err(ERROR_INVALID_DATA)
        let mut trunc_calls = 0usize;
        let truncated = query_ip_forward_table_with_retry(|ptr, size_ptr| {
            trunc_calls += 1;
            if trunc_calls == 1 {
                *size_ptr = 64;
                return ERROR_INSUFFICIENT_BUFFER;
            }
            unsafe {
                (*ptr).dwNumEntries = 100_000;
            }
            NO_ERROR
        });
        assert_eq!(truncated, Err(ERROR_INVALID_DATA));
    }
}
