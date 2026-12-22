use crate::gateway::{format_ipv4_gateways, try_detect_default_ipv4_gateways};
use crate::wifi_watcher::{probe_wlan_state, WifiWatcher, WlanNotificationEvent};
use antlane_common::{
    ActiveNetworkAdapter, ConnectedNetworkProfile, NetworkCategoryProbeState,
    NetworkContextSnapshot, NetworkProfileCategory,
};
use anyhow::{anyhow, bail, Context, Result};
use std::collections::BTreeSet;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;
use std::thread::{self, JoinHandle};
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, HANDLE, NO_ERROR, WAIT_OBJECT_0,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, GetAdaptersAddresses, NotifyIpInterfaceChange, NotifyRouteChange2,
    NotifyUnicastIpAddressChange, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX,
    IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_UNICAST_ADDRESS_LH, MIB_IPFORWARD_ROW2,
    MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegNotifyChangeKeyValue, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_NOTIFY,
    REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME,
};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects, INFINITE};

const MAX_ADAPTER_RETRIES: usize = 5;
const ADAPTER_HEADROOM_BYTES: usize = 16 * 1024;
const MAX_ADAPTER_BUFFER_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 128;

const IF_TYPE_PPP: u32 = 23;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_TYPE_PROP_VIRTUAL: u32 = 53;
const IF_TYPE_TUNNEL: u32 = 131;

const VPN_KEYWORDS: &[&str] = &[
    "wireguard",
    "tailscale",
    "wintun",
    "tap",
    "vpn",
    "cisco",
    "anyconnect",
    "openvpn",
    "zerotier",
    "clash",
    "mihomo",
];

const NETWORK_LIST_PROFILES_KEY: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkChangeEvent {
    Wlan,
    IpInterface,
    Route,
    UnicastAddress,
    NetworkCategory,
}

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const CLSID_NETWORK_LIST_MANAGER: Guid = Guid {
    data1: 0xDCB0_0C01,
    data2: 0x570F,
    data3: 0x4A9B,
    data4: [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B],
};

const IID_INETWORK_LIST_MANAGER: Guid = Guid {
    data1: 0xDCB0_0000,
    data2: 0x570F,
    data3: 0x4A9B,
    data4: [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B],
};

const COINIT_MULTITHREADED: u32 = 0x0;
const CLSCTX_INPROC_SERVER: u32 = 0x1;
const CLSCTX_INPROC_HANDLER: u32 = 0x2;
const CLSCTX_LOCAL_SERVER: u32 = 0x4;
const NLM_ENUM_NETWORK_CONNECTED: i32 = 1;
const S_OK: i32 = 0;
const S_FALSE: i32 = 1;
const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
    fn CoUninitialize();
    fn CoCreateInstance(
        rclsid: *const Guid,
        p_unk_outer: *mut c_void,
        dw_cls_context: u32,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> i32;
}

#[link(name = "oleaut32")]
extern "system" {
    fn SysFreeString(bstr_string: *mut u16);
    fn SysStringLen(bstr_string: *const u16) -> u32;
}

struct ComInitGuard {
    should_uninit: bool,
}

impl ComInitGuard {
    fn init() -> Result<Self> {
        let hr = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_MULTITHREADED) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self {
                should_uninit: false,
            })
        } else {
            Err(anyhow!("CoInitializeEx failed: HRESULT 0x{:08X}", hr as u32))
        }
    }
}

impl Drop for ComInitGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe { CoUninitialize() };
        }
    }
}

struct ComPtr(*mut c_void);

impl Drop for ComPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let vtbl = *(self.0 as *const *const usize);
                let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(*vtbl.add(2));
                release(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

struct OwnedBstr(*mut u16);

impl OwnedBstr {
    fn to_string_lossy(&self) -> String {
        if self.0.is_null() {
            return String::new();
        }
        let len = unsafe { SysStringLen(self.0) } as usize;
        if len == 0 {
            return String::new();
        }
        let slice = unsafe { std::slice::from_raw_parts(self.0, len) };
        String::from_utf16_lossy(slice)
    }
}

impl Drop for OwnedBstr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { SysFreeString(self.0) };
            self.0 = ptr::null_mut();
        }
    }
}

/// Maps Windows `NLM_NETWORK_CATEGORY` integer values to [`NetworkProfileCategory`].
pub fn map_nlm_network_category(raw: i32) -> Option<NetworkProfileCategory> {
    match raw {
        0 => Some(NetworkProfileCategory::Public),
        1 => Some(NetworkProfileCategory::Private),
        2 => Some(NetworkProfileCategory::Domain),
        _ => None,
    }
}

/// Normalizes an IPv4 address + prefix into a canonical masked network CIDR string.
/// Returns `None` for unspecified, loopback, link-local (`169.254.0.0/16`), multicast,
/// broadcast, or out-of-range prefix lengths (`0` or `> 32`).
pub fn normalize_usable_ipv4_cidr(ip: Ipv4Addr, prefix_len: u8) -> Option<String> {
    if !(1..=32).contains(&prefix_len)
        || ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
    {
        return None;
    }
    let mask = (!0u32).checked_shl(32 - u32::from(prefix_len)).unwrap_or(0);
    let network = Ipv4Addr::from(u32::from(ip) & mask);
    Some(format!("{network}/{prefix_len}"))
}

/// Normalizes an IPv6 address + prefix into a canonical masked network CIDR string.
/// Returns `None` for unspecified, loopback, link-local (`fe80::/10`), multicast,
/// or out-of-range prefix lengths (`0` or `> 128`).
pub fn normalize_usable_ipv6_cidr(ip: Ipv6Addr, prefix_len: u8) -> Option<String> {
    if !(1..=128).contains(&prefix_len)
        || ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (ip.segments()[0] & 0xffc0) == 0xfe80
    {
        return None;
    }
    let mask = (!0u128).checked_shl(128 - u32::from(prefix_len)).unwrap_or(0);
    let network = Ipv6Addr::from(u128::from(ip) & mask);
    Some(format!("{network}/{prefix_len}"))
}

/// Normalizes a raw `IpAddr` + prefix length into a usable CIDR string.
pub fn normalize_usable_cidr(ip: IpAddr, prefix_len: u8) -> Option<String> {
    match ip {
        IpAddr::V4(v4) => normalize_usable_ipv4_cidr(v4, prefix_len),
        IpAddr::V6(v6) => normalize_usable_ipv6_cidr(v6, prefix_len),
    }
}

/// Returns `true` when an adapter looks like a VPN, tunnel, or virtual proxy interface.
pub fn is_vpn_like_adapter(if_type: u32, friendly_name: &str, description: &str) -> bool {
    if matches!(if_type, IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL | IF_TYPE_PPP) {
        return true;
    }
    let friendly_lower = friendly_name.to_lowercase();
    let desc_lower = description.to_lowercase();
    VPN_KEYWORDS
        .iter()
        .any(|kw| friendly_lower.contains(kw) || desc_lower.contains(kw))
}

/// Returns `true` if an adapter should be included in the active adapter snapshot.
pub fn should_include_adapter(oper_status: i32, if_type: u32) -> bool {
    oper_status == IfOperStatusUp && if_type != IF_TYPE_SOFTWARE_LOOPBACK
}

/// Normalizes a DNS suffix by trimming whitespace and surrounding dots and lowercasing.
pub fn normalize_dns_suffix(raw: &str) -> Option<String> {
    let cleaned = raw.trim().trim_matches('.').trim().to_ascii_lowercase();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Builds a [`NetworkCategoryProbeState`] from probed `(name, raw_category)` tuples.
pub fn build_network_category_state(
    raw_profiles: Vec<(String, i32)>,
) -> NetworkCategoryProbeState {
    if raw_profiles.is_empty() {
        return NetworkCategoryProbeState::NoConnectedNetwork;
    }
    let mut category_set = BTreeSet::new();
    let mut profiles = Vec::with_capacity(raw_profiles.len());
    for (name, raw_cat) in raw_profiles {
        let Some(category) = map_nlm_network_category(raw_cat) else {
            return NetworkCategoryProbeState::Unavailable {
                reason: format!("unknown_nlm_network_category: {raw_cat}"),
            };
        };
        category_set.insert(category);
        profiles.push(ConnectedNetworkProfile {
            name: name.trim().to_string(),
            category,
        });
    }
    if profiles.is_empty() {
        NetworkCategoryProbeState::NoConnectedNetwork
    } else {
        NetworkCategoryProbeState::Resolved {
            categories: category_set.into_iter().collect(),
            profiles,
        }
    }
}

/// Probes the full Windows network context (WLAN, default IPv4 gateways, active adapters,
/// and Windows Network Profile categories via `INetworkListManager`).
pub fn probe_network_context() -> NetworkContextSnapshot {
    let wlan_outcome = probe_wlan_state();

    let (gateways_v4, gateways_error) = match try_detect_default_ipv4_gateways() {
        Ok(gws) => (format_ipv4_gateways(&gws), None),
        Err(code) => (
            Vec::new(),
            Some(format!("gateway_probe_failed: Win32 error {code}")),
        ),
    };

    let (adapters, adapters_error) = match enumerate_active_adapters() {
        Ok(list) => (list, None),
        Err(code) => (
            Vec::new(),
            Some(format!("adapter_probe_failed: Win32 error {code}")),
        ),
    };

    let category_state = probe_network_categories();

    NetworkContextSnapshot {
        wlan_supported: wlan_outcome.wlan_supported,
        wlan_state: wlan_outcome.state,
        gateways_v4,
        gateways_error,
        adapters,
        adapters_error,
        category_state,
    }
}

fn enumerate_active_adapters() -> std::result::Result<Vec<ActiveNetworkAdapter>, u32> {
    let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
    let mut size: u32 = 0;
    let first = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC as u32,
            flags,
            ptr::null(),
            ptr::null_mut(),
            &mut size,
        )
    };
    if first == ERROR_NO_DATA {
        return Ok(Vec::new());
    }
    if first != ERROR_BUFFER_OVERFLOW || size == 0 {
        return Err(first);
    }

    for _ in 0..MAX_ADAPTER_RETRIES {
        let alloc = (size as usize).saturating_add(ADAPTER_HEADROOM_BYTES);
        if alloc > MAX_ADAPTER_BUFFER_BYTES {
            return Err(ERROR_BUFFER_OVERFLOW);
        }
        let mut buf = vec![0u64; alloc.div_ceil(8)];
        let mut buf_size = (buf.len() * 8) as u32;
        let res = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_size,
            )
        };
        match res {
            NO_ERROR => {
                let mut adapters = Vec::new();
                let mut current = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
                let mut guard = 0usize;
                while !current.is_null() && guard < 4096 {
                    guard += 1;
                    let adapter = unsafe { &*current };
                    if should_include_adapter(adapter.OperStatus, adapter.IfType) {
                        let friendly_name = unsafe { pwstr_to_string(adapter.FriendlyName) };
                        let description = unsafe { pwstr_to_string(adapter.Description) };
                        let dns_suffix =
                            normalize_dns_suffix(&unsafe { pwstr_to_string(adapter.DnsSuffix) });
                        let is_vpn_like =
                            is_vpn_like_adapter(adapter.IfType, &friendly_name, &description);

                        let mut v4_set = BTreeSet::new();
                        let mut v6_set = BTreeSet::new();
                        let mut unicast = adapter.FirstUnicastAddress;
                        let mut u_guard = 0usize;
                        while !unicast.is_null() && u_guard < 256 {
                            u_guard += 1;
                            let item = unsafe { &*unicast };
                            if let Some((ip, prefix)) = unsafe { unicast_ip_and_prefix(item) } {
                                match ip {
                                    IpAddr::V4(v4) => {
                                        if let Some(cidr) = normalize_usable_ipv4_cidr(v4, prefix) {
                                            v4_set.insert(cidr);
                                        }
                                    }
                                    IpAddr::V6(v6) => {
                                        if let Some(cidr) = normalize_usable_ipv6_cidr(v6, prefix) {
                                            v6_set.insert(cidr);
                                        }
                                    }
                                }
                            }
                            unicast = item.Next;
                        }

                        adapters.push(ActiveNetworkAdapter {
                            friendly_name,
                            description,
                            if_type: adapter.IfType,
                            is_vpn_like,
                            ipv4_cidrs: v4_set.into_iter().collect(),
                            ipv6_cidrs: v6_set.into_iter().collect(),
                            dns_suffix,
                        });
                    }
                    current = adapter.Next;
                }
                adapters.sort_by(|a, b| {
                    a.friendly_name
                        .cmp(&b.friendly_name)
                        .then_with(|| a.description.cmp(&b.description))
                });
                return Ok(adapters);
            }
            ERROR_NO_DATA => return Ok(Vec::new()),
            ERROR_BUFFER_OVERFLOW => {
                if buf_size == 0 {
                    return Err(ERROR_BUFFER_OVERFLOW);
                }
                size = buf_size.max(size.saturating_add(ADAPTER_HEADROOM_BYTES as u32));
            }
            other => return Err(other),
        }
    }

    Err(ERROR_BUFFER_OVERFLOW)
}

unsafe fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 && len < 512 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

unsafe fn unicast_ip_and_prefix(item: &IP_ADAPTER_UNICAST_ADDRESS_LH) -> Option<(IpAddr, u8)> {
    let sockaddr = item.Address.lpSockaddr;
    if sockaddr.is_null() {
        return None;
    }
    let family = (*sockaddr).sa_family;
    if family == AF_INET as u16 {
        if item.Address.iSockaddrLength < std::mem::size_of::<SOCKADDR_IN>() as i32 {
            return None;
        }
        let addr = &*(sockaddr as *const SOCKADDR_IN);
        let octets = addr.sin_addr.S_un.S_addr.to_ne_bytes();
        Some((IpAddr::V4(Ipv4Addr::from(octets)), item.OnLinkPrefixLength))
    } else if family == AF_INET6 as u16 {
        if item.Address.iSockaddrLength < std::mem::size_of::<SOCKADDR_IN6>() as i32 {
            return None;
        }
        let addr = &*(sockaddr as *const SOCKADDR_IN6);
        let octets = addr.sin6_addr.u.Byte;
        Some((IpAddr::V6(Ipv6Addr::from(octets)), item.OnLinkPrefixLength))
    } else {
        None
    }
}

/// Probes connected Windows Network Profile categories via COM `INetworkListManager`.
pub fn probe_network_categories() -> NetworkCategoryProbeState {
    match query_connected_network_profiles_com() {
        Ok(raw_profiles) => build_network_category_state(raw_profiles),
        Err(err) => NetworkCategoryProbeState::Unavailable {
            reason: format!("nlm_probe_failed: {err}"),
        },
    }
}

fn query_connected_network_profiles_com() -> Result<Vec<(String, i32)>> {
    let _com = ComInitGuard::init()?;

    let mut mgr_raw: *mut c_void = ptr::null_mut();
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_NETWORK_LIST_MANAGER,
            ptr::null_mut(),
            CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER | CLSCTX_LOCAL_SERVER,
            &IID_INETWORK_LIST_MANAGER,
            &mut mgr_raw,
        )
    };
    if hr < 0 || mgr_raw.is_null() {
        bail!(
            "CoCreateInstance(NetworkListManager) failed: HRESULT 0x{:08X}",
            hr as u32
        );
    }
    let mgr = ComPtr(mgr_raw);

    // INetworkListManager inherits IDispatch (0..=6); GetNetworks is slot 7.
    let mut enum_raw: *mut c_void = ptr::null_mut();
    let hr = unsafe {
        let vtbl = *(mgr.0 as *const *const usize);
        let get_networks: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> i32 =
            std::mem::transmute(*vtbl.add(7));
        get_networks(mgr.0, NLM_ENUM_NETWORK_CONNECTED, &mut enum_raw)
    };
    if hr < 0 || enum_raw.is_null() {
        bail!(
            "INetworkListManager::GetNetworks failed: HRESULT 0x{:08X}",
            hr as u32
        );
    }
    let enum_networks = ComPtr(enum_raw);

    let mut out = Vec::new();
    for _ in 0..256 {
        let mut net_raw: *mut c_void = ptr::null_mut();
        let mut fetched: u32 = 0;
        // IEnumNetworks inherits IDispatch (0..=6), get__NewEnum (7), Next (8).
        let hr = unsafe {
            let vtbl = *(enum_networks.0 as *const *const usize);
            let next: unsafe extern "system" fn(
                *mut c_void,
                u32,
                *mut *mut c_void,
                *mut u32,
            ) -> i32 = std::mem::transmute(*vtbl.add(8));
            next(enum_networks.0, 1, &mut net_raw, &mut fetched)
        };
        if hr < 0 {
            bail!("IEnumNetworks::Next failed: HRESULT 0x{:08X}", hr as u32);
        }
        if hr == S_FALSE || fetched == 0 || net_raw.is_null() {
            if !net_raw.is_null() {
                drop(ComPtr(net_raw));
            }
            break;
        }
        let network = ComPtr(net_raw);

        // INetwork inherits IDispatch (0..=6); GetName is slot 7.
        let mut name_bstr_raw: *mut u16 = ptr::null_mut();
        let name_hr = unsafe {
            let vtbl = *(network.0 as *const *const usize);
            let get_name: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32 =
                std::mem::transmute(*vtbl.add(7));
            get_name(network.0, &mut name_bstr_raw)
        };
        let name_bstr = OwnedBstr(name_bstr_raw);
        let name = if name_hr >= 0 {
            name_bstr.to_string_lossy()
        } else {
            String::new()
        };

        // INetwork::GetCategory is slot 18.
        let mut category_raw: i32 = -1;
        let cat_hr = unsafe {
            let vtbl = *(network.0 as *const *const usize);
            let get_category: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
                std::mem::transmute(*vtbl.add(18));
            get_category(network.0, &mut category_raw)
        };
        if cat_hr < 0 {
            bail!(
                "INetwork::GetCategory failed: HRESULT 0x{:08X}",
                cat_hr as u32
            );
        }
        out.push((name, category_raw));
    }

    Ok(out)
}

struct MibCallbackContext {
    tx: mpsc::Sender<NetworkChangeEvent>,
    event: NetworkChangeEvent,
}

struct MibRegistration {
    handle: HANDLE,
    ctx_ptr: *mut MibCallbackContext,
}

// `MibCallbackContext` only stores a `Send + Sync` sender and a `Copy` enum.
// `handle` is cancelled via `CancelMibChangeNotify2` before `ctx_ptr` is freed.
unsafe impl Send for MibRegistration {}
unsafe impl Sync for MibRegistration {}

impl MibRegistration {
    fn cancel_and_drop(&mut self) {
        if !self.handle.is_null() {
            let handle = self.handle;
            self.handle = ptr::null_mut();
            let err = unsafe { CancelMibChangeNotify2(handle) };
            if err != NO_ERROR {
                error!(
                    "CancelMibChangeNotify2 failed (win32 error {}); retaining callback context to avoid UAF",
                    err
                );
                // Intentionally leak ctx_ptr so Windows cannot invoke a dangling pointer.
                self.ctx_ptr = ptr::null_mut();
                return;
            }
        }
        if !self.ctx_ptr.is_null() {
            unsafe {
                drop(Box::from_raw(self.ctx_ptr));
            }
            self.ctx_ptr = ptr::null_mut();
        }
    }
}

unsafe extern "system" fn ip_interface_change_callback(
    caller_context: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _notification_type: MIB_NOTIFICATION_TYPE,
) {
    dispatch_mib_event(caller_context);
}

unsafe extern "system" fn route_change_callback(
    caller_context: *const c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    _notification_type: MIB_NOTIFICATION_TYPE,
) {
    dispatch_mib_event(caller_context);
}

unsafe extern "system" fn unicast_address_change_callback(
    caller_context: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _notification_type: MIB_NOTIFICATION_TYPE,
) {
    dispatch_mib_event(caller_context);
}

unsafe fn dispatch_mib_event(caller_context: *const c_void) {
    if caller_context.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let ctx = &*(caller_context as *const MibCallbackContext);
        let _ = ctx.tx.try_send(ctx.event);
    }));
}

struct HandleGuard(HANDLE);

unsafe impl Send for HandleGuard {}
unsafe impl Sync for HandleGuard {}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
            self.0 = ptr::null_mut();
        }
    }
}

struct RegistryWatcher {
    stop_event: HandleGuard,
    thread: Option<JoinHandle<()>>,
}

impl RegistryWatcher {
    fn start(tx: mpsc::Sender<NetworkChangeEvent>) -> Result<Self> {
        let key_wide: Vec<u16> = NETWORK_LIST_PROFILES_KEY
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut hkey: HKEY = ptr::null_mut();
        let open_err = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                key_wide.as_ptr(),
                0,
                KEY_NOTIFY,
                &mut hkey,
            )
        };
        if open_err != NO_ERROR || hkey.is_null() {
            bail!(
                "RegOpenKeyExW(NetworkList\\Profiles) failed (win32 error {})",
                open_err
            );
        }

        let stop_raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if stop_raw.is_null() {
            unsafe { RegCloseKey(hkey) };
            bail!("CreateEventW(stop) failed");
        }
        let change_raw = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
        if change_raw.is_null() {
            unsafe {
                CloseHandle(stop_raw);
                RegCloseKey(hkey);
            }
            bail!("CreateEventW(change) failed");
        }

        // Duplicate/pass raw addresses via usize to satisfy Send bound cleanly.
        let hkey_addr = hkey as usize;
        let stop_addr = stop_raw as usize;
        let change_addr = change_raw as usize;

        let thread = match thread::Builder::new()
            .name("antlane-netcat-watch".to_string())
            .spawn(move || {
                let hkey = hkey_addr as HKEY;
                let stop_event = stop_addr as HANDLE;
                let change_event = change_addr as HANDLE;
                let wait_handles = [stop_event, change_event];
                loop {
                    let err = unsafe {
                        RegNotifyChangeKeyValue(
                            hkey,
                            1,
                            REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_NAME,
                            change_event,
                            1,
                        )
                    };
                    if err != NO_ERROR {
                        warn!(
                            "RegNotifyChangeKeyValue(NetworkList\\Profiles) failed (win32 error {})",
                            err
                        );
                        break;
                    }
                    let wait_res =
                        unsafe { WaitForMultipleObjects(2, wait_handles.as_ptr(), 0, INFINITE) };
                    if wait_res == WAIT_OBJECT_0 {
                        break;
                    } else if wait_res == WAIT_OBJECT_0 + 1 {
                        if tx.try_send(NetworkChangeEvent::NetworkCategory).is_err()
                            && tx.is_closed()
                        {
                            break;
                        }
                    } else {
                        warn!("WaitForMultipleObjects failed (result={wait_res})");
                        break;
                    }
                }
                unsafe {
                    CloseHandle(change_event);
                    RegCloseKey(hkey);
                }
            }) {
            Ok(handle) => handle,
            Err(err) => {
                unsafe {
                    CloseHandle(change_raw);
                    CloseHandle(stop_raw);
                    RegCloseKey(hkey);
                }
                return Err(err)
                    .context("Failed to spawn network category registry watcher thread");
            }
        };

        Ok(Self {
            stop_event: HandleGuard(stop_raw),
            thread: Some(thread),
        })
    }

    fn stop_and_join(&mut self) {
        if !self.stop_event.0.is_null() {
            unsafe {
                SetEvent(self.stop_event.0);
            }
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Watches Windows WLAN, IP interface, routing table, unicast address, and network category
/// changes and emits coalescible [`NetworkChangeEvent`] notifications.
pub struct NetworkEventWatcher {
    ip_iface_reg: Option<MibRegistration>,
    route_reg: Option<MibRegistration>,
    unicast_reg: Option<MibRegistration>,
    registry_watcher: Option<RegistryWatcher>,
    wifi_watcher: Option<WifiWatcher>,
    wifi_forward_thread: Option<JoinHandle<()>>,
}

impl NetworkEventWatcher {
    /// Starts all available Windows network event watchers and returns a receiver channel.
    ///
    /// WLAN and registry watchers are best-effort so systems without a wireless NIC (or where
    /// `wlansvc` is stopped) still receive IP interface, route, and unicast address events.
    pub fn start() -> Result<(Self, mpsc::Receiver<NetworkChangeEvent>)> {
        let (tx, rx) = mpsc::channel(DEFAULT_EVENT_CHANNEL_CAPACITY);

        let mut watcher = Self {
            ip_iface_reg: None,
            route_reg: None,
            unicast_reg: None,
            registry_watcher: None,
            wifi_watcher: None,
            wifi_forward_thread: None,
        };

        // 1. Register IP interface changes
        {
            let ctx_ptr = Box::into_raw(Box::new(MibCallbackContext {
                tx: tx.clone(),
                event: NetworkChangeEvent::IpInterface,
            }));
            let mut handle: HANDLE = ptr::null_mut();
            let err = unsafe {
                NotifyIpInterfaceChange(
                    AF_UNSPEC as u16,
                    Some(ip_interface_change_callback),
                    ctx_ptr as *const c_void,
                    0,
                    &mut handle,
                )
            };
            if err != NO_ERROR || handle.is_null() {
                unsafe { drop(Box::from_raw(ctx_ptr)) };
                return Err(anyhow!(
                    "NotifyIpInterfaceChange failed (win32 error {})",
                    err
                ));
            }
            watcher.ip_iface_reg = Some(MibRegistration { handle, ctx_ptr });
        }

        // 2. Register route table changes
        {
            let ctx_ptr = Box::into_raw(Box::new(MibCallbackContext {
                tx: tx.clone(),
                event: NetworkChangeEvent::Route,
            }));
            let mut handle: HANDLE = ptr::null_mut();
            let err = unsafe {
                NotifyRouteChange2(
                    AF_UNSPEC as u16,
                    Some(route_change_callback),
                    ctx_ptr as *const c_void,
                    0,
                    &mut handle,
                )
            };
            if err != NO_ERROR || handle.is_null() {
                unsafe { drop(Box::from_raw(ctx_ptr)) };
                return Err(anyhow!("NotifyRouteChange2 failed (win32 error {})", err));
            }
            watcher.route_reg = Some(MibRegistration { handle, ctx_ptr });
        }

        // 3. Register unicast IP address changes
        {
            let ctx_ptr = Box::into_raw(Box::new(MibCallbackContext {
                tx: tx.clone(),
                event: NetworkChangeEvent::UnicastAddress,
            }));
            let mut handle: HANDLE = ptr::null_mut();
            let err = unsafe {
                NotifyUnicastIpAddressChange(
                    AF_UNSPEC as u16,
                    Some(unicast_address_change_callback),
                    ctx_ptr as *const c_void,
                    0,
                    &mut handle,
                )
            };
            if err != NO_ERROR || handle.is_null() {
                unsafe { drop(Box::from_raw(ctx_ptr)) };
                return Err(anyhow!(
                    "NotifyUnicastIpAddressChange failed (win32 error {})",
                    err
                ));
            }
            watcher.unicast_reg = Some(MibRegistration { handle, ctx_ptr });
        }

        // 4. Optional registry watcher for Windows Network Profile categories
        match RegistryWatcher::start(tx.clone()) {
            Ok(reg) => watcher.registry_watcher = Some(reg),
            Err(err) => {
                info!("Network profile registry watcher unavailable (continuing): {err}");
            }
        }

        // 5. Optional WLAN watcher (desktops without Wi-Fi NIC continue normally)
        match WifiWatcher::start() {
            Ok((wifi, mut wlan_rx)) => {
                let tx_wlan = tx;
                match thread::Builder::new()
                    .name("antlane-wlan-fwd".to_string())
                    .spawn(move || {
                        while let Some(_ev) = wlan_rx.blocking_recv() {
                            let _: WlanNotificationEvent = _ev;
                            if tx_wlan.try_send(NetworkChangeEvent::Wlan).is_err()
                                && tx_wlan.is_closed()
                            {
                                break;
                            }
                        }
                    }) {
                    Ok(handle) => {
                        watcher.wifi_watcher = Some(wifi);
                        watcher.wifi_forward_thread = Some(handle);
                    }
                    Err(err) => {
                        warn!("Failed to spawn WLAN event forwarder thread: {err}");
                        drop(wifi);
                    }
                }
            }
            Err(err) => {
                debug!("WifiWatcher unavailable (continuing with non-Wi-Fi watchers): {err}");
            }
        }

        Ok((watcher, rx))
    }
}

impl Drop for NetworkEventWatcher {
    fn drop(&mut self) {
        // 1. Cancel IP Helper notifications and release callback contexts (only when cancel succeeds).
        if let Some(mut reg) = self.ip_iface_reg.take() {
            reg.cancel_and_drop();
        }
        if let Some(mut reg) = self.route_reg.take() {
            reg.cancel_and_drop();
        }
        if let Some(mut reg) = self.unicast_reg.take() {
            reg.cancel_and_drop();
        }

        // 2. Signal stop event and join registry watcher thread before closing handles.
        if let Some(mut reg_watcher) = self.registry_watcher.take() {
            reg_watcher.stop_and_join();
        }

        // 3. Drop WifiWatcher first (unregisters ACM callback, closes handle & tx channel).
        drop(self.wifi_watcher.take());

        // 4. Join WLAN forwarder thread (exits promptly once tx closes).
        if let Some(handle) = self.wifi_forward_thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_cidr_filters_link_local_loopback_unspecified_and_masks_host_bits() {
        assert_eq!(
            normalize_usable_ipv4_cidr(Ipv4Addr::new(192, 168, 1, 42), 24).as_deref(),
            Some("192.168.1.0/24")
        );
        assert_eq!(
            normalize_usable_ipv4_cidr(Ipv4Addr::new(10, 20, 30, 40), 16).as_deref(),
            Some("10.20.0.0/16")
        );
        assert_eq!(normalize_usable_ipv4_cidr(Ipv4Addr::new(169, 254, 1, 2), 16), None);
        assert_eq!(normalize_usable_ipv4_cidr(Ipv4Addr::LOCALHOST, 8), None);
        assert_eq!(normalize_usable_ipv4_cidr(Ipv4Addr::UNSPECIFIED, 24), None);
        assert_eq!(normalize_usable_ipv4_cidr(Ipv4Addr::BROADCAST, 32), None);
        assert_eq!(normalize_usable_ipv4_cidr(Ipv4Addr::new(224, 0, 0, 1), 4), None);
        assert_eq!(normalize_usable_ipv4_cidr(Ipv4Addr::new(10, 0, 0, 1), 0), None);
        assert_eq!(normalize_usable_ipv4_cidr(Ipv4Addr::new(10, 0, 0, 1), 33), None);

        assert_eq!(
            normalize_usable_ipv6_cidr("2001:db8:abcd:1234::5".parse().unwrap(), 64).as_deref(),
            Some("2001:db8:abcd:1234::/64")
        );
        assert_eq!(
            normalize_usable_ipv6_cidr("fe80::1".parse().unwrap(), 64),
            None
        );
        assert_eq!(
            normalize_usable_ipv6_cidr("::1".parse().unwrap(), 128),
            None
        );
        assert_eq!(
            normalize_usable_ipv6_cidr("::".parse().unwrap(), 64),
            None
        );
        assert_eq!(
            normalize_usable_ipv6_cidr("ff02::1".parse().unwrap(), 16),
            None
        );
        assert_eq!(
            normalize_usable_ipv6_cidr("2001:db8::1".parse().unwrap(), 0),
            None
        );
        assert_eq!(
            normalize_usable_ipv6_cidr("2001:db8::1".parse().unwrap(), 129),
            None
        );
    }

    #[test]
    fn adapter_filtering_and_vpn_detection_heuristics() {
        assert!(should_include_adapter(IfOperStatusUp, 6)); // Ethernet
        assert!(should_include_adapter(IfOperStatusUp, 71)); // IEEE 802.11
        assert!(!should_include_adapter(IfOperStatusUp, IF_TYPE_SOFTWARE_LOOPBACK));
        assert!(!should_include_adapter(2, 6)); // Down

        assert!(is_vpn_like_adapter(IF_TYPE_TUNNEL, "Corp", "Generic"));
        assert!(is_vpn_like_adapter(IF_TYPE_PROP_VIRTUAL, "Virtual", "Generic"));
        assert!(is_vpn_like_adapter(IF_TYPE_PPP, "Dial-up", "WAN Miniport"));
        for keyword in [
            "WireGuard Tunnel",
            "Tailscale",
            "Wintun Userspace",
            "TAP-Windows Adapter V9",
            "Corp VPN",
            "Cisco AnyConnect",
            "OpenVPN Connect",
            "ZeroTier One",
            "Clash Meta",
            "Mihomo Tun",
        ] {
            assert!(
                is_vpn_like_adapter(6, keyword, "Generic Adapter"),
                "expected VPN-like for friendly name '{keyword}'"
            );
            assert!(
                is_vpn_like_adapter(6, "Ethernet 2", keyword),
                "expected VPN-like for description '{keyword}'"
            );
        }
        assert!(!is_vpn_like_adapter(
            6,
            "Ethernet",
            "Intel(R) Ethernet Connection"
        ));
        assert!(!is_vpn_like_adapter(
            71,
            "Wi-Fi",
            "Intel(R) Wi-Fi 6 AX201 160MHz"
        ));
    }

    #[test]
    fn category_mapping_and_dns_suffix_normalization() {
        assert_eq!(map_nlm_network_category(0), Some(NetworkProfileCategory::Public));
        assert_eq!(map_nlm_network_category(1), Some(NetworkProfileCategory::Private));
        assert_eq!(map_nlm_network_category(2), Some(NetworkProfileCategory::Domain));
        assert_eq!(map_nlm_network_category(99), None);

        assert_eq!(
            build_network_category_state(vec![]),
            NetworkCategoryProbeState::NoConnectedNetwork
        );

        let resolved = build_network_category_state(vec![
            ("Corp".into(), 2),
            ("Guest".into(), 0),
            ("Home".into(), 1),
            ("Guest-2".into(), 0),
        ]);
        match resolved {
            NetworkCategoryProbeState::Resolved {
                categories,
                profiles,
            } => {
                // Sorted and deduplicated: Public < Private < Domain
                assert_eq!(
                    categories,
                    vec![
                        NetworkProfileCategory::Public,
                        NetworkProfileCategory::Private,
                        NetworkProfileCategory::Domain,
                    ]
                );
                assert_eq!(profiles.len(), 4);
            }
            other => panic!("expected Resolved, got {other:?}"),
        }

        assert!(matches!(
            build_network_category_state(vec![("Bad".into(), 42)]),
            NetworkCategoryProbeState::Unavailable { .. }
        ));

        assert_eq!(
            normalize_dns_suffix("  .Corp.Example.COM. "),
            Some("corp.example.com".into())
        );
        assert_eq!(normalize_dns_suffix("  ..  "), None);
    }

    #[test]
    fn live_probe_network_context_smoke_test() {
        let ctx = probe_network_context();
        // Gateways, if available, must be valid IPv4 addresses without unspecified/loopback.
        for gw in &ctx.gateways_v4 {
            let parsed: Ipv4Addr = gw.parse().expect("gateway must be valid IPv4");
            assert!(!parsed.is_unspecified());
            assert!(!parsed.is_loopback());
        }
        // Adapter CIDRs must be valid canonical CIDRs.
        for adapter in &ctx.adapters {
            assert_ne!(adapter.if_type, IF_TYPE_SOFTWARE_LOOPBACK);
            for cidr in &adapter.ipv4_cidrs {
                assert!(cidr.contains('/'));
            }
            for cidr in &adapter.ipv6_cidrs {
                assert!(cidr.contains('/'));
            }
        }
        // Category state should never panic and when Resolved has sorted deduplicated categories.
        if let NetworkCategoryProbeState::Resolved { categories, .. } = &ctx.category_state {
            let mut sorted = categories.clone();
            sorted.sort();
            sorted.dedup();
            assert_eq!(categories, &sorted);
        }
    }
}
