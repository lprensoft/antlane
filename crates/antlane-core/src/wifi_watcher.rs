use antlane_common::{WlanProbeState, WIFI_PERMISSION_REQUIRED};
use anyhow::{anyhow, Result};
use std::collections::BTreeSet;
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;
use tokio::sync::mpsc;
use tracing::{debug, warn};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_DEVICE_NOT_CONNECTED, ERROR_INVALID_STATE, ERROR_NOT_FOUND,
    ERROR_NOT_READY, ERROR_NOT_SUPPORTED, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE,
    ERROR_SUCCESS, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WiFi::{
    wlan_interface_state_connected, wlan_intf_opcode_current_connection,
    wlan_notification_acm_connection_complete, wlan_notification_acm_disconnected,
    wlan_notification_acm_interface_arrival, wlan_notification_acm_interface_removal,
    WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle, WlanQueryInterface,
    WlanRegisterNotification, DOT11_SSID, L2_NOTIFICATION_DATA, WLAN_CONNECTION_ATTRIBUTES,
    WLAN_INTERFACE_INFO, WLAN_INTERFACE_INFO_LIST, WLAN_NOTIFICATION_SOURCE_ACM,
    WLAN_NOTIFICATION_SOURCE_NONE,
};

const WLAN_CLIENT_VERSION: u32 = 2;
const RPC_S_SERVER_UNAVAILABLE: u32 = 1722;
const DEFAULT_NOTIFICATION_CHANNEL_CAPACITY: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WlanNotificationEvent {
    ConnectionComplete,
    Disconnected,
    InterfaceArrival,
    InterfaceRemoval,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WlanProbeOutcome {
    pub wlan_supported: bool,
    pub state: WlanProbeState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterfaceQueryObservation {
    ConnectedSsid(String),
    ConnectedEmptySsid,
    Disconnected,
    AccessDenied(u32),
    TransientError(u32),
}

struct WlanHandle(HANDLE);

// Win32 WLAN client handles are process-wide opaque handles safe to move/close across threads.
unsafe impl Send for WlanHandle {}
unsafe impl Sync for WlanHandle {}

impl WlanHandle {
    fn close_now(&mut self) {
        if !self.0.is_null() {
            let err = unsafe { WlanCloseHandle(self.0, ptr::null()) };
            if err != ERROR_SUCCESS {
                debug!("WlanCloseHandle returned win32 error {}", err);
            }
            self.0 = ptr::null_mut();
        }
    }
}

impl Drop for WlanHandle {
    fn drop(&mut self) {
        self.close_now();
    }
}

struct WlanMemoryGuard(*mut c_void);

impl Drop for WlanMemoryGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WlanFreeMemory(self.0) };
            self.0 = ptr::null_mut();
        }
    }
}

struct NotificationContext {
    tx: mpsc::Sender<WlanNotificationEvent>,
}

struct CallbackContextPtr(*mut NotificationContext);

// NotificationContext only contains an mpsc::Sender (Send + Sync), and is reclaimed only
// after WlanRegisterNotification(NONE) + WlanCloseHandle have completed in Drop.
unsafe impl Send for CallbackContextPtr {}
unsafe impl Sync for CallbackContextPtr {}

pub struct WifiWatcher {
    handle: WlanHandle,
    ctx_ptr: CallbackContextPtr,
}

impl WifiWatcher {
    pub fn start() -> Result<(Self, mpsc::Receiver<WlanNotificationEvent>)> {
        let handle = open_wlan_handle().map_err(|err| {
            let outcome = map_wlan_api_error_to_probe_outcome("WlanOpenHandle", err);
            anyhow!(
                "Failed to open WLAN client handle (win32 error {}): {:?}",
                err,
                outcome.state
            )
        })?;

        let (tx, rx) = mpsc::channel(DEFAULT_NOTIFICATION_CHANNEL_CAPACITY);
        let ctx_ptr = Box::into_raw(Box::new(NotificationContext { tx }));

        let reg_err = unsafe {
            WlanRegisterNotification(
                handle.0,
                WLAN_NOTIFICATION_SOURCE_ACM,
                0,
                Some(wlan_notification_callback),
                ctx_ptr as *const c_void,
                ptr::null(),
                ptr::null_mut(),
            )
        };
        if reg_err != ERROR_SUCCESS {
            unsafe {
                drop(Box::from_raw(ctx_ptr));
            }
            return Err(anyhow!(
                "WlanRegisterNotification failed (win32 error {})",
                reg_err
            ));
        }

        Ok((
            Self {
                handle,
                ctx_ptr: CallbackContextPtr(ctx_ptr),
            },
            rx,
        ))
    }

    pub fn probe(&self) -> WlanProbeOutcome {
        probe_wlan_state_with_handle(self.handle.0)
    }
}

impl Drop for WifiWatcher {
    fn drop(&mut self) {
        if !self.handle.0.is_null() {
            let err = unsafe {
                WlanRegisterNotification(
                    self.handle.0,
                    WLAN_NOTIFICATION_SOURCE_NONE,
                    0,
                    None,
                    ptr::null(),
                    ptr::null(),
                    ptr::null_mut(),
                )
            };
            if err != ERROR_SUCCESS {
                warn!("WlanRegisterNotification(NONE) returned win32 error {}", err);
            }
        }
        // Close handle before freeing callback context so any in-flight callback drains first.
        self.handle.close_now();
        if !self.ctx_ptr.0.is_null() {
            unsafe {
                drop(Box::from_raw(self.ctx_ptr.0));
            }
            self.ctx_ptr.0 = ptr::null_mut();
        }
    }
}

unsafe extern "system" fn wlan_notification_callback(
    param0: *mut L2_NOTIFICATION_DATA,
    param1: *mut c_void,
) {
    if param0.is_null() || param1.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let data = &*param0;
        if let Some(event) = map_acm_notification_code(data.NotificationSource, data.NotificationCode)
        {
            let ctx = &*(param1 as *const NotificationContext);
            let _ = ctx.tx.try_send(event);
        }
    }));
}

fn open_wlan_handle() -> std::result::Result<WlanHandle, u32> {
    let mut negotiated_version: u32 = 0;
    let mut raw_handle: HANDLE = ptr::null_mut();
    let err = unsafe {
        WlanOpenHandle(
            WLAN_CLIENT_VERSION,
            ptr::null(),
            &mut negotiated_version,
            &mut raw_handle,
        )
    };
    if err != ERROR_SUCCESS || raw_handle.is_null() {
        return Err(if err != ERROR_SUCCESS {
            err
        } else {
            ERROR_INVALID_STATE
        });
    }
    Ok(WlanHandle(raw_handle))
}

pub fn probe_wlan_state() -> WlanProbeOutcome {
    match open_wlan_handle() {
        Ok(handle) => probe_wlan_state_with_handle(handle.0),
        Err(err) => map_wlan_api_error_to_probe_outcome("WlanOpenHandle", err),
    }
}

fn probe_wlan_state_with_handle(handle: HANDLE) -> WlanProbeOutcome {
    if handle.is_null() {
        return map_wlan_api_error_to_probe_outcome("WlanOpenHandle", ERROR_INVALID_STATE);
    }

    let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = ptr::null_mut();
    let enum_err = unsafe { WlanEnumInterfaces(handle, ptr::null(), &mut list_ptr) };
    let _list_guard = WlanMemoryGuard(list_ptr as *mut c_void);

    if enum_err != ERROR_SUCCESS {
        return map_wlan_api_error_to_probe_outcome("WlanEnumInterfaces", enum_err);
    }
    if list_ptr.is_null() {
        return map_interface_observations_to_probe_outcome(&[]);
    }

    let list = unsafe { &*list_ptr };
    let count = list.dwNumberOfItems as usize;
    if count == 0 {
        return map_interface_observations_to_probe_outcome(&[]);
    }

    let interfaces: &[WLAN_INTERFACE_INFO] =
        unsafe { std::slice::from_raw_parts(list.InterfaceInfo.as_ptr(), count) };

    let mut observations = Vec::with_capacity(count);
    for iface in interfaces {
        if iface.isState != wlan_interface_state_connected {
            observations.push(InterfaceQueryObservation::Disconnected);
            continue;
        }

        let mut data_size: u32 = 0;
        let mut data_ptr: *mut c_void = ptr::null_mut();
        let query_err = unsafe {
            WlanQueryInterface(
                handle,
                &iface.InterfaceGuid,
                wlan_intf_opcode_current_connection,
                ptr::null(),
                &mut data_size,
                &mut data_ptr,
                ptr::null_mut(),
            )
        };
        let _data_guard = WlanMemoryGuard(data_ptr);

        match query_err {
            ERROR_SUCCESS => {
                if data_ptr.is_null() || (data_size as usize) < size_of::<WLAN_CONNECTION_ATTRIBUTES>()
                {
                    observations.push(InterfaceQueryObservation::TransientError(ERROR_INVALID_STATE));
                    continue;
                }
                let attrs = unsafe { &*(data_ptr as *const WLAN_CONNECTION_ATTRIBUTES) };
                if attrs.isState != wlan_interface_state_connected {
                    observations.push(InterfaceQueryObservation::Disconnected);
                    continue;
                }
                match decode_dot11_ssid(&attrs.wlanAssociationAttributes.dot11Ssid) {
                    Some(ssid) => observations.push(InterfaceQueryObservation::ConnectedSsid(ssid)),
                    None => observations.push(InterfaceQueryObservation::ConnectedEmptySsid),
                }
            }
            ERROR_ACCESS_DENIED => {
                observations.push(InterfaceQueryObservation::AccessDenied(query_err));
            }
            // Race during roam/disconnect: interface was listed as connected moments ago.
            ERROR_INVALID_STATE | ERROR_NOT_FOUND | ERROR_DEVICE_NOT_CONNECTED | ERROR_NOT_READY => {
                observations.push(InterfaceQueryObservation::Disconnected);
            }
            other => {
                observations.push(InterfaceQueryObservation::TransientError(other));
            }
        }
    }

    map_interface_observations_to_probe_outcome(&observations)
}

pub fn decode_dot11_ssid(ssid: &DOT11_SSID) -> Option<String> {
    let len = (ssid.uSSIDLength as usize).min(ssid.ucSSID.len());
    if len == 0 {
        return None;
    }
    let decoded = String::from_utf8_lossy(&ssid.ucSSID[..len]);
    let trimmed = decoded.trim_end_matches('\0');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn map_acm_notification_code(
    notification_source: u32,
    notification_code: u32,
) -> Option<WlanNotificationEvent> {
    if notification_source != WLAN_NOTIFICATION_SOURCE_ACM {
        return None;
    }
    match notification_code as i32 {
        x if x == wlan_notification_acm_connection_complete => {
            Some(WlanNotificationEvent::ConnectionComplete)
        }
        x if x == wlan_notification_acm_disconnected => Some(WlanNotificationEvent::Disconnected),
        x if x == wlan_notification_acm_interface_arrival => {
            Some(WlanNotificationEvent::InterfaceArrival)
        }
        x if x == wlan_notification_acm_interface_removal => {
            Some(WlanNotificationEvent::InterfaceRemoval)
        }
        _ => None,
    }
}

pub fn map_wlan_api_error_to_probe_outcome(stage: &str, err: u32) -> WlanProbeOutcome {
    if err == ERROR_ACCESS_DENIED {
        return WlanProbeOutcome {
            wlan_supported: true,
            state: WlanProbeState::Unavailable {
                reason: format!(
                    "{WIFI_PERMISSION_REQUIRED}: {stage} denied location/Wi-Fi permission (win32 error {err})"
                ),
            },
        };
    }

    if matches!(
        err,
        ERROR_SERVICE_NOT_ACTIVE
            | ERROR_SERVICE_DOES_NOT_EXIST
            | RPC_S_SERVER_UNAVAILABLE
            | ERROR_NOT_SUPPORTED
    ) {
        return WlanProbeOutcome {
            wlan_supported: false,
            state: WlanProbeState::Unavailable {
                reason: format!(
                    "wlansvc_unavailable: {stage} failed because WLAN AutoConfig service or adapter is unavailable (win32 error {err})"
                ),
            },
        };
    }

    WlanProbeOutcome {
        wlan_supported: stage != "WlanOpenHandle",
        state: WlanProbeState::Unavailable {
            reason: format!("wlan_api_error: {stage} failed (win32 error {err})"),
        },
    }
}

pub fn map_interface_observations_to_probe_outcome(
    observations: &[InterfaceQueryObservation],
) -> WlanProbeOutcome {
    if observations.is_empty() {
        return WlanProbeOutcome {
            wlan_supported: false,
            state: WlanProbeState::Unavailable {
                reason: "no_wireless_interface: no wireless network adapters detected".to_string(),
            },
        };
    }

    let mut access_denied_err: Option<u32> = None;
    let mut transient_err: Option<u32> = None;
    let mut connected_ssids = BTreeSet::new();
    let mut saw_connected_empty_ssid = false;
    let mut usable_interfaces = 0usize;

    for obs in observations {
        match obs {
            InterfaceQueryObservation::ConnectedSsid(ssid) => {
                usable_interfaces += 1;
                let normalized = ssid.trim_end_matches('\0');
                if !normalized.is_empty() {
                    connected_ssids.insert(normalized.to_string());
                } else {
                    saw_connected_empty_ssid = true;
                }
            }
            InterfaceQueryObservation::ConnectedEmptySsid => {
                usable_interfaces += 1;
                saw_connected_empty_ssid = true;
            }
            InterfaceQueryObservation::Disconnected => {
                usable_interfaces += 1;
            }
            InterfaceQueryObservation::AccessDenied(err) => {
                if access_denied_err.is_none() {
                    access_denied_err = Some(*err);
                }
            }
            InterfaceQueryObservation::TransientError(err) => {
                if transient_err.is_none() {
                    transient_err = Some(*err);
                }
            }
        }
    }

    if let Some(err) = access_denied_err {
        return WlanProbeOutcome {
            wlan_supported: true,
            state: WlanProbeState::Unavailable {
                reason: format!(
                    "{WIFI_PERMISSION_REQUIRED}: Windows location permission is required to read Wi-Fi SSID (win32 error {err})"
                ),
            },
        };
    }

    if let Some(err) = transient_err {
        return WlanProbeOutcome {
            wlan_supported: true,
            state: WlanProbeState::Unavailable {
                reason: format!("wlan_query_failed: transient Wi-Fi query error (win32 error {err})"),
            },
        };
    }

    if !connected_ssids.is_empty() {
        return WlanProbeOutcome {
            wlan_supported: true,
            state: WlanProbeState::Connected {
                ssids: connected_ssids.into_iter().collect(),
            },
        };
    }

    if saw_connected_empty_ssid {
        return WlanProbeOutcome {
            wlan_supported: true,
            state: WlanProbeState::Unavailable {
                reason: "wlan_ssid_unavailable: wireless adapter reported connected with empty SSID"
                    .to_string(),
            },
        };
    }

    if usable_interfaces > 0 {
        return WlanProbeOutcome {
            wlan_supported: true,
            state: WlanProbeState::Disconnected,
        };
    }

    WlanProbeOutcome {
        wlan_supported: false,
        state: WlanProbeState::Unavailable {
            reason: "no_wireless_interface: no wireless network adapters detected".to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antlane_common::is_wifi_permission_required;
    use windows_sys::Win32::NetworkManagement::WiFi::{
        wlan_notification_acm_scan_complete, WLAN_NOTIFICATION_SOURCE_MSM,
    };

    fn make_dot11_ssid(bytes: &[u8]) -> DOT11_SSID {
        let mut uc = [0u8; 32];
        let copy_len = bytes.len().min(32);
        uc[..copy_len].copy_from_slice(&bytes[..copy_len]);
        DOT11_SSID {
            uSSIDLength: bytes.len() as u32,
            ucSSID: uc,
        }
    }

    #[test]
    fn decode_dot11_ssid_strips_trailing_nuls_handles_utf8_and_clamps_length() {
        let ascii = make_dot11_ssid(b"Office-5G\0\0");
        assert_eq!(decode_dot11_ssid(&ascii).as_deref(), Some("Office-5G"));

        let utf8 = make_dot11_ssid("办公室-WiFi".as_bytes());
        assert_eq!(decode_dot11_ssid(&utf8).as_deref(), Some("办公室-WiFi"));

        let empty = make_dot11_ssid(b"");
        assert_eq!(decode_dot11_ssid(&empty), None);

        let all_nuls = make_dot11_ssid(b"\0\0\0");
        assert_eq!(decode_dot11_ssid(&all_nuls), None);

        // Oversized uSSIDLength must clamp to 32 without out-of-bounds read.
        let mut oversized = DOT11_SSID {
            uSSIDLength: 999,
            ucSSID: [b'A'; 32],
        };
        oversized.ucSSID[31] = b'Z';
        let decoded = decode_dot11_ssid(&oversized).unwrap();
        assert_eq!(decoded.len(), 32);
        assert!(decoded.ends_with('Z'));

        // Invalid UTF-8 degrades lossily without panic.
        let invalid_utf8 = make_dot11_ssid(&[0xff, b'-', b'5', b'G']);
        let lossy = decode_dot11_ssid(&invalid_utf8).unwrap();
        assert!(lossy.ends_with("-5G"));
    }

    #[test]
    fn map_interface_observations_distinguishes_access_denied_no_nic_disconnected_and_multi_nic() {
        // Zero wireless interfaces -> Unavailable + wlan_supported = false
        let no_nic = map_interface_observations_to_probe_outcome(&[]);
        assert!(!no_nic.wlan_supported);
        assert!(matches!(no_nic.state, WlanProbeState::Unavailable { .. }));

        // ERROR_ACCESS_DENIED (even when another NIC is disconnected) -> Unavailable with permission hint, NEVER Disconnected
        let denied = map_interface_observations_to_probe_outcome(&[
            InterfaceQueryObservation::Disconnected,
            InterfaceQueryObservation::AccessDenied(ERROR_ACCESS_DENIED),
        ]);
        assert!(denied.wlan_supported);
        match &denied.state {
            WlanProbeState::Unavailable { reason } => {
                assert!(is_wifi_permission_required(reason));
            }
            other => panic!("expected Unavailable, got {:?}", other),
        }

        // Transient error -> Unavailable, NEVER Disconnected
        let transient = map_interface_observations_to_probe_outcome(&[
            InterfaceQueryObservation::ConnectedSsid("Office".into()),
            InterfaceQueryObservation::TransientError(50),
        ]);
        assert!(transient.wlan_supported);
        assert!(matches!(transient.state, WlanProbeState::Unavailable { .. }));

        // At least one usable NIC and all disconnected -> Disconnected
        let disc = map_interface_observations_to_probe_outcome(&[
            InterfaceQueryObservation::Disconnected,
            InterfaceQueryObservation::Disconnected,
        ]);
        assert!(disc.wlan_supported);
        assert_eq!(disc.state, WlanProbeState::Disconnected);

        // Multi-NIC connected -> deduplicated and deterministically sorted
        let multi = map_interface_observations_to_probe_outcome(&[
            InterfaceQueryObservation::ConnectedSsid("Home-5G".into()),
            InterfaceQueryObservation::Disconnected,
            InterfaceQueryObservation::ConnectedSsid("Office-WiFi".into()),
            InterfaceQueryObservation::ConnectedSsid("Home-5G\0".into()),
        ]);
        assert!(multi.wlan_supported);
        assert_eq!(
            multi.state,
            WlanProbeState::Connected {
                ssids: vec!["Home-5G".to_string(), "Office-WiFi".to_string()],
            }
        );

        // Connected with empty SSID must not be misclassified as Disconnected
        let empty_ssid = map_interface_observations_to_probe_outcome(&[
            InterfaceQueryObservation::ConnectedEmptySsid,
        ]);
        assert!(empty_ssid.wlan_supported);
        assert!(matches!(empty_ssid.state, WlanProbeState::Unavailable { .. }));
    }

    #[test]
    fn map_wlan_api_error_sets_wlan_supported_and_permission_hint_accurately() {
        let denied = map_wlan_api_error_to_probe_outcome("WlanQueryInterface", ERROR_ACCESS_DENIED);
        assert!(denied.wlan_supported);
        match denied.state {
            WlanProbeState::Unavailable { reason } => {
                assert!(is_wifi_permission_required(&reason));
            }
            other => panic!("expected Unavailable, got {:?}", other),
        }

        for svc_err in [
            ERROR_SERVICE_NOT_ACTIVE,
            ERROR_SERVICE_DOES_NOT_EXIST,
            RPC_S_SERVER_UNAVAILABLE,
            ERROR_NOT_SUPPORTED,
        ] {
            let out = map_wlan_api_error_to_probe_outcome("WlanOpenHandle", svc_err);
            assert!(!out.wlan_supported);
            assert!(matches!(out.state, WlanProbeState::Unavailable { .. }));
        }
    }

    #[test]
    fn map_acm_notification_code_filters_expected_events_only() {
        assert_eq!(
            map_acm_notification_code(
                WLAN_NOTIFICATION_SOURCE_ACM,
                wlan_notification_acm_connection_complete as u32
            ),
            Some(WlanNotificationEvent::ConnectionComplete)
        );
        assert_eq!(
            map_acm_notification_code(
                WLAN_NOTIFICATION_SOURCE_ACM,
                wlan_notification_acm_disconnected as u32
            ),
            Some(WlanNotificationEvent::Disconnected)
        );
        assert_eq!(
            map_acm_notification_code(
                WLAN_NOTIFICATION_SOURCE_ACM,
                wlan_notification_acm_interface_arrival as u32
            ),
            Some(WlanNotificationEvent::InterfaceArrival)
        );
        assert_eq!(
            map_acm_notification_code(
                WLAN_NOTIFICATION_SOURCE_ACM,
                wlan_notification_acm_interface_removal as u32
            ),
            Some(WlanNotificationEvent::InterfaceRemoval)
        );
        // Unrelated ACM event (scan_complete) or wrong notification source must be ignored
        assert_eq!(
            map_acm_notification_code(
                WLAN_NOTIFICATION_SOURCE_ACM,
                wlan_notification_acm_scan_complete as u32
            ),
            None
        );
        assert_eq!(
            map_acm_notification_code(
                WLAN_NOTIFICATION_SOURCE_MSM,
                wlan_notification_acm_connection_complete as u32
            ),
            None
        );
    }
}
