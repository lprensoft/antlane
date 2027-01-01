use antlane_common::{
    compile_valid_lan_targets, AppConfig, AppRule, LanPortSpec, MatchMode, ProxyHealthStatus,
    RuleAction, WfpFilterRecord,
};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};
use uuid::Uuid;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmProviderDeleteByKey0, FwpmProviderGetByKey0,
    FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0, FwpmSubLayerGetByKey0, FwpmTransactionAbort0,
    FwpmTransactionBegin0, FwpmTransactionCommit0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_FILTER_ENUM_TEMPLATE0, FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_PROVIDER0, FWPM_PROVIDER_FLAG_PERSISTENT,
    FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWPM_SUBLAYER_FLAG_PERSISTENT,
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME,
    FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED, FWP_FILTER_ENUM_OVERLAPPING, FWP_MATCH_EQUAL,
    FWP_MATCH_FLAGS_NONE_SET, FWP_MATCH_RANGE, FWP_RANGE0, FWP_RANGE_TYPE, FWP_UINT16, FWP_UINT32,
    FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

const FWP_E_FILTER_NOT_FOUND: u32 = 0x80320003;
const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x80320005;
const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x80320007;
const FWP_E_ALREADY_EXISTS: u32 = 0x80320009;
const FWP_E_IN_USE: u32 = 0x8032000A;
const FWP_E_WRONG_SESSION: u32 = 0x8032000C;

const WEIGHT_PERSISTENT_KILL_SWITCH: u8 = 1;
const WEIGHT_PERSISTENT_DIRECT_CIDR_PERMIT: u8 = 5;
const WEIGHT_PERSISTENT_GATEWAY_GUARD_BLOCK: u8 = 6;
const WEIGHT_PERSISTENT_DIRECT_HOST_PERMIT: u8 = 7;
const WEIGHT_PERSISTENT_DNS_GUARD_BLOCK: u8 = 8;
const WEIGHT_DYNAMIC_PROXY_PERMIT: u8 = 10;
const WEIGHT_SELF_EXEMPTION: u8 = 15;

// Tailscale CGNAT IPv4 (100.64.0.0/10, host byte order) and ULA IPv6 (fd7a:115c:a1e0::/48)
const TAILSCALE_V4_ADDR: u32 = 0x6440_0000;
const TAILSCALE_V4_MASK: u32 = 0xFFC0_0000;
const TAILSCALE_V6_ADDR: [u8; 16] = [
    0xFD, 0x7A, 0x11, 0x5C, 0xA1, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const TAILSCALE_V6_PREFIX_LEN: u8 = 48;
const DNS_GUARD_PORT_STD: u16 = 53;
const DNS_GUARD_PORT_DOT: u16 = 853;

// Deterministic GUIDs for Antlane WFP provider & sublayer
const ANTLANE_WFP_PROVIDER_GUID: GUID = GUID {
    data1: 0xA91A_9101,
    data2: 0x4C2A,
    data3: 0x4F90,
    data4: [0x9B, 0x11, 0x7A, 0x44, 0x20, 0x26, 0xAA, 0x01],
};

const ANTLANE_WFP_SUBLAYER_GUID: GUID = GUID {
    data1: 0xA91A_9102,
    data2: 0x4C2A,
    data3: 0x4F90,
    data4: [0x9B, 0x11, 0x7A, 0x44, 0x20, 0x26, 0xAA, 0x02],
};

// Legacy GUIDs from pre-rename AgentWall builds so emergency/uninstall cleanup sweeps old rules too
const LEGACY_AGENTWALL_WFP_PROVIDER_GUID: GUID = GUID {
    data1: 0xA8E7_9101,
    data2: 0x4C2A,
    data3: 0x4F90,
    data4: [0x9B, 0x11, 0x7A, 0x44, 0x20, 0x26, 0xAA, 0x01],
};

const LEGACY_AGENTWALL_WFP_SUBLAYER_GUID: GUID = GUID {
    data1: 0xA8E7_9102,
    data2: 0x4C2A,
    data3: 0x4F90,
    data4: [0x9B, 0x11, 0x7A, 0x44, 0x20, 0x26, 0xAA, 0x02],
};

const PROTECTED_EXE_NAMES: &[&str] = &[
    "antlane.exe",
    "antlane-service.exe",
    "mihomo.exe",
    "agentwall.exe",
    "agentwall-service.exe",
    "svchost.exe",
    "lsass.exe",
    "services.exe",
    "csrss.exe",
    "wininit.exe",
    "smss.exe",
    "winlogon.exe",
    "system",
];

#[derive(Debug, Clone, Default)]
pub struct WfpCleanupReport {
    pub deleted_filters: usize,
    pub deleted_legacy_filters: usize,
    pub remaining_filters: Vec<WfpFilterRecord>,
    pub sublayer_removed: bool,
    pub provider_removed: bool,
    pub legacy_sublayer_removed: bool,
    pub legacy_provider_removed: bool,
}

#[derive(Debug, Clone, Default)]
pub struct WfpSyncReport {
    pub persistent_count: usize,
    pub filters: Vec<WfpFilterRecord>,
    pub target_executables: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WfpAuditManifest {
    pub updated_at_ms: u64,
    pub provider_guid: String,
    pub sublayer_guid: String,
    pub target_executables: Vec<String>,
    pub filters: Vec<WfpFilterRecord>,
}

struct WfpEngineHandle(*mut c_void);

unsafe impl Send for WfpEngineHandle {}
unsafe impl Sync for WfpEngineHandle {}

impl Drop for WfpEngineHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FwpmEngineClose0(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

struct WfpEnumHandle {
    engine: *mut c_void,
    handle: *mut c_void,
}

impl Drop for WfpEnumHandle {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                FwpmFilterDestroyEnumHandle0(self.engine, self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}

struct AppIdBlob(*mut FWP_BYTE_BLOB);

impl Drop for AppIdBlob {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                // CRITICAL: FwpmFreeMemory0 takes a pointer-to-pointer (*mut *mut c_void).
                let mut raw = self.0 as *mut c_void;
                FwpmFreeMemory0(&mut raw);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

fn get_app_id_blob(path: &Path) -> Result<AppIdBlob> {
    let mut wide: Vec<u16> = path.as_os_str().to_string_lossy().encode_utf16().collect();
    wide.push(0);
    let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
    let status = unsafe { FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut blob) };
    if status != ERROR_SUCCESS || blob.is_null() {
        return Err(anyhow!(
            "FwpmGetAppIdFromFileName0 failed for {} (err=0x{:08x})",
            path.display(),
            status
        ));
    }
    Ok(AppIdBlob(blob))
}

fn wide_literal(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn decode_wide_ptr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while len < 4096 && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

fn guid_to_string(g: &GUID) -> String {
    format!(
        "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7],
    )
}

fn layer_name(layer: &GUID) -> String {
    if guid_eq(layer, &FWPM_LAYER_ALE_AUTH_CONNECT_V4) {
        "ALE_AUTH_CONNECT_V4".to_string()
    } else if guid_eq(layer, &FWPM_LAYER_ALE_AUTH_CONNECT_V6) {
        "ALE_AUTH_CONNECT_V6".to_string()
    } else if guid_eq(layer, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4) {
        "ALE_AUTH_RECV_ACCEPT_V4".to_string()
    } else {
        guid_to_string(layer)
    }
}

/// Manages Windows Filtering Platform (WFP) Kill Switch rules using a 6-level weight ladder
/// inside `ANTLANE_WFP_SUBLAYER_GUID`:
/// - `Weight = 1`  (persistent `BLOCK`): base Kill Switch / Block deny-all (non-loopback)
/// - `Weight = 5`  (persistent `PERMIT`, Scheme A only): Tailscale & wide LAN CIDR direct bypass
/// - `Weight = 6`  (persistent `BLOCK`, Scheme A only): IPv4 default gateway `/32` guard
/// - `Weight = 7`  (persistent `PERMIT`, Scheme A only): explicit single-host `/32` or `/128` LAN target
/// - `Weight = 8`  (persistent `BLOCK`, Scheme A only): DNS port `53` / `853` leak guard
/// - `Weight = 10` (dynamic session `PERMIT`): runtime proxy permit purged instantly on service exit
/// - `Weight = 15` (dynamic session `PERMIT`): Antlane service & Mihomo self-exemption
pub struct WfpManager {
    persistent_engine: WfpEngineHandle,
    dynamic_engine: WfpEngineHandle,
    dynamic_permit_ids: Vec<u64>,
    self_filter_ids: Vec<u64>,
    persistent_count: usize,
    relay_port: u16,
    extra_exempt_exe: Option<PathBuf>,
}

impl WfpManager {
    pub fn initialize(relay_port: u16, extra_exempt_exe: Option<PathBuf>) -> Result<Self> {
        let persistent_engine = open_engine(false)?;
        ensure_provider_and_sublayer(persistent_engine.0)?;

        let dynamic_engine = open_engine(true)?;
        let mut mgr = Self {
            persistent_engine,
            dynamic_engine,
            dynamic_permit_ids: Vec::new(),
            self_filter_ids: Vec::new(),
            persistent_count: 0,
            relay_port,
            extra_exempt_exe,
        };
        mgr.install_self_exemptions()?;
        Ok(mgr)
    }

    pub fn set_extra_exempt_executable(&mut self, exe: Option<PathBuf>) -> Result<()> {
        if self.extra_exempt_exe == exe {
            return Ok(());
        }
        self.install_self_exemptions_with(self.relay_port, exe.as_deref())?;
        self.extra_exempt_exe = exe;
        Ok(())
    }

    pub fn set_relay_port(&mut self, relay_port: u16) -> Result<()> {
        if self.relay_port == relay_port {
            return Ok(());
        }
        let extra = self.extra_exempt_exe.clone();
        self.install_self_exemptions_with(relay_port, extra.as_deref())?;
        self.relay_port = relay_port;
        Ok(())
    }

    pub fn persistent_rule_count(&self) -> usize {
        self.persistent_count
    }

    pub fn sync_rules(
        &mut self,
        config: &AppConfig,
        windivert_active: bool,
        health: &HashMap<Uuid, ProxyHealthStatus>,
        direct_blocked_rule_ids: &HashSet<Uuid>,
        default_gateways: Option<&[Ipv4Addr]>,
    ) -> Result<WfpSyncReport> {
        let collection = collect_wfp_sync_targets_with_extra(
            config,
            Some(health),
            Some(direct_blocked_rule_ids),
            self.extra_exempt_exe.as_deref(),
            &mut read_dir_entries_std,
        );
        let direct_plan = build_persistent_direct_plan(config, &collection, default_gateways);
        let inaccessible = collection.inaccessible_descriptions();
        run_wfp_sync_plan(
            self,
            config.engine_enabled,
            windivert_active,
            &inaccessible,
            |mgr| mgr.revoke_dynamic_permits(),
            |mgr| {
                mgr.sync_persistent_blocks(&collection.executables, &direct_plan)
                    .map(|_| ())
            },
            |mgr| {
                mgr.sync_dynamic_permits_for_targets(
                    &collection.healthy_permit_executables,
                    config.block_ipv6_on_proxy,
                )
            },
        )?;

        let filters = enumerate_managed_filters(self.persistent_engine.0, true)?;
        let persistent_count = filters
            .iter()
            .filter(|f| f.persistent || f.boottime)
            .count();
        self.persistent_count = persistent_count;
        let target_executables = collection
            .executables
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();

        Ok(WfpSyncReport {
            persistent_count,
            filters,
            target_executables,
        })
    }

    fn install_self_exemptions(&mut self) -> Result<()> {
        let extra = self.extra_exempt_exe.clone();
        self.install_self_exemptions_with(self.relay_port, extra.as_deref())
    }

    fn install_self_exemptions_with(
        &mut self,
        relay_port: u16,
        extra_exempt_exe: Option<&Path>,
    ) -> Result<()> {
        let self_exe = std::env::current_exe()
            .map_err(|e| anyhow!("无法定位 Antlane 服务可执行文件路径: {e}"))?;
        let blob = get_app_id_blob(&self_exe).map_err(|e| {
            anyhow!(
                "无法解析 Antlane 服务 WFP App ID ({}): {e}",
                self_exe.display()
            )
        })?;
        let extra_blob = if let Some(extra_path) = extra_exempt_exe {
            if !extra_path.is_file() {
                return Err(anyhow!(
                    "WFP 出站豁免目标内核文件不存在: {}",
                    extra_path.display()
                ));
            }
            Some(get_app_id_blob(extra_path)?)
        } else {
            None
        };

        let tx_res = unsafe { FwpmTransactionBegin0(self.dynamic_engine.0, 0) };
        if tx_res != ERROR_SUCCESS {
            return Err(anyhow!("FwpmTransactionBegin0 failed: 0x{:08x}", tx_res));
        }

        let result: Result<Vec<u64>> = (|| {
            for &id in &self.self_filter_ids {
                let del = unsafe { FwpmFilterDeleteById0(self.dynamic_engine.0, id) };
                if del != ERROR_SUCCESS && del != FWP_E_FILTER_NOT_FOUND {
                    return Err(anyhow!(
                        "FwpmFilterDeleteById0 (self exemption id={}) failed: 0x{:08x}",
                        id,
                        del
                    ));
                }
            }

            let mut new_ids = Vec::with_capacity(if extra_blob.is_some() { 5 } else { 3 });
            // Allow Antlane service itself to connect outbound (v4 & v6) to upstream proxies
            for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                let id = add_app_filter(
                    self.dynamic_engine.0,
                    &layer,
                    "Antlane Self Outbound",
                    FWP_ACTION_PERMIT,
                    0,
                    WEIGHT_SELF_EXEMPTION,
                    blob.0,
                    false,
                    None,
                )?;
                new_ids.push(id);
            }

            // Allow reflected NAT packets inbound on our local transparent relay port
            let id = add_app_filter(
                self.dynamic_engine.0,
                &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                "Antlane Relay RecvAccept",
                FWP_ACTION_PERMIT,
                0,
                WEIGHT_SELF_EXEMPTION,
                blob.0,
                false,
                Some(relay_port),
            )?;
            new_ids.push(id);

            if let Some(ref extra_blob) = extra_blob {
                for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                    let id = add_app_filter(
                        self.dynamic_engine.0,
                        &layer,
                        "Antlane Mihomo Outbound",
                        FWP_ACTION_PERMIT,
                        0,
                        WEIGHT_SELF_EXEMPTION,
                        extra_blob.0,
                        false,
                        None,
                    )?;
                    new_ids.push(id);
                }
            }
            Ok(new_ids)
        })();

        unsafe {
            match result {
                Ok(new_ids) => {
                    let c = FwpmTransactionCommit0(self.dynamic_engine.0);
                    if c != ERROR_SUCCESS {
                        return Err(anyhow!("FwpmTransactionCommit0 failed: 0x{:08x}", c));
                    }
                    self.self_filter_ids = new_ids;
                    Ok(())
                }
                Err(e) => {
                    FwpmTransactionAbort0(self.dynamic_engine.0);
                    Err(e)
                }
            }
        }
    }

    fn sync_persistent_blocks(
        &mut self,
        targets: &[PathBuf],
        direct_plan: &WfpPersistentDirectPlan,
    ) -> Result<usize> {
        let target_blobs = resolve_target_app_ids(targets, get_app_id_blob)?;
        let blob_by_key: HashMap<String, *mut FWP_BYTE_BLOB> = target_blobs
            .iter()
            .map(|(path, blob)| (normalize_win_path(path), blob.0))
            .collect();
        ensure_provider_and_sublayer(self.persistent_engine.0)?;
        let tx = unsafe { FwpmTransactionBegin0(self.persistent_engine.0, 0) };
        if tx != ERROR_SUCCESS {
            return Err(anyhow!(
                "FwpmTransactionBegin0 (persistent) failed: 0x{:08x}",
                tx
            ));
        }

        let res: Result<()> = (|| {
            let existing = enumerate_managed_filters(self.persistent_engine.0, true)?;
            for rec in existing.iter().filter(|r| r.persistent || r.boottime) {
                let del = unsafe { FwpmFilterDeleteById0(self.persistent_engine.0, rec.filter_id) };
                if del != ERROR_SUCCESS && del != FWP_E_FILTER_NOT_FOUND {
                    return Err(anyhow!(
                        "FwpmFilterDeleteById0 (persistent id={}, name='{}') failed: 0x{:08x}",
                        rec.filter_id,
                        rec.name,
                        del
                    ));
                }
            }

            // Clean up any leftover legacy AgentWall sublayer/provider objects
            unsafe {
                let sub = FwpmSubLayerDeleteByKey0(
                    self.persistent_engine.0,
                    &LEGACY_AGENTWALL_WFP_SUBLAYER_GUID,
                );
                if sub != ERROR_SUCCESS && sub != FWP_E_SUBLAYER_NOT_FOUND {
                    warn!("Legacy sublayer delete during sync returned 0x{:08x}", sub);
                }
                let prov = FwpmProviderDeleteByKey0(
                    self.persistent_engine.0,
                    &LEGACY_AGENTWALL_WFP_PROVIDER_GUID,
                );
                if prov != ERROR_SUCCESS && prov != FWP_E_PROVIDER_NOT_FOUND {
                    warn!("Legacy provider delete during sync returned 0x{:08x}", prov);
                }
            }

            for (path, blob) in &target_blobs {
                let name = format!("Antlane KillSwitch ({})", path.display());
                for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                    // FWPM_FILTER_FLAG_PERSISTENT and FWPM_FILTER_FLAG_BOOTTIME are mutually exclusive in WFP.
                    add_app_filter(
                        self.persistent_engine.0,
                        &layer,
                        &name,
                        FWP_ACTION_BLOCK,
                        FWPM_FILTER_FLAG_PERSISTENT,
                        WEIGHT_PERSISTENT_KILL_SWITCH,
                        blob.0,
                        true,
                        None,
                    )?;
                }
                debug!("Added persistent WFP Kill Switch filters for {}", path.display());
            }

            for spec in &direct_plan.filters {
                let &app_blob = blob_by_key.get(&spec.exe_key).ok_or_else(|| {
                    anyhow!(
                        "Missing resolved WFP App ID for direct-bypass filter '{}' ({})",
                        spec.name,
                        spec.exe_path.display()
                    )
                })?;
                add_persistent_direct_filter(self.persistent_engine.0, spec, app_blob)?;
            }
            if !direct_plan.filters.is_empty() {
                debug!(
                    "Added {} persistent Scheme A direct-bypass WFP filters",
                    direct_plan.filters.len()
                );
            }
            Ok(())
        })();

        unsafe {
            match res {
                Ok(()) => {
                    let c = FwpmTransactionCommit0(self.persistent_engine.0);
                    if c != ERROR_SUCCESS {
                        return Err(anyhow!("FwpmTransactionCommit0 failed: 0x{:08x}", c));
                    }
                }
                Err(e) => {
                    FwpmTransactionAbort0(self.persistent_engine.0);
                    return Err(e);
                }
            }
        }

        let after = enumerate_managed_filters(self.persistent_engine.0, true)?;
        let count = after.iter().filter(|f| f.persistent || f.boottime).count();
        self.persistent_count = count;
        info!(
            "Synced {} persistent WFP filters ({} kill-switch targets, {} direct-bypass filters)",
            count,
            target_blobs.len(),
            direct_plan.filters.len()
        );
        Ok(count)
    }

    pub fn revoke_dynamic_permits(&mut self) -> Result<()> {
        self.sync_dynamic_permits_with_blobs(None, true)
    }

    fn sync_dynamic_permits_for_targets(
        &mut self,
        permit_paths: &[PathBuf],
        block_ipv6_on_proxy: bool,
    ) -> Result<()> {
        let permit_blobs = resolve_target_app_ids(permit_paths, get_app_id_blob)?;
        self.sync_dynamic_permits_with_blobs(Some(&permit_blobs), block_ipv6_on_proxy)
    }

    fn sync_dynamic_permits_with_blobs(
        &mut self,
        permit_blobs: Option<&[(&Path, AppIdBlob)]>,
        block_ipv6_on_proxy: bool,
    ) -> Result<()> {
        let tx = unsafe { FwpmTransactionBegin0(self.dynamic_engine.0, 0) };
        if tx != ERROR_SUCCESS {
            return Err(anyhow!("FwpmTransactionBegin0 (dynamic) failed: 0x{:08x}", tx));
        }

        let res: Result<Vec<u64>> = (|| {
            for &id in &self.dynamic_permit_ids {
                let del = unsafe { FwpmFilterDeleteById0(self.dynamic_engine.0, id) };
                if del != ERROR_SUCCESS && del != FWP_E_FILTER_NOT_FOUND {
                    return Err(anyhow!(
                        "FwpmFilterDeleteById0 (dynamic permit id={}) failed: 0x{:08x}",
                        id,
                        del
                    ));
                }
            }

            let mut new_ids = Vec::new();
            let Some(permit_blobs) = permit_blobs else {
                // Engine paused or WinDivert not active -> leave persistent BLOCK filters exposed!
                return Ok(new_ids);
            };

            for (path, blob) in permit_blobs {
                // Permit IPv4 so WinDivert SOCKET/NETWORK layer can transparently proxy it.
                let name = format!("Antlane Dynamic Permit ({})", path.display());
                let id_v4 = add_app_filter(
                    self.dynamic_engine.0,
                    &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    &name,
                    FWP_ACTION_PERMIT,
                    0,
                    WEIGHT_DYNAMIC_PROXY_PERMIT,
                    blob.0,
                    true,
                    None,
                )?;
                new_ids.push(id_v4);

                // If IPv6 is not blocked by policy, permit v6 too; otherwise keep v6 blocked so Happy Eyeballs uses v4.
                if !block_ipv6_on_proxy {
                    let id_v6 = add_app_filter(
                        self.dynamic_engine.0,
                        &FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                        &name,
                        FWP_ACTION_PERMIT,
                        0,
                        WEIGHT_DYNAMIC_PROXY_PERMIT,
                        blob.0,
                        true,
                        None,
                    )?;
                    new_ids.push(id_v6);
                }
            }

            Ok(new_ids)
        })();

        unsafe {
            match res {
                Ok(new_ids) => {
                    let c = FwpmTransactionCommit0(self.dynamic_engine.0);
                    if c != ERROR_SUCCESS {
                        return Err(anyhow!("FwpmTransactionCommit0 (dynamic) failed: 0x{:08x}", c));
                    }
                    self.dynamic_permit_ids = new_ids;
                    Ok(())
                }
                Err(e) => {
                    FwpmTransactionAbort0(self.dynamic_engine.0);
                    Err(e)
                }
            }
        }
    }

    pub fn list_active_filters() -> Result<Vec<WfpFilterRecord>> {
        let engine = open_engine(false)?;
        enumerate_managed_filters(engine.0, true)
    }

    pub fn has_any_managed_objects() -> Result<bool> {
        let engine = open_engine(false)?;
        if !enumerate_managed_filters(engine.0, true)?.is_empty() {
            return Ok(true);
        }
        Ok(sublayer_exists(engine.0, &ANTLANE_WFP_SUBLAYER_GUID)?
            || provider_exists(engine.0, &ANTLANE_WFP_PROVIDER_GUID)?
            || sublayer_exists(engine.0, &LEGACY_AGENTWALL_WFP_SUBLAYER_GUID)?
            || provider_exists(engine.0, &LEGACY_AGENTWALL_WFP_PROVIDER_GUID)?)
    }

    pub fn unlock_all_persistent() -> Result<WfpCleanupReport> {
        let engine = open_engine(false)?;
        let existing = enumerate_managed_filters(engine.0, true)?;

        let tx = unsafe { FwpmTransactionBegin0(engine.0, 0) };
        if tx != ERROR_SUCCESS {
            return Err(anyhow!("FwpmTransactionBegin0 failed: 0x{:08x}", tx));
        }

        let mut deleted_filters = 0usize;
        let mut deleted_legacy_filters = 0usize;
        let mut dynamic_session_errors: Vec<String> = Vec::new();
        let mut object_delete_errors: Vec<String> = Vec::new();
        let mut sublayer_removed = false;
        let mut provider_removed = false;
        let mut legacy_sublayer_removed = false;
        let mut legacy_provider_removed = false;

        let res: Result<()> = (|| {
            // Phase A: Delete all persistent and boottime filters first (guaranteed removal).
            for rec in existing.iter().filter(|r| r.persistent || r.boottime) {
                let del = unsafe { FwpmFilterDeleteById0(engine.0, rec.filter_id) };
                if del == ERROR_SUCCESS || del == FWP_E_FILTER_NOT_FOUND {
                    if rec.legacy {
                        deleted_legacy_filters += 1;
                    } else {
                        deleted_filters += 1;
                    }
                } else {
                    return Err(anyhow!(
                        "Failed deleting persistent WFP filter id={} ('{}'): 0x{:08x}",
                        rec.filter_id,
                        rec.name,
                        del
                    ));
                }
            }

            // Phase B: Attempt to delete any remaining non-persistent (dynamic) managed filters.
            for rec in existing.iter().filter(|r| !r.persistent && !r.boottime) {
                let del = unsafe { FwpmFilterDeleteById0(engine.0, rec.filter_id) };
                if del == ERROR_SUCCESS || del == FWP_E_FILTER_NOT_FOUND {
                    if rec.legacy {
                        deleted_legacy_filters += 1;
                    } else {
                        deleted_filters += 1;
                    }
                } else if del == FWP_E_WRONG_SESSION {
                    dynamic_session_errors.push(format!(
                        "id={} '{}' (FWP_E_WRONG_SESSION: owned by an active dynamic WFP session)",
                        rec.filter_id, rec.name
                    ));
                } else {
                    return Err(anyhow!(
                        "Failed deleting dynamic WFP filter id={} ('{}'): 0x{:08x}",
                        rec.filter_id,
                        rec.name,
                        del
                    ));
                }
            }

            // Phase C: Delete current and legacy SubLayer & Provider definitions.
            unsafe {
                let s1 = FwpmSubLayerDeleteByKey0(engine.0, &ANTLANE_WFP_SUBLAYER_GUID);
                if s1 == ERROR_SUCCESS {
                    sublayer_removed = true;
                } else if s1 == FWP_E_IN_USE {
                    object_delete_errors
                        .push("Antlane sublayer in use (FWP_E_IN_USE: active session or filter remains)".into());
                } else if s1 != FWP_E_SUBLAYER_NOT_FOUND {
                    object_delete_errors.push(format!("Antlane sublayer delete error 0x{:08x}", s1));
                }

                let p1 = FwpmProviderDeleteByKey0(engine.0, &ANTLANE_WFP_PROVIDER_GUID);
                if p1 == ERROR_SUCCESS {
                    provider_removed = true;
                } else if p1 == FWP_E_IN_USE {
                    object_delete_errors
                        .push("Antlane provider in use (FWP_E_IN_USE: active session or sublayer remains)".into());
                } else if p1 != FWP_E_PROVIDER_NOT_FOUND {
                    object_delete_errors.push(format!("Antlane provider delete error 0x{:08x}", p1));
                }

                let s2 = FwpmSubLayerDeleteByKey0(engine.0, &LEGACY_AGENTWALL_WFP_SUBLAYER_GUID);
                if s2 == ERROR_SUCCESS {
                    legacy_sublayer_removed = true;
                } else if s2 == FWP_E_IN_USE {
                    object_delete_errors.push(
                        "Legacy AgentWall sublayer in use (FWP_E_IN_USE: active session or filter remains)".into(),
                    );
                } else if s2 != FWP_E_SUBLAYER_NOT_FOUND {
                    object_delete_errors
                        .push(format!("Legacy AgentWall sublayer delete error 0x{:08x}", s2));
                }

                let p2 = FwpmProviderDeleteByKey0(engine.0, &LEGACY_AGENTWALL_WFP_PROVIDER_GUID);
                if p2 == ERROR_SUCCESS {
                    legacy_provider_removed = true;
                } else if p2 == FWP_E_IN_USE {
                    object_delete_errors.push(
                        "Legacy AgentWall provider in use (FWP_E_IN_USE: active session or sublayer remains)".into(),
                    );
                } else if p2 != FWP_E_PROVIDER_NOT_FOUND {
                    object_delete_errors
                        .push(format!("Legacy AgentWall provider delete error 0x{:08x}", p2));
                }
            }

            Ok(())
        })();

        unsafe {
            match res {
                Ok(()) => {
                    let c = FwpmTransactionCommit0(engine.0);
                    if c != ERROR_SUCCESS {
                        return Err(anyhow!("FwpmTransactionCommit0 failed: 0x{:08x}", c));
                    }
                }
                Err(e) => {
                    FwpmTransactionAbort0(engine.0);
                    return Err(e);
                }
            }
        }

        // Post-commit BFE verification
        let remaining_filters = enumerate_managed_filters(engine.0, true)?;
        let antlane_sub_left = sublayer_exists(engine.0, &ANTLANE_WFP_SUBLAYER_GUID)?;
        let antlane_prov_left = provider_exists(engine.0, &ANTLANE_WFP_PROVIDER_GUID)?;
        let legacy_sub_left = sublayer_exists(engine.0, &LEGACY_AGENTWALL_WFP_SUBLAYER_GUID)?;
        let legacy_prov_left = provider_exists(engine.0, &LEGACY_AGENTWALL_WFP_PROVIDER_GUID)?;

        if !remaining_filters.is_empty()
            || antlane_sub_left
            || antlane_prov_left
            || legacy_sub_left
            || legacy_prov_left
            || !dynamic_session_errors.is_empty()
            || !object_delete_errors.is_empty()
        {
            let mut details = Vec::new();
            if !remaining_filters.is_empty() {
                let summary: Vec<String> = remaining_filters
                    .iter()
                    .take(10)
                    .map(|f| format!("id={} '{}' [{}]", f.filter_id, f.name, f.layer))
                    .collect();
                details.push(format!(
                    "{} WFP filters still remain in BFE ({})",
                    remaining_filters.len(),
                    summary.join(", ")
                ));
            }
            if !dynamic_session_errors.is_empty() {
                details.push(format!(
                    "dynamic session locks: {} (stop AntlaneService / antlane-service.exe first)",
                    dynamic_session_errors.join("; ")
                ));
            }
            if antlane_sub_left || antlane_prov_left || legacy_sub_left || legacy_prov_left {
                details.push(format!(
                    "remaining BFE definitions: sublayer={}, provider={}, legacy_sublayer={}, legacy_provider={}",
                    antlane_sub_left, antlane_prov_left, legacy_sub_left, legacy_prov_left
                ));
            }
            if !object_delete_errors.is_empty() {
                details.push(object_delete_errors.join("; "));
            }
            return Err(anyhow!(
                "WFP cleanup incomplete after commit: {}",
                details.join(" | ")
            ));
        }

        info!(
            "Emergency unlock removed {} Antlane + {} legacy AgentWall WFP filters (verified 0 remaining)",
            deleted_filters, deleted_legacy_filters
        );

        Ok(WfpCleanupReport {
            deleted_filters,
            deleted_legacy_filters,
            remaining_filters,
            sublayer_removed,
            provider_removed,
            legacy_sublayer_removed,
            legacy_provider_removed,
        })
    }
}

fn open_engine(dynamic: bool) -> Result<WfpEngineHandle> {
    let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
    let mut name_w = wide_literal(if dynamic {
        "Antlane Dynamic Session"
    } else {
        "Antlane Persistent Session"
    });
    session.displayData.name = name_w.as_mut_ptr();
    if dynamic {
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    }

    let mut handle: *mut c_void = std::ptr::null_mut();
    let status = unsafe {
        FwpmEngineOpen0(
            std::ptr::null(),
            RPC_C_AUTHN_WINNT,
            std::ptr::null(),
            &session,
            &mut handle,
        )
    };
    if status != ERROR_SUCCESS || handle.is_null() {
        return Err(anyhow!(
            "FwpmEngineOpen0 failed (dynamic={}, err=0x{:08x}). Ensure elevated privileges and BFE service running.",
            dynamic,
            status
        ));
    }
    Ok(WfpEngineHandle(handle))
}

fn ensure_provider_and_sublayer(engine: *mut c_void) -> Result<()> {
    let tx = unsafe { FwpmTransactionBegin0(engine, 0) };
    if tx != ERROR_SUCCESS {
        return Err(anyhow!("FwpmTransactionBegin0 failed: 0x{:08x}", tx));
    }

    let res: Result<()> = (|| {
        let mut prov_name = wide_literal("Antlane Kill Switch Provider");
        let mut prov_desc = wide_literal("Persistent per-app firewall provider for Antlane");
        let mut provider: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
        provider.providerKey = ANTLANE_WFP_PROVIDER_GUID;
        provider.displayData = FWPM_DISPLAY_DATA0 {
            name: prov_name.as_mut_ptr(),
            description: prov_desc.as_mut_ptr(),
        };
        provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;

        let p_res = unsafe { FwpmProviderAdd0(engine, &provider, std::ptr::null_mut()) };
        if p_res != ERROR_SUCCESS && p_res != FWP_E_ALREADY_EXISTS {
            return Err(anyhow!("FwpmProviderAdd0 failed: 0x{:08x}", p_res));
        }

        let mut sub_name = wide_literal("Antlane Kill Switch SubLayer");
        let mut sub_desc = wide_literal("High-priority sublayer for Antlane Kill Switch");
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sublayer.subLayerKey = ANTLANE_WFP_SUBLAYER_GUID;
        sublayer.displayData = FWPM_DISPLAY_DATA0 {
            name: sub_name.as_mut_ptr(),
            description: sub_desc.as_mut_ptr(),
        };
        sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        sublayer.providerKey = &ANTLANE_WFP_PROVIDER_GUID as *const GUID as *mut GUID;
        sublayer.weight = 0xFFFE;

        let s_res = unsafe { FwpmSubLayerAdd0(engine, &sublayer, std::ptr::null_mut()) };
        if s_res != ERROR_SUCCESS && s_res != FWP_E_ALREADY_EXISTS {
            return Err(anyhow!("FwpmSubLayerAdd0 failed: 0x{:08x}", s_res));
        }

        Ok(())
    })();

    unsafe {
        match res {
            Ok(()) => {
                let c = FwpmTransactionCommit0(engine);
                if c != ERROR_SUCCESS {
                    return Err(anyhow!("FwpmTransactionCommit0 failed: 0x{:08x}", c));
                }
                Ok(())
            }
            Err(e) => {
                FwpmTransactionAbort0(engine);
                Err(e)
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn add_app_filter(
    engine: *mut c_void,
    layer_key: &GUID,
    name: &str,
    action_type: u32,
    flags: u32,
    weight: u8,
    app_blob: *mut FWP_BYTE_BLOB,
    exclude_loopback: bool,
    local_port: Option<u16>,
) -> Result<u64> {
    let mut name_w = wide_literal(name);
    let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(3);

    // Condition 1: ALE_APP_ID == app_blob
    let mut c_app: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
    c_app.fieldKey = FWPM_CONDITION_ALE_APP_ID;
    c_app.matchType = FWP_MATCH_EQUAL;
    c_app.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
    c_app.conditionValue.Anonymous.byteBlob = app_blob;
    conds.push(c_app);

    // Condition 2: Exclude loopback so local IDE RPC (127.0.0.1) works when offline
    if exclude_loopback {
        let mut c_loop: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
        c_loop.fieldKey = FWPM_CONDITION_FLAGS;
        c_loop.matchType = FWP_MATCH_FLAGS_NONE_SET;
        c_loop.conditionValue.r#type = FWP_UINT32;
        c_loop.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
        conds.push(c_loop);
    }

    // Condition 3: Optional local port match (for relay RecvAccept exemption)
    if let Some(port) = local_port {
        let mut c_port: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
        c_port.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
        c_port.matchType = FWP_MATCH_EQUAL;
        c_port.conditionValue.r#type = FWP_UINT16;
        c_port.conditionValue.Anonymous.uint16 = port;
        conds.push(c_port);
    }

    let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
    filter.displayData.name = name_w.as_mut_ptr();
    filter.flags = flags;
    filter.providerKey = &ANTLANE_WFP_PROVIDER_GUID as *const GUID as *mut GUID;
    filter.layerKey = *layer_key;
    filter.subLayerKey = ANTLANE_WFP_SUBLAYER_GUID;
    filter.weight.r#type = FWP_UINT8;
    filter.weight.Anonymous.uint8 = weight;
    filter.numFilterConditions = conds.len() as u32;
    filter.filterCondition = conds.as_mut_ptr();
    filter.action.r#type = action_type;

    let mut filter_id: u64 = 0;
    let status = unsafe { FwpmFilterAdd0(engine, &filter, std::ptr::null_mut(), &mut filter_id) };
    if status != ERROR_SUCCESS {
        return Err(anyhow!(
            "FwpmFilterAdd0 ('{}') failed: 0x{:08x}",
            name,
            status
        ));
    }
    Ok(filter_id)
}

fn add_persistent_direct_filter(
    engine: *mut c_void,
    spec: &WfpPersistentDirectFilterSpec,
    app_blob: *mut FWP_BYTE_BLOB,
) -> Result<u64> {
    let mut name_w = wide_literal(&spec.name);
    // Stack-allocated auxiliary condition payloads live in this outer frame so all raw
    // pointers stored inside `conds` strictly outlive the `FwpmFilterAdd0` FFI call.
    let mut v4_addr_mask: Option<FWP_V4_ADDR_AND_MASK> = None;
    let mut v6_addr_mask: Option<FWP_V6_ADDR_AND_MASK> = None;
    let mut port_range: Option<FWP_RANGE0> = None;

    let extra_port_conds = match &spec.remote_port {
        WfpRemotePortCondition::Any => 0,
        WfpRemotePortCondition::Single(_) | WfpRemotePortCondition::Range { .. } => 1,
        WfpRemotePortCondition::AnyOf(ports) => ports.len(),
    };
    let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(3 + extra_port_conds);

    // Condition 1: ALE_APP_ID == app_blob
    let mut c_app: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
    c_app.fieldKey = FWPM_CONDITION_ALE_APP_ID;
    c_app.matchType = FWP_MATCH_EQUAL;
    c_app.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
    c_app.conditionValue.Anonymous.byteBlob = app_blob;
    conds.push(c_app);

    // Condition 2: Exclude loopback consistently with Weight 1 Kill Switch and Weight 10 Dynamic Permit
    let mut c_loop: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
    c_loop.fieldKey = FWPM_CONDITION_FLAGS;
    c_loop.matchType = FWP_MATCH_FLAGS_NONE_SET;
    c_loop.conditionValue.r#type = FWP_UINT32;
    c_loop.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
    conds.push(c_loop);

    // Condition 3: Optional remote IPv4/IPv6 address & mask/prefix
    match spec.remote_addr {
        WfpRemoteAddrCondition::Any => {}
        WfpRemoteAddrCondition::V4Mask { addr, mask } => {
            let payload = v4_addr_mask.insert(FWP_V4_ADDR_AND_MASK { addr, mask });
            let mut c_addr: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            c_addr.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            c_addr.matchType = FWP_MATCH_EQUAL;
            c_addr.conditionValue.r#type = FWP_V4_ADDR_MASK;
            c_addr.conditionValue.Anonymous.v4AddrMask = payload as *mut FWP_V4_ADDR_AND_MASK;
            conds.push(c_addr);
        }
        WfpRemoteAddrCondition::V6Prefix { addr, prefix_len } => {
            let payload = v6_addr_mask.insert(FWP_V6_ADDR_AND_MASK {
                addr,
                prefixLength: prefix_len,
            });
            let mut c_addr: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            c_addr.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            c_addr.matchType = FWP_MATCH_EQUAL;
            c_addr.conditionValue.r#type = FWP_V6_ADDR_MASK;
            c_addr.conditionValue.Anonymous.v6AddrMask = payload as *mut FWP_V6_ADDR_AND_MASK;
            conds.push(c_addr);
        }
    }

    // Condition 4: Optional remote port / range / multi-port OR
    match &spec.remote_port {
        WfpRemotePortCondition::Any => {}
        WfpRemotePortCondition::Single(port) => {
            let mut c_port: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            c_port.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
            c_port.matchType = FWP_MATCH_EQUAL;
            c_port.conditionValue.r#type = FWP_UINT16;
            c_port.conditionValue.Anonymous.uint16 = *port;
            conds.push(c_port);
        }
        WfpRemotePortCondition::Range { low, high } => {
            let (lo, hi) = if low <= high {
                (*low, *high)
            } else {
                (*high, *low)
            };
            let mut range: FWP_RANGE0 = unsafe { std::mem::zeroed() };
            range.valueLow.r#type = FWP_UINT16;
            range.valueLow.Anonymous.uint16 = lo;
            range.valueHigh.r#type = FWP_UINT16;
            range.valueHigh.Anonymous.uint16 = hi;
            let payload = port_range.insert(range);
            let mut c_port: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            c_port.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
            c_port.matchType = FWP_MATCH_RANGE;
            c_port.conditionValue.r#type = FWP_RANGE_TYPE;
            c_port.conditionValue.Anonymous.rangeValue = payload as *mut FWP_RANGE0;
            conds.push(c_port);
        }
        WfpRemotePortCondition::AnyOf(ports) => {
            // Multiple WFP conditions with the same fieldKey are evaluated as logical OR.
            for &port in ports {
                let mut c_port: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
                c_port.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                c_port.matchType = FWP_MATCH_EQUAL;
                c_port.conditionValue.r#type = FWP_UINT16;
                c_port.conditionValue.Anonymous.uint16 = port;
                conds.push(c_port);
            }
        }
    }

    let layer_key = match spec.layer {
        WfpFilterLayer::ConnectV4 => &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        WfpFilterLayer::ConnectV6 => &FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    };
    let action_type = match spec.action {
        WfpFilterAction::Permit => FWP_ACTION_PERMIT,
        WfpFilterAction::Block => FWP_ACTION_BLOCK,
    };

    let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
    filter.displayData.name = name_w.as_mut_ptr();
    filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
    filter.providerKey = &ANTLANE_WFP_PROVIDER_GUID as *const GUID as *mut GUID;
    filter.layerKey = *layer_key;
    filter.subLayerKey = ANTLANE_WFP_SUBLAYER_GUID;
    filter.weight.r#type = FWP_UINT8;
    filter.weight.Anonymous.uint8 = spec.weight;
    filter.numFilterConditions = conds.len() as u32;
    filter.filterCondition = conds.as_mut_ptr();
    filter.action.r#type = action_type;

    let mut filter_id: u64 = 0;
    let status = unsafe { FwpmFilterAdd0(engine, &filter, std::ptr::null_mut(), &mut filter_id) };
    if status != ERROR_SUCCESS {
        return Err(anyhow!(
            "FwpmFilterAdd0 ('{}') failed: 0x{:08x}",
            spec.name,
            status
        ));
    }
    Ok(filter_id)
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

fn classify_managed_guids(
    sublayer_key: &GUID,
    provider_key: Option<&GUID>,
    include_legacy: bool,
) -> Option<bool> {
    if guid_eq(sublayer_key, &ANTLANE_WFP_SUBLAYER_GUID)
        || provider_key
            .map(|p| guid_eq(p, &ANTLANE_WFP_PROVIDER_GUID))
            .unwrap_or(false)
    {
        return Some(false);
    }
    if include_legacy
        && (guid_eq(sublayer_key, &LEGACY_AGENTWALL_WFP_SUBLAYER_GUID)
            || provider_key
                .map(|p| guid_eq(p, &LEGACY_AGENTWALL_WFP_PROVIDER_GUID))
                .unwrap_or(false))
    {
        return Some(true);
    }
    None
}

fn sublayer_exists(engine: *mut c_void, key: &GUID) -> Result<bool> {
    let mut sublayer: *mut FWPM_SUBLAYER0 = std::ptr::null_mut();
    let status = unsafe { FwpmSubLayerGetByKey0(engine, key, &mut sublayer) };
    if !sublayer.is_null() {
        unsafe {
            let mut raw = sublayer as *mut c_void;
            FwpmFreeMemory0(&mut raw);
        }
    }
    match status {
        ERROR_SUCCESS => Ok(true),
        FWP_E_SUBLAYER_NOT_FOUND => Ok(false),
        other => Err(anyhow!("FwpmSubLayerGetByKey0 failed: 0x{:08x}", other)),
    }
}

fn provider_exists(engine: *mut c_void, key: &GUID) -> Result<bool> {
    let mut provider: *mut FWPM_PROVIDER0 = std::ptr::null_mut();
    let status = unsafe { FwpmProviderGetByKey0(engine, key, &mut provider) };
    if !provider.is_null() {
        unsafe {
            let mut raw = provider as *mut c_void;
            FwpmFreeMemory0(&mut raw);
        }
    }
    match status {
        ERROR_SUCCESS => Ok(true),
        FWP_E_PROVIDER_NOT_FOUND => Ok(false),
        other => Err(anyhow!("FwpmProviderGetByKey0 failed: 0x{:08x}", other)),
    }
}

const MANAGED_WFP_LAYERS: [GUID; 3] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
];

fn enumerate_filters_with_template(
    engine: *mut c_void,
    template: *const FWPM_FILTER_ENUM_TEMPLATE0,
    include_legacy: bool,
    seen_ids: &mut HashSet<u64>,
    records: &mut Vec<WfpFilterRecord>,
) -> Result<()> {
    let mut enum_handle: *mut c_void = std::ptr::null_mut();
    let status = unsafe { FwpmFilterCreateEnumHandle0(engine, template, &mut enum_handle) };
    if status != ERROR_SUCCESS || enum_handle.is_null() {
        return Err(anyhow!("FwpmFilterCreateEnumHandle0 failed: 0x{:08x}", status));
    }

    let enum_guard = WfpEnumHandle {
        engine,
        handle: enum_handle,
    };

    loop {
        let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
        let mut num_returned: u32 = 0;
        let enum_status = unsafe {
            FwpmFilterEnum0(
                engine,
                enum_guard.handle,
                256,
                &mut entries,
                &mut num_returned,
            )
        };
        if enum_status != ERROR_SUCCESS {
            if !entries.is_null() {
                unsafe {
                    let mut raw = entries as *mut c_void;
                    FwpmFreeMemory0(&mut raw);
                }
            }
            return Err(anyhow!("FwpmFilterEnum0 failed: 0x{:08x}", enum_status));
        }

        if num_returned == 0 || entries.is_null() {
            if !entries.is_null() {
                unsafe {
                    let mut raw = entries as *mut c_void;
                    FwpmFreeMemory0(&mut raw);
                }
            }
            break;
        }

        let slice = unsafe { std::slice::from_raw_parts(entries, num_returned as usize) };
        for &filter_ptr in slice {
            if filter_ptr.is_null() {
                continue;
            }
            let filter = unsafe { &*filter_ptr };
            if !seen_ids.insert(filter.filterId) {
                continue;
            }
            let provider_key = if filter.providerKey.is_null() {
                None
            } else {
                Some(unsafe { &*filter.providerKey })
            };
            let Some(legacy) =
                classify_managed_guids(&filter.subLayerKey, provider_key, include_legacy)
            else {
                continue;
            };

            let persistent = (filter.flags & FWPM_FILTER_FLAG_PERSISTENT) != 0;
            let boottime = (filter.flags & FWPM_FILTER_FLAG_BOOTTIME) != 0;
            let dynamic = !persistent && !boottime;
            let weight = if filter.weight.r#type == FWP_UINT8 {
                Some(unsafe { filter.weight.Anonymous.uint8 })
            } else {
                None
            };
            let action = match filter.action.r#type {
                FWP_ACTION_BLOCK => "block".to_string(),
                FWP_ACTION_PERMIT => "permit".to_string(),
                other => format!("0x{:x}", other),
            };
            records.push(WfpFilterRecord {
                filter_id: filter.filterId,
                name: decode_wide_ptr(filter.displayData.name),
                layer: layer_name(&filter.layerKey),
                action,
                persistent,
                boottime,
                dynamic,
                weight,
                legacy,
            });
        }

        unsafe {
            let mut raw = entries as *mut c_void;
            FwpmFreeMemory0(&mut raw);
        }

        if num_returned < 256 {
            break;
        }
    }

    Ok(())
}

fn enumerate_managed_filters(
    engine: *mut c_void,
    include_legacy: bool,
) -> Result<Vec<WfpFilterRecord>> {
    let mut records = Vec::new();
    let mut seen_ids = HashSet::new();

    for layer in MANAGED_WFP_LAYERS {
        let mut template: FWPM_FILTER_ENUM_TEMPLATE0 = unsafe { std::mem::zeroed() };
        template.layerKey = layer;
        template.enumType = FWP_FILTER_ENUM_OVERLAPPING;
        template.flags = FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME | FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED;
        template.actionMask = 0xFFFF_FFFF;

        if let Err(err) = enumerate_filters_with_template(
            engine,
            &template,
            include_legacy,
            &mut seen_ids,
            &mut records,
        ) {
            warn!(
                "Enumerating WFP filters for {} failed ({}), retrying with null template",
                layer_name(&layer),
                err
            );
            enumerate_filters_with_template(
                engine,
                std::ptr::null(),
                include_legacy,
                &mut seen_ids,
                &mut records,
            )?;
            break;
        }
    }

    records.sort_by(|a, b| {
        a.legacy
            .cmp(&b.legacy)
            .then_with(|| (!a.persistent).cmp(&(!b.persistent)))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.layer.cmp(&b.layer))
            .then_with(|| a.filter_id.cmp(&b.filter_id))
    });
    Ok(records)
}

pub fn write_wfp_audit_manifest(
    config_path: &Path,
    target_executables: &[String],
    filters: &[WfpFilterRecord],
) -> Result<()> {
    let manifest_path = config_path
        .parent()
        .map(|p| p.join("wfp-state.json"))
        .unwrap_or_else(|| PathBuf::from("wfp-state.json"));
    if let Some(parent) = manifest_path.parent() {
        std::fs::create_dir_all(parent)?;
        crate::engine::harden_program_data_dir(parent);
    }
    let updated_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let manifest = WfpAuditManifest {
        updated_at_ms,
        provider_guid: guid_to_string(&ANTLANE_WFP_PROVIDER_GUID),
        sublayer_guid: guid_to_string(&ANTLANE_WFP_SUBLAYER_GUID),
        target_executables: target_executables.to_vec(),
        filters: filters.to_vec(),
    };
    let tmp = manifest_path.with_extension(format!("{}.json.tmp", std::process::id()));
    let json = serde_json::to_string_pretty(&manifest)?;
    std::fs::write(&tmp, json)?;
    if let Err(e) = std::fs::rename(&tmp, &manifest_path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    crate::engine::harden_program_data_path(&manifest_path);
    Ok(())
}

fn resolve_target_app_ids<T, F>(targets: &[PathBuf], mut resolver: F) -> Result<Vec<(&Path, T)>>
where
    F: FnMut(&Path) -> Result<T>,
{
    let mut resolved = Vec::with_capacity(targets.len());
    for path in targets {
        let blob = resolver(path)
            .with_context(|| format!("无法为目标程序 {} 获取 WFP App ID", path.display()))?;
        resolved.push((path.as_path(), blob));
    }
    Ok(resolved)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WfpExeDirectBypass {
    pub allow_tailscale: bool,
    pub allow_lan: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpFilterLayer {
    ConnectV4,
    ConnectV6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpFilterAction {
    Permit,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpRemoteAddrCondition {
    Any,
    V4Mask { addr: u32, mask: u32 },
    V6Prefix { addr: [u8; 16], prefix_len: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WfpRemotePortCondition {
    Any,
    Single(u16),
    Range { low: u16, high: u16 },
    /// Multiple `FWP_MATCH_EQUAL` conditions on `FWPM_CONDITION_IP_REMOTE_PORT` (logical OR).
    AnyOf(Vec<u16>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpPersistentDirectFilterSpec {
    pub exe_path: PathBuf,
    pub exe_key: String,
    pub layer: WfpFilterLayer,
    pub action: WfpFilterAction,
    pub weight: u8,
    pub name: String,
    pub remote_addr: WfpRemoteAddrCondition,
    pub remote_port: WfpRemotePortCondition,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WfpPersistentDirectPlan {
    pub filters: Vec<WfpPersistentDirectFilterSpec>,
}

impl WfpPersistentDirectPlan {
    pub fn is_empty(&self) -> bool {
        self.filters.is_empty()
    }

    pub fn len(&self) -> usize {
        self.filters.len()
    }
}

fn lan_port_spec_to_wfp(port: LanPortSpec) -> WfpRemotePortCondition {
    match port {
        LanPortSpec::Any => WfpRemotePortCondition::Any,
        LanPortSpec::Single(p) => WfpRemotePortCondition::Single(p),
        LanPortSpec::Range(low, high) => WfpRemotePortCondition::Range { low, high },
    }
}

/// Builds the pure, deterministic plan of persistent Scheme A direct-bypass WFP filters
/// (Weights 5, 6, 7, 8). Under Scheme B (`allow_during_kill_switch == false`, default),
/// returns an empty plan so Kill Switch locks down all traffic when offline/unhealthy.
pub fn build_persistent_direct_plan(
    config: &AppConfig,
    collection: &WfpTargetsCollection,
    default_gateways: Option<&[Ipv4Addr]>,
) -> WfpPersistentDirectPlan {
    if !config.direct_bypass.allow_during_kill_switch {
        return WfpPersistentDirectPlan::default();
    }

    let compiled_targets = compile_valid_lan_targets(&config.direct_bypass.lan_targets);
    let mut unique_gateways: Vec<Ipv4Addr> = Vec::new();
    if let Some(gws) = default_gateways {
        for &gw in gws {
            if !gw.is_unspecified() && !gw.is_loopback() && !unique_gateways.contains(&gw) {
                unique_gateways.push(gw);
            }
        }
    }
    let defer_wide_v4_cidr =
        config.direct_bypass.exclude_default_gateway && default_gateways.is_none();

    let mut filters = Vec::new();

    for exe_path in &collection.executables {
        let exe_key = normalize_win_path(exe_path);
        let Some(&bypass) = collection.exe_direct_bypass.get(&exe_key) else {
            continue;
        };
        if !bypass.allow_tailscale && !bypass.allow_lan {
            continue;
        }

        // IPv4 (ALE_AUTH_CONNECT_V4)
        let mut added_v4_permit = false;
        if bypass.allow_tailscale {
            filters.push(WfpPersistentDirectFilterSpec {
                exe_path: exe_path.clone(),
                exe_key: exe_key.clone(),
                layer: WfpFilterLayer::ConnectV4,
                action: WfpFilterAction::Permit,
                weight: WEIGHT_PERSISTENT_DIRECT_CIDR_PERMIT,
                name: format!("Antlane DirectBypass Tailscale V4 ({})", exe_path.display()),
                remote_addr: WfpRemoteAddrCondition::V4Mask {
                    addr: TAILSCALE_V4_ADDR,
                    mask: TAILSCALE_V4_MASK,
                },
                remote_port: WfpRemotePortCondition::Any,
            });
            added_v4_permit = true;
        }

        if bypass.allow_lan {
            for target in &compiled_targets {
                let Some((addr, mask)) = target.v4_addr_and_mask() else {
                    continue;
                };
                if !target.is_explicit_host && defer_wide_v4_cidr {
                    continue;
                }
                let weight = if target.is_explicit_host {
                    WEIGHT_PERSISTENT_DIRECT_HOST_PERMIT
                } else {
                    WEIGHT_PERSISTENT_DIRECT_CIDR_PERMIT
                };
                filters.push(WfpPersistentDirectFilterSpec {
                    exe_path: exe_path.clone(),
                    exe_key: exe_key.clone(),
                    layer: WfpFilterLayer::ConnectV4,
                    action: WfpFilterAction::Permit,
                    weight,
                    name: format!(
                        "Antlane DirectBypass LAN {} ({})",
                        target.canonical,
                        exe_path.display()
                    ),
                    remote_addr: WfpRemoteAddrCondition::V4Mask { addr, mask },
                    remote_port: lan_port_spec_to_wfp(target.port),
                });
                added_v4_permit = true;
            }

            if config.direct_bypass.exclude_default_gateway {
                for &gw in &unique_gateways {
                    let covered_by_wide_cidr = compiled_targets
                        .iter()
                        .any(|t| !t.is_explicit_host && t.contains_v4_ip(gw));
                    if covered_by_wide_cidr {
                        filters.push(WfpPersistentDirectFilterSpec {
                            exe_path: exe_path.clone(),
                            exe_key: exe_key.clone(),
                            layer: WfpFilterLayer::ConnectV4,
                            action: WfpFilterAction::Block,
                            weight: WEIGHT_PERSISTENT_GATEWAY_GUARD_BLOCK,
                            name: format!(
                                "Antlane DirectBypass GatewayGuard {} ({})",
                                gw,
                                exe_path.display()
                            ),
                            remote_addr: WfpRemoteAddrCondition::V4Mask {
                                addr: u32::from(gw),
                                mask: u32::MAX,
                            },
                            remote_port: WfpRemotePortCondition::Any,
                        });
                    }
                }
            }
        }

        if added_v4_permit {
            filters.push(WfpPersistentDirectFilterSpec {
                exe_path: exe_path.clone(),
                exe_key: exe_key.clone(),
                layer: WfpFilterLayer::ConnectV4,
                action: WfpFilterAction::Block,
                weight: WEIGHT_PERSISTENT_DNS_GUARD_BLOCK,
                name: format!("Antlane DirectBypass DnsGuard V4 ({})", exe_path.display()),
                remote_addr: WfpRemoteAddrCondition::Any,
                remote_port: WfpRemotePortCondition::AnyOf(vec![
                    DNS_GUARD_PORT_STD,
                    DNS_GUARD_PORT_DOT,
                ]),
            });
        }

        // IPv6 (ALE_AUTH_CONNECT_V6): strictly zero filters when block_ipv6_on_proxy == true.
        if !config.block_ipv6_on_proxy {
            let mut added_v6_permit = false;
            if bypass.allow_tailscale {
                filters.push(WfpPersistentDirectFilterSpec {
                    exe_path: exe_path.clone(),
                    exe_key: exe_key.clone(),
                    layer: WfpFilterLayer::ConnectV6,
                    action: WfpFilterAction::Permit,
                    weight: WEIGHT_PERSISTENT_DIRECT_CIDR_PERMIT,
                    name: format!("Antlane DirectBypass Tailscale V6 ({})", exe_path.display()),
                    remote_addr: WfpRemoteAddrCondition::V6Prefix {
                        addr: TAILSCALE_V6_ADDR,
                        prefix_len: TAILSCALE_V6_PREFIX_LEN,
                    },
                    remote_port: WfpRemotePortCondition::Any,
                });
                added_v6_permit = true;
            }

            if bypass.allow_lan {
                for target in &compiled_targets {
                    let Some((addr, prefix_len)) = target.v6_addr_and_prefix() else {
                        continue;
                    };
                    let weight = if target.is_explicit_host {
                        WEIGHT_PERSISTENT_DIRECT_HOST_PERMIT
                    } else {
                        WEIGHT_PERSISTENT_DIRECT_CIDR_PERMIT
                    };
                    filters.push(WfpPersistentDirectFilterSpec {
                        exe_path: exe_path.clone(),
                        exe_key: exe_key.clone(),
                        layer: WfpFilterLayer::ConnectV6,
                        action: WfpFilterAction::Permit,
                        weight,
                        name: format!(
                            "Antlane DirectBypass LAN {} ({})",
                            target.canonical,
                            exe_path.display()
                        ),
                        remote_addr: WfpRemoteAddrCondition::V6Prefix { addr, prefix_len },
                        remote_port: lan_port_spec_to_wfp(target.port),
                    });
                    added_v6_permit = true;
                }
            }

            if added_v6_permit {
                filters.push(WfpPersistentDirectFilterSpec {
                    exe_path: exe_path.clone(),
                    exe_key: exe_key.clone(),
                    layer: WfpFilterLayer::ConnectV6,
                    action: WfpFilterAction::Block,
                    weight: WEIGHT_PERSISTENT_DNS_GUARD_BLOCK,
                    name: format!("Antlane DirectBypass DnsGuard V6 ({})", exe_path.display()),
                    remote_addr: WfpRemoteAddrCondition::Any,
                    remote_port: WfpRemotePortCondition::AnyOf(vec![
                        DNS_GUARD_PORT_STD,
                        DNS_GUARD_PORT_DOT,
                    ]),
                });
            }
        }
    }

    WfpPersistentDirectPlan { filters }
}

#[derive(Debug, Default, Clone)]
pub struct WfpTargetsCollection {
    pub executables: Vec<PathBuf>,
    pub healthy_permit_executables: Vec<PathBuf>,
    pub exe_direct_bypass: HashMap<String, WfpExeDirectBypass>,
    pub missing_targets: Vec<PathBuf>,
    pub unreadable_dirs: Vec<(PathBuf, String)>,
}

impl WfpTargetsCollection {
    pub fn has_targets_or_failures(&self) -> bool {
        !self.executables.is_empty()
            || !self.missing_targets.is_empty()
            || !self.unreadable_dirs.is_empty()
    }

    pub fn inaccessible_descriptions(&self) -> Vec<String> {
        let mut items: Vec<String> = self
            .missing_targets
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        for (dir, err) in &self.unreadable_dirs {
            items.push(format!("{}（目录枚举失败: {}）", dir.display(), err));
        }
        items
    }
}

fn format_inaccessible_wfp_targets_error(entries: &[String]) -> anyhow::Error {
    anyhow!(
        "以下受保护目标当前不可访问或目录枚举失败，已保留现有 WFP 持久规则以防保护失效: {}",
        entries.join(", ")
    )
}

fn run_wfp_sync_plan<C, FRevoke, FPersist, FPermits>(
    ctx: &mut C,
    engine_enabled: bool,
    windivert_active: bool,
    inaccessible_entries: &[String],
    revoke_dynamic_permits: FRevoke,
    sync_persistent: FPersist,
    sync_dynamic_permits: FPermits,
) -> Result<()>
where
    FRevoke: FnOnce(&mut C) -> Result<()>,
    FPersist: FnOnce(&mut C) -> Result<()>,
    FPermits: FnOnce(&mut C) -> Result<()>,
{
    let pause_mode = !engine_enabled || !windivert_active;
    if pause_mode {
        // Pause / WinDivert-inactive fail-closed invariant:
        // always revoke runtime dynamic permits BEFORE persistent target checks or App ID resolution,
        // so even if a persistent update fails on a missing/unresolvable EXE, permitted apps cannot bypass direct.
        revoke_dynamic_permits(ctx)?;
    }
    if !inaccessible_entries.is_empty() {
        return Err(format_inaccessible_wfp_targets_error(inaccessible_entries));
    }
    sync_persistent(ctx)?;
    if !pause_mode {
        sync_dynamic_permits(ctx)?;
    }
    Ok(())
}

pub fn collect_kill_switch_targets(config: &AppConfig) -> WfpTargetsCollection {
    collect_wfp_sync_targets_with_extra(config, None, None, None, &mut read_dir_entries_std)
}

pub fn collect_wfp_sync_targets(
    config: &AppConfig,
    health: &HashMap<Uuid, ProxyHealthStatus>,
) -> WfpTargetsCollection {
    collect_wfp_sync_targets_with_extra(config, Some(health), None, None, &mut read_dir_entries_std)
}

pub fn collect_wfp_sync_targets_with_blocks(
    config: &AppConfig,
    health: &HashMap<Uuid, ProxyHealthStatus>,
    direct_blocked_rule_ids: &HashSet<Uuid>,
) -> WfpTargetsCollection {
    collect_wfp_sync_targets_with_extra(
        config,
        Some(health),
        Some(direct_blocked_rule_ids),
        None,
        &mut read_dir_entries_std,
    )
}

#[cfg(test)]
fn collect_kill_switch_targets_with<FRead>(
    config: &AppConfig,
    read_dir_fn: &mut FRead,
) -> WfpTargetsCollection
where
    FRead: FnMut(&Path) -> std::io::Result<Vec<std::io::Result<ScannedDirEntry>>>,
{
    collect_wfp_sync_targets_with_extra(config, None, None, None, read_dir_fn)
}

#[cfg(test)]
fn collect_wfp_sync_targets_with<FRead>(
    config: &AppConfig,
    health: Option<&HashMap<Uuid, ProxyHealthStatus>>,
    read_dir_fn: &mut FRead,
) -> WfpTargetsCollection
where
    FRead: FnMut(&Path) -> std::io::Result<Vec<std::io::Result<ScannedDirEntry>>>,
{
    collect_wfp_sync_targets_with_extra(config, health, None, None, read_dir_fn)
}

fn collect_wfp_sync_targets_with_extra<FRead>(
    config: &AppConfig,
    health: Option<&HashMap<Uuid, ProxyHealthStatus>>,
    direct_blocked_rule_ids: Option<&HashSet<Uuid>>,
    extra_protected_exe: Option<&Path>,
    read_dir_fn: &mut FRead,
) -> WfpTargetsCollection
where
    FRead: FnMut(&Path) -> std::io::Result<Vec<std::io::Result<ScannedDirEntry>>>,
{
    let mut executables = Vec::new();
    let mut seen = HashSet::new();
    let mut healthy_permit_executables = Vec::new();
    let mut seen_permits = HashSet::new();
    let mut blocked_exe_keys = HashSet::new();
    let mut exe_direct_bypass: HashMap<String, WfpExeDirectBypass> = HashMap::new();
    let mut missing_targets = Vec::new();
    let mut seen_missing = HashSet::new();
    let mut unreadable_dirs = Vec::new();
    let mut seen_unreadable = HashSet::new();

    for rule in &config.rules {
        if !rule.enabled || rule.has_process_filter() || rule.has_target_scope() {
            continue;
        }
        let is_block = matches!(rule.action, RuleAction::Block);
        if !rule.kill_switch && !is_block {
            continue;
        }
        let mut rule_exes = Vec::new();
        let mut rule_seen = HashSet::new();
        collect_rule_executables_detailed(
            config,
            rule,
            extra_protected_exe,
            &mut rule_exes,
            &mut rule_seen,
            &mut missing_targets,
            &mut seen_missing,
            &mut unreadable_dirs,
            &mut seen_unreadable,
            read_dir_fn,
        );

        let is_ks_proxy = rule.kill_switch && matches!(rule.action, RuleAction::Proxy { .. });
        let rule_direct_blocked =
            direct_blocked_rule_ids.is_some_and(|ids| ids.contains(&rule.id));
        let permit_healthy_proxy = rule.kill_switch
            && !rule_direct_blocked
            && matches!(
                rule.action,
                RuleAction::Proxy { proxy_id }
                    if health
                        .and_then(|h| h.get(&proxy_id))
                        .map(|s| s.healthy)
                        .unwrap_or(false)
            );

        for exe in rule_exes {
            let exe_key = normalize_win_path(&exe);
            if is_block {
                blocked_exe_keys.insert(exe_key.clone());
            } else if is_ks_proxy {
                let rule_bypass = WfpExeDirectBypass {
                    allow_tailscale: rule.bypass_tailscale,
                    allow_lan: rule.bypass_lan_direct,
                };
                exe_direct_bypass
                    .entry(exe_key.clone())
                    .and_modify(|existing| {
                        existing.allow_tailscale &= rule_bypass.allow_tailscale;
                        existing.allow_lan &= rule_bypass.allow_lan;
                    })
                    .or_insert(rule_bypass);
            }
            if permit_healthy_proxy {
                push_unique_exe(exe.clone(), &mut healthy_permit_executables, &mut seen_permits);
            }
            push_unique_exe(exe, &mut executables, &mut seen);
        }
    }

    if !blocked_exe_keys.is_empty() {
        healthy_permit_executables.retain(|p| !blocked_exe_keys.contains(&normalize_win_path(p)));
        for key in &blocked_exe_keys {
            exe_direct_bypass.remove(key);
        }
    }
    exe_direct_bypass.retain(|_, bypass| bypass.allow_tailscale || bypass.allow_lan);

    WfpTargetsCollection {
        executables,
        healthy_permit_executables,
        exe_direct_bypass,
        missing_targets,
        unreadable_dirs,
    }
}

pub fn collect_kill_switch_executables(config: &AppConfig) -> Vec<PathBuf> {
    collect_kill_switch_targets(config).executables
}

pub fn config_has_persistent_wfp_targets(config: &AppConfig) -> bool {
    collect_kill_switch_targets(config).has_targets_or_failures()
}

pub fn config_has_persistent_wfp_targets_with_extra(
    config: &AppConfig,
    extra_protected_exe: Option<&Path>,
) -> bool {
    collect_wfp_sync_targets_with_extra(
        config,
        None,
        None,
        extra_protected_exe,
        &mut read_dir_entries_std,
    )
    .has_targets_or_failures()
}

fn collect_rule_executables_detailed<FRead>(
    config: &AppConfig,
    rule: &AppRule,
    extra_protected_exe: Option<&Path>,
    out: &mut Vec<PathBuf>,
    seen: &mut HashSet<String>,
    missing: &mut Vec<PathBuf>,
    seen_missing: &mut HashSet<String>,
    unreadable_dirs: &mut Vec<(PathBuf, String)>,
    seen_unreadable: &mut HashSet<String>,
    read_dir_fn: &mut FRead,
) where
    FRead: FnMut(&Path) -> std::io::Result<Vec<std::io::Result<ScannedDirEntry>>>,
{
    if rule.has_process_filter() || rule.has_target_scope() {
        return;
    }
    match rule.match_mode {
        MatchMode::ExecutablePath => {
            let path = PathBuf::from(&rule.pattern);
            if is_protected_executable_with_extra(&path, extra_protected_exe) {
                warn!(
                    "Skipping WFP kill switch for protected executable {}",
                    path.display()
                );
                return;
            }
            if path.is_file() {
                push_unique_exe(path.clone(), out, seen);
            } else {
                push_unique_exe(path.clone(), missing, seen_missing);
            }
            if config.scan_app_dir_for_kill_switch && rule.include_children {
                if let Some(parent) = path.parent() {
                    maybe_scan_executable_siblings(
                        parent,
                        extra_protected_exe,
                        out,
                        seen,
                        unreadable_dirs,
                        seen_unreadable,
                        read_dir_fn,
                        is_unsafe_sibling_scan_dir,
                    );
                }
            }
        }
        MatchMode::DirectoryPrefix => {
            let dir = PathBuf::from(&rule.pattern);
            if is_unsafe_scan_dir(&dir) {
                warn!(
                    "Skipping WFP directory scan for unsafe shared/system directory {}",
                    dir.display()
                );
            } else if dir.is_dir() {
                let cap = out.len() + 64;
                scan_dir_exes_with(
                    &dir,
                    cap,
                    4,
                    extra_protected_exe,
                    out,
                    seen,
                    unreadable_dirs,
                    seen_unreadable,
                    read_dir_fn,
                );
            } else {
                push_unique_exe(dir, missing, seen_missing);
            }
        }
        MatchMode::ProcessName => {
            // ProcessName-only rules cannot safely resolve arbitrary disk paths for persistent WFP blocks
            // unless matched dynamically while service runs.
        }
        MatchMode::PackageFamily => {
            let dirs = crate::process_tree::resolve_package_family_install_dirs(&rule.pattern);
            if dirs.is_empty() {
                push_unique_exe(PathBuf::from(&rule.pattern), missing, seen_missing);
            } else {
                collect_package_family_dirs_executables(
                    &dirs,
                    extra_protected_exe,
                    out,
                    seen,
                    missing,
                    seen_missing,
                    unreadable_dirs,
                    seen_unreadable,
                    read_dir_fn,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_package_family_dirs_executables<FRead>(
    dirs: &[PathBuf],
    extra_protected_exe: Option<&Path>,
    out: &mut Vec<PathBuf>,
    seen: &mut HashSet<String>,
    missing: &mut Vec<PathBuf>,
    seen_missing: &mut HashSet<String>,
    unreadable_dirs: &mut Vec<(PathBuf, String)>,
    seen_unreadable: &mut HashSet<String>,
    read_dir_fn: &mut FRead,
) where
    FRead: FnMut(&Path) -> std::io::Result<Vec<std::io::Result<ScannedDirEntry>>>,
{
    for dir in dirs {
        if is_unsafe_scan_dir(dir) {
            warn!(
                "Skipping WFP directory scan for unsafe MSIX install directory {}",
                dir.display()
            );
        } else if dir.is_dir() {
            for entry_exe in extract_appx_manifest_executables(dir, extra_protected_exe) {
                push_unique_exe(entry_exe, out, seen);
            }
            let cap = out.len() + 128;
            scan_dir_exes_with(
                dir,
                cap,
                6,
                extra_protected_exe,
                out,
                seen,
                unreadable_dirs,
                seen_unreadable,
                read_dir_fn,
            );
        } else {
            push_unique_exe(dir.clone(), missing, seen_missing);
        }
    }
}

pub(crate) fn snapshot_package_family_executables_in_dirs(
    dirs: &[PathBuf],
    extra_protected_exe: Option<&Path>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut missing = Vec::new();
    let mut seen_missing = HashSet::new();
    let mut unreadable_dirs = Vec::new();
    let mut seen_unreadable = HashSet::new();
    collect_package_family_dirs_executables(
        dirs,
        extra_protected_exe,
        &mut out,
        &mut seen,
        &mut missing,
        &mut seen_missing,
        &mut unreadable_dirs,
        &mut seen_unreadable,
        &mut read_dir_entries_std,
    );
    let mut keys: Vec<String> = out.iter().map(|p| normalize_win_path(p)).collect();
    keys.sort();
    keys.dedup();
    keys
}

/// Returns the sorted unique set of normalized executable paths currently discoverable
/// for a `PackageFamily` rule, so deployment watches detect executables written after
/// the version directory itself already appeared.
pub(crate) fn snapshot_package_family_executables(
    pattern: &str,
    extra_protected_exe: Option<&Path>,
) -> Vec<String> {
    let dirs = crate::process_tree::resolve_package_family_install_dirs(pattern);
    snapshot_package_family_executables_in_dirs(&dirs, extra_protected_exe)
}

fn extract_xml_attr_ci(tag_inner: &str, attr_name: &str) -> Option<String> {
    let lower = tag_inner.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let target = attr_name.as_bytes();
    let mut pos = 0usize;
    while let Some(rel_idx) = lower[pos..].find(attr_name) {
        let start = pos + rel_idx;
        let boundary_before = start == 0 || bytes[start - 1].is_ascii_whitespace();
        let after_name = start + target.len();
        if boundary_before {
            let mut cur = after_name;
            while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                cur += 1;
            }
            if cur < bytes.len() && bytes[cur] == b'=' {
                cur += 1;
                while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                    cur += 1;
                }
                if cur < bytes.len() && (bytes[cur] == b'"' || bytes[cur] == b'\'') {
                    let quote = bytes[cur];
                    let val_start = cur + 1;
                    if let Some(val_end_rel) = tag_inner.as_bytes()[val_start..]
                        .iter()
                        .position(|&b| b == quote)
                    {
                        return Some(tag_inner[val_start..val_start + val_end_rel].to_string());
                    }
                }
            }
        }
        pos = after_name;
    }
    None
}

fn extract_appx_manifest_executables(
    install_dir: &Path,
    extra_protected_exe: Option<&Path>,
) -> Vec<PathBuf> {
    let manifest_path = install_dir.join("AppxManifest.xml");
    let Ok(meta) = std::fs::metadata(&manifest_path) else {
        return Vec::new();
    };
    if !meta.is_file() || meta.len() > 512 * 1024 {
        return Vec::new();
    }
    let Ok(content) = std::fs::read_to_string(&manifest_path) else {
        return Vec::new();
    };

    let Ok(canon_dir) = std::fs::canonicalize(install_dir) else {
        return Vec::new();
    };
    let canon_dir_prefix = format!("{}\\", normalize_win_path(&canon_dir).trim_end_matches('\\'));

    let mut result = Vec::new();
    let mut seen = HashSet::new();
    let mut rest = content.as_str();
    while let Some(open_idx) = rest.find('<') {
        rest = &rest[open_idx + 1..];
        let Some(close_idx) = rest.find('>') else {
            break;
        };
        let tag_inner = &rest[..close_idx];
        rest = &rest[close_idx + 1..];

        let trimmed = tag_inner.trim_start();
        let tag_name = trimmed
            .split(|c: char| c.is_ascii_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        let local_name = tag_name.rsplit(':').next().unwrap_or(tag_name);
        if !local_name.eq_ignore_ascii_case("application") {
            continue;
        }
        let Some(raw_exec) = extract_xml_attr_ci(trimmed, "executable") else {
            continue;
        };
        if raw_exec.contains(':') {
            continue;
        }
        let mut rel = raw_exec.trim().replace('/', "\\");
        while let Some(stripped) = rel.strip_prefix(".\\") {
            rel = stripped.to_string();
        }
        let rel = rel.trim_start_matches('\\');
        if rel.is_empty()
            || !rel.to_ascii_lowercase().ends_with(".exe")
            || rel.chars().any(|c| c.is_control())
        {
            continue;
        }
        let rel_path = Path::new(rel);
        if has_parent_traversal(rel_path)
            || is_absolute_win_path(rel_path)
            || !rel_path
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
        {
            continue;
        }
        let candidate = install_dir.join(rel_path);
        let Ok(cand_meta) = std::fs::symlink_metadata(&candidate) else {
            continue;
        };
        if cand_meta.file_type().is_symlink() || !cand_meta.is_file() {
            continue;
        }
        let Ok(canon_cand) = std::fs::canonicalize(&candidate) else {
            continue;
        };
        if !normalize_win_path(&canon_cand).starts_with(&canon_dir_prefix) {
            continue;
        }
        if is_protected_executable_with_extra(&canon_cand, extra_protected_exe) {
            continue;
        }
        let key = normalize_win_path(&candidate);
        if seen.insert(key) {
            result.push(candidate);
        }
    }
    result
}

fn push_unique_exe(path: PathBuf, out: &mut Vec<PathBuf>, seen: &mut HashSet<String>) {
    let key = normalize_win_path(&path);
    if seen.insert(key) {
        out.push(path);
    }
}

pub fn normalize_win_path(path: &Path) -> String {
    let mut raw = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    if let Some(rest) = raw.strip_prefix("\\\\?\\unc\\") {
        raw = format!("\\\\{rest}");
    } else if let Some(rest) = raw.strip_prefix("\\\\?\\") {
        raw = rest.to_string();
    } else if let Some(rest) = raw.strip_prefix("\\\\.\\") {
        raw = rest.to_string();
    }

    let bytes = raw.as_bytes();
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'\\')
    {
        let drive = &raw[..2];
        let rest = &raw[2..];
        let mut stack: Vec<&str> = Vec::new();
        for seg in rest.split('\\') {
            match seg {
                "" | "." => {}
                ".." => {
                    stack.pop();
                }
                s => stack.push(s),
            }
        }
        if stack.is_empty() {
            drive.to_string()
        } else {
            format!("{drive}\\{}", stack.join("\\"))
        }
    } else if let Some(unc_body) = raw.strip_prefix("\\\\") {
        let mut parts = unc_body.split('\\').filter(|p| !p.is_empty());
        let Some(server) = parts.next() else {
            return "\\\\".to_string();
        };
        let Some(share) = parts.next() else {
            return format!("\\\\{server}");
        };
        let mut stack: Vec<&str> = Vec::new();
        for seg in parts {
            match seg {
                "" | "." => {}
                ".." => {
                    stack.pop();
                }
                s => stack.push(s),
            }
        }
        if stack.is_empty() {
            format!("\\\\{server}\\{share}")
        } else {
            format!("\\\\{server}\\{share}\\{}", stack.join("\\"))
        }
    } else {
        let mut stack: Vec<&str> = Vec::new();
        for seg in raw.split('\\') {
            match seg {
                "" | "." => {}
                ".." => {
                    if stack.last().copied() == Some("..") || stack.is_empty() {
                        stack.push("..");
                    } else {
                        stack.pop();
                    }
                }
                s => stack.push(s),
            }
        }
        stack.join("\\")
    }
}

pub fn is_absolute_win_path(path: &Path) -> bool {
    let norm = normalize_win_path(path);
    let b = norm.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
        return true;
    }
    if let Some(unc_body) = norm.strip_prefix("\\\\") {
        let parts: Vec<&str> = unc_body.split('\\').filter(|p| !p.is_empty()).collect();
        return parts.len() >= 2;
    }
    false
}

pub fn has_parent_traversal(path: &Path) -> bool {
    let raw = path.to_string_lossy().replace('/', "\\");
    raw.split('\\').any(|seg| seg == "..")
}

fn is_protected_executable_lexical(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
        let lower = name.to_ascii_lowercase();
        if PROTECTED_EXE_NAMES.contains(&lower.as_str()) {
            return true;
        }
    }
    let norm_target = normalize_win_path(path);
    if let Some(name) = norm_target.rsplit('\\').next() {
        if PROTECTED_EXE_NAMES.contains(&name) {
            return true;
        }
    }
    if let Ok(self_exe) = std::env::current_exe() {
        if norm_target == normalize_win_path(&self_exe) {
            return true;
        }
    }
    false
}

pub fn is_protected_executable(path: &Path) -> bool {
    if is_protected_executable_lexical(path) {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(path) {
        if is_protected_executable_lexical(&canon) {
            return true;
        }
    }
    false
}

pub fn is_protected_executable_with_extra(path: &Path, extra_protected_exe: Option<&Path>) -> bool {
    if is_protected_executable(path) {
        return true;
    }
    if let Some(extra) = extra_protected_exe {
        let extra_norm = normalize_win_path(extra);
        if !extra_norm.is_empty() && normalize_win_path(path) == extra_norm {
            return true;
        }
        if let (Ok(c1), Ok(c2)) = (std::fs::canonicalize(path), std::fs::canonicalize(extra)) {
            if normalize_win_path(&c1) == normalize_win_path(&c2) {
                return true;
            }
        }
    }
    false
}

pub fn is_unsafe_scan_dir(dir: &Path) -> bool {
    if is_unsafe_scan_dir_lexical(dir) {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(dir) {
        if is_unsafe_scan_dir_lexical(&canon) {
            return true;
        }
    }
    false
}

/// Returns `true` for shared CLI shim / package-manager bin directories where unrelated
/// executables live side-by-side (e.g., `%USERPROFILE%\.local\bin`, `.cargo\bin`,
/// `%LOCALAPPDATA%\Volta\bin`, `npm`, `scoop\shims`). Used to skip sibling WFP Kill Switch
/// scans without blocking explicit rules targeting a single executable inside those folders.
pub fn is_shared_cli_bin_dir(dir: &Path) -> bool {
    if is_shared_cli_bin_dir_single(dir) {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(dir) {
        if is_shared_cli_bin_dir_single(&canon) {
            return true;
        }
    }
    false
}

fn is_shared_cli_bin_dir_single(dir: &Path) -> bool {
    let trimmed = normalize_win_path(dir);
    if trimmed.is_empty() {
        return false;
    }
    if is_shared_cli_bin_dir_lexical(dir) {
        return true;
    }
    if get_registry_shared_cli_bin_dirs().contains(&trimmed) {
        return true;
    }
    has_shared_cli_bin_fs_markers(dir)
}

/// Returns `true` when scanning siblings of an `ExecutablePath` rule would risk locking
/// unrelated system, shared-folder, or shared CLI bin executables into persistent WFP rules.
pub fn is_unsafe_sibling_scan_dir(dir: &Path) -> bool {
    is_unsafe_scan_dir(dir) || is_shared_cli_bin_dir(dir)
}

const SHARED_CLI_ENV_SUB_CHECKS: &[(&str, &[&str])] = &[
    (
        "USERPROFILE",
        &[
            r".local\bin",
            r".cargo\bin",
            r".bun\bin",
            r".deno\bin",
            r".volta\bin",
            r".dotnet\tools",
            r".pyenv\pyenv-win\shims",
            r".local\share\mise\shims",
            r"go\bin",
            r"scoop\shims",
        ],
    ),
    ("APPDATA", &["npm"]),
    (
        "LOCALAPPDATA",
        &[
            "pnpm",
            r"yarn\bin",
            r"volta\bin",
            r"mise\shims",
            r"microsoft\winget\links",
            r"microsoft\windowsapps",
        ],
    ),
    ("ProgramData", &[r"chocolatey\bin", r"scoop\shims"]),
    ("CARGO_HOME", &["bin"]),
    ("SCOOP", &["shims"]),
    ("SCOOP_GLOBAL", &["shims"]),
    ("GOPATH", &["bin"]),
    ("BUN_INSTALL", &["bin"]),
    ("DENO_INSTALL", &["bin"]),
    ("VOLTA_HOME", &["bin"]),
    ("ChocolateyInstall", &["bin"]),
];

const SHARED_CLI_ENV_EXACT_VARS: &[&str] = &["NPM_CONFIG_PREFIX", "PNPM_HOME"];

const SHARED_CLI_REGISTRY_QUERY_VARS: &[&str] = &[
    "CARGO_HOME",
    "SCOOP",
    "SCOOP_GLOBAL",
    "GOPATH",
    "BUN_INSTALL",
    "DENO_INSTALL",
    "VOLTA_HOME",
    "ChocolateyInstall",
    "NPM_CONFIG_PREFIX",
    "PNPM_HOME",
    "LOCALAPPDATA",
    "APPDATA",
    "ProgramData",
    "SystemDrive",
];

const MAX_REG_ENV_STRING_BYTES: u32 = 8 * 1024;
const MAX_ENV_EXPANSION_LEN: usize = 4096;
const MAX_ENV_EXPANSION_DEPTH: usize = 8;

fn is_valid_reg_env_byte_len(len: u32) -> bool {
    len > 0 && len <= MAX_REG_ENV_STRING_BYTES
}

fn push_bounded(out: &mut String, slice: &str) -> Option<()> {
    if out.len().checked_add(slice.len())? > MAX_ENV_EXPANSION_LEN {
        return None;
    }
    out.push_str(slice);
    Some(())
}

fn expand_windows_env_tokens_inner(
    input: &str,
    lookup: &HashMap<String, String>,
    visiting: &mut HashSet<String>,
    depth: usize,
    out: &mut String,
) -> Option<()> {
    if depth > MAX_ENV_EXPANSION_DEPTH || input.len() > MAX_ENV_EXPANSION_LEN {
        return None;
    }
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        push_bounded(out, &rest[..start])?;
        let after_start = &rest[start + 1..];
        let end = after_start.find('%')?;
        let token = &after_start[..end];
        if token.is_empty() {
            return None;
        }
        let key = token.to_ascii_lowercase();
        let val = lookup.get(&key)?;
        if !visiting.insert(key.clone()) {
            return None;
        }
        let nested_res = expand_windows_env_tokens_inner(val, lookup, visiting, depth + 1, out);
        visiting.remove(&key);
        nested_res?;
        rest = &after_start[end + 1..];
    }
    push_bounded(out, rest)
}

fn expand_windows_env_tokens(
    raw: &str,
    lookup: &HashMap<String, String>,
    root_key: Option<&str>,
) -> Option<String> {
    if raw.len() > MAX_ENV_EXPANSION_LEN {
        return None;
    }
    let mut visiting = HashSet::new();
    if let Some(root) = root_key {
        let lower = root.trim().to_ascii_lowercase();
        if !lower.is_empty() {
            visiting.insert(lower);
        }
    }
    let mut out = String::with_capacity(raw.len().min(MAX_ENV_EXPANSION_LEN));
    expand_windows_env_tokens_inner(raw, lookup, &mut visiting, 0, &mut out)?;
    Some(out)
}

fn collect_shared_cli_bin_dirs_from_env_entries<'a>(
    entries: impl Iterator<Item = (&'a str, &'a str)>,
    profile_dir: Option<&str>,
) -> HashSet<String> {
    let mut raw_map: HashMap<String, String> = HashMap::new();
    let mut lookup: HashMap<String, String> = HashMap::new();

    if let Some(pd) = std::env::var_os("ProgramData") {
        let s = pd.to_string_lossy().into_owned();
        let trimmed = s.trim();
        if !trimmed.is_empty() && trimmed.len() <= MAX_ENV_EXPANSION_LEN {
            lookup.insert("programdata".to_string(), trimmed.to_string());
        }
    } else {
        lookup.insert("programdata".to_string(), r"C:\ProgramData".to_string());
    }

    if let Some(sd) = std::env::var_os("SystemDrive") {
        let s = sd.to_string_lossy().into_owned();
        let trimmed = s.trim();
        if !trimmed.is_empty() && trimmed.len() <= MAX_ENV_EXPANSION_LEN {
            lookup.insert("systemdrive".to_string(), trimmed.to_string());
        }
    } else if let Some(prof) = profile_dir {
        let b = prof.trim().as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            lookup.insert("systemdrive".to_string(), prof.trim()[..2].to_string());
        } else {
            lookup.insert("systemdrive".to_string(), "C:".to_string());
        }
    } else {
        lookup.insert("systemdrive".to_string(), "C:".to_string());
    }

    if let Some(prof) = profile_dir {
        let prof_trimmed = prof.trim();
        if !prof_trimmed.is_empty() && prof_trimmed.len() <= MAX_ENV_EXPANSION_LEN {
            if let Some(expanded_prof) =
                expand_windows_env_tokens(prof_trimmed, &lookup, Some("userprofile"))
            {
                let expanded_trimmed = expanded_prof.trim();
                if !expanded_trimmed.is_empty() && !normalize_win_path(Path::new(expanded_trimmed)).is_empty()
                {
                    let prof_path = Path::new(expanded_trimmed);
                    let local_app_data = prof_path
                        .join("AppData")
                        .join("Local")
                        .to_string_lossy()
                        .into_owned();
                    let roaming_app_data = prof_path
                        .join("AppData")
                        .join("Roaming")
                        .to_string_lossy()
                        .into_owned();

                    lookup.insert("userprofile".to_string(), expanded_trimmed.to_string());
                    raw_map
                        .entry("userprofile".to_string())
                        .or_insert_with(|| expanded_trimmed.to_string());
                    lookup.insert("localappdata".to_string(), local_app_data.clone());
                    raw_map
                        .entry("localappdata".to_string())
                        .or_insert(local_app_data);
                    lookup.insert("appdata".to_string(), roaming_app_data.clone());
                    raw_map
                        .entry("appdata".to_string())
                        .or_insert(roaming_app_data);
                }
            }
        }
    }

    for (k, v) in entries {
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if key.is_empty() || val.is_empty() || val.len() > MAX_ENV_EXPANSION_LEN {
            continue;
        }
        raw_map.insert(key.clone(), val.to_string());
        lookup.insert(key, val.to_string());
    }

    let mut dirs = HashSet::new();
    for (var, rels) in SHARED_CLI_ENV_SUB_CHECKS {
        let Some(raw_val) = raw_map.get(&var.to_ascii_lowercase()) else {
            continue;
        };
        let Some(expanded) = expand_windows_env_tokens(raw_val, &lookup, Some(var)) else {
            continue;
        };
        let base = Path::new(expanded.trim());
        if normalize_win_path(base).is_empty() {
            continue;
        }
        for rel in *rels {
            let norm = normalize_win_path(&base.join(rel));
            if !norm.is_empty() {
                dirs.insert(norm);
            }
        }
    }

    for var in SHARED_CLI_ENV_EXACT_VARS {
        let Some(raw_val) = raw_map.get(&var.to_ascii_lowercase()) else {
            continue;
        };
        let Some(expanded) = expand_windows_env_tokens(raw_val, &lookup, Some(var)) else {
            continue;
        };
        let norm = normalize_win_path(Path::new(expanded.trim()));
        if !norm.is_empty() {
            dirs.insert(norm);
        }
    }

    dirs
}

struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

fn read_reg_env_string(hkey: HKEY, name: &str) -> Option<String> {
    let name_w = wide_literal(name);
    let mut reg_type: REG_VALUE_TYPE = 0;
    let mut data_len: u32 = 0;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            std::ptr::null_mut(),
            &mut data_len,
        )
    };
    if rc != ERROR_SUCCESS
        || !is_valid_reg_env_byte_len(data_len)
        || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ)
    {
        return None;
    }
    let u16_len = (data_len as usize).div_ceil(2);
    let mut buf = vec![0u16; u16_len];
    let mut actual_len = (buf.len() * 2) as u32;
    let rc2 = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            buf.as_mut_ptr() as *mut u8,
            &mut actual_len,
        )
    };
    if rc2 != ERROR_SUCCESS
        || !is_valid_reg_env_byte_len(actual_len)
        || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ)
    {
        return None;
    }
    let used_u16 = (actual_len as usize / 2).min(buf.len());
    let s = String::from_utf16_lossy(&buf[..used_u16])
        .trim_end_matches('\0')
        .trim()
        .to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn read_reg_env_entries_from_key(hkey: HKEY) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for &var in SHARED_CLI_REGISTRY_QUERY_VARS {
        if let Some(val) = read_reg_env_string(hkey, var) {
            out.push((var.to_string(), val));
        }
    }
    out
}

fn collect_registry_shared_cli_bin_dirs() -> HashSet<String> {
    let mut dirs = HashSet::new();

    // Trust boundary: read ONLY Admin/SYSTEM-owned HKLM sources (never user-writable
    // HKEY_USERS\<SID>\Environment hives). Both sources are also available at boot before
    // any interactive user logs in.

    // 1. Machine-wide admin-configured environment variables
    let machine_env_path =
        wide_literal(r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment");
    let mut machine_hkey: HKEY = std::ptr::null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            machine_env_path.as_ptr(),
            0,
            KEY_READ,
            &mut machine_hkey,
        )
    } == ERROR_SUCCESS
        && !machine_hkey.is_null()
    {
        let _guard = RegKeyGuard(machine_hkey);
        let entries = read_reg_env_entries_from_key(machine_hkey);
        let refs = entries.iter().map(|(k, v)| (k.as_str(), v.as_str()));
        dirs.extend(collect_shared_cli_bin_dirs_from_env_entries(refs, None));
    }

    // 2. Machine-registered user profile directories (fixed default CLI bin subdirs only)
    let profile_list_path =
        wide_literal(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList");
    let mut profile_list_hkey: HKEY = std::ptr::null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            profile_list_path.as_ptr(),
            0,
            KEY_READ,
            &mut profile_list_hkey,
        )
    } == ERROR_SUCCESS
        && !profile_list_hkey.is_null()
    {
        let _list_guard = RegKeyGuard(profile_list_hkey);
        let mut idx = 0u32;
        loop {
            let mut sub_buf = [0u16; 256];
            let mut sub_len = sub_buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    profile_list_hkey,
                    idx,
                    sub_buf.as_mut_ptr(),
                    &mut sub_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if rc == ERROR_NO_MORE_ITEMS || idx >= 256 {
                break;
            }
            idx += 1;
            if rc != ERROR_SUCCESS || sub_len == 0 {
                continue;
            }
            let sid = String::from_utf16_lossy(&sub_buf[..sub_len as usize]);
            if !sid.starts_with("S-1-5-21-") {
                continue;
            }
            let sid_w = wide_literal(&sid);
            let mut profile_hkey: HKEY = std::ptr::null_mut();
            if unsafe {
                RegOpenKeyExW(
                    profile_list_hkey,
                    sid_w.as_ptr(),
                    0,
                    KEY_READ,
                    &mut profile_hkey,
                )
            } == ERROR_SUCCESS
                && !profile_hkey.is_null()
            {
                let _guard = RegKeyGuard(profile_hkey);
                if let Some(profile_dir) = read_reg_env_string(profile_hkey, "ProfileImagePath") {
                    dirs.extend(collect_shared_cli_bin_dirs_from_env_entries(
                        std::iter::empty(),
                        Some(&profile_dir),
                    ));
                }
            }
        }
    }

    dirs
}

fn get_registry_shared_cli_bin_dirs() -> HashSet<String> {
    static CACHE: OnceLock<Mutex<Option<(Instant, HashSet<String>)>>> = OnceLock::new();
    const CACHE_TTL: Duration = Duration::from_secs(30);

    let cache = CACHE.get_or_init(|| Mutex::new(None));
    let now = Instant::now();
    if let Ok(guard) = cache.lock() {
        if let Some((ts, ref cached)) = *guard {
            if now.saturating_duration_since(ts) < CACHE_TTL {
                return cached.clone();
            }
        }
    }

    let fresh = collect_registry_shared_cli_bin_dirs();
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((now, fresh.clone()));
    }
    fresh
}

/// Lightweight O(1) marker-file checks for custom-drive shared CLI bin directories
/// when neither path heuristics nor registry environment variables match.
fn has_shared_cli_bin_fs_markers(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    if dir.join("volta-shim.exe").is_file() || dir.join("npm.cmd").is_file() {
        return true;
    }
    if (dir.join("pnpm.cmd").is_file() || dir.join("pnpm.exe").is_file())
        && dir.join("global").is_dir()
    {
        return true;
    }
    let dir_name_lower = dir
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());
    match dir_name_lower.as_deref() {
        Some("bin") => {
            if dir.join("choco.exe").is_file()
                || (dir.join("bun.exe").is_file() && dir.join("bunx.exe").is_file())
            {
                return true;
            }
            if let Some(parent) = dir.parent() {
                if parent.join(".crates2.json").is_file()
                    || parent.join(".crates.toml").is_file()
                    || parent.join("pkg").join("mod").is_dir()
                {
                    return true;
                }
            }
        }
        Some("shims") => {
            if dir.join("scoop.ps1").is_file()
                || dir.join("scoop.cmd").is_file()
                || dir.join("scoop.shim").is_file()
                || dir.join("pyenv.bat").is_file()
                || dir.join("pyenv.cmd").is_file()
                || dir.join("mise.exe").is_file()
            {
                return true;
            }
        }
        _ => {}
    }
    false
}

fn is_shared_cli_bin_dir_lexical(dir: &Path) -> bool {
    let trimmed = normalize_win_path(dir);
    if trimmed.is_empty() {
        return false;
    }

    if let Some((_, rest)) = trimmed.split_once(':') {
        if let Some(user_rel) = rest.strip_prefix("\\users\\") {
            let parts: Vec<&str> = user_rel.split('\\').filter(|p| !p.is_empty()).collect();
            if parts.len() >= 2 {
                let sub = parts[1..].join("\\");
                if matches!(
                    sub.as_str(),
                    ".local\\bin"
                        | ".cargo\\bin"
                        | ".bun\\bin"
                        | ".deno\\bin"
                        | ".volta\\bin"
                        | ".dotnet\\tools"
                        | ".pyenv\\pyenv-win\\shims"
                        | ".local\\share\\mise\\shims"
                        | "go\\bin"
                        | "scoop\\shims"
                        | "appdata\\roaming\\npm"
                        | "appdata\\local\\pnpm"
                        | "appdata\\local\\yarn\\bin"
                        | "appdata\\local\\volta\\bin"
                        | "appdata\\local\\mise\\shims"
                        | "appdata\\local\\microsoft\\winget\\links"
                        | "appdata\\local\\microsoft\\windowsapps"
                ) {
                    return true;
                }
            }
        }
        if matches!(
            rest,
            "\\programdata\\chocolatey\\bin" | "\\programdata\\scoop\\shims" | "\\scoop\\shims"
        ) {
            return true;
        }
    }

    for (var, rels) in SHARED_CLI_ENV_SUB_CHECKS {
        if let Some(val) = std::env::var_os(var) {
            let base = Path::new(&val);
            if normalize_win_path(base).is_empty() {
                continue;
            }
            for rel in *rels {
                if trimmed == normalize_win_path(&base.join(rel)) {
                    return true;
                }
            }
        }
    }

    for var in SHARED_CLI_ENV_EXACT_VARS {
        if let Some(val) = std::env::var_os(var) {
            let norm = normalize_win_path(Path::new(&val));
            if !norm.is_empty() && trimmed == norm {
                return true;
            }
        }
    }

    false
}

#[allow(clippy::too_many_arguments)]
fn maybe_scan_executable_siblings<FRead, FUnsafe>(
    parent: &Path,
    extra_protected_exe: Option<&Path>,
    out: &mut Vec<PathBuf>,
    seen: &mut HashSet<String>,
    unreadable_dirs: &mut Vec<(PathBuf, String)>,
    seen_unreadable: &mut HashSet<String>,
    read_dir_fn: &mut FRead,
    is_unsafe_fn: FUnsafe,
) where
    FRead: FnMut(&Path) -> std::io::Result<Vec<std::io::Result<ScannedDirEntry>>>,
    FUnsafe: Fn(&Path) -> bool,
{
    if is_unsafe_fn(parent) {
        warn!(
            "Skipping sibling directory WFP scan for shared/system folder {}",
            parent.display()
        );
    } else if parent.is_dir() {
        let cap = out.len() + 64;
        scan_dir_exes_with(
            parent,
            cap,
            3,
            extra_protected_exe,
            out,
            seen,
            unreadable_dirs,
            seen_unreadable,
            read_dir_fn,
        );
    }
}

fn is_unsafe_scan_dir_lexical(dir: &Path) -> bool {
    let trimmed = normalize_win_path(dir);
    if trimmed.is_empty() {
        return true;
    }

    let bytes = trimmed.as_bytes();
    let is_drive_abs = bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'\\');
    let is_unc = trimmed.starts_with("\\\\");
    if !is_drive_abs && !is_unc {
        // Reject relative paths (e.g. ".", "..", "foo") so CWD (such as C:\Windows\System32) is never scanned.
        return true;
    }

    // Drive roots like "c:" or "d:"
    if trimmed.len() == 2 && trimmed.ends_with(':') {
        return true;
    }
    // UNC root like "\\server" or "\\server\share"
    if let Some(unc_body) = trimmed.strip_prefix("\\\\") {
        let parts: Vec<&str> = unc_body.split('\\').filter(|p| !p.is_empty()).collect();
        if parts.len() <= 2 {
            return true;
        }
    }

    // Any Windows directory or subdirectory (<drive>:\windows...)
    if let Some((_, rest)) = trimmed.split_once(':') {
        if rest == "\\windows"
            || rest.starts_with("\\windows\\")
            || rest == "\\program files"
            || rest == "\\program files\\windowsapps"
            || rest == "\\windowsapps"
            || rest == "\\program files (x86)"
            || rest == "\\programdata"
            || rest == "\\users"
        {
            return true;
        }
        if let Some(user_rel) = rest.strip_prefix("\\users\\") {
            let parts: Vec<&str> = user_rel.split('\\').filter(|p| !p.is_empty()).collect();
            if parts.len() <= 1 {
                // C:\Users\<username>
                return true;
            }
            let sub = parts[1..].join("\\");
            if matches!(
                sub.as_str(),
                "desktop"
                    | "downloads"
                    | "documents"
                    | "appdata"
                    | "appdata\\local"
                    | "appdata\\local\\programs"
                    | "appdata\\local\\temp"
                    | "appdata\\roaming"
            ) {
                return true;
            }
        }
    }

    // Check against environment-resolved system / shared roots
    if let Some(sys_root) = std::env::var_os("SystemRoot") {
        let sr = normalize_win_path(Path::new(&sys_root));
        if !sr.is_empty() && (trimmed == sr || trimmed.starts_with(&format!("{sr}\\"))) {
            return true;
        }
    }

    for var in [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "TEMP",
        "TMP",
    ] {
        if let Some(val) = std::env::var_os(var) {
            let norm = normalize_win_path(Path::new(&val));
            if !norm.is_empty() && trimmed == norm {
                return true;
            }
            if var == "ProgramFiles" && !norm.is_empty() && trimmed == format!("{norm}\\windowsapps")
            {
                return true;
            }
            if var == "LOCALAPPDATA" && !norm.is_empty() {
                if trimmed == format!("{norm}\\programs") || trimmed == format!("{norm}\\temp") {
                    return true;
                }
            }
            if var == "USERPROFILE" && !norm.is_empty() {
                for shared in ["desktop", "downloads", "documents", "appdata"] {
                    if trimmed == format!("{norm}\\{shared}") {
                        return true;
                    }
                }
            }
        }
    }

    false
}

struct ScannedDirEntry {
    path: PathBuf,
    is_dir: bool,
    is_file: bool,
    is_symlink: bool,
}

fn read_dir_entries_std(dir: &Path) -> std::io::Result<Vec<std::io::Result<ScannedDirEntry>>> {
    let entries = std::fs::read_dir(dir)?;
    let mut collected = Vec::new();
    for item in entries {
        match item {
            Ok(entry) => match entry.file_type() {
                Ok(ft) => collected.push(Ok(ScannedDirEntry {
                    path: entry.path(),
                    is_dir: ft.is_dir(),
                    is_file: ft.is_file(),
                    is_symlink: ft.is_symlink(),
                })),
                Err(e) => collected.push(Err(e)),
            },
            Err(e) => collected.push(Err(e)),
        }
    }
    Ok(collected)
}

fn record_unreadable_dir(
    dir: &Path,
    err: &std::io::Error,
    unreadable_dirs: &mut Vec<(PathBuf, String)>,
    seen_unreadable: &mut HashSet<String>,
) {
    warn!(
        "Failed enumerating WFP target directory {}: {}",
        dir.display(),
        err
    );
    let key = normalize_win_path(dir);
    if seen_unreadable.insert(key) {
        unreadable_dirs.push((dir.to_path_buf(), err.to_string()));
    }
}

fn scan_dir_exes_with<FRead>(
    dir: &Path,
    limit: usize,
    max_depth: usize,
    extra_protected_exe: Option<&Path>,
    out: &mut Vec<PathBuf>,
    seen: &mut HashSet<String>,
    unreadable_dirs: &mut Vec<(PathBuf, String)>,
    seen_unreadable: &mut HashSet<String>,
    read_dir_fn: &mut FRead,
) where
    FRead: FnMut(&Path) -> std::io::Result<Vec<std::io::Result<ScannedDirEntry>>>,
{
    if max_depth == 0 || out.len() >= limit {
        return;
    }
    let entries = match read_dir_fn(dir) {
        Ok(entries) => entries,
        Err(e) => {
            record_unreadable_dir(dir, &e, unreadable_dirs, seen_unreadable);
            return;
        }
    };

    let mut items = Vec::new();
    for item in entries {
        match item {
            Ok(entry) => items.push(entry),
            Err(e) => record_unreadable_dir(dir, &e, unreadable_dirs, seen_unreadable),
        }
    }
    items.sort_by_key(|e| {
        e.path
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default()
    });

    for entry in items {
        if out.len() >= limit {
            warn!(
                "Reached WFP directory scan cap ({}) while scanning {}; remaining executables will not get persistent WFP blocks",
                limit,
                dir.display()
            );
            break;
        }
        if entry.is_symlink {
            continue;
        }
        let path = entry.path;
        if entry.is_dir {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if name != "node_modules" && name != ".git" && !is_unsafe_scan_dir(&path) {
                scan_dir_exes_with(
                    &path,
                    limit,
                    max_depth - 1,
                    extra_protected_exe,
                    out,
                    seen,
                    unreadable_dirs,
                    seen_unreadable,
                    read_dir_fn,
                );
            }
        } else if entry.is_file
            && path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("exe"))
                .unwrap_or(false)
            && !is_protected_executable_with_extra(&path, extra_protected_exe)
        {
            push_unique_exe(path, out, seen);
        }
    }
}

#[cfg(test)]
fn scan_dir_exes(
    dir: &Path,
    limit: usize,
    max_depth: usize,
    extra_protected_exe: Option<&Path>,
    out: &mut Vec<PathBuf>,
    seen: &mut HashSet<String>,
    unreadable_dirs: &mut Vec<(PathBuf, String)>,
    seen_unreadable: &mut HashSet<String>,
) {
    scan_dir_exes_with(
        dir,
        limit,
        max_depth,
        extra_protected_exe,
        out,
        seen,
        unreadable_dirs,
        seen_unreadable,
        &mut read_dir_entries_std,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_scan_dir_rejects_roots_system_and_shared_folders() {
        assert!(is_unsafe_scan_dir(Path::new(r"C:\")));
        assert!(is_unsafe_scan_dir(Path::new(r"D:\")));
        assert!(is_unsafe_scan_dir(Path::new(r"C:\Windows")));
        assert!(is_unsafe_scan_dir(Path::new(r"C:\Windows\System32")));
        assert!(is_unsafe_scan_dir(Path::new(r"C:\Program Files")));
        assert!(is_unsafe_scan_dir(Path::new(r"C:\Program Files (x86)")));
        assert!(is_unsafe_scan_dir(Path::new(r"C:\ProgramData")));
        assert!(is_unsafe_scan_dir(Path::new(r"C:\Users\alice")));
        assert!(is_unsafe_scan_dir(Path::new(r"C:\Users\alice\Desktop")));
        assert!(is_unsafe_scan_dir(Path::new(r"C:\Users\alice\Downloads")));
        assert!(is_unsafe_scan_dir(Path::new(r"C:\Users\alice\AppData\Local\Programs")));

        // Relative, drive-relative, verbatim prefixes, and traversal into system/shared folders must be rejected
        assert!(is_unsafe_scan_dir(Path::new(".")));
        assert!(is_unsafe_scan_dir(Path::new("..")));
        assert!(is_unsafe_scan_dir(Path::new(r"relative\dir")));
        assert!(is_unsafe_scan_dir(Path::new("c:foo")));
        assert!(is_unsafe_scan_dir(Path::new("c:.")));
        assert!(is_unsafe_scan_dir(Path::new("c:windows")));
        assert!(is_unsafe_scan_dir(Path::new("c:")));
        assert!(is_unsafe_scan_dir(Path::new(r"\\?\C:\")));
        assert!(is_unsafe_scan_dir(Path::new(r"\\?\D:\")));
        assert!(is_unsafe_scan_dir(Path::new(r"\\?\C:\Windows\System32")));
        assert!(is_unsafe_scan_dir(Path::new(r"C:\Apps\..\Windows\System32")));
        assert!(is_unsafe_scan_dir(Path::new(r"C:\Users\alice\Desktop\foo\..")));

        // Absolute path checks
        assert!(!is_absolute_win_path(Path::new("c:foo")));
        assert!(!is_absolute_win_path(Path::new("c:")));
        assert!(!is_absolute_win_path(Path::new("foo.exe")));
        assert!(!is_absolute_win_path(Path::new(r"\\server")));
        assert!(is_absolute_win_path(Path::new(r"c:\app\tool.exe")));
        assert!(is_absolute_win_path(Path::new(r"\\?\d:\app\tool.exe")));
        assert!(is_absolute_win_path(Path::new(r"\\server\share\app.exe")));

        // Dedicated app folders inside Program Files or AppData\Local\Programs must be allowed
        assert!(!is_unsafe_scan_dir(Path::new(
            r"C:\Users\alice\AppData\Local\Programs\cursor"
        )));
        assert!(!is_unsafe_scan_dir(Path::new(r"C:\Program Files\MyAgent")));
        assert!(!is_unsafe_scan_dir(Path::new(r"D:\Apps\Claude")));
        assert!(!is_unsafe_scan_dir(Path::new(r"\\?\D:\Apps\Claude")));
        assert!(!is_unsafe_scan_dir(Path::new(r"D:\Apps\Claude\sub\..\bin")));
    }

    #[test]
    fn scan_dir_exes_is_deterministic_and_excludes_protected_and_ignored_dirs() {
        let root = std::env::temp_dir().join(format!("antlane_wfp_scan_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(root.join("node_modules")).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();

        std::fs::write(root.join("z_tool.exe"), b"").unwrap();
        std::fs::write(root.join("a_tool.exe"), b"").unwrap();
        std::fs::write(root.join("antlane.exe"), b"").unwrap();
        std::fs::write(root.join("antlane-service.exe"), b"").unwrap();
        std::fs::write(root.join("svchost.exe"), b"").unwrap();
        std::fs::write(root.join("sub").join("helper.exe"), b"").unwrap();
        std::fs::write(root.join("node_modules").join("ignored.exe"), b"").unwrap();
        std::fs::write(root.join(".git").join("ignored2.exe"), b"").unwrap();

        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut unreadable = Vec::new();
        let mut seen_unreadable = HashSet::new();
        scan_dir_exes(&root, 64, 3, None, &mut out, &mut seen, &mut unreadable, &mut seen_unreadable);
        assert!(unreadable.is_empty());

        let names: Vec<String> = out
            .iter()
            .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_string))
            .collect();
        assert_eq!(names, vec!["a_tool.exe", "helper.exe", "z_tool.exe"]);

        let mut out_extra = Vec::new();
        let mut seen_extra = HashSet::new();
        let mut unreadable_extra = Vec::new();
        let mut seen_unreadable_extra = HashSet::new();
        let custom_core = root.join("sub").join("helper.exe");
        scan_dir_exes(
            &root,
            64,
            3,
            Some(&custom_core),
            &mut out_extra,
            &mut seen_extra,
            &mut unreadable_extra,
            &mut seen_unreadable_extra,
        );
        let names_extra: Vec<String> = out_extra
            .iter()
            .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_string))
            .collect();
        assert_eq!(names_extra, vec!["a_tool.exe", "z_tool.exe"]);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn classify_managed_guids_recognizes_current_and_legacy() {
        assert_eq!(
            classify_managed_guids(&ANTLANE_WFP_SUBLAYER_GUID, None, true),
            Some(false)
        );
        assert_eq!(
            classify_managed_guids(&GUID { data1: 1, data2: 2, data3: 3, data4: [0; 8] }, Some(&ANTLANE_WFP_PROVIDER_GUID), false),
            Some(false)
        );
        assert_eq!(
            classify_managed_guids(&LEGACY_AGENTWALL_WFP_SUBLAYER_GUID, None, true),
            Some(true)
        );
        assert_eq!(
            classify_managed_guids(&LEGACY_AGENTWALL_WFP_SUBLAYER_GUID, None, false),
            None
        );
        assert_eq!(
            classify_managed_guids(&GUID { data1: 1, data2: 2, data3: 3, data4: [0; 8] }, Some(&LEGACY_AGENTWALL_WFP_PROVIDER_GUID), true),
            Some(true)
        );
    }

    #[test]
    fn resolve_target_app_ids_aborts_on_single_missing_target() {
        let targets = vec![
            PathBuf::from(r"D:\Apps\valid.exe"),
            PathBuf::from(r"D:\Apps\missing.exe"),
        ];
        let err = resolve_target_app_ids(&targets, |p| {
            if p.ends_with("missing.exe") {
                Err(anyhow!("file not found"))
            } else {
                Ok(1u64)
            }
        })
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("missing.exe"));
    }

    #[test]
    fn collect_kill_switch_targets_reports_missing_configured_exe_and_dir() {
        let dir = std::env::temp_dir().join(format!("antlane_wfp_missing_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let existing_exe = dir.join("present.exe");
        std::fs::write(&existing_exe, b"").unwrap();
        let missing_exe = dir.join("temporarily_absent.exe");
        let missing_dir = dir.join("missing_app_dir");

        let proxy_id = Uuid::new_v4();
        let mut cfg = AppConfig::default();
        cfg.scan_app_dir_for_kill_switch = false;
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "PresentExe".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: existing_exe.to_string_lossy().into_owned(),
            include_children: false,
            kill_switch: true,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            action: RuleAction::Proxy { proxy_id },
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        });
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "MissingExe".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: missing_exe.to_string_lossy().into_owned(),
            include_children: false,
            kill_switch: true,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            action: RuleAction::Proxy { proxy_id },
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        });
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "MissingDir".into(),
            enabled: true,
            match_mode: MatchMode::DirectoryPrefix,
            pattern: missing_dir.to_string_lossy().into_owned(),
            include_children: true,
            kill_switch: false,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            action: RuleAction::Block,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        });

        let collected = collect_kill_switch_targets(&cfg);
        assert_eq!(collected.executables.len(), 1);
        assert_eq!(collected.missing_targets.len(), 2);
        assert!(config_has_persistent_wfp_targets(&cfg));

        // Removing the present EXE while leaving MissingExe still keeps config_has_persistent_wfp_targets == true
        std::fs::remove_file(&existing_exe).unwrap();
        let collected2 = collect_kill_switch_targets(&cfg);
        assert!(collected2.executables.is_empty());
        assert_eq!(collected2.missing_targets.len(), 3);
        assert!(config_has_persistent_wfp_targets(&cfg));

        // Only ProcessName rule -> no persistent WFP targets
        cfg.rules.retain(|r| r.match_mode == MatchMode::ProcessName);
        assert!(!config_has_persistent_wfp_targets(&cfg));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_wfp_sync_plan_revokes_dynamic_permits_before_persistent_failure_when_paused() {
        let missing = vec![r"D:\Apps\updating.exe".to_string()];

        // 1. Paused engine + missing target -> must revoke dynamic permits FIRST, skip persistent sync, and report missing target
        let mut order = Vec::new();
        let err1 = run_wfp_sync_plan(
            &mut order,
            false,
            true,
            &missing,
            |log| {
                log.push("revoke");
                Ok(())
            },
            |log| {
                log.push("persist");
                Ok(())
            },
            |log| {
                log.push("permits");
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(order, vec!["revoke"]);
        assert!(err1.to_string().contains("updating.exe"));

        // 2. Paused engine + App ID lookup error in persistent sync -> revoke ran BEFORE persist failed
        let mut order2 = Vec::new();
        let err2 = run_wfp_sync_plan(
            &mut order2,
            false,
            true,
            &[],
            |log| {
                log.push("revoke");
                Ok(())
            },
            |log| {
                log.push("persist");
                Err(anyhow!("App ID failed"))
            },
            |log| {
                log.push("permits");
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(order2, vec!["revoke", "persist"]);
        assert!(err2.to_string().contains("App ID failed"));

        // 3. Enabled engine + missing target -> must abort before deleting persistent filters or granting dynamic permits
        let mut order3 = Vec::new();
        let err3 = run_wfp_sync_plan(
            &mut order3,
            true,
            true,
            &missing,
            |log| {
                log.push("revoke");
                Ok(())
            },
            |log| {
                log.push("persist");
                Ok(())
            },
            |log| {
                log.push("permits");
                Ok(())
            },
        )
        .unwrap_err();
        assert!(order3.is_empty());
        assert!(err3.to_string().contains("updating.exe"));
    }

    #[test]
    fn collect_kill_switch_targets_reports_unreadable_root_and_subdir_preserving_old_rules() {
        let root = std::env::temp_dir().join(format!("antlane_wfp_unreadable_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let sub_locked = root.join("sub_locked");
        std::fs::create_dir_all(&sub_locked).unwrap();
        let root_app = root.join("app.exe");
        std::fs::write(&root_app, b"").unwrap();

        let proxy_id = Uuid::new_v4();
        let mut cfg = AppConfig::default();
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "DirRule".into(),
            enabled: true,
            match_mode: MatchMode::DirectoryPrefix,
            pattern: root.to_string_lossy().into_owned(),
            include_children: true,
            kill_switch: true,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            action: RuleAction::Proxy { proxy_id },
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        });

        // Case A: Directory metadata exists (root.is_dir() == true), but enumerating root fails (e.g. ACL denied).
        let collected_root_err = collect_kill_switch_targets_with(&cfg, &mut |dir| {
            if dir == root {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "access denied on root",
                ))
            } else {
                read_dir_entries_std(dir)
            }
        });
        assert!(collected_root_err.executables.is_empty());
        assert_eq!(collected_root_err.unreadable_dirs.len(), 1);
        assert!(collected_root_err.has_targets_or_failures());

        let mut log_a = Vec::new();
        let err_a = run_wfp_sync_plan(
            &mut log_a,
            true,
            true,
            &collected_root_err.inaccessible_descriptions(),
            |l| {
                l.push("revoke");
                Ok(())
            },
            |l| {
                l.push("persist");
                Ok(())
            },
            |l| {
                l.push("permits");
                Ok(())
            },
        )
        .unwrap_err();
        assert!(log_a.is_empty());
        assert!(err_a.to_string().contains("access denied on root"));

        // Case B: Root is readable and yields app.exe, but child subdirectory sub_locked fails enumeration.
        let collected_sub_err = collect_kill_switch_targets_with(&cfg, &mut |dir| {
            if dir == sub_locked {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "access denied on sub_locked",
                ))
            } else {
                read_dir_entries_std(dir)
            }
        });
        assert_eq!(collected_sub_err.executables, vec![root_app.clone()]);
        assert_eq!(collected_sub_err.unreadable_dirs.len(), 1);

        let mut log_b = Vec::new();
        let err_b = run_wfp_sync_plan(
            &mut log_b,
            true,
            true,
            &collected_sub_err.inaccessible_descriptions(),
            |l| {
                l.push("revoke");
                Ok(())
            },
            |l| {
                l.push("persist");
                Ok(())
            },
            |l| {
                l.push("permits");
                Ok(())
            },
        )
        .unwrap_err();
        assert!(log_b.is_empty());
        assert!(err_b.to_string().contains("access denied on sub_locked"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn collect_wfp_sync_targets_scans_once_and_separates_healthy_permits() {
        let root = std::env::temp_dir().join(format!("antlane_wfp_once_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let healthy_dir = root.join("healthy_app");
        let blocked_dir = root.join("blocked_app");
        std::fs::create_dir_all(&healthy_dir).unwrap();
        std::fs::create_dir_all(&blocked_dir).unwrap();
        let healthy_exe = healthy_dir.join("agent.exe");
        let blocked_exe = blocked_dir.join("locked.exe");
        std::fs::write(&healthy_exe, b"").unwrap();
        std::fs::write(&blocked_exe, b"").unwrap();

        let healthy_proxy_id = Uuid::new_v4();
        let mut health = HashMap::new();
        health.insert(
            healthy_proxy_id,
            ProxyHealthStatus {
                proxy_id: healthy_proxy_id,
                healthy: true,
                latency_ms: Some(5),
                last_checked_ms: 1,
                last_error: None,
            },
        );

        let mut cfg = AppConfig::default();
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "HealthyProxyDir".into(),
            enabled: true,
            match_mode: MatchMode::DirectoryPrefix,
            pattern: healthy_dir.to_string_lossy().into_owned(),
            include_children: true,
            kill_switch: true,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            action: RuleAction::Proxy {
                proxy_id: healthy_proxy_id,
            },
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        });
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "BlockedDir".into(),
            enabled: true,
            match_mode: MatchMode::DirectoryPrefix,
            pattern: blocked_dir.to_string_lossy().into_owned(),
            include_children: true,
            kill_switch: true,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            action: RuleAction::Block,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        });

        let mut read_counts: HashMap<PathBuf, usize> = HashMap::new();
        let collected = collect_wfp_sync_targets_with(&cfg, Some(&health), &mut |dir| {
            *read_counts.entry(dir.to_path_buf()).or_insert(0) += 1;
            read_dir_entries_std(dir)
        });

        assert_eq!(read_counts.get(&healthy_dir).copied(), Some(1));
        assert_eq!(read_counts.get(&blocked_dir).copied(), Some(1));
        assert_eq!(collected.executables, vec![healthy_exe.clone(), blocked_exe]);
        assert_eq!(collected.healthy_permit_executables, vec![healthy_exe]);
        assert!(collected.unreadable_dirs.is_empty());

        // If the single scan hits PermissionDenied on healthy_dir, sync aborts before modifying permits or persistent blocks.
        let failed = collect_wfp_sync_targets_with(&cfg, Some(&health), &mut |dir| {
            if dir == healthy_dir {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "late permission denied",
                ))
            } else {
                read_dir_entries_std(dir)
            }
        });
        assert!(!failed.unreadable_dirs.is_empty());
        let mut plan_log = Vec::new();
        let err = run_wfp_sync_plan(
            &mut plan_log,
            true,
            true,
            &failed.inaccessible_descriptions(),
            |l| {
                l.push("revoke");
                Ok(())
            },
            |l| {
                l.push("persist");
                Ok(())
            },
            |l| {
                l.push("permits");
                Ok(())
            },
        )
        .unwrap_err();
        assert!(plan_log.is_empty());
        assert!(err.to_string().contains("late permission denied"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn windowsapps_root_is_unsafe_but_app_subdir_is_allowed_and_system_updater_adds_zero_wfp_targets() {
        assert!(is_unsafe_scan_dir(Path::new(r"C:\Program Files\WindowsApps")));
        assert!(is_unsafe_scan_dir(Path::new(r"D:\WindowsApps")));
        assert!(!is_unsafe_scan_dir(Path::new(
            r"C:\Program Files\WindowsApps\Claude_1.1.799.0_x64__pzs8sxrjxfjjc"
        )));
        assert!(!is_unsafe_scan_dir(Path::new(
            r"D:\WindowsApps\Claude_1.1.799.0_x64__pzs8sxrjxfjjc"
        )));

        let mut cfg = AppConfig::default();
        cfg.system_updater.enabled = true;
        cfg.system_updater.bypass_microsoft_update = true;
        let targets = collect_kill_switch_targets(&cfg);
        assert!(targets.executables.is_empty());
        assert!(targets.healthy_permit_executables.is_empty());
        assert!(targets.missing_targets.is_empty());
    }

    #[test]
    fn appx_manifest_prioritizes_deep_vfs_entry_executable_and_blocks_traversal() {
        let dir = std::env::temp_dir().join(format!("antlane-msix-manifest-{}", Uuid::new_v4()));
        let deep_dir = dir.join(r"VFS\ProgramFilesX64\Vendor\App\bin\sub");
        std::fs::create_dir_all(&deep_dir).unwrap();
        let main_exe = deep_dir.join("Main.exe");
        std::fs::write(&main_exe, b"MZ").unwrap();

        let outside_exe = dir
            .parent()
            .unwrap()
            .join(format!("outside-{}.exe", Uuid::new_v4()));
        std::fs::write(&outside_exe, b"MZ").unwrap();

        let manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<Package>
  <Applications>
    <Application Id="Main" Executable="VFS\ProgramFilesX64\Vendor\App\bin\sub\Main.exe" EntryPoint="Windows.FullTrustApplication" />
    <Application Id="Escape" Executable="..\outside.exe" EntryPoint="Windows.FullTrustApplication" />
    <Application Id="MidParent" Executable="VFS\..\outside.exe" EntryPoint="Windows.FullTrustApplication" />
    <Application Id="DriveRel" Executable="C:Main.exe" EntryPoint="Windows.FullTrustApplication" />
    <Application Id="Abs" Executable="C:\Windows\System32\cmd.exe" EntryPoint="Windows.FullTrustApplication" />
  </Applications>
</Package>"#;
        std::fs::write(dir.join("AppxManifest.xml"), manifest).unwrap();

        let exes = extract_appx_manifest_executables(&dir, None);
        assert_eq!(exes.len(), 1);
        assert_eq!(normalize_win_path(&exes[0]), normalize_win_path(&main_exe));

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&outside_exe);
    }

    #[test]
    fn package_family_executable_snapshot_detects_binaries_written_after_dir_creation() {
        let dir = std::env::temp_dir().join(format!("antlane-msix-snapshot-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        // Phase 1: Package directory created before manifest/executables land.
        let initial = snapshot_package_family_executables_in_dirs(std::slice::from_ref(&dir), None);
        assert!(initial.is_empty());

        // Phase 2: Main executable lands inside the already-existing directory.
        let app_dir = dir.join("app");
        std::fs::create_dir_all(&app_dir).unwrap();
        let exe = app_dir.join("AppMain.exe");
        std::fs::write(&exe, b"MZ").unwrap();

        let populated = snapshot_package_family_executables_in_dirs(std::slice::from_ref(&dir), None);
        assert_ne!(populated, initial);
        assert_eq!(populated, vec![normalize_win_path(&exe)]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_wfp_sync_targets_with_blocks_revokes_blocked_ks_dynamic_permits() {
        use antlane_common::BUILTIN_MIHOMO_PROXY_ID;

        let dir = std::env::temp_dir().join(format!("antlane-wfp-direct-block-{}", Uuid::new_v4()));
        let blocked_dir = dir.join("blocked");
        let allowed_dir = dir.join("allowed");
        std::fs::create_dir_all(&blocked_dir).unwrap();
        std::fs::create_dir_all(&allowed_dir).unwrap();
        let blocked_exe = blocked_dir.join("ks_blocked.exe");
        let allowed_exe = allowed_dir.join("ks_allowed.exe");
        std::fs::write(&blocked_exe, b"MZ").unwrap();
        std::fs::write(&allowed_exe, b"MZ").unwrap();

        let blocked_rule_id = Uuid::new_v4();
        let allowed_rule_id = Uuid::new_v4();
        let mut health = HashMap::new();
        health.insert(
            BUILTIN_MIHOMO_PROXY_ID,
            ProxyHealthStatus {
                proxy_id: antlane_common::BUILTIN_MIHOMO_PROXY_ID,
                healthy: true,
                latency_ms: Some(12),
                last_checked_ms: 100,
                last_error: None,
            },
        );

        let mut cfg = AppConfig::default();
        cfg.rules.push(AppRule {
            id: blocked_rule_id,
            name: "BlockedKS".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: blocked_exe.to_string_lossy().into_owned(),
            include_children: true,
            kill_switch: true,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            action: RuleAction::Proxy {
                proxy_id: antlane_common::BUILTIN_MIHOMO_PROXY_ID,
            },
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        });
        cfg.rules.push(AppRule {
            id: allowed_rule_id,
            name: "AllowedKS".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: allowed_exe.to_string_lossy().into_owned(),
            include_children: true,
            kill_switch: true,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            action: RuleAction::Proxy {
                proxy_id: antlane_common::BUILTIN_MIHOMO_PROXY_ID,
            },
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        });

        let blocked_ids = HashSet::from([blocked_rule_id]);
        let collected = collect_wfp_sync_targets_with_blocks(&cfg, &health, &blocked_ids);
        let norm_blocked = normalize_win_path(&blocked_exe);
        let norm_allowed = normalize_win_path(&allowed_exe);
        assert!(collected
            .executables
            .iter()
            .any(|p| normalize_win_path(p) == norm_blocked));
        assert!(collected
            .executables
            .iter()
            .any(|p| normalize_win_path(p) == norm_allowed));
        assert!(!collected
            .healthy_permit_executables
            .iter()
            .any(|p| normalize_win_path(p) == norm_blocked));
        assert!(collected
            .healthy_permit_executables
            .iter()
            .any(|p| normalize_win_path(p) == norm_allowed));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn make_test_ks_proxy_rule(
        name: &str,
        exe: &Path,
        proxy_id: Uuid,
        bypass_tailscale: bool,
        bypass_lan_direct: bool,
    ) -> AppRule {
        AppRule {
            id: Uuid::new_v4(),
            name: name.to_string(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: exe.to_string_lossy().into_owned(),
            include_children: false,
            kill_switch: true,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale,
            bypass_lan_direct,
            action: RuleAction::Proxy { proxy_id },
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        }
    }

    #[test]
    fn scheme_b_default_emits_zero_persistent_direct_bypass_filters() {
        let dir = std::env::temp_dir().join(format!("antlane-wfp-scheme-b-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let app_exe = dir.join("agent.exe");
        std::fs::write(&app_exe, b"MZ").unwrap();

        let proxy_id = Uuid::new_v4();
        let mut cfg = AppConfig::default();
        cfg.scan_app_dir_for_kill_switch = false;
        cfg.block_ipv6_on_proxy = false;
        cfg.direct_bypass.allow_during_kill_switch = false; // Scheme B (default)
        cfg.direct_bypass.exclude_default_gateway = true;
        cfg.direct_bypass.lan_targets = vec![
            "192.168.8.0/24".into(),
            "192.168.8.100:445".into(),
            "fd00::/64".into(),
        ];
        cfg.rules
            .push(make_test_ks_proxy_rule("Agent", &app_exe, proxy_id, true, true));

        let collected = collect_kill_switch_targets(&cfg);
        assert_eq!(collected.executables.len(), 1);
        assert_eq!(
            collected.exe_direct_bypass.get(&normalize_win_path(&app_exe)),
            Some(&WfpExeDirectBypass {
                allow_tailscale: true,
                allow_lan: true,
            })
        );

        let plan =
            build_persistent_direct_plan(&cfg, &collected, Some(&[Ipv4Addr::new(192, 168, 8, 1)]));
        assert!(plan.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scheme_a_emits_six_level_ipv4_ladder_with_gateway_host_port_range_and_dns_guard() {
        let dir = std::env::temp_dir().join(format!("antlane-wfp-scheme-a-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let app_exe = dir.join("agent.exe");
        std::fs::write(&app_exe, b"MZ").unwrap();

        let proxy_id = Uuid::new_v4();
        let mut cfg = AppConfig::default();
        cfg.scan_app_dir_for_kill_switch = false;
        cfg.block_ipv6_on_proxy = true;
        cfg.direct_bypass.allow_during_kill_switch = true; // Scheme A
        cfg.direct_bypass.exclude_default_gateway = true;
        cfg.direct_bypass.lan_targets = vec![
            "192.168.8.0/24".into(),
            "192.168.8.100:445".into(),
            "192.168.8.101:5000-5001".into(),
            "8.8.8.8".into(), // Invalid public IP ignored defensively
        ];
        cfg.rules
            .push(make_test_ks_proxy_rule("Agent", &app_exe, proxy_id, true, true));

        let gateways = [
            Ipv4Addr::new(192, 168, 8, 1), // Covered by 192.168.8.0/24 -> Weight 6 block
            Ipv4Addr::new(192, 168, 8, 1), // Duplicate gateway -> deduplicated
            Ipv4Addr::new(10, 0, 0, 1),    // Not covered by any wide LAN CIDR -> no Weight 6 block
        ];
        let collected = collect_kill_switch_targets(&cfg);
        let plan = build_persistent_direct_plan(&cfg, &collected, Some(&gateways));

        // Expect: Tailscale V4 (W5), 192.168.8.0/24 (W5), 192.168.8.100:445 (W7),
        // 192.168.8.101:5000-5001 (W7), GatewayGuard 192.168.8.1 (W6), DnsGuard V4 (W8)
        assert_eq!(plan.len(), 6);
        assert!(plan.filters.iter().all(|f| f.layer == WfpFilterLayer::ConnectV4));

        // Tailscale 100.64.0.0/10 at Weight 5
        assert!(plan.filters.iter().any(|f| {
            f.action == WfpFilterAction::Permit
                && f.weight == WEIGHT_PERSISTENT_DIRECT_CIDR_PERMIT
                && f.remote_addr
                    == WfpRemoteAddrCondition::V4Mask {
                        addr: 0x6440_0000,
                        mask: 0xFFC0_0000,
                    }
                && f.remote_port == WfpRemotePortCondition::Any
        }));

        // Wide LAN CIDR 192.168.8.0/24 at Weight 5
        assert!(plan.filters.iter().any(|f| {
            f.action == WfpFilterAction::Permit
                && f.weight == WEIGHT_PERSISTENT_DIRECT_CIDR_PERMIT
                && f.remote_addr
                    == WfpRemoteAddrCondition::V4Mask {
                        addr: 0xC0A8_0800,
                        mask: 0xFFFF_FF00,
                    }
                && f.remote_port == WfpRemotePortCondition::Any
        }));

        // Gateway Guard 192.168.8.1/32 at Weight 6
        let gw_blocks: Vec<&WfpPersistentDirectFilterSpec> = plan
            .filters
            .iter()
            .filter(|f| f.weight == WEIGHT_PERSISTENT_GATEWAY_GUARD_BLOCK)
            .collect();
        assert_eq!(gw_blocks.len(), 1);
        assert_eq!(gw_blocks[0].action, WfpFilterAction::Block);
        assert_eq!(
            gw_blocks[0].remote_addr,
            WfpRemoteAddrCondition::V4Mask {
                addr: u32::from(Ipv4Addr::new(192, 168, 8, 1)),
                mask: u32::MAX,
            }
        );
        assert_eq!(gw_blocks[0].remote_port, WfpRemotePortCondition::Any);

        // Explicit /32 host + Single port at Weight 7
        assert!(plan.filters.iter().any(|f| {
            f.action == WfpFilterAction::Permit
                && f.weight == WEIGHT_PERSISTENT_DIRECT_HOST_PERMIT
                && f.remote_addr
                    == WfpRemoteAddrCondition::V4Mask {
                        addr: u32::from(Ipv4Addr::new(192, 168, 8, 100)),
                        mask: u32::MAX,
                    }
                && f.remote_port == WfpRemotePortCondition::Single(445)
        }));

        // Explicit /32 host + Range port at Weight 7
        assert!(plan.filters.iter().any(|f| {
            f.action == WfpFilterAction::Permit
                && f.weight == WEIGHT_PERSISTENT_DIRECT_HOST_PERMIT
                && f.remote_addr
                    == WfpRemoteAddrCondition::V4Mask {
                        addr: u32::from(Ipv4Addr::new(192, 168, 8, 101)),
                        mask: u32::MAX,
                    }
                && f.remote_port == WfpRemotePortCondition::Range { low: 5000, high: 5001 }
        }));

        // Single DNS Guard filter at Weight 8 blocking port 53 OR 853
        let dns_blocks: Vec<&WfpPersistentDirectFilterSpec> = plan
            .filters
            .iter()
            .filter(|f| f.weight == WEIGHT_PERSISTENT_DNS_GUARD_BLOCK)
            .collect();
        assert_eq!(dns_blocks.len(), 1);
        assert_eq!(dns_blocks[0].action, WfpFilterAction::Block);
        assert_eq!(dns_blocks[0].remote_addr, WfpRemoteAddrCondition::Any);
        assert_eq!(
            dns_blocks[0].remote_port,
            WfpRemotePortCondition::AnyOf(vec![53, 853])
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scheme_a_omits_gateway_guard_when_exclude_default_gateway_is_false_or_only_explicit_host() {
        let dir = std::env::temp_dir().join(format!("antlane-wfp-gw-opt-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let app_exe = dir.join("agent.exe");
        std::fs::write(&app_exe, b"MZ").unwrap();

        let proxy_id = Uuid::new_v4();
        let mut cfg = AppConfig::default();
        cfg.scan_app_dir_for_kill_switch = false;
        cfg.block_ipv6_on_proxy = true;
        cfg.direct_bypass.allow_during_kill_switch = true;
        cfg.direct_bypass.exclude_default_gateway = false;
        cfg.direct_bypass.lan_targets = vec!["192.168.8.0/24".into()];
        cfg.rules
            .push(make_test_ks_proxy_rule("Agent", &app_exe, proxy_id, false, true));

        let collected = collect_kill_switch_targets(&cfg);
        let plan_disabled = build_persistent_direct_plan(
            &cfg,
            &collected,
            Some(&[Ipv4Addr::new(192, 168, 8, 1)]),
        );
        assert!(plan_disabled
            .filters
            .iter()
            .all(|f| f.weight != WEIGHT_PERSISTENT_GATEWAY_GUARD_BLOCK));
        assert_eq!(plan_disabled.len(), 2); // 192.168.8.0/24 (W5) + DnsGuard V4 (W8)

        // When exclude_default_gateway = true but ONLY explicit /32 host is configured (no wide CIDR),
        // no Weight 6 gateway guard is needed because Weight 1 blocks everything else.
        cfg.direct_bypass.exclude_default_gateway = true;
        cfg.direct_bypass.lan_targets = vec!["192.168.8.1:80".into()];
        let plan_explicit_only = build_persistent_direct_plan(
            &cfg,
            &collected,
            Some(&[Ipv4Addr::new(192, 168, 8, 1)]),
        );
        assert!(plan_explicit_only
            .filters
            .iter()
            .all(|f| f.weight != WEIGHT_PERSISTENT_GATEWAY_GUARD_BLOCK));
        assert_eq!(plan_explicit_only.len(), 2); // 192.168.8.1:80 (W7) + DnsGuard V4 (W8)

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn block_rule_always_overrides_overlapping_proxy_rule_for_permits_and_direct_bypass() {
        let dir = std::env::temp_dir().join(format!("antlane-wfp-block-win-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let overlap_exe = dir.join("overlap.exe");
        let clean_exe = dir.join("clean.exe");
        std::fs::write(&overlap_exe, b"MZ").unwrap();
        std::fs::write(&clean_exe, b"MZ").unwrap();

        let proxy_id = Uuid::new_v4();
        let mut health = HashMap::new();
        health.insert(
            proxy_id,
            ProxyHealthStatus {
                proxy_id,
                healthy: true,
                latency_ms: Some(10),
                last_checked_ms: 1,
                last_error: None,
            },
        );

        let block_rule = AppRule {
            id: Uuid::new_v4(),
            name: "BlockOverlap".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: overlap_exe.to_string_lossy().into_owned(),
            include_children: false,
            kill_switch: false,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            action: RuleAction::Block,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let proxy_overlap = make_test_ks_proxy_rule("ProxyOverlap", &overlap_exe, proxy_id, true, true);
        let proxy_clean = make_test_ks_proxy_rule("ProxyClean", &clean_exe, proxy_id, true, true);

        let overlap_key = normalize_win_path(&overlap_exe);
        let clean_key = normalize_win_path(&clean_exe);

        // Verify both rule orders: [Proxy, Block] and [Block, Proxy]
        for rules in [
            vec![proxy_overlap.clone(), block_rule.clone(), proxy_clean.clone()],
            vec![block_rule, proxy_overlap, proxy_clean],
        ] {
            let mut cfg = AppConfig::default();
            cfg.scan_app_dir_for_kill_switch = false;
            cfg.direct_bypass.allow_during_kill_switch = true;
            cfg.direct_bypass.lan_targets = vec!["192.168.8.100:445".into()];
            cfg.rules = rules;

            let collected = collect_wfp_sync_targets(&cfg, &health);
            // overlap.exe MUST keep Weight 1 persistent block target, but ZERO dynamic permits & ZERO direct bypass!
            assert!(collected
                .executables
                .iter()
                .any(|p| normalize_win_path(p) == overlap_key));
            assert!(!collected
                .healthy_permit_executables
                .iter()
                .any(|p| normalize_win_path(p) == overlap_key));
            assert!(!collected.exe_direct_bypass.contains_key(&overlap_key));

            // clean.exe retains both dynamic permit and direct bypass
            assert!(collected
                .healthy_permit_executables
                .iter()
                .any(|p| normalize_win_path(p) == clean_key));
            assert_eq!(
                collected.exe_direct_bypass.get(&clean_key),
                Some(&WfpExeDirectBypass {
                    allow_tailscale: true,
                    allow_lan: true,
                })
            );

            let plan = build_persistent_direct_plan(&cfg, &collected, Some(&[]));
            assert!(plan.filters.iter().all(|f| f.exe_key != overlap_key));
            assert!(plan.filters.iter().any(|f| f.exe_key == clean_key));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn overlapping_kill_switch_proxy_rules_intersect_direct_bypass_fail_closed() {
        let dir = std::env::temp_dir().join(format!("antlane-wfp-intersect-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe_partial = dir.join("partial.exe");
        let exe_disjoint = dir.join("disjoint.exe");
        let exe_false_first = dir.join("false_first.exe");
        std::fs::write(&exe_partial, b"MZ").unwrap();
        std::fs::write(&exe_disjoint, b"MZ").unwrap();
        std::fs::write(&exe_false_first, b"MZ").unwrap();

        let proxy_id = Uuid::new_v4();
        let mut cfg = AppConfig::default();
        cfg.scan_app_dir_for_kill_switch = false;
        cfg.block_ipv6_on_proxy = true;
        cfg.direct_bypass.allow_during_kill_switch = true;
        cfg.direct_bypass.lan_targets = vec!["192.168.8.0/24".into()];

        // partial.exe: (ts=true, lan=true) & (ts=true, lan=false) => (ts=true, lan=false)
        cfg.rules.push(make_test_ks_proxy_rule("P1", &exe_partial, proxy_id, true, true));
        cfg.rules.push(make_test_ks_proxy_rule("P2", &exe_partial, proxy_id, true, false));

        // disjoint.exe: (ts=false, lan=true) & (ts=true, lan=false) => (false, false)
        cfg.rules.push(make_test_ks_proxy_rule("D1", &exe_disjoint, proxy_id, false, true));
        cfg.rules.push(make_test_ks_proxy_rule("D2", &exe_disjoint, proxy_id, true, false));

        // false_first.exe: (false, false) first, then (true, true) => MUST stay (false, false)!
        cfg.rules
            .push(make_test_ks_proxy_rule("F1", &exe_false_first, proxy_id, false, false));
        cfg.rules
            .push(make_test_ks_proxy_rule("F2", &exe_false_first, proxy_id, true, true));

        let collected = collect_kill_switch_targets(&cfg);
        let partial_key = normalize_win_path(&exe_partial);
        let disjoint_key = normalize_win_path(&exe_disjoint);
        let false_first_key = normalize_win_path(&exe_false_first);

        assert_eq!(
            collected.exe_direct_bypass.get(&partial_key),
            Some(&WfpExeDirectBypass {
                allow_tailscale: true,
                allow_lan: false,
            })
        );
        assert!(!collected.exe_direct_bypass.contains_key(&disjoint_key));
        assert!(!collected.exe_direct_bypass.contains_key(&false_first_key));

        let plan =
            build_persistent_direct_plan(&cfg, &collected, Some(&[Ipv4Addr::new(192, 168, 8, 1)]));
        // Only partial.exe should appear: Tailscale V4 (W5) + DnsGuard V4 (W8); NO LAN or GatewayGuard!
        assert_eq!(plan.len(), 2);
        assert!(plan.filters.iter().all(|f| f.exe_key == partial_key));
        assert!(plan.filters.iter().any(|f| {
            f.weight == WEIGHT_PERSISTENT_DIRECT_CIDR_PERMIT
                && f.remote_addr
                    == WfpRemoteAddrCondition::V4Mask {
                        addr: TAILSCALE_V4_ADDR,
                        mask: TAILSCALE_V4_MASK,
                    }
        }));
        assert!(plan
            .filters
            .iter()
            .any(|f| f.weight == WEIGHT_PERSISTENT_DNS_GUARD_BLOCK));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn block_ipv6_on_proxy_controls_v6_persistent_direct_bypass_filters() {
        let dir = std::env::temp_dir().join(format!("antlane-wfp-v6-guard-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let app_exe = dir.join("agent.exe");
        std::fs::write(&app_exe, b"MZ").unwrap();

        let proxy_id = Uuid::new_v4();
        let mut cfg = AppConfig::default();
        cfg.scan_app_dir_for_kill_switch = false;
        cfg.direct_bypass.allow_during_kill_switch = true;
        cfg.direct_bypass.lan_targets = vec![
            "fd00::/64".into(),
            "[fd00::10]:445".into(),
            "[fe80::1]:5000-5001".into(),
        ];
        cfg.rules
            .push(make_test_ks_proxy_rule("Agent", &app_exe, proxy_id, true, true));

        let collected = collect_kill_switch_targets(&cfg);

        // Case 1: block_ipv6_on_proxy = true -> ZERO ConnectV6 direct-bypass filters!
        cfg.block_ipv6_on_proxy = true;
        let plan_v6_blocked = build_persistent_direct_plan(&cfg, &collected, Some(&[]));
        assert!(plan_v6_blocked
            .filters
            .iter()
            .all(|f| f.layer == WfpFilterLayer::ConnectV4));
        // Still has Tailscale V4 (W5) + DnsGuard V4 (W8)
        assert_eq!(plan_v6_blocked.len(), 2);

        // Case 2: block_ipv6_on_proxy = false -> emits V6 Tailscale (W5), V6 CIDR (W5),
        // V6 explicit hosts (W7 with Single & Range ports), and ONE V6 DnsGuard (W8).
        cfg.block_ipv6_on_proxy = false;
        let plan_v6_allowed = build_persistent_direct_plan(&cfg, &collected, Some(&[]));
        let v6_filters: Vec<&WfpPersistentDirectFilterSpec> = plan_v6_allowed
            .filters
            .iter()
            .filter(|f| f.layer == WfpFilterLayer::ConnectV6)
            .collect();
        assert_eq!(v6_filters.len(), 5);

        // Tailscale V6 fd7a:115c:a1e0::/48 at Weight 5
        assert!(v6_filters.iter().any(|f| {
            f.action == WfpFilterAction::Permit
                && f.weight == WEIGHT_PERSISTENT_DIRECT_CIDR_PERMIT
                && f.remote_addr
                    == WfpRemoteAddrCondition::V6Prefix {
                        addr: TAILSCALE_V6_ADDR,
                        prefix_len: 48,
                    }
                && f.remote_port == WfpRemotePortCondition::Any
        }));

        // V6 CIDR fd00::/64 at Weight 5
        let fd00_net: std::net::Ipv6Addr = "fd00::".parse().unwrap();
        assert!(v6_filters.iter().any(|f| {
            f.action == WfpFilterAction::Permit
                && f.weight == WEIGHT_PERSISTENT_DIRECT_CIDR_PERMIT
                && f.remote_addr
                    == WfpRemoteAddrCondition::V6Prefix {
                        addr: fd00_net.octets(),
                        prefix_len: 64,
                    }
                && f.remote_port == WfpRemotePortCondition::Any
        }));

        // V6 explicit /128 host + Single port 445 at Weight 7
        let fd00_host: std::net::Ipv6Addr = "fd00::10".parse().unwrap();
        assert!(v6_filters.iter().any(|f| {
            f.action == WfpFilterAction::Permit
                && f.weight == WEIGHT_PERSISTENT_DIRECT_HOST_PERMIT
                && f.remote_addr
                    == WfpRemoteAddrCondition::V6Prefix {
                        addr: fd00_host.octets(),
                        prefix_len: 128,
                    }
                && f.remote_port == WfpRemotePortCondition::Single(445)
        }));

        // V6 explicit /128 host + Range port 5000-5001 at Weight 7
        let fe80_host: std::net::Ipv6Addr = "fe80::1".parse().unwrap();
        assert!(v6_filters.iter().any(|f| {
            f.action == WfpFilterAction::Permit
                && f.weight == WEIGHT_PERSISTENT_DIRECT_HOST_PERMIT
                && f.remote_addr
                    == WfpRemoteAddrCondition::V6Prefix {
                        addr: fe80_host.octets(),
                        prefix_len: 128,
                    }
                && f.remote_port == WfpRemotePortCondition::Range { low: 5000, high: 5001 }
        }));

        // Single V6 DNS Guard at Weight 8 blocking 53 OR 853
        let v6_dns: Vec<&&WfpPersistentDirectFilterSpec> = v6_filters
            .iter()
            .filter(|f| f.weight == WEIGHT_PERSISTENT_DNS_GUARD_BLOCK)
            .collect();
        assert_eq!(v6_dns.len(), 1);
        assert_eq!(v6_dns[0].action, WfpFilterAction::Block);
        assert_eq!(v6_dns[0].remote_addr, WfpRemoteAddrCondition::Any);
        assert_eq!(
            v6_dns[0].remote_port,
            WfpRemotePortCondition::AnyOf(vec![53, 853])
        );

        // Case 3: block_ipv6_on_proxy = false, allow_tailscale = false, only V4 LAN targets -> zero V6 filters
        cfg.direct_bypass.lan_targets = vec!["192.168.8.100:445".into()];
        cfg.rules = vec![make_test_ks_proxy_rule(
            "AgentV4Only",
            &app_exe,
            proxy_id,
            false,
            true,
        )];
        let collected_v4_only = collect_kill_switch_targets(&cfg);
        let plan_v4_only = build_persistent_direct_plan(&cfg, &collected_v4_only, Some(&[]));
        assert!(plan_v4_only
            .filters
            .iter()
            .all(|f| f.layer == WfpFilterLayer::ConnectV4));
        assert_eq!(plan_v4_only.len(), 2); // 192.168.8.100:445 (W7) + DnsGuard V4 (W8)

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scheme_a_defers_wide_v4_cidr_permits_when_default_gateways_unknown_at_startup() {
        let dir = std::env::temp_dir().join(format!("antlane-wfp-unknown-gw-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let app_exe = dir.join("agent.exe");
        std::fs::write(&app_exe, b"MZ").unwrap();

        let proxy_id = Uuid::new_v4();
        let mut cfg = AppConfig::default();
        cfg.scan_app_dir_for_kill_switch = false;
        cfg.block_ipv6_on_proxy = false;
        cfg.direct_bypass.allow_during_kill_switch = true;
        cfg.direct_bypass.exclude_default_gateway = true;
        cfg.direct_bypass.lan_targets = vec![
            "192.168.8.0/24".into(),
            "192.168.8.100:445".into(),
            "fd00::/64".into(),
        ];
        cfg.rules
            .push(make_test_ks_proxy_rule("Agent", &app_exe, proxy_id, true, true));

        let collected = collect_kill_switch_targets(&cfg);

        // 1. Unknown gateways (None) + exclude_default_gateway=true:
        //    Wide IPv4 CIDR 192.168.8.0/24 MUST be deferred; Tailscale, explicit /32, and IPv6 remain active!
        let plan_unknown = build_persistent_direct_plan(&cfg, &collected, None);
        assert!(
            !plan_unknown.filters.iter().any(|f| {
                f.remote_addr
                    == WfpRemoteAddrCondition::V4Mask {
                        addr: 0xC0A8_0800,
                        mask: 0xFFFF_FF00,
                    }
            }),
            "wide IPv4 CIDR permit must be deferred while default gateways are unknown"
        );
        assert!(plan_unknown.filters.iter().any(|f| {
            f.weight == WEIGHT_PERSISTENT_DIRECT_HOST_PERMIT
                && f.remote_addr
                    == WfpRemoteAddrCondition::V4Mask {
                        addr: u32::from(Ipv4Addr::new(192, 168, 8, 100)),
                        mask: u32::MAX,
                    }
        }));
        assert!(plan_unknown.filters.iter().any(|f| {
            f.remote_addr
                == WfpRemoteAddrCondition::V4Mask {
                    addr: TAILSCALE_V4_ADDR,
                    mask: TAILSCALE_V4_MASK,
                }
        }));
        assert!(plan_unknown
            .filters
            .iter()
            .any(|f| f.layer == WfpFilterLayer::ConnectV6));

        // 2. Confirmed empty gateways (Some(&[])): wide IPv4 CIDR permit activates without gateway guard
        let plan_confirmed_empty = build_persistent_direct_plan(&cfg, &collected, Some(&[]));
        assert!(plan_confirmed_empty.filters.iter().any(|f| {
            f.weight == WEIGHT_PERSISTENT_DIRECT_CIDR_PERMIT
                && f.remote_addr
                    == WfpRemoteAddrCondition::V4Mask {
                        addr: 0xC0A8_0800,
                        mask: 0xFFFF_FF00,
                    }
        }));
        assert!(plan_confirmed_empty
            .filters
            .iter()
            .all(|f| f.weight != WEIGHT_PERSISTENT_GATEWAY_GUARD_BLOCK));

        // 3. Unknown gateways (None) when exclude_default_gateway=false: wide IPv4 CIDR is allowed
        cfg.direct_bypass.exclude_default_gateway = false;
        let plan_opt_out = build_persistent_direct_plan(&cfg, &collected, None);
        assert!(plan_opt_out.filters.iter().any(|f| {
            f.weight == WEIGHT_PERSISTENT_DIRECT_CIDR_PERMIT
                && f.remote_addr
                    == WfpRemoteAddrCondition::V4Mask {
                        addr: 0xC0A8_0800,
                        mask: 0xFFFF_FF00,
                    }
        }));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_cli_bin_dirs_block_sibling_scan_without_blocking_dedicated_app_dirs() {
        let shared_dirs = [
            r"C:\Users\alice\.local\bin",
            r"C:\Users\alice\.local\bin\",
            r"\\?\C:\Users\alice\.local\bin",
            r"C:\Users\alice\.local\foo\..\bin",
            r"C:\Users\alice\.cargo\bin",
            r"C:\Users\alice\.bun\bin",
            r"C:\Users\alice\.deno\bin",
            r"C:\Users\alice\.volta\bin",
            r"C:\Users\alice\.dotnet\tools",
            r"C:\Users\alice\.pyenv\pyenv-win\shims",
            r"C:\Users\alice\.local\share\mise\shims",
            r"C:\Users\alice\go\bin",
            r"C:\Users\alice\scoop\shims",
            r"C:\Users\alice\AppData\Roaming\npm",
            r"C:\Users\alice\AppData\Local\pnpm",
            r"C:\Users\alice\AppData\Local\yarn\bin",
            r"C:\Users\alice\AppData\Local\Volta\bin",
            r"C:\Users\alice\AppData\Local\mise\shims",
            r"C:\Users\alice\AppData\Local\Microsoft\WinGet\Links",
            r"C:\Users\alice\AppData\Local\Microsoft\WindowsApps",
            r"C:\ProgramData\chocolatey\bin",
            r"C:\ProgramData\scoop\shims",
            r"D:\scoop\shims",
        ];

        for raw in shared_dirs {
            let p = Path::new(raw);
            assert!(
                is_shared_cli_bin_dir(p),
                "expected shared CLI bin dir for {raw}"
            );
            assert!(
                is_unsafe_sibling_scan_dir(p),
                "expected unsafe sibling scan dir for {raw}"
            );
            assert!(
                !is_unsafe_scan_dir(p),
                "is_unsafe_scan_dir must remain unchanged for backward compatibility on {raw}"
            );
        }

        let dedicated_dirs = [
            r"C:\Program Files\Cursor",
            r"D:\Apps\Claude",
            r"C:\Users\alice\AppData\Local\Programs\cursor",
            r"C:\Users\alice\AppData\Roaming\npm\node_modules\@openai\codex\vendor\x86_64-pc-windows-msvc\codex",
        ];

        for raw in dedicated_dirs {
            let p = Path::new(raw);
            assert!(
                !is_shared_cli_bin_dir(p),
                "did not expect shared CLI bin dir for {raw}"
            );
            assert!(
                !is_unsafe_sibling_scan_dir(p),
                "did not expect unsafe sibling scan dir for {raw}"
            );
        }
    }

    #[test]
    fn executable_path_sibling_scan_skips_shared_cli_bin_dir_but_scans_dedicated_dir() {
        let root = std::env::temp_dir().join(format!(
            "antlane_wfp_shared_cli_scan_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let target_exe = root.join("claude.exe");
        let sibling_exe = root.join("uv.exe");
        std::fs::write(&target_exe, b"").unwrap();
        std::fs::write(&sibling_exe, b"").unwrap();

        // When parent is flagged as unsafe sibling dir (e.g., shared CLI bin dir):
        // only target itself is collected; sibling is skipped.
        let mut out_shared = Vec::new();
        let mut seen_shared = HashSet::new();
        let mut unreadable_shared = Vec::new();
        let mut seen_unreadable_shared = HashSet::new();
        push_unique_exe(target_exe.clone(), &mut out_shared, &mut seen_shared);
        maybe_scan_executable_siblings(
            &root,
            None,
            &mut out_shared,
            &mut seen_shared,
            &mut unreadable_shared,
            &mut seen_unreadable_shared,
            &mut read_dir_entries_std,
            |_| true,
        );
        assert_eq!(out_shared, vec![target_exe.clone()]);
        assert!(unreadable_shared.is_empty());

        // When parent is a normal dedicated app directory: sibling exe is also collected.
        let mut out_app = Vec::new();
        let mut seen_app = HashSet::new();
        let mut unreadable_app = Vec::new();
        let mut seen_unreadable_app = HashSet::new();
        push_unique_exe(target_exe.clone(), &mut out_app, &mut seen_app);
        maybe_scan_executable_siblings(
            &root,
            None,
            &mut out_app,
            &mut seen_app,
            &mut unreadable_app,
            &mut seen_unreadable_app,
            &mut read_dir_entries_std,
            |_| false,
        );
        assert!(out_app.contains(&target_exe));
        assert!(out_app.contains(&sibling_exe));
        assert!(unreadable_app.is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn collect_shared_cli_bin_dirs_from_env_entries_expands_user_profile_and_custom_roots() {
        let entries = [
            ("CARGO_HOME", r"D:\CustomCargo"),
            ("SCOOP", r"E:\MyScoop"),
            ("PNPM_HOME", r"D:\pnpm"),
            ("VOLTA_HOME", r"%LOCALAPPDATA%\Volta"),
            ("NPM_CONFIG_PREFIX", r"%USERPROFILE%\custom-npm"),
        ];
        let dirs = collect_shared_cli_bin_dirs_from_env_entries(
            entries.iter().copied(),
            Some(r"C:\Users\alice"),
        );

        for expected in [
            r"d:\customcargo\bin",
            r"e:\myscoop\shims",
            r"d:\pnpm",
            r"c:\users\alice\appdata\local\volta\bin",
            r"c:\users\alice\custom-npm",
            r"c:\users\alice\.local\bin",
            r"c:\users\alice\.dotnet\tools",
            r"c:\users\alice\appdata\local\mise\shims",
            r"c:\users\alice\.pyenv\pyenv-win\shims",
        ] {
            assert!(
                dirs.contains(expected),
                "expected {expected} in expanded shared CLI dirs: {dirs:?}"
            );
        }
    }

    #[test]
    fn collect_kill_switch_targets_integration_covers_shared_cli_npm_and_node_modules_boundaries() {
        let root = std::env::temp_dir().join(format!(
            "antlane_wfp_cli_integration_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&root);

        // 1. Shared CLI bin dir (custom Cargo home marker): sibling scan must be skipped.
        let cargo_home = root.join("custom-cargo");
        let cargo_bin = cargo_home.join("bin");
        std::fs::create_dir_all(&cargo_bin).unwrap();
        std::fs::write(cargo_home.join(".crates2.json"), b"{}").unwrap();
        let claude_exe = cargo_bin.join("claude.exe");
        let uv_exe = cargo_bin.join("uv.exe");
        std::fs::write(&claude_exe, b"").unwrap();
        std::fs::write(&uv_exe, b"").unwrap();

        let make_rule = |mode: MatchMode, pattern: PathBuf| AppRule {
            id: Uuid::new_v4(),
            name: "test".into(),
            enabled: true,
            match_mode: mode,
            pattern: pattern.to_string_lossy().into_owned(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: antlane_common::BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        let mut cfg_cargo = AppConfig::default();
        cfg_cargo.scan_app_dir_for_kill_switch = true;
        cfg_cargo.rules.push(make_rule(MatchMode::ExecutablePath, claude_exe.clone()));
        let got_cargo: HashSet<String> = collect_kill_switch_targets(&cfg_cargo)
            .executables
            .iter()
            .map(|p| normalize_win_path(p))
            .collect();
        assert!(got_cargo.contains(&normalize_win_path(&claude_exe)));
        assert!(!got_cargo.contains(&normalize_win_path(&uv_exe)));

        // 2. Dedicated app dir: sibling exe is scanned, node_modules subdir is skipped.
        let app_dir = root.join("dedicated-app");
        let app_nm = app_dir.join("node_modules");
        std::fs::create_dir_all(&app_nm).unwrap();
        let app_exe = app_dir.join("app.exe");
        let helper_exe = app_dir.join("helper.exe");
        let app_nm_exe = app_nm.join("ignored.exe");
        std::fs::write(&app_exe, b"").unwrap();
        std::fs::write(&helper_exe, b"").unwrap();
        std::fs::write(&app_nm_exe, b"").unwrap();

        let mut cfg_app = AppConfig::default();
        cfg_app.scan_app_dir_for_kill_switch = true;
        cfg_app.rules.push(make_rule(MatchMode::ExecutablePath, app_exe.clone()));
        let got_app: HashSet<String> = collect_kill_switch_targets(&cfg_app)
            .executables
            .iter()
            .map(|p| normalize_win_path(p))
            .collect();
        assert!(got_app.contains(&normalize_win_path(&app_exe)));
        assert!(got_app.contains(&normalize_win_path(&helper_exe)));
        assert!(!got_app.contains(&normalize_win_path(&app_nm_exe)));

        // 3. Explicit ExecutablePath inside node_modules: target & its own siblings are scanned,
        //    nested node_modules is skipped.
        let npm_root = root.join("npm-root");
        let codex_dir = npm_root
            .join("node_modules")
            .join("@openai")
            .join("codex")
            .join("vendor")
            .join("codex");
        let codex_nested_nm = codex_dir.join("node_modules");
        std::fs::create_dir_all(&codex_nested_nm).unwrap();
        let codex_exe = codex_dir.join("codex.exe");
        let rg_exe = codex_dir.join("rg.exe");
        let nested_exe = codex_nested_nm.join("nested.exe");
        std::fs::write(&codex_exe, b"").unwrap();
        std::fs::write(&rg_exe, b"").unwrap();
        std::fs::write(&nested_exe, b"").unwrap();

        let mut cfg_codex = AppConfig::default();
        cfg_codex.scan_app_dir_for_kill_switch = true;
        cfg_codex.rules.push(make_rule(MatchMode::ExecutablePath, codex_exe.clone()));
        let got_codex: HashSet<String> = collect_kill_switch_targets(&cfg_codex)
            .executables
            .iter()
            .map(|p| normalize_win_path(p))
            .collect();
        assert!(got_codex.contains(&normalize_win_path(&codex_exe)));
        assert!(got_codex.contains(&normalize_win_path(&rg_exe)));
        assert!(!got_codex.contains(&normalize_win_path(&nested_exe)));

        // 4. Explicit DirectoryPrefix on npm-style root: top-level exe is scanned, node_modules is skipped.
        std::fs::write(npm_root.join("npm.cmd"), b"").unwrap();
        let top_exe = npm_root.join("top.exe");
        let deep_exe = npm_root.join("node_modules").join("deep.exe");
        std::fs::write(&top_exe, b"").unwrap();
        std::fs::write(&deep_exe, b"").unwrap();

        let mut cfg_npm_dir = AppConfig::default();
        cfg_npm_dir.scan_app_dir_for_kill_switch = true;
        cfg_npm_dir
            .rules
            .push(make_rule(MatchMode::DirectoryPrefix, npm_root.clone()));
        let got_npm_dir: HashSet<String> = collect_kill_switch_targets(&cfg_npm_dir)
            .executables
            .iter()
            .map(|p| normalize_win_path(p))
            .collect();
        assert!(got_npm_dir.contains(&normalize_win_path(&top_exe)));
        assert!(!got_npm_dir.contains(&normalize_win_path(&deep_exe)));

        // 5. Custom-drive GOPATH\bin (pkg\mod marker) and BUN_INSTALL\bin (bun.exe + bunx.exe)
        let go_root = root.join("custom-go");
        let go_bin = go_root.join("bin");
        std::fs::create_dir_all(go_root.join("pkg").join("mod")).unwrap();
        std::fs::create_dir_all(&go_bin).unwrap();
        let go_tool_a = go_bin.join("tool_a.exe");
        let go_tool_b = go_bin.join("tool_b.exe");
        std::fs::write(&go_tool_a, b"").unwrap();
        std::fs::write(&go_tool_b, b"").unwrap();

        let mut cfg_go = AppConfig::default();
        cfg_go.scan_app_dir_for_kill_switch = true;
        cfg_go
            .rules
            .push(make_rule(MatchMode::ExecutablePath, go_tool_a.clone()));
        let got_go: HashSet<String> = collect_kill_switch_targets(&cfg_go)
            .executables
            .iter()
            .map(|p| normalize_win_path(p))
            .collect();
        assert!(got_go.contains(&normalize_win_path(&go_tool_a)));
        assert!(!got_go.contains(&normalize_win_path(&go_tool_b)));

        let bun_bin = root.join("custom-bun").join("bin");
        std::fs::create_dir_all(&bun_bin).unwrap();
        let bun_exe = bun_bin.join("bun.exe");
        let bunx_exe = bun_bin.join("bunx.exe");
        let bun_cli = bun_bin.join("mycli.exe");
        std::fs::write(&bun_exe, b"").unwrap();
        std::fs::write(&bunx_exe, b"").unwrap();
        std::fs::write(&bun_cli, b"").unwrap();

        let mut cfg_bun = AppConfig::default();
        cfg_bun.scan_app_dir_for_kill_switch = true;
        cfg_bun
            .rules
            .push(make_rule(MatchMode::ExecutablePath, bun_cli.clone()));
        let got_bun: HashSet<String> = collect_kill_switch_targets(&cfg_bun)
            .executables
            .iter()
            .map(|p| normalize_win_path(p))
            .collect();
        assert!(got_bun.contains(&normalize_win_path(&bun_cli)));
        assert!(!got_bun.contains(&normalize_win_path(&bun_exe)));
        assert!(!got_bun.contains(&normalize_win_path(&bunx_exe)));

        // 6. Dedicated app bundling deno.exe inside bin\: must NOT be misclassified as a shared
        //    CLI directory, so app.exe, helper.exe, and deno.exe all stay protected.
        let app_deno_bin = root.join("app-with-deno").join("bin");
        std::fs::create_dir_all(&app_deno_bin).unwrap();
        let app_deno_main = app_deno_bin.join("app.exe");
        let app_deno_helper = app_deno_bin.join("helper.exe");
        let app_deno_rt = app_deno_bin.join("deno.exe");
        std::fs::write(&app_deno_main, b"").unwrap();
        std::fs::write(&app_deno_helper, b"").unwrap();
        std::fs::write(&app_deno_rt, b"").unwrap();

        let mut cfg_app_deno = AppConfig::default();
        cfg_app_deno.scan_app_dir_for_kill_switch = true;
        cfg_app_deno
            .rules
            .push(make_rule(MatchMode::ExecutablePath, app_deno_main.clone()));
        let got_app_deno: HashSet<String> = collect_kill_switch_targets(&cfg_app_deno)
            .executables
            .iter()
            .map(|p| normalize_win_path(p))
            .collect();
        assert!(got_app_deno.contains(&normalize_win_path(&app_deno_main)));
        assert!(got_app_deno.contains(&normalize_win_path(&app_deno_helper)));
        assert!(got_app_deno.contains(&normalize_win_path(&app_deno_rt)));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn expand_windows_env_tokens_blocks_cycles_bombs_and_oversized_inputs() {
        assert!(!is_valid_reg_env_byte_len(0));
        assert!(is_valid_reg_env_byte_len(2));
        assert!(is_valid_reg_env_byte_len(MAX_REG_ENV_STRING_BYTES));
        assert!(!is_valid_reg_env_byte_len(MAX_REG_ENV_STRING_BYTES + 2));

        // Direct self-cycle
        let mut self_lookup = HashMap::new();
        self_lookup.insert("cargo_home".to_string(), r"%CARGO_HOME%\sub".to_string());
        assert_eq!(
            expand_windows_env_tokens(r"%CARGO_HOME%\sub", &self_lookup, Some("CARGO_HOME")),
            None
        );

        // Mutual cycle
        let mut mutual_lookup = HashMap::new();
        mutual_lookup.insert("cargo_home".to_string(), "%SCOOP%".to_string());
        mutual_lookup.insert("scoop".to_string(), "%CARGO_HOME%".to_string());
        assert_eq!(
            expand_windows_env_tokens("%SCOOP%", &mutual_lookup, Some("CARGO_HOME")),
            None
        );

        // Exponential repeated-reference bomb
        let mut bomb_lookup = HashMap::new();
        bomb_lookup.insert("c".to_string(), "x".repeat(256));
        bomb_lookup.insert("b".to_string(), "%C%".repeat(16));
        bomb_lookup.insert("a".to_string(), "%B%".repeat(16));
        assert_eq!(expand_windows_env_tokens("%A%", &bomb_lookup, None), None);

        // Oversized input and unclosed percent
        let huge = "a".repeat(MAX_ENV_EXPANSION_LEN + 1);
        assert_eq!(expand_windows_env_tokens(&huge, &HashMap::new(), None), None);
        assert_eq!(
            expand_windows_env_tokens(r"%LOCALAPPDATA\Volta", &HashMap::new(), None),
            None
        );

        // ProfileImagePath using %SystemDrive% expands cleanly
        let expanded_profile_dirs = collect_shared_cli_bin_dirs_from_env_entries(
            [("SystemDrive", "C:")].into_iter(),
            Some(r"%SystemDrive%\Users\alice"),
        );
        assert!(expanded_profile_dirs.contains(r"c:\users\alice\.local\bin"));
        assert!(expanded_profile_dirs.contains(r"c:\users\alice\appdata\local\volta\bin"));

        // Cyclic/bomb entries are ignored without breaking valid entries
        let bomb_b = "%C%".repeat(16);
        let bomb_c = "x".repeat(256);
        let mixed_dirs = collect_shared_cli_bin_dirs_from_env_entries(
            [
                ("CARGO_HOME", r"%CARGO_HOME%\sub"),
                ("SCOOP", bomb_b.as_str()),
                ("C", bomb_c.as_str()),
                ("GOPATH", r"D:\GoTools"),
            ]
            .into_iter(),
            None,
        );
        assert!(mixed_dirs.contains(r"d:\gotools\bin"));
    }

    #[test]
    fn wfp_targets_strictly_skip_rules_with_process_filter() {
        use antlane_common::{ProcessFilterCombineMode, ProcessRuntimeFilter};

        let root = std::env::temp_dir().join(format!("antlane_wfp_pf_skip_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let node_exe = root.join("node.exe");
        let app_exe = root.join("native.exe");
        std::fs::write(&node_exe, b"").unwrap();
        std::fs::write(&app_exe, b"").unwrap();

        let pf = ProcessRuntimeFilter {
            cmdline_patterns: vec!["codex".into()],
            cwd_prefixes: vec![r"C:\Work\".into()],
            combine_mode: ProcessFilterCombineMode::All,
        };

        let mut cfg = AppConfig::default();
        // Filtered Block rule on node.exe MUST NOT produce persistent WFP filters.
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "Node Block Filtered".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: node_exe.to_string_lossy().to_string(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Block,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: Some(pf.clone()),
            target_scope: None,
        });
        // Filtered Proxy+KillSwitch rule on node.exe MUST NOT produce persistent WFP filters.
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "Node Proxy Filtered".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: node_exe.to_string_lossy().to_string(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: antlane_common::BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: Some("US".into()),
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: Some(pf),
            target_scope: None,
        });
        // Unfiltered rule on native.exe MUST still be included.
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "Native".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: app_exe.to_string_lossy().to_string(),
            include_children: false,
            kill_switch: true,
            action: RuleAction::Block,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        });

        let collected = collect_kill_switch_targets(&cfg);
        let keys: HashSet<String> = collected
            .executables
            .iter()
            .map(|p| normalize_win_path(p))
            .collect();
        assert!(!keys.contains(&normalize_win_path(&node_exe)));
        assert!(keys.contains(&normalize_win_path(&app_exe)));

        // Direct call to collect_rule_executables_detailed also skips filtered rules.
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut missing = Vec::new();
        let mut seen_missing = HashSet::new();
        let mut unreadable = Vec::new();
        let mut seen_unreadable = HashSet::new();
        collect_rule_executables_detailed(
            &cfg,
            &cfg.rules[0],
            None,
            &mut out,
            &mut seen,
            &mut missing,
            &mut seen_missing,
            &mut unreadable,
            &mut seen_unreadable,
            &mut read_dir_entries_std,
        );
        assert!(out.is_empty());
        assert!(missing.is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn conditional_target_scope_rules_emit_zero_wfp_targets() {
        let root =
            std::env::temp_dir().join(format!("antlane_wfp_target_scope_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let app_block = root.join("block_cond.exe");
        let app_proxy = root.join("proxy_cond.exe");
        let whole_dir = root.join("whole");
        std::fs::create_dir_all(&whole_dir).unwrap();
        let app_whole = whole_dir.join("whole_block.exe");
        std::fs::write(&app_block, b"MZ").unwrap();
        std::fs::write(&app_proxy, b"MZ").unwrap();
        std::fs::write(&app_whole, b"MZ").unwrap();

        let scope = antlane_common::FlowTargetCriteria {
            domains: vec!["+.example.com".into()],
            ..Default::default()
        };
        let mut cfg = AppConfig::default();
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "Conditional Block".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: app_block.to_string_lossy().into_owned(),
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
            target_scope: Some(scope.clone()),
        });
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "Conditional Proxy".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: app_proxy.to_string_lossy().into_owned(),
            include_children: true,
            kill_switch: true, // even if somehow set true, WFP must never block whole exe
            action: RuleAction::Proxy {
                proxy_id: antlane_common::BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: Some(scope),
        });
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "Whole Block".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: app_whole.to_string_lossy().into_owned(),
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
            target_scope: None,
        });

        let targets = collect_kill_switch_targets(&cfg);
        let keys: HashSet<String> = targets
            .executables
            .iter()
            .map(|p| normalize_win_path(p))
            .collect();
        assert!(!keys.contains(&normalize_win_path(&app_block)));
        assert!(!keys.contains(&normalize_win_path(&app_proxy)));
        assert!(keys.contains(&normalize_win_path(&app_whole)));

        let _ = std::fs::remove_dir_all(&root);
    }
}
