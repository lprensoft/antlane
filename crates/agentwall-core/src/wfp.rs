use agentwall_common::{AppConfig, AppRule, MatchMode, ProxyHealthStatus, RuleAction};
use anyhow::{anyhow, Result};
use std::collections::HashSet;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use tracing::{info, warn};
use uuid::Uuid;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmProviderDeleteByKey0, FwpmSubLayerAdd0,
    FwpmSubLayerDeleteByKey0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_PROVIDER0, FWPM_PROVIDER_FLAG_PERSISTENT,
    FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWPM_SUBLAYER_FLAG_PERSISTENT,
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_NONE_SET, FWP_UINT16,
    FWP_UINT32, FWP_UINT8,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

const FWP_E_ALREADY_EXISTS: u32 = 0x80320009;
const FWP_E_FILTER_NOT_FOUND: u32 = 0x80320003;
const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x80320005;
const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x80320007;

const WEIGHT_PERSISTENT_KILL_SWITCH: u8 = 1;
const WEIGHT_DYNAMIC_PROXY_PERMIT: u8 = 10;
const WEIGHT_SELF_EXEMPTION: u8 = 15;

// Deterministic GUIDs for AgentWall WFP provider & sublayer
const AGENTWALL_WFP_PROVIDER_GUID: GUID = GUID {
    data1: 0xA8E7_9101,
    data2: 0x4C2A,
    data3: 0x4F90,
    data4: [0x9B, 0x11, 0x7A, 0x44, 0x20, 0x26, 0xAA, 0x01],
};

const AGENTWALL_WFP_SUBLAYER_GUID: GUID = GUID {
    data1: 0xA8E7_9102,
    data2: 0x4C2A,
    data3: 0x4F90,
    data4: [0x9B, 0x11, 0x7A, 0x44, 0x20, 0x26, 0xAA, 0x02],
};

// WFP Condition GUIDs from fwpmu.h / windows-sys
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_PORT,
};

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

/// Manages Windows Filtering Platform (WFP) Kill Switch rules:
/// 1. Persistent `BLOCK` base rules (`Weight = 1`, `FWPM_FILTER_FLAG_PERSISTENT`) stored in BFE,
///    surviving service exit, crash, `taskkill /F`, and system reboot.
/// 2. Dynamic session (`FWPM_SESSION_FLAG_DYNAMIC`) `PERMIT` overrides (`Weight = 10`),
///    automatically purged by the Windows kernel the instant our service process terminates.
pub struct WfpManager {
    persistent_engine: WfpEngineHandle,
    dynamic_engine: WfpEngineHandle,
    dynamic_permit_ids: Vec<u64>,
    self_filter_ids: Vec<u64>,
    persistent_count: usize,
    relay_port: u16,
}

impl WfpManager {
    pub fn initialize(relay_port: u16) -> Result<Self> {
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
        };
        mgr.install_self_exemptions()?;
        Ok(mgr)
    }

    pub fn persistent_rule_count(&self) -> usize {
        self.persistent_count
    }

    pub fn sync_rules(
        &mut self,
        config: &AppConfig,
        windivert_active: bool,
        health: &std::collections::HashMap<Uuid, ProxyHealthStatus>,
    ) -> Result<usize> {
        let targets = collect_kill_switch_executables(config);
        self.sync_persistent_blocks(&targets)?;
        self.sync_dynamic_permits(config, windivert_active, health)?;
        Ok(self.persistent_count)
    }

    fn install_self_exemptions(&mut self) -> Result<()> {
        let Ok(self_exe) = std::env::current_exe() else {
            return Ok(());
        };
        let Ok(blob) = get_app_id_blob(&self_exe) else {
            return Ok(());
        };

        let tx_res = unsafe { FwpmTransactionBegin0(self.dynamic_engine.0, 0) };
        if tx_res != ERROR_SUCCESS {
            return Err(anyhow!("FwpmTransactionBegin0 failed: 0x{:08x}", tx_res));
        }

        let result: Result<()> = (|| {
            for &id in &self.self_filter_ids {
                unsafe {
                    FwpmFilterDeleteById0(self.dynamic_engine.0, id);
                }
            }
            self.self_filter_ids.clear();

            // Allow AgentWall service itself to connect outbound (v4 & v6) to upstream proxies
            for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                let id = add_app_filter(
                    self.dynamic_engine.0,
                    &layer,
                    "AgentWall Self Outbound",
                    FWP_ACTION_PERMIT,
                    0,
                    WEIGHT_SELF_EXEMPTION,
                    blob.0,
                    false,
                    None,
                )?;
                self.self_filter_ids.push(id);
            }

            // Allow reflected NAT packets inbound on our local transparent relay port
            let id = add_app_filter(
                self.dynamic_engine.0,
                &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                "AgentWall Relay RecvAccept",
                FWP_ACTION_PERMIT,
                0,
                WEIGHT_SELF_EXEMPTION,
                blob.0,
                false,
                Some(self.relay_port),
            )?;
            self.self_filter_ids.push(id);
            Ok(())
        })();

        unsafe {
            if result.is_ok() {
                let c = FwpmTransactionCommit0(self.dynamic_engine.0);
                if c != ERROR_SUCCESS {
                    return Err(anyhow!("FwpmTransactionCommit0 failed: 0x{:08x}", c));
                }
            } else {
                FwpmTransactionAbort0(self.dynamic_engine.0);
            }
        }
        result
    }

    fn sync_persistent_blocks(&mut self, targets: &[PathBuf]) -> Result<()> {
        let tx = unsafe { FwpmTransactionBegin0(self.persistent_engine.0, 0) };
        if tx != ERROR_SUCCESS {
            return Err(anyhow!(
                "FwpmTransactionBegin0 (persistent) failed: 0x{:08x}",
                tx
            ));
        }

        let res: Result<usize> = (|| {
            delete_filters_in_sublayer(self.persistent_engine.0, Some(WEIGHT_PERSISTENT_KILL_SWITCH))?;

            let mut count = 0usize;
            for path in targets {
                let Ok(blob) = get_app_id_blob(path) else {
                    warn!("Skipping WFP persistent block for missing path {}", path.display());
                    continue;
                };
                for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                    // Try PERSISTENT | BOOTTIME first if supported, otherwise PERSISTENT.
                    let name = format!("AgentWall KillSwitch ({})", path.display());
                    match add_app_filter(
                        self.persistent_engine.0,
                        &layer,
                        &name,
                        FWP_ACTION_BLOCK,
                        FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_BOOTTIME,
                        WEIGHT_PERSISTENT_KILL_SWITCH,
                        blob.0,
                        true,
                        None,
                    ) {
                        Ok(_) => count += 1,
                        Err(_) => {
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
                            count += 1;
                        }
                    }
                }
            }
            Ok(count)
        })();

        unsafe {
            match res {
                Ok(count) => {
                    let c = FwpmTransactionCommit0(self.persistent_engine.0);
                    if c != ERROR_SUCCESS {
                        return Err(anyhow!("FwpmTransactionCommit0 failed: 0x{:08x}", c));
                    }
                    self.persistent_count = count;
                    info!("Synced {} persistent WFP Kill Switch filters", count);
                    Ok(())
                }
                Err(e) => {
                    FwpmTransactionAbort0(self.persistent_engine.0);
                    Err(e)
                }
            }
        }
    }

    fn sync_dynamic_permits(
        &mut self,
        config: &AppConfig,
        windivert_active: bool,
        health: &std::collections::HashMap<Uuid, ProxyHealthStatus>,
    ) -> Result<()> {
        let tx = unsafe { FwpmTransactionBegin0(self.dynamic_engine.0, 0) };
        if tx != ERROR_SUCCESS {
            return Err(anyhow!("FwpmTransactionBegin0 (dynamic) failed: 0x{:08x}", tx));
        }

        let res: Result<()> = (|| {
            for &id in &self.dynamic_permit_ids {
                unsafe {
                    let _ = FwpmFilterDeleteById0(self.dynamic_engine.0, id);
                }
            }
            self.dynamic_permit_ids.clear();

            if !config.engine_enabled || !windivert_active {
                // Engine paused or WinDivert not active -> leave persistent BLOCK filters exposed!
                return Ok(());
            }

            let mut permit_paths = Vec::new();
            let mut seen = HashSet::new();

            for rule in &config.rules {
                if !rule.enabled || !rule.kill_switch {
                    continue;
                }
                let RuleAction::Proxy { proxy_id } = rule.action else {
                    continue;
                };
                // Only lift the kernel block if the upstream proxy is explicitly confirmed healthy (Fail-Closed)!
                let is_healthy = health.get(&proxy_id).map(|h| h.healthy).unwrap_or(false);
                if !is_healthy {
                    continue;
                }
                collect_rule_executables(config, rule, &mut permit_paths, &mut seen);
            }

            for path in permit_paths {
                let Ok(blob) = get_app_id_blob(&path) else {
                    continue;
                };
                // Permit IPv4 so WinDivert SOCKET/NETWORK layer can transparently proxy it.
                let name = format!("AgentWall Dynamic Permit ({})", path.display());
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
                self.dynamic_permit_ids.push(id_v4);

                // If IPv6 is not blocked by policy, permit v6 too; otherwise keep v6 blocked so Happy Eyeballs uses v4.
                if !config.block_ipv6_on_proxy {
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
                    self.dynamic_permit_ids.push(id_v6);
                }
            }

            Ok(())
        })();

        unsafe {
            match res {
                Ok(()) => {
                    let c = FwpmTransactionCommit0(self.dynamic_engine.0);
                    if c != ERROR_SUCCESS {
                        return Err(anyhow!("FwpmTransactionCommit0 (dynamic) failed: 0x{:08x}", c));
                    }
                    Ok(())
                }
                Err(e) => {
                    FwpmTransactionAbort0(self.dynamic_engine.0);
                    Err(e)
                }
            }
        }
    }

    pub fn unlock_all_persistent() -> Result<usize> {
        let engine = open_engine(false)?;
        let tx = unsafe { FwpmTransactionBegin0(engine.0, 0) };
        if tx != ERROR_SUCCESS {
            return Err(anyhow!("FwpmTransactionBegin0 failed: 0x{:08x}", tx));
        }

        let res = (|| {
            let deleted = delete_filters_in_sublayer(engine.0, None)?;
            unsafe {
                let sub_status = FwpmSubLayerDeleteByKey0(engine.0, &AGENTWALL_WFP_SUBLAYER_GUID);
                if sub_status != ERROR_SUCCESS && sub_status != FWP_E_SUBLAYER_NOT_FOUND {
                    warn!("FwpmSubLayerDeleteByKey0 returned 0x{:08x}", sub_status);
                }
                let prov_status = FwpmProviderDeleteByKey0(engine.0, &AGENTWALL_WFP_PROVIDER_GUID);
                if prov_status != ERROR_SUCCESS && prov_status != FWP_E_PROVIDER_NOT_FOUND {
                    warn!("FwpmProviderDeleteByKey0 returned 0x{:08x}", prov_status);
                }
            }
            Ok(deleted)
        })();

        unsafe {
            match res {
                Ok(n) => {
                    let c = FwpmTransactionCommit0(engine.0);
                    if c != ERROR_SUCCESS {
                        return Err(anyhow!("FwpmTransactionCommit0 failed: 0x{:08x}", c));
                    }
                    info!("Emergency unlock removed {} WFP filters", n);
                    Ok(n)
                }
                Err(e) => {
                    FwpmTransactionAbort0(engine.0);
                    Err(e)
                }
            }
        }
    }
}

fn open_engine(dynamic: bool) -> Result<WfpEngineHandle> {
    let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
    let mut name_w = wide_literal(if dynamic {
        "AgentWall Dynamic Session"
    } else {
        "AgentWall Persistent Session"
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
        let mut prov_name = wide_literal("AgentWall Kill Switch Provider");
        let mut prov_desc = wide_literal("Persistent per-app firewall provider for AgentWall");
        let mut provider: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
        provider.providerKey = AGENTWALL_WFP_PROVIDER_GUID;
        provider.displayData = FWPM_DISPLAY_DATA0 {
            name: prov_name.as_mut_ptr(),
            description: prov_desc.as_mut_ptr(),
        };
        provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;

        let p_res = unsafe { FwpmProviderAdd0(engine, &provider, std::ptr::null_mut()) };
        if p_res != ERROR_SUCCESS && p_res != FWP_E_ALREADY_EXISTS {
            return Err(anyhow!("FwpmProviderAdd0 failed: 0x{:08x}", p_res));
        }

        let mut sub_name = wide_literal("AgentWall Kill Switch SubLayer");
        let mut sub_desc = wide_literal("High-priority sublayer for AgentWall Kill Switch");
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sublayer.subLayerKey = AGENTWALL_WFP_SUBLAYER_GUID;
        sublayer.displayData = FWPM_DISPLAY_DATA0 {
            name: sub_name.as_mut_ptr(),
            description: sub_desc.as_mut_ptr(),
        };
        sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        sublayer.providerKey = &AGENTWALL_WFP_PROVIDER_GUID as *const GUID as *mut GUID;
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
    filter.providerKey = &AGENTWALL_WFP_PROVIDER_GUID as *const GUID as *mut GUID;
    filter.layerKey = *layer_key;
    filter.subLayerKey = AGENTWALL_WFP_SUBLAYER_GUID;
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

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

fn delete_filters_in_sublayer(engine: *mut c_void, match_weight: Option<u8>) -> Result<usize> {
    let mut enum_handle: *mut c_void = std::ptr::null_mut();
    let status = unsafe { FwpmFilterCreateEnumHandle0(engine, std::ptr::null(), &mut enum_handle) };
    if status != ERROR_SUCCESS {
        return Err(anyhow!("FwpmFilterCreateEnumHandle0 failed: 0x{:08x}", status));
    }

    let mut deleted = 0usize;
    loop {
        let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
        let mut num_returned: u32 = 0;
        let enum_status =
            unsafe { FwpmFilterEnum0(engine, enum_handle, 128, &mut entries, &mut num_returned) };
        if enum_status != ERROR_SUCCESS {
            unsafe {
                FwpmFilterDestroyEnumHandle0(engine, enum_handle);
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
            if !guid_eq(&filter.subLayerKey, &AGENTWALL_WFP_SUBLAYER_GUID) {
                continue;
            }
            if !filter.providerKey.is_null()
                && !guid_eq(unsafe { &*filter.providerKey }, &AGENTWALL_WFP_PROVIDER_GUID)
            {
                continue;
            }
            if let Some(w) = match_weight {
                let fw = if filter.weight.r#type == FWP_UINT8 {
                    Some(unsafe { filter.weight.Anonymous.uint8 })
                } else {
                    None
                };
                if fw != Some(w) {
                    continue;
                }
            }
            let del = unsafe { FwpmFilterDeleteById0(engine, filter.filterId) };
            if del == ERROR_SUCCESS || del == FWP_E_FILTER_NOT_FOUND {
                deleted += 1;
            }
        }

        unsafe {
            let mut raw = entries as *mut c_void;
            FwpmFreeMemory0(&mut raw);
        }

        if num_returned < 128 {
            break;
        }
    }

    unsafe {
        FwpmFilterDestroyEnumHandle0(engine, enum_handle);
    }
    Ok(deleted)
}

fn collect_kill_switch_executables(config: &AppConfig) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for rule in &config.rules {
        if !rule.enabled {
            continue;
        }
        let is_block = matches!(rule.action, RuleAction::Block);
        if !rule.kill_switch && !is_block {
            continue;
        }
        collect_rule_executables(config, rule, &mut out, &mut seen);
    }
    out
}

fn collect_rule_executables(
    config: &AppConfig,
    rule: &AppRule,
    out: &mut Vec<PathBuf>,
    seen: &mut HashSet<String>,
) {
    match rule.match_mode {
        MatchMode::ExecutablePath => {
            let path = PathBuf::from(&rule.pattern);
            if path.is_file() {
                push_unique_exe(path.clone(), out, seen);
            }
            if config.scan_app_dir_for_kill_switch && rule.include_children {
                if let Some(parent) = path.parent() {
                    if !is_protected_system_dir(parent) {
                        let cap = out.len() + 64;
                        scan_dir_exes(parent, cap, 3, out, seen);
                    }
                }
            }
        }
        MatchMode::DirectoryPrefix => {
            let dir = PathBuf::from(&rule.pattern);
            if dir.is_dir() && !is_protected_system_dir(&dir) {
                let cap = out.len() + 64;
                scan_dir_exes(&dir, cap, 4, out, seen);
            }
        }
        MatchMode::ProcessName => {
            // ProcessName-only rules cannot safely resolve arbitrary disk paths for persistent WFP blocks
            // unless matched dynamically while service runs.
        }
    }
}

fn push_unique_exe(path: PathBuf, out: &mut Vec<PathBuf>, seen: &mut HashSet<String>) {
    let key = path.to_string_lossy().to_ascii_lowercase();
    if seen.insert(key) {
        out.push(path);
    }
}

fn is_protected_system_dir(dir: &Path) -> bool {
    let s = dir.to_string_lossy().to_ascii_lowercase();
    let trimmed = s.trim_end_matches('\\');
    trimmed == "c:"
        || trimmed.starts_with("c:\\windows")
        || trimmed == "c:\\program files"
        || trimmed == "c:\\program files (x86)"
}

fn scan_dir_exes(
    dir: &Path,
    limit: usize,
    max_depth: usize,
    out: &mut Vec<PathBuf>,
    seen: &mut HashSet<String>,
) {
    if max_depth == 0 || out.len() >= limit {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= limit {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if name != "node_modules" && name != ".git" {
                scan_dir_exes(&path, limit, max_depth - 1, out, seen);
            }
        } else if ft.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("exe"))
                .unwrap_or(false)
        {
            push_unique_exe(path, out, seen);
        }
    }
}
