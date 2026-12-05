use antlane_common::{IpcRequest, IpcResponse, CONTROL_PIPE_NAME};
use antlane_core::AntlaneEngine;
use anyhow::{anyhow, Result};
use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, RawHandle};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::NamedPipeServer;
use tracing::{debug, error, info, warn};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, RevertToSelf, TokenElevation,
    WinBuiltinAdministratorsSid, WinLocalSystemSid, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, GetNamedPipeClientProcessId, ImpersonateNamedPipeClient, PIPE_READMODE_BYTE,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

// SDDL: Allow full control to SYSTEM (SY) and Built-in Admins (BA),
// read+write to Authenticated Users (AU) so standard-user GUI can talk to SYSTEM/Admin service,
// and explicitly deny Network Logon (NU).
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)(D;;GA;;;NU)";

const MAX_IPC_LINE_BYTES: usize = 32 * 1024 * 1024;

pub trait RequestHandler: Send + Sync + 'static {
    fn handle<'a>(
        &'a self,
        req: IpcRequest,
        client_pid: u32,
        client_elevated: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + 'a>>;
}

pub struct ServiceIpcHandler {
    pub engine: Arc<AntlaneEngine>,
    pub shutdown_tx: tokio::sync::watch::Sender<bool>,
}

impl RequestHandler for ServiceIpcHandler {
    fn handle<'a>(
        &'a self,
        req: IpcRequest,
        client_pid: u32,
        client_elevated: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + 'a>> {
        Box::pin(async move {
            if self.engine.is_pid_controlled(client_pid) {
                warn!("Blocked IPC request from controlled PID {}", client_pid);
                return IpcResponse::Error {
                    message: "拒绝访问：受控进程或其子进程无权访问 Antlane 控制通道".into(),
                };
            }
            if matches!(req, IpcRequest::Shutdown) {
                let _ = self.shutdown_tx.send(true);
                return IpcResponse::Ok;
            }
            match req {
                IpcRequest::GetServiceLogs { limit } => IpcResponse::ServiceLogs {
                    lines: crate::log_store::recent_service_logs(limit),
                },
                IpcRequest::ClearServiceLogs => {
                    crate::log_store::clear_service_logs();
                    IpcResponse::Ok
                }
                other => self.engine.handle(other, client_pid, client_elevated).await,
            }
        })
    }
}

impl RequestHandler for AntlaneEngine {
    fn handle<'a>(
        &'a self,
        req: IpcRequest,
        client_pid: u32,
        client_elevated: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + 'a>> {
        Box::pin(async move {
            if self.is_pid_controlled(client_pid) {
                warn!("Blocked IPC request from controlled PID {}", client_pid);
                return IpcResponse::Error {
                    message: "拒绝访问：受控进程或其子进程无权访问 Antlane 控制通道".into(),
                };
            }
            match req {
                IpcRequest::Ping => IpcResponse::Pong,
                IpcRequest::Shutdown => IpcResponse::Ok,
                IpcRequest::GetStatus => IpcResponse::Status {
                    data: Box::new(self.get_status().await),
                },
                IpcRequest::GetRecentEvents { since_id, limit } => IpcResponse::Events {
                    items: self.get_recent_events(since_id, limit),
                },
                IpcRequest::ClearEvents => {
                    self.clear_events();
                    IpcResponse::Ok
                }
                IpcRequest::SetEngineEnabled { enabled } => {
                    match self.set_engine_enabled(enabled).await {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::SaveProxy { proxy } => match self.save_proxy(proxy).await {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::DeleteProxy { proxy_id } => match self.delete_proxy(proxy_id).await {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::TestProxy { proxy } => match self.test_proxy(&proxy).await {
                    Ok(result) => IpcResponse::ProxyTested { result },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::SaveRule { rule } => match self.save_rule(rule).await {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::DeleteRule { rule_id } => match self.delete_rule(rule_id).await {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::SaveSystemUpdaterConfig { config } => {
                    match self.save_system_updater_config(config).await {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::EmergencyUnlock => match self.emergency_unlock().await {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::SyncWfp => match self.sync_wfp_state().await {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::ListRunningProcesses => IpcResponse::RunningProcesses {
                    items: self.list_running_processes().await,
                },
                IpcRequest::OpenGitHubProxyBridge { proxy_id } => {
                    match self.open_github_proxy_bridge(proxy_id).await {
                        Ok((port, token)) => IpcResponse::GitHubProxyBridge { port, token },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::SaveMihomoConfig { config } => {
                    match self.save_mihomo_config(config, client_elevated).await {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::ImportMihomoLocalYaml { name, yaml_content } => {
                    match self.import_mihomo_local_yaml(name, yaml_content).await {
                        Ok(profile) => IpcResponse::MihomoProfileSaved {
                            profile: Box::new(profile),
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::ReloadMihomo => match self.reload_mihomo().await {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::GetMihomoLogs { limit } => IpcResponse::MihomoLogs {
                    lines: self.get_mihomo_logs(limit),
                },
                IpcRequest::ClearMihomoLogs => {
                    self.clear_mihomo_logs();
                    IpcResponse::Ok
                }
                IpcRequest::SetMihomoLogLevel { log_level } => {
                    match self.set_mihomo_log_level(log_level).await {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::GetServiceLogs { .. } => IpcResponse::ServiceLogs {
                    lines: Vec::new(),
                },
                IpcRequest::ClearServiceLogs => IpcResponse::Ok,
                IpcRequest::ListMihomoProfiles => {
                    let (items, active_profile_id) = self.list_mihomo_profiles();
                    IpcResponse::MihomoProfiles {
                        items,
                        active_profile_id,
                    }
                }
                IpcRequest::AddRemoteMihomoProfile {
                    name,
                    url,
                    user_agent,
                    update_interval_minutes,
                    use_proxy_for_update,
                    activate,
                } => match self
                    .add_remote_mihomo_profile(
                        name,
                        url,
                        user_agent,
                        update_interval_minutes,
                        use_proxy_for_update,
                        activate,
                    )
                    .await
                {
                    Ok(profile) => IpcResponse::MihomoProfileSaved {
                        profile: Box::new(profile),
                    },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::UpdateMihomoProfileMeta {
                    id,
                    name,
                    url,
                    user_agent,
                    update_interval_minutes,
                    use_proxy_for_update,
                } => match self
                    .update_mihomo_profile_meta(
                        id,
                        name,
                        url,
                        user_agent,
                        update_interval_minutes,
                        use_proxy_for_update,
                    )
                    .await
                {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::RefreshMihomoProfile { id } => {
                    match self.refresh_mihomo_profile(id).await {
                        Ok(profile) => IpcResponse::MihomoProfileSaved {
                            profile: Box::new(profile),
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::ActivateMihomoProfile { id } => {
                    match self.activate_mihomo_profile(id).await {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::DeleteMihomoProfile { id } => {
                    match self.delete_mihomo_profile(id).await {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::SetMihomoMode { mode } => match self.set_mihomo_mode(mode).await {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::GetMihomoProxies => match self.get_mihomo_proxies().await {
                    Ok(data) => IpcResponse::MihomoProxies {
                        data: Box::new(data),
                    },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::SelectMihomoProxy { group, proxy } => {
                    match self.select_mihomo_proxy(&group, &proxy).await {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::TestMihomoProxyDelay {
                    proxy,
                    url,
                    timeout_ms,
                } => match self
                    .test_mihomo_proxy_delay(&proxy, url.as_deref(), timeout_ms)
                    .await
                {
                    Ok(ms) => IpcResponse::MihomoDelayResult {
                        name: proxy,
                        delay_ms: Some(ms),
                        error: None,
                    },
                    Err(e) => IpcResponse::MihomoDelayResult {
                        name: proxy,
                        delay_ms: None,
                        error: Some(e.to_string()),
                    },
                },
                IpcRequest::TestMihomoGroupDelay {
                    group,
                    url,
                    timeout_ms,
                } => match self
                    .test_mihomo_group_delay(&group, url.as_deref(), timeout_ms)
                    .await
                {
                    Ok(delays) => IpcResponse::MihomoGroupDelayResult { group, delays },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::SetBlockIpv6OnProxy { enabled } => {
                    match self.set_block_ipv6_on_proxy(enabled).await {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::FlushDnsCache => match self.flush_dns_cache() {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::ImportMihomoShareLinks {
                    name,
                    links_text,
                    activate,
                } => match self
                    .import_mihomo_share_links(name, links_text, activate)
                    .await
                {
                    Ok(profile) => IpcResponse::MihomoProfileSaved {
                        profile: Box::new(profile),
                    },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::GetMihomoRules => match self.get_mihomo_rules().await {
                    Ok(rules) => IpcResponse::MihomoRules { rules },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::ListGeoAssets => IpcResponse::GeoAssets {
                    assets: self.list_geo_assets(),
                },
                IpcRequest::UpdateGeoAsset { name, use_proxy } => {
                    match self.update_geo_asset(&name, use_proxy).await {
                        Ok(assets) => IpcResponse::GeoAssets { assets },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::ExportBackup {
                    encrypted,
                    passphrase,
                    ui_prefs,
                } => match self
                    .export_backup(encrypted, passphrase, ui_prefs, client_elevated)
                    .await
                {
                    Ok(json_content) => IpcResponse::BackupExported { json_content },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::InspectBackup { json_content } => {
                    match self.inspect_backup(&json_content) {
                        Ok(info) => IpcResponse::BackupInspected { info },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::PreviewBackup {
                    json_content,
                    passphrase,
                } => match self.preview_backup(json_content, passphrase).await {
                    Ok(preview) => IpcResponse::BackupPreviewed {
                        preview: Box::new(preview),
                    },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::ImportBackup {
                    json_content,
                    passphrase,
                } => match self.import_backup(json_content, passphrase).await {
                    Ok(result) => IpcResponse::BackupImported {
                        result: Box::new(result),
                    },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::GetTrafficStats { buckets } => match self.get_traffic_stats(buckets) {
                    Ok(data) => IpcResponse::TrafficStats {
                        data: Box::new(data),
                    },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::ClearTrafficStats => match self.clear_traffic_stats() {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
            }
        })
    }
}

pub fn create_pipe_server(
    pipe_name: &str,
    use_sddl: bool,
    first_instance: bool,
) -> Result<NamedPipeServer> {
    let wide_name: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 0,
    };

    let sa_ptr = if use_sddl {
        let wide_sddl: Vec<u16> = PIPE_SDDL.encode_utf16().chain(std::iter::once(0)).collect();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                1, // SDDL_REVISION_1
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(anyhow!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                err
            ));
        }
        sa.lpSecurityDescriptor = sd;
        &mut sa as *mut SECURITY_ATTRIBUTES
    } else {
        std::ptr::null_mut()
    };

    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }

    let handle: HANDLE = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            sa_ptr,
        )
    };

    if !sd.is_null() {
        unsafe {
            LocalFree(sd as *mut c_void);
        }
    }

    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        let err = unsafe { GetLastError() };
        return Err(anyhow!("CreateNamedPipeW({}) failed: {}", pipe_name, err));
    }

    let server = unsafe { NamedPipeServer::from_raw_handle(handle as RawHandle)? };
    Ok(server)
}

pub async fn serve_ipc_server<H: RequestHandler>(
    handler: Arc<H>,
    mut server: NamedPipeServer,
    pipe_name: String,
    use_sddl: bool,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    info!("Named Pipe IPC listening on {}", pipe_name);

    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = server.connect() => {
                match res {
                    Ok(()) => {
                        let connected = server;
                        server = match create_pipe_server(&pipe_name, use_sddl, false) {
                            Ok(s) => s,
                            Err(e) => {
                                error!("Failed creating next pipe instance: {}", e);
                                return Err(e);
                            }
                        };
                        let h = Arc::clone(&handler);
                        tokio::spawn(async move {
                            if let Err(e) = handle_pipe_client(connected, h).await {
                                debug!("IPC client disconnected: {}", e);
                            }
                        });
                    }
                    Err(e) => {
                        warn!("Named pipe connect error: {}", e);
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg_attr(not(test), allow(dead_code))]
pub async fn run_ipc_server<H: RequestHandler>(
    handler: Arc<H>,
    pipe_name: String,
    use_sddl: bool,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let server = create_pipe_server(&pipe_name, use_sddl, true)?;
    serve_ipc_server(handler, server, pipe_name, use_sddl, shutdown_rx).await
}

pub(crate) async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>> {
    let mut buf = Vec::with_capacity(512);
    let n = reader
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)
        .await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(anyhow!("IPC request exceeded {} byte limit", max_bytes));
    }
    Ok(Some(String::from_utf8(buf)?))
}

struct PipeImpersonationGuard;

impl Drop for PipeImpersonationGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = RevertToSelf();
        }
    }
}

fn check_well_known_sid_membership(token: HANDLE, sid_type: i32) -> bool {
    let mut sid_buf = [0u8; 68];
    let mut sid_len = sid_buf.len() as u32;
    let ok_sid = unsafe {
        CreateWellKnownSid(
            sid_type,
            std::ptr::null_mut(),
            sid_buf.as_mut_ptr() as *mut c_void,
            &mut sid_len,
        )
    };
    if ok_sid == 0 {
        return false;
    }
    let mut is_member: i32 = 0;
    let ok_chk = unsafe {
        CheckTokenMembership(token, sid_buf.as_ptr() as *mut c_void, &mut is_member)
    };
    ok_chk != 0 && is_member != 0
}

/// Synchronously inspects the connected Named Pipe client's impersonated token
/// (without crossing any `.await` boundary) to determine if the caller is SYSTEM or an elevated Administrator.
fn is_pipe_client_elevated(pipe_handle: HANDLE) -> bool {
    unsafe {
        if ImpersonateNamedPipeClient(pipe_handle) == 0 {
            return false;
        }
        let _revert_guard = PipeImpersonationGuard;

        let mut token: HANDLE = std::ptr::null_mut();
        if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) == 0
            || token.is_null()
            || token == INVALID_HANDLE_VALUE
        {
            return false;
        }

        let is_system = check_well_known_sid_membership(token, WinLocalSystemSid);
        let is_admin = check_well_known_sid_membership(token, WinBuiltinAdministratorsSid);

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok_elev = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);

        is_system || (is_admin && ok_elev != 0 && elevation.TokenIsElevated != 0)
    }
}

async fn handle_pipe_client<H: RequestHandler>(
    stream: NamedPipeServer,
    handler: Arc<H>,
) -> Result<()> {
    let mut client_pid: u32 = 0;
    let raw_handle_val = stream.as_raw_handle() as isize;
    let ok = unsafe { GetNamedPipeClientProcessId(raw_handle_val as HANDLE, &mut client_pid) };
    if ok == 0 || client_pid == 0 {
        return Err(anyhow!("Failed resolving Named Pipe client PID"));
    }
    let (reader, mut writer) = tokio::io::split(stream);
    let mut buf_reader = BufReader::new(reader);

    while let Some(line) = read_bounded_line(&mut buf_reader, MAX_IPC_LINE_BYTES).await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Check elevation AFTER reading at least one message so Named Pipe impersonation
        // uses the security context of the latest message rather than failing before read.
        let client_elevated = is_pipe_client_elevated(raw_handle_val as HANDLE);
        let resp = match serde_json::from_str::<IpcRequest>(trimmed) {
            Ok(req) => handler.handle(req, client_pid, client_elevated).await,
            Err(e) => IpcResponse::Error {
                message: format!("Invalid IPC request: {e}"),
            },
        };
        let mut out = serde_json::to_string(&resp)?;
        out.push('\n');
        writer.write_all(out.as_bytes()).await?;
        writer.flush().await?;
    }
    Ok(())
}

pub async fn send_single_ipc_request(pipe_name: &str, req: &IpcRequest) -> Result<IpcResponse> {
    use tokio::net::windows::named_pipe::ClientOptions;

    const ERROR_PIPE_BUSY: i32 = 231;
    let mut attempts = 0usize;
    let client = loop {
        match ClientOptions::new().open(pipe_name) {
            Ok(c) => break c,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 5 => {
                attempts += 1;
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            }
            Err(e) => return Err(e.into()),
        }
    };
    let (reader, mut writer) = tokio::io::split(client);
    let mut payload = serde_json::to_string(req)?;
    payload.push('\n');
    writer.write_all(payload.as_bytes()).await?;
    writer.flush().await?;

    let mut buf_reader = BufReader::new(reader);
    let line = read_bounded_line(&mut buf_reader, MAX_IPC_LINE_BYTES)
        .await?
        .ok_or_else(|| anyhow!("Empty IPC response"))?;
    let resp: IpcResponse = serde_json::from_str(&line)?;
    Ok(resp)
}

#[allow(dead_code)]
pub fn default_pipe_name() -> &'static str {
    CONTROL_PIPE_NAME
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockHandler {
        blocked_pid: u32,
    }
    impl RequestHandler for MockHandler {
        fn handle<'a>(
            &'a self,
            req: IpcRequest,
            client_pid: u32,
            _client_elevated: bool,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + 'a>>
        {
            Box::pin(async move {
                if client_pid == self.blocked_pid {
                    return IpcResponse::Error {
                        message: "blocked controlled pid".into(),
                    };
                }
                match req {
                    IpcRequest::Ping => IpcResponse::Pong,
                    _ => IpcResponse::Ok,
                }
            })
        }
    }

    #[tokio::test]
    async fn named_pipe_roundtrip_and_controlled_pid_rejection() {
        // 1. Uncontrolled client succeeds
        let pipe_ok = format!(r"\\.\pipe\AntlaneTestOk_{}", std::process::id());
        let (tx1, rx1) = tokio::sync::watch::channel(false);
        let p_ok = pipe_ok.clone();
        let h_ok = Arc::new(MockHandler {
            blocked_pid: u32::MAX,
        });
        let srv1 = tokio::spawn(async move {
            let _ = run_ipc_server(h_ok, p_ok, false, rx1).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let resp = send_single_ipc_request(&pipe_ok, &IpcRequest::Ping)
            .await
            .unwrap();
        assert!(matches!(resp, IpcResponse::Pong));

        // Large YAML payload (> 64 KiB, within 8 MiB limit) succeeds for uncontrolled client
        let large_yaml = "proxies:\n".to_string() + &"  - name: n\n".repeat(8000);
        assert!(large_yaml.len() > 65536);
        let resp_large = send_single_ipc_request(
            &pipe_ok,
            &IpcRequest::ImportMihomoLocalYaml {
                name: "large.yaml".into(),
                yaml_content: large_yaml,
            },
        )
        .await
        .unwrap();
        assert!(matches!(resp_large, IpcResponse::Ok));

        let _ = tx1.send(true);
        let _ = srv1.await;

        // 2. Controlled client is rejected across all IPC commands (read, log, probe, and mutating)
        let pipe_blk = format!(r"\\.\pipe\AntlaneTestBlk_{}", std::process::id());
        let (tx2, rx2) = tokio::sync::watch::channel(false);
        let p_blk = pipe_blk.clone();
        let h_blk = Arc::new(MockHandler {
            blocked_pid: std::process::id(),
        });
        let srv2 = tokio::spawn(async move {
            let _ = run_ipc_server(h_blk, p_blk, false, rx2).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        for req in [
            IpcRequest::Ping,
            IpcRequest::GetStatus,
            IpcRequest::ClearEvents,
            IpcRequest::EmergencyUnlock,
        ] {
            let blocked = send_single_ipc_request(&pipe_blk, &req).await.unwrap();
            assert!(matches!(blocked, IpcResponse::Error { .. }));
        }

        let _ = tx2.send(true);
        let _ = srv2.await;
    }

    #[test]
    fn elevation_probe_fails_safely_on_null_pipe_handle() {
        assert!(!is_pipe_client_elevated(std::ptr::null_mut()));
    }
}
