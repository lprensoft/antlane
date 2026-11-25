use agentwall_common::{IpcRequest, IpcResponse, CONTROL_PIPE_NAME};
use agentwall_core::AgentWallEngine;
use anyhow::{anyhow, Result};
use std::ffi::c_void;
use std::os::windows::io::RawHandle;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::NamedPipeServer;
use tracing::{debug, error, info, warn};
use windows_sys::Win32::Foundation::{GetLastError, LocalFree, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

// SDDL: Allow full control to SYSTEM (SY) and Built-in Admins (BA),
// read+write to Authenticated Users (AU) so standard-user GUI can talk to SYSTEM/Admin service,
// and explicitly deny Network Logon (NU).
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)(D;;GA;;;NU)";

pub trait RequestHandler: Send + Sync + 'static {
    fn handle<'a>(
        &'a self,
        req: IpcRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + 'a>>;
}

pub struct ServiceIpcHandler {
    pub engine: Arc<AgentWallEngine>,
    pub shutdown_tx: tokio::sync::watch::Sender<bool>,
}

impl RequestHandler for ServiceIpcHandler {
    fn handle<'a>(
        &'a self,
        req: IpcRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + 'a>> {
        Box::pin(async move {
            if matches!(req, IpcRequest::Shutdown) {
                let _ = self.shutdown_tx.send(true);
                return IpcResponse::Ok;
            }
            self.engine.handle(req).await
        })
    }
}

impl RequestHandler for AgentWallEngine {
    fn handle<'a>(
        &'a self,
        req: IpcRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + 'a>> {
        Box::pin(async move {
            match req {
                IpcRequest::Ping => IpcResponse::Pong,
                IpcRequest::Shutdown => IpcResponse::Ok,
                IpcRequest::GetStatus => IpcResponse::Status {
                    data: self.get_status().await,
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
                IpcRequest::TestProxy { proxy } => IpcResponse::ProxyTested {
                    result: self.test_proxy(&proxy).await,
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
                IpcRequest::EmergencyUnlock => match self.emergency_unlock().await {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
            }
        })
    }
}

pub fn create_pipe_server(pipe_name: &str, use_sddl: bool) -> Result<NamedPipeServer> {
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

    let handle: HANDLE = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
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

pub async fn run_ipc_server<H: RequestHandler>(
    handler: Arc<H>,
    pipe_name: String,
    use_sddl: bool,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let mut server = create_pipe_server(&pipe_name, use_sddl)?;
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
                        server = match create_pipe_server(&pipe_name, use_sddl) {
                            Ok(s) => s,
                            Err(e) => {
                                error!("Failed creating next pipe instance: {}", e);
                                break;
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

async fn handle_pipe_client<H: RequestHandler>(
    stream: NamedPipeServer,
    handler: Arc<H>,
) -> Result<()> {
    let (reader, mut writer) = tokio::io::split(stream);
    let mut lines = BufReader::new(reader).lines();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<IpcRequest>(trimmed) {
            Ok(req) => handler.handle(req).await,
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

    let client = ClientOptions::new().open(pipe_name)?;
    let (reader, mut writer) = tokio::io::split(client);
    let mut payload = serde_json::to_string(req)?;
    payload.push('\n');
    writer.write_all(payload.as_bytes()).await?;
    writer.flush().await?;

    let mut lines = BufReader::new(reader).lines();
    let line = lines
        .next_line()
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

    struct MockHandler;
    impl RequestHandler for MockHandler {
        fn handle<'a>(
            &'a self,
            req: IpcRequest,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + 'a>>
        {
            Box::pin(async move {
                match req {
                    IpcRequest::Ping => IpcResponse::Pong,
                    _ => IpcResponse::Ok,
                }
            })
        }
    }

    #[tokio::test]
    async fn named_pipe_roundtrip_works_in_usermode() {
        let pipe_name = format!(r"\\.\pipe\AgentWallTest_{}", std::process::id());
        let (tx, rx) = tokio::sync::watch::channel(false);
        let p_clone = pipe_name.clone();
        let srv = tokio::spawn(async move {
            let _ = run_ipc_server(Arc::new(MockHandler), p_clone, false, rx).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let resp = send_single_ipc_request(&pipe_name, &IpcRequest::Ping)
            .await
            .unwrap();
        assert!(matches!(resp, IpcResponse::Pong));

        let _ = tx.send(true);
        let _ = srv.await;
    }
}
