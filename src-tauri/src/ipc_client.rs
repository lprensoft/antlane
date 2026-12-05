use antlane_common::{
    IpcRequest, IpcResponse, MinimalEngineStatus, StatusIpcRequest, StatusIpcResponse,
    CONTROL_PIPE_NAME, STATUS_PIPE_NAME,
};
use anyhow::{anyhow, bail, Result};
use std::os::windows::io::RawHandle;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, OPEN_EXISTING, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT, SYNCHRONIZE,
};

const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_PIPE_BUSY: i32 = 231;
const MAX_IPC_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_STATUS_IPC_RESPONSE_BYTES: usize = 64 * 1024;
const IPC_REQUEST_TIMEOUT: Duration = Duration::from_secs(45);

pub(crate) async fn read_bounded_response_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>> {
    let mut buf = Vec::with_capacity(1024);
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + pos + 1 > max_bytes {
                bail!("IPC response exceeded {max_bytes} byte limit");
            }
            buf.extend_from_slice(&available[..=pos]);
            reader.consume(pos + 1);
            break;
        }
        if buf.len() + available.len() > max_bytes {
            bail!("IPC response exceeded {max_bytes} byte limit");
        }
        let len = available.len();
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    let text = String::from_utf8(buf).map_err(|_| anyhow!("Invalid UTF-8 in IPC response"))?;
    Ok(Some(text))
}

pub async fn request_with_timeout(req: IpcRequest, timeout: Duration) -> Result<IpcResponse> {
    let mut attempts = 0;
    let client = loop {
        match ClientOptions::new().open(CONTROL_PIPE_NAME) {
            Ok(c) => break c,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 5 => {
                attempts += 1;
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) => {
                return Err(anyhow!(
                    "需要管理员权限才能访问 Antlane 控制通道，请以管理员身份重启应用"
                ))
            }
            Err(e) => return Err(anyhow!("Service offline or pipe unavailable ({e})")),
        }
    };

    tokio::time::timeout(timeout, async move {
        let (reader, mut writer) = tokio::io::split(client);
        let mut payload = serde_json::to_string(&req)?;
        payload.push('\n');
        writer.write_all(payload.as_bytes()).await?;
        writer.flush().await?;

        let mut buf_reader = BufReader::new(reader);
        let line = read_bounded_response_line(&mut buf_reader, MAX_IPC_RESPONSE_BYTES)
            .await?
            .ok_or_else(|| anyhow!("Empty IPC response from service"))?;
        let resp: IpcResponse = serde_json::from_str(&line)?;
        Ok(resp)
    })
    .await
    .map_err(|_| anyhow!("IPC request timed out"))?
}

pub async fn request(req: IpcRequest) -> Result<IpcResponse> {
    request_with_timeout(req, IPC_REQUEST_TIMEOUT).await
}

fn open_status_pipe_client(pipe_name: &str) -> std::io::Result<NamedPipeClient> {
    let wide_name: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    let desired_access =
        FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;
    let flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;
    let handle = unsafe {
        CreateFileW(
            wide_name.as_ptr(),
            desired_access,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            flags,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    unsafe { NamedPipeClient::from_raw_handle(handle as RawHandle) }
}

pub async fn request_status_with_timeout(
    req: StatusIpcRequest,
    timeout: Duration,
) -> Result<StatusIpcResponse> {
    let mut attempts = 0;
    let client = loop {
        match open_status_pipe_client(STATUS_PIPE_NAME) {
            Ok(c) => break c,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 5 => {
                attempts += 1;
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            Err(e) => return Err(anyhow!("Service offline or status pipe unavailable ({e})")),
        }
    };

    tokio::time::timeout(timeout, async move {
        let (reader, mut writer) = tokio::io::split(client);
        let mut payload = serde_json::to_string(&req)?;
        payload.push('\n');
        writer.write_all(payload.as_bytes()).await?;
        writer.flush().await?;

        let mut buf_reader = BufReader::new(reader);
        let line = read_bounded_response_line(&mut buf_reader, MAX_STATUS_IPC_RESPONSE_BYTES)
            .await?
            .ok_or_else(|| anyhow!("Empty status IPC response from service"))?;
        let resp: StatusIpcResponse = serde_json::from_str(&line)?;
        Ok(resp)
    })
    .await
    .map_err(|_| anyhow!("Status IPC request timed out"))?
}

pub async fn get_minimal_status() -> Result<MinimalEngineStatus> {
    match request_status_with_timeout(StatusIpcRequest::GetMinimalStatus, Duration::from_secs(3))
        .await?
    {
        StatusIpcResponse::MinimalStatus { data } => Ok(data),
        StatusIpcResponse::Error { message } => Err(anyhow!(message)),
        _ => Err(anyhow!("Unexpected status IPC response")),
    }
}

pub async fn ping() -> bool {
    let res = request_status_with_timeout(StatusIpcRequest::Ping, Duration::from_millis(1500)).await;
    matches!(res, Ok(StatusIpcResponse::Pong))
}
