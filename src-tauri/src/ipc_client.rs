use antlane_common::{IpcRequest, IpcResponse, CONTROL_PIPE_NAME};
use anyhow::{anyhow, bail, Result};
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::ClientOptions;

const ERROR_PIPE_BUSY: i32 = 231;
const MAX_IPC_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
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

pub async fn ping() -> bool {
    let res = tokio::time::timeout(Duration::from_millis(1500), request(IpcRequest::Ping)).await;
    matches!(res, Ok(Ok(IpcResponse::Pong)))
}
