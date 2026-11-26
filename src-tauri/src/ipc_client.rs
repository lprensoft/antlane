use agentwall_common::{IpcRequest, IpcResponse, CONTROL_PIPE_NAME};
use anyhow::{anyhow, Result};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::ClientOptions;

const ERROR_PIPE_BUSY: i32 = 231;

pub async fn request(req: IpcRequest) -> Result<IpcResponse> {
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

    let (reader, mut writer) = tokio::io::split(client);
    let mut payload = serde_json::to_string(&req)?;
    payload.push('\n');
    writer.write_all(payload.as_bytes()).await?;
    writer.flush().await?;

    let mut lines = BufReader::new(reader).lines();
    let line = lines
        .next_line()
        .await?
        .ok_or_else(|| anyhow!("Empty IPC response from service"))?;
    let resp: IpcResponse = serde_json::from_str(&line)?;
    Ok(resp)
}

pub async fn ping() -> bool {
    let res = tokio::time::timeout(Duration::from_millis(1500), request(IpcRequest::Ping)).await;
    matches!(res, Ok(Ok(IpcResponse::Pong)))
}
