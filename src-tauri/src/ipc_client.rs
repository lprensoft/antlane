use agentwall_common::{IpcRequest, IpcResponse, CONTROL_PIPE_NAME};
use anyhow::{anyhow, Result};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::ClientOptions;

pub async fn request(req: IpcRequest) -> Result<IpcResponse> {
    let client = ClientOptions::new()
        .open(CONTROL_PIPE_NAME)
        .map_err(|e| anyhow!("Service offline or pipe unavailable ({e})"))?;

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
