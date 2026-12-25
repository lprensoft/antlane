use antlane_common::{
    AutomationConfig, AutomationStatusSnapshot, ConfigPresetInput, DefaultAppPolicy, EngineStatus,
    IpcRequest, IpcResponse, MihomoProfile, MinimalEngineStatus, PresetRegistrySnapshot,
    PresetSaveResult, PresetSwitchResult, StatusIpcRequest, StatusIpcResponse, CONTROL_PIPE_NAME,
    STATUS_PIPE_NAME, USER_PIPE_NAME,
};
use anyhow::{anyhow, bail, Result};
use serde::Serialize;
use std::os::windows::io::{AsRawHandle, RawHandle};
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::NamedPipeClient;
use uuid::Uuid;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, OPEN_EXISTING, READ_CONTROL, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT, SYNCHRONIZE,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;

const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_PIPE_BUSY: i32 = 231;
const MAX_IPC_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_STATUS_IPC_RESPONSE_BYTES: usize = 64 * 1024;
const IPC_REQUEST_TIMEOUT: Duration = Duration::from_secs(45);
const IPC_LONG_REQUEST_TIMEOUT: Duration = Duration::from_secs(90);
const IPC_EMERGENCY_UNLOCK_TIMEOUT: Duration = Duration::from_secs(8);

fn timeout_for_request(req: &IpcRequest) -> Duration {
    match req {
        IpcRequest::EmergencyUnlock => IPC_EMERGENCY_UNLOCK_TIMEOUT,
        IpcRequest::SaveMihomoConfig { .. }
        | IpcRequest::SaveUserMihomoConfig { .. }
        | IpcRequest::ReloadMihomo
        | IpcRequest::SetMihomoMode { .. }
        | IpcRequest::SetMihomoLogLevel { .. }
        | IpcRequest::SetMihomoBundledBinaryName { .. }
        | IpcRequest::ImportMihomoLocalYaml { .. }
        | IpcRequest::ImportMihomoShareLinks { .. }
        | IpcRequest::AddRemoteMihomoProfile { .. }
        | IpcRequest::RefreshMihomoProfile { .. }
        | IpcRequest::ActivateMihomoProfile { .. }
        | IpcRequest::DeleteMihomoProfile { .. }
        | IpcRequest::SaveRoutingTemplate { .. }
        | IpcRequest::ApplyRoutingTemplate { .. }
        | IpcRequest::DeleteRoutingTemplate { .. }
        | IpcRequest::UpdateMihomoProxyProvider { .. }
        | IpcRequest::UpdateMihomoRuleProvider { .. }
        | IpcRequest::ResetMihomoManagedCore
        | IpcRequest::SwitchPreset { .. }
        | IpcRequest::SavePreset { .. }
        | IpcRequest::ImportBackup { .. }
        | IpcRequest::SaveRule { .. }
        | IpcRequest::SaveRuleV2 { .. }
        | IpcRequest::DeleteRule { .. }
        | IpcRequest::DeleteRuleV2 { .. }
        | IpcRequest::SaveProxy { .. }
        | IpcRequest::SaveProxyV2 { .. }
        | IpcRequest::DeleteProxy { .. }
        | IpcRequest::SaveSystemUpdaterConfig { .. }
        | IpcRequest::SaveWslProxyConfig { .. }
        | IpcRequest::SaveCustomListeners { .. }
        | IpcRequest::SetBlockIpv6OnProxy { .. }
        | IpcRequest::SetDefaultAppPolicy { .. }
        | IpcRequest::SelectMihomoProxy { .. } => IPC_LONG_REQUEST_TIMEOUT,
        _ => IPC_REQUEST_TIMEOUT,
    }
}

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
    let elevated = crate::service_bootstrap::is_current_process_elevated();
    if !elevated && !req.is_standard_user_allowed() {
        return Err(anyhow!(
            "该操作需要管理员权限，请以管理员身份重启 Antlane 后重试"
        ));
    }
    let pipe_name = if elevated {
        CONTROL_PIPE_NAME
    } else {
        USER_PIPE_NAME
    };

    let mut attempts = 0;
    let client = loop {
        match open_pipe_client(pipe_name) {
            Ok(c) => break c,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 5 => {
                attempts += 1;
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) => {
                return Err(anyhow!(if elevated {
                    "需要管理员权限才能访问 Antlane 控制通道，请以管理员身份重启应用"
                } else {
                    "无权访问 Antlane 用户操作通道，请确认后台服务正常运行且当前进程未受代理规则管控"
                }))
            }
            Err(e) => return Err(anyhow!("Service offline or pipe unavailable ({e})")),
        }
    };
    verify_ipc_pipe_server(&client)?;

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
    let timeout = timeout_for_request(&req);
    request_with_timeout(req, timeout).await
}

pub async fn get_status_for_current_privilege() -> Result<EngineStatus> {
    if crate::service_bootstrap::is_current_process_elevated() {
        match request(IpcRequest::GetStatus).await? {
            IpcResponse::Status { data } => Ok(*data),
            IpcResponse::Error { message } => Err(anyhow!(message)),
            _ => Err(anyhow!("Unexpected IPC response")),
        }
    } else {
        match request(IpcRequest::GetUserStatus).await? {
            IpcResponse::UserStatus { data } => Ok(EngineStatus::from_user_status(*data)),
            IpcResponse::Error { message } => Err(anyhow!(message)),
            _ => Err(anyhow!("Unexpected IPC response")),
        }
    }
}

fn open_pipe_client(pipe_name: &str) -> std::io::Result<NamedPipeClient> {
    let wide_name: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    let desired_access = FILE_READ_DATA
        | FILE_WRITE_DATA
        | FILE_READ_ATTRIBUTES
        | FILE_WRITE_ATTRIBUTES
        | READ_CONTROL
        | SYNCHRONIZE;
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

/// Rejects a pipe server that is not the installed Antlane service (or its elevated daemon).
/// Without this check a local process that pre-creates the pipe could impersonate the service and
/// read the proxy passwords and subscription tokens the UI sends.
fn verify_ipc_pipe_server(client: &NamedPipeClient) -> Result<()> {
    let mut server_pid: u32 = 0;
    let ok =
        unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut server_pid) };
    if ok == 0 || server_pid == 0 {
        bail!("无法确认服务通道服务端进程身份，已关闭连接以防止凭据泄露");
    }
    crate::service_bootstrap::verify_pipe_handle_server_for_current_privilege(
        client.as_raw_handle() as HANDLE,
        server_pid,
    )
    .map_err(|msg| anyhow!("{msg}；已拒绝发送请求以防止凭据泄露"))
}

pub async fn request_status_with_timeout(
    req: StatusIpcRequest,
    timeout: Duration,
) -> Result<StatusIpcResponse> {
    let mut attempts = 0;
    let client = loop {
        match open_pipe_client(STATUS_PIPE_NAME) {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PresetDeleteResult {
    pub preset_id: Uuid,
    pub revision: u64,
}

pub async fn list_presets() -> Result<PresetRegistrySnapshot> {
    match request(IpcRequest::ListPresets).await? {
        IpcResponse::Presets { data } => Ok(*data),
        IpcResponse::Error { message } => Err(anyhow!(message)),
        _ => Err(anyhow!("Unexpected IPC response")),
    }
}

pub async fn switch_preset(preset_id: Uuid) -> Result<PresetSwitchResult> {
    match request(IpcRequest::SwitchPreset { preset_id }).await? {
        IpcResponse::PresetSwitched { result } => Ok(result),
        IpcResponse::Error { message } => Err(anyhow!(message)),
        _ => Err(anyhow!("Unexpected IPC response")),
    }
}

pub async fn save_preset(
    preset: ConfigPresetInput,
    clone_from_id: Option<Uuid>,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<PresetSaveResult> {
    match request(IpcRequest::SavePreset {
        preset,
        clone_from_id,
        expected_preset_id,
        expected_revision,
    })
    .await?
    {
        IpcResponse::PresetSaved { result } => Ok(*result),
        IpcResponse::Error { message } => Err(anyhow!(message)),
        _ => Err(anyhow!("Unexpected IPC response")),
    }
}

pub async fn duplicate_preset(source_preset_id: Uuid, name: String) -> Result<PresetSaveResult> {
    match request(IpcRequest::DuplicatePreset {
        source_preset_id,
        name,
    })
    .await?
    {
        IpcResponse::PresetSaved { result } => Ok(*result),
        IpcResponse::Error { message } => Err(anyhow!(message)),
        _ => Err(anyhow!("Unexpected IPC response")),
    }
}

pub async fn delete_preset(preset_id: Uuid) -> Result<PresetDeleteResult> {
    match request(IpcRequest::DeletePreset { preset_id }).await? {
        IpcResponse::PresetDeleted {
            preset_id,
            revision,
        } => Ok(PresetDeleteResult {
            preset_id,
            revision,
        }),
        IpcResponse::Error { message } => Err(anyhow!(message)),
        _ => Err(anyhow!("Unexpected IPC response")),
    }
}

pub async fn set_default_app_policy(
    policy: DefaultAppPolicy,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<PresetSaveResult> {
    match request(IpcRequest::SetDefaultAppPolicy {
        policy,
        expected_preset_id,
        expected_revision,
    })
    .await?
    {
        IpcResponse::PresetSaved { result } => Ok(*result),
        IpcResponse::Error { message } => Err(anyhow!(message)),
        _ => Err(anyhow!("Unexpected IPC response")),
    }
}

pub async fn get_automation_status() -> Result<AutomationStatusSnapshot> {
    match request(IpcRequest::GetAutomationStatus).await? {
        IpcResponse::AutomationStatus { data } => Ok(*data),
        IpcResponse::Error { message } => Err(anyhow!(message)),
        _ => Err(anyhow!("Unexpected IPC response")),
    }
}

pub async fn save_automation_config(config: AutomationConfig) -> Result<AutomationStatusSnapshot> {
    match request(IpcRequest::SaveAutomationConfig { config }).await? {
        IpcResponse::AutomationStatus { data } => Ok(*data),
        IpcResponse::Error { message } => Err(anyhow!(message)),
        _ => Err(anyhow!("Unexpected IPC response")),
    }
}

pub async fn refresh_wifi_status() -> Result<AutomationStatusSnapshot> {
    match request(IpcRequest::RefreshWifiStatus).await? {
        IpcResponse::AutomationStatus { data } => Ok(*data),
        IpcResponse::Error { message } => Err(anyhow!(message)),
        _ => Err(anyhow!("Unexpected IPC response")),
    }
}

pub async fn import_mihomo_local_yaml(
    name: String,
    yaml_content: String,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<MihomoProfile> {
    match request(IpcRequest::ImportMihomoLocalYaml {
        name,
        yaml_content,
        expected_preset_id,
        expected_revision,
    })
    .await?
    {
        IpcResponse::MihomoProfileSaved { profile } => Ok(*profile),
        IpcResponse::Error { message } => Err(anyhow!(message)),
        _ => Err(anyhow!("Unexpected IPC response")),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn add_remote_mihomo_profile(
    name: Option<String>,
    url: String,
    user_agent: Option<String>,
    update_interval_minutes: u32,
    use_proxy_for_update: bool,
    activate: bool,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<MihomoProfile> {
    match request(IpcRequest::AddRemoteMihomoProfile {
        name,
        url,
        user_agent,
        update_interval_minutes,
        use_proxy_for_update,
        activate,
        expected_preset_id,
        expected_revision,
    })
    .await?
    {
        IpcResponse::MihomoProfileSaved { profile } => Ok(*profile),
        IpcResponse::Error { message } => Err(anyhow!(message)),
        _ => Err(anyhow!("Unexpected IPC response")),
    }
}

pub async fn import_mihomo_share_links(
    name: String,
    links_text: String,
    activate: bool,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<MihomoProfile> {
    match request(IpcRequest::ImportMihomoShareLinks {
        name,
        links_text,
        activate,
        expected_preset_id,
        expected_revision,
    })
    .await?
    {
        IpcResponse::MihomoProfileSaved { profile } => Ok(*profile),
        IpcResponse::Error { message } => Err(anyhow!(message)),
        _ => Err(anyhow!("Unexpected IPC response")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_delete_result_serializes_with_expected_field_names() {
        let id = Uuid::nil();
        let val = serde_json::to_value(PresetDeleteResult {
            preset_id: id,
            revision: 4,
        })
        .unwrap();
        assert_eq!(val["preset_id"], "00000000-0000-0000-0000-000000000000");
        assert_eq!(val["revision"], 4);
    }

    #[test]
    fn timeout_for_request_scopes_emergency_unlock_and_reload_operations() {
        assert_eq!(
            timeout_for_request(&IpcRequest::EmergencyUnlock),
            Duration::from_secs(8)
        );
        assert_eq!(
            timeout_for_request(&IpcRequest::ReloadMihomo),
            Duration::from_secs(90)
        );
        assert_eq!(
            timeout_for_request(&IpcRequest::SaveMihomoConfig {
                config: antlane_common::MihomoConfig::default(),
                apply_bundled_binary_name: false,
                expected_preset_id: None,
                expected_revision: None,
            }),
            Duration::from_secs(90)
        );
        assert_eq!(
            timeout_for_request(&IpcRequest::SwitchPreset {
                preset_id: Uuid::nil(),
            }),
            Duration::from_secs(90)
        );
        assert_eq!(
            timeout_for_request(&IpcRequest::ImportMihomoLocalYaml {
                name: "test.yaml".into(),
                yaml_content: String::new(),
                expected_preset_id: None,
                expected_revision: None,
            }),
            Duration::from_secs(90)
        );
        assert_eq!(
            timeout_for_request(&IpcRequest::GetStatus),
            Duration::from_secs(45)
        );
    }
}
