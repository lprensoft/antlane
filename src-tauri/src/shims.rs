use antlane_cli::shim;
use antlane_common::{
    ShimCommandCandidate, ShimDoctorReport, ShimManifest, ShimPathStatus, ShimSaveInput,
    ShimSnapshot,
};

#[tauri::command]
pub async fn get_shims_snapshot() -> Result<ShimSnapshot, String> {
    tokio::task::spawn_blocking(shim::get_shims_snapshot)
        .await
        .map_err(|e| format!("读取垫片状态失败: {e}"))?
}

#[tauri::command]
pub async fn save_shim(input: ShimSaveInput) -> Result<ShimSnapshot, String> {
    tokio::task::spawn_blocking(move || {
        let dir = shim::default_shims_dir();
        shim::save_shim_in_dir(&dir, input, None)?;
        shim::get_shims_snapshot()
    })
    .await
    .map_err(|e| format!("保存垫片失败: {e}"))?
}

#[tauri::command]
pub async fn toggle_shim(name: String, enabled: bool) -> Result<ShimSnapshot, String> {
    tokio::task::spawn_blocking(move || {
        let dir = shim::default_shims_dir();
        shim::toggle_shim_in_dir(&dir, &name, enabled)?;
        shim::get_shims_snapshot()
    })
    .await
    .map_err(|e| format!("切换垫片状态失败: {e}"))?
}

#[tauri::command]
pub async fn delete_shim(name: String) -> Result<ShimSnapshot, String> {
    tokio::task::spawn_blocking(move || {
        let dir = shim::default_shims_dir();
        shim::delete_shim_in_dir(&dir, &name)?;
        shim::get_shims_snapshot()
    })
    .await
    .map_err(|e| format!("删除垫片失败: {e}"))?
}

#[tauri::command]
pub async fn set_shims_path_enabled(enabled: bool) -> Result<ShimPathStatus, String> {
    tokio::task::spawn_blocking(move || shim::set_shims_path_enabled(enabled))
        .await
        .map_err(|e| format!("更新用户 PATH 失败: {e}"))?
}

#[tauri::command]
pub async fn sync_shims() -> Result<(ShimManifest, usize), String> {
    tokio::task::spawn_blocking(|| {
        let dir = shim::default_shims_dir();
        shim::sync_shims_in_dir(&dir, None)
    })
    .await
    .map_err(|e| format!("同步垫片失败: {e}"))?
}

#[tauri::command]
pub async fn run_shims_doctor() -> Result<ShimDoctorReport, String> {
    tokio::task::spawn_blocking(|| {
        let dir = shim::default_shims_dir();
        shim::run_doctor(&dir)
    })
    .await
    .map_err(|e| format!("运行垫片体检失败: {e}"))?
}

#[tauri::command]
pub async fn resolve_shim_command_candidates(
    query: String,
) -> Result<Vec<ShimCommandCandidate>, String> {
    tokio::task::spawn_blocking(move || shim::resolve_command_candidates(&query))
        .await
        .map_err(|e| format!("解析命令候选失败: {e}"))
}
