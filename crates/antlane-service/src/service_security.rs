use anyhow::{anyhow, Result};
use std::ffi::c_void;
use std::fmt;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf, Prefix};
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetAce, GetAclInformation, AclSizeInformation, ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION,
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetDriveTypeW, GetFileInformationByHandle, QueryDosDeviceW,
    BY_HANDLE_FILE_INFORMATION, FILE_APPEND_DATA, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, OPEN_EXISTING,
};

pub const EXIT_CODE_UNSAFE_INSTALL_DIR: i32 = 20;
pub const EXIT_CODE_UNSAFE_DIR_DISABLE_FAILED: i32 = 21;
pub const EXIT_CODE_UNSAFE_SERVICE_START: i32 = 22;
pub const EXIT_CODE_UNSAFE_SERVICE_START_DISABLE_FAILED: i32 = 23;

const INSTALLER_TARGET_FILES: &[&str] = &[
    "antlane.exe",
    "antlane-service.exe",
    "WinDivert.dll",
    "WinDivert64.sys",
    "mihomo.exe",
    "geoip.metadb",
    "geoip.dat",
    "geosite.dat",
    "uninstall.exe",
    "LICENSE",
    "README.md",
    "README.zh-TW.md",
    "README.en.md",
    "README.ru.md",
];

const SID_LOCAL_SYSTEM: &str = "S-1-5-18";
const SID_BUILTIN_ADMINISTRATORS: &str = "S-1-5-32-544";
const SID_TRUSTED_INSTALLER: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

const ACCESS_ALLOWED_ACE_TYPE_VAL: u8 = 0;
const ACCESS_DENIED_ACE_TYPE_VAL: u8 = 1;
const ACCESS_DENIED_OBJECT_ACE_TYPE_VAL: u8 = 6;
const ACCESS_DENIED_CALLBACK_ACE_TYPE_VAL: u8 = 10;
const ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE_VAL: u8 = 12;
const INHERIT_ONLY_ACE_FLAG: u8 = 0x08;
const DRIVE_FIXED_TYPE: u32 = 3;

const DELETE_RIGHT: u32 = 0x0001_0000;
const WRITE_DAC_RIGHT: u32 = 0x0004_0000;
const WRITE_OWNER_RIGHT: u32 = 0x0008_0000;
const GENERIC_ALL_RIGHT: u32 = 0x1000_0000;
const GENERIC_WRITE_RIGHT: u32 = 0x4000_0000;

pub(crate) const STRICT_WRITE_MASK: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_DELETE_CHILD
    | FILE_WRITE_ATTRIBUTES
    | DELETE_RIGHT
    | WRITE_DAC_RIGHT
    | WRITE_OWNER_RIGHT
    | GENERIC_WRITE_RIGHT
    | GENERIC_ALL_RIGHT;

pub(crate) const INTERMEDIATE_WRITE_MASK: u32 =
    DELETE_RIGHT | FILE_DELETE_CHILD | WRITE_DAC_RIGHT | WRITE_OWNER_RIGHT | GENERIC_ALL_RIGHT;

pub(crate) const DRIVE_ROOT_WRITE_MASK: u32 =
    FILE_DELETE_CHILD | WRITE_DAC_RIGHT | WRITE_OWNER_RIGHT | GENERIC_ALL_RIGHT;

const SIBLING_PRIVILEGED_FILES: &[&str] = &["WinDivert.dll", "WinDivert64.sys", "mihomo.exe"];

#[derive(Debug, Clone)]
pub struct UnsafeServicePathError(pub String);

impl fmt::Display for UnsafeServicePathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnsafeServicePathError {}

#[derive(Debug, Clone)]
pub struct UnsafeServicePathDisableFailedError(pub String);

impl fmt::Display for UnsafeServicePathDisableFailedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnsafeServicePathDisableFailedError {}

#[derive(Debug, Clone)]
pub struct UnsafeServiceStartError(pub String);

impl fmt::Display for UnsafeServiceStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnsafeServiceStartError {}

#[derive(Debug, Clone)]
pub struct UnsafeServiceStartDisableFailedError(pub String);

impl fmt::Display for UnsafeServiceStartDisableFailedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnsafeServiceStartDisableFailedError {}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InstallDirValidationOptions {
    pub require_exists: bool,
    pub allow_unhardened_leaf: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathSecurityTier {
    LeafOrBinary,
    IntermediateAncestor,
    DriveRoot,
}

impl PathSecurityTier {
    fn mask(self) -> u32 {
        match self {
            Self::LeafOrBinary => STRICT_WRITE_MASK,
            Self::IntermediateAncestor => INTERMEDIATE_WRITE_MASK,
            Self::DriveRoot => DRIVE_ROOT_WRITE_MASK,
        }
    }

    pub(crate) fn require_privileged_owner(self) -> bool {
        match self {
            Self::LeafOrBinary | Self::IntermediateAncestor | Self::DriveRoot => true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AceDisposition {
    Skip,
    CheckAllowed,
}

pub(crate) fn classify_dacl_ace(ace_type: u8, ace_flags: u8) -> std::result::Result<AceDisposition, u8> {
    if (ace_flags & INHERIT_ONLY_ACE_FLAG) != 0 {
        return Ok(AceDisposition::Skip);
    }
    match ace_type {
        ACCESS_ALLOWED_ACE_TYPE_VAL => Ok(AceDisposition::CheckAllowed),
        ACCESS_DENIED_ACE_TYPE_VAL
        | ACCESS_DENIED_OBJECT_ACE_TYPE_VAL
        | ACCESS_DENIED_CALLBACK_ACE_TYPE_VAL
        | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE_VAL => Ok(AceDisposition::Skip),
        other => Err(other),
    }
}

pub(crate) fn is_privileged_sid_str(sid: &str) -> bool {
    let trimmed = sid.trim();
    trimmed.eq_ignore_ascii_case(SID_LOCAL_SYSTEM)
        || trimmed.eq_ignore_ascii_case(SID_BUILTIN_ADMINISTRATORS)
        || trimmed.eq_ignore_ascii_case(SID_TRUSTED_INSTALLER)
}

pub(crate) fn ace_grants_disallowed_access(
    ace_type: u8,
    ace_flags: u8,
    access_mask: u32,
    sid_str: &str,
    tier: PathSecurityTier,
) -> bool {
    if ace_type != ACCESS_ALLOWED_ACE_TYPE_VAL {
        return false;
    }
    if (ace_flags & INHERIT_ONLY_ACE_FLAG) != 0 {
        return false;
    }
    if is_privileged_sid_str(sid_str) {
        return false;
    }
    (access_mask & tier.mask()) != 0
}

pub(crate) fn is_subst_dos_device_target(target: &str) -> bool {
    target.trim_start().starts_with(r"\??\")
}

struct SecurityDescriptorGuard(PSECURITY_DESCRIPTOR);

impl Drop for SecurityDescriptorGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0 as *mut c_void);
            }
        }
    }
}

struct LocalFreeStrGuard(*mut u16);

impl Drop for LocalFreeStrGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0 as *mut c_void);
            }
        }
    }
}

struct FileHandleGuard(HANDLE);

impl Drop for FileHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub(crate) fn check_single_hard_link(path: &Path) -> Result<()> {
    let wide: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(UnsafeServicePathError(format!(
            "无法打开目标文件 '{}' 校验 NTFS 硬链接计数：{}",
            path.display(),
            std::io::Error::last_os_error()
        ))
        .into());
    }
    let _guard = FileHandleGuard(handle);

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    if ok == 0 {
        return Err(UnsafeServicePathError(format!(
            "无法读取目标文件 '{}' 信息：{}",
            path.display(),
            std::io::Error::last_os_error()
        ))
        .into());
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(UnsafeServicePathError(format!(
            "拒绝安装：既有目标文件 '{}' 包含符号链接或重解析点",
            path.display()
        ))
        .into());
    }
    if info.nNumberOfLinks != 1 {
        return Err(UnsafeServicePathError(format!(
            "拒绝安装：既有目标文件 '{}' 包含多个 NTFS 硬链接 (links={})，可能覆盖安装目录外文件",
            path.display(),
            info.nNumberOfLinks
        ))
        .into());
    }
    Ok(())
}

unsafe fn sid_to_string(psid: PSID) -> Result<String> {
    if psid.is_null() {
        return Err(anyhow!("Null SID pointer"));
    }
    let mut wide_ptr: *mut u16 = std::ptr::null_mut();
    let ok = ConvertSidToStringSidW(psid, &mut wide_ptr);
    if ok == 0 || wide_ptr.is_null() {
        return Err(anyhow!("ConvertSidToStringSidW failed"));
    }
    let _guard = LocalFreeStrGuard(wide_ptr);
    let mut len = 0usize;
    while *wide_ptr.add(len) != 0 {
        len += 1;
    }
    Ok(String::from_utf16_lossy(std::slice::from_raw_parts(
        wide_ptr, len,
    )))
}

fn check_not_reparse_point(path: &Path) -> Result<fs::Metadata> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        UnsafeServicePathError(format!(
            "无法检查服务路径属性 '{}'：{e}",
            path.display()
        ))
    })?;
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(UnsafeServicePathError(format!(
            "拒绝注册服务：路径 '{}' 包含符号链接或重解析点",
            path.display()
        ))
        .into());
    }
    Ok(meta)
}

fn validate_path_acl(path: &Path, tier: PathSecurityTier) -> Result<()> {
    let wide_path: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut owner_sid: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();

    let status = unsafe {
        GetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner_sid,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    let _sd_guard = SecurityDescriptorGuard(sd);

    if status != ERROR_SUCCESS {
        return Err(UnsafeServicePathError(format!(
            "无法读取路径 '{}' 的 NTFS 安全描述符 (error={status})",
            path.display()
        ))
        .into());
    }

    if tier.require_privileged_owner() {
        let owner_str = unsafe { sid_to_string(owner_sid) }.map_err(|e| {
            UnsafeServicePathError(format!(
                "无法解析路径 '{}' 的所有者 SID：{e}",
                path.display()
            ))
        })?;
        if !is_privileged_sid_str(&owner_str) {
            return Err(UnsafeServicePathError(format!(
                "拒绝注册服务：路径 '{}' 的所有者 ({owner_str}) 不是 SYSTEM、Administrators 或 TrustedInstaller",
                path.display()
            ))
            .into());
        }
    }

    if dacl.is_null() {
        return Err(UnsafeServicePathError(format!(
            "拒绝注册服务：路径 '{}' 缺少显式 DACL（存在未受限访问风险）",
            path.display()
        ))
        .into());
    }

    let mut size_info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    let ok_info = unsafe {
        GetAclInformation(
            dacl as *const ACL,
            &mut size_info as *mut _ as *mut c_void,
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if ok_info == 0 {
        return Err(UnsafeServicePathError(format!(
            "无法读取路径 '{}' 的 DACL ACE 列表",
            path.display()
        ))
        .into());
    }

    for idx in 0..size_info.AceCount {
        let mut ace_ptr: *mut c_void = std::ptr::null_mut();
        if unsafe { GetAce(dacl as *const ACL, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            return Err(UnsafeServicePathError(format!(
                "无法读取路径 '{}' 的第 {} 条 DACL ACE",
                path.display(),
                idx
            ))
            .into());
        }
        let header = unsafe { &*(ace_ptr as *const windows_sys::Win32::Security::ACE_HEADER) };
        match classify_dacl_ace(header.AceType, header.AceFlags) {
            Ok(AceDisposition::Skip) => continue,
            Err(unexpected_type) => {
                return Err(UnsafeServicePathError(format!(
                    "拒绝注册服务：路径 '{}' 包含不受支持的 DACL ACE 类型 ({unexpected_type})",
                    path.display()
                ))
                .into());
            }
            Ok(AceDisposition::CheckAllowed) => {}
        }

        let ace = unsafe { &*(ace_ptr as *const ACCESS_ALLOWED_ACE) };
        let psid = (&ace.SidStart as *const u32) as PSID;
        let sid_str = unsafe { sid_to_string(psid) }.unwrap_or_else(|_| "unknown".to_string());
        if ace_grants_disallowed_access(
            header.AceType,
            header.AceFlags,
            ace.Mask,
            &sid_str,
            tier,
        ) {
            return Err(UnsafeServicePathError(format!(
                "拒绝注册服务：路径 '{}' 允许非特权账户 ({sid_str}) 写入或修改权限 (mask=0x{:08x})，可能导致 LocalSystem 提权风险。请将 Antlane 安装到 C:\\Program Files\\Antlane 等受管理员保护的目录。",
                path.display(),
                ace.Mask
            ))
            .into());
        }
    }

    Ok(())
}

fn validate_fixed_non_subst_drive(drive_letter: u8, display_path: &Path) -> Result<()> {
    let letter_char = (drive_letter as char).to_ascii_uppercase();
    let root_str = format!("{letter_char}:\\");
    let root_w: Vec<u16> = root_str.encode_utf16().chain(std::iter::once(0)).collect();
    let drive_type = unsafe { GetDriveTypeW(root_w.as_ptr()) };
    if drive_type != DRIVE_FIXED_TYPE {
        return Err(UnsafeServicePathError(format!(
            "拒绝注册服务：仅支持本地固定磁盘（DRIVE_FIXED），不支持驱动器 '{root_str}' (type={drive_type}, path='{}')",
            display_path.display()
        ))
        .into());
    }

    let dos_name = format!("{letter_char}:");
    let dos_w: Vec<u16> = dos_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut buf = [0u16; 1024];
    let len = unsafe { QueryDosDeviceW(dos_w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 {
        return Err(UnsafeServicePathError(format!(
            "拒绝注册服务：无法验证驱动器 '{dos_name}' 的设备映射"
        ))
        .into());
    }
    let first_nul = buf[..len as usize]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(len as usize);
    let target = String::from_utf16_lossy(&buf[..first_nul]);
    if is_subst_dos_device_target(&target) {
        return Err(UnsafeServicePathError(format!(
            "拒绝注册服务：不支持虚拟映射驱动器 '{dos_name}' ({target})"
        ))
        .into());
    }

    Ok(())
}

fn ensure_local_disk_absolute_path(path: &Path) -> Result<PathBuf> {
    let clean = crate::updater::strip_verbatim_prefix(path);
    let mut comps = clean.components();
    let drive_letter = match (comps.next(), comps.next()) {
        (Some(Component::Prefix(prefix)), Some(Component::RootDir)) => match prefix.kind() {
            Prefix::Disk(d) => d,
            _ => {
                return Err(UnsafeServicePathError(format!(
                    "拒绝注册服务：仅支持本地磁盘路径，不支持网络/UNC 路径 '{}'",
                    clean.display()
                ))
                .into());
            }
        },
        _ => {
            return Err(UnsafeServicePathError(format!(
                "拒绝注册服务：服务可执行路径 '{}' 必须是包含盘符的绝对路径",
                clean.display()
            ))
            .into());
        }
    };

    for comp in comps {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            return Err(UnsafeServicePathError(format!(
                "拒绝注册服务：服务可执行路径 '{}' 不允许包含相对导航片段（. 或 ..）",
                clean.display()
            ))
            .into());
        }
    }

    validate_fixed_non_subst_drive(drive_letter, &clean)?;
    Ok(clean)
}

/// Validates that the service executable, its directory, existing privileged sibling binaries,
/// and all ancestor directories up to the drive root are free of reparse points and cannot be
/// modified or replaced by non-privileged (non-SYSTEM / non-Administrator / non-TrustedInstaller) users.
pub fn validate_service_binary_security(exe_path: &Path) -> Result<()> {
    let clean_exe = ensure_local_disk_absolute_path(exe_path)?;

    let exe_meta = check_not_reparse_point(&clean_exe)?;
    if !exe_meta.is_file() {
        return Err(UnsafeServicePathError(format!(
            "拒绝注册服务：'{}' 不是常规可执行文件",
            clean_exe.display()
        ))
        .into());
    }
    let canon_exe = fs::canonicalize(&clean_exe).map_err(|e| {
        UnsafeServicePathError(format!(
            "无法规范化服务可执行路径 '{}'：{e}",
            clean_exe.display()
        ))
    })?;
    let canon_clean = crate::updater::strip_verbatim_prefix(&canon_exe);
    if crate::updater::normalize_path_key(&canon_clean)
        != crate::updater::normalize_path_key(&clean_exe)
    {
        return Err(UnsafeServicePathError(format!(
            "拒绝注册服务：路径 '{}' 与规范路径 '{}' 不一致（可能包含短文件名或隐藏重解析点）",
            clean_exe.display(),
            canon_clean.display()
        ))
        .into());
    }
    validate_path_acl(&clean_exe, PathSecurityTier::LeafOrBinary)?;

    let exe_dir = clean_exe.parent().ok_or_else(|| {
        UnsafeServicePathError(format!(
            "拒绝注册服务：无法确定 '{}' 所在目录",
            clean_exe.display()
        ))
    })?;
    if exe_dir.parent().is_none() {
        return Err(UnsafeServicePathError(format!(
            "拒绝注册服务：不允许直接将磁盘根目录 '{}' 作为服务安装目录",
            exe_dir.display()
        ))
        .into());
    }

    let dir_meta = check_not_reparse_point(exe_dir)?;
    if !dir_meta.is_dir() {
        return Err(UnsafeServicePathError(format!(
            "拒绝注册服务：'{}' 不是有效目录",
            exe_dir.display()
        ))
        .into());
    }
    validate_path_acl(exe_dir, PathSecurityTier::LeafOrBinary)?;

    for sibling_name in SIBLING_PRIVILEGED_FILES {
        let sibling_path = exe_dir.join(sibling_name);
        match fs::symlink_metadata(&sibling_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(UnsafeServicePathError(format!(
                    "无法检查同目录组件 '{}' 属性：{e}",
                    sibling_path.display()
                ))
                .into());
            }
            Ok(sibling_meta) => {
                if (sibling_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(UnsafeServicePathError(format!(
                        "拒绝注册服务：同目录组件 '{}' 包含符号链接或重解析点",
                        sibling_path.display()
                    ))
                    .into());
                }
                if !sibling_meta.is_file() {
                    return Err(UnsafeServicePathError(format!(
                        "拒绝注册服务：同目录组件 '{}' 不是常规文件",
                        sibling_path.display()
                    ))
                    .into());
                }
                validate_path_acl(&sibling_path, PathSecurityTier::LeafOrBinary)?;
            }
        }
    }

    let mut cur_opt = exe_dir.parent();
    while let Some(ancestor) = cur_opt {
        let meta = check_not_reparse_point(ancestor)?;
        if !meta.is_dir() {
            return Err(UnsafeServicePathError(format!(
                "拒绝注册服务：父路径 '{}' 不是目录",
                ancestor.display()
            ))
            .into());
        }
        let tier = if ancestor.parent().is_none() {
            PathSecurityTier::DriveRoot
        } else {
            PathSecurityTier::IntermediateAncestor
        };
        validate_path_acl(ancestor, tier)?;
        cur_opt = ancestor.parent();
    }

    Ok(())
}

/// Validates the executable path registered for an already-installed service before the service is
/// started. A legacy service may still point at a directory that standard users can write to, so
/// starting it would let a replaced binary run with `LocalSystem` rights.
pub fn validate_registered_service_start_path(configured_exe: &Path) -> Result<()> {
    if let Err(detail) = validate_service_binary_security(configured_exe) {
        tracing::warn!(
            "Refusing to start service: registered executable '{}' failed security validation: {detail}",
            configured_exe.display()
        );
        return Err(UnsafeServiceStartError(format!(
            "拒绝启动系统服务：已注册的服务可执行路径 '{}' 未通过安全校验，该路径可能允许普通用户替换服务程序，已自动禁用其开机自启。请使用安装包将 Antlane 安装到受管理员保护的目录（例如 C:\\Program Files\\Antlane）后重新安装服务。",
            configured_exe.display()
        ))
        .into());
    }
    Ok(())
}

/// Validates a raw SCM `ImagePath` command line before starting an already-installed service,
/// rejecting ambiguous unquoted paths with spaces as well as insecure executable locations.
pub fn validate_registered_service_image_path(raw_image_path: &Path) -> Result<PathBuf> {
    let configured_exe =
        crate::updater::parse_service_binary_exe_strict(raw_image_path).map_err(|detail| {
            tracing::warn!(
                "Refusing to start service: registered ImagePath '{}' is invalid or ambiguous: {detail}",
                raw_image_path.display()
            );
            UnsafeServiceStartError(format!(
                "拒绝启动系统服务：已注册的服务命令行 '{}' 存在引号缺失或路径歧义（{detail}），已自动禁用其开机自启。请使用安装包将 Antlane 安装到受管理员保护的目录（例如 C:\\Program Files\\Antlane）后重新安装服务。",
                raw_image_path.display()
            ))
        })?;
    validate_registered_service_start_path(&configured_exe)?;
    Ok(configured_exe)
}

fn validate_ancestor_chain(start_dir: &Path, require_all_ancestors_exist: bool) -> Result<()> {
    let mut cur_opt = start_dir.parent();
    let mut checked_canon_for_deepest = false;
    while let Some(ancestor) = cur_opt {
        match fs::symlink_metadata(ancestor) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if require_all_ancestors_exist {
                    return Err(UnsafeServicePathError(format!(
                        "无法检查父路径属性 '{}'：{e}",
                        ancestor.display()
                    ))
                    .into());
                }
                cur_opt = ancestor.parent();
                continue;
            }
            Err(e) => {
                return Err(UnsafeServicePathError(format!(
                    "无法检查父路径属性 '{}'：{e}",
                    ancestor.display()
                ))
                .into());
            }
            Ok(meta) => {
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(UnsafeServicePathError(format!(
                        "拒绝注册服务：父路径 '{}' 包含符号链接或重解析点",
                        ancestor.display()
                    ))
                    .into());
                }
                if !meta.is_dir() {
                    return Err(UnsafeServicePathError(format!(
                        "拒绝注册服务：父路径 '{}' 不是目录",
                        ancestor.display()
                    ))
                    .into());
                }
                if !checked_canon_for_deepest {
                    let canon = fs::canonicalize(ancestor).map_err(|e| {
                        UnsafeServicePathError(format!(
                            "无法规范化父路径 '{}'：{e}",
                            ancestor.display()
                        ))
                    })?;
                    let canon_clean = crate::updater::strip_verbatim_prefix(&canon);
                    if crate::updater::normalize_path_key(&canon_clean)
                        != crate::updater::normalize_path_key(ancestor)
                    {
                        return Err(UnsafeServicePathError(format!(
                            "拒绝注册服务：父路径 '{}' 与规范路径 '{}' 不一致（可能包含短文件名或隐藏重解析点）",
                            ancestor.display(),
                            canon_clean.display()
                        ))
                        .into());
                    }
                    checked_canon_for_deepest = true;
                }
                let tier = if ancestor.parent().is_none() {
                    PathSecurityTier::DriveRoot
                } else {
                    PathSecurityTier::IntermediateAncestor
                };
                validate_path_acl(ancestor, tier)?;
                cur_opt = ancestor.parent();
            }
        }
    }
    Ok(())
}

/// Validates a target installation directory before any privileged file extraction occurs.
pub fn validate_service_install_dir_security(
    dir_path: &Path,
    opts: InstallDirValidationOptions,
) -> Result<()> {
    let clean_dir = ensure_local_disk_absolute_path(dir_path)?;
    if clean_dir.parent().is_none() {
        return Err(UnsafeServicePathError(format!(
            "拒绝安装：不允许直接将磁盘根目录 '{}' 作为服务安装目录",
            clean_dir.display()
        ))
        .into());
    }

    match fs::symlink_metadata(&clean_dir) {
        Ok(dir_meta) => {
            if (dir_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(UnsafeServicePathError(format!(
                    "拒绝安装：目标目录 '{}' 包含符号链接或重解析点",
                    clean_dir.display()
                ))
                .into());
            }
            if !dir_meta.is_dir() {
                return Err(UnsafeServicePathError(format!(
                    "拒绝安装：目标路径 '{}' 不是有效目录",
                    clean_dir.display()
                ))
                .into());
            }
            let canon_dir = fs::canonicalize(&clean_dir).map_err(|e| {
                UnsafeServicePathError(format!(
                    "无法规范化目标安装目录 '{}'：{e}",
                    clean_dir.display()
                ))
            })?;
            let canon_clean = crate::updater::strip_verbatim_prefix(&canon_dir);
            if crate::updater::normalize_path_key(&canon_clean)
                != crate::updater::normalize_path_key(&clean_dir)
            {
                return Err(UnsafeServicePathError(format!(
                    "拒绝安装：目标目录 '{}' 与规范路径 '{}' 不一致（可能包含短文件名或隐藏重解析点）",
                    clean_dir.display(),
                    canon_clean.display()
                ))
                .into());
            }
            if !opts.allow_unhardened_leaf {
                validate_path_acl(&clean_dir, PathSecurityTier::LeafOrBinary)?;
            }
            for file_name in INSTALLER_TARGET_FILES {
                let target_file = clean_dir.join(file_name);
                match fs::symlink_metadata(&target_file) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        return Err(UnsafeServicePathError(format!(
                            "无法检查目标文件 '{}' 属性：{e}",
                            target_file.display()
                        ))
                        .into());
                    }
                    Ok(file_meta) => {
                        if (file_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                            return Err(UnsafeServicePathError(format!(
                                "拒绝安装：既有目标文件 '{}' 包含符号链接或重解析点",
                                target_file.display()
                            ))
                            .into());
                        }
                        if !file_meta.is_file() {
                            return Err(UnsafeServicePathError(format!(
                                "拒绝安装：既有目标路径 '{}' 不是常规文件",
                                target_file.display()
                            ))
                            .into());
                        }
                        check_single_hard_link(&target_file)?;
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if opts.require_exists {
                return Err(UnsafeServicePathError(format!(
                    "拒绝安装：目标安装目录 '{}' 不存在",
                    clean_dir.display()
                ))
                .into());
            }
        }
        Err(e) => {
            return Err(UnsafeServicePathError(format!(
                "无法检查目标安装目录 '{}' 属性：{e}",
                clean_dir.display()
            ))
            .into());
        }
    }

    validate_ancestor_chain(&clean_dir, opts.require_exists)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privileged_sid_allowlist_matches_system_admins_and_trusted_installer_only() {
        assert!(is_privileged_sid_str("S-1-5-18"));
        assert!(is_privileged_sid_str("S-1-5-32-544"));
        assert!(is_privileged_sid_str(
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        ));
        assert!(!is_privileged_sid_str("S-1-5-11")); // Authenticated Users
        assert!(!is_privileged_sid_str("S-1-5-32-545")); // Users
        assert!(!is_privileged_sid_str("S-1-1-0")); // Everyone
        assert!(!is_privileged_sid_str("S-1-5-21-1000-1000-1000-1001"));
    }

    #[test]
    fn drive_root_and_all_tiers_require_privileged_owner() {
        assert!(PathSecurityTier::LeafOrBinary.require_privileged_owner());
        assert!(PathSecurityTier::IntermediateAncestor.require_privileged_owner());
        assert!(PathSecurityTier::DriveRoot.require_privileged_owner());
    }

    #[test]
    fn subst_dos_device_target_is_detected() {
        assert!(is_subst_dos_device_target(r"\??\C:\Users\alice\dir"));
        assert!(!is_subst_dos_device_target(r"\Device\HarddiskVolume3"));
    }

    #[test]
    fn classify_dacl_ace_fails_closed_on_unexpected_effective_allow_types() {
        assert_eq!(
            classify_dacl_ace(ACCESS_ALLOWED_ACE_TYPE_VAL, 0),
            Ok(AceDisposition::CheckAllowed)
        );
        assert_eq!(
            classify_dacl_ace(ACCESS_DENIED_ACE_TYPE_VAL, 0),
            Ok(AceDisposition::Skip)
        );
        assert_eq!(
            classify_dacl_ace(9, INHERIT_ONLY_ACE_FLAG),
            Ok(AceDisposition::Skip)
        );
        assert_eq!(classify_dacl_ace(9, 0), Err(9));
        assert_eq!(classify_dacl_ace(5, 0), Err(5));
    }

    #[test]
    fn ace_mask_tiers_match_windows_root_intermediate_and_leaf_rules() {
        // Default C:\ grants Authenticated Users FILE_ADD_SUBDIRECTORY/FILE_APPEND_DATA (0x4)
        assert!(!ace_grants_disallowed_access(
            ACCESS_ALLOWED_ACE_TYPE_VAL,
            0,
            FILE_APPEND_DATA,
            "S-1-5-11",
            PathSecurityTier::DriveRoot
        ));
        // Default D:\ grants Authenticated Users Modify (0x0013_01BF) without FILE_DELETE_CHILD (0x40)
        let modify_no_delete_child = 0x0013_01BF & !FILE_DELETE_CHILD;
        assert!(!ace_grants_disallowed_access(
            ACCESS_ALLOWED_ACE_TYPE_VAL,
            0,
            modify_no_delete_child,
            "S-1-5-11",
            PathSecurityTier::DriveRoot
        ));
        // Drive root granting FILE_DELETE_CHILD or GENERIC_ALL to Authenticated Users is rejected
        assert!(ace_grants_disallowed_access(
            ACCESS_ALLOWED_ACE_TYPE_VAL,
            0,
            FILE_DELETE_CHILD,
            "S-1-5-11",
            PathSecurityTier::DriveRoot
        ));
        assert!(ace_grants_disallowed_access(
            ACCESS_ALLOWED_ACE_TYPE_VAL,
            0,
            GENERIC_ALL_RIGHT,
            "S-1-1-0",
            PathSecurityTier::DriveRoot
        ));

        // C:\Program Files grants Users RX (0x0012_00A9) -> allowed on intermediate & leaf
        let read_exec = 0x0012_00A9;
        assert!(!ace_grants_disallowed_access(
            ACCESS_ALLOWED_ACE_TYPE_VAL,
            0,
            read_exec,
            "S-1-5-32-545",
            PathSecurityTier::IntermediateAncestor
        ));
        assert!(!ace_grants_disallowed_access(
            ACCESS_ALLOWED_ACE_TYPE_VAL,
            0,
            read_exec,
            "S-1-5-32-545",
            PathSecurityTier::LeafOrBinary
        ));

        // CREATOR OWNER (S-1-3-0) with INHERIT_ONLY_ACE (0x08) on C:\Program Files is skipped
        assert!(!ace_grants_disallowed_access(
            ACCESS_ALLOWED_ACE_TYPE_VAL,
            INHERIT_ONLY_ACE_FLAG,
            GENERIC_ALL_RIGHT,
            "S-1-3-0",
            PathSecurityTier::IntermediateAncestor
        ));

        // Intermediate directory (e.g. D:\Tools) granting DELETE or WRITE_DAC to Authenticated Users is rejected
        assert!(ace_grants_disallowed_access(
            ACCESS_ALLOWED_ACE_TYPE_VAL,
            0,
            DELETE_RIGHT,
            "S-1-5-11",
            PathSecurityTier::IntermediateAncestor
        ));

        // Leaf directory granting FILE_WRITE_DATA to Users is rejected
        assert!(ace_grants_disallowed_access(
            ACCESS_ALLOWED_ACE_TYPE_VAL,
            0,
            FILE_WRITE_DATA,
            "S-1-5-32-545",
            PathSecurityTier::LeafOrBinary
        ));

        // SYSTEM and Administrators full control is always allowed
        assert!(!ace_grants_disallowed_access(
            ACCESS_ALLOWED_ACE_TYPE_VAL,
            0,
            GENERIC_ALL_RIGHT | STRICT_WRITE_MASK,
            SID_LOCAL_SYSTEM,
            PathSecurityTier::LeafOrBinary
        ));
        assert!(!ace_grants_disallowed_access(
            ACCESS_ALLOWED_ACE_TYPE_VAL,
            0,
            GENERIC_ALL_RIGHT | STRICT_WRITE_MASK,
            SID_BUILTIN_ADMINISTRATORS,
            PathSecurityTier::LeafOrBinary
        ));
    }

    #[test]
    fn validate_service_binary_security_rejects_unc_relative_traversal_and_user_writable_temp_dir() {
        let unc = validate_service_binary_security(Path::new(r"\\server\share\antlane-service.exe"));
        assert!(unc.unwrap_err().downcast_ref::<UnsafeServicePathError>().is_some());

        let rel = validate_service_binary_security(Path::new(r"antlane-service.exe"));
        assert!(rel.unwrap_err().downcast_ref::<UnsafeServicePathError>().is_some());

        let traversal = validate_service_binary_security(Path::new(
            r"C:\Program Files\..\Windows\Temp\antlane-service.exe",
        ));
        assert!(traversal
            .unwrap_err()
            .downcast_ref::<UnsafeServicePathError>()
            .is_some());

        let temp_dir = std::env::temp_dir().join(format!("antlane-sec-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&temp_dir);
        let dummy_exe = temp_dir.join("antlane-service.exe");
        fs::write(&dummy_exe, b"dummy").unwrap();

        let res = validate_service_binary_security(&dummy_exe);
        let _ = fs::remove_dir_all(&temp_dir);

        let err = res.expect_err("user-writable temp directory must be rejected");
        assert!(
            err.downcast_ref::<UnsafeServicePathError>().is_some(),
            "expected UnsafeServicePathError, got: {err}"
        );
    }

    #[test]
    fn validate_registered_service_start_path_wraps_unsafe_paths() {
        let err = validate_registered_service_start_path(Path::new(r"antlane-service.exe"))
            .expect_err("relative service paths must be rejected");
        assert!(err.downcast_ref::<UnsafeServiceStartError>().is_some());
        assert_eq!(EXIT_CODE_UNSAFE_SERVICE_START, 22);
        assert_eq!(EXIT_CODE_UNSAFE_SERVICE_START_DISABLE_FAILED, 23);

        let disable_err: anyhow::Error =
            UnsafeServiceStartDisableFailedError("disable failed".into()).into();
        assert!(disable_err
            .downcast_ref::<UnsafeServiceStartDisableFailedError>()
            .is_some());
    }

    #[test]
    fn validate_registered_service_image_path_rejects_ambiguous_and_unsafe_registrations() {
        for ambiguous in [
            r"C:\Program Files\Antlane\antlane-service.exe service",
            r"C:\Program Files\Antlane\antlane-service.exe",
            r#""C:\Program Files\Antlane\antlane-service.exe service"#,
            r#""C:\Program Files\Antlane\antlane-service.exe"service"#,
            r#" "C:\Program Files\Antlane\antlane-service.exe" service"#,
        ] {
            let err = validate_registered_service_image_path(Path::new(ambiguous))
                .expect_err("ambiguous ImagePath must be rejected");
            assert!(
                err.downcast_ref::<UnsafeServiceStartError>().is_some(),
                "expected UnsafeServiceStartError for '{ambiguous}', got: {err}"
            );
        }

        let temp_dir =
            std::env::temp_dir().join(format!("antlane-img-path-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();
        let dummy_exe = temp_dir.join("antlane-service.exe");
        fs::write(&dummy_exe, b"dummy").unwrap();
        let quoted_unsafe = format!("\"{}\" service", dummy_exe.display());
        let res = validate_registered_service_image_path(Path::new(&quoted_unsafe));
        let _ = fs::remove_dir_all(&temp_dir);

        let err = res.expect_err("user-writable temp directory must be rejected");
        assert!(err.downcast_ref::<UnsafeServiceStartError>().is_some());
    }

    #[test]
    fn validate_service_install_dir_security_enforces_pre_extraction_checks() {
        assert_eq!(EXIT_CODE_UNSAFE_DIR_DISABLE_FAILED, 21);

        let unc = validate_service_install_dir_security(
            Path::new(r"\\server\share\Antlane"),
            InstallDirValidationOptions::default(),
        );
        assert!(unc.unwrap_err().downcast_ref::<UnsafeServicePathError>().is_some());

        let root = validate_service_install_dir_security(
            Path::new(r"C:\"),
            InstallDirValidationOptions::default(),
        );
        assert!(root.unwrap_err().downcast_ref::<UnsafeServicePathError>().is_some());

        let traversal = validate_service_install_dir_security(
            Path::new(r"C:\Program Files\..\Antlane"),
            InstallDirValidationOptions::default(),
        );
        assert!(traversal
            .unwrap_err()
            .downcast_ref::<UnsafeServicePathError>()
            .is_some());

        let missing_dir = std::env::temp_dir().join(format!(
            "antlane-install-dir-missing-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&missing_dir);
        let require_exists_err = validate_service_install_dir_security(
            &missing_dir,
            InstallDirValidationOptions {
                require_exists: true,
                allow_unhardened_leaf: true,
            },
        )
        .unwrap_err();
        assert!(require_exists_err
            .downcast_ref::<UnsafeServicePathError>()
            .is_some());

        let temp_dir = std::env::temp_dir().join(format!(
            "antlane-install-dir-writable-{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&temp_dir);
        let leaf_res = validate_service_install_dir_security(
            &temp_dir,
            InstallDirValidationOptions {
                require_exists: true,
                allow_unhardened_leaf: false,
            },
        );
        let _ = fs::remove_dir_all(&temp_dir);
        assert!(leaf_res
            .unwrap_err()
            .downcast_ref::<UnsafeServicePathError>()
            .is_some());

        let wrapped: anyhow::Error = UnsafeServicePathDisableFailedError("disable failed".into()).into();
        assert!(wrapped
            .downcast_ref::<UnsafeServicePathDisableFailedError>()
            .is_some());
    }

    #[test]
    fn check_single_hard_link_rejects_multi_linked_target_files() {
        let dir = std::env::temp_dir().join(format!("antlane-hardlink-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("antlane.exe");
        fs::write(&target, b"single").unwrap();
        check_single_hard_link(&target).expect("single link file must pass");

        let outside = dir.join("outside.txt");
        fs::hard_link(&target, &outside).unwrap();

        let hardlink_err = check_single_hard_link(&target)
            .expect_err("file with multiple NTFS hard links must be rejected");
        assert!(
            hardlink_err
                .downcast_ref::<UnsafeServicePathError>()
                .is_some(),
            "expected UnsafeServicePathError, got: {hardlink_err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
