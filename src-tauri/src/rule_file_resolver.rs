use crate::app_picker::{
    attr_ci, ends_with_ascii_ci, extract_pfn_from_aumid, has_parent_traversal,
    is_drive_absolute_path, is_unc_path, is_usable_display_name, package_name_prefix_from_pfn,
    pwstr_to_string_and_free, run_with_sta_com, strip_local_verbatim_prefix,
    PKEY_APPUSERMODEL_ID, PKEY_APPUSERMODEL_PACKAGE_FAMILY_NAME, PKEY_LINK_TARGET_PARSING_PATH,
};
use crate::process_picker::{
    collect_registered_windowsapps_root_prefixes,
    extract_registered_package_family_from_path_with_roots, is_protected_exe_lexical,
    normalize_exe_key,
};
use antlane_common::{extract_package_family_from_folder_name, is_valid_package_family_name};
use quick_xml::escape::resolve_xml_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::ffi::c_void;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Path;
use windows::core::{Interface, HRESULT, PCWSTR};
use windows::Win32::Foundation::{ERROR_CANCELLED, HWND};
use windows::Win32::System::Com::{
    CoCreateInstance, IBindCtx, IPersistFile, CLSCTX_INPROC_SERVER, STGM_READ,
};
use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
use windows::Win32::UI::Shell::{
    FileOpenDialog, IFileOpenDialog, IShellItem2, IShellLinkW, SHCreateItemFromParsingName,
    ShellLink, FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, FOS_NODEREFERENCELINKS, SIGDN_FILESYSPATH,
    SLGP_RAWPATH,
};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows_sys::Win32::System::IO::DeviceIoControl;
use zip::{CompressionMethod, ZipArchive};

const MAX_MANIFEST_BYTES: u64 = 512 * 1024;
const MAX_EMBEDDED_DEFLATE_MSIX_BYTES: u64 = 32 * 1024 * 1024;
const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;
const IO_REPARSE_TAG_APPEXECLINK: u32 = 0x8000_001B;
const CROCKFORD_BASE32: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResolvedRuleTargetKind {
    ExecutablePath,
    PackageFamily,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResolvedRuleSource {
    Executable,
    WindowsAppsExe,
    AppExecAlias,
    Shortcut,
    MsixPackageFile,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ResolvedRuleTarget {
    pub kind: ResolvedRuleTargetKind,
    pub pattern: String,
    pub suggested_name: Option<String>,
    pub source: ResolvedRuleSource,
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct SubFileSlice {
    file: std::fs::File,
    start: u64,
    len: u64,
    pos: u64,
}

impl SubFileSlice {
    fn new(mut file: std::fs::File, start: u64, len: u64) -> std::io::Result<Self> {
        file.seek(SeekFrom::Start(start))?;
        Ok(Self {
            file,
            start,
            len,
            pos: 0,
        })
    }
}

impl Read for SubFileSlice {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self.len.saturating_sub(self.pos);
        if remaining == 0 {
            return Ok(0);
        }
        let max_read = (buf.len() as u64).min(remaining) as usize;
        let n = self.file.read(&mut buf[..max_read])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for SubFileSlice {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let next = match pos {
            SeekFrom::Start(off) => off as i128,
            SeekFrom::Current(off) => self.pos as i128 + off as i128,
            SeekFrom::End(off) => self.len as i128 + off as i128,
        };
        if next < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seek before start of archive slice",
            ));
        }
        let clamped = next.min(self.len as i128) as u64;
        self.file.seek(SeekFrom::Start(self.start + clamped))?;
        self.pos = clamped;
        Ok(self.pos)
    }
}

fn strip_matching_quotes(raw: &str) -> (&str, bool) {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 {
        let bytes = trimmed.as_bytes();
        if (bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'')
        {
            return (trimmed[1..trimmed.len() - 1].trim(), true);
        }
    }
    (trimmed, false)
}

fn clean_local_file_path(raw: &str) -> Result<(String, bool), String> {
    let (unquoted, had_quotes) = strip_matching_quotes(raw);
    if unquoted.is_empty() {
        return Err("文件路径不能为空。".into());
    }
    if is_unc_path(unquoted) {
        return Err("不支持网络 UNC 路径，请选择本地磁盘上的文件。".into());
    }
    if has_parent_traversal(unquoted) || !is_drive_absolute_path(unquoted) {
        return Err("请输入本地绝对路径。".into());
    }
    let clean = strip_local_verbatim_prefix(unquoted).replace('/', "\\");
    Ok((clean, had_quotes))
}

fn file_stem_name(path: &str) -> Option<String> {
    Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn file_extension_lower(path: &str) -> Option<String> {
    Path::new(path)
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.trim().to_ascii_lowercase())
}

fn compute_publisher_id(publisher: &str) -> String {
    let mut hasher = Sha256::new();
    for unit in publisher.encode_utf16() {
        hasher.update(unit.to_le_bytes());
    }
    let digest = hasher.finalize();
    let mut first8 = [0u8; 8];
    first8.copy_from_slice(&digest[..8]);
    let val = (u64::from_be_bytes(first8) as u128) << 1;

    let mut out = String::with_capacity(13);
    for i in 0..13 {
        let shift = 60 - i * 5;
        let idx = ((val >> shift) & 0x1f) as usize;
        out.push(CROCKFORD_BASE32[idx] as char);
    }
    out
}

fn build_package_family_name(name: &str, publisher: &str) -> Option<String> {
    let clean_name = name.trim();
    let clean_pub = publisher.trim();
    if clean_name.is_empty() || clean_pub.is_empty() {
        return None;
    }
    let candidate = format!("{clean_name}_{}", compute_publisher_id(clean_pub)).to_ascii_lowercase();
    if is_valid_package_family_name(&candidate) {
        Some(candidate)
    } else {
        None
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ParsedPackageIdentityManifest {
    name: Option<String>,
    publisher: Option<String>,
    display_name: Option<String>,
}

fn parse_package_manifest_str(content: &str) -> ParsedPackageIdentityManifest {
    let mut reader = Reader::from_str(content);
    let mut out = ParsedPackageIdentityManifest::default();
    let mut in_properties = false;
    let mut in_prop_display_name = false;
    let mut prop_display_name: Option<String> = None;
    let mut first_visible_visual_name: Option<String> = None;
    let mut first_any_visual_name: Option<String> = None;
    let mut text_buf = String::new();

    let handle_start_or_empty = |el: &BytesStart<'_>,
                                 is_empty: bool,
                                 out: &mut ParsedPackageIdentityManifest,
                                 in_properties: &mut bool,
                                 in_prop_display_name: &mut bool,
                                 first_visible_visual_name: &mut Option<String>,
                                 first_any_visual_name: &mut Option<String>,
                                 text_buf: &mut String| {
        let qname = el.name();
        let local = qname.local_name();
        let local_str: &str = local.as_ref();

        if local_str.eq_ignore_ascii_case("identity") && out.name.is_none() {
            out.name = attr_ci(el, "name")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            out.publisher = attr_ci(el, "publisher")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            return;
        }
        if local_str.eq_ignore_ascii_case("properties") {
            *in_properties = !is_empty;
            *in_prop_display_name = false;
            return;
        }
        if *in_properties && local_str.eq_ignore_ascii_case("displayname") && !is_empty {
            text_buf.clear();
            *in_prop_display_name = true;
            return;
        }
        if ends_with_ascii_ci(local_str, "visualelements") {
            if let Some(dn) = attr_ci(el, "displayname")
                .map(|s| s.trim().to_string())
                .filter(|s| is_usable_display_name(s))
            {
                let hidden = attr_ci(el, "applistentry")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("none"));
                if !hidden && first_visible_visual_name.is_none() {
                    *first_visible_visual_name = Some(dn.clone());
                }
                if first_any_visual_name.is_none() {
                    *first_any_visual_name = Some(dn);
                }
            }
        }
    };

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref el)) => handle_start_or_empty(
                el,
                false,
                &mut out,
                &mut in_properties,
                &mut in_prop_display_name,
                &mut first_visible_visual_name,
                &mut first_any_visual_name,
                &mut text_buf,
            ),
            Ok(Event::Empty(ref el)) => handle_start_or_empty(
                el,
                true,
                &mut out,
                &mut in_properties,
                &mut in_prop_display_name,
                &mut first_visible_visual_name,
                &mut first_any_visual_name,
                &mut text_buf,
            ),
            Ok(Event::Text(ref e)) if in_prop_display_name => {
                text_buf.push_str(&e.xml10_content());
            }
            Ok(Event::CData(ref e)) if in_prop_display_name => {
                text_buf.push_str(&e.xml10_content());
            }
            Ok(Event::GeneralRef(ref e)) if in_prop_display_name => {
                if let Ok(Some(ch)) = e.resolve_char_ref() {
                    text_buf.push(ch);
                } else {
                    let name = e.xml10_content();
                    if let Some(resolved) = resolve_xml_entity(name.as_ref()) {
                        text_buf.push_str(resolved);
                    }
                }
            }
            Ok(Event::End(ref el)) => {
                let qname = el.name();
                let local = qname.local_name();
                let local_str: &str = local.as_ref();
                if local_str.eq_ignore_ascii_case("properties") {
                    in_properties = false;
                    in_prop_display_name = false;
                    text_buf.clear();
                } else if in_prop_display_name && local_str.eq_ignore_ascii_case("displayname") {
                    let val = text_buf.trim();
                    if prop_display_name.is_none() && is_usable_display_name(val) {
                        prop_display_name = Some(val.to_string());
                    }
                    in_prop_display_name = false;
                    text_buf.clear();
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    out.display_name = first_visible_visual_name
        .or(first_any_visual_name)
        .or(prop_display_name);
    out
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct BundlePackageEntry {
    file_name: String,
    arch: String,
    pkg_type: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ParsedBundleManifest {
    name: Option<String>,
    publisher: Option<String>,
    packages: Vec<BundlePackageEntry>,
}

fn parse_bundle_manifest_str(content: &str) -> ParsedBundleManifest {
    let mut reader = Reader::from_str(content);
    let mut out = ParsedBundleManifest::default();

    let mut handle_el = |el: &BytesStart<'_>| {
        let qname = el.name();
        let local = qname.local_name();
        let local_str: &str = local.as_ref();
        if local_str.eq_ignore_ascii_case("identity") && out.name.is_none() {
            out.name = attr_ci(el, "name")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            out.publisher = attr_ci(el, "publisher")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
        } else if local_str.eq_ignore_ascii_case("package") {
            let Some(file_name) = attr_ci(el, "filename")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            else {
                return;
            };
            let pkg_type = attr_ci(el, "type")
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let arch = attr_ci(el, "architecture")
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            out.packages.push(BundlePackageEntry {
                file_name,
                arch,
                pkg_type,
            });
        }
    };

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref el)) | Ok(Event::Empty(ref el)) => handle_el(el),
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    out
}

fn normalize_zip_entry_name(name: &str) -> String {
    name.trim().replace('\\', "/").to_ascii_lowercase()
}

fn find_zip_entry_index<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    target_lower: &str,
) -> Option<usize> {
    for idx in 0..archive.len() {
        let Ok(file) = archive.by_index(idx) else {
            continue;
        };
        if normalize_zip_entry_name(file.name()) == target_lower {
            return Some(idx);
        }
    }
    None
}

fn read_zip_entry_utf8_capped<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    index: usize,
    max_bytes: u64,
) -> Result<String, String> {
    let entry = archive
        .by_index(index)
        .map_err(|e| format!("读取安装包清单失败: {e}"))?;
    if entry.size() > max_bytes {
        return Err("安装包清单文件过大，已拒绝读取。".into());
    }
    let mut buf = Vec::new();
    entry
        .take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("读取安装包清单失败: {e}"))?;
    if (buf.len() as u64) > max_bytes {
        return Err("安装包清单文件超过大小限制。".into());
    }
    let text = String::from_utf8(buf).map_err(|_| "安装包清单不是有效的 UTF-8 编码。".to_string())?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(&text).to_string())
}

fn select_primary_bundle_package<'a>(packages: &'a [BundlePackageEntry]) -> Option<&'a BundlePackageEntry> {
    let app_packages: Vec<&BundlePackageEntry> = packages
        .iter()
        .filter(|p| p.pkg_type == "application")
        .collect();
    let pool = if app_packages.is_empty() {
        packages.iter().collect()
    } else {
        app_packages
    };
    let host_arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        "x86" => "x86",
        other => other,
    };
    pool.into_iter().min_by_key(|p| {
        if p.arch == host_arch {
            0u8
        } else if p.arch == "neutral" {
            1u8
        } else {
            2u8
        }
    })
}

fn parse_single_package_archive<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
) -> Result<Option<ParsedPackageIdentityManifest>, String> {
    let Some(idx) = find_zip_entry_index(archive, "appxmanifest.xml") else {
        return Ok(None);
    };
    let xml = read_zip_entry_utf8_capped(archive, idx, MAX_MANIFEST_BYTES)?;
    Ok(Some(parse_package_manifest_str(&xml)))
}

fn parse_bundle_archive(
    archive_path: &Path,
    outer: &mut ZipArchive<std::fs::File>,
    fallback_file_name: &str,
) -> Result<ResolvedRuleTarget, String> {
    let Some(bundle_idx) = find_zip_entry_index(outer, "appxmetadata/appxbundlemanifest.xml") else {
        return Err("安装包内未找到 AppxManifest.xml 或 AppxBundleManifest.xml。".into());
    };
    let bundle_xml = read_zip_entry_utf8_capped(outer, bundle_idx, MAX_MANIFEST_BYTES)?;
    let bundle = parse_bundle_manifest_str(&bundle_xml);

    let mut embedded_manifest: Option<ParsedPackageIdentityManifest> = None;
    if let Some(pkg_entry) = select_primary_bundle_package(&bundle.packages) {
        let target_name = normalize_zip_entry_name(&pkg_entry.file_name);
        if let Some(pkg_idx) = find_zip_entry_index(outer, &target_name) {
            let entry_meta = outer
                .by_index(pkg_idx)
                .ok()
                .map(|entry| (entry.compression(), entry.data_start(), entry.size()));
            if let Some((method, data_start, size)) = entry_meta {
                if method == CompressionMethod::Stored {
                    if let Ok(raw_file) = std::fs::File::open(archive_path) {
                        if let Ok(slice) = SubFileSlice::new(raw_file, data_start, size) {
                            if let Ok(mut inner) = ZipArchive::new(slice) {
                                if let Ok(Some(parsed)) = parse_single_package_archive(&mut inner) {
                                    embedded_manifest = Some(parsed);
                                }
                            }
                        }
                    }
                } else if size <= MAX_EMBEDDED_DEFLATE_MSIX_BYTES {
                    if let Ok(mut entry) = outer.by_index(pkg_idx) {
                        let mut buf = Vec::with_capacity(size as usize);
                        if (&mut entry)
                            .take(MAX_EMBEDDED_DEFLATE_MSIX_BYTES + 1)
                            .read_to_end(&mut buf)
                            .is_ok()
                            && (buf.len() as u64) <= MAX_EMBEDDED_DEFLATE_MSIX_BYTES
                        {
                            if let Ok(mut inner) = ZipArchive::new(Cursor::new(buf)) {
                                if let Ok(Some(parsed)) = parse_single_package_archive(&mut inner) {
                                    embedded_manifest = Some(parsed);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let resolved = if let Some(inner) = embedded_manifest {
        let pfn = inner
            .name
            .as_deref()
            .zip(inner.publisher.as_deref())
            .and_then(|(n, p)| build_package_family_name(n, p))
            .or_else(|| {
                bundle
                    .name
                    .as_deref()
                    .zip(bundle.publisher.as_deref())
                    .and_then(|(n, p)| build_package_family_name(n, p))
            });
        let display = inner
            .display_name
            .or_else(|| inner.name.clone())
            .or_else(|| bundle.name.clone())
            .or_else(|| file_stem_name(fallback_file_name));
        (pfn, display)
    } else {
        let pfn = bundle
            .name
            .as_deref()
            .zip(bundle.publisher.as_deref())
            .and_then(|(n, p)| build_package_family_name(n, p));
        let display = bundle
            .name
            .clone()
            .or_else(|| file_stem_name(fallback_file_name));
        (pfn, display)
    };

    let Some(pfn) = resolved.0 else {
        return Err("无法从安装包清单计算出有效的 PackageFamilyName。".into());
    };

    Ok(ResolvedRuleTarget {
        kind: ResolvedRuleTargetKind::PackageFamily,
        pattern: pfn,
        suggested_name: resolved.1,
        source: ResolvedRuleSource::MsixPackageFile,
    })
}

fn resolve_msix_package_file(clean_path: &str, ext: &str) -> Result<ResolvedRuleTarget, String> {
    let path = Path::new(clean_path);
    let file =
        std::fs::File::open(path).map_err(|e| format!("无法打开安装包文件: {e}"))?;
    let mut archive =
        ZipArchive::new(file).map_err(|e| format!("无效的 MSIX / APPX 安装包: {e}"))?;

    let is_bundle = ext == "msixbundle" || ext == "appxbundle";
    if !is_bundle {
        if let Some(parsed) = parse_single_package_archive(&mut archive)? {
            let pfn = parsed
                .name
                .as_deref()
                .zip(parsed.publisher.as_deref())
                .and_then(|(n, p)| build_package_family_name(n, p))
                .ok_or_else(|| "无法从 AppxManifest.xml 计算出有效的 PackageFamilyName。".to_string())?;
            let suggested_name = parsed
                .display_name
                .or(parsed.name)
                .or_else(|| file_stem_name(clean_path));
            return Ok(ResolvedRuleTarget {
                kind: ResolvedRuleTargetKind::PackageFamily,
                pattern: pfn,
                suggested_name,
                source: ResolvedRuleSource::MsixPackageFile,
            });
        }
        return parse_bundle_archive(path, &mut archive, clean_path);
    }

    match parse_bundle_archive(path, &mut archive, clean_path) {
        Ok(res) => Ok(res),
        Err(bundle_err) => {
            if let Some(parsed) = parse_single_package_archive(&mut archive)? {
                let pfn = parsed
                    .name
                    .as_deref()
                    .zip(parsed.publisher.as_deref())
                    .and_then(|(n, p)| build_package_family_name(n, p))
                    .ok_or(bundle_err)?;
                let suggested_name = parsed
                    .display_name
                    .or(parsed.name)
                    .or_else(|| file_stem_name(clean_path));
                return Ok(ResolvedRuleTarget {
                    kind: ResolvedRuleTargetKind::PackageFamily,
                    pattern: pfn,
                    suggested_name,
                    source: ResolvedRuleSource::MsixPackageFile,
                });
            }
            Err(bundle_err)
        }
    }
}

fn parse_app_exec_link_reparse_data(buf: &[u8]) -> Option<String> {
    if buf.len() < 12 {
        return None;
    }
    let tag = u32::from_le_bytes(buf[0..4].try_into().ok()?);
    if tag != IO_REPARSE_TAG_APPEXECLINK {
        return None;
    }
    let data_len = u16::from_le_bytes(buf[4..6].try_into().ok()?) as usize;
    let payload_end = 8usize.checked_add(data_len)?;
    if payload_end > buf.len() || payload_end < 12 {
        return None;
    }
    let version = u32::from_le_bytes(buf[8..12].try_into().ok()?);
    if version != 3 {
        return None;
    }

    let str_bytes = &buf[12..payload_end];
    let mut u16_units = Vec::with_capacity(str_bytes.len() / 2);
    for chunk in str_bytes.chunks_exact(2) {
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        if code == 0 {
            break;
        }
        u16_units.push(code);
    }
    if u16_units.is_empty() {
        return None;
    }
    let pfn = String::from_utf16(&u16_units).ok()?.trim().to_ascii_lowercase();
    if is_valid_package_family_name(&pfn) {
        Some(pfn)
    } else {
        None
    }
}

fn read_app_exec_link_pfn(path: &str) -> Option<String> {
    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let _guard = HandleGuard(handle);

    let mut buf = vec![0u8; 16 * 1024];
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_GET_REPARSE_POINT,
            std::ptr::null(),
            0,
            buf.as_mut_ptr() as *mut _,
            buf.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || returned == 0 {
        return None;
    }
    let used = (returned as usize).min(buf.len());
    parse_app_exec_link_reparse_data(&buf[..used])
}

fn expand_windows_env_vars(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_string();
    }
    let wide: Vec<u16> = raw.encode_utf16().chain(std::iter::once(0)).collect();
    let needed = unsafe { ExpandEnvironmentStringsW(wide.as_ptr(), std::ptr::null_mut(), 0) };
    if needed == 0 || needed > 4096 {
        return raw.to_string();
    }
    let mut out = vec![0u16; needed as usize];
    let written =
        unsafe { ExpandEnvironmentStringsW(wide.as_ptr(), out.as_mut_ptr(), out.len() as u32) };
    if written == 0 || written as usize > out.len() {
        return raw.to_string();
    }
    let len = out.iter().position(|&c| c == 0).unwrap_or(out.len());
    String::from_utf16_lossy(&out[..len])
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct RawShortcutMetadata {
    pfn_prop: Option<String>,
    aumid_prop: Option<String>,
    target_path: Option<String>,
    arguments: Option<String>,
}

fn to_wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn pick_rule_target_file_dialog(parent_hwnd: Option<isize>) -> Result<Option<String>, String> {
    run_with_sta_com(move || {
        let dialog: IFileOpenDialog =
            match unsafe { CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER) } {
                Ok(d) => d,
                Err(e) => return Some(Err(format!("无法打开文件选择对话框: {e}"))),
            };

        if let Ok(opts) = unsafe { dialog.GetOptions() } {
            let _ = unsafe {
                dialog.SetOptions(
                    opts | FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST | FOS_NODEREFERENCELINKS,
                )
            };
        }

        let name1 = to_wide_z("Supported App / Package / Shortcut");
        let spec1 = to_wide_z("*.exe;*.lnk;*.msix;*.msixbundle;*.appx;*.appxbundle");
        let name2 = to_wide_z("Windows Executable");
        let spec2 = to_wide_z("*.exe");
        let name3 = to_wide_z("Windows Shortcut");
        let spec3 = to_wide_z("*.lnk");
        let name4 = to_wide_z("MSIX / APPX Package");
        let spec4 = to_wide_z("*.msix;*.msixbundle;*.appx;*.appxbundle");

        let filters = [
            COMDLG_FILTERSPEC {
                pszName: PCWSTR(name1.as_ptr()),
                pszSpec: PCWSTR(spec1.as_ptr()),
            },
            COMDLG_FILTERSPEC {
                pszName: PCWSTR(name2.as_ptr()),
                pszSpec: PCWSTR(spec2.as_ptr()),
            },
            COMDLG_FILTERSPEC {
                pszName: PCWSTR(name3.as_ptr()),
                pszSpec: PCWSTR(spec3.as_ptr()),
            },
            COMDLG_FILTERSPEC {
                pszName: PCWSTR(name4.as_ptr()),
                pszSpec: PCWSTR(spec4.as_ptr()),
            },
        ];
        let _ = unsafe { dialog.SetFileTypes(&filters) };
        let _ = unsafe { dialog.SetFileTypeIndex(1) };

        let hwnd = parent_hwnd
            .filter(|&h| h != 0)
            .map(|h| HWND(h as *mut c_void));

        match unsafe { dialog.Show(hwnd) } {
            Ok(()) => {}
            Err(e) if e.code() == HRESULT::from_win32(ERROR_CANCELLED.0) => return Some(Ok(None)),
            Err(e) => return Some(Err(format!("文件选择对话框显示失败: {e}"))),
        }

        let item = match unsafe { dialog.GetResult() } {
            Ok(i) => i,
            Err(e) => return Some(Err(format!("读取所选文件失败: {e}"))),
        };
        let path = unsafe { item.GetDisplayName(SIGDN_FILESYSPATH) }
            .ok()
            .and_then(pwstr_to_string_and_free);
        Some(Ok(path))
    })
    .unwrap_or_else(|| Err("无法初始化文件选择对话框 COM 环境。".into()))
}

fn inspect_shortcut_via_com(clean_lnk_path: &str) -> RawShortcutMetadata {
    let path_owned = clean_lnk_path.to_string();
    run_with_sta_com(move || {
        let mut meta = RawShortcutMetadata::default();
        let wide: Vec<u16> = path_owned
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        if let Ok(item2) = unsafe {
            SHCreateItemFromParsingName::<PCWSTR, Option<&IBindCtx>, IShellItem2>(
                PCWSTR(wide.as_ptr()),
                None,
            )
        } {
            meta.pfn_prop = unsafe { item2.GetString(&PKEY_APPUSERMODEL_PACKAGE_FAMILY_NAME) }
                .ok()
                .and_then(pwstr_to_string_and_free);
            meta.aumid_prop = unsafe { item2.GetString(&PKEY_APPUSERMODEL_ID) }
                .ok()
                .and_then(pwstr_to_string_and_free);
            meta.target_path = unsafe { item2.GetString(&PKEY_LINK_TARGET_PARSING_PATH) }
                .ok()
                .and_then(pwstr_to_string_and_free);
        }

        if let Ok(link) =
            unsafe { CoCreateInstance::<_, IShellLinkW>(&ShellLink, None, CLSCTX_INPROC_SERVER) }
        {
            if let Ok(persist) = link.cast::<IPersistFile>() {
                if unsafe { persist.Load(PCWSTR(wide.as_ptr()), STGM_READ) }.is_ok() {
                    let mut args_buf = [0u16; 2048];
                    if unsafe { link.GetArguments(&mut args_buf) }.is_ok() {
                        let len = args_buf
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(args_buf.len());
                        let args = String::from_utf16_lossy(&args_buf[..len])
                            .trim()
                            .to_string();
                        if !args.is_empty() {
                            meta.arguments = Some(args);
                        }
                    }

                    if meta.target_path.is_none() {
                        let mut path_buf = [0u16; 1024];
                        if unsafe { link.GetPath(&mut path_buf, std::ptr::null_mut(), 0) }.is_ok() {
                            let len = path_buf
                                .iter()
                                .position(|&c| c == 0)
                                .unwrap_or(path_buf.len());
                            let target = String::from_utf16_lossy(&path_buf[..len])
                                .trim()
                                .to_string();
                            if !target.is_empty() {
                                meta.target_path = Some(target);
                            }
                        }
                    }

                    if meta.target_path.is_none() {
                        let mut raw_buf = [0u16; 1024];
                        if unsafe {
                            link.GetPath(&mut raw_buf, std::ptr::null_mut(), SLGP_RAWPATH.0 as u32)
                        }
                        .is_ok()
                        {
                            let len = raw_buf
                                .iter()
                                .position(|&c| c == 0)
                                .unwrap_or(raw_buf.len());
                            let raw_target = String::from_utf16_lossy(&raw_buf[..len])
                                .trim()
                                .to_string();
                            if !raw_target.is_empty() {
                                meta.target_path = Some(expand_windows_env_vars(&raw_target));
                            }
                        }
                    }
                }
            }
        }

        Some(meta)
    })
    .unwrap_or_default()
}

pub(crate) fn is_explorer_exe(exe_path: &str) -> bool {
    normalize_exe_key(exe_path).rsplit('\\').next() == Some("explorer.exe")
}

pub(crate) fn is_disallowed_shell_pfn(pfn: &str) -> bool {
    pfn.starts_with("microsoft.powershell_")
}

pub(crate) fn extract_pfn_from_explorer_appsfolder_args(raw_args: &str) -> Option<String> {
    let mut trimmed = raw_args.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed
        .as_bytes()
        .get(..3)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"/e,"))
    {
        trimmed = trimmed[3..].trim();
    }
    let (token, _) = strip_matching_quotes(trimmed);
    if token.chars().any(char::is_whitespace) {
        return None;
    }
    const PREFIX: &[u8] = br"shell:appsfolder\";
    if !token
        .as_bytes()
        .get(..PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(PREFIX))
    {
        return None;
    }
    extract_pfn_from_aumid(&token[PREFIX.len()..])
}

pub(crate) fn is_disallowed_generic_launcher(exe_path: &str, has_args: bool) -> bool {
    if is_protected_exe_lexical(exe_path) {
        return true;
    }
    let norm = normalize_exe_key(exe_path);
    let Some(file_name) = norm.rsplit('\\').next() else {
        return false;
    };
    if matches!(
        file_name,
        "explorer.exe"
            | "rundll32.exe"
            | "msiexec.exe"
            | "mshta.exe"
            | "wscript.exe"
            | "cscript.exe"
    ) {
        return true;
    }
    has_args && matches!(file_name, "cmd.exe" | "powershell.exe" | "pwsh.exe")
}

fn classify_shortcut_metadata(
    meta: &RawShortcutMetadata,
    suggested_name: Option<String>,
    wa_roots: &[String],
    read_app_exec_alias: impl Fn(&str) -> Option<String>,
    exe_exists: impl Fn(&str) -> bool,
) -> Result<ResolvedRuleTarget, String> {
    let has_args = meta
        .arguments
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());

    let clean_target_res = meta.target_path.as_deref().map(clean_local_file_path);

    if let Some(Ok((ref clean_target, _))) = clean_target_res {
        if is_explorer_exe(clean_target) {
            if let Some(pfn) = meta
                .arguments
                .as_deref()
                .and_then(extract_pfn_from_explorer_appsfolder_args)
            {
                return Ok(ResolvedRuleTarget {
                    kind: ResolvedRuleTargetKind::PackageFamily,
                    pattern: pfn,
                    suggested_name,
                    source: ResolvedRuleSource::Shortcut,
                });
            }
        }
        if is_disallowed_generic_launcher(clean_target, has_args) {
            return Err(
                "该快捷方式通过系统启动器或命令行脚本间接启动，未能识别真实目标应用；请改用「选应用 / 进程」或直接指定目标 .exe / PackageFamily。".into(),
            );
        }
    }

    if let Some(pfn) = meta
        .pfn_prop
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| is_valid_package_family_name(s))
    {
        if has_args && is_disallowed_shell_pfn(&pfn) {
            return Err(
                "该快捷方式通过命令行脚本参数启动 PowerShell，未能识别真实目标应用；请改用「选应用 / 进程」或直接指定目标 .exe / PackageFamily。".into(),
            );
        }
        return Ok(ResolvedRuleTarget {
            kind: ResolvedRuleTargetKind::PackageFamily,
            pattern: pfn,
            suggested_name,
            source: ResolvedRuleSource::Shortcut,
        });
    }

    if let Some(pfn) = meta.aumid_prop.as_deref().and_then(extract_pfn_from_aumid) {
        if has_args && is_disallowed_shell_pfn(&pfn) {
            return Err(
                "该快捷方式通过命令行脚本参数启动 PowerShell，未能识别真实目标应用；请改用「选应用 / 进程」或直接指定目标 .exe / PackageFamily。".into(),
            );
        }
        return Ok(ResolvedRuleTarget {
            kind: ResolvedRuleTargetKind::PackageFamily,
            pattern: pfn,
            suggested_name,
            source: ResolvedRuleSource::Shortcut,
        });
    }

    let Some(target_res) = clean_target_res else {
        return Err("未能从该快捷方式解析出有效的 .exe 或 MSIX 目标。".into());
    };

    let (clean_target, _) =
        target_res.map_err(|_| "快捷方式目标不是有效的本地可执行文件或 MSIX 应用。".to_string())?;
    if let Some(pfn) = read_app_exec_alias(&clean_target) {
        return Ok(ResolvedRuleTarget {
            kind: ResolvedRuleTargetKind::PackageFamily,
            pattern: pfn,
            suggested_name: suggested_name.or_else(|| file_stem_name(&clean_target)),
            source: ResolvedRuleSource::Shortcut,
        });
    }
    if let Some(pfn) = extract_registered_package_family_from_path_with_roots(&clean_target, wa_roots)
    {
        return Ok(ResolvedRuleTarget {
            kind: ResolvedRuleTargetKind::PackageFamily,
            pattern: pfn,
            suggested_name: suggested_name.or_else(|| file_stem_name(&clean_target)),
            source: ResolvedRuleSource::Shortcut,
        });
    }
    let is_exe = file_extension_lower(&clean_target).as_deref() == Some("exe");
    if is_exe && exe_exists(&clean_target) {
        return Ok(ResolvedRuleTarget {
            kind: ResolvedRuleTargetKind::ExecutablePath,
            pattern: clean_target.clone(),
            suggested_name: suggested_name.or_else(|| file_stem_name(&clean_target)),
            source: ResolvedRuleSource::Shortcut,
        });
    }
    Err("快捷方式目标不是有效的本地 .exe 或 MSIX 应用。".into())
}

fn resolve_shortcut_file(clean_lnk_path: &str) -> Result<ResolvedRuleTarget, String> {
    if !Path::new(clean_lnk_path).is_file() {
        return Err("快捷方式文件不存在或无法读取。".into());
    }
    let suggested_name = file_stem_name(clean_lnk_path);
    let meta = inspect_shortcut_via_com(clean_lnk_path);
    let wa_roots = collect_registered_windowsapps_root_prefixes();
    classify_shortcut_metadata(
        &meta,
        suggested_name,
        &wa_roots,
        read_app_exec_link_pfn,
        |p| std::fs::symlink_metadata(p).is_ok_and(|m| !m.is_dir()),
    )
}

fn resolve_exe_target(
    clean_path: &str,
    wa_roots: &[String],
) -> Result<ResolvedRuleTarget, String> {
    let suggested_name = file_stem_name(clean_path);
    if let Some(pfn) = read_app_exec_link_pfn(clean_path) {
        return Ok(ResolvedRuleTarget {
            kind: ResolvedRuleTargetKind::PackageFamily,
            pattern: pfn,
            suggested_name,
            source: ResolvedRuleSource::AppExecAlias,
        });
    }
    if let Some(pfn) = extract_registered_package_family_from_path_with_roots(clean_path, wa_roots)
    {
        return Ok(ResolvedRuleTarget {
            kind: ResolvedRuleTargetKind::PackageFamily,
            pattern: pfn,
            suggested_name,
            source: ResolvedRuleSource::WindowsAppsExe,
        });
    }
    let exists_non_dir = std::fs::symlink_metadata(clean_path).is_ok_and(|m| !m.is_dir());
    if !exists_non_dir {
        return Err("找不到指定的 .exe 文件。".into());
    }
    Ok(ResolvedRuleTarget {
        kind: ResolvedRuleTargetKind::ExecutablePath,
        pattern: clean_path.to_string(),
        suggested_name,
        source: ResolvedRuleSource::Executable,
    })
}

pub fn resolve_rule_target_file(raw_path: &str) -> Result<ResolvedRuleTarget, String> {
    let (clean_path, _) = clean_local_file_path(raw_path)?;
    let ext = file_extension_lower(&clean_path).unwrap_or_default();
    match ext.as_str() {
        "exe" => {
            let wa_roots = collect_registered_windowsapps_root_prefixes();
            resolve_exe_target(&clean_path, &wa_roots)
        }
        "lnk" => resolve_shortcut_file(&clean_path),
        "msix" | "msixbundle" | "appx" | "appxbundle" => {
            resolve_msix_package_file(&clean_path, &ext)
        }
        "cmd" | "bat" | "ps1" | "js" | "mjs" | "cjs" | "vbs" | "wsf" => Err(
            "不能直接将脚本包装器（.cmd/.bat/.ps1/.js 等）作为应用规则目标：Windows 内核与 WFP 仅按实际 .exe 映像匹配。建议优先使用原生独立 .exe、从「运行中进程」选中真正联网的 .exe，或改用 `antlane run --fail-closed <命令>` 启动。".into(),
        ),
        _ => Err("不支持的文件类型，请选择 .exe、.lnk 或 .msix / .msixbundle 安装包。".into()),
    }
}

fn extract_registered_package_family_from_path_or_dir(
    path: &str,
    root_prefixes: &[String],
) -> Option<String> {
    let norm = normalize_exe_key(path);
    for prefix in root_prefixes {
        if let Some(rest) = norm.strip_prefix(prefix) {
            let folder = rest.split('\\').next().unwrap_or("");
            if !folder.is_empty() {
                if let Some(pfn) = extract_package_family_from_folder_name(folder) {
                    return Some(pfn);
                }
            }
        }
    }
    None
}

fn inspect_pasted_rule_target_with_roots(
    raw_input: &str,
    wa_roots: &[String],
) -> Option<ResolvedRuleTarget> {
    let (clean_path, had_quotes) = clean_local_file_path(raw_input).ok()?;
    let ext = file_extension_lower(&clean_path).unwrap_or_default();
    match ext.as_str() {
        "exe" => {
            let resolved = resolve_exe_target(&clean_path, wa_roots).ok()?;
            match resolved.source {
                ResolvedRuleSource::AppExecAlias | ResolvedRuleSource::WindowsAppsExe => {
                    Some(resolved)
                }
                ResolvedRuleSource::Executable if had_quotes => Some(resolved),
                _ => None,
            }
        }
        "lnk" => resolve_shortcut_file(&clean_path).ok(),
        "msix" | "msixbundle" | "appx" | "appxbundle" => {
            resolve_msix_package_file(&clean_path, &ext).ok()
        }
        _ => extract_registered_package_family_from_path_or_dir(&clean_path, wa_roots).map(|pfn| {
            ResolvedRuleTarget {
                kind: ResolvedRuleTargetKind::PackageFamily,
                suggested_name: Some(package_name_prefix_from_pfn(&pfn)),
                pattern: pfn,
                source: ResolvedRuleSource::WindowsAppsExe,
            }
        }),
    }
}

pub fn inspect_pasted_rule_target(raw_input: &str) -> Option<ResolvedRuleTarget> {
    let wa_roots = collect_registered_windowsapps_root_prefixes();
    inspect_pasted_rule_target_with_roots(raw_input, &wa_roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    fn temp_test_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "antlane-resolver-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_test_msix(path: &Path, manifest_xml: &str) {
        let f = std::fs::File::create(path).unwrap();
        let mut zw = ZipWriter::new(f);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zw.start_file("AppxManifest.xml", opts).unwrap();
        std::io::Write::write_all(&mut zw, manifest_xml.as_bytes()).unwrap();
        zw.finish().unwrap();
    }

    #[test]
    fn compute_publisher_id_matches_known_microsoft_publisher() {
        assert_eq!(
            compute_publisher_id(
                "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
            ),
            "8wekyb3d8bbwe"
        );
        assert_eq!(
            build_package_family_name(
                "Microsoft.WindowsTerminal",
                "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
            )
            .as_deref(),
            Some("microsoft.windowsterminal_8wekyb3d8bbwe")
        );
    }

    #[test]
    fn clean_local_file_path_strips_quotes_and_rejects_unc_and_traversal() {
        assert_eq!(
            clean_local_file_path("  \"C:\\应用\\Claude.msixbundle\"  ").unwrap(),
            (r"C:\应用\Claude.msixbundle".to_string(), true)
        );
        assert_eq!(
            clean_local_file_path(r"'D:/Tools/My App.lnk'").unwrap(),
            (r"D:\Tools\My App.lnk".to_string(), true)
        );
        assert!(clean_local_file_path(r"\\nas\共享\app.exe").is_err());
        assert!(clean_local_file_path(r"\\?\UNC\nas\共享\app.exe").is_err());
        assert!(clean_local_file_path(r"C:\a\..\b.exe").is_err());
        assert!(clean_local_file_path("cursor.exe").is_err());
    }

    #[test]
    fn parse_app_exec_link_reparse_data_parses_valid_v3_and_rejects_malformed() {
        let mut valid = Vec::new();
        valid.extend_from_slice(&IO_REPARSE_TAG_APPEXECLINK.to_le_bytes());
        let mut payload = Vec::new();
        payload.extend_from_slice(&3u32.to_le_bytes());
        for unit in "OpenAI.Codex_2p2nqsd0c76g0\0".encode_utf16() {
            payload.extend_from_slice(&unit.to_le_bytes());
        }
        for unit in "OpenAI.Codex_2p2nqsd0c76g0!App\0".encode_utf16() {
            payload.extend_from_slice(&unit.to_le_bytes());
        }
        let data_len = payload.len() as u16;
        valid.extend_from_slice(&data_len.to_le_bytes());
        valid.extend_from_slice(&0u16.to_le_bytes());
        valid.extend_from_slice(&payload);

        assert_eq!(
            parse_app_exec_link_reparse_data(&valid).as_deref(),
            Some("openai.codex_2p2nqsd0c76g0")
        );

        // Wrong version
        let mut wrong_ver = valid.clone();
        wrong_ver[8..12].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(parse_app_exec_link_reparse_data(&wrong_ver), None);

        // Wrong reparse tag
        let mut wrong_tag = valid.clone();
        wrong_tag[0..4].copy_from_slice(&0xA000_0003u32.to_le_bytes());
        assert_eq!(parse_app_exec_link_reparse_data(&wrong_tag), None);

        // Truncated buffer
        assert_eq!(parse_app_exec_link_reparse_data(&valid[..10]), None);

        // Invalid PFN string
        let mut bad_pfn = Vec::new();
        bad_pfn.extend_from_slice(&IO_REPARSE_TAG_APPEXECLINK.to_le_bytes());
        let mut bad_payload = Vec::new();
        bad_payload.extend_from_slice(&3u32.to_le_bytes());
        for unit in "not_a_valid_pfn\0".encode_utf16() {
            bad_payload.extend_from_slice(&unit.to_le_bytes());
        }
        bad_pfn.extend_from_slice(&(bad_payload.len() as u16).to_le_bytes());
        bad_pfn.extend_from_slice(&0u16.to_le_bytes());
        bad_pfn.extend_from_slice(&bad_payload);
        assert_eq!(parse_app_exec_link_reparse_data(&bad_pfn), None);
    }

    #[test]
    fn resolve_msix_and_msixbundle_archives() {
        let dir = temp_test_dir("msix");

        // 1. Standalone .msix
        let msix_path = dir.join("SampleApp.msix");
        let inner_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
        <Package>
          <Identity Name="Example.DesktopApp" Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US" Version="1.0.0.0" />
          <Properties>
            <DisplayName>ms-resource:DisplayName</DisplayName>
          </Properties>
          <Applications>
            <Application Id="App">
              <uap:VisualElements DisplayName="Example Desktop" />
            </Application>
          </Applications>
        </Package>"#;
        write_test_msix(&msix_path, inner_manifest);

        let resolved_msix = resolve_rule_target_file(msix_path.to_str().unwrap()).unwrap();
        assert_eq!(resolved_msix.kind, ResolvedRuleTargetKind::PackageFamily);
        assert_eq!(resolved_msix.pattern, "example.desktopapp_8wekyb3d8bbwe");
        assert_eq!(
            resolved_msix.suggested_name.as_deref(),
            Some("Example Desktop")
        );
        assert_eq!(resolved_msix.source, ResolvedRuleSource::MsixPackageFile);

        // 2. .msixbundle with Stored inner .msix whose Identity Name differs from outer bundle Name
        let inner_bytes = std::fs::read(&msix_path).unwrap();
        let bundle_stored_path = dir.join("SampleStored.msixbundle");
        {
            let f = std::fs::File::create(&bundle_stored_path).unwrap();
            let mut zw = ZipWriter::new(f);
            let stored_opts =
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            let deflate_opts =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

            let bundle_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
            <Bundle>
              <Identity Name="Example.BundleWrapper" Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US" Version="1.0.0.0" />
              <Packages>
                <Package Type="application" Architecture="x64" FileName="App_x64.msix" />
                <Package Type="resource" Architecture="neutral" FileName="App_lang.msix" />
              </Packages>
            </Bundle>"#;
            zw.start_file("AppxMetadata/AppxBundleManifest.xml", deflate_opts)
                .unwrap();
            std::io::Write::write_all(&mut zw, bundle_manifest.as_bytes()).unwrap();
            zw.start_file("App_x64.msix", stored_opts).unwrap();
            std::io::Write::write_all(&mut zw, &inner_bytes).unwrap();
            zw.finish().unwrap();
        }
        let resolved_stored =
            resolve_rule_target_file(bundle_stored_path.to_str().unwrap()).unwrap();
        assert_eq!(
            resolved_stored.pattern,
            "example.desktopapp_8wekyb3d8bbwe"
        );
        assert_eq!(
            resolved_stored.suggested_name.as_deref(),
            Some("Example Desktop")
        );

        // 3. .msixbundle with Deflated inner .msix
        let bundle_deflate_path = dir.join("SampleDeflate.msixbundle");
        {
            let f = std::fs::File::create(&bundle_deflate_path).unwrap();
            let mut zw = ZipWriter::new(f);
            let deflate_opts =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            let bundle_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
            <Bundle>
              <Identity Name="Example.BundleWrapper" Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US" Version="1.0.0.0" />
              <Packages>
                <Package Type="application" Architecture="neutral" FileName="App_neutral.msix" />
              </Packages>
            </Bundle>"#;
            zw.start_file("AppxMetadata/AppxBundleManifest.xml", deflate_opts)
                .unwrap();
            std::io::Write::write_all(&mut zw, bundle_manifest.as_bytes()).unwrap();
            zw.start_file("App_neutral.msix", deflate_opts).unwrap();
            std::io::Write::write_all(&mut zw, &inner_bytes).unwrap();
            zw.finish().unwrap();
        }
        let resolved_deflate =
            resolve_rule_target_file(bundle_deflate_path.to_str().unwrap()).unwrap();
        assert_eq!(
            resolved_deflate.pattern,
            "example.desktopapp_8wekyb3d8bbwe"
        );

        // 4. Bundle fallback to AppxBundleManifest.xml Identity when inner msix is absent
        let bundle_fallback_path = dir.join("FallbackOnly.msixbundle");
        {
            let f = std::fs::File::create(&bundle_fallback_path).unwrap();
            let mut zw = ZipWriter::new(f);
            let deflate_opts =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            let bundle_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
            <Bundle>
              <Identity Name="Example.BundleOnly" Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US" Version="1.0.0.0" />
              <Packages>
                <Package Type="application" Architecture="x64" FileName="Missing_x64.msix" />
              </Packages>
            </Bundle>"#;
            zw.start_file("AppxMetadata/AppxBundleManifest.xml", deflate_opts)
                .unwrap();
            std::io::Write::write_all(&mut zw, bundle_manifest.as_bytes()).unwrap();
            zw.finish().unwrap();
        }
        let resolved_fb =
            resolve_rule_target_file(bundle_fallback_path.to_str().unwrap()).unwrap();
        assert_eq!(resolved_fb.pattern, "example.bundleonly_8wekyb3d8bbwe");
        assert_eq!(
            resolved_fb.suggested_name.as_deref(),
            Some("Example.BundleOnly")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_exe_only_trusts_registered_windowsapps_roots() {
        let dir = temp_test_dir("wa");
        let fake_wa = dir
            .join("WindowsApps")
            .join("Example_1.2.3.0_x64__8wekyb3d8bbwe")
            .join("app");
        std::fs::create_dir_all(&fake_wa).unwrap();
        let exe_path = fake_wa.join("Example.exe");
        std::fs::write(&exe_path, b"MZ").unwrap();

        let registered_roots = vec![r"c:\program files\windowsapps\".to_string()];
        let resolved =
            resolve_exe_target(exe_path.to_str().unwrap(), &registered_roots).unwrap();
        assert_eq!(resolved.kind, ResolvedRuleTargetKind::ExecutablePath);
        assert_eq!(resolved.source, ResolvedRuleSource::Executable);
        assert_eq!(resolved.pattern, exe_path.to_str().unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shortcut_explorer_shell_appsfolder_args_resolves_to_msix_and_generic_launchers_are_rejected()
    {
        let wa_roots = vec![r"c:\program files\windowsapps\".to_string()];

        // 1. explorer.exe shell:AppsFolder\<PFN>!<AppId>
        let msix_args_meta = RawShortcutMetadata {
            target_path: Some(r"C:\Windows\explorer.exe".into()),
            arguments: Some(
                r"shell:AppsFolder\Microsoft.WindowsNotepad_8wekyb3d8bbwe!App".into(),
            ),
            ..Default::default()
        };
        let resolved_notepad = classify_shortcut_metadata(
            &msix_args_meta,
            Some("记事本".into()),
            &wa_roots,
            |_| None,
            |_| true,
        )
        .expect("explorer shell:AppsFolder shortcut should resolve to MSIX");
        assert_eq!(resolved_notepad.kind, ResolvedRuleTargetKind::PackageFamily);
        assert_eq!(
            resolved_notepad.pattern,
            "microsoft.windowsnotepad_8wekyb3d8bbwe"
        );
        assert_eq!(resolved_notepad.suggested_name.as_deref(), Some("记事本"));

        // 2. Quoted shell:AppsFolder argument with prefix flag
        let quoted_args_meta = RawShortcutMetadata {
            target_path: Some(r"C:\Windows\explorer.exe".into()),
            arguments: Some(
                r#"/e,"shell:AppsFolder\OpenAI.Codex_2p2nqsd0c76g0!Codex""#.into(),
            ),
            ..Default::default()
        };
        let resolved_quoted = classify_shortcut_metadata(
            &quoted_args_meta,
            None,
            &wa_roots,
            |_| None,
            |_| true,
        )
        .expect("quoted shell:AppsFolder shortcut should resolve to MSIX");
        assert_eq!(resolved_quoted.pattern, "openai.codex_2p2nqsd0c76g0");

        // 3. explorer.exe without shell:AppsFolder must be rejected
        let plain_explorer = RawShortcutMetadata {
            target_path: Some(r"C:\Windows\explorer.exe".into()),
            arguments: Some(r"C:\Users\alice\Desktop".into()),
            ..Default::default()
        };
        assert!(classify_shortcut_metadata(&plain_explorer, None, &wa_roots, |_| None, |_| true).is_err());

        // 4. Generic launchers & shell scripts with arguments must be rejected
        let rundll = RawShortcutMetadata {
            target_path: Some(r"C:\Windows\System32\rundll32.exe".into()),
            arguments: Some("shell32.dll,Control_RunDLL".into()),
            ..Default::default()
        };
        assert!(classify_shortcut_metadata(&rundll, None, &wa_roots, |_| None, |_| true).is_err());

        let cmd_with_args = RawShortcutMetadata {
            target_path: Some(r"C:\Windows\System32\cmd.exe".into()),
            arguments: Some(r#"/k "C:\Program Files\VS\VsDevCmd.bat""#.into()),
            ..Default::default()
        };
        assert!(classify_shortcut_metadata(&cmd_with_args, None, &wa_roots, |_| None, |_| true).is_err());

        // cmd.exe echoing shell:AppsFolder must NOT match Notepad
        let cmd_echo_appsfolder = RawShortcutMetadata {
            target_path: Some(r"C:\Windows\System32\cmd.exe".into()),
            arguments: Some(
                r"/k echo shell:AppsFolder\Microsoft.WindowsNotepad_8wekyb3d8bbwe!App".into(),
            ),
            ..Default::default()
        };
        assert!(
            classify_shortcut_metadata(&cmd_echo_appsfolder, None, &wa_roots, |_| None, |_| true)
                .is_err()
        );

        // explorer.exe with trailing/echo command must NOT match Notepad
        let explorer_echo_appsfolder = RawShortcutMetadata {
            target_path: Some(r"C:\Windows\explorer.exe".into()),
            arguments: Some(
                r"echo shell:AppsFolder\Microsoft.WindowsNotepad_8wekyb3d8bbwe!App".into(),
            ),
            ..Default::default()
        };
        assert!(classify_shortcut_metadata(
            &explorer_echo_appsfolder,
            None,
            &wa_roots,
            |_| None,
            |_| true
        )
        .is_err());

        // explorer.exe with extra comma-separated arguments after Application ID must be rejected
        let explorer_extra_suffix = RawShortcutMetadata {
            target_path: Some(r"C:\Windows\explorer.exe".into()),
            arguments: Some(
                r"shell:AppsFolder\Microsoft.WindowsNotepad_8wekyb3d8bbwe!App,/select,C:\Windows"
                    .into(),
            ),
            ..Default::default()
        };
        assert!(classify_shortcut_metadata(
            &explorer_extra_suffix,
            None,
            &wa_roots,
            |_| None,
            |_| true
        )
        .is_err());

        // pwsh.exe AppExecLink / WindowsApps / PFN shortcuts WITH script arguments must be rejected
        let pwsh_alias_with_script = RawShortcutMetadata {
            target_path: Some(r"C:\Users\alice\AppData\Local\Microsoft\WindowsApps\pwsh.exe".into()),
            arguments: Some(r"-File C:\Apps\Demo.ps1".into()),
            ..Default::default()
        };
        assert!(classify_shortcut_metadata(
            &pwsh_alias_with_script,
            None,
            &wa_roots,
            |_| Some("microsoft.powershell_8wekyb3d8bbwe".into()),
            |_| false,
        )
        .is_err());

        let pwsh_wa_with_script = RawShortcutMetadata {
            target_path: Some(
                r"C:\Program Files\WindowsApps\Microsoft.PowerShell_7.4.0.0_x64__8wekyb3d8bbwe\pwsh.exe"
                    .into(),
            ),
            arguments: Some(r"-File C:\Apps\Demo.ps1".into()),
            ..Default::default()
        };
        assert!(classify_shortcut_metadata(
            &pwsh_wa_with_script,
            None,
            &wa_roots,
            |_| None,
            |_| true,
        )
        .is_err());

        let pwsh_pfn_with_script = RawShortcutMetadata {
            pfn_prop: Some("microsoft.powershell_8wekyb3d8bbwe".into()),
            arguments: Some(r"-File C:\Apps\Demo.ps1".into()),
            ..Default::default()
        };
        assert!(classify_shortcut_metadata(
            &pwsh_pfn_with_script,
            None,
            &wa_roots,
            |_| None,
            |_| true,
        )
        .is_err());

        // pwsh.exe AppExecLink shortcut WITHOUT arguments resolves cleanly to PowerShell MSIX
        let pwsh_alias_plain = RawShortcutMetadata {
            target_path: Some(r"C:\Users\alice\AppData\Local\Microsoft\WindowsApps\pwsh.exe".into()),
            ..Default::default()
        };
        let resolved_pwsh = classify_shortcut_metadata(
            &pwsh_alias_plain,
            Some("PowerShell 7".into()),
            &wa_roots,
            |_| Some("microsoft.powershell_8wekyb3d8bbwe".into()),
            |_| false,
        )
        .expect("argument-free pwsh AppExecLink shortcut should resolve");
        assert_eq!(resolved_pwsh.kind, ResolvedRuleTargetKind::PackageFamily);
        assert_eq!(resolved_pwsh.pattern, "microsoft.powershell_8wekyb3d8bbwe");

        // 5. Direct desktop app shortcut succeeds
        let cursor_lnk = RawShortcutMetadata {
            target_path: Some(r"D:\Apps\Cursor\Cursor.exe".into()),
            ..Default::default()
        };
        let resolved_cursor = classify_shortcut_metadata(
            &cursor_lnk,
            Some("Cursor".into()),
            &wa_roots,
            |_| None,
            |_| true,
        )
        .expect("direct desktop shortcut should resolve");
        assert_eq!(resolved_cursor.kind, ResolvedRuleTargetKind::ExecutablePath);
        assert_eq!(resolved_cursor.pattern, r"D:\Apps\Cursor\Cursor.exe");
    }

    #[test]
    fn inspect_registered_windowsapps_directory_resolves_msix_and_rejects_unregistered() {
        let wa_roots = vec![r"c:\program files\windowsapps\".to_string()];

        let sub_dir = inspect_pasted_rule_target_with_roots(
            r"C:\Program Files\WindowsApps\Example_1.2.3.0_x64__8wekyb3d8bbwe\app",
            &wa_roots,
        )
        .expect("registered WindowsApps subdir should resolve to MSIX");
        assert_eq!(sub_dir.kind, ResolvedRuleTargetKind::PackageFamily);
        assert_eq!(sub_dir.pattern, "example_8wekyb3d8bbwe");
        assert_eq!(sub_dir.source, ResolvedRuleSource::WindowsAppsExe);

        let pkg_root = inspect_pasted_rule_target_with_roots(
            r#""C:\Program Files\WindowsApps\Example_1.2.3.0_x64__8wekyb3d8bbwe\""#,
            &wa_roots,
        )
        .expect("registered WindowsApps package root should resolve to MSIX");
        assert_eq!(pkg_root.kind, ResolvedRuleTargetKind::PackageFamily);
        assert_eq!(pkg_root.pattern, "example_8wekyb3d8bbwe");

        // Unregistered WindowsApps root must NOT be inferred as MSIX
        assert_eq!(
            inspect_pasted_rule_target_with_roots(
                r"E:\WindowsApps\Example_1.2.3.0_x64__8wekyb3d8bbwe\app",
                &wa_roots,
            ),
            None
        );
    }

    #[test]
    fn resolve_rule_target_file_explains_script_wrapper_limitation() {
        for raw in [
            r"C:\Users\alice\AppData\Roaming\npm\codex.cmd",
            r"C:\Users\alice\AppData\Roaming\npm\claude.ps1",
            r"C:\Users\alice\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex.js",
        ] {
            let err = resolve_rule_target_file(raw).unwrap_err();
            assert!(
                err.contains("antlane run --fail-closed"),
                "expected antlane run guidance for {raw}, got: {err}"
            );
        }
    }
}
