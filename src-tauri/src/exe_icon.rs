use antlane_common::{
    extract_package_family_from_folder_name, extract_package_family_from_windowsapps_path,
    is_valid_package_family_name,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use quick_xml::escape::resolve_xml_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use std::collections::{HashMap, HashSet};
use std::ffi::{c_void, CString};
use std::io::Cursor;
use std::mem::{align_of, size_of, zeroed};
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, SIZE, S_FALSE, S_OK};
use windows::Win32::System::Com::{
    CoInitializeEx, CoUninitialize, IBindCtx, COINIT_APARTMENTTHREADED,
};
use windows::Win32::UI::Shell::{
    IShellItemImageFactory, SHCreateItemFromParsingName, SIIGBF_ICONONLY, SIIGBF_RESIZETOFIT,
};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress, LoadLibraryA};
use windows_sys::Win32::UI::Shell::ExtractIconExW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DestroyIcon, GetIconInfo, PrivateExtractIconsW, HICON, ICONINFO,
};

const MAX_CACHE_ENTRIES: usize = 256;
const MAX_MANIFEST_BYTES: u64 = 512 * 1024;
const MAX_MANIFEST_PNG_BYTES: usize = 256 * 1024;
const NEGATIVE_PACKAGE_CACHE_TTL: Duration = Duration::from_secs(30);
const PACKAGE_FILTER_HEAD: u32 = 0x0000_0010;
const PNG_MAGIC: &[u8; 8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum IconTheme {
    #[default]
    Dark,
    Light,
}

impl IconTheme {
    pub fn from_opt_str(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some(s) if s.eq_ignore_ascii_case("light") => Self::Light,
            _ => Self::Dark,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IconBackplate {
    None,
    Light,
    Dark,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedAppIcon {
    pub data_url: String,
    pub backplate: IconBackplate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContrastAdaptation {
    Keep,
    InvertMonochrome,
    AddBackplate(IconBackplate),
}

struct PackageIconCacheEntry {
    full_name: String,
    icon: Option<ResolvedAppIcon>,
    expires_at: Option<Instant>,
}

struct ResolvedPackage {
    full_name: String,
    install_dir: Option<PathBuf>,
    manifest: Option<ParsedAppxManifest>,
}

type IconCacheMap = HashMap<(IconTheme, String), (Option<u64>, Option<ResolvedAppIcon>)>;
type PackageIconCacheMap = HashMap<(IconTheme, String), PackageIconCacheEntry>;
type PackageInfoRef = *mut c_void;

type FnFindPackagesByPackageFamily = unsafe extern "system" fn(
    package_family_name: *const u16,
    package_filters: u32,
    count: *mut u32,
    package_full_names: *mut *mut u16,
    buffer_length: *mut u32,
    buffer: *mut u16,
    package_properties: *mut u32,
) -> i32;

type FnGetPackagesByPackageFamily = unsafe extern "system" fn(
    package_family_name: *const u16,
    count: *mut u32,
    package_full_names: *mut *mut u16,
    buffer_length: *mut u32,
    buffer: *mut u16,
) -> i32;

type FnGetPackagePathByFullName = unsafe extern "system" fn(
    package_full_name: *const u16,
    path_length: *mut u32,
    path: *mut u16,
) -> i32;

type FnOpenPackageInfoByFullName = unsafe extern "system" fn(
    package_full_name: *const u16,
    reserved: u32,
    package_info_reference: *mut PackageInfoRef,
) -> i32;

type FnGetPackageApplicationIds = unsafe extern "system" fn(
    package_info_reference: PackageInfoRef,
    buffer_length: *mut u32,
    buffer: *mut u8,
    count: *mut u32,
) -> i32;

type FnClosePackageInfo = unsafe extern "system" fn(package_info_reference: PackageInfoRef) -> i32;

fn icon_cache() -> &'static Mutex<IconCacheMap> {
    static CACHE: OnceLock<Mutex<IconCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn package_icon_cache() -> &'static Mutex<PackageIconCacheMap> {
    static CACHE: OnceLock<Mutex<PackageIconCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

struct IconGuard(HICON);

impl Drop for IconGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                DestroyIcon(self.0);
            }
        }
    }
}

struct GdiObjectGuard(HGDIOBJ);

impl Drop for GdiObjectGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                DeleteObject(self.0);
            }
        }
    }
}

struct DcGuard(HDC);

impl Drop for DcGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                DeleteDC(self.0);
            }
        }
    }
}

struct ComGuard;

impl Drop for ComGuard {
    fn drop(&mut self) {
        unsafe {
            CoUninitialize();
        }
    }
}

struct PackageInfoGuard(PackageInfoRef);

impl Drop for PackageInfoGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            if let Some(close_fn) = close_package_info_fn() {
                unsafe {
                    close_fn(self.0);
                }
            }
        }
    }
}

unsafe fn get_kernel32_proc<T: Copy>(symbol: &str) -> Option<T> {
    let mut h = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
    if h.is_null() {
        h = LoadLibraryA(b"kernel32.dll\0".as_ptr());
    }
    if h.is_null() {
        return None;
    }
    let name = CString::new(symbol).ok()?;
    let p = GetProcAddress(h, name.as_ptr() as *const u8)?;
    Some(std::mem::transmute_copy(&p))
}

fn find_packages_by_family_fn() -> Option<FnFindPackagesByPackageFamily> {
    static FN_PTR: OnceLock<Option<FnFindPackagesByPackageFamily>> = OnceLock::new();
    *FN_PTR.get_or_init(|| unsafe { get_kernel32_proc("FindPackagesByPackageFamily") })
}

fn get_packages_by_family_fn() -> Option<FnGetPackagesByPackageFamily> {
    static FN_PTR: OnceLock<Option<FnGetPackagesByPackageFamily>> = OnceLock::new();
    *FN_PTR.get_or_init(|| unsafe { get_kernel32_proc("GetPackagesByPackageFamily") })
}

fn get_package_path_by_full_name_fn() -> Option<FnGetPackagePathByFullName> {
    static FN_PTR: OnceLock<Option<FnGetPackagePathByFullName>> = OnceLock::new();
    *FN_PTR.get_or_init(|| unsafe { get_kernel32_proc("GetPackagePathByFullName") })
}

fn open_package_info_by_full_name_fn() -> Option<FnOpenPackageInfoByFullName> {
    static FN_PTR: OnceLock<Option<FnOpenPackageInfoByFullName>> = OnceLock::new();
    *FN_PTR.get_or_init(|| unsafe { get_kernel32_proc("OpenPackageInfoByFullName") })
}

fn get_package_application_ids_fn() -> Option<FnGetPackageApplicationIds> {
    static FN_PTR: OnceLock<Option<FnGetPackageApplicationIds>> = OnceLock::new();
    *FN_PTR.get_or_init(|| unsafe { get_kernel32_proc("GetPackageApplicationIds") })
}

fn close_package_info_fn() -> Option<FnClosePackageInfo> {
    static FN_PTR: OnceLock<Option<FnClosePackageInfo>> = OnceLock::new();
    *FN_PTR.get_or_init(|| unsafe { get_kernel32_proc("ClosePackageInfo") })
}

/// Rejects network UNC paths (`\\server\...`, `//server/...`, `\\?\UNC\...`) while
/// allowing local extended-length paths (`\\?\C:\...`).
fn is_unc_path(path: &str) -> bool {
    if path.starts_with("//") {
        return true;
    }
    if path.starts_with(r"\\") {
        if path.len() >= 8 && path[..8].eq_ignore_ascii_case(r"\\?\UNC\") {
            return true;
        }
        return !path.starts_with(r"\\?\");
    }
    false
}

fn normalize_win_path(path: &Path) -> String {
    let mut s = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("\\\\?\\") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("\\\\.\\") {
        s = rest.to_string();
    }
    s
}

/// Extracts `PackageFamilyName` from any local WindowsApps-style path, including secondary
/// storage volumes such as `D:\WpSystem\<SID>\WindowsApps\<PackageFullName>\...`.
fn extract_pfn_from_any_windowsapps_path(path: &str) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || is_unc_path(trimmed) {
        return None;
    }

    let mut clean = trimmed.replace('/', "\\");
    if let Some(rest) = clean.strip_prefix("\\\\?\\") {
        clean = rest.to_string();
    } else if let Some(rest) = clean.strip_prefix("\\\\.\\") {
        clean = rest.to_string();
    }
    let bytes = clean.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || bytes[2] != b'\\'
    {
        return None;
    }

    if let Some(pfn) = extract_package_family_from_windowsapps_path(&clean) {
        return Some(pfn);
    }

    let segments: Vec<&str> = clean.split('\\').filter(|s| !s.is_empty()).collect();
    for window in segments.windows(3) {
        if window[0].eq_ignore_ascii_case("windowsapps") {
            if let Some(pfn) = extract_package_family_from_folder_name(window[1]) {
                return Some(pfn);
            }
        }
    }
    None
}

/// Extracts the embedded icon of an `.exe` file adapted for `theme`.
/// For `.exe` paths under `WindowsApps` without an embedded icon (or moved after an MSIX
/// upgrade), falls back to resolving the MSIX package icon without storing package fallback
/// results inside `icon_cache()`.
pub fn get_exe_icon(raw_path: &str, theme: IconTheme) -> Option<ResolvedAppIcon> {
    get_exe_icon_with(
        raw_path,
        theme,
        |path, t| extract_icon_from_exe_rgba(path).and_then(|(w, h, rgba)| adapt_rgba_for_theme(w, h, rgba, t)),
        get_package_icon,
    )
}

fn get_exe_icon_with(
    raw_path: &str,
    theme: IconTheme,
    extract_exe: impl FnOnce(&Path, IconTheme) -> Option<ResolvedAppIcon>,
    resolve_pkg: impl FnOnce(&str, IconTheme) -> Option<ResolvedAppIcon>,
) -> Option<ResolvedAppIcon> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || is_unc_path(trimmed) {
        return None;
    }

    let path = Path::new(trimmed);
    let is_exe = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"));
    if !is_exe {
        return None;
    }

    if !path.is_file() {
        return extract_pfn_from_any_windowsapps_path(trimmed)
            .and_then(|pfn| resolve_pkg(&pfn, theme));
    }

    let mtime_secs = std::fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());

    let cache_key = (theme, trimmed.replace('/', "\\").to_ascii_lowercase());
    let cached_embedded = if let Ok(guard) = icon_cache().lock() {
        guard
            .get(&cache_key)
            .filter(|(cached_mtime, _)| *cached_mtime == mtime_secs)
            .map(|(_, cached_icon)| cached_icon.clone())
    } else {
        None
    };

    let embedded = match cached_embedded {
        Some(icon) => icon,
        None => {
            let extracted = extract_exe(path, theme);
            if let Ok(mut guard) = icon_cache().lock() {
                if guard.len() >= MAX_CACHE_ENTRIES && !guard.contains_key(&cache_key) {
                    guard.clear();
                }
                guard.insert(cache_key, (mtime_secs, extracted.clone()));
            }
            extracted
        }
    };

    embedded.or_else(|| {
        extract_pfn_from_any_windowsapps_path(trimmed).and_then(|pfn| resolve_pkg(&pfn, theme))
    })
}

/// Resolves the icon of an installed MSIX/UWP package by `PackageFamilyName`, adapted for `theme`.
/// Prefers explicit theme-matching MRT manifest assets first, then falls back to
/// `shell:AppsFolder\<AUMID>` via `IShellItemImageFactory`, and finally to remaining
/// `AppxManifest.xml` entries (entry `.exe` or PNG logos).
pub fn get_package_icon(raw_pfn: &str, theme: IconTheme) -> Option<ResolvedAppIcon> {
    let norm_pfn = raw_pfn.trim().to_ascii_lowercase();
    if !is_valid_package_family_name(&norm_pfn) {
        return None;
    }

    let full_names = find_package_full_names(&norm_pfn);
    let primary_full_name = full_names.first()?.clone();
    let cache_key = (theme, norm_pfn.clone());

    if let Ok(guard) = package_icon_cache().lock() {
        if let Some(entry) = guard.get(&cache_key) {
            let fresh = entry.full_name == primary_full_name
                && entry
                    .expires_at
                    .is_none_or(|expires_at| Instant::now() < expires_at);
            if fresh {
                return entry.icon.clone();
            }
        }
    }

    let mut packages = Vec::with_capacity(full_names.len());
    for full_name in full_names {
        let install_dir = get_package_install_dir(&full_name);
        let manifest = install_dir.as_deref().and_then(parse_appx_manifest);
        packages.push(ResolvedPackage {
            full_name,
            install_dir,
            manifest,
        });
    }

    // Resolve each package entry-by-entry (theme PNG -> Shell AUMID -> entry .exe -> general PNG)
    // so multi-entry MSIX packages preserve the primary application's identity across themes.
    let mut resolved = None;
    for pkg in &packages {
        if let Some(icon) = resolve_package_icon_with(
            pkg,
            theme,
            &extract_icon_from_shell_aumid,
            get_package_application_ids,
        ) {
            resolved = Some(icon);
            break;
        }
    }

    if let Ok(mut guard) = package_icon_cache().lock() {
        if guard.len() >= MAX_CACHE_ENTRIES && !guard.contains_key(&cache_key) {
            guard.clear();
        }
        guard.insert(
            cache_key,
            PackageIconCacheEntry {
                full_name: primary_full_name,
                expires_at: if resolved.is_some() {
                    None
                } else {
                    Some(Instant::now() + NEGATIVE_PACKAGE_CACHE_TTL)
                },
                icon: resolved.clone(),
            },
        );
    }

    resolved
}

fn package_family_name_preserving_case_from_full_name(full_name: &str) -> Option<String> {
    let trimmed = full_name.trim();
    let parts: Vec<&str> = trimmed.split('_').collect();
    if parts.len() < 5 {
        return None;
    }
    let publisher_id = parts[parts.len() - 1];
    let name = parts[..parts.len() - 4].join("_");
    let candidate = format!("{name}_{publisher_id}");
    if is_valid_package_family_name(&candidate.to_ascii_lowercase()) {
        Some(candidate)
    } else {
        None
    }
}

fn package_full_name_sort_key(full_name: &str) -> (bool, (u64, u64, u64, u64), String) {
    let trimmed = full_name.trim();
    let parts: Vec<&str> = trimmed.split('_').collect();
    if parts.len() >= 5 {
        let is_main = parts[parts.len() - 2].is_empty();
        let mut ver_iter = parts[parts.len() - 4]
            .split('.')
            .map(|seg| seg.parse::<u64>().unwrap_or(0));
        let ver = (
            ver_iter.next().unwrap_or(0),
            ver_iter.next().unwrap_or(0),
            ver_iter.next().unwrap_or(0),
            ver_iter.next().unwrap_or(0),
        );
        return (is_main, ver, trimmed.to_ascii_lowercase());
    }
    (false, (0, 0, 0, 0), trimmed.to_ascii_lowercase())
}

unsafe fn read_wide_ptr_list(ptrs: &[*mut u16], buf: &[u16], count: usize) -> Vec<String> {
    let buf_start = buf.as_ptr() as usize;
    let buf_end = buf_start + buf.len() * size_of::<u16>();
    let mut out = Vec::new();
    for &ptr in ptrs.iter().take(count) {
        if ptr.is_null() {
            continue;
        }
        let addr = ptr as usize;
        if addr < buf_start || addr >= buf_end || addr % align_of::<u16>() != 0 {
            continue;
        }
        let max_u16 = (buf_end - addr) / size_of::<u16>();
        if max_u16 == 0 {
            continue;
        }
        let slice = std::slice::from_raw_parts(ptr, max_u16);
        let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        if len > 0 {
            let s = String::from_utf16_lossy(&slice[..len]);
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

fn find_package_full_names(pfn: &str) -> Vec<String> {
    let pfn_w: Vec<u16> = pfn.encode_utf16().chain(std::iter::once(0)).collect();
    let mut names = Vec::new();

    if let Some(find_pkgs) = find_packages_by_family_fn() {
        let mut count: u32 = 0;
        let mut buf_len: u32 = 0;
        let rc = unsafe {
            find_pkgs(
                pfn_w.as_ptr(),
                PACKAGE_FILTER_HEAD,
                &mut count,
                std::ptr::null_mut(),
                &mut buf_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc as u32 == ERROR_INSUFFICIENT_BUFFER && count > 0 && buf_len > 0 {
            let mut ptrs: Vec<*mut u16> = vec![std::ptr::null_mut(); count as usize];
            let mut buf: Vec<u16> = vec![0u16; buf_len as usize];
            let rc2 = unsafe {
                find_pkgs(
                    pfn_w.as_ptr(),
                    PACKAGE_FILTER_HEAD,
                    &mut count,
                    ptrs.as_mut_ptr(),
                    &mut buf_len,
                    buf.as_mut_ptr(),
                    std::ptr::null_mut(),
                )
            };
            if rc2 as u32 == ERROR_SUCCESS {
                names = unsafe { read_wide_ptr_list(&ptrs, &buf, count as usize) };
            }
        }
    }

    if names.is_empty() {
        if let Some(get_pkgs) = get_packages_by_family_fn() {
            let mut count: u32 = 0;
            let mut buf_len: u32 = 0;
            let rc = unsafe {
                get_pkgs(
                    pfn_w.as_ptr(),
                    &mut count,
                    std::ptr::null_mut(),
                    &mut buf_len,
                    std::ptr::null_mut(),
                )
            };
            if rc as u32 == ERROR_INSUFFICIENT_BUFFER && count > 0 && buf_len > 0 {
                let mut ptrs: Vec<*mut u16> = vec![std::ptr::null_mut(); count as usize];
                let mut buf: Vec<u16> = vec![0u16; buf_len as usize];
                let rc2 = unsafe {
                    get_pkgs(
                        pfn_w.as_ptr(),
                        &mut count,
                        ptrs.as_mut_ptr(),
                        &mut buf_len,
                        buf.as_mut_ptr(),
                    )
                };
                if rc2 as u32 == ERROR_SUCCESS {
                    names = unsafe { read_wide_ptr_list(&ptrs, &buf, count as usize) };
                }
            }
        }
    }

    let mut seen = HashSet::new();
    names.retain(|n| seen.insert(n.to_ascii_lowercase()));
    names.sort_by(|a, b| package_full_name_sort_key(b).cmp(&package_full_name_sort_key(a)));
    names
}

fn get_package_application_ids(full_name: &str) -> Vec<String> {
    let (Some(open_fn), Some(get_ids_fn)) = (
        open_package_info_by_full_name_fn(),
        get_package_application_ids_fn(),
    ) else {
        return Vec::new();
    };

    let full_w: Vec<u16> = full_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut pkg_ref: PackageInfoRef = std::ptr::null_mut();
    let rc = unsafe { open_fn(full_w.as_ptr(), 0, &mut pkg_ref) };
    if rc as u32 != ERROR_SUCCESS || pkg_ref.is_null() {
        return Vec::new();
    }
    let _guard = PackageInfoGuard(pkg_ref);

    let mut byte_len: u32 = 0;
    let mut count: u32 = 0;
    let rc1 = unsafe { get_ids_fn(pkg_ref, &mut byte_len, std::ptr::null_mut(), &mut count) };
    if rc1 as u32 != ERROR_INSUFFICIENT_BUFFER || byte_len == 0 || count == 0 {
        return Vec::new();
    }

    let words = (byte_len as usize).div_ceil(size_of::<usize>());
    let mut aligned_buf = vec![0usize; words];
    let mut actual_bytes = (aligned_buf.len() * size_of::<usize>()) as u32;
    let mut actual_count = count;
    let rc2 = unsafe {
        get_ids_fn(
            pkg_ref,
            &mut actual_bytes,
            aligned_buf.as_mut_ptr() as *mut u8,
            &mut actual_count,
        )
    };
    if rc2 as u32 != ERROR_SUCCESS || actual_count == 0 {
        return Vec::new();
    }

    let total_bytes = (actual_bytes as usize).min(aligned_buf.len() * size_of::<usize>());
    let ptr_table_bytes = (actual_count as usize).saturating_mul(size_of::<*const u16>());
    if total_bytes < ptr_table_bytes {
        return Vec::new();
    }

    let buf_start = aligned_buf.as_ptr() as usize;
    let strings_start = buf_start + ptr_table_bytes;
    let buf_end = buf_start + total_bytes;
    let ptrs = unsafe {
        std::slice::from_raw_parts(
            aligned_buf.as_ptr() as *const *const u16,
            actual_count as usize,
        )
    };

    let mut out = Vec::new();
    for &ptr in ptrs {
        if ptr.is_null() {
            continue;
        }
        let addr = ptr as usize;
        if addr < strings_start || addr >= buf_end || addr % align_of::<u16>() != 0 {
            continue;
        }
        let max_u16 = (buf_end - addr) / size_of::<u16>();
        if max_u16 == 0 {
            continue;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, max_u16) };
        let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        if len > 0 {
            let aumid = String::from_utf16_lossy(&slice[..len]).trim().to_string();
            if !aumid.is_empty() {
                out.push(aumid);
            }
        }
    }
    out
}

#[cfg(test)]
fn collect_prioritized_aumids(
    full_name: &str,
    manifest: Option<&ParsedAppxManifest>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    if let (Some(parsed), Some(pfn)) = (
        manifest,
        package_family_name_preserving_case_from_full_name(full_name),
    ) {
        for app in &parsed.apps {
            if let Some(app_id) = app.id.as_deref() {
                let aumid = format!("{pfn}!{app_id}");
                if seen.insert(aumid.to_ascii_lowercase()) {
                    out.push(aumid);
                }
            }
        }
    }

    for aumid in get_package_application_ids(full_name) {
        if seen.insert(aumid.to_ascii_lowercase()) {
            out.push(aumid);
        }
    }

    out
}

fn get_package_install_dir(full_name: &str) -> Option<PathBuf> {
    let get_path = get_package_path_by_full_name_fn()?;
    let full_w: Vec<u16> = full_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut path_len: u32 = 0;
    let rc = unsafe { get_path(full_w.as_ptr(), &mut path_len, std::ptr::null_mut()) };
    if rc as u32 != ERROR_INSUFFICIENT_BUFFER || path_len <= 1 {
        return None;
    }
    let mut path_buf = vec![0u16; path_len as usize];
    let rc2 = unsafe { get_path(full_w.as_ptr(), &mut path_len, path_buf.as_mut_ptr()) };
    if rc2 as u32 != ERROR_SUCCESS || path_len <= 1 {
        return None;
    }
    let s = String::from_utf16_lossy(&path_buf[..(path_len as usize - 1)])
        .trim_end_matches('\0')
        .to_string();
    let pb = PathBuf::from(s);
    if pb.is_dir() {
        Some(pb)
    } else {
        None
    }
}

fn run_with_sta_com<T: Send + 'static>(
    f: impl FnOnce() -> Option<T> + Send + 'static,
) -> Option<T> {
    let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    if hr == S_OK || hr == S_FALSE {
        let _guard = ComGuard;
        return f();
    }
    if hr == RPC_E_CHANGED_MODE {
        return std::thread::spawn(move || {
            let hr2 = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
            if hr2 != S_OK && hr2 != S_FALSE {
                return None;
            }
            let _guard = ComGuard;
            f()
        })
        .join()
        .ok()
        .flatten();
    }
    None
}

fn extract_icon_from_shell_aumid(aumid: &str) -> Option<(u32, u32, Vec<u8>)> {
    let trimmed = aumid.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsing_name = format!("shell:AppsFolder\\{trimmed}");
    run_with_sta_com(move || {
        let wide: Vec<u16> = parsing_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let factory: IShellItemImageFactory =
            unsafe {
                SHCreateItemFromParsingName::<PCWSTR, Option<&IBindCtx>, IShellItemImageFactory>(
                    PCWSTR(wide.as_ptr()),
                    None,
                )
            }
            .ok()?;
        let size = SIZE { cx: 64, cy: 64 };
        let hbm = unsafe { factory.GetImage(size, SIIGBF_ICONONLY) }
            .or_else(|_| unsafe { factory.GetImage(size, SIIGBF_RESIZETOFIT) })
            .ok()?;
        let _hbm_guard = GdiObjectGuard(hbm.0 as HGDIOBJ);
        extract_rgba_from_hbitmap(hbm.0 as HBITMAP, true)
    })
}

fn convert_bgra_to_rgba(bgra: &mut [u8], maybe_premultiplied: bool) -> bool {
    if bgra.is_empty() || bgra.len() % 4 != 0 {
        return false;
    }
    let has_alpha = bgra.chunks_exact(4).any(|px| px[3] != 0);
    if !has_alpha {
        if bgra.iter().all(|&b| b == 0) {
            return false;
        }
        for px in bgra.chunks_exact_mut(4) {
            px[3] = 255;
            px.swap(0, 2);
        }
        return true;
    }

    let is_premultiplied = maybe_premultiplied
        && bgra
            .chunks_exact(4)
            .all(|px| px[3] == 0 || (px[0] <= px[3] && px[1] <= px[3] && px[2] <= px[3]));

    for px in bgra.chunks_exact_mut(4) {
        let a = px[3];
        if a == 0 {
            px[0] = 0;
            px[1] = 0;
            px[2] = 0;
        } else if is_premultiplied && a < 255 {
            let a16 = a as u16;
            px[0] = (((px[0] as u16 * 255) + (a16 / 2)) / a16).min(255) as u8;
            px[1] = (((px[1] as u16 * 255) + (a16 / 2)) / a16).min(255) as u8;
            px[2] = (((px[2] as u16 * 255) + (a16 / 2)) / a16).min(255) as u8;
        }
        px.swap(0, 2);
    }

    !bgra.chunks_exact(4).all(|px| px[3] == 0)
}

fn extract_rgba_from_hbitmap(
    hbm: HBITMAP,
    maybe_premultiplied: bool,
) -> Option<(u32, u32, Vec<u8>)> {
    if hbm.is_null() {
        return None;
    }
    let mut bm: BITMAP = unsafe { zeroed() };
    let read = unsafe {
        GetObjectW(
            hbm as HGDIOBJ,
            size_of::<BITMAP>() as i32,
            &mut bm as *mut BITMAP as *mut c_void,
        )
    };
    if read == 0 {
        return None;
    }
    let width = bm.bmWidth;
    let height = bm.bmHeight.abs();
    if width <= 0 || height <= 0 || width > 512 || height > 512 {
        return None;
    }

    let dc = unsafe { CreateCompatibleDC(std::ptr::null_mut()) };
    if dc.is_null() {
        return None;
    }
    let _dc_guard = DcGuard(dc);

    let mut bgra = read_bitmap_bgra(dc, hbm, width, height)?;
    if !convert_bgra_to_rgba(&mut bgra, maybe_premultiplied) {
        return None;
    }
    Some((width as u32, height as u32, bgra))
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ManifestAppEntry {
    id: Option<String>,
    executable: Option<String>,
    square44_logo: Option<String>,
    square150_logo: Option<String>,
    hidden: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ParsedAppxManifest {
    apps: Vec<ManifestAppEntry>,
    properties_logos: Vec<String>,
}

fn attr_ci(el: &BytesStart<'_>, attr_name: &str) -> Option<String> {
    for attr in el.attributes().flatten() {
        if attr
            .key
            .local_name()
            .as_ref()
            .eq_ignore_ascii_case(attr_name)
        {
            if let Ok(val) = attr.normalized_value(XmlVersion::Implicit1_0) {
                return Some(val.into_owned());
            }
        }
    }
    None
}

fn ends_with_ascii_ci(haystack: &str, suffix_lower: &str) -> bool {
    let hb = haystack.as_bytes();
    let sb = suffix_lower.as_bytes();
    hb.len() >= sb.len() && hb[hb.len() - sb.len()..].eq_ignore_ascii_case(sb)
}

fn parse_appx_manifest_str(content: &str) -> ParsedAppxManifest {
    let mut reader = Reader::from_str(content);
    let mut apps = Vec::new();
    let mut properties_logos = Vec::new();
    let mut current_app: Option<ManifestAppEntry> = None;
    let mut in_properties = false;
    let mut in_properties_logo = false;
    let mut logo_buf = String::new();

    let handle_start_or_empty = |el: &BytesStart<'_>,
                                 is_empty: bool,
                                 apps: &mut Vec<ManifestAppEntry>,
                                 current_app: &mut Option<ManifestAppEntry>,
                                 in_properties: &mut bool,
                                 in_properties_logo: &mut bool,
                                 logo_buf: &mut String| {
        let qname = el.name();
        let local = qname.local_name();
        let local_str: &str = local.as_ref();

        if local_str.eq_ignore_ascii_case("properties") {
            *in_properties = !is_empty;
            *in_properties_logo = false;
            return;
        }
        if local_str.eq_ignore_ascii_case("application") {
            if let Some(prev) = current_app.take() {
                apps.push(prev);
            }
            let id = attr_ci(el, "id")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let executable = attr_ci(el, "executable")
                .map(|s| s.trim().to_string())
                .filter(|s| s.to_ascii_lowercase().ends_with(".exe"));
            let entry = ManifestAppEntry {
                id,
                executable,
                square44_logo: None,
                square150_logo: None,
                hidden: false,
            };
            if is_empty {
                apps.push(entry);
            } else {
                *current_app = Some(entry);
            }
            return;
        }
        if ends_with_ascii_ci(local_str, "visualelements") {
            if let Some(entry) = current_app.as_mut() {
                if entry.square44_logo.is_none() {
                    entry.square44_logo = attr_ci(el, "square44x44logo");
                }
                if entry.square150_logo.is_none() {
                    entry.square150_logo = attr_ci(el, "square150x150logo");
                }
                if attr_ci(el, "applistentry")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("none"))
                {
                    entry.hidden = true;
                }
            }
            return;
        }
        if *in_properties && local_str.eq_ignore_ascii_case("logo") && !is_empty {
            logo_buf.clear();
            *in_properties_logo = true;
        }
    };

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref el)) => {
                handle_start_or_empty(
                    el,
                    false,
                    &mut apps,
                    &mut current_app,
                    &mut in_properties,
                    &mut in_properties_logo,
                    &mut logo_buf,
                );
            }
            Ok(Event::Empty(ref el)) => {
                handle_start_or_empty(
                    el,
                    true,
                    &mut apps,
                    &mut current_app,
                    &mut in_properties,
                    &mut in_properties_logo,
                    &mut logo_buf,
                );
            }
            Ok(Event::Text(ref e)) if in_properties_logo => {
                logo_buf.push_str(&e.xml10_content());
            }
            Ok(Event::CData(ref e)) if in_properties_logo => {
                logo_buf.push_str(&e.xml10_content());
            }
            Ok(Event::GeneralRef(ref e)) if in_properties_logo => {
                if let Ok(Some(ch)) = e.resolve_char_ref() {
                    logo_buf.push(ch);
                } else {
                    let name = e.xml10_content();
                    if let Some(resolved) = resolve_xml_entity(name.as_ref()) {
                        logo_buf.push_str(resolved);
                    }
                }
            }
            Ok(Event::End(ref el)) => {
                let qname = el.name();
                let local = qname.local_name();
                let local_str: &str = local.as_ref();
                if local_str.eq_ignore_ascii_case("properties") {
                    in_properties = false;
                    in_properties_logo = false;
                } else if in_properties_logo && local_str.eq_ignore_ascii_case("logo") {
                    in_properties_logo = false;
                    let text = logo_buf.trim();
                    if !text.is_empty() {
                        properties_logos.push(text.to_string());
                    }
                    logo_buf.clear();
                } else if local_str.eq_ignore_ascii_case("application") {
                    if let Some(entry) = current_app.take() {
                        apps.push(entry);
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    if let Some(entry) = current_app.take() {
        apps.push(entry);
    }

    apps.sort_by_key(|a| a.hidden);
    ParsedAppxManifest {
        apps,
        properties_logos,
    }
}

fn parse_appx_manifest(install_dir: &Path) -> Option<ParsedAppxManifest> {
    let manifest_path = install_dir.join("AppxManifest.xml");
    let meta = std::fs::metadata(&manifest_path).ok()?;
    if !meta.is_file() || meta.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    let content = std::fs::read_to_string(&manifest_path).ok()?;
    Some(parse_appx_manifest_str(&content))
}

fn clean_manifest_rel_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains(':')
        || trimmed.chars().any(|c| c.is_control())
        || trimmed.to_ascii_lowercase().starts_with("ms-resource:")
    {
        return None;
    }
    let mut rel = trimmed.replace('/', "\\");
    while let Some(stripped) = rel.strip_prefix(".\\") {
        rel = stripped.to_string();
    }
    let rel = rel.trim_start_matches('\\');
    if rel.is_empty() {
        return None;
    }
    let rel_path = Path::new(rel);
    if !rel_path
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
    {
        return None;
    }
    Some(rel_path.to_path_buf())
}

fn is_path_inside_canon_dir(canon_path: &Path, canon_dir: &Path, canon_dir_prefix: &str) -> bool {
    canon_path == canon_dir || normalize_win_path(canon_path).starts_with(canon_dir_prefix)
}

fn resolve_safe_manifest_file(
    install_dir: &Path,
    canon_dir: &Path,
    canon_dir_prefix: &str,
    rel_raw: &str,
) -> Option<PathBuf> {
    let rel_path = clean_manifest_rel_path(rel_raw)?;
    let candidate = install_dir.join(rel_path);
    let meta = std::fs::symlink_metadata(&candidate).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let canon_cand = std::fs::canonicalize(&candidate).ok()?;
    if !is_path_inside_canon_dir(&canon_cand, canon_dir, canon_dir_prefix) {
        return None;
    }
    Some(candidate)
}

fn score_manifest_png_candidate(
    file_name_lower: &str,
    stem_lower: &str,
    theme: IconTheme,
) -> Option<(i32, bool)> {
    let without_ext = file_name_lower.strip_suffix(".png")?;
    let qualifiers = if without_ext == stem_lower {
        ""
    } else if let Some(rest) = without_ext.strip_prefix(&format!("{stem_lower}.")) {
        rest
    } else {
        return None;
    };

    let mut score = if qualifiers.is_empty() { 10 } else { 0 };
    let tokens: Vec<&str> = qualifiers
        .split(['.', '_'])
        .filter(|s| !s.is_empty())
        .collect();

    let is_high_contrast = tokens.iter().any(|t| {
        matches!(
            *t,
            "contrast-black" | "contrast-white" | "contrast-high"
        )
    });

    let mut is_explicit_theme_match = false;
    if is_high_contrast {
        score -= 1000;
    } else {
        let has_light_unplated = tokens.contains(&"altform-lightunplated");
        let has_dark_unplated = tokens.contains(&"altform-unplated");
        let has_theme_light = tokens.contains(&"theme-light");
        let has_theme_dark = tokens.contains(&"theme-dark");

        match theme {
            IconTheme::Light => {
                if has_theme_dark {
                    // Isolate explicit opposite-theme assets into a strictly lower priority tier
                    // so altform/size bonuses can break ties internally without beating neutral icons.
                    score -= 500;
                    if has_light_unplated {
                        score += 120;
                    } else if has_theme_light {
                        score += 105;
                    } else if has_dark_unplated {
                        score += 80;
                    }
                } else if has_light_unplated {
                    score += 120;
                    is_explicit_theme_match = true;
                } else if has_theme_light {
                    score += 105;
                    is_explicit_theme_match = true;
                } else if has_dark_unplated {
                    score += 80;
                }
            }
            IconTheme::Dark => {
                if has_theme_light {
                    score -= 500;
                    if has_dark_unplated {
                        score += 120;
                    } else if has_theme_dark {
                        score += 105;
                    } else if has_light_unplated {
                        score += 80;
                    }
                } else if has_dark_unplated {
                    score += 120;
                    is_explicit_theme_match = true;
                } else if has_theme_dark {
                    score += 105;
                    is_explicit_theme_match = true;
                } else if has_light_unplated {
                    score += 80;
                }
            }
        }
    }

    let mut size_score = 0;
    for token in &tokens {
        let s = if let Some(n_str) = token.strip_prefix("targetsize-") {
            match n_str.parse::<u32>().ok() {
                Some(48) => 55,
                Some(64) => 52,
                Some(72..=96) => 48,
                Some(97..=256) => 42,
                Some(32..=47) => 38,
                Some(24..=31) => 22,
                Some(1..=23) => 5,
                _ => 10,
            }
        } else if let Some(n_str) = token.strip_prefix("scale-") {
            match n_str.parse::<u32>().ok() {
                Some(200) => 40,
                Some(150) => 35,
                Some(400) => 32,
                Some(125) => 28,
                Some(100) => 20,
                Some(_) => 15,
                None => 0,
            }
        } else {
            0
        };
        if s > size_score {
            size_score = s;
        }
    }
    Some((score + size_score, is_explicit_theme_match))
}

fn find_best_manifest_logo_icon(
    install_dir: &Path,
    canon_dir: &Path,
    canon_dir_prefix: &str,
    rel_raw: &str,
    theme: IconTheme,
    require_explicit_theme_match: bool,
) -> Option<ResolvedAppIcon> {
    let rel_path = clean_manifest_rel_path(rel_raw)?;
    let file_name = rel_path.file_name()?.to_str()?;
    let stem_lower = Path::new(file_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(file_name)
        .to_ascii_lowercase();
    if stem_lower.is_empty() {
        return None;
    }

    let target_dir = match rel_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => install_dir.join(parent),
        _ => install_dir.to_path_buf(),
    };
    let dir_meta = std::fs::symlink_metadata(&target_dir).ok()?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return None;
    }
    let canon_target_dir = std::fs::canonicalize(&target_dir).ok()?;
    if !is_path_inside_canon_dir(&canon_target_dir, canon_dir, canon_dir_prefix) {
        return None;
    }

    let entries = std::fs::read_dir(&target_dir).ok()?;
    let mut candidates: Vec<(i32, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let Some((score, is_explicit)) =
            score_manifest_png_candidate(&name_lower, &stem_lower, theme)
        else {
            continue;
        };
        if require_explicit_theme_match && !is_explicit {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.len() > MAX_MANIFEST_PNG_BYTES as u64
        {
            continue;
        }
        let Ok(canon_cand) = std::fs::canonicalize(&path) else {
            continue;
        };
        if !is_path_inside_canon_dir(&canon_cand, canon_dir, canon_dir_prefix) {
            continue;
        }
        candidates.push((score, name_lower, path));
    }

    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for (_, _, path) in candidates {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if bytes.len() <= MAX_MANIFEST_PNG_BYTES && bytes.starts_with(PNG_MAGIC) {
            if let Some(icon) = adapt_png_bytes_for_theme(bytes, theme) {
                return Some(icon);
            }
        }
    }
    None
}

fn resolve_manifest_app_icon(
    install_dir: &Path,
    canon_dir: &Path,
    canon_dir_prefix: &str,
    pfn_case: Option<&str>,
    app: &ManifestAppEntry,
    theme: IconTheme,
    seen_aumids: &mut HashSet<String>,
    resolve_shell: &dyn Fn(&str) -> Option<(u32, u32, Vec<u8>)>,
) -> Option<ResolvedAppIcon> {
    let app_logos = [app.square44_logo.as_deref(), app.square150_logo.as_deref()];

    // A. Explicit theme-matched manifest PNG for this app entry
    for logo in app_logos.into_iter().flatten() {
        if let Some(icon) = find_best_manifest_logo_icon(
            install_dir,
            canon_dir,
            canon_dir_prefix,
            logo,
            theme,
            true,
        ) {
            return Some(icon);
        }
    }

    // B. Windows Shell AppsFolder AUMID for this app entry
    if let (Some(pfn), Some(app_id)) = (pfn_case, app.id.as_deref()) {
        let aumid = format!("{pfn}!{app_id}");
        if seen_aumids.insert(aumid.to_ascii_lowercase()) {
            if let Some((w, h, rgba)) = resolve_shell(&aumid) {
                if let Some(icon) = adapt_rgba_for_theme(w, h, rgba, theme) {
                    return Some(icon);
                }
            }
        }
    }

    // C. Entry .exe embedded icon for this app entry
    if let Some(raw_exe) = app.executable.as_deref() {
        if let Some(exe_path) =
            resolve_safe_manifest_file(install_dir, canon_dir, canon_dir_prefix, raw_exe)
        {
            if let Some((w, h, rgba)) = extract_icon_from_exe_rgba(&exe_path) {
                if let Some(icon) = adapt_rgba_for_theme(w, h, rgba, theme) {
                    return Some(icon);
                }
            }
        }
    }

    // D. General (non-theme-specific) manifest PNG for this app entry
    for logo in app_logos.into_iter().flatten() {
        if let Some(icon) = find_best_manifest_logo_icon(
            install_dir,
            canon_dir,
            canon_dir_prefix,
            logo,
            theme,
            false,
        ) {
            return Some(icon);
        }
    }

    None
}

fn resolve_package_icon_with(
    pkg: &ResolvedPackage,
    theme: IconTheme,
    resolve_shell: &dyn Fn(&str) -> Option<(u32, u32, Vec<u8>)>,
    extra_aumids: impl FnOnce(&str) -> Vec<String>,
) -> Option<ResolvedAppIcon> {
    let mut seen_aumids = HashSet::new();
    let pfn_case = package_family_name_preserving_case_from_full_name(&pkg.full_name);

    if let (Some(install_dir), Some(manifest)) =
        (pkg.install_dir.as_deref(), pkg.manifest.as_ref())
    {
        if let Ok(canon_dir) = std::fs::canonicalize(install_dir) {
            let canon_dir_prefix =
                format!("{}\\", normalize_win_path(&canon_dir).trim_end_matches('\\'));

            // 1. Visible applications: finish the full cascade per entry before moving on.
            for app in manifest.apps.iter().filter(|a| !a.hidden) {
                if let Some(icon) = resolve_manifest_app_icon(
                    install_dir,
                    &canon_dir,
                    &canon_dir_prefix,
                    pfn_case.as_deref(),
                    app,
                    theme,
                    &mut seen_aumids,
                    resolve_shell,
                ) {
                    return Some(icon);
                }
            }

            // 2. Package-level <Properties><Logo> (explicit theme first, then general).
            for require_explicit in [true, false] {
                for logo in &manifest.properties_logos {
                    if let Some(icon) = find_best_manifest_logo_icon(
                        install_dir,
                        &canon_dir,
                        &canon_dir_prefix,
                        logo,
                        theme,
                        require_explicit,
                    ) {
                        return Some(icon);
                    }
                }
            }

            // 3. Hidden helper applications: full cascade per entry.
            for app in manifest.apps.iter().filter(|a| a.hidden) {
                if let Some(icon) = resolve_manifest_app_icon(
                    install_dir,
                    &canon_dir,
                    &canon_dir_prefix,
                    pfn_case.as_deref(),
                    app,
                    theme,
                    &mut seen_aumids,
                    resolve_shell,
                ) {
                    return Some(icon);
                }
            }
        }
    }

    // 4. Remaining AUMIDs reported by the OS (not already attempted via manifest).
    for aumid in extra_aumids(&pkg.full_name) {
        if seen_aumids.insert(aumid.to_ascii_lowercase()) {
            if let Some((w, h, rgba)) = resolve_shell(&aumid) {
                if let Some(icon) = adapt_rgba_for_theme(w, h, rgba, theme) {
                    return Some(icon);
                }
            }
        }
    }

    None
}

#[cfg(test)]
fn extract_icon_from_install_dir(install_dir: &Path, theme: IconTheme) -> Option<ResolvedAppIcon> {
    let manifest = parse_appx_manifest(install_dir)?;
    let pkg = ResolvedPackage {
        full_name: String::new(),
        install_dir: Some(install_dir.to_path_buf()),
        manifest: Some(manifest),
    };
    resolve_package_icon_with(&pkg, theme, &|_| None, |_| Vec::new())
}

fn extract_icon_from_exe_rgba(path: &Path) -> Option<(u32, u32, Vec<u8>)> {
    let mut wide: Vec<u16> = path.as_os_str().to_string_lossy().encode_utf16().collect();
    wide.push(0);

    let mut hicon: HICON = std::ptr::null_mut();
    let mut icon_id: u32 = 0;

    // Intentionally use PrivateExtractIconsW (with ExtractIconExW fallback) instead of
    // SHGetFileInfoW so CLI binaries without embedded icon resources return None and
    // fall back to the UI SVG placeholder.
    let count = unsafe {
        PrivateExtractIconsW(wide.as_ptr(), 0, 64, 64, &mut hicon, &mut icon_id, 1, 0)
    };
    if count == 0 || count == u32::MAX || hicon.is_null() {
        hicon = std::ptr::null_mut();
        let fallback_count =
            unsafe { ExtractIconExW(wide.as_ptr(), 0, &mut hicon, std::ptr::null_mut(), 1) };
        if fallback_count == 0 || fallback_count == u32::MAX || hicon.is_null() {
            return None;
        }
    }

    let _icon_guard = IconGuard(hicon);

    let mut icon_info: ICONINFO = unsafe { zeroed() };
    if unsafe { GetIconInfo(hicon, &mut icon_info) } == 0 {
        return None;
    }
    let _color_guard = GdiObjectGuard(icon_info.hbmColor as HGDIOBJ);
    let _mask_guard = GdiObjectGuard(icon_info.hbmMask as HGDIOBJ);

    let (width, height) = if !icon_info.hbmColor.is_null() {
        let mut bm: BITMAP = unsafe { zeroed() };
        let read = unsafe {
            GetObjectW(
                icon_info.hbmColor as HGDIOBJ,
                size_of::<BITMAP>() as i32,
                &mut bm as *mut BITMAP as *mut c_void,
            )
        };
        if read == 0 {
            return None;
        }
        (bm.bmWidth, bm.bmHeight.abs())
    } else if !icon_info.hbmMask.is_null() {
        let mut bm: BITMAP = unsafe { zeroed() };
        let read = unsafe {
            GetObjectW(
                icon_info.hbmMask as HGDIOBJ,
                size_of::<BITMAP>() as i32,
                &mut bm as *mut BITMAP as *mut c_void,
            )
        };
        if read == 0 {
            return None;
        }
        (bm.bmWidth, bm.bmHeight.abs() / 2)
    } else {
        return None;
    };

    if width <= 0 || height <= 0 || width > 512 || height > 512 {
        return None;
    }

    let dc = unsafe { CreateCompatibleDC(std::ptr::null_mut()) };
    if dc.is_null() {
        return None;
    }
    let _dc_guard = DcGuard(dc);

    let rgba = if !icon_info.hbmColor.is_null() {
        let mut color_bgra = read_bitmap_bgra(dc, icon_info.hbmColor, width, height)?;
        let has_alpha = color_bgra.chunks_exact(4).any(|px| px[3] != 0);
        if !has_alpha {
            if !icon_info.hbmMask.is_null() {
                if let Some(mask_bgra) = read_bitmap_bgra(dc, icon_info.hbmMask, width, height) {
                    for (px, mask) in color_bgra.chunks_exact_mut(4).zip(mask_bgra.chunks_exact(4))
                    {
                        px[3] = if (mask[0] | mask[1] | mask[2]) != 0 {
                            0
                        } else {
                            255
                        };
                    }
                } else {
                    for px in color_bgra.chunks_exact_mut(4) {
                        px[3] = 255;
                    }
                }
            } else {
                for px in color_bgra.chunks_exact_mut(4) {
                    px[3] = 255;
                }
            }
        }
        for px in color_bgra.chunks_exact_mut(4) {
            px.swap(0, 2);
        }
        color_bgra
    } else {
        let mask_full = read_bitmap_bgra(dc, icon_info.hbmMask, width, height * 2)?;
        let plane_bytes = (width as usize) * (height as usize) * 4;
        if mask_full.len() < plane_bytes * 2 {
            return None;
        }
        let and_plane = &mask_full[..plane_bytes];
        let xor_plane = &mask_full[plane_bytes..plane_bytes * 2];
        let mut out = vec![0u8; plane_bytes];
        for (idx, dst) in out.chunks_exact_mut(4).enumerate() {
            let offset = idx * 4;
            let and_opaque =
                (and_plane[offset] | and_plane[offset + 1] | and_plane[offset + 2]) == 0;
            if and_opaque {
                dst[0] = xor_plane[offset + 2];
                dst[1] = xor_plane[offset + 1];
                dst[2] = xor_plane[offset];
                dst[3] = 255;
            }
        }
        out
    };

    if rgba.chunks_exact(4).all(|px| px[3] == 0) {
        return None;
    }

    Some((width as u32, height as u32, rgba))
}

fn read_bitmap_bgra(dc: HDC, hbm: HBITMAP, width: i32, height: i32) -> Option<Vec<u8>> {
    if hbm.is_null() || width <= 0 || height <= 0 {
        return None;
    }
    let byte_len = (width as usize)
        .checked_mul(height as usize)?
        .checked_mul(4)?;
    let mut buf = vec![0u8; byte_len];

    let mut bmi: BITMAPINFO = unsafe { zeroed() };
    bmi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
    bmi.bmiHeader.biWidth = width;
    bmi.bmiHeader.biHeight = -height; // top-down DIB
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    let lines = unsafe {
        GetDIBits(
            dc,
            hbm,
            0,
            height as u32,
            buf.as_mut_ptr() as *mut c_void,
            &mut bmi,
            DIB_RGB_COLORS,
        )
    };
    if lines != height {
        return None;
    }
    Some(buf)
}

fn encode_png_bytes_data_url(bytes: &[u8]) -> String {
    let encoded = STANDARD.encode(bytes);
    format!("data:image/png;base64,{encoded}")
}

fn encode_rgba_to_png_data_url(width: u32, height: u32, rgba: &[u8]) -> Option<String> {
    let mut png_bytes = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut png_bytes, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().ok()?;
        writer.write_image_data(rgba).ok()?;
    }
    Some(encode_png_bytes_data_url(&png_bytes))
}

fn decode_png_to_rgba(png_bytes: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    decoder.set_transformations(
        png::Transformations::EXPAND | png::Transformations::STRIP_16 | png::Transformations::ALPHA,
    );
    let mut reader = decoder.read_info().ok()?;
    let info = reader.info();
    if info.width == 0 || info.height == 0 || info.width > 1024 || info.height > 1024 {
        return None;
    }
    let buf_size = reader.output_buffer_size()?;
    let mut buf = vec![0u8; buf_size];
    let output_info = reader.next_frame(&mut buf).ok()?;
    let frame = &buf[..output_info.buffer_size()];
    let rgba = match output_info.color_type {
        png::ColorType::Rgba => frame.to_vec(),
        png::ColorType::GrayscaleAlpha => {
            let mut out = Vec::with_capacity((frame.len() / 2) * 4);
            for ga in frame.chunks_exact(2) {
                out.extend_from_slice(&[ga[0], ga[0], ga[0], ga[1]]);
            }
            out
        }
        _ => return None,
    };
    Some((output_info.width, output_info.height, rgba))
}

fn has_visible_rgba_pixels(rgba: &[u8]) -> bool {
    rgba.chunks_exact(4).any(|px| px[3] >= 8)
}

fn srgb_to_linear(channel: u8) -> f32 {
    let s = channel as f32 / 255.0;
    if s <= 0.04045 {
        s / 12.92
    } else {
        ((s + 0.055) / 1.055).powf(2.4)
    }
}

fn relative_luminance(r: u8, g: u8, b: u8) -> f32 {
    0.2126 * srgb_to_linear(r) + 0.7152 * srgb_to_linear(g) + 0.0722 * srgb_to_linear(b)
}

fn wcag_contrast_ratio(l1: f32, l2: f32) -> f32 {
    (l1.max(l2) + 0.05) / (l1.min(l2) + 0.05)
}

fn analyze_rgba_contrast(rgba: &[u8], theme: IconTheme) -> ContrastAdaptation {
    let bg_l = match theme {
        IconTheme::Light => 0.92_f32,
        IconTheme::Dark => 0.025_f32,
    };

    let mut alpha_weight_sum = 0.0_f32;
    let mut cr_weighted_sum = 0.0_f32;
    let mut strong_contrast_weight = 0.0_f32;
    let mut chroma_weighted_sum = 0.0_f32;
    let mut colorful_weight = 0.0_f32;
    let mut accent_weight = 0.0_f32;

    for px in rgba.chunks_exact(4) {
        let a = px[3];
        if a < 32 {
            continue;
        }
        let w = a as f32 / 255.0;
        let l = relative_luminance(px[0], px[1], px[2]);
        let cr = wcag_contrast_ratio(l, bg_l);
        let max_c = px[0].max(px[1]).max(px[2]);
        let min_c = px[0].min(px[1]).min(px[2]);
        let chroma = (max_c - min_c) as f32 / 255.0;

        alpha_weight_sum += w;
        cr_weighted_sum += cr * w;
        if cr >= 2.2 {
            strong_contrast_weight += w;
        }
        chroma_weighted_sum += chroma * w;
        if chroma > 0.15 {
            colorful_weight += w;
        }
        if chroma >= 0.25 {
            accent_weight += w;
        }
    }

    if alpha_weight_sum <= 0.0 {
        return ContrastAdaptation::Keep;
    }

    let mean_cr = cr_weighted_sum / alpha_weight_sum;
    let strong_frac = strong_contrast_weight / alpha_weight_sum;
    if mean_cr >= 1.85 || strong_frac >= 0.08 {
        return ContrastAdaptation::Keep;
    }

    let mean_chroma = chroma_weighted_sum / alpha_weight_sum;
    let colorful_frac = colorful_weight / alpha_weight_sum;
    let accent_frac = accent_weight / alpha_weight_sum;
    if mean_chroma <= 0.05 && colorful_frac <= 0.02 && accent_frac <= 0.005 {
        ContrastAdaptation::InvertMonochrome
    } else {
        ContrastAdaptation::AddBackplate(match theme {
            IconTheme::Light => IconBackplate::Dark,
            IconTheme::Dark => IconBackplate::Light,
        })
    }
}

fn invert_monochrome_rgba(rgba: &mut [u8]) {
    for px in rgba.chunks_exact_mut(4) {
        if px[3] > 0 {
            px[0] = 20 + (((255 - px[0]) as u16 * 222) / 255) as u8;
            px[1] = 20 + (((255 - px[1]) as u16 * 222) / 255) as u8;
            px[2] = 20 + (((255 - px[2]) as u16 * 222) / 255) as u8;
        }
    }
}

fn adapt_rgba_for_theme(
    width: u32,
    height: u32,
    mut rgba: Vec<u8>,
    theme: IconTheme,
) -> Option<ResolvedAppIcon> {
    if !has_visible_rgba_pixels(&rgba) {
        return None;
    }
    let adaptation = analyze_rgba_contrast(&rgba, theme);
    let backplate = match adaptation {
        ContrastAdaptation::Keep => IconBackplate::None,
        ContrastAdaptation::InvertMonochrome => {
            invert_monochrome_rgba(&mut rgba);
            IconBackplate::None
        }
        ContrastAdaptation::AddBackplate(bp) => bp,
    };
    let data_url = encode_rgba_to_png_data_url(width, height, &rgba)?;
    Some(ResolvedAppIcon {
        data_url,
        backplate,
    })
}

fn adapt_png_bytes_for_theme(png_bytes: Vec<u8>, theme: IconTheme) -> Option<ResolvedAppIcon> {
    let (width, height, mut rgba) = decode_png_to_rgba(&png_bytes)?;
    if !has_visible_rgba_pixels(&rgba) {
        return None;
    }

    match analyze_rgba_contrast(&rgba, theme) {
        ContrastAdaptation::Keep => Some(ResolvedAppIcon {
            data_url: encode_png_bytes_data_url(&png_bytes),
            backplate: IconBackplate::None,
        }),
        ContrastAdaptation::AddBackplate(bp) => Some(ResolvedAppIcon {
            data_url: encode_png_bytes_data_url(&png_bytes),
            backplate: bp,
        }),
        ContrastAdaptation::InvertMonochrome => {
            invert_monochrome_rgba(&mut rgba);
            let data_url = encode_rgba_to_png_data_url(width, height, &rgba)?;
            Some(ResolvedAppIcon {
                data_url,
                backplate: IconBackplate::None,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_and_non_exe_paths_return_none() {
        assert_eq!(get_exe_icon("", IconTheme::Dark), None);
        assert_eq!(
            get_exe_icon(r"C:\nonexistent_antlane_path\missing.exe", IconTheme::Dark),
            None
        );
        assert_eq!(
            get_exe_icon(r"C:\Windows\System32\drivers\etc\hosts", IconTheme::Dark),
            None
        );
        assert_eq!(get_exe_icon(r"\\127.0.0.1\share\app.exe", IconTheme::Dark), None);
        assert_eq!(get_exe_icon("//127.0.0.1/share/app.exe", IconTheme::Dark), None);
        assert_eq!(
            get_exe_icon(r"\\?\UNC\127.0.0.1\share\app.exe", IconTheme::Dark),
            None
        );
    }

    #[test]
    fn extracts_png_data_url_from_explorer_exe() {
        let explorer = Path::new(r"C:\Windows\explorer.exe");
        if !explorer.is_file() {
            return;
        }
        let icon = get_exe_icon(r"C:\Windows\explorer.exe", IconTheme::Dark)
            .expect("explorer.exe should expose an embedded icon");
        let b64 = icon
            .data_url
            .strip_prefix("data:image/png;base64,")
            .expect("icon should be a PNG data URL");
        let bytes = STANDARD.decode(b64).expect("valid base64");
        assert!(bytes.starts_with(PNG_MAGIC));
    }

    #[test]
    fn invalid_and_traversal_package_family_names_return_none() {
        assert_eq!(get_package_icon("", IconTheme::Dark), None);
        assert_eq!(get_package_icon("   ", IconTheme::Dark), None);
        assert_eq!(get_package_icon("notepad.exe", IconTheme::Dark), None);
        assert_eq!(
            get_package_icon(r"..\Claude_pzs8sxrjxfjjc", IconTheme::Dark),
            None
        );
        assert_eq!(get_package_icon("Claude_badpubid", IconTheme::Dark), None);
    }

    #[test]
    fn extracts_pfn_from_primary_and_secondary_windowsapps_paths() {
        assert_eq!(
            extract_pfn_from_any_windowsapps_path(
                r"C:\Program Files\WindowsApps\Claude_1.2.3.0_x64__pzs8sxrjxfjjc\app\Claude.exe"
            )
            .as_deref(),
            Some("claude_pzs8sxrjxfjjc")
        );
        assert_eq!(
            extract_pfn_from_any_windowsapps_path(
                r"D:\WindowsApps\openai.codex_1.0.0.0_x64__2p2nqsd0c76g0\Codex.exe"
            )
            .as_deref(),
            Some("openai.codex_2p2nqsd0c76g0")
        );
        assert_eq!(
            extract_pfn_from_any_windowsapps_path(
                r"D:\WpSystem\S-1-5-21-1000\WindowsApps\Claude_1.2.3.0_x64__pzs8sxrjxfjjc\app\Claude.exe"
            )
            .as_deref(),
            Some("claude_pzs8sxrjxfjjc")
        );
        assert_eq!(
            extract_pfn_from_any_windowsapps_path(
                r"WindowsApps\Claude_1.2.3.0_x64__pzs8sxrjxfjjc\app\Claude.exe"
            ),
            None
        );
        assert_eq!(
            extract_pfn_from_any_windowsapps_path(
                r"D:\WpSystem\WindowsApps\Claude_1.2.3.0_x64__pzs8sxrjxfjjc"
            ),
            None
        );
        assert_eq!(
            extract_pfn_from_any_windowsapps_path(r"C:\Program Files\App\app.exe"),
            None
        );
        assert_eq!(
            extract_pfn_from_any_windowsapps_path(
                r"\\127.0.0.1\WindowsApps\Claude_1.2.3.0_x64__pzs8sxrjxfjjc\app\Claude.exe"
            ),
            None
        );
    }

    #[test]
    fn package_full_name_sorting_prefers_main_and_numeric_version() {
        let mut names = vec![
            "App_1.9.0.0_x64__8wekyb3d8bbwe".to_string(),
            "App_1.10.0.0_x64_split.scale-150_8wekyb3d8bbwe".to_string(),
            "App_1.10.0.0_x64__8wekyb3d8bbwe".to_string(),
        ];
        names.sort_by(|a, b| package_full_name_sort_key(b).cmp(&package_full_name_sort_key(a)));
        assert_eq!(
            names,
            vec![
                "App_1.10.0.0_x64__8wekyb3d8bbwe",
                "App_1.9.0.0_x64__8wekyb3d8bbwe",
                "App_1.10.0.0_x64_split.scale-150_8wekyb3d8bbwe",
            ]
        );
    }

    #[test]
    fn convert_bgra_to_rgba_preserves_straight_alpha_and_unpremultiplies_premultiplied() {
        // Premultiplied pixel: BGRA(64, 64, 64, 128) + transparent pixel BGRA(10, 20, 30, 0)
        let mut premul = vec![64, 64, 64, 128, 10, 20, 30, 0];
        assert!(convert_bgra_to_rgba(&mut premul, true));
        assert_eq!(premul, vec![128, 128, 128, 128, 0, 0, 0, 0]);

        // Straight-alpha pixel (channel > alpha): BGRA(200, 100, 50, 128) must NOT be clamped
        let mut straight = vec![200, 100, 50, 128];
        assert!(convert_bgra_to_rgba(&mut straight, true));
        assert_eq!(straight, vec![50, 100, 200, 128]);
    }

    #[test]
    fn manifest_parser_skips_comments_and_prioritizes_visible_app_entries() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<Package>
  <Properties><Logo>Assets\StoreLogo.png</Logo></Properties>
  <Applications>
    <!-- <Application Id="CommentedOut" Executable="evil.exe"><uap:VisualElements Square44x44Logo="Assets\Bad.png" /></Application> -->
    <Application Id="Helper" Executable="helper.exe">
      <uap:VisualElements AppListEntry="none" Square44x44Logo="Assets\Helper.png" />
    </Application>
    <Application Id="MainApp" Executable="main.exe">
      <uap:VisualElements Square44x44Logo="Assets\Main.png" />
    </Application>
  </Applications>
</Package>"#;
        let parsed = parse_appx_manifest_str(xml);
        assert_eq!(parsed.properties_logos, vec![r"Assets\StoreLogo.png"]);
        assert_eq!(parsed.apps.len(), 2);
        assert_eq!(parsed.apps[0].id.as_deref(), Some("MainApp"));
        assert!(!parsed.apps[0].hidden);
        assert_eq!(parsed.apps[1].id.as_deref(), Some("Helper"));
        assert!(parsed.apps[1].hidden);

        let aumids = collect_prioritized_aumids(
            "OpenAI.Codex_26.1201.5006.0_x64__2p2nqsd0c76g0",
            Some(&parsed),
        );
        assert!(aumids.len() >= 2);
        assert_eq!(aumids[0], "OpenAI.Codex_2p2nqsd0c76g0!MainApp");
        assert_eq!(aumids[1], "OpenAI.Codex_2p2nqsd0c76g0!Helper");
    }

    #[test]
    fn manifest_png_scoring_adapts_to_light_and_dark_themes() {
        let (d_tiny, d_tiny_exp) =
            score_manifest_png_candidate("app.targetsize-16.png", "app", IconTheme::Dark).unwrap();
        let (d_exact, d_exact_exp) =
            score_manifest_png_candidate("app.png", "app", IconTheme::Dark).unwrap();
        let (d_scale200, _) =
            score_manifest_png_candidate("app.scale-200.png", "app", IconTheme::Dark).unwrap();
        let (d_light, d_light_exp) = score_manifest_png_candidate(
            "app.targetsize-48_altform-lightunplated.png",
            "app",
            IconTheme::Dark,
        )
        .unwrap();
        let (d_theme_dark, d_theme_dark_exp) = score_manifest_png_candidate(
            "app.targetsize-48_theme-dark.png",
            "app",
            IconTheme::Dark,
        )
        .unwrap();
        let (d_unplated, d_unplated_exp) = score_manifest_png_candidate(
            "app.targetsize-48_altform-unplated.png",
            "app",
            IconTheme::Dark,
        )
        .unwrap();
        let (d_contrast, d_contrast_exp) = score_manifest_png_candidate(
            "app.targetsize-48_contrast-high.png",
            "app",
            IconTheme::Dark,
        )
        .unwrap();
        let (d_mixed_unplated, d_mixed_unplated_exp) = score_manifest_png_candidate(
            "app.targetsize-48_altform-unplated_theme-light.png",
            "app",
            IconTheme::Dark,
        )
        .unwrap();
        let (d_mixed_light, d_mixed_light_exp) = score_manifest_png_candidate(
            "app.targetsize-48_altform-lightunplated_theme-light.png",
            "app",
            IconTheme::Dark,
        )
        .unwrap();

        assert!(!d_tiny_exp && !d_exact_exp && !d_light_exp && !d_contrast_exp);
        assert!(!d_mixed_unplated_exp && !d_mixed_light_exp);
        assert!(d_theme_dark_exp && d_unplated_exp);
        assert!(d_tiny < d_exact);
        assert!(d_exact < d_scale200);
        assert!(d_scale200 < d_light);
        assert!(d_light < d_theme_dark);
        assert!(d_theme_dark < d_unplated);
        assert!(d_contrast < d_mixed_light);
        assert!(d_mixed_light < d_mixed_unplated);
        assert!(d_mixed_unplated < d_exact);
        assert!(d_contrast < d_tiny);

        let (l_exact, _) =
            score_manifest_png_candidate("app.png", "app", IconTheme::Light).unwrap();
        let (l_unplated, l_unplated_exp) = score_manifest_png_candidate(
            "app.targetsize-48_altform-unplated.png",
            "app",
            IconTheme::Light,
        )
        .unwrap();
        let (l_theme_dark, l_theme_dark_exp) = score_manifest_png_candidate(
            "app.targetsize-48_theme-dark.png",
            "app",
            IconTheme::Light,
        )
        .unwrap();
        let (l_theme_light, l_theme_light_exp) = score_manifest_png_candidate(
            "app.targetsize-48_theme-light.png",
            "app",
            IconTheme::Light,
        )
        .unwrap();
        let (l_light_unplated, l_light_unplated_exp) = score_manifest_png_candidate(
            "app.targetsize-48_altform-lightunplated.png",
            "app",
            IconTheme::Light,
        )
        .unwrap();
        let (l_mixed_unplated, l_mixed_unplated_exp) = score_manifest_png_candidate(
            "app.targetsize-48_altform-unplated_theme-dark.png",
            "app",
            IconTheme::Light,
        )
        .unwrap();
        let (l_conflict, l_conflict_exp) = score_manifest_png_candidate(
            "app.targetsize-48_altform-lightunplated_theme-dark.png",
            "app",
            IconTheme::Light,
        )
        .unwrap();
        let (l_contrast, _) = score_manifest_png_candidate(
            "app.targetsize-48_contrast-high.png",
            "app",
            IconTheme::Light,
        )
        .unwrap();

        assert!(!l_unplated_exp && !l_theme_dark_exp && !l_mixed_unplated_exp && !l_conflict_exp);
        assert!(l_theme_light_exp && l_light_unplated_exp);
        assert!(l_contrast < l_theme_dark);
        assert!(l_theme_dark < l_mixed_unplated);
        assert!(l_mixed_unplated < l_conflict);
        assert!(l_conflict < l_exact);
        assert!(l_theme_dark < l_exact);
        assert!(l_theme_dark < l_unplated);
        assert!(l_unplated < l_theme_light);
        assert!(l_theme_light < l_light_unplated);
    }

    fn make_rgba_png_bytes(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().unwrap();
        writer.write_image_data(rgba).unwrap();
        drop(writer);
        out
    }

    fn make_minimal_png_bytes(marker: u8) -> Vec<u8> {
        // Use a high-contrast marker (keep green=20, blue=30) so contrast adaptation preserves exact bytes.
        make_rgba_png_bytes(1, 1, &[marker, 20, 30, 255])
    }

    #[test]
    fn themed_manifest_selection_picks_matching_variant_for_light_and_dark() {
        let root = std::env::temp_dir().join(format!(
            "antlane_msix_themed_icon_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let assets_dir = root.join("Assets");
        std::fs::create_dir_all(&assets_dir).unwrap();

        // Blue-ish/distinct solid bytes for dark vs light variants (high contrast on respective theme).
        let dark_variant = make_rgba_png_bytes(1, 1, &[240, 240, 240, 255]);
        let light_variant = make_rgba_png_bytes(1, 1, &[20, 20, 20, 255]);
        std::fs::write(
            assets_dir.join("AppList.targetsize-48_altform-unplated.png"),
            &dark_variant,
        )
        .unwrap();
        std::fs::write(
            assets_dir.join("AppList.targetsize-48_altform-lightunplated.png"),
            &light_variant,
        )
        .unwrap();

        let manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<Package>
  <Applications>
    <Application Id="App" Executable="missing.exe">
      <uap:VisualElements Square44x44Logo="Assets\AppList.png" />
    </Application>
  </Applications>
</Package>"#;
        std::fs::write(root.join("AppxManifest.xml"), manifest).unwrap();

        let dark_icon = extract_icon_from_install_dir(&root, IconTheme::Dark)
            .expect("dark theme should select altform-unplated variant");
        let dark_decoded = STANDARD
            .decode(dark_icon.data_url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        assert_eq!(dark_decoded, dark_variant);
        assert_eq!(dark_icon.backplate, IconBackplate::None);

        let light_icon = extract_icon_from_install_dir(&root, IconTheme::Light)
            .expect("light theme should select altform-lightunplated variant");
        let light_decoded = STANDARD
            .decode(light_icon.data_url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        assert_eq!(light_decoded, light_variant);
        assert_eq!(light_icon.backplate, IconBackplate::None);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn contrast_adaptation_inverts_low_contrast_monochrome_icons() {
        // Pure white icon on transparent background
        let white_rgba = vec![255, 255, 255, 255, 255, 255, 255, 0];
        let adapted_light = adapt_rgba_for_theme(2, 1, white_rgba.clone(), IconTheme::Light)
            .expect("white icon should adapt for light theme");
        assert_eq!(adapted_light.backplate, IconBackplate::None);
        let decoded_light = STANDARD
            .decode(adapted_light.data_url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        let (_, _, px_light) = decode_png_to_rgba(&decoded_light).unwrap();
        assert_eq!(&px_light[0..4], &[20, 20, 20, 255]);
        assert_eq!(&px_light[4..8], &[255, 255, 255, 0]);

        let adapted_dark = adapt_rgba_for_theme(2, 1, white_rgba.clone(), IconTheme::Dark)
            .expect("white icon should stay unchanged on dark theme");
        assert_eq!(adapted_dark.backplate, IconBackplate::None);
        let decoded_dark = STANDARD
            .decode(adapted_dark.data_url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        let (_, _, px_dark) = decode_png_to_rgba(&decoded_dark).unwrap();
        assert_eq!(&px_dark[0..4], &[255, 255, 255, 255]);

        // Pure black icon on transparent background
        let black_rgba = vec![0, 0, 0, 255, 0, 0, 0, 0];
        let black_on_dark = adapt_rgba_for_theme(2, 1, black_rgba.clone(), IconTheme::Dark)
            .expect("black icon should adapt for dark theme");
        assert_eq!(black_on_dark.backplate, IconBackplate::None);
        let decoded_bod = STANDARD
            .decode(black_on_dark.data_url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        let (_, _, px_bod) = decode_png_to_rgba(&decoded_bod).unwrap();
        assert_eq!(&px_bod[0..4], &[242, 242, 242, 255]);

        let black_on_light = adapt_rgba_for_theme(2, 1, black_rgba, IconTheme::Light)
            .expect("black icon should stay unchanged on light theme");
        assert_eq!(black_on_light.backplate, IconBackplate::None);
        let decoded_bol = STANDARD
            .decode(black_on_light.data_url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        let (_, _, px_bol) = decode_png_to_rgba(&decoded_bol).unwrap();
        assert_eq!(&px_bol[0..4], &[0, 0, 0, 255]);
    }

    #[test]
    fn contrast_adaptation_adds_backplate_for_low_contrast_colorful_icons() {
        // Pale yellow icon on light theme -> Dark backplate, pixels preserved
        let pale_yellow_png = make_rgba_png_bytes(1, 1, &[255, 248, 170, 255]);
        let res_light = adapt_png_bytes_for_theme(pale_yellow_png.clone(), IconTheme::Light)
            .expect("pale yellow icon should adapt");
        assert_eq!(res_light.backplate, IconBackplate::Dark);
        let decoded_light = STANDARD
            .decode(res_light.data_url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        assert_eq!(decoded_light, pale_yellow_png);

        // Dark navy icon on dark theme -> Light backplate, pixels preserved
        let dark_navy_png = make_rgba_png_bytes(1, 1, &[12, 24, 58, 255]);
        let res_dark = adapt_png_bytes_for_theme(dark_navy_png.clone(), IconTheme::Dark)
            .expect("dark navy icon should adapt");
        assert_eq!(res_dark.backplate, IconBackplate::Light);
        let decoded_dark = STANDARD
            .decode(res_dark.data_url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        assert_eq!(decoded_dark, dark_navy_png);
    }

    #[test]
    fn contrast_adaptation_preserves_plated_and_high_contrast_icons() {
        // Notion-style white tile (80% pixels) + black glyph (20% pixels) on light theme
        let mut notion_like = Vec::with_capacity(10 * 4);
        for _ in 0..8 {
            notion_like.extend_from_slice(&[255, 255, 255, 255]);
        }
        for _ in 0..2 {
            notion_like.extend_from_slice(&[20, 20, 20, 255]);
        }
        let notion_png = make_rgba_png_bytes(10, 1, &notion_like);
        let res_notion = adapt_png_bytes_for_theme(notion_png.clone(), IconTheme::Light).unwrap();
        assert_eq!(res_notion.backplate, IconBackplate::None);
        assert_eq!(
            STANDARD
                .decode(res_notion.data_url.strip_prefix("data:image/png;base64,").unwrap())
                .unwrap(),
            notion_png
        );

        // Dark tile (80%) + white glyph (20%) on dark theme
        let mut dark_plate = Vec::with_capacity(10 * 4);
        for _ in 0..8 {
            dark_plate.extend_from_slice(&[20, 20, 20, 255]);
        }
        for _ in 0..2 {
            dark_plate.extend_from_slice(&[245, 245, 245, 255]);
        }
        let dark_plate_png = make_rgba_png_bytes(10, 1, &dark_plate);
        let res_dark_plate =
            adapt_png_bytes_for_theme(dark_plate_png.clone(), IconTheme::Dark).unwrap();
        assert_eq!(res_dark_plate.backplate, IconBackplate::None);
        assert_eq!(
            STANDARD
                .decode(res_dark_plate.data_url.strip_prefix("data:image/png;base64,").unwrap())
                .unwrap(),
            dark_plate_png
        );

        // Normal colorful green icon on both themes
        let green_png = make_rgba_png_bytes(1, 1, &[56, 183, 120, 255]);
        let g_light = adapt_png_bytes_for_theme(green_png.clone(), IconTheme::Light).unwrap();
        let g_dark = adapt_png_bytes_for_theme(green_png.clone(), IconTheme::Dark).unwrap();
        assert_eq!(g_light.backplate, IconBackplate::None);
        assert_eq!(g_dark.backplate, IconBackplate::None);
        assert_eq!(
            STANDARD
                .decode(g_light.data_url.strip_prefix("data:image/png;base64,").unwrap())
                .unwrap(),
            green_png
        );
        assert_eq!(
            STANDARD
                .decode(g_dark.data_url.strip_prefix("data:image/png;base64,").unwrap())
                .unwrap(),
            green_png
        );
    }

    #[test]
    fn exe_cache_is_partitioned_by_theme() {
        let root = std::env::temp_dir().join(format!(
            "antlane_exe_cache_theme_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let exe_path = root.join("app.exe");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&exe_path, b"not-a-real-pe").unwrap();
        let exe_str = exe_path.to_string_lossy().to_string();

        let dark_icon = get_exe_icon_with(
            &exe_str,
            IconTheme::Dark,
            |_, theme| {
                assert_eq!(theme, IconTheme::Dark);
                Some(ResolvedAppIcon {
                    data_url: "data:image/png;base64,dark".to_string(),
                    backplate: IconBackplate::None,
                })
            },
            |_, _| None,
        );
        let light_icon = get_exe_icon_with(
            &exe_str,
            IconTheme::Light,
            |_, theme| {
                assert_eq!(theme, IconTheme::Light);
                Some(ResolvedAppIcon {
                    data_url: "data:image/png;base64,light".to_string(),
                    backplate: IconBackplate::Dark,
                })
            },
            |_, _| None,
        );
        assert_eq!(
            dark_icon.unwrap().data_url,
            "data:image/png;base64,dark"
        );
        assert_eq!(
            light_icon.clone().unwrap().data_url,
            "data:image/png;base64,light"
        );
        assert_eq!(light_icon.unwrap().backplate, IconBackplate::Dark);

        // Second dark call must hit Dark cache entry, not Light
        let cached_dark = get_exe_icon_with(
            &exe_str,
            IconTheme::Dark,
            |_, _| panic!("dark cache entry should be reused"),
            |_, _| None,
        );
        assert_eq!(
            cached_dark.unwrap().data_url,
            "data:image/png;base64,dark"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn manifest_fallback_prefers_unplated_targetsize_and_enforces_safety_limits() {
        let root = std::env::temp_dir().join(format!(
            "antlane_msix_icon_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let pkg_dir = root.join("pkg");
        let assets_dir = pkg_dir.join("Assets");
        std::fs::create_dir_all(&assets_dir).unwrap();

        let outside_png = root.join("outside.png");
        std::fs::write(&outside_png, make_minimal_png_bytes(1)).unwrap();

        let scale_100 = make_minimal_png_bytes(10);
        let contrast_high = make_minimal_png_bytes(20);
        let unplated_48 = make_minimal_png_bytes(48);
        std::fs::write(assets_dir.join("AppList.scale-100.png"), &scale_100).unwrap();
        std::fs::write(
            assets_dir.join("AppList.targetsize-48_contrast-high.png"),
            &contrast_high,
        )
        .unwrap();
        std::fs::write(
            assets_dir.join("AppList.targetsize-48_altform-unplated.png"),
            &unplated_48,
        )
        .unwrap();

        let manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<Package>
  <Applications>
    <Application Id="App" Executable="missing.exe">
      <uap:VisualElements Square44x44Logo="Assets\AppList.png" />
    </Application>
  </Applications>
</Package>"#;
        std::fs::write(pkg_dir.join("AppxManifest.xml"), manifest).unwrap();

        let icon = extract_icon_from_install_dir(&pkg_dir, IconTheme::Dark)
            .expect("manifest logo should resolve to best PNG variant");
        let decoded = STANDARD
            .decode(icon.data_url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        assert_eq!(decoded, unplated_48);

        // Traversal outside package directory must be rejected
        let traversal_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<Package>
  <Applications>
    <Application Id="App" Executable="missing.exe">
      <uap:VisualElements Square44x44Logo="..\outside.png" />
    </Application>
  </Applications>
</Package>"#;
        std::fs::write(pkg_dir.join("AppxManifest.xml"), traversal_manifest).unwrap();
        assert_eq!(extract_icon_from_install_dir(&pkg_dir, IconTheme::Dark), None);

        // Oversized PNG (> 256 KB) must be rejected
        let _ = std::fs::remove_dir_all(&assets_dir);
        std::fs::create_dir_all(&assets_dir).unwrap();
        let mut oversized = Vec::with_capacity(MAX_MANIFEST_PNG_BYTES + 16);
        oversized.extend_from_slice(PNG_MAGIC);
        oversized.resize(MAX_MANIFEST_PNG_BYTES + 16, 0xAA);
        std::fs::write(assets_dir.join("AppList.png"), &oversized).unwrap();
        std::fs::write(pkg_dir.join("AppxManifest.xml"), manifest).unwrap();
        assert_eq!(extract_icon_from_install_dir(&pkg_dir, IconTheme::Dark), None);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn exe_cache_does_not_pin_transient_package_fallback_failure() {
        let root = std::env::temp_dir().join(format!(
            "antlane_exe_cache_fallback_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let exe_path = root
            .join("WindowsApps")
            .join("TestCacheApp_1.0.0.0_x64__8wekyb3d8bbwe")
            .join("app.exe");
        std::fs::create_dir_all(exe_path.parent().unwrap()).unwrap();
        std::fs::write(&exe_path, b"not-a-real-pe").unwrap();
        let exe_str = exe_path.to_string_lossy().to_string();

        let first = get_exe_icon_with(
            &exe_str,
            IconTheme::Dark,
            |_, _| None,
            |pfn, _| {
                assert_eq!(pfn, "testcacheapp_8wekyb3d8bbwe");
                None
            },
        );
        assert_eq!(first, None);

        let mut exe_calls = 0usize;
        let second = get_exe_icon_with(
            &exe_str,
            IconTheme::Dark,
            |_, _| {
                exe_calls += 1;
                None
            },
            |pfn, _| {
                assert_eq!(pfn, "testcacheapp_8wekyb3d8bbwe");
                Some(ResolvedAppIcon {
                    data_url: "data:image/png;base64,ok".to_string(),
                    backplate: IconBackplate::None,
                })
            },
        );
        assert_eq!(exe_calls, 0, "embedded None should be served from exe cache");
        assert_eq!(
            second.map(|icon| icon.data_url).as_deref(),
            Some("data:image/png;base64,ok")
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn manifest_fallback_decodes_xml_entities_in_attrs_and_logo_text() {
        let root = std::env::temp_dir().join(format!(
            "antlane_msix_xml_entities_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let assets_dir = root.join("Assets");
        std::fs::create_dir_all(&assets_dir).unwrap();

        let attr_png = make_minimal_png_bytes(88);
        std::fs::write(assets_dir.join("A&B.png"), &attr_png).unwrap();

        let attr_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<Package>
  <Applications>
    <Application Id="Main" Executable="missing.exe">
      <uap:VisualElements Description="a > b" Square44x44Logo="Assets\A&amp;B.png" />
    </Application>
  </Applications>
</Package>"#;
        std::fs::write(root.join("AppxManifest.xml"), attr_manifest).unwrap();
        let url_attr = extract_icon_from_install_dir(&root, IconTheme::Dark)
            .expect("XML entity in VisualElements logo attribute should decode");
        let decoded_attr = STANDARD
            .decode(url_attr.data_url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        assert_eq!(decoded_attr, attr_png);

        let store_png = make_minimal_png_bytes(99);
        std::fs::write(assets_dir.join("Store&Logo.png"), &store_png).unwrap();
        let props_manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<Package>
  <Properties>
    <Logo>Assets\Store&#38;Logo.png</Logo>
  </Properties>
  <Applications>
    <Application Id="Main" Executable="missing.exe">
      <uap:VisualElements Square44x44Logo="Assets\Missing.png" />
    </Application>
  </Applications>
</Package>"#;
        std::fs::write(root.join("AppxManifest.xml"), props_manifest).unwrap();
        let url_props = extract_icon_from_install_dir(&root, IconTheme::Dark)
            .expect("XML numeric entity in Properties/Logo text should decode");
        let decoded_props = STANDARD
            .decode(url_props.data_url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        assert_eq!(decoded_props, store_png);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn manifest_fallback_prefers_visible_logo_over_hidden_helper_exe() {
        let helper_src = [
            Path::new(r"C:\Windows\System32\cmd.exe"),
            Path::new(r"C:\Windows\System32\notepad.exe"),
        ]
        .into_iter()
        .find(|p| p.is_file() && extract_icon_from_exe_rgba(p).is_some());
        let Some(helper_src) = helper_src else {
            return;
        };

        let root = std::env::temp_dir().join(format!(
            "antlane_msix_visible_priority_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let assets_dir = root.join("Assets");
        std::fs::create_dir_all(&assets_dir).unwrap();

        std::fs::copy(helper_src, root.join("helper.exe")).unwrap();
        let main_png = make_minimal_png_bytes(77);
        std::fs::write(assets_dir.join("Main.png"), &main_png).unwrap();

        let manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<Package>
  <Applications>
    <Application Id="Helper" Executable="helper.exe">
      <uap:VisualElements AppListEntry="none" Square44x44Logo="Assets\Helper.png" />
    </Application>
    <Application Id="Main" Executable="missing.exe">
      <uap:VisualElements Square44x44Logo="Assets\Main.png" />
    </Application>
  </Applications>
</Package>"#;
        std::fs::write(root.join("AppxManifest.xml"), manifest).unwrap();

        let icon = extract_icon_from_install_dir(&root, IconTheme::Dark)
            .expect("visible app manifest logo should be selected over hidden helper exe");
        let decoded = STANDARD
            .decode(icon.data_url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        assert_eq!(decoded, main_png);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn manifest_logo_skips_corrupt_and_fully_transparent_png_candidates() {
        let root = std::env::temp_dir().join(format!(
            "antlane_msix_corrupt_transparent_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let assets_dir = root.join("Assets");
        std::fs::create_dir_all(&assets_dir).unwrap();

        let mut corrupt = PNG_MAGIC.to_vec();
        corrupt.extend_from_slice(b"not-a-valid-png-chunk-payload");
        let transparent_png = make_rgba_png_bytes(2, 2, &[0u8; 16]);
        let valid_96 = make_rgba_png_bytes(1, 1, &[240, 240, 240, 255]);

        std::fs::write(
            assets_dir.join("AppList.targetsize-48_altform-unplated.png"),
            &corrupt,
        )
        .unwrap();
        std::fs::write(
            assets_dir.join("AppList.targetsize-64_altform-unplated.png"),
            &transparent_png,
        )
        .unwrap();
        let valid_path = assets_dir.join("AppList.targetsize-96_altform-unplated.png");
        std::fs::write(&valid_path, &valid_96).unwrap();

        let manifest = r#"<?xml version="1.0" encoding="utf-8"?>
<Package>
  <Applications>
    <Application Id="App" Executable="missing.exe">
      <uap:VisualElements Square44x44Logo="Assets\AppList.png" />
    </Application>
  </Applications>
</Package>"#;
        std::fs::write(root.join("AppxManifest.xml"), manifest).unwrap();

        let icon = extract_icon_from_install_dir(&root, IconTheme::Dark)
            .expect("should skip corrupt 48px and transparent 64px to select 96px PNG");
        let decoded = STANDARD
            .decode(icon.data_url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        assert_eq!(decoded, valid_96);

        std::fs::remove_file(&valid_path).unwrap();
        assert_eq!(
            extract_icon_from_install_dir(&root, IconTheme::Dark),
            None,
            "corrupt and fully transparent PNG candidates must not resolve"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn multi_entry_manifest_preserves_primary_app_identity_across_themes() {
        let exe_src = [
            Path::new(r"C:\Windows\System32\cmd.exe"),
            Path::new(r"C:\Windows\System32\notepad.exe"),
        ]
        .into_iter()
        .find(|p| p.is_file() && extract_icon_from_exe_rgba(p).is_some())
        .expect("Windows should expose cmd.exe or notepad.exe with an embedded icon");

        let root = std::env::temp_dir().join(format!(
            "antlane_msix_multi_entry_identity_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let assets_dir = root.join("Assets");
        std::fs::create_dir_all(&assets_dir).unwrap();

        std::fs::copy(exe_src, root.join("app_b.exe")).unwrap();
        let app_a_png = make_rgba_png_bytes(1, 1, &[56, 183, 120, 255]);
        let app_a_dark_png = make_rgba_png_bytes(1, 1, &[240, 240, 240, 255]);
        let app_b_dark_png = make_rgba_png_bytes(1, 1, &[120, 180, 240, 255]);
        std::fs::write(assets_dir.join("AppA.png"), &app_a_png).unwrap();
        std::fs::write(
            assets_dir.join("AppA.targetsize-48_theme-dark.png"),
            &app_a_dark_png,
        )
        .unwrap();
        std::fs::write(
            assets_dir.join("AppB.targetsize-48_altform-unplated.png"),
            &app_b_dark_png,
        )
        .unwrap();

        let manifest_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<Package>
  <Applications>
    <Application Id="AppA" Executable="missing-a.exe">
      <uap:VisualElements Square44x44Logo="Assets\AppA.png" />
    </Application>
    <Application Id="AppB" Executable="app_b.exe">
      <uap:VisualElements Square44x44Logo="Assets\AppB.png" />
    </Application>
  </Applications>
</Package>"#;
        std::fs::write(root.join("AppxManifest.xml"), manifest_xml).unwrap();

        let light_icon = extract_icon_from_install_dir(&root, IconTheme::Light).unwrap();
        let dark_icon = extract_icon_from_install_dir(&root, IconTheme::Dark).unwrap();
        let light_bytes = STANDARD
            .decode(light_icon.data_url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        let dark_bytes = STANDARD
            .decode(dark_icon.data_url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        assert_eq!(
            dark_bytes, app_a_dark_png,
            "dark theme should pick primary AppA dark PNG"
        );
        assert_eq!(
            light_bytes, app_a_png,
            "light theme must fall back to primary AppA normal PNG, not secondary AppB exe icon"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn multi_entry_package_shell_and_themed_lookup_stay_on_primary_app() {
        let root = std::env::temp_dir().join(format!(
            "antlane_msix_multi_entry_shell_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let assets_dir = root.join("Assets");
        std::fs::create_dir_all(&assets_dir).unwrap();

        let app_a_png = make_rgba_png_bytes(1, 1, &[56, 183, 120, 255]);
        let app_b_dark_png = make_rgba_png_bytes(1, 1, &[240, 240, 240, 255]);
        std::fs::write(assets_dir.join("AppA.png"), &app_a_png).unwrap();
        std::fs::write(
            assets_dir.join("AppB.targetsize-48_altform-unplated.png"),
            &app_b_dark_png,
        )
        .unwrap();

        let manifest_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<Package>
  <Applications>
    <Application Id="AppA" Executable="missing-a.exe">
      <uap:VisualElements Square44x44Logo="Assets\AppA.png" />
    </Application>
    <Application Id="AppB" Executable="missing-b.exe">
      <uap:VisualElements Square44x44Logo="Assets\AppB.png" />
    </Application>
  </Applications>
</Package>"#;
        let parsed = parse_appx_manifest_str(manifest_xml);
        let pkg = ResolvedPackage {
            full_name: "TestPkg_1.0.0.0_x64__8wekyb3d8bbwe".to_string(),
            install_dir: Some(root.clone()),
            manifest: Some(parsed),
        };

        let app_a_shell_px = [10u8, 120, 220, 255];
        let app_b_shell_px = [220u8, 40, 40, 255];
        let resolve_shell = |aumid: &str| -> Option<(u32, u32, Vec<u8>)> {
            if aumid.eq_ignore_ascii_case("TestPkg_8wekyb3d8bbwe!AppA") {
                Some((1, 1, app_a_shell_px.to_vec()))
            } else if aumid.eq_ignore_ascii_case("TestPkg_8wekyb3d8bbwe!AppB") {
                Some((1, 1, app_b_shell_px.to_vec()))
            } else {
                None
            }
        };

        for theme in [IconTheme::Dark, IconTheme::Light] {
            let icon = resolve_package_icon_with(&pkg, theme, &resolve_shell, |_| Vec::new())
                .expect("primary AppA Shell icon should resolve");
            let png_bytes = STANDARD
                .decode(icon.data_url.strip_prefix("data:image/png;base64,").unwrap())
                .unwrap();
            let (_, _, rgba) = decode_png_to_rgba(&png_bytes).unwrap();
            assert_eq!(
                rgba, app_a_shell_px,
                "theme {theme:?} must resolve primary AppA Shell icon instead of AppB"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn contrast_adaptation_preserves_brand_accent_color_with_backplate() {
        // 95% white + 5% pure red (#FF0000) on light theme -> Dark backplate, pixels preserved
        let mut white_with_red = Vec::with_capacity(20 * 4);
        for _ in 0..19 {
            white_with_red.extend_from_slice(&[255, 255, 255, 255]);
        }
        white_with_red.extend_from_slice(&[255, 0, 0, 255]);
        let white_red_png = make_rgba_png_bytes(20, 1, &white_with_red);
        let light_res = adapt_png_bytes_for_theme(white_red_png.clone(), IconTheme::Light)
            .expect("white icon with red accent should adapt");
        assert_eq!(light_res.backplate, IconBackplate::Dark);
        let light_decoded = STANDARD
            .decode(light_res.data_url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        assert_eq!(light_decoded, white_red_png);

        // 95% black + 5% vivid blue (#0066FF) on dark theme -> Light backplate, pixels preserved
        let mut black_with_blue = Vec::with_capacity(20 * 4);
        for _ in 0..19 {
            black_with_blue.extend_from_slice(&[0, 0, 0, 255]);
        }
        black_with_blue.extend_from_slice(&[0, 102, 255, 255]);
        let black_blue_png = make_rgba_png_bytes(20, 1, &black_with_blue);
        let dark_res = adapt_png_bytes_for_theme(black_blue_png.clone(), IconTheme::Dark)
            .expect("black icon with blue accent should adapt");
        assert_eq!(dark_res.backplate, IconBackplate::Light);
        let dark_decoded = STANDARD
            .decode(dark_res.data_url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        assert_eq!(dark_decoded, black_blue_png);
    }

    #[test]
    fn resolves_installed_inbox_msix_package_icon_smoke() {
        let candidates = [
            "Microsoft.WindowsCalculator_8wekyb3d8bbwe",
            "Microsoft.WindowsNotepad_8wekyb3d8bbwe",
            "Microsoft.Paint_8wekyb3d8bbwe",
            "openai.codex_2p2nqsd0c76g0",
            "claude_pzs8sxrjxfjjc",
        ];
        for pfn in candidates {
            if find_package_full_names(pfn).is_empty() {
                continue;
            }
            for theme in [IconTheme::Light, IconTheme::Dark] {
                let icon = get_package_icon(pfn, theme)
                    .unwrap_or_else(|| panic!("installed MSIX package {pfn} should yield an icon"));
                let b64 = icon
                    .data_url
                    .strip_prefix("data:image/png;base64,")
                    .expect("package icon should be a PNG data URL");
                let bytes = STANDARD.decode(b64).expect("valid base64");
                assert!(bytes.starts_with(PNG_MAGIC));
            }
        }
    }
}
