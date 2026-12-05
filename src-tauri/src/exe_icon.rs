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

struct PackageIconCacheEntry {
    full_name: String,
    url: Option<String>,
    expires_at: Option<Instant>,
}

type IconCacheMap = HashMap<String, (Option<u64>, Option<String>)>;
type PackageIconCacheMap = HashMap<String, PackageIconCacheEntry>;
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

/// Extracts the embedded icon of an `.exe` file as a `data:image/png;base64,...` URL.
/// For `.exe` paths under `WindowsApps` without an embedded icon (or moved after an MSIX
/// upgrade), falls back to resolving the MSIX package icon without storing package fallback
/// results inside `icon_cache()`.
pub fn get_exe_icon_data_url(raw_path: &str) -> Option<String> {
    get_exe_icon_data_url_with(raw_path, extract_icon_from_exe, get_package_icon_data_url)
}

fn get_exe_icon_data_url_with(
    raw_path: &str,
    extract_exe: impl FnOnce(&Path) -> Option<String>,
    resolve_pkg: impl FnOnce(&str) -> Option<String>,
) -> Option<String> {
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
        return extract_pfn_from_any_windowsapps_path(trimmed).and_then(|pfn| resolve_pkg(&pfn));
    }

    let mtime_secs = std::fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());

    let cache_key = trimmed.replace('/', "\\").to_ascii_lowercase();
    let cached_embedded = if let Ok(guard) = icon_cache().lock() {
        guard
            .get(&cache_key)
            .filter(|(cached_mtime, _)| *cached_mtime == mtime_secs)
            .map(|(_, cached_url)| cached_url.clone())
    } else {
        None
    };

    let embedded = match cached_embedded {
        Some(url) => url,
        None => {
            let extracted = extract_exe(path);
            if let Ok(mut guard) = icon_cache().lock() {
                if guard.len() >= MAX_CACHE_ENTRIES && !guard.contains_key(&cache_key) {
                    guard.clear();
                }
                guard.insert(cache_key, (mtime_secs, extracted.clone()));
            }
            extracted
        }
    };

    embedded
        .or_else(|| extract_pfn_from_any_windowsapps_path(trimmed).and_then(|pfn| resolve_pkg(&pfn)))
}

/// Resolves the icon of an installed MSIX/UWP package by `PackageFamilyName`.
/// Uses `shell:AppsFolder\<AUMID>` via `IShellItemImageFactory` as the primary source,
/// falling back to `AppxManifest.xml` (entry `.exe` or MRT PNG logo).
pub fn get_package_icon_data_url(raw_pfn: &str) -> Option<String> {
    let norm_pfn = raw_pfn.trim().to_ascii_lowercase();
    if !is_valid_package_family_name(&norm_pfn) {
        return None;
    }

    let full_names = find_package_full_names(&norm_pfn);
    let primary_full_name = full_names.first()?.clone();

    if let Ok(guard) = package_icon_cache().lock() {
        if let Some(entry) = guard.get(&norm_pfn) {
            let fresh = entry.full_name == primary_full_name
                && entry
                    .expires_at
                    .is_none_or(|expires_at| Instant::now() < expires_at);
            if fresh {
                return entry.url.clone();
            }
        }
    }

    struct ResolvedPackage {
        full_name: String,
        install_dir: Option<PathBuf>,
        manifest: Option<ParsedAppxManifest>,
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

    let mut resolved = None;
    'shell: for pkg in &packages {
        let aumids = collect_prioritized_aumids(&pkg.full_name, pkg.manifest.as_ref());
        for aumid in aumids {
            if let Some(url) = extract_icon_from_shell_aumid(&aumid) {
                resolved = Some(url);
                break 'shell;
            }
        }
    }

    if resolved.is_none() {
        for pkg in &packages {
            if let (Some(install_dir), Some(manifest)) =
                (pkg.install_dir.as_deref(), pkg.manifest.as_ref())
            {
                if let Some(url) = extract_icon_from_parsed_manifest(install_dir, manifest) {
                    resolved = Some(url);
                    break;
                }
            }
        }
    }

    if let Ok(mut guard) = package_icon_cache().lock() {
        if guard.len() >= MAX_CACHE_ENTRIES && !guard.contains_key(&norm_pfn) {
            guard.clear();
        }
        guard.insert(
            norm_pfn,
            PackageIconCacheEntry {
                full_name: primary_full_name,
                expires_at: if resolved.is_some() {
                    None
                } else {
                    Some(Instant::now() + NEGATIVE_PACKAGE_CACHE_TTL)
                },
                url: resolved.clone(),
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

fn extract_icon_from_shell_aumid(aumid: &str) -> Option<String> {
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
        extract_png_from_hbitmap(hbm.0 as HBITMAP, true)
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

fn extract_png_from_hbitmap(hbm: HBITMAP, maybe_premultiplied: bool) -> Option<String> {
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
    encode_rgba_to_png_data_url(width as u32, height as u32, &bgra)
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

fn score_manifest_png_candidate(file_name_lower: &str, stem_lower: &str) -> Option<i32> {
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

    if tokens.iter().any(|t| {
        matches!(
            *t,
            "contrast-black" | "contrast-white" | "contrast-high"
        )
    }) {
        score -= 1000;
    }
    if tokens.contains(&"altform-unplated") {
        score += 100;
    } else if tokens.contains(&"altform-lightunplated") {
        score += 80;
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
    Some(score + size_score)
}

fn find_best_manifest_logo_png(
    install_dir: &Path,
    canon_dir: &Path,
    canon_dir_prefix: &str,
    rel_raw: &str,
) -> Option<String> {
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
        let Some(score) = score_manifest_png_candidate(&name_lower, &stem_lower) else {
            continue;
        };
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
            let encoded = STANDARD.encode(bytes);
            return Some(format!("data:image/png;base64,{encoded}"));
        }
    }
    None
}

fn extract_icon_from_parsed_manifest(
    install_dir: &Path,
    manifest: &ParsedAppxManifest,
) -> Option<String> {
    let canon_dir = std::fs::canonicalize(install_dir).ok()?;
    let canon_dir_prefix = format!("{}\\", normalize_win_path(&canon_dir).trim_end_matches('\\'));

    let try_app_exes = |hidden: bool| -> Option<String> {
        for app in manifest.apps.iter().filter(|a| a.hidden == hidden) {
            if let Some(raw_exe) = app.executable.as_deref() {
                if let Some(exe_path) =
                    resolve_safe_manifest_file(install_dir, &canon_dir, &canon_dir_prefix, raw_exe)
                {
                    if let Some(url) = extract_icon_from_exe(&exe_path) {
                        return Some(url);
                    }
                }
            }
        }
        None
    };

    let try_logos = |logos: &[&str]| -> Option<String> {
        for logo in logos {
            if let Some(url) =
                find_best_manifest_logo_png(install_dir, &canon_dir, &canon_dir_prefix, logo)
            {
                return Some(url);
            }
        }
        None
    };

    // 1. Visible applications: entry .exe icons first
    if let Some(url) = try_app_exes(false) {
        return Some(url);
    }

    // 2. Visible applications: Square44x44Logo -> Square150x150Logo -> <Properties><Logo>
    let mut visible_logos = Vec::new();
    for app in manifest.apps.iter().filter(|a| !a.hidden) {
        if let Some(logo) = app.square44_logo.as_deref() {
            visible_logos.push(logo);
        }
    }
    for app in manifest.apps.iter().filter(|a| !a.hidden) {
        if let Some(logo) = app.square150_logo.as_deref() {
            visible_logos.push(logo);
        }
    }
    for logo in &manifest.properties_logos {
        visible_logos.push(logo.as_str());
    }
    if let Some(url) = try_logos(&visible_logos) {
        return Some(url);
    }

    // 3. Hidden helper applications: entry .exe icons
    if let Some(url) = try_app_exes(true) {
        return Some(url);
    }

    // 4. Hidden helper applications: Square44x44Logo -> Square150x150Logo
    let mut hidden_logos = Vec::new();
    for app in manifest.apps.iter().filter(|a| a.hidden) {
        if let Some(logo) = app.square44_logo.as_deref() {
            hidden_logos.push(logo);
        }
        if let Some(logo) = app.square150_logo.as_deref() {
            hidden_logos.push(logo);
        }
    }
    try_logos(&hidden_logos)
}

#[cfg(test)]
fn extract_icon_from_install_dir(install_dir: &Path) -> Option<String> {
    let manifest = parse_appx_manifest(install_dir)?;
    extract_icon_from_parsed_manifest(install_dir, &manifest)
}

fn extract_icon_from_exe(path: &Path) -> Option<String> {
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

    encode_rgba_to_png_data_url(width as u32, height as u32, &rgba)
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

fn encode_rgba_to_png_data_url(width: u32, height: u32, rgba: &[u8]) -> Option<String> {
    let mut png_bytes = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut png_bytes, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().ok()?;
        writer.write_image_data(rgba).ok()?;
    }
    let encoded = STANDARD.encode(png_bytes);
    Some(format!("data:image/png;base64,{encoded}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_and_non_exe_paths_return_none() {
        assert_eq!(get_exe_icon_data_url(""), None);
        assert_eq!(
            get_exe_icon_data_url(r"C:\nonexistent_antlane_path\missing.exe"),
            None
        );
        assert_eq!(
            get_exe_icon_data_url(r"C:\Windows\System32\drivers\etc\hosts"),
            None
        );
        assert_eq!(get_exe_icon_data_url(r"\\127.0.0.1\share\app.exe"), None);
        assert_eq!(get_exe_icon_data_url("//127.0.0.1/share/app.exe"), None);
        assert_eq!(
            get_exe_icon_data_url(r"\\?\UNC\127.0.0.1\share\app.exe"),
            None
        );
    }

    #[test]
    fn extracts_png_data_url_from_explorer_exe() {
        let explorer = Path::new(r"C:\Windows\explorer.exe");
        if !explorer.is_file() {
            return;
        }
        let url = get_exe_icon_data_url(r"C:\Windows\explorer.exe")
            .expect("explorer.exe should expose an embedded icon");
        let b64 = url
            .strip_prefix("data:image/png;base64,")
            .expect("icon should be a PNG data URL");
        let bytes = STANDARD.decode(b64).expect("valid base64");
        assert!(bytes.starts_with(PNG_MAGIC));
    }

    #[test]
    fn invalid_and_traversal_package_family_names_return_none() {
        assert_eq!(get_package_icon_data_url(""), None);
        assert_eq!(get_package_icon_data_url("   "), None);
        assert_eq!(get_package_icon_data_url("notepad.exe"), None);
        assert_eq!(get_package_icon_data_url(r"..\Claude_pzs8sxrjxfjjc"), None);
        assert_eq!(get_package_icon_data_url("Claude_badpubid"), None);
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
    fn manifest_png_scoring_ranks_unplated_and_sizes_properly() {
        let s_tiny = score_manifest_png_candidate("app.targetsize-16.png", "app").unwrap();
        let s_exact = score_manifest_png_candidate("app.png", "app").unwrap();
        let s_scale200 = score_manifest_png_candidate("app.scale-200.png", "app").unwrap();
        let s_light = score_manifest_png_candidate(
            "app.targetsize-48_altform-lightunplated.png",
            "app",
        )
        .unwrap();
        let s_unplated =
            score_manifest_png_candidate("app.targetsize-48_altform-unplated.png", "app").unwrap();
        let s_contrast =
            score_manifest_png_candidate("app.targetsize-48_contrast-high.png", "app").unwrap();

        assert!(s_tiny < s_exact);
        assert!(s_exact < s_scale200);
        assert!(s_scale200 < s_light);
        assert!(s_light < s_unplated);
        assert!(s_contrast < s_tiny);
    }

    fn make_minimal_png_bytes(marker: u8) -> Vec<u8> {
        let mut out = Vec::new();
        let mut encoder = png::Encoder::new(&mut out, 1, 1);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().unwrap();
        writer.write_image_data(&[marker, 20, 30, 255]).unwrap();
        drop(writer);
        out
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

        let url = extract_icon_from_install_dir(&pkg_dir)
            .expect("manifest logo should resolve to best PNG variant");
        let decoded = STANDARD
            .decode(url.strip_prefix("data:image/png;base64,").unwrap())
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
        assert_eq!(extract_icon_from_install_dir(&pkg_dir), None);

        // Oversized PNG (> 256 KB) must be rejected
        let _ = std::fs::remove_dir_all(&assets_dir);
        std::fs::create_dir_all(&assets_dir).unwrap();
        let mut oversized = Vec::with_capacity(MAX_MANIFEST_PNG_BYTES + 16);
        oversized.extend_from_slice(PNG_MAGIC);
        oversized.resize(MAX_MANIFEST_PNG_BYTES + 16, 0xAA);
        std::fs::write(assets_dir.join("AppList.png"), &oversized).unwrap();
        std::fs::write(pkg_dir.join("AppxManifest.xml"), manifest).unwrap();
        assert_eq!(extract_icon_from_install_dir(&pkg_dir), None);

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

        let first = get_exe_icon_data_url_with(
            &exe_str,
            |_| None,
            |pfn| {
                assert_eq!(pfn, "testcacheapp_8wekyb3d8bbwe");
                None
            },
        );
        assert_eq!(first, None);

        let mut exe_calls = 0usize;
        let second = get_exe_icon_data_url_with(
            &exe_str,
            |_| {
                exe_calls += 1;
                None
            },
            |pfn| {
                assert_eq!(pfn, "testcacheapp_8wekyb3d8bbwe");
                Some("data:image/png;base64,ok".to_string())
            },
        );
        assert_eq!(exe_calls, 0, "embedded None should be served from exe cache");
        assert_eq!(second.as_deref(), Some("data:image/png;base64,ok"));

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
        let url_attr = extract_icon_from_install_dir(&root)
            .expect("XML entity in VisualElements logo attribute should decode");
        let decoded_attr = STANDARD
            .decode(url_attr.strip_prefix("data:image/png;base64,").unwrap())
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
        let url_props = extract_icon_from_install_dir(&root)
            .expect("XML numeric entity in Properties/Logo text should decode");
        let decoded_props = STANDARD
            .decode(url_props.strip_prefix("data:image/png;base64,").unwrap())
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
        .find(|p| p.is_file() && extract_icon_from_exe(p).is_some());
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

        let url = extract_icon_from_install_dir(&root)
            .expect("visible app manifest logo should be selected over hidden helper exe");
        let decoded = STANDARD
            .decode(url.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        assert_eq!(decoded, main_png);

        let _ = std::fs::remove_dir_all(&root);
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
            let url = get_package_icon_data_url(pfn)
                .unwrap_or_else(|| panic!("installed MSIX package {pfn} should yield an icon"));
            let b64 = url
                .strip_prefix("data:image/png;base64,")
                .expect("package icon should be a PNG data URL");
            let bytes = STANDARD.decode(b64).expect("valid base64");
            assert!(bytes.starts_with(PNG_MAGIC));
        }
    }
}
