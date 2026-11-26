use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ,
};
use windows_sys::Win32::UI::Shell::ExtractIconExW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DestroyIcon, GetIconInfo, PrivateExtractIconsW, HICON, ICONINFO,
};

const MAX_CACHE_ENTRIES: usize = 256;

type IconCacheMap = HashMap<String, (Option<u64>, Option<String>)>;

fn icon_cache() -> &'static Mutex<IconCacheMap> {
    static CACHE: OnceLock<Mutex<IconCacheMap>> = OnceLock::new();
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

/// Extracts the embedded icon of an `.exe` file as a `data:image/png;base64,...` URL.
/// Returns `None` when the file does not exist, is not an `.exe`, or has no embedded icon.
pub fn get_exe_icon_data_url(raw_path: &str) -> Option<String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || is_unc_path(trimmed) {
        return None;
    }

    let path = Path::new(trimmed);
    let is_exe = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"));
    if !is_exe || !path.is_file() {
        return None;
    }

    let mtime_secs = std::fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());

    let cache_key = trimmed.replace('/', "\\").to_ascii_lowercase();
    if let Ok(guard) = icon_cache().lock() {
        if let Some((cached_mtime, cached_url)) = guard.get(&cache_key) {
            if *cached_mtime == mtime_secs {
                return cached_url.clone();
            }
        }
    }

    let extracted = extract_icon_from_exe(path);

    if let Ok(mut guard) = icon_cache().lock() {
        if guard.len() >= MAX_CACHE_ENTRIES && !guard.contains_key(&cache_key) {
            guard.clear();
        }
        guard.insert(cache_key, (mtime_secs, extracted.clone()));
    }

    extracted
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
            let and_opaque = (and_plane[offset] | and_plane[offset + 1] | and_plane[offset + 2]) == 0;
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
            get_exe_icon_data_url(r"C:\nonexistent_agentwall_path\missing.exe"),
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
        assert!(bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]));
    }
}
