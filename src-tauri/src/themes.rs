use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use tauri::Manager;
use uuid::Uuid;

pub const SCHEMA_VERSION: u32 = 1;
pub const CUSTOM_PALETTE_PREFIX: &str = "custom:";
pub const MAX_THEME_FILE_BYTES: usize = 768 * 1024;
pub const MAX_TEXTURE_BYTES: usize = 256 * 1024;
pub const MAX_TEXTURE_DIMENSION: u32 = 1024;
pub const MAX_INSTALLED_THEMES: usize = 32;
pub const DEFAULT_TILE_SIZE_PX: u32 = 160;
pub const MIN_TILE_SIZE_PX: u32 = 32;
pub const MAX_TILE_SIZE_PX: u32 = 512;

pub const DEFAULT_DARK_MICA_TINT: u8 = 89;
pub const DEFAULT_LIGHT_MICA_TINT: u8 = 92;

const MAX_SLUG_LEN: usize = 40;
const MAX_NAME_CHARS: usize = 48;
const MAX_AUTHOR_CHARS: usize = 64;
const MAX_VERSION_CHARS: usize = 32;
const MAX_LICENSE_CHARS: usize = 64;
const MAX_DESCRIPTION_CHARS: usize = 240;
const MAX_UNKNOWN_WARNINGS: usize = 12;

const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const PNG_DATA_URL_PREFIX: &str = "data:image/png;base64,";
const WEBP_DATA_URL_PREFIX: &str = "data:image/webp;base64,";

pub const COLOR_TOKENS: &[(&str, &str)] = &[
    // Surfaces
    ("shell_bg", "--custom-shell"),
    ("pane_bg", "--pane-bg"),
    ("card_bg", "--card-bg"),
    ("card_hover", "--card-hover"),
    ("input_bg", "--input-bg"),
    ("icon_badge_bg", "--icon-badge-bg"),
    ("nav_active_bg", "--nav-active-bg"),
    ("nav_hover_bg", "--nav-hover-bg"),
    ("seg_track_bg", "--seg-track-bg"),
    ("seg_active_bg", "--seg-active-bg"),
    ("toggle_off_bg", "--toggle-off-bg"),
    ("tooltip_bg", "--tooltip-bg"),
    // Borders
    ("border", "--border"),
    ("border_strong", "--border-strong"),
    ("divider", "--divider"),
    ("toggle_off_border", "--toggle-off-border"),
    ("tooltip_border", "--tooltip-border"),
    // Typography
    ("text", "--text"),
    ("text_secondary", "--text-secondary"),
    ("muted", "--muted"),
    ("toggle_off_knob", "--toggle-off-knob"),
    ("toggle_knob", "--toggle-knob"),
    ("tooltip_text", "--tooltip-text"),
    // Brand & semantic
    ("accent", "--accent"),
    ("accent_hover", "--accent-hover"),
    ("accent_fg", "--accent-fg"),
    ("ok", "--ok"),
    ("info", "--info"),
    ("warn", "--warn"),
    ("danger", "--danger"),
    ("lane_proxy", "--lane-proxy"),
    ("lane_direct", "--lane-direct"),
    ("lane_block", "--lane-block"),
    ("traffic_up", "--traffic-up"),
    ("traffic_down", "--traffic-down"),
    ("proto_udp", "--proto-udp"),
    ("proto_dns", "--proto-dns"),
    ("target_host", "--target-host"),
];

const DEFAULT_DARK_SHELL: &str = "#1b1e1c";
const DEFAULT_DARK_PANE: &str = "#151816";
const DEFAULT_DARK_CARD: &str = "#1b1f1c";
const DEFAULT_DARK_TEXT: &str = "#e8ece9";
const DEFAULT_DARK_ACCENT: &str = "#38b778";
const DEFAULT_DARK_ACCENT_FG: &str = "#0b1c13";
const DEFAULT_DARK_OK: &str = "#38b778";
const DEFAULT_DARK_WARN: &str = "#e5a93c";
const DEFAULT_DARK_DANGER: &str = "#eb6a6a";

const DEFAULT_LIGHT_SHELL: &str = "#eff2f0";
const DEFAULT_LIGHT_PANE: &str = "#f7f9f8";
const DEFAULT_LIGHT_CARD: &str = "#ffffff";
const DEFAULT_LIGHT_TEXT: &str = "#161b18";
const DEFAULT_LIGHT_ACCENT: &str = "#189958";
const DEFAULT_LIGHT_ACCENT_FG: &str = "#ffffff";
const DEFAULT_LIGHT_OK: &str = "#189958";
const DEFAULT_LIGHT_WARN: &str = "#b45309";
const DEFAULT_LIGHT_DANGER: &str = "#dc2626";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgba {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Rgba {
    pub fn to_canonical_hex(self) -> String {
        if self.a == 255 {
            format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
        } else {
            format!("#{:02x}{:02x}{:02x}{:02x}", self.r, self.g, self.b, self.a)
        }
    }

    pub fn to_tauri_color(self) -> tauri::window::Color {
        tauri::window::Color(self.r, self.g, self.b, 0xFF)
    }

    fn blend_over(self, bg: Rgba) -> Rgba {
        let a = self.a as f64 / 255.0;
        let inv = 1.0 - a;
        let ch = |fg_c: u8, bg_c: u8| -> u8 {
            ((fg_c as f64 * a) + (bg_c as f64 * inv))
                .round()
                .clamp(0.0, 255.0) as u8
        };
        Rgba {
            r: ch(self.r, bg.r),
            g: ch(self.g, bg.g),
            b: ch(self.b, bg.b),
            a: 255,
        }
    }

    fn relative_luminance(self) -> f64 {
        fn channel(v: u8) -> f64 {
            let s = v as f64 / 255.0;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * channel(self.r) + 0.7152 * channel(self.g) + 0.0722 * channel(self.b)
    }
}

pub fn contrast_ratio_over(fg: Rgba, bg: Rgba, backdrop: Rgba) -> f64 {
    let base = if bg.a == 255 {
        bg
    } else {
        bg.blend_over(backdrop)
    };
    let fg_eff = if fg.a == 255 {
        fg
    } else {
        fg.blend_over(base)
    };
    let l1 = fg_eff.relative_luminance();
    let l2 = base.relative_luminance();
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CardShadowPreset {
    None,
    Subtle,
    Elevated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ThemeVariantManifest {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub colors: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_shadow: Option<CardShadowPreset>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mica_tint: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeTextureManifest {
    pub data_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tile_size_px: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomThemeManifest {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dark: Option<ThemeVariantManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub light: Option<ThemeVariantManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub texture: Option<ThemeTextureManifest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeSwatches {
    pub shell_bg: String,
    pub pane_bg: String,
    pub card_bg: String,
    pub text: String,
    pub accent: String,
    pub ok: String,
    pub warn: String,
    pub danger: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeWarning {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledCustomTheme {
    pub id: String,
    pub palette_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub has_dark: bool,
    pub has_light: bool,
    pub dark_swatches: ThemeSwatches,
    pub light_swatches: ThemeSwatches,
    pub has_texture: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tile_size_px: Option<u32>,
    pub css: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomThemePreview {
    pub id: String,
    pub palette_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub has_dark: bool,
    pub has_light: bool,
    pub dark_swatches: ThemeSwatches,
    pub light_swatches: ThemeSwatches,
    pub has_texture: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tile_size_px: Option<u32>,
    pub will_overwrite: bool,
    pub warnings: Vec<ThemeWarning>,
    pub canonical_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteCustomThemeResult {
    pub deleted_id: String,
    pub active_palette: String,
    pub fallback_to_default: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedCustomTheme {
    pub manifest: CustomThemeManifest,
    pub warnings: Vec<ThemeWarning>,
    pub canonical_json: String,
    pub css: String,
}

/// Palette ids rendered by stylesheets bundled with the app. They live outside
/// the `custom:` namespace, so they never collide with installed theme packs.
pub const BUILTIN_PALETTE_IDS: &[&str] = &["default", "atelier", "spring", "eve"];

pub fn is_builtin_palette(palette: &str) -> bool {
    BUILTIN_PALETTE_IDS.contains(&palette)
}

pub fn is_valid_theme_slug(slug: &str) -> bool {
    if slug.is_empty() || slug.len() > MAX_SLUG_LEN {
        return false;
    }
    if slug == "default" || slug == "atelier" {
        return false;
    }
    let bytes = slug.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

#[cfg(test)]
pub fn is_valid_palette_id(palette: &str) -> bool {
    let trimmed = palette.trim();
    is_builtin_palette(trimmed) || custom_theme_slug(trimmed).is_some()
}

pub fn custom_theme_slug(palette: &str) -> Option<&str> {
    let slug = palette.trim().strip_prefix(CUSTOM_PALETTE_PREFIX)?;
    is_valid_theme_slug(slug).then_some(slug)
}

pub fn palette_id_for_slug(slug: &str) -> String {
    format!("{CUSTOM_PALETTE_PREFIX}{slug}")
}

fn color_token_css_var(token: &str) -> Option<&'static str> {
    COLOR_TOKENS
        .iter()
        .find(|(key, _)| *key == token)
        .map(|(_, css_var)| *css_var)
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

fn sanitize_key_for_warning(key: &str) -> String {
    let mut out = String::new();
    for ch in key.chars().take(32) {
        if ch.is_control() {
            continue;
        }
        out.push(ch);
    }
    out
}

fn parse_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_pair(hi: u8, lo: u8) -> Option<u8> {
    Some((parse_hex_digit(hi)? << 4) | parse_hex_digit(lo)?)
}

fn parse_u8_strict(s: &str) -> Option<u8> {
    if s.is_empty() || s.len() > 3 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u16>()
        .ok()
        .and_then(|v| (v <= 255).then_some(v as u8))
}

fn parse_alpha_strict(s: &str) -> Option<u8> {
    if s.is_empty() || s.len() > 12 {
        return None;
    }
    if !s.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    if s.bytes().filter(|b| *b == b'.').count() > 1 || s == "." {
        return None;
    }
    let val = s.parse::<f64>().ok()?;
    if !val.is_finite() || !(0.0..=1.0).contains(&val) {
        return None;
    }
    Some((val * 255.0).round().clamp(0.0, 255.0) as u8)
}

pub fn parse_color_strict(raw: &str) -> Result<Rgba, String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 || !s.is_ascii() || has_control_chars(s) {
        return Err(format!("无效的颜色值: {raw}"));
    }

    if let Some(hex) = s.strip_prefix('#') {
        let bytes = hex.as_bytes();
        return match bytes.len() {
            3 => {
                let r = parse_hex_digit(bytes[0])
                    .map(|d| (d << 4) | d)
                    .ok_or_else(|| format!("无效的十六进制颜色: {s}"))?;
                let g = parse_hex_digit(bytes[1])
                    .map(|d| (d << 4) | d)
                    .ok_or_else(|| format!("无效的十六进制颜色: {s}"))?;
                let b = parse_hex_digit(bytes[2])
                    .map(|d| (d << 4) | d)
                    .ok_or_else(|| format!("无效的十六进制颜色: {s}"))?;
                Ok(Rgba { r, g, b, a: 255 })
            }
            6 => {
                let r = parse_hex_pair(bytes[0], bytes[1])
                    .ok_or_else(|| format!("无效的十六进制颜色: {s}"))?;
                let g = parse_hex_pair(bytes[2], bytes[3])
                    .ok_or_else(|| format!("无效的十六进制颜色: {s}"))?;
                let b = parse_hex_pair(bytes[4], bytes[5])
                    .ok_or_else(|| format!("无效的十六进制颜色: {s}"))?;
                Ok(Rgba { r, g, b, a: 255 })
            }
            8 => {
                let r = parse_hex_pair(bytes[0], bytes[1])
                    .ok_or_else(|| format!("无效的十六进制颜色: {s}"))?;
                let g = parse_hex_pair(bytes[2], bytes[3])
                    .ok_or_else(|| format!("无效的十六进制颜色: {s}"))?;
                let b = parse_hex_pair(bytes[4], bytes[5])
                    .ok_or_else(|| format!("无效的十六进制颜色: {s}"))?;
                let a = parse_hex_pair(bytes[6], bytes[7])
                    .ok_or_else(|| format!("无效的十六进制颜色: {s}"))?;
                Ok(Rgba { r, g, b, a })
            }
            _ => Err(format!(
                "十六进制颜色仅支持 #RGB、#RRGGBB 或 #RRGGBBAA: {s}"
            )),
        };
    }

    let lower = s.to_ascii_lowercase();
    if let Some(inner) = lower
        .strip_prefix("rgb(")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        if parts.len() != 3 {
            return Err(format!("rgb() 颜色必须包含 3 个分量: {s}"));
        }
        let r = parse_u8_strict(parts[0]).ok_or_else(|| format!("无效的 rgb() 红色分量: {s}"))?;
        let g = parse_u8_strict(parts[1]).ok_or_else(|| format!("无效的 rgb() 绿色分量: {s}"))?;
        let b = parse_u8_strict(parts[2]).ok_or_else(|| format!("无效的 rgb() 蓝色分量: {s}"))?;
        return Ok(Rgba { r, g, b, a: 255 });
    }

    if let Some(inner) = lower
        .strip_prefix("rgba(")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        if parts.len() != 4 {
            return Err(format!("rgba() 颜色必须包含 4 个分量: {s}"));
        }
        let r =
            parse_u8_strict(parts[0]).ok_or_else(|| format!("无效的 rgba() 红色分量: {s}"))?;
        let g =
            parse_u8_strict(parts[1]).ok_or_else(|| format!("无效的 rgba() 绿色分量: {s}"))?;
        let b =
            parse_u8_strict(parts[2]).ok_or_else(|| format!("无效的 rgba() 蓝色分量: {s}"))?;
        let a =
            parse_alpha_strict(parts[3]).ok_or_else(|| format!("无效的 rgba() 透明度分量: {s}"))?;
        return Ok(Rgba { r, g, b, a });
    }

    Err(format!(
        "不支持的颜色格式（仅允许 #RGB、#RRGGBB、#RRGGBBAA、rgb()、rgba()）: {s}"
    ))
}

fn parse_png_dimensions(bytes: &[u8]) -> Result<(u32, u32), String> {
    if bytes.len() < 24 || &bytes[..8] != PNG_MAGIC {
        return Err("纹理并非有效的 PNG 文件（魔数校验失败）".to_string());
    }
    let mut decoder = png::Decoder::new(Cursor::new(bytes));
    let mut limits = png::Limits::default();
    limits.bytes = 16 * 1024 * 1024;
    decoder.set_limits(limits);
    let reader = decoder
        .read_info()
        .map_err(|err| format!("解析 PNG 纹理头部失败: {err}"))?;
    let info = reader.info();
    Ok((info.width, info.height))
}

fn parse_webp_dimensions(bytes: &[u8]) -> Result<(u32, u32), String> {
    if bytes.len() < 20 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return Err("纹理并非有效的 WebP 文件（魔数校验失败）".to_string());
    }
    let riff_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    let container_end = riff_size
        .checked_add(8)
        .ok_or_else(|| "WebP RIFF 文件长度溢出".to_string())?;
    if riff_size < 12 || bytes.len() < container_end {
        return Err("WebP 文件已截断或长度无效".to_string());
    }

    let fourcc = &bytes[12..16];
    let chunk_size = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
    let chunk_end = chunk_size
        .checked_add(20)
        .ok_or_else(|| "WebP 块长度溢出".to_string())?;
    if chunk_end > bytes.len() {
        return Err("WebP 头部块已截断".to_string());
    }

    match fourcc {
        b"VP8X" => {
            if chunk_size < 10 {
                return Err("WebP VP8X 头部长度无效".to_string());
            }
            let width = 1 + u32::from_le_bytes([bytes[24], bytes[25], bytes[26], 0]);
            let height = 1 + u32::from_le_bytes([bytes[27], bytes[28], bytes[29], 0]);
            Ok((width, height))
        }
        b"VP8L" => {
            if chunk_size < 5 || bytes[20] != 0x2F {
                return Err("WebP VP8L 头部无效".to_string());
            }
            let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
            let width = (bits & 0x3FFF) + 1;
            let height = ((bits >> 14) & 0x3FFF) + 1;
            Ok((width, height))
        }
        b"VP8 " => {
            if chunk_size < 10 {
                return Err("WebP VP8 头部长度无效".to_string());
            }
            if (bytes[20] & 0x01) != 0 {
                return Err("WebP VP8 首帧必须为关键帧".to_string());
            }
            if &bytes[23..26] != [0x9D, 0x01, 0x2A] {
                return Err("WebP VP8 起始码校验失败".to_string());
            }
            let width = (u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3FFF) as u32;
            let height = (u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3FFF) as u32;
            Ok((width, height))
        }
        _ => Err("不支持的 WebP 块格式".to_string()),
    }
}

pub fn validate_and_canonicalize_texture(raw_url: &str) -> Result<String, String> {
    let trimmed = raw_url.trim();
    if has_control_chars(trimmed) {
        return Err("纹理 data_url 不能包含控制字符".to_string());
    }

    let (is_png, b64_payload) = if let Some(rest) = trimmed.strip_prefix(PNG_DATA_URL_PREFIX) {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix(WEBP_DATA_URL_PREFIX) {
        (false, rest)
    } else {
        return Err(
            "纹理仅支持 data:image/png;base64,... 或 data:image/webp;base64,...（禁止 SVG 和外部 URL）"
                .to_string(),
        );
    };

    let max_b64_len = (MAX_TEXTURE_BYTES.div_ceil(3) * 4) + 16;
    if b64_payload.is_empty() {
        return Err("纹理 Base64 内容不能为空".to_string());
    }
    if b64_payload.len() > max_b64_len {
        return Err(format!(
            "纹理体积超出上限（解码后最大 {} KB）",
            MAX_TEXTURE_BYTES / 1024
        ));
    }

    let decoded = BASE64_STANDARD
        .decode(b64_payload)
        .map_err(|err| format!("纹理 Base64 解码失败: {err}"))?;
    if decoded.is_empty() {
        return Err("纹理内容不能为空".to_string());
    }
    if decoded.len() > MAX_TEXTURE_BYTES {
        return Err(format!(
            "纹理解码后大小为 {} 字节，超过上限 {} 字节（{} KB）",
            decoded.len(),
            MAX_TEXTURE_BYTES,
            MAX_TEXTURE_BYTES / 1024
        ));
    }

    let (width, height) = if is_png {
        parse_png_dimensions(&decoded)?
    } else {
        parse_webp_dimensions(&decoded)?
    };
    if width == 0 || height == 0 {
        return Err("纹理图片尺寸必须大于 0".to_string());
    }
    if width > MAX_TEXTURE_DIMENSION || height > MAX_TEXTURE_DIMENSION {
        return Err(format!(
            "纹理尺寸 {}x{} 超过上限 {}x{}",
            width, height, MAX_TEXTURE_DIMENSION, MAX_TEXTURE_DIMENSION
        ));
    }

    let prefix = if is_png {
        PNG_DATA_URL_PREFIX
    } else {
        WEBP_DATA_URL_PREFIX
    };
    Ok(format!("{prefix}{}", BASE64_STANDARD.encode(&decoded)))
}

fn validate_required_text(
    value: Option<&serde_json::Value>,
    field: &str,
    max_chars: usize,
) -> Result<String, String> {
    let raw = value
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("字段 {field} 必须为非空字符串"))?;
    if has_control_chars(raw) {
        return Err(format!("字段 {field} 不能包含控制字符"));
    }
    let trimmed = raw.trim();
    let char_count = trimmed.chars().count();
    if char_count == 0 || char_count > max_chars {
        return Err(format!("字段 {field} 长度必须在 1..={max_chars} 个字符之间"));
    }
    Ok(trimmed.to_string())
}

fn validate_optional_text(
    value: Option<&serde_json::Value>,
    field: &str,
    max_chars: usize,
) -> Result<Option<String>, String> {
    let Some(val) = value else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let raw = val
        .as_str()
        .ok_or_else(|| format!("字段 {field} 必须为字符串"))?;
    if has_control_chars(raw) {
        return Err(format!("字段 {field} 不能包含控制字符"));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > max_chars {
        return Err(format!("字段 {field} 长度不能超过 {max_chars} 个字符"));
    }
    Ok(Some(trimmed.to_string()))
}

fn warn_unknown_keys(
    obj: &serde_json::Map<String, serde_json::Value>,
    allowed: &[&str],
    scope: &str,
    code: &str,
    variant: Option<&str>,
    warnings: &mut Vec<ThemeWarning>,
) {
    let mut added = 0usize;
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            if added >= MAX_UNKNOWN_WARNINGS {
                break;
            }
            added += 1;
            let safe_key = sanitize_key_for_warning(key);
            warnings.push(ThemeWarning {
                code: code.to_string(),
                variant: variant.map(str::to_string),
                message: format!("已忽略 {scope} 中的未知字段：{safe_key}"),
            });
        }
    }
}

fn parse_variant(
    value: &serde_json::Value,
    variant_name: &str,
    warnings: &mut Vec<ThemeWarning>,
) -> Result<ThemeVariantManifest, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| format!("{variant_name} 必须为对象"))?;

    warn_unknown_keys(
        obj,
        &["colors", "card_shadow", "mica_tint"],
        variant_name,
        "unknown_variant_key",
        Some(variant_name),
        warnings,
    );

    let mut colors = BTreeMap::new();
    if let Some(colors_val) = obj.get("colors") {
        if !colors_val.is_null() {
            let colors_obj = colors_val
                .as_object()
                .ok_or_else(|| format!("{variant_name}.colors 必须为对象"))?;
            let mut unknown_color_count = 0usize;
            for (k, v) in colors_obj {
                if color_token_css_var(k).is_none() {
                    if unknown_color_count < MAX_UNKNOWN_WARNINGS {
                        unknown_color_count += 1;
                        let safe_key = sanitize_key_for_warning(k);
                        warnings.push(ThemeWarning {
                            code: "unknown_color_token".to_string(),
                            variant: Some(variant_name.to_string()),
                            message: format!(
                                "已忽略 {variant_name}.colors 中的未知颜色令牌：{safe_key}"
                            ),
                        });
                    }
                    continue;
                }
                let raw_color = v
                    .as_str()
                    .ok_or_else(|| format!("{variant_name}.colors.{k} 必须为字符串"))?;
                let parsed = parse_color_strict(raw_color)
                    .map_err(|err| format!("{variant_name}.colors.{k}: {err}"))?;
                colors.insert(k.clone(), parsed.to_canonical_hex());
            }
        }
    }

    let card_shadow = match obj.get("card_shadow") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| format!("{variant_name}.card_shadow 必须为字符串"))?;
            match s.trim() {
                "none" => Some(CardShadowPreset::None),
                "subtle" => Some(CardShadowPreset::Subtle),
                "elevated" => Some(CardShadowPreset::Elevated),
                _ => {
                    return Err(format!(
                        "{variant_name}.card_shadow 仅支持 none、subtle 或 elevated"
                    ))
                }
            }
        }
    };

    let mica_tint = match obj.get("mica_tint") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| format!("{variant_name}.mica_tint 必须为 0..=100 的整数"))?;
            if n > 100 {
                return Err(format!("{variant_name}.mica_tint 必须在 0..=100 之间"));
            }
            Some(n as u8)
        }
    };

    Ok(ThemeVariantManifest {
        colors,
        card_shadow,
        mica_tint,
    })
}

fn resolve_token_rgba(
    variant: Option<&ThemeVariantManifest>,
    token: &str,
    default_hex: &str,
) -> Rgba {
    if let Some(hex) = variant.and_then(|v| v.colors.get(token)) {
        if let Ok(c) = parse_color_strict(hex) {
            return c;
        }
    }
    parse_color_strict(default_hex).expect("default hex constant must be valid")
}

fn resolve_effective_shell_rgba(
    variant: Option<&ThemeVariantManifest>,
    is_light: bool,
) -> Rgba {
    let default_shell = if is_light {
        DEFAULT_LIGHT_SHELL
    } else {
        DEFAULT_DARK_SHELL
    };
    variant
        .and_then(|v| v.colors.get("shell_bg"))
        .and_then(|s| parse_color_strict(s).ok())
        .or_else(|| {
            variant
                .and_then(|v| v.colors.get("pane_bg"))
                .and_then(|s| parse_color_strict(s).ok())
        })
        .unwrap_or_else(|| parse_color_strict(default_shell).expect("default shell hex"))
}

fn build_swatches(variant: Option<&ThemeVariantManifest>, is_light: bool) -> ThemeSwatches {
    let (_d_shell, d_pane, d_card, d_text, d_accent, d_ok, d_warn, d_danger) = if is_light {
        (
            DEFAULT_LIGHT_SHELL,
            DEFAULT_LIGHT_PANE,
            DEFAULT_LIGHT_CARD,
            DEFAULT_LIGHT_TEXT,
            DEFAULT_LIGHT_ACCENT,
            DEFAULT_LIGHT_OK,
            DEFAULT_LIGHT_WARN,
            DEFAULT_LIGHT_DANGER,
        )
    } else {
        (
            DEFAULT_DARK_SHELL,
            DEFAULT_DARK_PANE,
            DEFAULT_DARK_CARD,
            DEFAULT_DARK_TEXT,
            DEFAULT_DARK_ACCENT,
            DEFAULT_DARK_OK,
            DEFAULT_DARK_WARN,
            DEFAULT_DARK_DANGER,
        )
    };
    let pane_bg = resolve_token_rgba(variant, "pane_bg", d_pane);
    let shell_bg = resolve_effective_shell_rgba(variant, is_light);
    let card_bg = resolve_token_rgba(variant, "card_bg", d_card);
    let text = resolve_token_rgba(variant, "text", d_text);
    let accent = resolve_token_rgba(variant, "accent", d_accent);
    let ok = resolve_token_rgba(variant, "ok", d_ok);
    let warn = resolve_token_rgba(variant, "warn", d_warn);
    let danger = resolve_token_rgba(variant, "danger", d_danger);

    ThemeSwatches {
        shell_bg: shell_bg.to_canonical_hex(),
        pane_bg: pane_bg.to_canonical_hex(),
        card_bg: card_bg.to_canonical_hex(),
        text: text.to_canonical_hex(),
        accent: accent.to_canonical_hex(),
        ok: ok.to_canonical_hex(),
        warn: warn.to_canonical_hex(),
        danger: danger.to_canonical_hex(),
    }
}

fn check_variant_contrast(
    variant: &ThemeVariantManifest,
    variant_name: &str,
    is_light: bool,
    warnings: &mut Vec<ThemeWarning>,
) {
    let (d_text, d_accent, d_accent_fg) = if is_light {
        (DEFAULT_LIGHT_TEXT, DEFAULT_LIGHT_ACCENT, DEFAULT_LIGHT_ACCENT_FG)
    } else {
        (DEFAULT_DARK_TEXT, DEFAULT_DARK_ACCENT, DEFAULT_DARK_ACCENT_FG)
    };

    let stack = resolve_surface_stack(variant, is_light);
    let shell_eff = stack.shell;
    let pane_eff = stack.pane;
    let card_eff = stack.card;
    let text = resolve_token_rgba(Some(variant), "text", d_text);
    let accent = resolve_token_rgba(Some(variant), "accent", d_accent);
    let accent_fg = resolve_token_rgba(Some(variant), "accent_fg", d_accent_fg);

    let text_pane = contrast_ratio_over(text, pane_eff, shell_eff);
    if text_pane < 4.5 {
        warnings.push(ThemeWarning {
            code: "low_contrast_text_pane".to_string(),
            variant: Some(variant_name.to_string()),
            message: format!(
                "{variant_name} 模式 text 与 pane_bg 对比度偏低（{text_pane:.2}:1，建议 >= 4.5:1）"
            ),
        });
    }
    let text_card = contrast_ratio_over(text, card_eff, pane_eff);
    if text_card < 4.5 {
        warnings.push(ThemeWarning {
            code: "low_contrast_text_card".to_string(),
            variant: Some(variant_name.to_string()),
            message: format!(
                "{variant_name} 模式 text 与 card_bg 对比度偏低（{text_card:.2}:1，建议 >= 4.5:1）"
            ),
        });
    }
    let accent_ratio = contrast_ratio_over(accent_fg, accent, card_eff);
    if accent_ratio < 3.0 {
        warnings.push(ThemeWarning {
            code: "low_contrast_accent".to_string(),
            variant: Some(variant_name.to_string()),
            message: format!(
                "{variant_name} 模式 accent_fg 与 accent 对比度偏低（{accent_ratio:.2}:1，建议 >= 3.0:1）"
            ),
        });
    }
    if variant.colors.contains_key("danger") {
        let (ink, danger_ratio) = danger_button_fg_with_ratio(variant, is_light);
        if danger_ratio < MIN_TEXT_CONTRAST {
            warnings.push(ThemeWarning {
                code: "low_contrast_danger_fg".to_string(),
                variant: Some(variant_name.to_string()),
                message: format!(
                    "{variant_name} 模式 danger 按钮悬停文字在页面、卡片或弹窗中的最低对比度偏低（{ink} 为 {danger_ratio:.2}:1，建议 >= 4.5:1），请避免半透明或中等亮度的 danger 色"
                ),
            });
        }
    }
}

fn shadow_css_for_preset(preset: CardShadowPreset, is_light: bool) -> &'static str {
    match (preset, is_light) {
        (CardShadowPreset::None, _) => "none",
        (CardShadowPreset::Subtle, false) => "0 1px 2px rgb(0 0 0 / 24%)",
        (CardShadowPreset::Subtle, true) => "0 1px 2px rgb(15 23 19 / 6%)",
        (CardShadowPreset::Elevated, false) => {
            "inset 0 1px rgb(255 255 255 / 4%), 0 3px 7px rgb(0 0 0 / 14%), 0 12px 26px -16px rgb(0 0 0 / 65%)"
        }
        (CardShadowPreset::Elevated, true) => {
            "inset 0 1px #fff, 0 2px 4px rgb(29 38 67 / 3%), 0 14px 24px -17px rgb(50 61 96 / 24%)"
        }
    }
}

pub fn compile_theme_css(manifest: &CustomThemeManifest) -> String {
    let palette_id = palette_id_for_slug(&manifest.id);
    let sel = format!(r#"html[data-palette="{palette_id}"]"#);
    let mut css = String::new();

    // Base defaults for Mica shell/tint so omitted variants remain valid and circular-free.
    css.push_str(&format!(
        "{sel}[data-theme=\"dark\"] {{\n  --custom-shell: {DEFAULT_DARK_SHELL};\n  --custom-mica-tint: {DEFAULT_DARK_MICA_TINT}%;\n"
    ));
    if let Some(ref dark) = manifest.dark {
        append_variant_css(&mut css, dark, false);
    }
    css.push_str("}\n");

    css.push_str(&format!(
        "{sel}[data-theme=\"light\"] {{\n  --custom-shell: {DEFAULT_LIGHT_SHELL};\n  --custom-mica-tint: {DEFAULT_LIGHT_MICA_TINT}%;\n"
    ));
    if let Some(ref light) = manifest.light {
        append_variant_css(&mut css, light, true);
    }
    css.push_str("}\n");

    css.push_str(&format!("{sel} {{\n"));
    css.push_str("  --shell-bg: var(--custom-shell);\n");
    if let Some(ref texture) = manifest.texture {
        let tile = texture.tile_size_px.unwrap_or(DEFAULT_TILE_SIZE_PX);
        css.push_str(&format!(
            "  --custom-texture: url(\"{}\");\n",
            texture.data_url
        ));
        css.push_str(&format!(
            "  --custom-texture-pitch: {tile}px {tile}px;\n"
        ));
    }
    css.push_str("  accent-color: var(--accent);\n");
    css.push_str("}\n");

    css.push_str(&format!(
        "{sel} ::selection {{\n  color: var(--text);\n  background: color-mix(in srgb, var(--ok) 25%, var(--card-bg));\n}}\n"
    ));
    css.push_str(&format!(
        "{sel}[data-mica=\"on\"] {{\n  --shell-bg: transparent;\n}}\n"
    ));
    css.push_str(&format!(
        "{sel}[data-mica=\"on\"] body {{\n  background: color-mix(in srgb, var(--custom-shell) var(--custom-mica-tint), transparent);\n}}\n"
    ));
    css.push_str(&format!(
        "@media (prefers-reduced-transparency: reduce) {{\n  {sel}[data-mica=\"on\"] body {{\n    background: var(--custom-shell);\n  }}\n}}\n"
    ));
    if let Some(ref dark) = manifest.dark {
        append_mica_nav_overrides(&mut css, &sel, "dark", dark);
    }
    if let Some(ref light) = manifest.light {
        append_mica_nav_overrides(&mut css, &sel, "light", light);
    }

    css
}

fn append_mica_nav_overrides(
    css: &mut String,
    sel: &str,
    theme_attr: &str,
    variant: &ThemeVariantManifest,
) {
    if variant.colors.contains_key("nav_hover_bg") {
        css.push_str(&format!(
            "{sel}[data-theme=\"{theme_attr}\"][data-mica=\"on\"] .sidebar .nav-item:not(.active):hover,\n\
{sel}[data-theme=\"{theme_attr}\"][data-mica=\"on\"] .sidebar .sidebar-protect-status:not(.is-on-dashboard):hover,\n\
{sel}[data-theme=\"{theme_attr}\"][data-mica=\"on\"] .sidebar .sidebar-priv-trigger:not(:disabled):hover,\n\
{sel}[data-theme=\"{theme_attr}\"][data-mica=\"on\"] .titlebar-btn:not(.is-close):hover {{\n\
  background: var(--nav-hover-bg);\n\
}}\n"
        ));
    }
    if variant.colors.contains_key("nav_active_bg") {
        css.push_str(&format!(
            "{sel}[data-theme=\"{theme_attr}\"][data-mica=\"on\"] .sidebar .nav-item.active {{\n\
  background: var(--nav-active-bg);\n\
}}\n"
        ));
    }
}

/// Light label for solid danger buttons (the stylesheet default).
pub const DANGER_FG_LIGHT_INK: &str = "#ffffff";
/// Dark label used when the danger tone is too light for white text.
pub const DANGER_FG_DARK_INK: &str = "#1a1a1a";
/// Last-resort label for mid-luminance danger tones where neither of the above
/// reaches 4.5:1 (e.g. `#ff0000`).
pub const DANGER_FG_BLACK_INK: &str = "#000000";
const MIN_TEXT_CONTRAST: f64 = 4.5;

/// `.modal-backdrop` scrim: `rgba(15, 23, 42, 0.52)`.
const MODAL_SCRIM: Rgba = Rgba { r: 15, g: 23, b: 42, a: 133 };

/// Opaque, effective surfaces a control can sit on, composited the same way the
/// stylesheet layers them (root -> shell -> pane -> card, plus modal cards over
/// the backdrop scrim, and cards nested inside either, e.g. theme manager rows).
struct SurfaceStack {
    shell: Rgba,
    pane: Rgba,
    card: Rgba,
    modal_card: Rgba,
    nested_card: Rgba,
    nested_modal_card: Rgba,
}

impl SurfaceStack {
    /// Every surface a solid danger button can be painted on.
    fn control_surfaces(&self) -> [Rgba; 5] {
        [
            self.pane,
            self.card,
            self.modal_card,
            self.nested_card,
            self.nested_modal_card,
        ]
    }
}

fn resolve_surface_stack(variant: &ThemeVariantManifest, is_light: bool) -> SurfaceStack {
    let (d_pane, d_card, root_backdrop) = if is_light {
        (DEFAULT_LIGHT_PANE, DEFAULT_LIGHT_CARD, Rgba { r: 255, g: 255, b: 255, a: 255 })
    } else {
        (DEFAULT_DARK_PANE, DEFAULT_DARK_CARD, Rgba { r: 0, g: 0, b: 0, a: 255 })
    };
    let flatten = |c: Rgba, under: Rgba| if c.a == 255 { c } else { c.blend_over(under) };
    let shell = flatten(resolve_effective_shell_rgba(Some(variant), is_light), root_backdrop);
    let pane = flatten(resolve_token_rgba(Some(variant), "pane_bg", d_pane), shell);
    let card_bg = resolve_token_rgba(Some(variant), "card_bg", d_card);
    let card = flatten(card_bg, pane);
    let modal_card = flatten(card_bg, MODAL_SCRIM.blend_over(pane));
    SurfaceStack {
        shell,
        pane,
        card,
        modal_card,
        nested_card: flatten(card_bg, card),
        nested_modal_card: flatten(card_bg, modal_card),
    }
}

/// Picks the hover label color for solid danger buttons (`background: var(--danger)`)
/// and returns it with its worst-case contrast. Danger buttons appear on the
/// workspace, inside cards, inside modals and on cards nested in either, so a
/// translucent danger tone is judged against every one of those surfaces and the
/// candidate with the best worst-case ratio wins. Pure black is only tried when
/// neither regular ink reaches 4.5:1.
fn danger_button_fg_with_ratio(variant: &ThemeVariantManifest, is_light: bool) -> (&'static str, f64) {
    let d_danger = if is_light { DEFAULT_LIGHT_DANGER } else { DEFAULT_DARK_DANGER };
    let danger = resolve_token_rgba(Some(variant), "danger", d_danger);
    let surfaces = resolve_surface_stack(variant, is_light).control_surfaces();
    let worst = |ink: &str| -> f64 {
        let fg = parse_color_strict(ink).expect("danger ink hex");
        surfaces
            .iter()
            .map(|surface| contrast_ratio_over(fg, danger, *surface))
            .fold(f64::INFINITY, f64::min)
    };
    let light = (DANGER_FG_LIGHT_INK, worst(DANGER_FG_LIGHT_INK));
    let dark = (DANGER_FG_DARK_INK, worst(DANGER_FG_DARK_INK));
    let best = if light.1 >= dark.1 { light } else { dark };
    if best.1 >= MIN_TEXT_CONTRAST {
        return best;
    }
    let black = (DANGER_FG_BLACK_INK, worst(DANGER_FG_BLACK_INK));
    if black.1 > best.1 {
        black
    } else {
        best
    }
}

fn danger_button_fg(variant: &ThemeVariantManifest, is_light: bool) -> &'static str {
    danger_button_fg_with_ratio(variant, is_light).0
}

fn append_variant_css(css: &mut String, variant: &ThemeVariantManifest, is_light: bool) {
    if !variant.colors.contains_key("shell_bg") {
        if let Some(pane) = variant.colors.get("pane_bg") {
            css.push_str(&format!("  --custom-shell: {pane};\n"));
        }
    }
    for (token, value) in &variant.colors {
        if let Some(css_var) = color_token_css_var(token) {
            css.push_str(&format!("  {css_var}: {value};\n"));
        }
    }
    if variant.colors.contains_key("accent") {
        css.push_str("  --accent-soft: color-mix(in srgb, var(--accent) 12%, transparent);\n");
        css.push_str("  --accent-border: color-mix(in srgb, var(--accent) 36%, transparent);\n");
        css.push_str("  --subtab-count-active-fg: var(--accent);\n");
        if !variant.colors.contains_key("traffic_up") {
            css.push_str("  --traffic-up: var(--accent);\n");
        }
        if !variant.colors.contains_key("lane_proxy") {
            css.push_str("  --lane-proxy: var(--accent);\n");
        }
    }
    if variant.colors.contains_key("accent_fg") && !variant.colors.contains_key("toggle_knob") {
        css.push_str("  --toggle-knob: var(--accent-fg);\n");
    }
    if variant.colors.contains_key("info") {
        css.push_str("  --info-soft: color-mix(in srgb, var(--info) 10%, transparent);\n");
        css.push_str("  --info-border: color-mix(in srgb, var(--info) 34%, transparent);\n");
        css.push_str("  --table-stripe-bg: color-mix(in srgb, var(--info) 3%, transparent);\n");
        if !variant.colors.contains_key("traffic_down") {
            css.push_str("  --traffic-down: var(--info);\n");
        }
        if !variant.colors.contains_key("lane_direct") {
            css.push_str("  --lane-direct: var(--info);\n");
        }
    }
    if variant.colors.contains_key("warn") {
        css.push_str("  --warn-soft: color-mix(in srgb, var(--warn) 10%, transparent);\n");
        css.push_str("  --warn-border: color-mix(in srgb, var(--warn) 34%, transparent);\n");
    }
    if variant.colors.contains_key("danger") {
        css.push_str("  --danger-soft: color-mix(in srgb, var(--danger) 10%, transparent);\n");
        css.push_str("  --danger-soft-pct: 10%;\n");
        css.push_str("  --danger-border: color-mix(in srgb, var(--danger) 36%, transparent);\n");
        css.push_str(&format!("  --danger-fg: {};\n", danger_button_fg(variant, is_light)));
        if !variant.colors.contains_key("lane_block") {
            css.push_str("  --lane-block: var(--danger);\n");
        }
    }
    if variant.colors.contains_key("ok") {
        css.push_str("  --state-color: var(--ok);\n");
        if !variant.colors.contains_key("proto_dns") {
            css.push_str("  --proto-dns: var(--ok);\n");
        }
    }
    if variant.colors.contains_key("icon_badge_bg") {
        css.push_str("  --nav-count-bg: var(--icon-badge-bg);\n");
    }
    if variant.colors.contains_key("border") {
        css.push_str("  --table-header-sep: var(--border);\n");
    }
    if variant.colors.contains_key("muted") {
        css.push_str("  --scrollbar-thumb: color-mix(in srgb, var(--muted) 32%, transparent);\n");
        css.push_str("  --scrollbar-thumb-hover: color-mix(in srgb, var(--muted) 58%, transparent);\n");
    }
    if let Some(shadow) = variant.card_shadow {
        css.push_str(&format!(
            "  --shadow-card: {};\n",
            shadow_css_for_preset(shadow, is_light)
        ));
    }
    if let Some(tint) = variant.mica_tint {
        css.push_str(&format!("  --custom-mica-tint: {tint}%;\n"));
    }
}

pub fn validate_theme_json(raw_json: &str) -> Result<ValidatedCustomTheme, String> {
    if raw_json.len() > MAX_THEME_FILE_BYTES {
        return Err(format!(
            "主题文件大小超过上限（最大 {} KB）",
            MAX_THEME_FILE_BYTES / 1024
        ));
    }

    let value: serde_json::Value =
        serde_json::from_str(raw_json).map_err(|err| format!("主题 JSON 解析失败: {err}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "主题文件根节点必须为 JSON 对象".to_string())?;

    let mut warnings = Vec::new();
    warn_unknown_keys(
        obj,
        &[
            "schema_version",
            "id",
            "name",
            "author",
            "version",
            "license",
            "description",
            "dark",
            "light",
            "texture",
        ],
        "顶层",
        "unknown_top_level_key",
        None,
        &mut warnings,
    );

    let schema_version = obj
        .get("schema_version")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "缺少有效的 schema_version 字段（必须为整数 1）".to_string())?;
    if schema_version != u64::from(SCHEMA_VERSION) {
        return Err(format!(
            "不支持的主题 schema_version: {schema_version}（当前仅支持 {SCHEMA_VERSION}）"
        ));
    }

    let raw_id = obj
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "缺少有效的主题 id 字段".to_string())?;
    if has_control_chars(raw_id) || !is_valid_theme_slug(raw_id.trim()) {
        return Err(
            "主题 id 须匹配 ^[a-z0-9][a-z0-9-]{0,39}$，且不能使用保留名称 default 或 atelier"
                .to_string(),
        );
    }
    let id = raw_id.trim().to_string();

    let name = validate_required_text(obj.get("name"), "name", MAX_NAME_CHARS)?;
    let author = validate_optional_text(obj.get("author"), "author", MAX_AUTHOR_CHARS)?;
    let version = validate_optional_text(obj.get("version"), "version", MAX_VERSION_CHARS)?;
    let license = validate_optional_text(obj.get("license"), "license", MAX_LICENSE_CHARS)?;
    let description =
        validate_optional_text(obj.get("description"), "description", MAX_DESCRIPTION_CHARS)?;

    let dark = match obj.get("dark") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => Some(parse_variant(v, "dark", &mut warnings)?),
    };
    let light = match obj.get("light") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => Some(parse_variant(v, "light", &mut warnings)?),
    };
    if dark.is_none() && light.is_none() {
        return Err("主题至少需要包含 dark 或 light 其中一个配色变体".to_string());
    }

    let texture = match obj.get("texture") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => {
            let tex_obj = v
                .as_object()
                .ok_or_else(|| "texture 字段必须为对象".to_string())?;
            warn_unknown_keys(
                tex_obj,
                &["data_url", "tile_size_px"],
                "texture",
                "unknown_texture_key",
                None,
                &mut warnings,
            );
            let raw_url = tex_obj
                .get("data_url")
                .and_then(|u| u.as_str())
                .ok_or_else(|| "texture.data_url 必须为字符串".to_string())?;
            let data_url = validate_and_canonicalize_texture(raw_url)?;
            let tile_size_px = match tex_obj.get("tile_size_px") {
                None | Some(serde_json::Value::Null) => None,
                Some(ts) => {
                    let n = ts.as_u64().ok_or_else(|| {
                        format!("texture.tile_size_px 必须为 {MIN_TILE_SIZE_PX}..={MAX_TILE_SIZE_PX} 的整数")
                    })?;
                    if !(u64::from(MIN_TILE_SIZE_PX)..=u64::from(MAX_TILE_SIZE_PX)).contains(&n) {
                        return Err(format!(
                            "texture.tile_size_px 必须在 {MIN_TILE_SIZE_PX}..={MAX_TILE_SIZE_PX} 之间"
                        ));
                    }
                    Some(n as u32)
                }
            };
            Some(ThemeTextureManifest {
                data_url,
                tile_size_px,
            })
        }
    };

    if let Some(ref d) = dark {
        check_variant_contrast(d, "dark", false, &mut warnings);
    }
    if let Some(ref l) = light {
        check_variant_contrast(l, "light", true, &mut warnings);
    }

    let manifest = CustomThemeManifest {
        schema_version: SCHEMA_VERSION,
        id,
        name,
        author,
        version,
        license,
        description,
        dark,
        light,
        texture,
    };

    let canonical_json = serde_json::to_string_pretty(&manifest)
        .map_err(|err| format!("序列化主题包失败: {err}"))?;
    let css = compile_theme_css(&manifest);

    Ok(ValidatedCustomTheme {
        manifest,
        warnings,
        canonical_json,
        css,
    })
}

impl ValidatedCustomTheme {
    pub fn into_installed(self) -> InstalledCustomTheme {
        let m = self.manifest;
        let dark_swatches = build_swatches(m.dark.as_ref(), false);
        let light_swatches = build_swatches(m.light.as_ref(), true);
        let has_texture = m.texture.is_some();
        let tile_size_px = m
            .texture
            .as_ref()
            .map(|t| t.tile_size_px.unwrap_or(DEFAULT_TILE_SIZE_PX));
        let palette_id = palette_id_for_slug(&m.id);
        InstalledCustomTheme {
            id: m.id,
            palette_id,
            name: m.name,
            author: m.author,
            version: m.version,
            license: m.license,
            description: m.description,
            has_dark: m.dark.is_some(),
            has_light: m.light.is_some(),
            dark_swatches,
            light_swatches,
            has_texture,
            tile_size_px,
            css: self.css,
        }
    }

    pub fn into_preview(self, will_overwrite: bool) -> CustomThemePreview {
        let m = self.manifest;
        let dark_swatches = build_swatches(m.dark.as_ref(), false);
        let light_swatches = build_swatches(m.light.as_ref(), true);
        let has_texture = m.texture.is_some();
        let tile_size_px = m
            .texture
            .as_ref()
            .map(|t| t.tile_size_px.unwrap_or(DEFAULT_TILE_SIZE_PX));
        let palette_id = palette_id_for_slug(&m.id);
        CustomThemePreview {
            id: m.id,
            palette_id,
            name: m.name,
            author: m.author,
            version: m.version,
            license: m.license,
            description: m.description,
            has_dark: m.dark.is_some(),
            has_light: m.light.is_some(),
            dark_swatches,
            light_swatches,
            has_texture,
            tile_size_px,
            will_overwrite,
            warnings: self.warnings,
            canonical_json: self.canonical_json,
        }
    }
}

pub fn themes_dir(app: &tauri::AppHandle) -> Option<PathBuf> {
    app.path()
        .app_local_data_dir()
        .ok()
        .map(|dir| dir.join("themes"))
}

pub fn theme_file_path(dir: &Path, slug: &str) -> Option<PathBuf> {
    if !is_valid_theme_slug(slug) {
        return None;
    }
    Some(dir.join(format!("{slug}.json")))
}

#[derive(Debug)]
pub enum ThemeLoadError {
    NotFound,
    Invalid(String),
    Io(std::io::Error),
}

pub fn read_theme_file_capped_typed(path: &Path) -> Result<String, ThemeLoadError> {
    let file = File::open(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            ThemeLoadError::NotFound
        } else {
            ThemeLoadError::Io(err)
        }
    })?;
    let meta = file.metadata().map_err(ThemeLoadError::Io)?;
    if meta.len() > MAX_THEME_FILE_BYTES as u64 {
        return Err(ThemeLoadError::Invalid(format!(
            "主题文件大小超过上限（最大 {} KB）",
            MAX_THEME_FILE_BYTES / 1024
        )));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_THEME_FILE_BYTES));
    file.take(MAX_THEME_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(ThemeLoadError::Io)?;
    if buf.len() > MAX_THEME_FILE_BYTES {
        return Err(ThemeLoadError::Invalid(format!(
            "主题文件大小超过上限（最大 {} KB）",
            MAX_THEME_FILE_BYTES / 1024
        )));
    }
    String::from_utf8(buf)
        .map_err(|_| ThemeLoadError::Invalid("主题文件必须为有效的 UTF-8 编码".to_string()))
}

pub fn read_theme_file_capped(path: &Path) -> Result<String, String> {
    read_theme_file_capped_typed(path).map_err(|err| match err {
        ThemeLoadError::NotFound => "主题文件不存在".to_string(),
        ThemeLoadError::Invalid(msg) => msg,
        ThemeLoadError::Io(io_err) => format!("读取主题文件失败: {io_err}"),
    })
}

pub fn load_custom_theme_by_slug_detailed(
    dir: &Path,
    slug: &str,
) -> Result<ValidatedCustomTheme, ThemeLoadError> {
    let path = theme_file_path(dir, slug)
        .ok_or_else(|| ThemeLoadError::Invalid("主题 id 无效".to_string()))?;
    let raw = read_theme_file_capped_typed(&path)?;
    let validated = validate_theme_json(&raw).map_err(ThemeLoadError::Invalid)?;
    // Guard against mismatched file name vs manifest id.
    if validated.manifest.id != slug {
        return Err(ThemeLoadError::Invalid("主题 id 与文件名不匹配".to_string()));
    }
    Ok(validated)
}

pub fn load_custom_theme_by_slug(dir: &Path, slug: &str) -> Option<ValidatedCustomTheme> {
    load_custom_theme_by_slug_detailed(dir, slug).ok()
}

fn collect_valid_theme_slugs_in_dir(dir: &Path) -> Result<Vec<String>, String> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("读取自定义主题目录失败: {err}")),
    };
    let mut slugs = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|err| format!("遍历自定义主题目录失败: {err}"))?;
        let path = entry.path();
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if !ext.eq_ignore_ascii_case("json") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_valid_theme_slug(stem) {
            continue;
        }
        let file_type = entry
            .file_type()
            .map_err(|err| format!("读取自定义主题 {stem} 元信息失败: {err}"))?;
        if file_type.is_dir() {
            continue;
        }
        if file_type.is_symlink() {
            match fs::metadata(&path) {
                Ok(meta) if meta.is_file() => {}
                Ok(_) => continue,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(format!("读取自定义主题 {stem} 元信息失败: {err}")),
            }
        } else if !file_type.is_file() {
            continue;
        }
        slugs.push(stem.to_string());
    }
    Ok(slugs)
}

pub fn list_custom_themes_in_dir_result(dir: &Path) -> Result<Vec<InstalledCustomTheme>, String> {
    let slugs = collect_valid_theme_slugs_in_dir(dir)?;
    let mut items = Vec::new();
    for stem in slugs {
        match load_custom_theme_by_slug_detailed(dir, &stem) {
            Ok(validated) => items.push(validated.into_installed()),
            Err(ThemeLoadError::NotFound | ThemeLoadError::Invalid(_)) => continue,
            Err(ThemeLoadError::Io(err)) => {
                return Err(format!("读取自定义主题 {stem} 失败: {err}"));
            }
        }
    }
    items.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(items)
}

#[cfg(test)]
pub fn list_custom_themes_in_dir(dir: &Path) -> Vec<InstalledCustomTheme> {
    list_custom_themes_in_dir_result(dir).unwrap_or_default()
}

fn count_existing_valid_theme_ids(dir: &Path) -> Result<HashSet<String>, String> {
    Ok(collect_valid_theme_slugs_in_dir(dir)?.into_iter().collect())
}

fn is_retryable_rename_error(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        return true;
    }
    matches!(err.raw_os_error(), Some(5 | 32 | 33))
}

fn write_file_atomic(path: &Path, content: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        "{}.{}.tmp",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("theme.json"),
        Uuid::new_v4().simple()
    );
    let tmp_path = path.with_file_name(tmp_name);
    if let Err(err) = fs::write(&tmp_path, content) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    const BACKOFF_MS: [u64; 4] = [15, 30, 60, 100];
    let mut last_err = None;
    for attempt in 0..=BACKOFF_MS.len() {
        match fs::rename(&tmp_path, path) {
            Ok(()) => return Ok(()),
            Err(err) => {
                let retryable = is_retryable_rename_error(&err);
                last_err = Some(err);
                if !retryable || attempt == BACKOFF_MS.len() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(BACKOFF_MS[attempt]));
            }
        }
    }
    let _ = fs::remove_file(&tmp_path);
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::other("atomic rename failed without error details")
    }))
}

pub fn preview_custom_theme_in_dir(dir: &Path, raw_json: &str) -> Result<CustomThemePreview, String> {
    let validated = validate_theme_json(raw_json)?;
    let target = theme_file_path(dir, &validated.manifest.id)
        .ok_or_else(|| "主题 id 无效".to_string())?;
    let will_overwrite = target.is_file();
    Ok(validated.into_preview(will_overwrite))
}

pub fn import_custom_theme_in_dir(
    dir: &Path,
    raw_json: &str,
) -> Result<InstalledCustomTheme, String> {
    let validated = validate_theme_json(raw_json)?;
    let target = theme_file_path(dir, &validated.manifest.id)
        .ok_or_else(|| "主题 id 无效".to_string())?;
    let is_overwrite = target.is_file();
    if !is_overwrite {
        let existing = count_existing_valid_theme_ids(dir)?;
        if existing.len() >= MAX_INSTALLED_THEMES {
            return Err(format!(
                "已安装的自定义主题数量已达上限（最多 {MAX_INSTALLED_THEMES} 个），请先删除不需要的主题"
            ));
        }
    }
    write_file_atomic(&target, validated.canonical_json.as_bytes())
        .map_err(|err| format!("写入主题文件失败: {err}"))?;
    Ok(validated.into_installed())
}

pub fn delete_custom_theme_in_dir(dir: &Path, id_or_palette: &str) -> Result<String, String> {
    let slug = custom_theme_slug(id_or_palette)
        .or_else(|| is_valid_theme_slug(id_or_palette.trim()).then_some(id_or_palette.trim()))
        .ok_or_else(|| "无效的自定义主题 ID".to_string())?;
    let target = theme_file_path(dir, slug).ok_or_else(|| "无效的自定义主题 ID".to_string())?;
    if !target.exists() {
        return Err(format!("自定义主题 {slug} 不存在"));
    }
    fs::remove_file(&target).map_err(|err| format!("删除自定义主题失败: {err}"))?;
    Ok(slug.to_string())
}

pub fn background_color_for_custom_theme(dir: &Path, slug: &str, is_light: bool) -> Option<tauri::window::Color> {
    let validated = load_custom_theme_by_slug(dir, slug)?;
    let variant = if is_light {
        validated.manifest.light.as_ref()
    } else {
        validated.manifest.dark.as_ref()
    }?;
    let hex = variant
        .colors
        .get("shell_bg")
        .or_else(|| variant.colors.get("pane_bg"))?;
    parse_color_strict(hex).ok().map(Rgba::to_tauri_color)
}

/// Maps a user-facing template base to one of the built-in palettes that ship
/// a starter template; unknown values fall back to the default palette.
pub fn template_base(base: &str) -> &'static str {
    let trimmed = base.trim();
    BUILTIN_PALETTE_IDS
        .iter()
        .copied()
        .find(|id| id.eq_ignore_ascii_case(trimmed))
        .unwrap_or("default")
}

/// Suggested file name for an exported starter template.
pub fn template_file_name(base: &str) -> String {
    match template_base(base) {
        "default" => "my-custom-theme.antlane-theme.json".to_string(),
        other => format!("my-{other}-theme.antlane-theme.json"),
    }
}

/// Returns `(slug, canonical_json)` for an installed custom theme so it can be
/// shared as-is. Accepts either the bare slug or the `custom:<slug>` palette id.
pub fn export_custom_theme_json_in_dir(dir: &Path, id: &str) -> Result<(String, String), String> {
    let trimmed = id.trim();
    let slug = custom_theme_slug(trimmed)
        .or_else(|| is_valid_theme_slug(trimmed).then_some(trimmed))
        .ok_or_else(|| "主题 id 无效".to_string())?;
    match load_custom_theme_by_slug_detailed(dir, slug) {
        Ok(theme) => Ok((slug.to_string(), theme.canonical_json)),
        Err(ThemeLoadError::NotFound) => Err(format!("未找到自定义主题：{slug}")),
        Err(ThemeLoadError::Invalid(msg)) => Err(format!("自定义主题文件无效：{msg}")),
        Err(ThemeLoadError::Io(err)) => Err(format!("读取自定义主题失败：{err}")),
    }
}

pub fn build_theme_template_json(base: &str) -> String {
    let (id, name, desc, dark_colors, light_colors, dark_shadow, light_shadow) = match template_base(base) {
        "atelier" => (
            "my-atelier-theme",
            "My Atelier Theme",
            "Starter template based on Antlane Atelier palette.",
            vec![
                ("shell_bg", "#0e0f12"),
                ("pane_bg", "#141519"),
                ("card_bg", "#191a1f"),
                ("card_hover", "#222328"),
                ("input_bg", "#111216"),
                ("icon_badge_bg", "#26272b"),
                ("nav_active_bg", "#282a30"),
                ("nav_hover_bg", "#222328"),
                ("seg_track_bg", "#0f1013"),
                ("seg_active_bg", "#303136"),
                ("border", "#333439"),
                ("border_strong", "#4a4b50"),
                ("divider", "#292a2e"),
                ("text", "#edeef0"),
                ("text_secondary", "#cfd1d6"),
                ("muted", "#a9adb7"),
                ("accent", "#e2bb81"),
                ("accent_hover", "#f0cb97"),
                ("accent_fg", "#1d1913"),
                ("ok", "#87c4aa"),
                ("info", "#90adc9"),
                ("warn", "#ff996c"),
                ("danger", "#ff848f"),
                ("proto_udp", "#c2acef"),
                ("target_host", "#e4b888"),
                ("toggle_off_bg", "#181b22"),
                ("toggle_off_border", "#686e7f"),
                ("toggle_off_knob", "#b2bac9"),
                ("tooltip_bg", "#23262e"),
                ("tooltip_border", "#4c515e"),
                ("tooltip_text", "#f6f7fa"),
            ],
            vec![
                ("shell_bg", "#e9eeeb"),
                ("pane_bg", "#f9fbf9"),
                ("card_bg", "#fcfdfb"),
                ("card_hover", "#e6ece8"),
                ("input_bg", "#fcfdfb"),
                ("icon_badge_bg", "#e7ede9"),
                ("nav_active_bg", "#d8e3dc"),
                ("nav_hover_bg", "#e0e7e2"),
                ("seg_track_bg", "#e6ebe7"),
                ("seg_active_bg", "#ffffff"),
                ("border", "#cdd7d1"),
                ("border_strong", "#afbeb5"),
                ("divider", "#dde4df"),
                ("text", "#16241e"),
                ("text_secondary", "#323f39"),
                ("muted", "#53615b"),
                ("accent", "#006c46"),
                ("accent_hover", "#075437"),
                ("accent_fg", "#ffffff"),
                ("ok", "#006c46"),
                ("info", "#425b52"),
                ("warn", "#9a4018"),
                ("danger", "#ac2943"),
                ("proto_udp", "#6d469a"),
                ("target_host", "#36634e"),
                ("toggle_off_bg", "#e0e7e2"),
                ("toggle_off_border", "#728379"),
                ("toggle_off_knob", "#53615b"),
                ("tooltip_bg", "#ffffff"),
                ("tooltip_border", "#cdd7d1"),
                ("tooltip_text", "#203229"),
            ],
            CardShadowPreset::Elevated,
            CardShadowPreset::Elevated,
        ),
        "spring" => (
            "my-spring-theme",
            "My Spring Festival Theme",
            "Starter template based on Antlane Spring Festival palette (colors only; ornaments stay built-in).",
            vec![
                ("shell_bg", "#140c0b"),
                ("pane_bg", "#1b1110"),
                ("card_bg", "#221615"),
                ("card_hover", "#2c1d1b"),
                ("input_bg", "#170f0e"),
                ("icon_badge_bg", "#2e1e1c"),
                ("nav_active_bg", "#33201d"),
                ("nav_hover_bg", "#2a1a18"),
                ("seg_track_bg", "#150d0c"),
                ("seg_active_bg", "#3a2622"),
                ("border", "#3d2a26"),
                ("border_strong", "#573d37"),
                ("divider", "#301f1c"),
                ("text", "#f5ece6"),
                ("text_secondary", "#dccfc7"),
                ("muted", "#b3a199"),
                ("accent", "#f0c36a"),
                ("accent_hover", "#f7d38a"),
                ("accent_fg", "#2a1a08"),
                ("ok", "#8fcfa4"),
                ("info", "#9db8d6"),
                ("warn", "#ff9a52"),
                ("danger", "#ff7a8a"),
                ("lane_proxy", "#f0c36a"),
                ("lane_direct", "#9db8d6"),
                ("lane_block", "#ff7a8a"),
                ("traffic_up", "#f0c36a"),
                ("traffic_down", "#9db8d6"),
                ("proto_udp", "#d2b2f2"),
                ("proto_dns", "#8fcfa4"),
                ("target_host", "#efc08a"),
                ("toggle_off_bg", "#1d1311"),
                ("toggle_off_border", "#7a625a"),
                ("toggle_off_knob", "#c4b0a7"),
                ("toggle_knob", "#2a1a08"),
                ("tooltip_bg", "#2e1e1c"),
                ("tooltip_border", "#5a403a"),
                ("tooltip_text", "#fbf3ee"),
            ],
            vec![
                ("shell_bg", "#f6e6da"),
                ("pane_bg", "#fdf8f2"),
                ("card_bg", "#fffcf7"),
                ("card_hover", "#f6ebe0"),
                ("input_bg", "#fffcf7"),
                ("icon_badge_bg", "#f5e7da"),
                ("nav_active_bg", "#f0d8c6"),
                ("nav_hover_bg", "#f1e0d2"),
                ("seg_track_bg", "#f3e5d8"),
                ("seg_active_bg", "#ffffff"),
                ("border", "#ead7c6"),
                ("border_strong", "#d9bfa9"),
                ("divider", "#f0e2d5"),
                ("text", "#2a1612"),
                ("text_secondary", "#4a2f27"),
                ("muted", "#6e534a"),
                ("accent", "#8a5300"),
                ("accent_hover", "#6f4200"),
                ("accent_fg", "#ffffff"),
                ("ok", "#1b6b44"),
                ("info", "#3d5a80"),
                ("warn", "#ab390b"),
                ("danger", "#b4232f"),
                ("lane_proxy", "#8a5300"),
                ("lane_direct", "#3d5a80"),
                ("lane_block", "#b4232f"),
                ("traffic_up", "#8a5300"),
                ("traffic_down", "#3d5a80"),
                ("proto_udp", "#7c3aed"),
                ("proto_dns", "#1b6b44"),
                ("target_host", "#8a4b14"),
                ("toggle_off_bg", "#f3e5d8"),
                ("toggle_off_border", "#a3877a"),
                ("toggle_off_knob", "#6e534a"),
                ("toggle_knob", "#ffffff"),
                ("tooltip_bg", "#ffffff"),
                ("tooltip_border", "#ead7c6"),
                ("tooltip_text", "#2a1612"),
            ],
            CardShadowPreset::Elevated,
            CardShadowPreset::Elevated,
        ),
        "eve" => (
            "my-eve-theme",
            "My New Year's Eve Theme",
            "Starter template based on Antlane New Year's Eve palette (colors only; ornaments stay built-in).",
            vec![
                ("shell_bg", "#080c1c"),
                ("pane_bg", "#0c1226"),
                ("card_bg", "#111833"),
                ("card_hover", "#18213f"),
                ("input_bg", "#0a0f22"),
                ("icon_badge_bg", "#1a2346"),
                ("nav_active_bg", "#1d2750"),
                ("nav_hover_bg", "#161e3d"),
                ("seg_track_bg", "#090e20"),
                ("seg_active_bg", "#222c58"),
                ("border", "#253055"),
                ("border_strong", "#36447a"),
                ("divider", "#1b2444"),
                ("text", "#eef1fa"),
                ("text_secondary", "#c8cfe4"),
                ("muted", "#9aa3c2"),
                ("accent", "#f2d28b"),
                ("accent_hover", "#f8e0a8"),
                ("accent_fg", "#1e1808"),
                ("ok", "#7fd6b0"),
                ("info", "#8fb4ff"),
                ("warn", "#ff9f5a"),
                ("danger", "#ff7b8c"),
                ("lane_proxy", "#f2d28b"),
                ("lane_direct", "#8fb4ff"),
                ("lane_block", "#ff7b8c"),
                ("traffic_up", "#f2d28b"),
                ("traffic_down", "#8fb4ff"),
                ("proto_udp", "#c9a7ff"),
                ("proto_dns", "#7fd6b0"),
                ("target_host", "#f0cf98"),
                ("toggle_off_bg", "#0f1530"),
                ("toggle_off_border", "#5d6893"),
                ("toggle_off_knob", "#aab3d4"),
                ("toggle_knob", "#1e1808"),
                ("tooltip_bg", "#1a2346"),
                ("tooltip_border", "#3a4880"),
                ("tooltip_text", "#f4f6fc"),
            ],
            vec![
                ("shell_bg", "#e9edf7"),
                ("pane_bg", "#f7f8fc"),
                ("card_bg", "#ffffff"),
                ("card_hover", "#edf0f8"),
                ("input_bg", "#ffffff"),
                ("icon_badge_bg", "#e8ecf6"),
                ("nav_active_bg", "#dbe2f3"),
                ("nav_hover_bg", "#e3e8f4"),
                ("seg_track_bg", "#e6eaf4"),
                ("seg_active_bg", "#ffffff"),
                ("border", "#d6dcec"),
                ("border_strong", "#b9c2dc"),
                ("divider", "#e4e8f2"),
                ("text", "#141a33"),
                ("text_secondary", "#353d5e"),
                ("muted", "#5a6385"),
                ("accent", "#263d8f"),
                ("accent_hover", "#1d3075"),
                ("accent_fg", "#ffffff"),
                ("ok", "#146e4c"),
                ("info", "#1e669e"),
                ("warn", "#994e0a"),
                ("danger", "#b82738"),
                ("lane_proxy", "#263d8f"),
                ("lane_direct", "#1e669e"),
                ("lane_block", "#b82738"),
                ("traffic_up", "#263d8f"),
                ("traffic_down", "#1e669e"),
                ("proto_udp", "#6d3fc0"),
                ("proto_dns", "#146e4c"),
                ("target_host", "#7a5410"),
                ("toggle_off_bg", "#e6eaf4"),
                ("toggle_off_border", "#8790b0"),
                ("toggle_off_knob", "#5a6385"),
                ("toggle_knob", "#ffffff"),
                ("tooltip_bg", "#ffffff"),
                ("tooltip_border", "#d6dcec"),
                ("tooltip_text", "#141a33"),
            ],
            CardShadowPreset::Elevated,
            CardShadowPreset::Elevated,
        ),
        _ => (
            "my-custom-theme",
            "My Custom Theme",
            "Starter template based on Antlane Default palette.",
            vec![
                ("shell_bg", "#1b1e1c"),
                ("pane_bg", "#151816"),
                ("card_bg", "#1b1f1c"),
                ("card_hover", "#222724"),
                ("input_bg", "#202522"),
                ("icon_badge_bg", "#252a27"),
                ("nav_active_bg", "#2e3430"),
                ("nav_hover_bg", "#242926"),
                ("seg_track_bg", "#151816"),
                ("seg_active_bg", "#2e3430"),
                ("border", "#2a302c"),
                ("border_strong", "#3a423d"),
                ("divider", "#232825"),
                ("text", "#e8ece9"),
                ("text_secondary", "#b4bdb7"),
                ("muted", "#848f88"),
                ("accent", "#38b778"),
                ("accent_hover", "#43c785"),
                ("accent_fg", "#0b1c13"),
                ("ok", "#38b778"),
                ("info", "#53b6e8"),
                ("warn", "#e5a93c"),
                ("danger", "#eb6a6a"),
                ("lane_proxy", "#38b778"),
                ("lane_direct", "#5aa9e6"),
                ("lane_block", "#e8794a"),
                ("traffic_up", "#f59e0b"),
                ("traffic_down", "#3b82f6"),
                ("proto_udp", "#a594d4"),
                ("proto_dns", "#5eb5b0"),
                ("target_host", "#e89c55"),
                ("toggle_off_bg", "#242926"),
                ("toggle_off_border", "#67716b"),
                ("toggle_off_knob", "#a9b2ac"),
                ("toggle_knob", "#0b1c13"),
                ("tooltip_bg", "#262b28"),
                ("tooltip_border", "#434b46"),
                ("tooltip_text", "#e2e7e4"),
            ],
            vec![
                ("shell_bg", "#eff2f0"),
                ("pane_bg", "#f7f9f8"),
                ("card_bg", "#ffffff"),
                ("card_hover", "#f3f6f4"),
                ("input_bg", "#ffffff"),
                ("icon_badge_bg", "#eef2ef"),
                ("nav_active_bg", "#e1e7e3"),
                ("nav_hover_bg", "#e8ece9"),
                ("seg_track_bg", "#eef2ef"),
                ("seg_active_bg", "#ffffff"),
                ("border", "#dde3df"),
                ("border_strong", "#c5cec8"),
                ("divider", "#e9eeeb"),
                ("text", "#161b18"),
                ("text_secondary", "#424d46"),
                ("muted", "#657169"),
                ("accent", "#189958"),
                ("accent_hover", "#14844b"),
                ("accent_fg", "#ffffff"),
                ("ok", "#189958"),
                ("info", "#0369a1"),
                ("warn", "#b45309"),
                ("danger", "#dc2626"),
                ("lane_proxy", "#189958"),
                ("lane_direct", "#1f7fc4"),
                ("lane_block", "#d0602e"),
                ("traffic_up", "#d97706"),
                ("traffic_down", "#2563eb"),
                ("proto_udp", "#6d5cae"),
                ("proto_dns", "#207470"),
                ("target_host", "#b45309"),
                ("toggle_off_bg", "#edf1ee"),
                ("toggle_off_border", "#8a948e"),
                ("toggle_off_knob", "#5f6a63"),
                ("toggle_knob", "#ffffff"),
                ("tooltip_bg", "#ffffff"),
                ("tooltip_border", "#cfd7d2"),
                ("tooltip_text", "#1b221e"),
            ],
            CardShadowPreset::None,
            CardShadowPreset::Subtle,
        ),
    };

    let manifest = CustomThemeManifest {
        schema_version: SCHEMA_VERSION,
        id: id.to_string(),
        name: name.to_string(),
        author: Some("Your Name".to_string()),
        version: Some("1.0.0".to_string()),
        license: Some("MIT".to_string()),
        description: Some(desc.to_string()),
        dark: Some(ThemeVariantManifest {
            colors: dark_colors
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            card_shadow: Some(dark_shadow),
            mica_tint: Some(DEFAULT_DARK_MICA_TINT),
        }),
        light: Some(ThemeVariantManifest {
            colors: light_colors
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            card_shadow: Some(light_shadow),
            mica_tint: Some(DEFAULT_LIGHT_MICA_TINT),
        }),
        texture: None,
    };

    serde_json::to_string_pretty(&manifest).expect("template serialization must succeed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "antlane_themes_test_{}_{}_{}",
            std::process::id(),
            nonce,
            label
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_png_bytes(width: u32, height: u32) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut out, width, height);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().unwrap();
            let pixels = vec![0u8; (width as usize) * (height as usize) * 4];
            writer.write_image_data(&pixels).unwrap();
        }
        out
    }

    fn make_webp_vp8x(width: u32, height: u32) -> Vec<u8> {
        let mut payload = [0u8; 10];
        let w = width - 1;
        let h = height - 1;
        payload[4..7].copy_from_slice(&w.to_le_bytes()[..3]);
        payload[7..10].copy_from_slice(&h.to_le_bytes()[..3]);
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&(12u32 + 10).to_le_bytes());
        out.extend_from_slice(b"WEBP");
        out.extend_from_slice(b"VP8X");
        out.extend_from_slice(&10u32.to_le_bytes());
        out.extend_from_slice(&payload);
        out
    }

    fn make_webp_vp8l(width: u32, height: u32) -> Vec<u8> {
        let w = (width - 1) & 0x3FFF;
        let h = (height - 1) & 0x3FFF;
        let bits = w | (h << 14);
        let mut payload = vec![0x2F];
        payload.extend_from_slice(&bits.to_le_bytes());
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&(12u32 + payload.len() as u32).to_le_bytes());
        out.extend_from_slice(b"WEBP");
        out.extend_from_slice(b"VP8L");
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&payload);
        out
    }

    fn make_webp_vp8_lossy(width: u32, height: u32) -> Vec<u8> {
        let mut payload = vec![0x00, 0x00, 0x00, 0x9D, 0x01, 0x2A];
        payload.extend_from_slice(&(width as u16).to_le_bytes());
        payload.extend_from_slice(&(height as u16).to_le_bytes());
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&(12u32 + payload.len() as u32).to_le_bytes());
        out.extend_from_slice(b"WEBP");
        out.extend_from_slice(b"VP8 ");
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&payload);
        out
    }

    #[test]
    fn slug_and_palette_id_validation() {
        assert!(is_valid_theme_slug("nord-frost"));
        assert!(is_valid_theme_slug("a"));
        assert!(is_valid_theme_slug("0-theme-99"));
        assert!(!is_valid_theme_slug(""));
        assert!(!is_valid_theme_slug("default"));
        assert!(!is_valid_theme_slug("atelier"));
        assert!(!is_valid_theme_slug("-leading-hyphen"));
        assert!(!is_valid_theme_slug("Upper"));
        assert!(!is_valid_theme_slug("../evil"));
        assert!(!is_valid_theme_slug(&"a".repeat(41)));

        assert!(is_valid_palette_id("default"));
        assert!(is_valid_palette_id("atelier"));
        assert!(is_valid_palette_id("spring"));
        assert!(is_valid_palette_id("eve"));
        assert!(is_valid_palette_id("custom:nord-frost"));
        // Built-in festive ids are not reserved slugs: pre-existing custom
        // packs named "spring" / "eve" keep loading under `custom:`.
        assert!(is_valid_theme_slug("spring"));
        assert!(is_valid_theme_slug("eve"));
        assert!(is_valid_palette_id("custom:spring"));
        assert!(is_valid_palette_id("custom:eve"));
        assert!(!is_valid_palette_id("Spring"));
        assert!(!is_valid_palette_id("custom:default"));
        assert!(!is_valid_palette_id("custom:atelier"));
        assert!(!is_valid_palette_id("custom:"));
        assert!(!is_valid_palette_id("custom:UPPER"));
        assert!(!is_valid_palette_id("evil"));
    }

    #[test]
    fn color_parsing_canonicalizes_and_rejects_injection() {
        assert_eq!(parse_color_strict("#abc").unwrap().to_canonical_hex(), "#aabbcc");
        assert_eq!(
            parse_color_strict("#1A2B3C").unwrap().to_canonical_hex(),
            "#1a2b3c"
        );
        assert_eq!(
            parse_color_strict("#1A2B3C80").unwrap().to_canonical_hex(),
            "#1a2b3c80"
        );
        assert_eq!(
            parse_color_strict("rgb(16, 32, 48)")
                .unwrap()
                .to_canonical_hex(),
            "#102030"
        );
        assert_eq!(
            parse_color_strict("rgba(255, 0, 128, 0.5)")
                .unwrap()
                .to_canonical_hex(),
            "#ff008080"
        );
        assert_eq!(
            parse_color_strict("rgba(255, 255, 255, 1)")
                .unwrap()
                .to_canonical_hex(),
            "#ffffff"
        );

        for bad in [
            "red",
            "#1234",
            "#12345",
            "#gggggg",
            "rgb(256, 0, 0)",
            "rgba(0, 0, 0, 1.5)",
            "var(--evil)",
            "url(https://evil.example/x.png)",
            "#fff; background: url(evil)",
            "rgb(0,0,0) !important",
        ] {
            assert!(parse_color_strict(bad).is_err(), "expected error for {bad}");
        }
    }

    #[test]
    fn texture_validation_png_webp_limits_and_svg_rejection() {
        let png_ok = make_png_bytes(16, 16);
        let url_ok = format!("{PNG_DATA_URL_PREFIX}{}", BASE64_STANDARD.encode(&png_ok));
        let canon = validate_and_canonicalize_texture(&url_ok).unwrap();
        assert!(canon.starts_with(PNG_DATA_URL_PREFIX));

        let webp_x = make_webp_vp8x(64, 32);
        let webp_l = make_webp_vp8l(128, 128);
        let webp_v = make_webp_vp8_lossy(256, 64);
        for bytes in [webp_x, webp_l, webp_v] {
            let url = format!("{WEBP_DATA_URL_PREFIX}{}", BASE64_STANDARD.encode(&bytes));
            let res = validate_and_canonicalize_texture(&url).unwrap();
            assert!(res.starts_with(WEBP_DATA_URL_PREFIX));
        }

        // > 1024px rejected for both PNG and WebP
        let png_big = make_png_bytes(1025, 16);
        let url_png_big = format!("{PNG_DATA_URL_PREFIX}{}", BASE64_STANDARD.encode(&png_big));
        assert!(validate_and_canonicalize_texture(&url_png_big).is_err());

        let webp_big = make_webp_vp8x(1025, 32);
        let url_webp_big = format!("{WEBP_DATA_URL_PREFIX}{}", BASE64_STANDARD.encode(&webp_big));
        assert!(validate_and_canonicalize_texture(&url_webp_big).is_err());

        // > 256 KB rejected
        let oversized = vec![0u8; MAX_TEXTURE_BYTES + 1];
        let url_oversized = format!("{PNG_DATA_URL_PREFIX}{}", BASE64_STANDARD.encode(&oversized));
        assert!(validate_and_canonicalize_texture(&url_oversized).is_err());

        // Magic byte mismatch rejected
        let fake_png = b"not a real png image";
        let url_fake = format!("{PNG_DATA_URL_PREFIX}{}", BASE64_STANDARD.encode(fake_png));
        assert!(validate_and_canonicalize_texture(&url_fake).is_err());

        // SVG & external URLs rejected
        assert!(validate_and_canonicalize_texture("data:image/svg+xml;base64,PHN2Zz4=").is_err());
        assert!(validate_and_canonicalize_texture("https://example.com/bg.png").is_err());
        assert!(validate_and_canonicalize_texture("http://example.com/bg.webp").is_err());
    }

    #[test]
    fn manifest_warnings_contrast_and_unknown_keys() {
        let json = serde_json::json!({
            "schema_version": 1,
            "id": "low-contrast-demo",
            "name": "Low Contrast",
            "unknown_top": 123,
            "dark": {
                "colors": {
                    "pane_bg": "#222222",
                    "card_bg": "#222222",
                    "text": "#333333",
                    "accent": "#444444",
                    "accent_fg": "#484848",
                    "future_token": "#ff00ff"
                },
                "card_shadow": "elevated",
                "mica_tint": 85
            }
        })
        .to_string();

        let validated = validate_theme_json(&json).unwrap();
        assert!(validated
            .warnings
            .iter()
            .any(|w| w.code == "unknown_top_level_key"));
        assert!(validated
            .warnings
            .iter()
            .any(|w| w.code == "unknown_color_token"));
        assert!(validated
            .warnings
            .iter()
            .any(|w| w.code == "low_contrast_text_pane"));
        assert!(validated
            .warnings
            .iter()
            .any(|w| w.code == "low_contrast_accent"));
        assert!(!validated.css.contains("future_token"));
        assert!(validated.css.contains(r#"html[data-palette="custom:low-contrast-demo"]"#));
    }

    #[test]
    fn import_overwrite_at_limit_and_delete_roundtrip() {
        let dir = unique_temp_dir("limit");
        for i in 0..MAX_INSTALLED_THEMES {
            let json = serde_json::json!({
                "schema_version": 1,
                "id": format!("theme-{i:02}"),
                "name": format!("Theme {i:02}"),
                "dark": { "colors": { "accent": "#44aa88" } }
            })
            .to_string();
            import_custom_theme_in_dir(&dir, &json).unwrap();
        }
        assert_eq!(list_custom_themes_in_dir(&dir).len(), MAX_INSTALLED_THEMES);

        // New theme beyond 32 rejected
        let extra = serde_json::json!({
            "schema_version": 1,
            "id": "theme-extra",
            "name": "Extra",
            "dark": { "colors": { "accent": "#ffaa00" } }
        })
        .to_string();
        assert!(import_custom_theme_in_dir(&dir, &extra).is_err());

        // Overwriting existing theme succeeds even at 32
        let overwrite = serde_json::json!({
            "schema_version": 1,
            "id": "theme-05",
            "name": "Theme 05 Updated",
            "dark": { "colors": { "shell_bg": "#101218", "accent": "#77bbff" } }
        })
        .to_string();
        let preview = preview_custom_theme_in_dir(&dir, &overwrite).unwrap();
        assert!(preview.will_overwrite);
        let updated = import_custom_theme_in_dir(&dir, &overwrite).unwrap();
        assert_eq!(updated.name, "Theme 05 Updated");
        assert_eq!(
            background_color_for_custom_theme(&dir, "theme-05", false),
            Some(tauri::window::Color(0x10, 0x12, 0x18, 0xFF))
        );

        delete_custom_theme_in_dir(&dir, "custom:theme-05").unwrap();
        assert_eq!(list_custom_themes_in_dir(&dir).len(), MAX_INSTALLED_THEMES - 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn templates_are_valid_schema_v1() {
        for base in BUILTIN_PALETTE_IDS.iter().copied() {
            let tpl = build_theme_template_json(base);
            let validated = validate_theme_json(&tpl).unwrap();
            assert_eq!(validated.manifest.schema_version, SCHEMA_VERSION);
            assert!(validated.manifest.dark.is_some());
            assert!(validated.manifest.light.is_some());
            let unknown_warnings: Vec<_> = validated
                .warnings
                .iter()
                .filter(|w| w.code.starts_with("unknown_"))
                .collect();
            assert!(unknown_warnings.is_empty(), "unexpected unknown keys in {base}: {unknown_warnings:?}");
        }
    }

    #[test]
    fn template_base_and_file_names_cover_every_builtin_palette() {
        assert_eq!(template_base("default"), "default");
        assert_eq!(template_base(" Atelier "), "atelier");
        assert_eq!(template_base("SPRING"), "spring");
        assert_eq!(template_base("eve"), "eve");
        assert_eq!(template_base("custom:nord"), "default");
        assert_eq!(template_base("../evil"), "default");
        assert_eq!(template_file_name("default"), "my-custom-theme.antlane-theme.json");
        assert_eq!(template_file_name("atelier"), "my-atelier-theme.antlane-theme.json");
        assert_eq!(template_file_name("spring"), "my-spring-theme.antlane-theme.json");
        assert_eq!(template_file_name("eve"), "my-eve-theme.antlane-theme.json");
        let ids: Vec<String> = BUILTIN_PALETTE_IDS
            .iter()
            .map(|base| validate_theme_json(&build_theme_template_json(base)).unwrap().manifest.id)
            .collect();
        let mut unique = ids.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), ids.len(), "template ids must be distinct: {ids:?}");
    }

    /// Festive templates are hand-copied from the bundled stylesheets; keep them
    /// in sync so an exported starter really looks like the built-in palette.
    #[test]
    fn festive_templates_match_bundled_stylesheets() {
        let sources = [
            ("spring", include_str!("../../ui/src/spring.css")),
            ("eve", include_str!("../../ui/src/eve.css")),
        ];
        // Tokens the stylesheets derive from other tokens instead of declaring.
        let derived = [
            "lane_proxy", "lane_direct", "lane_block", "traffic_up", "traffic_down", "proto_dns",
            "toggle_knob",
        ];
        for (id, css) in sources {
            let manifest = validate_theme_json(&build_theme_template_json(id)).unwrap().manifest;
            for (mode, variant) in [("dark", manifest.dark.unwrap()), ("light", manifest.light.unwrap())] {
                let selector = format!("html[data-palette=\"{id}\"][data-theme=\"{mode}\"] {{");
                let start = css.find(&selector).unwrap_or_else(|| panic!("{id} {mode} block"));
                let block = &css[start..start + css[start..].find('}').unwrap()];
                let css_value = |name: &str| -> String {
                    let needle = format!("{name}:");
                    let at = block.find(&needle).unwrap_or_else(|| panic!("{id} {mode} {name}"));
                    block[at + needle.len()..].split(';').next().unwrap().trim().to_lowercase()
                };
                for (token, value) in &variant.colors {
                    let expected = match token.as_str() {
                        "shell_bg" => css_value(&format!("--{id}-shell")),
                        "lane_proxy" | "traffic_up" => css_value("--accent"),
                        "lane_direct" | "traffic_down" => css_value("--info"),
                        "lane_block" => css_value("--danger"),
                        "proto_dns" => css_value("--ok"),
                        "toggle_knob" => css_value("--accent-fg"),
                        other => css_value(&format!("--{}", other.replace('_', "-"))),
                    };
                    let expected = if expected == "#fff" { "#ffffff".to_string() } else { expected };
                    assert_eq!(value, &expected, "{id} {mode} template token {token}");
                }
                for token in derived {
                    assert!(variant.colors.contains_key(token), "{id} {mode} template missing {token}");
                }
            }
        }
    }

    #[test]
    fn export_custom_theme_returns_reimportable_canonical_json() {
        let dir = unique_temp_dir("export");
        let raw = serde_json::json!({
            "schema_version": 1,
            "id": "nord-frost",
            "name": "Nord Frost",
            "dark": { "colors": { "accent": "#88C0D0" } }
        })
        .to_string();
        import_custom_theme_in_dir(&dir, &raw).unwrap();

        for id in ["nord-frost", "custom:nord-frost", " nord-frost "] {
            let (slug, json) = export_custom_theme_json_in_dir(&dir, id).unwrap();
            assert_eq!(slug, "nord-frost");
            let reparsed = validate_theme_json(&json).unwrap();
            assert_eq!(reparsed.manifest.id, "nord-frost");
            assert_eq!(reparsed.canonical_json, json, "export must already be canonical");
        }
        assert!(export_custom_theme_json_in_dir(&dir, "missing-theme").is_err());
        assert!(export_custom_theme_json_in_dir(&dir, "../evil").is_err());
        assert!(export_custom_theme_json_in_dir(&dir, "spring").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    fn danger_fg_in_block(css: &str, theme_attr: &str) -> Option<String> {
        let marker = format!("[data-theme=\"{theme_attr}\"] {{");
        let start = css.find(&marker)?;
        let block = &css[start..start + css[start..].find('}')?];
        let at = block.find("--danger-fg:")?;
        Some(block[at + "--danger-fg:".len()..].split(';').next()?.trim().to_string())
    }

    /// Re-importing an exported festive template must keep danger-button hover
    /// labels as legible as the built-in palette (which pairs them with dark ink).
    #[test]
    fn exported_templates_keep_danger_button_hover_legible() {
        for base in BUILTIN_PALETTE_IDS.iter().copied() {
            let validated = validate_theme_json(&build_theme_template_json(base)).unwrap();
            let css = &validated.css;
            for (mode, variant, is_light) in [
                ("dark", validated.manifest.dark.as_ref().unwrap(), false),
                ("light", validated.manifest.light.as_ref().unwrap(), true),
            ] {
                let fg = danger_fg_in_block(css, mode)
                    .unwrap_or_else(|| panic!("{base} {mode} must emit --danger-fg"));
                let danger = parse_color_strict(&variant.colors["danger"]).unwrap();
                let card = parse_color_strict(&variant.colors["card_bg"]).unwrap();
                let ratio = contrast_ratio_over(parse_color_strict(&fg).unwrap(), danger, card);
                assert!(ratio >= 4.5, "{base} {mode} danger hover label {fg} is {ratio:.2}:1");
                assert_eq!(fg, danger_button_fg(variant, is_light));
                let mode_marker = format!("[data-theme=\"{mode}\"] {{");
                let start = css.find(&mode_marker).unwrap();
                let block = &css[start..start + css[start..].find('}').unwrap()];
                assert!(
                    block.contains("--danger-soft-pct: 10%;"),
                    "{base} {mode} must emit --danger-soft-pct: 10%;"
                );
            }
        }
        // Light danger tones flip to dark ink; deep ones keep the white default.
        let spring = validate_theme_json(&build_theme_template_json("spring")).unwrap();
        assert_eq!(danger_fg_in_block(&spring.css, "dark").as_deref(), Some(DANGER_FG_DARK_INK));
        assert_eq!(danger_fg_in_block(&spring.css, "light").as_deref(), Some(DANGER_FG_LIGHT_INK));
        let eve = validate_theme_json(&build_theme_template_json("eve")).unwrap();
        assert_eq!(danger_fg_in_block(&eve.css, "dark").as_deref(), Some(DANGER_FG_DARK_INK));
    }

    #[test]
    fn danger_fg_is_only_emitted_when_the_variant_overrides_danger() {
        let validated = validate_theme_json(
            &serde_json::json!({
                "schema_version": 1,
                "id": "accent-only",
                "name": "Accent Only",
                "dark": { "colors": { "accent": "#88c0d0" } }
            })
            .to_string(),
        )
        .unwrap();
        assert!(!validated.css.contains("--danger-fg"));
        assert!(!validated.css.contains("--danger-soft-pct"));
    }

    fn danger_variant(colors: &[(&str, &str)]) -> ThemeVariantManifest {
        ThemeVariantManifest {
            colors: colors
                .iter()
                .map(|(k, v)| (k.to_string(), parse_color_strict(v).unwrap().to_canonical_hex()))
                .collect(),
            card_shadow: None,
            mica_tint: None,
        }
    }

    fn worst_danger_contrast(variant: &ThemeVariantManifest, is_light: bool, ink: &str) -> f64 {
        let d = if is_light { DEFAULT_LIGHT_DANGER } else { DEFAULT_DARK_DANGER };
        let danger = resolve_token_rgba(Some(variant), "danger", d);
        let stack = resolve_surface_stack(variant, is_light);
        let fg = parse_color_strict(ink).unwrap();
        stack
            .control_surfaces()
            .iter()
            .map(|s| contrast_ratio_over(fg, danger, *s))
            .fold(f64::INFINITY, f64::min)
    }

    fn danger_warning_codes(mode: &str, colors: serde_json::Value) -> Vec<String> {
        let raw = serde_json::json!({
            "schema_version": 1,
            "id": "danger-probe",
            "name": "Danger Probe",
            mode: { "colors": colors }
        })
        .to_string();
        validate_theme_json(&raw)
            .unwrap()
            .warnings
            .into_iter()
            .map(|w| w.code)
            .filter(|c| c == "low_contrast_danger_fg")
            .collect()
    }

    /// Mid-luminance reds reach 4.5:1 with neither white nor #1a1a1a, but do with black.
    #[test]
    fn mid_luminance_danger_falls_back_to_pure_black() {
        for danger in ["#ff0000", "#e53935", "#ee3333"] {
            for is_light in [false, true] {
                let variant = danger_variant(&[("danger", danger)]);
                assert!(worst_danger_contrast(&variant, is_light, DANGER_FG_LIGHT_INK) < 4.5);
                assert!(worst_danger_contrast(&variant, is_light, DANGER_FG_DARK_INK) < 4.5);
                let (ink, ratio) = danger_button_fg_with_ratio(&variant, is_light);
                assert_eq!(ink, DANGER_FG_BLACK_INK, "{danger} light={is_light}");
                assert!(ratio >= 4.5, "{danger} light={is_light} black is {ratio:.2}:1");
            }
            let mode = "dark";
            assert!(danger_warning_codes(mode, serde_json::json!({ "danger": danger })).is_empty());
        }
        // Ordinary tones keep their usual ink instead of jumping to pure black.
        let deep = danger_variant(&[("danger", "#b4232f")]);
        assert_eq!(danger_button_fg(&deep, true), DANGER_FG_LIGHT_INK);
        let light = danger_variant(&[("danger", "#ff7a8a")]);
        assert_eq!(danger_button_fg(&light, false), DANGER_FG_DARK_INK);
    }

    /// Translucent cards/danger tones are composited through the real surface
    /// stack, including modal cards over the backdrop scrim.
    #[test]
    fn translucent_danger_uses_every_surface_and_warns_when_none_pass() {
        let colors = [("card_bg", "#ffffff33"), ("danger", "#b91c1ca6")];
        let variant = danger_variant(&colors);
        let stack = resolve_surface_stack(&variant, true);
        let danger = parse_color_strict("#b91c1ca6").unwrap();
        let dark = parse_color_strict(DANGER_FG_DARK_INK).unwrap();
        let white = parse_color_strict(DANGER_FG_LIGHT_INK).unwrap();
        // Inside a modal the scrim darkens the stack: white wins, dark ink fails.
        assert!(contrast_ratio_over(dark, danger, stack.modal_card) < 3.5);
        assert!(contrast_ratio_over(white, danger, stack.modal_card) > 5.0);
        // On the plain workspace the opposite holds.
        assert!(contrast_ratio_over(white, danger, stack.pane) < 4.0);

        let (ink, ratio) = danger_button_fg_with_ratio(&variant, true);
        assert_ne!(ink, DANGER_FG_DARK_INK, "dark ink fails inside modals");
        for candidate in [DANGER_FG_LIGHT_INK, DANGER_FG_DARK_INK, DANGER_FG_BLACK_INK] {
            assert!(
                ratio >= worst_danger_contrast(&variant, true, candidate) - 1e-9,
                "{ink} ({ratio:.2}) must have the best worst-case vs {candidate}"
            );
        }
        // No single label passes on every surface, so the author is told at import.
        assert!(ratio < 4.5);
        assert_eq!(
            danger_warning_codes(
                "light",
                serde_json::json!({ "card_bg": "#ffffff33", "danger": "#b91c1ca6" })
            ),
            vec!["low_contrast_danger_fg".to_string()]
        );
    }

    /// Theme manager rows are cards inside the modal card: a translucent card_bg
    /// stacks twice there, which must be part of the worst case.
    #[test]
    fn nested_modal_cards_are_part_of_the_danger_worst_case() {
        let variant = danger_variant(&[("card_bg", "#ffffff33"), ("danger", "#ff7a8a80")]);
        let stack = resolve_surface_stack(&variant, false);
        let danger = parse_color_strict("#ff7a8a80").unwrap();
        let white = parse_color_strict(DANGER_FG_LIGHT_INK).unwrap();
        let on = |surface: Rgba| contrast_ratio_over(white, danger, surface);
        // Single-layer surfaces pass; both nested cards drop below 4.5.
        for surface in [stack.pane, stack.card, stack.modal_card] {
            assert!(on(surface) >= 4.5, "single-layer surface {:.2}:1", on(surface));
        }
        assert!(on(stack.nested_modal_card) < 4.0, "nested {:.2}:1", on(stack.nested_modal_card));

        let (ink, ratio) = danger_button_fg_with_ratio(&variant, false);
        assert_eq!(ink, DANGER_FG_LIGHT_INK);
        let nested_worst = on(stack.nested_card).min(on(stack.nested_modal_card));
        assert!(nested_worst < 4.0, "nested worst {nested_worst:.2}:1");
        assert!((ratio - nested_worst).abs() < 1e-9, "worst case comes from a nested card ({ratio:.2}:1)");
        assert_eq!(
            danger_warning_codes(
                "dark",
                serde_json::json!({ "card_bg": "#ffffff33", "danger": "#ff7a8a80" })
            ),
            vec!["low_contrast_danger_fg".to_string()]
        );

        // Opaque cards collapse every nested surface onto the plain card.
        let opaque = danger_variant(&[("card_bg", "#221615"), ("danger", "#ff7a8a")]);
        let s = resolve_surface_stack(&opaque, false);
        assert_eq!(s.nested_card, s.card);
        assert_eq!(s.nested_modal_card, s.card);
    }

    /// Guards the modal-nested surface on its own: here it is the only surface
    /// that fails, so dropping it from `control_surfaces` would silence the warning.
    #[test]
    fn nested_modal_card_alone_can_trigger_the_danger_warning() {
        let colors = [("card_bg", "#00000033"), ("danger", "#ff666666")];
        let variant = danger_variant(&colors);
        let stack = resolve_surface_stack(&variant, true);
        let danger = parse_color_strict("#ff666666").unwrap();
        let black = parse_color_strict(DANGER_FG_BLACK_INK).unwrap();
        let on = |surface: Rgba| contrast_ratio_over(black, danger, surface);
        for (name, surface) in [
            ("pane", stack.pane),
            ("card", stack.card),
            ("modal_card", stack.modal_card),
            ("nested_card", stack.nested_card),
        ] {
            assert!(on(surface) >= 4.5, "{name} {:.2}:1", on(surface));
        }
        assert!(on(stack.nested_modal_card) < 4.5, "nested modal {:.2}:1", on(stack.nested_modal_card));

        let (_, ratio) = danger_button_fg_with_ratio(&variant, true);
        assert!(ratio < 4.5, "worst case must include the nested modal card ({ratio:.2}:1)");
        assert_eq!(
            danger_warning_codes(
                "light",
                serde_json::json!({ "card_bg": "#00000033", "danger": "#ff666666" })
            ),
            vec!["low_contrast_danger_fg".to_string()]
        );
    }

    #[test]
    fn write_file_atomic_replaces_existing_file_and_cleans_tmp_on_failure() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_themes_atomic_test_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("demo.json");
        write_file_atomic(&target, b"first").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "first");

        write_file_atomic(&target, b"second").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "second");

        // Replacing an existing directory must fail and leave no .tmp files behind
        let dir_target = dir.join("occupied-dir");
        fs::create_dir_all(&dir_target).unwrap();
        assert!(write_file_atomic(&dir_target, b"payload").is_err());
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|entry| entry.path().extension().and_then(|e| e.to_str()) == Some("tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover tmp files: {leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mica_nav_overrides_emitted_only_when_tokens_present() {
        let with_nav = serde_json::json!({
            "schema_version": 1,
            "id": "mica-nav-test",
            "name": "Mica Nav Test",
            "dark": {
                "colors": {
                    "nav_hover_bg": "#252936",
                    "nav_active_bg": "#32384a"
                }
            },
            "light": {
                "colors": {
                    "nav_hover_bg": "#dce2ec"
                }
            }
        })
        .to_string();
        let validated = validate_theme_json(&with_nav).unwrap();
        assert!(validated.css.contains(
            r#"html[data-palette="custom:mica-nav-test"][data-theme="dark"][data-mica="on"] .sidebar .nav-item:not(.active):hover"#
        ));
        assert!(!validated.css.contains(".sidebar .nav-item:hover"));
        assert!(validated.css.contains(
            r#"html[data-palette="custom:mica-nav-test"][data-theme="dark"][data-mica="on"] .sidebar .nav-item.active"#
        ));
        assert!(validated.css.contains(
            r#"html[data-palette="custom:mica-nav-test"][data-theme="light"][data-mica="on"] .sidebar .nav-item:not(.active):hover"#
        ));
        assert!(!validated.css.contains(
            r#"html[data-palette="custom:mica-nav-test"][data-theme="light"][data-mica="on"] .sidebar .nav-item.active"#
        ));

        let without_nav = serde_json::json!({
            "schema_version": 1,
            "id": "mica-no-nav",
            "name": "Mica No Nav",
            "dark": { "colors": { "accent": "#44aa88" } }
        })
        .to_string();
        let validated_no_nav = validate_theme_json(&without_nav).unwrap();
        assert!(!validated_no_nav.css.contains(".sidebar .nav-item:hover"));
        assert!(!validated_no_nav.css.contains(".sidebar .nav-item.active"));
    }

    #[test]
    fn translucent_accent_composites_over_card_bg_in_light_mode() {
        let json = serde_json::json!({
            "schema_version": 1,
            "id": "transparent-accent",
            "name": "Transparent Accent",
            "light": {
                "colors": {
                    "card_bg": "#ffffff",
                    "accent": "rgba(0, 0, 0, 0)",
                    "accent_fg": "#ffffff"
                }
            }
        })
        .to_string();
        let validated = validate_theme_json(&json).unwrap();
        let warning = validated
            .warnings
            .iter()
            .find(|w| w.code == "low_contrast_accent")
            .expect("transparent accent with white fg on white card must warn");
        assert!(
            warning.message.contains("1.00:1"),
            "expected ~1.00:1 contrast warning, got: {}",
            warning.message
        );
    }

    #[test]
    fn contrast_check_uses_pane_bg_as_shell_fallback_matching_css() {
        let json = serde_json::json!({
            "schema_version": 1,
            "id": "pane-shell-fallback",
            "name": "Pane Shell Fallback",
            "light": {
                "colors": {
                    "pane_bg": "#00000080",
                    "text": "#000000"
                }
            }
        })
        .to_string();
        let validated = validate_theme_json(&json).unwrap();
        assert!(validated.css.contains("--custom-shell: #00000080;"));
        let warning = validated
            .warnings
            .iter()
            .find(|w| w.code == "low_contrast_text_pane")
            .expect("black text over translucent black pane falling back as shell must warn");
        assert!(
            warning.message.contains("1.99:1") || warning.message.contains("2.00:1"),
            "expected ~1.99:1 contrast warning, got: {}",
            warning.message
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn transient_exclusive_lock_returns_io_error_instead_of_empty_list() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = std::env::temp_dir().join(format!(
            "antlane_themes_lock_test_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        let json = serde_json::json!({
            "schema_version": 1,
            "id": "locked-theme",
            "name": "Locked Theme",
            "dark": { "colors": { "accent": "#88c0d0" } }
        })
        .to_string();
        import_custom_theme_in_dir(&dir, &json).unwrap();
        let path = theme_file_path(&dir, "locked-theme").unwrap();

        let _lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&path)
            .unwrap();

        assert!(matches!(
            load_custom_theme_by_slug_detailed(&dir, "locked-theme"),
            Err(ThemeLoadError::Io(_))
        ));
        assert!(list_custom_themes_in_dir_result(&dir).is_err());

        drop(_lock);
        let items = list_custom_themes_in_dir_result(&dir).unwrap();
        assert_eq!(items.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_custom_themes_skips_directories_named_like_theme_files() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_themes_dir_skip_test_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(dir.join("not-a-theme.json")).unwrap();
        let json = serde_json::json!({
            "schema_version": 1,
            "id": "real-theme",
            "name": "Real Theme",
            "dark": { "colors": { "accent": "#44aa88" } }
        })
        .to_string();
        import_custom_theme_in_dir(&dir, &json).unwrap();

        let items = list_custom_themes_in_dir_result(&dir).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "real-theme");
        assert_eq!(count_existing_valid_theme_ids(&dir).unwrap().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
