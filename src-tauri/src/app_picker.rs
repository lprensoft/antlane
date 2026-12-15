use crate::process_picker::{
    collect_registered_windowsapps_root_prefixes,
    extract_registered_package_family_from_path_with_roots, is_protected_exe_lexical,
    normalize_exe_key, read_reg_sz_value,
};
use crate::rule_file_resolver::{
    extract_pfn_from_explorer_appsfolder_args, is_disallowed_generic_launcher,
    is_disallowed_shell_pfn, is_explorer_exe,
};
use antlane_common::{extract_package_family_from_folder_name, is_valid_package_family_name};
use quick_xml::escape::resolve_xml_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use windows::core::{Interface, GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{PROPERTYKEY, RPC_E_CHANGED_MODE, S_FALSE, S_OK};
use windows::Win32::System::Com::{
    CoInitializeEx, CoTaskMemFree, CoUninitialize, IBindCtx, COINIT_APARTMENTTHREADED,
};
use windows::Win32::UI::Shell::{
    BHID_EnumItems, IEnumShellItems, IShellItem, IShellItem2, SHCreateItemFromParsingName,
    SIGDN_NORMALDISPLAY, SIGDN_PARENTRELATIVEPARSING,
};
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    KEY_READ,
};

const MAX_MANIFEST_BYTES: u64 = 512 * 1024;
const MAX_REGISTRY_SUBKEYS: u32 = 2048;

// System.AppUserModel.ID: {9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}, pid 5
pub(crate) const PKEY_APPUSERMODEL_ID: PROPERTYKEY = PROPERTYKEY {
    fmtid: GUID::from_u128(0x9f4c2855_9f79_4b39_a8d0_e1d42de1d5f3),
    pid: 5,
};

// System.AppUserModel.PackageFamilyName: {9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}, pid 17
pub(crate) const PKEY_APPUSERMODEL_PACKAGE_FAMILY_NAME: PROPERTYKEY = PROPERTYKEY {
    fmtid: GUID::from_u128(0x9f4c2855_9f79_4b39_a8d0_e1d42de1d5f3),
    pid: 17,
};

// System.Link.TargetParsingPath: {B9B4B3FC-2B51-4A42-B5D8-324146AFCF25}, pid 2
pub(crate) const PKEY_LINK_TARGET_PARSING_PATH: PROPERTYKEY = PROPERTYKEY {
    fmtid: GUID::from_u128(0xb9b4b3fc_2b51_4a42_b5d8_324146afcf25),
    pid: 2,
};

// System.Link.Arguments: {436F2667-14E2-4FEB-B30A-146C53B5B674}, pid 100
pub(crate) const PKEY_LINK_ARGUMENTS: PROPERTYKEY = PROPERTYKEY {
    fmtid: GUID::from_u128(0x436f2667_14e2_4feb_b30a_146c53b5b674),
    pid: 100,
};

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InstalledAppKind {
    Msix,
    Desktop,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct InstalledAppInfo {
    pub id: String,
    pub display_name: String,
    pub kind: InstalledAppKind,
    pub package_family_name: Option<String>,
    pub exe_path: Option<String>,
    pub aumid: Option<String>,
    pub aumids: Vec<String>,
    pub is_hidden_entry: bool,
    pub aliases: Vec<String>,
}

struct ComGuard;

impl Drop for ComGuard {
    fn drop(&mut self) {
        unsafe {
            CoUninitialize();
        }
    }
}

struct PwstrGuard(PWSTR);

impl Drop for PwstrGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CoTaskMemFree(Some(self.0 .0 as *const c_void));
            }
        }
    }
}

struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

pub(crate) fn pwstr_to_string_and_free(pwstr: PWSTR) -> Option<String> {
    if pwstr.is_null() {
        return None;
    }
    let _guard = PwstrGuard(pwstr);
    let s = unsafe { pwstr.to_string() }.ok()?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub(crate) fn run_with_sta_com<T: Send + 'static>(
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

pub(crate) fn is_unc_path(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.starts_with("//") {
        return true;
    }
    if trimmed.starts_with(r"\\") {
        if trimmed
            .as_bytes()
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(br"\\?\UNC\"))
        {
            return true;
        }
        return !trimmed.starts_with(r"\\?\");
    }
    false
}

pub(crate) fn strip_local_verbatim_prefix(path: &str) -> &str {
    let trimmed = path.trim();
    trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\\.\"))
        .unwrap_or(trimmed)
}

pub(crate) fn is_drive_absolute_path(path: &str) -> bool {
    let clean = strip_local_verbatim_prefix(path);
    let b = clean.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

pub(crate) fn has_parent_traversal(path: &str) -> bool {
    path.replace('/', "\\").split('\\').any(|seg| seg == "..")
}

fn is_obvious_uninstaller_exe(path: &str) -> bool {
    let norm = normalize_exe_key(path);
    let Some(file_name) = norm.rsplit('\\').next() else {
        return false;
    };
    file_name == "msiexec.exe"
        || file_name.starts_with("unins")
        || file_name.starts_with("uninstall")
}

fn is_valid_application_id(app_id: &str) -> bool {
    !app_id.is_empty()
        && app_id.len() <= 64
        && app_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub(crate) fn extract_pfn_from_aumid(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (left, right) = trimmed.split_once('!')?;
    if !is_valid_application_id(right.trim()) {
        return None;
    }
    let candidate = left.trim().to_ascii_lowercase();
    if is_valid_package_family_name(&candidate) {
        Some(candidate)
    } else {
        None
    }
}

pub(crate) fn package_name_prefix_from_pfn(pfn: &str) -> String {
    pfn.rsplit_once('_')
        .map(|(prefix, _)| prefix.to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| pfn.to_string())
}

fn classify_apps_folder_entry(
    display_name: Option<&str>,
    parsing_name: Option<&str>,
    aumid: Option<&str>,
    pfn_prop: Option<&str>,
    link_target: Option<&str>,
    link_arguments: Option<&str>,
    wa_roots: &[String],
    exe_exists: impl Fn(&str) -> bool,
) -> Option<InstalledAppInfo> {
    let clean_display = display_name.map(str::trim).filter(|s| !s.is_empty());
    let clean_parsing = parsing_name.map(str::trim).filter(|s| !s.is_empty());
    let clean_aumid = aumid.map(str::trim).filter(|s| !s.is_empty());
    let clean_pfn = pfn_prop.map(str::trim).filter(|s| !s.is_empty());
    let clean_link = link_target.map(str::trim).filter(|s| !s.is_empty());
    let clean_args = link_arguments.map(str::trim).filter(|s| !s.is_empty());
    let has_args = clean_args.is_some();

    let resolved_pfn_base = clean_pfn
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| is_valid_package_family_name(s))
        .or_else(|| clean_aumid.and_then(extract_pfn_from_aumid))
        .or_else(|| clean_parsing.and_then(extract_pfn_from_aumid))
        .or_else(|| {
            clean_link
                .and_then(|p| extract_registered_package_family_from_path_with_roots(p, wa_roots))
        })
        .or_else(|| {
            clean_parsing
                .and_then(|p| extract_registered_package_family_from_path_with_roots(p, wa_roots))
        });

    let explorer_appsfolder_pfn = if resolved_pfn_base.is_none() {
        clean_link
            .or_else(|| clean_parsing.filter(|p| is_drive_absolute_path(p)))
            .filter(|p| {
                !is_unc_path(p)
                    && !has_parent_traversal(p)
                    && is_explorer_exe(&strip_local_verbatim_prefix(p).replace('/', "\\"))
            })
            .and_then(|_| clean_args.and_then(extract_pfn_from_explorer_appsfolder_args))
    } else {
        None
    };

    let resolved_via_explorer_appsfolder =
        resolved_pfn_base.is_none() && explorer_appsfolder_pfn.is_some();
    let resolved_pfn = resolved_pfn_base.or(explorer_appsfolder_pfn);

    if let Some(pfn) = resolved_pfn {
        if has_args && !resolved_via_explorer_appsfolder && is_disallowed_shell_pfn(&pfn) {
            return None;
        }
        let resolved_aumid = clean_aumid
            .map(str::to_string)
            .or_else(|| clean_parsing.filter(|p| p.contains('!')).map(str::to_string));
        let aumids = resolved_aumid.iter().cloned().collect();
        let label = clean_display
            .map(str::to_string)
            .unwrap_or_else(|| package_name_prefix_from_pfn(&pfn));
        return Some(InstalledAppInfo {
            id: format!("pfn:{pfn}"),
            display_name: label,
            kind: InstalledAppKind::Msix,
            package_family_name: Some(pfn),
            exe_path: None,
            aumid: resolved_aumid,
            aumids,
            is_hidden_entry: false,
            aliases: Vec::new(),
        });
    }

    let exe_candidate = clean_link.or_else(|| clean_parsing.filter(|p| is_drive_absolute_path(p)))?;
    if is_unc_path(exe_candidate) || has_parent_traversal(exe_candidate) {
        return None;
    }
    let clean_exe = strip_local_verbatim_prefix(exe_candidate).replace('/', "\\");
    if !is_drive_absolute_path(&clean_exe)
        || !clean_exe.to_ascii_lowercase().ends_with(".exe")
        || is_protected_exe_lexical(&clean_exe)
        || is_obvious_uninstaller_exe(&clean_exe)
        || is_disallowed_generic_launcher(&clean_exe, has_args)
        || !exe_exists(&clean_exe)
    {
        return None;
    }

    let label = clean_display.map(str::to_string).unwrap_or_else(|| {
        Path::new(&clean_exe)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&clean_exe)
            .to_string()
    });

    let aumid = clean_aumid.map(str::to_string);
    let aumids = aumid.iter().cloned().collect();
    Some(InstalledAppInfo {
        id: format!("exe:{}", normalize_exe_key(&clean_exe)),
        display_name: label,
        kind: InstalledAppKind::Desktop,
        package_family_name: None,
        exe_path: Some(clean_exe),
        aumid,
        aumids,
        is_hidden_entry: false,
        aliases: Vec::new(),
    })
}

fn enumerate_apps_folder(wa_roots: &[String]) -> Vec<InstalledAppInfo> {
    let roots = wa_roots.to_vec();
    run_with_sta_com(move || {
        let wide: Vec<u16> = "shell:AppsFolder"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let folder: IShellItem = unsafe {
            SHCreateItemFromParsingName::<PCWSTR, Option<&IBindCtx>, IShellItem>(
                PCWSTR(wide.as_ptr()),
                None,
            )
        }
        .ok()?;
        let enum_items: IEnumShellItems =
            unsafe { folder.BindToHandler(None, &BHID_EnumItems) }.ok()?;

        let mut out = Vec::new();
        loop {
            let mut batch: [Option<IShellItem>; 32] = Default::default();
            let batch_len = batch.len() as u32;
            let mut fetched: u32 = 0;
            let res = unsafe { enum_items.Next(&mut batch, Some(&mut fetched)) };
            if res.is_err() || fetched == 0 {
                break;
            }
            for item_opt in batch.into_iter().take(fetched as usize) {
                let Some(item) = item_opt else {
                    continue;
                };
                let Ok(item2) = item.cast::<IShellItem2>() else {
                    continue;
                };

                let display_name = unsafe { item.GetDisplayName(SIGDN_NORMALDISPLAY) }
                    .ok()
                    .and_then(pwstr_to_string_and_free);
                let parsing_name = unsafe { item.GetDisplayName(SIGDN_PARENTRELATIVEPARSING) }
                    .ok()
                    .and_then(pwstr_to_string_and_free);
                let aumid = unsafe { item2.GetString(&PKEY_APPUSERMODEL_ID) }
                    .ok()
                    .and_then(pwstr_to_string_and_free);
                let pfn_prop = unsafe { item2.GetString(&PKEY_APPUSERMODEL_PACKAGE_FAMILY_NAME) }
                    .ok()
                    .and_then(pwstr_to_string_and_free);
                let link_target = unsafe { item2.GetString(&PKEY_LINK_TARGET_PARSING_PATH) }
                    .ok()
                    .and_then(pwstr_to_string_and_free);
                let link_arguments = unsafe { item2.GetString(&PKEY_LINK_ARGUMENTS) }
                    .ok()
                    .and_then(pwstr_to_string_and_free);

                if let Some(info) = classify_apps_folder_entry(
                    display_name.as_deref(),
                    parsing_name.as_deref(),
                    aumid.as_deref(),
                    pfn_prop.as_deref(),
                    link_target.as_deref(),
                    link_arguments.as_deref(),
                    &roots,
                    |p| Path::new(p).is_file(),
                ) {
                    out.push(info);
                }
            }
            if fetched < batch_len {
                break;
            }
        }
        Some(out)
    })
    .unwrap_or_default()
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct FallbackManifestApp {
    id: Option<String>,
    display_name: Option<String>,
    hidden: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ParsedFallbackManifest {
    is_framework: bool,
    is_resource_package: bool,
    properties_display_name: Option<String>,
    apps: Vec<FallbackManifestApp>,
}

pub(crate) fn attr_ci(el: &BytesStart<'_>, attr_name: &str) -> Option<String> {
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

pub(crate) fn ends_with_ascii_ci(haystack: &str, suffix_lower: &str) -> bool {
    let hb = haystack.as_bytes();
    let sb = suffix_lower.as_bytes();
    hb.len() >= sb.len() && hb[hb.len() - sb.len()..].eq_ignore_ascii_case(sb)
}

pub(crate) fn is_usable_display_name(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    !lower.starts_with("ms-resource:") && !trimmed.starts_with("@{")
}

fn parse_fallback_manifest_str(content: &str) -> ParsedFallbackManifest {
    let mut reader = Reader::from_str(content);
    let mut out = ParsedFallbackManifest::default();
    let mut current_app: Option<FallbackManifestApp> = None;
    let mut in_properties = false;
    let mut active_prop_tag: Option<&'static str> = None;
    let mut text_buf = String::new();

    let handle_start_or_empty = |el: &BytesStart<'_>,
                                 is_empty: bool,
                                 out: &mut ParsedFallbackManifest,
                                 current_app: &mut Option<FallbackManifestApp>,
                                 in_properties: &mut bool,
                                 active_prop_tag: &mut Option<&'static str>,
                                 text_buf: &mut String| {
        let qname = el.name();
        let local = qname.local_name();
        let local_str: &str = local.as_ref();

        if local_str.eq_ignore_ascii_case("properties") {
            *in_properties = !is_empty;
            *active_prop_tag = None;
            return;
        }
        if local_str.eq_ignore_ascii_case("application") {
            if let Some(prev) = current_app.take() {
                out.apps.push(prev);
            }
            let id = attr_ci(el, "id")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let entry = FallbackManifestApp {
                id,
                display_name: None,
                hidden: false,
            };
            if is_empty {
                out.apps.push(entry);
            } else {
                *current_app = Some(entry);
            }
            return;
        }
        if ends_with_ascii_ci(local_str, "visualelements") {
            if let Some(entry) = current_app.as_mut() {
                if entry.display_name.is_none() {
                    entry.display_name = attr_ci(el, "displayname")
                        .map(|s| s.trim().to_string())
                        .filter(|s| is_usable_display_name(s));
                }
                if attr_ci(el, "applistentry")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("none"))
                {
                    entry.hidden = true;
                }
            }
            return;
        }
        if *in_properties && !is_empty {
            let matched = if local_str.eq_ignore_ascii_case("framework") {
                Some("framework")
            } else if local_str.eq_ignore_ascii_case("resourcepackage") {
                Some("resourcepackage")
            } else if local_str.eq_ignore_ascii_case("displayname") {
                Some("displayname")
            } else {
                None
            };
            if let Some(tag) = matched {
                text_buf.clear();
                *active_prop_tag = Some(tag);
            }
        }
    };

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref el)) => {
                handle_start_or_empty(
                    el,
                    false,
                    &mut out,
                    &mut current_app,
                    &mut in_properties,
                    &mut active_prop_tag,
                    &mut text_buf,
                );
            }
            Ok(Event::Empty(ref el)) => {
                handle_start_or_empty(
                    el,
                    true,
                    &mut out,
                    &mut current_app,
                    &mut in_properties,
                    &mut active_prop_tag,
                    &mut text_buf,
                );
            }
            Ok(Event::Text(ref e)) if active_prop_tag.is_some() => {
                text_buf.push_str(&e.xml10_content());
            }
            Ok(Event::CData(ref e)) if active_prop_tag.is_some() => {
                text_buf.push_str(&e.xml10_content());
            }
            Ok(Event::GeneralRef(ref e)) if active_prop_tag.is_some() => {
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
                    active_prop_tag = None;
                    text_buf.clear();
                } else if let Some(tag) = active_prop_tag {
                    let matches_end = local_str.eq_ignore_ascii_case(tag);
                    if matches_end {
                        let val = text_buf.trim();
                        match tag {
                            "framework" => {
                                if val.eq_ignore_ascii_case("true") {
                                    out.is_framework = true;
                                }
                            }
                            "resourcepackage" => {
                                if val.eq_ignore_ascii_case("true") {
                                    out.is_resource_package = true;
                                }
                            }
                            "displayname" => {
                                if out.properties_display_name.is_none()
                                    && is_usable_display_name(val)
                                {
                                    out.properties_display_name = Some(val.to_string());
                                }
                            }
                            _ => {}
                        }
                        active_prop_tag = None;
                        text_buf.clear();
                    }
                } else if local_str.eq_ignore_ascii_case("application") {
                    if let Some(entry) = current_app.take() {
                        out.apps.push(entry);
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    if let Some(entry) = current_app.take() {
        out.apps.push(entry);
    }

    out
}

fn read_manifest_file_capped(install_dir: &Path) -> Option<String> {
    let manifest_path = install_dir.join("AppxManifest.xml");
    let file = std::fs::File::open(manifest_path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > MAX_MANIFEST_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn parse_main_package_version(full_name: &str) -> Option<(u64, u64, u64, u64)> {
    let parts: Vec<&str> = full_name.trim().split('_').collect();
    if parts.len() < 5 {
        return None;
    }
    // Skip resource / split packages where ResourceId (second-to-last segment) is non-empty
    if !parts[parts.len() - 2].is_empty() {
        return None;
    }
    let mut ver_iter = parts[parts.len() - 4]
        .split('.')
        .map(|seg| seg.parse::<u64>().unwrap_or(0));
    Some((
        ver_iter.next().unwrap_or(0),
        ver_iter.next().unwrap_or(0),
        ver_iter.next().unwrap_or(0),
        ver_iter.next().unwrap_or(0),
    ))
}

#[derive(Debug, Clone)]
struct RegistryPackageCandidate {
    pfn: String,
    version: (u64, u64, u64, u64),
    install_dir: Option<PathBuf>,
    reg_display_name: Option<String>,
}

fn open_reg_subkey(root: HKEY, subkey: &str) -> Option<RegKeyGuard> {
    let wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc == ERROR_SUCCESS && !hkey.is_null() {
        Some(RegKeyGuard(hkey))
    } else {
        None
    }
}

fn enum_reg_subkey_names(hkey: HKEY) -> Vec<String> {
    let mut out = Vec::new();
    for index in 0u32..MAX_REGISTRY_SUBKEYS {
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                hkey,
                index,
                buf.as_mut_ptr(),
                &mut len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc == ERROR_SUCCESS && len > 0 {
            let name = String::from_utf16_lossy(&buf[..len as usize])
                .trim_end_matches('\0')
                .trim()
                .to_string();
            if !name.is_empty() {
                out.push(name);
            }
        }
    }
    out
}

fn manifest_path_to_install_dir(raw: &str) -> Option<PathBuf> {
    let p = PathBuf::from(raw.trim());
    if p.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("AppxManifest.xml"))
    {
        p.parent().map(Path::to_path_buf)
    } else if p.is_dir() {
        Some(p)
    } else {
        None
    }
}

fn resolve_install_dir_from_roots(full_name: &str, wa_roots: &[String]) -> Option<PathBuf> {
    for root in wa_roots {
        let candidate = Path::new(root.trim_end_matches('\\')).join(full_name);
        if candidate.is_dir() {
            return Some(candidate);
        }
    }
    None
}

fn record_registry_candidate(
    candidates: &mut HashMap<String, RegistryPackageCandidate>,
    seen_pfns: &HashSet<String>,
    full_name: String,
    install_dir: Option<PathBuf>,
    reg_display_name: Option<String>,
) {
    let Some(pfn) = extract_package_family_from_folder_name(&full_name) else {
        return;
    };
    if seen_pfns.contains(&pfn) {
        return;
    }
    let Some(version) = parse_main_package_version(&full_name) else {
        return;
    };
    let clean_reg_name = reg_display_name.filter(|s| is_usable_display_name(s));
    let next = RegistryPackageCandidate {
        pfn: pfn.clone(),
        version,
        install_dir,
        reg_display_name: clean_reg_name,
    };

    match candidates.get_mut(&pfn) {
        None => {
            candidates.insert(pfn, next);
        }
        Some(existing) => {
            let replace = next.version > existing.version
                || (next.version == existing.version
                    && existing.install_dir.is_none()
                    && next.install_dir.is_some());
            if replace {
                let merged_name = next.reg_display_name.or(existing.reg_display_name.take());
                let merged_dir = next.install_dir.or(existing.install_dir.take());
                *existing = RegistryPackageCandidate {
                    reg_display_name: merged_name,
                    install_dir: merged_dir,
                    ..next
                };
            } else {
                if existing.install_dir.is_none() {
                    existing.install_dir = next.install_dir;
                }
                if existing.reg_display_name.is_none() {
                    existing.reg_display_name = next.reg_display_name;
                }
            }
        }
    }
}

fn collect_registry_candidates(
    seen_pfns: &HashSet<String>,
    wa_roots: &[String],
) -> Vec<RegistryPackageCandidate> {
    let mut candidates: HashMap<String, RegistryPackageCandidate> = HashMap::new();

    // 1. Current user AppModel Repository packages
    const HKCU_REPO_KEY: &str =
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    if let Some(repo_key) = open_reg_subkey(HKEY_CURRENT_USER, HKCU_REPO_KEY) {
        for full_name in enum_reg_subkey_names(repo_key.0) {
            if let Some(pkg_key) = open_reg_subkey(repo_key.0, &full_name) {
                let install_dir = read_reg_sz_value(pkg_key.0, "PackageRootFolder")
                    .map(PathBuf::from)
                    .filter(|p| p.is_dir());
                let reg_display = read_reg_sz_value(pkg_key.0, "DisplayName");
                record_registry_candidate(
                    &mut candidates,
                    seen_pfns,
                    full_name,
                    install_dir,
                    reg_display,
                );
            }
        }
    }

    // 2. Machine-wide AppxAllUserStore\Applications
    const HKLM_ALL_USER_APPS: &str =
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications";
    if let Some(apps_key) = open_reg_subkey(HKEY_LOCAL_MACHINE, HKLM_ALL_USER_APPS) {
        for full_name in enum_reg_subkey_names(apps_key.0) {
            if let Some(pkg_key) = open_reg_subkey(apps_key.0, &full_name) {
                let install_dir = read_reg_sz_value(pkg_key.0, "Path")
                    .and_then(|p| manifest_path_to_install_dir(&p))
                    .filter(|p| p.is_dir())
                    .or_else(|| resolve_install_dir_from_roots(&full_name, wa_roots));
                record_registry_candidate(
                    &mut candidates,
                    seen_pfns,
                    full_name,
                    install_dir,
                    None,
                );
            }
        }
    }

    // 3. Per-SID entries under AppxAllUserStore\<SID> (helpful under Over-the-Shoulder UAC)
    const HKLM_ALL_USER_STORE: &str =
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore";
    if let Some(store_key) = open_reg_subkey(HKEY_LOCAL_MACHINE, HKLM_ALL_USER_STORE) {
        for sid in enum_reg_subkey_names(store_key.0) {
            if !sid.starts_with("S-1-5-21-") {
                continue;
            }
            if let Some(sid_key) = open_reg_subkey(store_key.0, &sid) {
                for full_name in enum_reg_subkey_names(sid_key.0) {
                    let install_dir = open_reg_subkey(sid_key.0, &full_name)
                        .and_then(|pkg_key| read_reg_sz_value(pkg_key.0, "Path"))
                        .and_then(|p| manifest_path_to_install_dir(&p))
                        .filter(|p| p.is_dir())
                        .or_else(|| resolve_install_dir_from_roots(&full_name, wa_roots));
                    record_registry_candidate(
                        &mut candidates,
                        seen_pfns,
                        full_name,
                        install_dir,
                        None,
                    );
                }
            }
        }
    }

    candidates.into_values().collect()
}

fn build_fallback_app_info(
    cand: &RegistryPackageCandidate,
    manifest: &ParsedFallbackManifest,
) -> Option<InstalledAppInfo> {
    if manifest.is_framework || manifest.is_resource_package || manifest.apps.is_empty() {
        return None;
    }

    let all_hidden = manifest.apps.iter().all(|a| a.hidden);
    let relevant_apps: Vec<&FallbackManifestApp> = if all_hidden {
        manifest.apps.iter().collect()
    } else {
        manifest.apps.iter().filter(|a| !a.hidden).collect()
    };

    let mut names_by_lower: HashMap<String, String> = HashMap::new();
    for app in &relevant_apps {
        if let Some(name) = app.display_name.as_deref() {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                names_by_lower
                    .entry(trimmed.to_lowercase())
                    .or_insert_with(|| trimmed.to_string());
            }
        }
    }

    let (display_name, aliases) = if !names_by_lower.is_empty() {
        let mut distinct: Vec<String> = names_by_lower.into_values().collect();
        distinct.sort_by(|a, b| {
            a.chars()
                .count()
                .cmp(&b.chars().count())
                .then_with(|| a.to_lowercase().cmp(&b.to_lowercase()))
                .then_with(|| a.cmp(b))
        });
        let mut iter = distinct.into_iter();
        let primary = iter
            .next()
            .unwrap_or_else(|| package_name_prefix_from_pfn(&cand.pfn));
        let mut rest: Vec<String> = iter.collect();
        rest.sort_by(|a, b| {
            a.to_lowercase()
                .cmp(&b.to_lowercase())
                .then_with(|| a.cmp(b))
        });
        (primary, rest)
    } else {
        let primary = manifest
            .properties_display_name
            .clone()
            .or_else(|| cand.reg_display_name.clone())
            .unwrap_or_else(|| package_name_prefix_from_pfn(&cand.pfn));
        (primary, Vec::new())
    };

    let mut aumids_by_lower: HashMap<String, String> = HashMap::new();
    for app in &relevant_apps {
        if let Some(app_id) = app.id.as_deref() {
            let trimmed_id = app_id.trim();
            if !trimmed_id.is_empty() {
                let full_aumid = format!("{}!{trimmed_id}", cand.pfn);
                aumids_by_lower
                    .entry(full_aumid.to_lowercase())
                    .or_insert(full_aumid);
            }
        }
    }
    let mut aumids: Vec<String> = aumids_by_lower.into_values().collect();
    aumids.sort_by(|a, b| {
        a.to_lowercase()
            .cmp(&b.to_lowercase())
            .then_with(|| a.cmp(b))
    });
    let aumid = aumids.first().cloned();

    Some(InstalledAppInfo {
        id: format!("pfn:{}", cand.pfn),
        display_name,
        kind: InstalledAppKind::Msix,
        package_family_name: Some(cand.pfn.clone()),
        exe_path: None,
        aumid,
        aumids,
        is_hidden_entry: all_hidden,
        aliases,
    })
}

fn enumerate_registry_msix_packages(
    seen_pfns: &HashSet<String>,
    wa_roots: &[String],
) -> Vec<InstalledAppInfo> {
    let candidates = collect_registry_candidates(seen_pfns, wa_roots);
    let mut out = Vec::with_capacity(candidates.len());
    for cand in candidates {
        let Some(install_dir) = cand.install_dir.as_deref() else {
            continue;
        };
        let Some(manifest_xml) = read_manifest_file_capped(install_dir) else {
            continue;
        };
        let parsed = parse_fallback_manifest_str(&manifest_xml);
        if let Some(info) = build_fallback_app_info(&cand, &parsed) {
            out.push(info);
        }
    }
    out
}

fn merge_and_dedup_installed_apps(
    primary: Vec<InstalledAppInfo>,
    fallback: Vec<InstalledAppInfo>,
) -> Vec<InstalledAppInfo> {
    let mut grouped: HashMap<String, Vec<InstalledAppInfo>> = HashMap::new();
    for item in primary {
        grouped.entry(item.id.clone()).or_default().push(item);
    }

    let mut out = Vec::with_capacity(grouped.len() + fallback.len());
    for (_, group) in grouped {
        let mut iter = group.into_iter();
        let Some(mut merged) = iter.next() else {
            continue;
        };

        let mut names_by_lower: HashMap<String, String> = HashMap::new();
        let mut record_name = |name: String| {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return;
            }
            names_by_lower
                .entry(trimmed.to_lowercase())
                .or_insert_with(|| trimmed.to_string());
        };
        record_name(std::mem::take(&mut merged.display_name));
        for alias in std::mem::take(&mut merged.aliases) {
            record_name(alias);
        }

        let mut aumids_by_lower: HashMap<String, String> = HashMap::new();
        let mut record_aumid = |raw: Option<String>| {
            let Some(val) = raw else {
                return;
            };
            let trimmed = val.trim();
            if trimmed.is_empty() {
                return;
            }
            aumids_by_lower
                .entry(trimmed.to_lowercase())
                .or_insert_with(|| trimmed.to_string());
        };
        record_aumid(std::mem::take(&mut merged.aumid));
        for a in std::mem::take(&mut merged.aumids) {
            record_aumid(Some(a));
        }

        for item in iter {
            record_name(item.display_name);
            for alias in item.aliases {
                record_name(alias);
            }
            record_aumid(item.aumid);
            for a in item.aumids {
                record_aumid(Some(a));
            }
            if !item.is_hidden_entry {
                merged.is_hidden_entry = false;
            }
        }

        let mut distinct_names: Vec<String> = names_by_lower.into_values().collect();
        distinct_names.sort_by(|a, b| {
            a.chars()
                .count()
                .cmp(&b.chars().count())
                .then_with(|| a.to_lowercase().cmp(&b.to_lowercase()))
                .then_with(|| a.cmp(b))
        });

        let mut names_iter = distinct_names.into_iter();
        merged.display_name = names_iter.next().unwrap_or_else(|| merged.id.clone());
        let mut aliases: Vec<String> = names_iter.collect();
        aliases.sort_by(|a, b| {
            a.to_lowercase()
                .cmp(&b.to_lowercase())
                .then_with(|| a.cmp(b))
        });
        merged.aliases = aliases;

        let mut aumids: Vec<String> = aumids_by_lower.into_values().collect();
        aumids.sort_by(|a, b| {
            a.to_lowercase()
                .cmp(&b.to_lowercase())
                .then_with(|| a.cmp(b))
        });
        merged.aumid = aumids.first().cloned();
        merged.aumids = aumids;

        out.push(merged);
    }

    let mut seen_ids: HashSet<String> = out.iter().map(|i| i.id.clone()).collect();
    for fb in fallback {
        if seen_ids.insert(fb.id.clone()) {
            out.push(fb);
        }
    }

    out.sort_by(|a, b| {
        let kind_rank = |k: InstalledAppKind| match k {
            InstalledAppKind::Msix => 0u8,
            InstalledAppKind::Desktop => 1u8,
        };
        a.display_name
            .to_lowercase()
            .cmp(&b.display_name.to_lowercase())
            .then_with(|| kind_rank(a.kind).cmp(&kind_rank(b.kind)))
            .then_with(|| a.id.cmp(&b.id))
    });

    out
}

pub fn list_installed_apps() -> Vec<InstalledAppInfo> {
    let wa_roots = collect_registered_windowsapps_root_prefixes();
    let primary = enumerate_apps_folder(&wa_roots);
    let mut seen_pfns = HashSet::with_capacity(primary.len());
    for item in &primary {
        if let Some(pfn) = item.package_family_name.as_deref() {
            seen_pfns.insert(pfn.to_ascii_lowercase());
        }
    }
    let fallback = enumerate_registry_msix_packages(&seen_pfns, &wa_roots);
    merge_and_dedup_installed_apps(primary, fallback)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_apps_folder_entry_handles_msix_desktop_and_exclusions() {
        let wa_roots = vec![r"c:\program files\windowsapps\".to_string()];

        // 1. MSIX via PFN property
        let msix_prop = classify_apps_folder_entry(
            Some("Claude"),
            Some("Claude_pzs8sxrjxfjjc!Claude"),
            Some("Claude_pzs8sxrjxfjjc!Claude"),
            Some("Claude_pzs8sxrjxfjjc"),
            None,
            None,
            &wa_roots,
            |_| true,
        )
        .expect("MSIX entry via PFN property");
        assert_eq!(msix_prop.kind, InstalledAppKind::Msix);
        assert_eq!(msix_prop.id, "pfn:claude_pzs8sxrjxfjjc");
        assert_eq!(
            msix_prop.package_family_name.as_deref(),
            Some("claude_pzs8sxrjxfjjc")
        );
        assert_eq!(msix_prop.exe_path, None);
        assert_eq!(msix_prop.aumid.as_deref(), Some("Claude_pzs8sxrjxfjjc!Claude"));
        assert!(!msix_prop.is_hidden_entry);

        // 2. MSIX via AUMID / parsing name `pfn!app_id` without explicit PFN property
        let msix_aumid = classify_apps_folder_entry(
            Some("Windows Terminal"),
            Some("Microsoft.WindowsTerminal_8wekyb3d8bbwe!App"),
            None,
            None,
            None,
            None,
            &wa_roots,
            |_| true,
        )
        .expect("MSIX entry via pfn!app_id");
        assert_eq!(msix_aumid.kind, InstalledAppKind::Msix);
        assert_eq!(
            msix_aumid.package_family_name.as_deref(),
            Some("microsoft.windowsterminal_8wekyb3d8bbwe")
        );

        // 3. MSIX via WindowsApps link target
        let msix_path = classify_apps_folder_entry(
            Some("Codex"),
            None,
            None,
            None,
            Some(r"C:\Program Files\WindowsApps\openai.codex_1.0.0.0_x64__2p2nqsd0c76g0\Codex.exe"),
            None,
            &wa_roots,
            |_| true,
        )
        .expect("MSIX entry via WindowsApps path");
        assert_eq!(msix_path.kind, InstalledAppKind::Msix);
        assert_eq!(
            msix_path.package_family_name.as_deref(),
            Some("openai.codex_2p2nqsd0c76g0")
        );

        // 4. Win32 desktop app with custom AUMID + link target
        let desktop_aumid = classify_apps_folder_entry(
            Some("Cursor"),
            Some("Cursor.AppUserModelId"),
            Some("Cursor.AppUserModelId"),
            None,
            Some(r"C:\Users\alice\AppData\Local\Programs\cursor\Cursor.exe"),
            None,
            &wa_roots,
            |p| p.ends_with("Cursor.exe"),
        )
        .expect("Desktop entry with custom AUMID");
        assert_eq!(desktop_aumid.kind, InstalledAppKind::Desktop);
        assert_eq!(
            desktop_aumid.id,
            r"exe:c:\users\alice\appdata\local\programs\cursor\cursor.exe"
        );
        assert_eq!(
            desktop_aumid.exe_path.as_deref(),
            Some(r"C:\Users\alice\AppData\Local\Programs\cursor\Cursor.exe")
        );
        assert_eq!(desktop_aumid.package_family_name, None);

        // 5. Win32 desktop app via parsing path directly
        let desktop_parsing = classify_apps_folder_entry(
            Some("Thunder"),
            Some(r"C:\Program Files (x86)\Thunder\Thunder.exe"),
            None,
            None,
            None,
            None,
            &wa_roots,
            |_| true,
        )
        .expect("Desktop entry via parsing path");
        assert_eq!(desktop_parsing.kind, InstalledAppKind::Desktop);

        // 6. Exclusions: .html, UNC, uninstallers, antlane.exe, missing exe
        assert!(classify_apps_folder_entry(
            Some("Python Manuals"),
            Some(r"C:\Python315\Doc\html\index.html"),
            None,
            None,
            Some(r"C:\Python315\Doc\html\index.html"),
            None,
            &wa_roots,
            |_| true,
        )
        .is_none());

        assert!(classify_apps_folder_entry(
            Some("Remote Share"),
            Some(r"\\fileserver\share\app.exe"),
            None,
            None,
            Some(r"\\fileserver\share\app.exe"),
            None,
            &wa_roots,
            |_| true,
        )
        .is_none());

        assert!(classify_apps_folder_entry(
            Some("Uninstall App"),
            Some(r"C:\Program Files\Demo\unins000.exe"),
            None,
            None,
            Some(r"C:\Program Files\Demo\unins000.exe"),
            None,
            &wa_roots,
            |_| true,
        )
        .is_none());

        assert!(classify_apps_folder_entry(
            Some("Antlane"),
            Some(r"C:\Program Files\Antlane\antlane.exe"),
            None,
            None,
            Some(r"C:\Program Files\Antlane\antlane.exe"),
            None,
            &wa_roots,
            |_| true,
        )
        .is_none());

        assert!(classify_apps_folder_entry(
            Some("Ghost App"),
            Some(r"C:\Missing\app.exe"),
            None,
            None,
            Some(r"C:\Missing\app.exe"),
            None,
            &wa_roots,
            |_| false,
        )
        .is_none());
    }

    #[test]
    fn classify_apps_folder_entry_excludes_generic_launchers_with_arguments() {
        let wa_roots = vec![r"c:\program files\windowsapps\".to_string()];

        // cmd.exe with arguments (e.g. Developer Command Prompt / Anaconda Prompt) must be excluded.
        assert!(classify_apps_folder_entry(
            Some("Developer Command Prompt for VS"),
            Some(r"C:\Windows\System32\cmd.exe"),
            None,
            None,
            Some(r"C:\Windows\System32\cmd.exe"),
            Some(r#"/k "C:\Program Files\VS\Common7\Tools\VsDevCmd.bat""#),
            &wa_roots,
            |_| true,
        )
        .is_none());

        // Bare cmd.exe without arguments remains selectable.
        let bare_cmd = classify_apps_folder_entry(
            Some("Command Prompt"),
            Some(r"C:\Windows\System32\cmd.exe"),
            None,
            None,
            Some(r"C:\Windows\System32\cmd.exe"),
            None,
            &wa_roots,
            |_| true,
        )
        .expect("bare cmd.exe without args should be allowed");
        assert_eq!(bare_cmd.kind, InstalledAppKind::Desktop);

        // powershell.exe / pwsh.exe with arguments must be excluded, bare allowed.
        assert!(classify_apps_folder_entry(
            Some("Developer PowerShell for VS"),
            Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            None,
            None,
            Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            Some(r#"-NoExit -Command "& { Import-Module dev.dll }""#),
            &wa_roots,
            |_| true,
        )
        .is_none());
        assert!(classify_apps_folder_entry(
            Some("PowerShell Script"),
            Some(r"C:\Program Files\PowerShell\7\pwsh.exe"),
            None,
            None,
            Some(r"C:\Program Files\PowerShell\7\pwsh.exe"),
            Some("-File C:\\demo.ps1"),
            &wa_roots,
            |_| true,
        )
        .is_none());
        assert!(classify_apps_folder_entry(
            Some("Windows PowerShell"),
            Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            None,
            None,
            Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            None,
            &wa_roots,
            |_| true,
        )
        .is_some());

        // explorer.exe is excluded whether bare or with non-AppsFolder args,
        // unless its argument targets `shell:AppsFolder\<pfn>!<app_id>`.
        assert!(classify_apps_folder_entry(
            Some("File Explorer"),
            Some(r"C:\Windows\explorer.exe"),
            None,
            None,
            Some(r"C:\Windows\explorer.exe"),
            None,
            &wa_roots,
            |_| true,
        )
        .is_none());
        assert!(classify_apps_folder_entry(
            Some("Open Downloads"),
            Some(r"C:\Windows\explorer.exe"),
            None,
            None,
            Some(r"C:\Windows\explorer.exe"),
            Some(r"/root,C:\Users\alice\Downloads"),
            &wa_roots,
            |_| true,
        )
        .is_none());
        let explorer_msix = classify_apps_folder_entry(
            Some("Claude"),
            Some(r"C:\Windows\explorer.exe"),
            None,
            None,
            Some(r"C:\Windows\explorer.exe"),
            Some(r"shell:AppsFolder\Claude_pzs8sxrjxfjjc!Claude"),
            &wa_roots,
            |_| true,
        )
        .expect("explorer.exe shell:AppsFolder launcher should resolve to MSIX PFN");
        assert_eq!(explorer_msix.kind, InstalledAppKind::Msix);
        assert_eq!(
            explorer_msix.package_family_name.as_deref(),
            Some("claude_pzs8sxrjxfjjc")
        );

        // Other generic system launchers are excluded unconditionally.
        for (name, path) in [
            ("RunDLL", r"C:\Windows\System32\rundll32.exe"),
            ("MSI Installer", r"C:\Windows\System32\msiexec.exe"),
            ("HTA Host", r"C:\Windows\System32\mshta.exe"),
            ("WScript", r"C:\Windows\System32\wscript.exe"),
            ("CScript", r"C:\Windows\System32\cscript.exe"),
        ] {
            assert!(
                classify_apps_folder_entry(
                    Some(name),
                    Some(path),
                    None,
                    None,
                    Some(path),
                    Some("arg1"),
                    &wa_roots,
                    |_| true,
                )
                .is_none(),
                "{name} must be excluded"
            );
        }

        // PowerShell MSIX with script args must be excluded; without args allowed.
        assert!(classify_apps_folder_entry(
            Some("PS Script Wrapper"),
            Some("Microsoft.PowerShell_8wekyb3d8bbwe!App"),
            Some("Microsoft.PowerShell_8wekyb3d8bbwe!App"),
            Some("Microsoft.PowerShell_8wekyb3d8bbwe"),
            None,
            Some("-File script.ps1"),
            &wa_roots,
            |_| true,
        )
        .is_none());
        assert!(classify_apps_folder_entry(
            Some("PowerShell 7"),
            Some("Microsoft.PowerShell_8wekyb3d8bbwe!App"),
            Some("Microsoft.PowerShell_8wekyb3d8bbwe!App"),
            Some("Microsoft.PowerShell_8wekyb3d8bbwe"),
            None,
            None,
            &wa_roots,
            |_| true,
        )
        .is_some());
    }

    #[test]
    fn parse_fallback_manifest_handles_visibility_frameworks_and_resources() {
        let cand = RegistryPackageCandidate {
            pfn: "openai.codex_2p2nqsd0c76g0".into(),
            version: (1, 2, 3, 0),
            install_dir: None,
            reg_display_name: Some("Codex Reg".into()),
        };

        // Visible app with usable VisualElements DisplayName
        let visible_xml = r#"
        <Package>
          <Properties>
            <DisplayName>ms-resource:AppDisplayName</DisplayName>
          </Properties>
          <Applications>
            <Application Id="Codex" Executable="Codex.exe">
              <uap:VisualElements DisplayName="Codex" />
            </Application>
          </Applications>
        </Package>"#;
        let visible_parsed = parse_fallback_manifest_str(visible_xml);
        let visible_info =
            build_fallback_app_info(&cand, &visible_parsed).expect("visible app should build");
        assert_eq!(visible_info.display_name, "Codex");
        assert!(!visible_info.is_hidden_entry);
        assert_eq!(
            visible_info.aumid.as_deref(),
            Some("openai.codex_2p2nqsd0c76g0!Codex")
        );

        // Hidden AppListEntry="none" app with ms-resource everywhere falls back to reg_display_name
        let hidden_xml = r#"
        <Package>
          <Properties>
            <DisplayName>@{Pkg?ms-resource://str}</DisplayName>
          </Properties>
          <Applications>
            <Application Id="Helper" Executable="Helper.exe">
              <uap:VisualElements DisplayName="ms-resource:HelperName" AppListEntry="none" />
            </Application>
          </Applications>
        </Package>"#;
        let hidden_parsed = parse_fallback_manifest_str(hidden_xml);
        let hidden_info =
            build_fallback_app_info(&cand, &hidden_parsed).expect("hidden app should build");
        assert_eq!(hidden_info.display_name, "Codex Reg");
        assert!(hidden_info.is_hidden_entry);

        // Framework package must be skipped
        let fw_xml = r#"
        <Package>
          <Properties><Framework>true</Framework></Properties>
          <Applications><Application Id="App" /></Applications>
        </Package>"#;
        assert!(build_fallback_app_info(&cand, &parse_fallback_manifest_str(fw_xml)).is_none());

        // Resource package must be skipped
        let res_xml = r#"
        <Package>
          <Properties><ResourcePackage>true</ResourcePackage></Properties>
          <Applications><Application Id="App" /></Applications>
        </Package>"#;
        assert!(build_fallback_app_info(&cand, &parse_fallback_manifest_str(res_xml)).is_none());

        // Package with no <Application> elements must be skipped
        let no_app_xml = r#"
        <Package>
          <Properties><DisplayName>Codec Pack</DisplayName></Properties>
          <Applications />
        </Package>"#;
        assert!(build_fallback_app_info(&cand, &parse_fallback_manifest_str(no_app_xml)).is_none());

        // Fallback to package name prefix when both manifest & registry display names are ms-resource
        let cand_no_reg = RegistryPackageCandidate {
            reg_display_name: None,
            ..cand.clone()
        };
        let ms_res_xml = r#"
        <Package>
          <Properties><DisplayName>ms-resource:Name</DisplayName></Properties>
          <Applications>
            <Application Id="App">
              <uap:VisualElements DisplayName="ms-resource:AppName" />
            </Application>
          </Applications>
        </Package>"#;
        let fallback_info =
            build_fallback_app_info(&cand_no_reg, &parse_fallback_manifest_str(ms_res_xml))
                .expect("fallback name");
        assert_eq!(fallback_info.display_name, "openai.codex");

        // Multi-entry manifest preserves other visible entry names as aliases and all visible AUMIDs
        let multi_xml = r#"
        <Package>
          <Properties><DisplayName>Suite</DisplayName></Properties>
          <Applications>
            <Application Id="Viewer">
              <uap:VisualElements DisplayName="Viewer" />
            </Application>
            <Application Id="Editor">
              <uap:VisualElements DisplayName="Editor" />
            </Application>
            <Application Id="Helper">
              <uap:VisualElements DisplayName="Helper" AppListEntry="none" />
            </Application>
          </Applications>
        </Package>"#;
        let multi_info =
            build_fallback_app_info(&cand, &parse_fallback_manifest_str(multi_xml))
                .expect("multi-entry manifest should build");
        assert_eq!(multi_info.display_name, "Editor");
        assert_eq!(multi_info.aliases, vec!["Viewer"]);
        assert!(!multi_info.is_hidden_entry);
        assert_eq!(
            multi_info.aumids,
            vec![
                "openai.codex_2p2nqsd0c76g0!Editor",
                "openai.codex_2p2nqsd0c76g0!Viewer",
            ]
        );
        assert_eq!(
            multi_info.aumid.as_deref(),
            Some("openai.codex_2p2nqsd0c76g0!Editor")
        );
    }

    #[test]
    fn unregistered_windowsapps_path_is_not_classified_as_msix() {
        let wa_roots = vec![r"c:\program files\windowsapps\".to_string()];
        let unregistered = classify_apps_folder_entry(
            Some("Example App"),
            Some(r"E:\WindowsApps\Example_1.2.3.0_x64__pzs8sxrjxfjjc\app\Example.exe"),
            None,
            None,
            Some(r"E:\WindowsApps\Example_1.2.3.0_x64__pzs8sxrjxfjjc\app\Example.exe"),
            None,
            &wa_roots,
            |_| true,
        )
        .expect("unregistered WindowsApps path should fall back to Desktop exe");
        assert_eq!(unregistered.kind, InstalledAppKind::Desktop);
        assert_eq!(unregistered.package_family_name, None);
        assert_eq!(
            unregistered.exe_path.as_deref(),
            Some(r"E:\WindowsApps\Example_1.2.3.0_x64__pzs8sxrjxfjjc\app\Example.exe")
        );
    }

    #[test]
    fn multibyte_chinese_paths_do_not_panic_in_unc_check_or_classification() {
        assert!(!is_unc_path(r"\\?\C:\应用\demo.exe"));
        assert!(is_unc_path(r"\\nas\共享\demo.exe"));
        assert!(is_unc_path(r"\\?\UNC\nas\共享\demo.exe"));
        assert!(is_unc_path(r"\\?\unc\nas\共享\demo.exe"));

        let wa_roots = vec![r"c:\program files\windowsapps\".to_string()];
        let local_cn = classify_apps_folder_entry(
            Some("演示应用"),
            Some(r"\\?\C:\应用\demo.exe"),
            None,
            None,
            Some(r"\\?\C:\应用\demo.exe"),
            None,
            &wa_roots,
            |_| true,
        )
        .expect("local verbatim Chinese path should be Desktop entry");
        assert_eq!(local_cn.kind, InstalledAppKind::Desktop);
        assert_eq!(local_cn.exe_path.as_deref(), Some(r"C:\应用\demo.exe"));

        assert!(classify_apps_folder_entry(
            Some("共享应用"),
            Some(r"\\nas\共享\demo.exe"),
            None,
            None,
            Some(r"\\nas\共享\demo.exe"),
            None,
            &wa_roots,
            |_| true,
        )
        .is_none());
    }

    #[test]
    fn merge_and_dedup_preserves_aliases_and_picks_deterministic_primary_name() {
        let primary = vec![
            InstalledAppInfo {
                id: r"exe:c:\windows\system32\cmd.exe".into(),
                display_name: "Developer Command Prompt for VS".into(),
                kind: InstalledAppKind::Desktop,
                package_family_name: None,
                exe_path: Some(r"C:\Windows\System32\cmd.exe".into()),
                aumid: Some("Microsoft.VS.DevCmd".into()),
                aumids: vec!["Microsoft.VS.DevCmd".into()],
                is_hidden_entry: false,
                aliases: Vec::new(),
            },
            InstalledAppInfo {
                id: r"exe:c:\windows\system32\cmd.exe".into(),
                display_name: "Node.js command prompt".into(),
                kind: InstalledAppKind::Desktop,
                package_family_name: None,
                exe_path: Some(r"C:\Windows\System32\cmd.exe".into()),
                aumid: Some("Node.CmdPrompt".into()),
                aumids: vec!["Node.CmdPrompt".into()],
                is_hidden_entry: false,
                aliases: Vec::new(),
            },
            InstalledAppInfo {
                id: r"exe:c:\windows\system32\cmd.exe".into(),
                display_name: "命令提示符".into(),
                kind: InstalledAppKind::Desktop,
                package_family_name: None,
                exe_path: Some(r"C:\Windows\System32\cmd.exe".into()),
                aumid: Some("Microsoft.Windows.Cmd".into()),
                aumids: vec!["Microsoft.Windows.Cmd".into()],
                is_hidden_entry: false,
                aliases: Vec::new(),
            },
            InstalledAppInfo {
                id: r"exe:c:\windows\system32\cmd.exe".into(),
                display_name: "命令提示符".into(),
                kind: InstalledAppKind::Desktop,
                package_family_name: None,
                exe_path: Some(r"C:\Windows\System32\cmd.exe".into()),
                aumid: Some("microsoft.windows.cmd".into()),
                aumids: Vec::new(),
                is_hidden_entry: false,
                aliases: Vec::new(),
            },
            InstalledAppInfo {
                id: "pfn:microsoft.powerautomatedesktop_8wekyb3d8bbwe".into(),
                display_name: "Power Automate Troubleshooter".into(),
                kind: InstalledAppKind::Msix,
                package_family_name: Some("microsoft.powerautomatedesktop_8wekyb3d8bbwe".into()),
                exe_path: None,
                aumid: Some("Microsoft.PowerAutomateDesktop_8wekyb3d8bbwe!Troubleshooter".into()),
                aumids: vec!["Microsoft.PowerAutomateDesktop_8wekyb3d8bbwe!Troubleshooter".into()],
                is_hidden_entry: false,
                aliases: Vec::new(),
            },
            InstalledAppInfo {
                id: "pfn:microsoft.powerautomatedesktop_8wekyb3d8bbwe".into(),
                display_name: "Power Automate".into(),
                kind: InstalledAppKind::Msix,
                package_family_name: Some("microsoft.powerautomatedesktop_8wekyb3d8bbwe".into()),
                exe_path: None,
                aumid: Some("Microsoft.PowerAutomateDesktop_8wekyb3d8bbwe!App".into()),
                aumids: vec!["Microsoft.PowerAutomateDesktop_8wekyb3d8bbwe!App".into()],
                is_hidden_entry: false,
                aliases: Vec::new(),
            },
        ];

        let merged = merge_and_dedup_installed_apps(primary, Vec::new());
        assert_eq!(merged.len(), 2);

        let pa = merged
            .iter()
            .find(|i| i.kind == InstalledAppKind::Msix)
            .expect("merged MSIX item");
        assert_eq!(pa.display_name, "Power Automate");
        assert_eq!(pa.aliases, vec!["Power Automate Troubleshooter"]);
        assert_eq!(
            pa.aumid.as_deref(),
            Some("Microsoft.PowerAutomateDesktop_8wekyb3d8bbwe!App")
        );
        assert_eq!(
            pa.aumids,
            vec![
                "Microsoft.PowerAutomateDesktop_8wekyb3d8bbwe!App",
                "Microsoft.PowerAutomateDesktop_8wekyb3d8bbwe!Troubleshooter",
            ]
        );

        let cmd = merged
            .iter()
            .find(|i| i.kind == InstalledAppKind::Desktop)
            .expect("merged Desktop item");
        assert_eq!(cmd.display_name, "命令提示符");
        assert_eq!(
            cmd.aliases,
            vec!["Developer Command Prompt for VS", "Node.js command prompt"]
        );
        assert_eq!(
            cmd.aumids,
            vec![
                "Microsoft.VS.DevCmd",
                "Microsoft.Windows.Cmd",
                "Node.CmdPrompt",
            ]
        );
    }

    #[test]
    fn list_installed_apps_returns_deduplicated_sorted_entries() {
        let items = list_installed_apps();
        let mut seen_ids = HashSet::new();
        for item in &items {
            assert!(
                seen_ids.insert(item.id.clone()),
                "duplicate installed app id: {}",
                item.id
            );
            assert!(!item.display_name.trim().is_empty());
            match item.kind {
                InstalledAppKind::Msix => {
                    let pfn = item
                        .package_family_name
                        .as_deref()
                        .expect("MSIX item must carry package_family_name");
                    assert!(
                        is_valid_package_family_name(pfn),
                        "invalid package_family_name: {pfn}"
                    );
                    assert_eq!(item.exe_path, None);
                }
                InstalledAppKind::Desktop => {
                    let exe = item
                        .exe_path
                        .as_deref()
                        .expect("Desktop item must carry exe_path");
                    assert!(exe.to_ascii_lowercase().ends_with(".exe"));
                    assert!(!is_protected_exe_lexical(exe));
                    assert_eq!(item.package_family_name, None);
                }
            }
        }
    }
}
