use crate::engine::{
    harden_program_data_dir, harden_program_data_path, is_script_wrapper_target,
    migrate_legacy_external_proxy_rules, validate_rule_target,
    PASSWORD_MASK,
};
use crate::mihomo::{
    extract_custom_rule_target, is_loopback_host_str, is_valid_rule_target_input,
    validate_custom_rules, validate_dns_config,
};
use crate::mihomo_profiles::{
    now_unix_ms, sanitize_home_page_url, sanitize_profile_name, validate_http_url,
    validate_user_agent, MihomoProfileRegistry, MAX_PROFILES, MAX_SUBSCRIPTION_YAML_BYTES,
};
use crate::mihomo_templates::{
    extract_and_validate_routing_template_yaml, find_builtin_template, is_builtin_template_id,
    sanitize_template_description, sanitize_template_name, RoutingTemplateRegistry,
    MAX_ROUTING_TEMPLATES,
};
use crate::presets::{
    materialize_app_config_from_preset, materialize_mihomo_config_from_preset,
    strip_pending_selection_auth_in_registry,
};
use antlane_common::{
    custom_proxy_mihomo_name, is_cross_profile_mihomo_name,
    normalize_and_validate_direct_bypass_config, normalize_and_validate_exit_guard,
    normalize_and_validate_flow_target_criteria, normalize_and_validate_process_filter,
    normalize_and_validate_split_lanes, parse_cross_profile_node_mihomo_name,
    parse_custom_proxy_mihomo_name, AppConfig, AppRule, AutomationConfig, BackupEnvelopeInfo,
    BackupPreview, BackupUiPrefs, BackupWarning, ConfigPreset, CustomListenerConfig,
    DefaultAppPolicy, DirectBypassConfig, DnsEnhancedMode, DnsProxyScope, ExitGuardAction,
    GroupSelectionsState, MihomoConfig, MihomoLogLevel, MihomoMode, MihomoProfile,
    MixedDefaultPolicy, PresetRegistry, ProfileSourceType, ProxyServerConfig, RoutingTemplate,
    RoutingTemplateKind, RuleAction, SplitLaneTarget, SystemUpdaterProxyConfig,
    BUILTIN_MIHOMO_PROXY_ID, CUSTOM_LISTENER_PREFIX, CUSTOM_PROXY_MIHOMO_PREFIX,
    DEFAULT_PRESET_ID, MAX_CUSTOM_LISTENERS, MAX_PRESETS, MAX_PRESET_NAME_CHARS,
    MIXED_PORT_LISTENER_NAME, SPLIT_DIRECT_LISTENER_NAME, SYSTEM_UPDATER_LISTENER_NAME,
};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use tracing::warn;
use uuid::Uuid;
use windows_sys::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptDecrypt, BCryptDeriveKeyPBKDF2, BCryptDestroyKey,
    BCryptEncrypt, BCryptGenRandom, BCryptGenerateSymmetricKey, BCryptGetProperty,
    BCryptOpenAlgorithmProvider, BCryptSetProperty, BCRYPT_AES_ALGORITHM, BCRYPT_ALG_HANDLE,
    BCRYPT_ALG_HANDLE_HMAC_FLAG, BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO,
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION, BCRYPT_CHAINING_MODE, BCRYPT_KEY_HANDLE,
    BCRYPT_OBJECT_LENGTH, BCRYPT_SHA256_ALGORITHM, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};
use zeroize::Zeroizing;

pub const BACKUP_FORMAT_ID: &str = "antlane-backup";
pub const CURRENT_BACKUP_SCHEMA_VERSION: u32 = 6;
pub const MIN_READER_SCHEMA_VERSION: u32 = 1;
pub const TLS_PROXY_MIN_READER_SCHEMA_VERSION: u32 = 2;
pub const MULTI_PROTOCOL_PROXY_MIN_READER_SCHEMA_VERSION: u32 = 4;
pub const CUSTOM_PROXY_GROUP_MIN_READER_SCHEMA_VERSION: u32 = 5;
pub const CUSTOM_PROXY_GROUP_SOURCES_MIN_READER_SCHEMA_VERSION: u32 = 6;
pub const BACKUP_PBKDF2_ITERATIONS: u32 = 310_000;
pub const MIN_PBKDF2_ITERATIONS: u32 = 100_000;
pub const MAX_PBKDF2_ITERATIONS: u32 = 1_000_000;
pub const MAX_BACKUP_JSON_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_DECOMPRESSED_BACKUP_BYTES: usize = 32 * 1024 * 1024;
pub const MIN_PASSPHRASE_CHARS: usize = 6;
pub const MAX_PASSPHRASE_BYTES: usize = 1024;
pub const MAX_IMPORT_PROXIES: usize = 256;
pub const MAX_IMPORT_RULES: usize = 2000;
pub const ROLLBACK_BACKUP_KEEP: usize = 3;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;
const MAX_UNKNOWN_FIELD_REPORT: usize = 25;
const STATUS_AUTH_TAG_MISMATCH: i32 = 0xC000_A002u32 as i32;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupCryptoMeta {
    kdf: String,
    iterations: u32,
    salt_b64: String,
    cipher: String,
    nonce_b64: String,
    tag_b64: String,
    compression: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupEnvelope {
    format: String,
    schema_version: u32,
    min_reader_schema: u32,
    app_version: String,
    exported_at_ms: u64,
    encrypted: bool,
    includes_secrets: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    crypto: Option<BackupCryptoMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ciphertext_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    payload: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BackupProfilesPayload {
    #[serde(default)]
    pub active_profile_id: Option<Uuid>,
    #[serde(default)]
    pub items: Vec<MihomoProfile>,
    #[serde(default)]
    pub yaml_files: HashMap<Uuid, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BackupRoutingTemplatesPayload {
    #[serde(default)]
    pub active_template_id: Option<Uuid>,
    #[serde(default)]
    pub items: Vec<RoutingTemplate>,
    #[serde(default)]
    pub yaml_files: HashMap<Uuid, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupPayload {
    app_config: AppConfig,
    mihomo_config: MihomoConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profiles: Option<BackupProfilesPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    routing_templates: Option<BackupRoutingTemplatesPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    presets: Option<PresetRegistry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    automation: Option<AutomationConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ui_prefs: Option<BackupUiPrefs>,
}

#[derive(Debug)]
pub struct PreparedBackupImport {
    pub preview: BackupPreview,
    pub app_config: AppConfig,
    pub mihomo_config: MihomoConfig,
    pub profiles: Option<BackupProfilesPayload>,
    pub routing_templates: Option<BackupRoutingTemplatesPayload>,
    pub presets: PresetRegistry,
    pub automation: AutomationConfig,
    pub ui_prefs: Option<BackupUiPrefs>,
}

struct BcryptAlgHandle(BCRYPT_ALG_HANDLE);

impl Drop for BcryptAlgHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                BCryptCloseAlgorithmProvider(self.0, 0);
            }
        }
    }
}

struct BcryptKeyHandle(BCRYPT_KEY_HANDLE);

impl Drop for BcryptKeyHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                BCryptDestroyKey(self.0);
            }
        }
    }
}

fn nt_ok(status: i32, op: &str) -> Result<()> {
    if status >= 0 {
        Ok(())
    } else {
        Err(anyhow!("{op} 失败 (NTSTATUS 0x{:08X})", status as u32))
    }
}

fn random_bytes(len: usize) -> Result<Vec<u8>> {
    let len_u32 = u32::try_from(len).context("随机缓冲区长度超出 u32 上限")?;
    let mut buf = vec![0u8; len];
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            len_u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    nt_ok(status, "BCryptGenRandom")?;
    Ok(buf)
}

fn derive_key_pbkdf2_sha256(
    passphrase: &str,
    salt: &[u8],
    iterations: u32,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let mut alg_raw: BCRYPT_ALG_HANDLE = std::ptr::null_mut();
    let status = unsafe {
        BCryptOpenAlgorithmProvider(
            &mut alg_raw,
            BCRYPT_SHA256_ALGORITHM,
            std::ptr::null(),
            BCRYPT_ALG_HANDLE_HMAC_FLAG,
        )
    };
    nt_ok(status, "BCryptOpenAlgorithmProvider(SHA256-HMAC)")?;
    let alg = BcryptAlgHandle(alg_raw);

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    let pass_bytes = passphrase.as_bytes();
    let pass_len = u32::try_from(pass_bytes.len()).context("密码字节长度超出限制")?;
    let salt_len = u32::try_from(salt.len()).context("Salt 长度超出限制")?;
    let key_len = u32::try_from(KEY_LEN).context("密钥长度超出限制")?;
    let status = unsafe {
        BCryptDeriveKeyPBKDF2(
            alg.0,
            pass_bytes.as_ptr(),
            pass_len,
            salt.as_ptr(),
            salt_len,
            u64::from(iterations),
            key.as_mut_ptr(),
            key_len,
            0,
        )
    };
    nt_ok(status, "BCryptDeriveKeyPBKDF2")?;
    Ok(key)
}

fn open_aes_gcm_key(key: &[u8; KEY_LEN]) -> Result<(BcryptAlgHandle, Vec<u8>, BcryptKeyHandle)> {
    let mut alg_raw: BCRYPT_ALG_HANDLE = std::ptr::null_mut();
    let status = unsafe {
        BCryptOpenAlgorithmProvider(
            &mut alg_raw,
            BCRYPT_AES_ALGORITHM,
            std::ptr::null(),
            0,
        )
    };
    nt_ok(status, "BCryptOpenAlgorithmProvider(AES)")?;
    let alg = BcryptAlgHandle(alg_raw);

    let mode_utf16: Vec<u16> = "ChainingModeGCM\0".encode_utf16().collect();
    let mode_bytes =
        unsafe { std::slice::from_raw_parts(mode_utf16.as_ptr() as *const u8, mode_utf16.len() * 2) };
    let status = unsafe {
        BCryptSetProperty(
            alg.0 as _,
            BCRYPT_CHAINING_MODE,
            mode_bytes.as_ptr(),
            mode_bytes.len() as u32,
            0,
        )
    };
    nt_ok(status, "BCryptSetProperty(ChainingModeGCM)")?;

    let mut obj_len: u32 = 0;
    let mut cb_res: u32 = 0;
    let status = unsafe {
        BCryptGetProperty(
            alg.0 as _,
            BCRYPT_OBJECT_LENGTH,
            &mut obj_len as *mut u32 as *mut u8,
            std::mem::size_of::<u32>() as u32,
            &mut cb_res,
            0,
        )
    };
    nt_ok(status, "BCryptGetProperty(ObjectLength)")?;

    let mut key_obj = vec![0u8; obj_len as usize];
    let key_obj_len = u32::try_from(key_obj.len()).context("AES KeyObject 长度超出 u32 上限")?;
    let key_len = u32::try_from(key.len()).context("AES 密钥长度超出 u32 上限")?;
    let mut key_raw: BCRYPT_KEY_HANDLE = std::ptr::null_mut();
    let status = unsafe {
        BCryptGenerateSymmetricKey(
            alg.0,
            &mut key_raw,
            key_obj.as_mut_ptr(),
            key_obj_len,
            key.as_ptr(),
            key_len,
            0,
        )
    };
    nt_ok(status, "BCryptGenerateSymmetricKey(AES)")?;
    Ok((alg, key_obj, BcryptKeyHandle(key_raw)))
}

fn aes_256_gcm_encrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; TAG_LEN])> {
    let (_alg, _key_obj, key_handle) = open_aes_gcm_key(key)?;
    let pt_len = u32::try_from(plaintext.len()).context("明文长度超出 u32 上限")?;
    let aad_len = u32::try_from(aad.len()).context("AAD 长度超出 u32 上限")?;
    let mut tag = [0u8; TAG_LEN];
    let mut nonce_copy = *nonce;
    let mut auth_info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
        cbSize: u32::try_from(std::mem::size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>())
            .context("认证结构体大小超出 u32 上限")?,
        dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
        pbNonce: nonce_copy.as_mut_ptr(),
        cbNonce: NONCE_LEN as u32,
        pbAuthData: if aad.is_empty() {
            std::ptr::null_mut()
        } else {
            aad.as_ptr() as *mut u8
        },
        cbAuthData: aad_len,
        pbTag: tag.as_mut_ptr(),
        cbTag: TAG_LEN as u32,
        pbMacContext: std::ptr::null_mut(),
        cbMacContext: 0,
        cbAAD: 0,
        cbData: 0,
        dwFlags: 0,
    };

    let mut out = vec![0u8; plaintext.len().max(1)];
    let out_len = u32::try_from(out.len()).context("输出缓冲区超出 u32 上限")?;
    let mut written: u32 = 0;
    let status = unsafe {
        BCryptEncrypt(
            key_handle.0,
            plaintext.as_ptr(),
            pt_len,
            &mut auth_info as *mut _ as *const _,
            std::ptr::null_mut(),
            0,
            out.as_mut_ptr(),
            out_len,
            &mut written,
            0,
        )
    };
    nt_ok(status, "BCryptEncrypt(AES-GCM)")?;
    out.truncate(written as usize);
    Ok((out, tag))
}

fn aes_256_gcm_decrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_LEN],
) -> Result<Vec<u8>> {
    let (_alg, _key_obj, key_handle) = open_aes_gcm_key(key)?;
    let ct_len = u32::try_from(ciphertext.len()).context("密文长度超出 u32 上限")?;
    let aad_len = u32::try_from(aad.len()).context("AAD 长度超出 u32 上限")?;
    let mut tag_copy = *tag;
    let mut nonce_copy = *nonce;
    let mut auth_info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
        cbSize: u32::try_from(std::mem::size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>())
            .context("认证结构体大小超出 u32 上限")?,
        dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
        pbNonce: nonce_copy.as_mut_ptr(),
        cbNonce: NONCE_LEN as u32,
        pbAuthData: if aad.is_empty() {
            std::ptr::null_mut()
        } else {
            aad.as_ptr() as *mut u8
        },
        cbAuthData: aad_len,
        pbTag: tag_copy.as_mut_ptr(),
        cbTag: TAG_LEN as u32,
        pbMacContext: std::ptr::null_mut(),
        cbMacContext: 0,
        cbAAD: 0,
        cbData: 0,
        dwFlags: 0,
    };

    let mut out = vec![0u8; ciphertext.len().max(1)];
    let out_len = u32::try_from(out.len()).context("输出缓冲区超出 u32 上限")?;
    let mut written: u32 = 0;
    let status = unsafe {
        BCryptDecrypt(
            key_handle.0,
            ciphertext.as_ptr(),
            ct_len,
            &mut auth_info as *mut _ as *const _,
            std::ptr::null_mut(),
            0,
            out.as_mut_ptr(),
            out_len,
            &mut written,
            0,
        )
    };
    if status == STATUS_AUTH_TAG_MISMATCH {
        bail!("密码错误或备份文件已被篡改");
    }
    nt_ok(status, "BCryptDecrypt(AES-GCM)")?;
    out.truncate(written as usize);
    Ok(out)
}

fn gzip_compress(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(bytes)?;
    Ok(enc.finish()?)
}

fn gzip_decompress_bounded(bytes: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    let dec = GzDecoder::new(bytes);
    let mut limited = dec.take((max_bytes + 1) as u64);
    let mut out = Vec::new();
    limited.read_to_end(&mut out)?;
    if out.len() > max_bytes {
        bail!(
            "备份解压后体积超过安全上限（{} MiB），已拒绝导入",
            max_bytes / (1024 * 1024)
        );
    }
    Ok(out)
}

fn envelope_aad(schema_version: u32, min_reader_schema: u32, includes_secrets: bool) -> Vec<u8> {
    format!("{BACKUP_FORMAT_ID}|v{schema_version}|min{min_reader_schema}|secrets={includes_secrets}")
        .into_bytes()
}

fn validate_export_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        bail!("加密备份密码至少需要 {} 个字符", MIN_PASSPHRASE_CHARS);
    }
    if passphrase.len() > MAX_PASSPHRASE_BYTES {
        bail!("加密备份密码长度不能超过 {} 字节", MAX_PASSPHRASE_BYTES);
    }
    Ok(())
}

/// Builds a single-file JSON configuration backup (encrypted full backup or sanitized plaintext JSON).
pub fn build_backup_json(
    app_config: &AppConfig,
    mihomo_config: &MihomoConfig,
    profiles_snapshot: Option<(MihomoProfileRegistry, HashMap<Uuid, String>)>,
    routing_templates_snapshot: Option<(RoutingTemplateRegistry, HashMap<Uuid, String>)>,
    ui_prefs: Option<BackupUiPrefs>,
    encrypted: bool,
    passphrase: Option<&str>,
) -> Result<String> {
    build_backup_json_v3(
        app_config,
        mihomo_config,
        profiles_snapshot,
        routing_templates_snapshot,
        None,
        None,
        ui_prefs,
        encrypted,
        passphrase,
    )
}

fn find_free_port(preferred: u16, reserved: &HashSet<u16>) -> Option<u16> {
    let start = u32::from(preferred.max(1));
    for offset in 0..65535u32 {
        let candidate = (((start - 1) + offset) % 65535 + 1) as u16;
        if !reserved.contains(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn validate_and_normalize_backup_automation_config(
    auto: &mut AutomationConfig,
    valid_preset_ids: &HashSet<Uuid>,
) -> Result<()> {
    auto.migrate_legacy_wifi_rules();
    if auto.rules.len() > crate::automation::MAX_AUTOMATION_RULES {
        bail!(
            "自动化规则数量超过上限（{}）",
            crate::automation::MAX_AUTOMATION_RULES
        );
    }
    let mut seen_rule_ids = HashSet::with_capacity(auto.rules.len());
    for rule in &mut auto.rules {
        if !seen_rule_ids.insert(rule.id) {
            bail!("自动化规则存在重复 ID：{}", rule.id);
        }
        if let Some(ref raw_name) = rule.name {
            if raw_name.chars().any(|c| c.is_control()) {
                bail!("自动化规则名称包含非法控制字符");
            }
            let trimmed = raw_name.trim();
            if trimmed.is_empty() {
                rule.name = None;
            } else if trimmed.chars().count() > crate::automation::MAX_RULE_NAME_CHARS {
                bail!(
                    "自动化规则名称「{}」长度超过 {} 字符限制",
                    trimmed,
                    crate::automation::MAX_RULE_NAME_CHARS
                );
            } else {
                rule.name = Some(trimmed.to_string());
            }
        }
        rule.condition = crate::automation::normalize_trigger_condition(&rule.condition)?;
        if !valid_preset_ids.contains(&rule.target_preset_id) {
            bail!(
                "自动化规则「{}」引用了不存在的预设（{}）",
                crate::automation::format_rule_label(rule),
                rule.target_preset_id
            );
        }
    }
    Ok(())
}

/// Builds a v3 single-file JSON configuration backup including presets and Wi-Fi automation config.
#[allow(clippy::too_many_arguments)]
pub fn build_backup_json_v3(
    app_config: &AppConfig,
    mihomo_config: &MihomoConfig,
    profiles_snapshot: Option<(MihomoProfileRegistry, HashMap<Uuid, String>)>,
    routing_templates_snapshot: Option<(RoutingTemplateRegistry, HashMap<Uuid, String>)>,
    presets_snapshot: Option<&PresetRegistry>,
    automation_snapshot: Option<&AutomationConfig>,
    ui_prefs: Option<BackupUiPrefs>,
    encrypted: bool,
    passphrase: Option<&str>,
) -> Result<String> {
    let mut clean_app = app_config.clone();
    let mut clean_mihomo = mihomo_config.clone();
    // Never export machine-local custom binary paths or local binary aliases.
    clean_mihomo.custom_binary_path = None;
    clean_mihomo.bundled_binary_name = None;

    let clean_profiles = if encrypted {
        match profiles_snapshot {
            Some((reg, mut yaml_files)) => {
                let mut items = Vec::with_capacity(reg.profiles.len());
                for mut p in reg.profiles {
                    if !yaml_files.contains_key(&p.id) {
                        bail!(
                            "订阅「{}」（{}）缺少对应的 YAML 文件，已中止完整备份导出以防数据丢失",
                            p.name,
                            p.id
                        );
                    }
                    p.last_error = None;
                    items.push(p);
                }
                let valid_ids: HashSet<Uuid> = items.iter().map(|p| p.id).collect();
                yaml_files.retain(|id, _| valid_ids.contains(id));
                let active_profile_id = reg
                    .active_profile_id
                    .filter(|id| valid_ids.contains(id))
                    .or_else(|| items.first().map(|p| p.id));
                Some(BackupProfilesPayload {
                    active_profile_id,
                    items,
                    yaml_files,
                })
            }
            None => None,
        }
    } else {
        for proxy in &mut clean_app.proxies {
            proxy.password = None;
            proxy.mihomo_node_yaml = None;
        }
        for listener in &mut clean_app.custom_listeners {
            listener.password = None;
        }
        None
    };

    let clean_routing_templates = if encrypted {
        match routing_templates_snapshot {
            Some((tpl_reg, mut yaml_files)) => {
                let mut items = Vec::with_capacity(tpl_reg.templates.len());
                for mut tpl in tpl_reg.templates {
                    if is_builtin_template_id(tpl.id) {
                        continue;
                    }
                    if !yaml_files.contains_key(&tpl.id) {
                        bail!(
                            "规则模板「{}」（{}）缺少对应的 YAML 文件，已中止完整备份导出以防数据丢失",
                            tpl.name,
                            tpl.id
                        );
                    }
                    tpl.kind = RoutingTemplateKind::Custom;
                    items.push(tpl);
                }
                let valid_ids: HashSet<Uuid> = items.iter().map(|t| t.id).collect();
                yaml_files.retain(|id, _| valid_ids.contains(id));
                let active_template_id = tpl_reg
                    .active_template_id
                    .filter(|id| is_builtin_template_id(*id) || valid_ids.contains(id));
                clean_mihomo.active_routing_template_id = active_template_id;
                clean_mihomo.active_routing_template_name = active_template_id.and_then(|tid| {
                    find_builtin_template(tid)
                        .map(|(t, _)| t.name)
                        .or_else(|| items.iter().find(|t| t.id == tid).map(|t| t.name.clone()))
                });
                Some(BackupRoutingTemplatesPayload {
                    active_template_id,
                    items,
                    yaml_files,
                })
            }
            None => None,
        }
    } else {
        None
    };

    // Strip any accidental DPAPI prefix or UI mask from exported payload.
    for proxy in &mut clean_app.proxies {
        if let Some(p) = proxy.password.as_deref() {
            if p.starts_with("dpapi:") || p == PASSWORD_MASK || p.is_empty() {
                proxy.password = None;
            }
        }
        if let Some(y) = proxy.mihomo_node_yaml.as_deref() {
            if y.starts_with("dpapi:") || y == PASSWORD_MASK || y.trim().is_empty() {
                proxy.mihomo_node_yaml = None;
            }
        }
    }
    for listener in &mut clean_app.custom_listeners {
        if let Some(p) = listener.password.as_deref() {
            if p.starts_with("dpapi:") || p == PASSWORD_MASK || p.is_empty() {
                listener.password = None;
            }
        }
    }

    let clean_presets = presets_snapshot.map(|reg| {
        let mut clean = reg.clone();
        strip_pending_selection_auth_in_registry(&mut clean);
        clean
    });
    let mut clean_automation = automation_snapshot.map(|auto| {
        if encrypted {
            auto.clone()
        } else {
            AutomationConfig {
                enabled: false,
                fallback: auto.fallback,
                rules: Vec::new(),
                wifi_rules: Vec::new(),
                lan_guard: auto.lan_guard.clone(),
            }
        }
    });

    if encrypted {
        if let Some(ref reg) = clean_presets {
            if let Some(ref prof_payload) = clean_profiles {
                let valid_prof_ids: HashSet<Uuid> =
                    prof_payload.items.iter().map(|p| p.id).collect();
                for preset in &reg.presets {
                    if let Some(pid) = preset.active_profile_id {
                        if !valid_prof_ids.contains(&pid) {
                            bail!(
                                "配置方案「{}」引用的订阅（{}）在本机不存在，无法导出完整加密备份；请先为该方案重新绑定订阅或删除该方案后再重试",
                                preset.name,
                                pid
                            );
                        }
                    }
                }
            }
            if let Some(ref tpl_payload) = clean_routing_templates {
                let valid_tpl_ids: HashSet<Uuid> =
                    tpl_payload.items.iter().map(|t| t.id).collect();
                for preset in &reg.presets {
                    if let Some(tid) = preset.active_routing_template_id {
                        if !is_builtin_template_id(tid) && !valid_tpl_ids.contains(&tid) {
                            bail!(
                                "配置方案「{}」引用的自定义规则模板（{}）在本机不存在，无法导出完整加密备份；请先为该方案重新绑定模板或删除该方案后再重试",
                                preset.name,
                                tid
                            );
                        }
                    }
                }
            }
        }
        if let Some(ref mut auto) = clean_automation {
            let valid_preset_ids: HashSet<Uuid> = clean_presets
                .as_ref()
                .map(|reg| reg.presets.iter().map(|p| p.id).collect())
                .unwrap_or_else(|| HashSet::from([DEFAULT_PRESET_ID]));
            validate_and_normalize_backup_automation_config(auto, &valid_preset_ids)?;
        }
    }

    let payload = BackupPayload {
        app_config: clean_app,
        mihomo_config: clean_mihomo,
        profiles: clean_profiles,
        routing_templates: clean_routing_templates,
        presets: clean_presets,
        automation: clean_automation,
        ui_prefs,
    };

    let min_reader_schema = if payload
        .app_config
        .custom_proxy_groups
        .iter()
        .any(|g| {
            !g.sources.is_empty()
                || g.group_type == antlane_common::CustomProxyGroupType::LoadBalance
                || g.strategy.is_some()
        })
    {
        CUSTOM_PROXY_GROUP_SOURCES_MIN_READER_SCHEMA_VERSION
    } else if !payload.app_config.custom_proxy_groups.is_empty() {
        CUSTOM_PROXY_GROUP_MIN_READER_SCHEMA_VERSION
    } else if payload
        .app_config
        .proxies
        .iter()
        .any(|p| p.requires_mihomo_core())
    {
        MULTI_PROTOCOL_PROXY_MIN_READER_SCHEMA_VERSION
    } else if payload.app_config.proxies.iter().any(|p| p.tls) {
        TLS_PROXY_MIN_READER_SCHEMA_VERSION
    } else {
        MIN_READER_SCHEMA_VERSION
    };

    let exported_at_ms = now_unix_ms();
    let app_version = env!("CARGO_PKG_VERSION").to_string();

    let envelope = if encrypted {
        let pass = passphrase.ok_or_else(|| anyhow!("加密备份必须提供密码"))?;
        validate_export_passphrase(pass)?;
        let payload_bytes = Zeroizing::new(serde_json::to_vec(&payload)?);
        if payload_bytes.len() > MAX_DECOMPRESSED_BACKUP_BYTES {
            bail!(
                "导出的配置明文体积（{:.1} MiB）超过还原上限（{} MiB），请清理部分大型订阅配置后再试",
                payload_bytes.len() as f64 / (1024.0 * 1024.0),
                MAX_DECOMPRESSED_BACKUP_BYTES / (1024 * 1024)
            );
        }
        let compressed = gzip_compress(&payload_bytes)?;
        let salt_vec = random_bytes(SALT_LEN)?;
        let nonce_vec = random_bytes(NONCE_LEN)?;
        let nonce: [u8; NONCE_LEN] = nonce_vec
            .try_into()
            .map_err(|_| anyhow!("生成随机 Nonce 失败"))?;
        let key = derive_key_pbkdf2_sha256(pass, &salt_vec, BACKUP_PBKDF2_ITERATIONS)?;
        let aad = envelope_aad(CURRENT_BACKUP_SCHEMA_VERSION, min_reader_schema, true);
        let (ciphertext, tag) = aes_256_gcm_encrypt(&key, &nonce, &aad, &compressed)?;

        BackupEnvelope {
            format: BACKUP_FORMAT_ID.to_string(),
            schema_version: CURRENT_BACKUP_SCHEMA_VERSION,
            min_reader_schema,
            app_version,
            exported_at_ms,
            encrypted: true,
            includes_secrets: true,
            crypto: Some(BackupCryptoMeta {
                kdf: "pbkdf2-hmac-sha256".to_string(),
                iterations: BACKUP_PBKDF2_ITERATIONS,
                salt_b64: BASE64_STD.encode(salt_vec),
                cipher: "aes-256-gcm".to_string(),
                nonce_b64: BASE64_STD.encode(nonce),
                tag_b64: BASE64_STD.encode(tag),
                compression: "gzip".to_string(),
            }),
            ciphertext_b64: Some(BASE64_STD.encode(ciphertext)),
            payload: None,
        }
    } else {
        BackupEnvelope {
            format: BACKUP_FORMAT_ID.to_string(),
            schema_version: CURRENT_BACKUP_SCHEMA_VERSION,
            min_reader_schema,
            app_version,
            exported_at_ms,
            encrypted: false,
            includes_secrets: false,
            crypto: None,
            ciphertext_b64: None,
            payload: Some(serde_json::to_value(payload)?),
        }
    };

    let json = serde_json::to_string_pretty(&envelope)?;
    if json.len() > MAX_BACKUP_JSON_BYTES {
        bail!(
            "导出的备份体积（{} MiB）超过 {} MiB 上限，请清理部分大型本地配置后再试",
            json.len() / (1024 * 1024),
            MAX_BACKUP_JSON_BYTES / (1024 * 1024)
        );
    }
    Ok(json)
}

fn is_newer_app_version(other_ver: &str) -> bool {
    let current = env!("CARGO_PKG_VERSION");
    match (
        semver::Version::parse(other_ver.trim()),
        semver::Version::parse(current),
    ) {
        (Ok(o), Ok(c)) => o > c,
        _ => false,
    }
}

fn parse_envelope(json_content: &str) -> Result<BackupEnvelope> {
    if json_content.len() > MAX_BACKUP_JSON_BYTES {
        bail!(
            "备份文件体积超过 {} MiB 上限",
            MAX_BACKUP_JSON_BYTES / (1024 * 1024)
        );
    }
    let env: BackupEnvelope =
        serde_json::from_str(json_content).context("无法解析备份文件：不是有效的 JSON 格式")?;
    if env.format != BACKUP_FORMAT_ID {
        bail!("不是有效的 Antlane 备份文件（format 标识不匹配）");
    }
    if env.schema_version == 0 || env.min_reader_schema == 0 {
        bail!("备份文件版本元数据无效（schema_version 不能为 0）");
    }
    if env.app_version.len() > 64 || env.app_version.chars().any(|c| c.is_control()) {
        bail!("备份文件 app_version 元数据包含非法字符或超出长度上限");
    }
    Ok(env)
}

fn inspect_envelope_struct(env: &BackupEnvelope) -> BackupEnvelopeInfo {
    let compatible = env.min_reader_schema <= CURRENT_BACKUP_SCHEMA_VERSION;
    let newer_version =
        env.schema_version > CURRENT_BACKUP_SCHEMA_VERSION || is_newer_app_version(&env.app_version);
    let incompatibility_reason = if compatible {
        None
    } else {
        Some(format!(
            "该备份文件要求阅读器格式版本 >= v{}，但当前 Antlane（v{}）最高支持 v{}，请先升级 Antlane 后再导入。",
            env.min_reader_schema,
            env!("CARGO_PKG_VERSION"),
            CURRENT_BACKUP_SCHEMA_VERSION
        ))
    };

    BackupEnvelopeInfo {
        schema_version: env.schema_version,
        min_reader_schema: env.min_reader_schema,
        app_version: env.app_version.clone(),
        exported_at_ms: env.exported_at_ms,
        encrypted: env.encrypted,
        includes_secrets: env.includes_secrets,
        compatible,
        newer_version,
        incompatibility_reason,
    }
}

/// Inspects a backup JSON envelope without decrypting its payload.
pub fn inspect_backup_json(json_content: &str) -> Result<BackupEnvelopeInfo> {
    let env = parse_envelope(json_content)?;
    Ok(inspect_envelope_struct(&env))
}

fn decode_fixed_b64<const N: usize>(b64: &str, label: &str) -> Result<[u8; N]> {
    let raw = BASE64_STD
        .decode(b64.trim())
        .with_context(|| format!("备份加密字段 {label} Base64 解码失败"))?;
    raw.try_into()
        .map_err(|_| anyhow!("备份加密字段 {label} 长度无效（期望 {N} 字节）"))
}

fn decrypt_envelope_payload(env: &BackupEnvelope, passphrase: Option<&str>) -> Result<Value> {
    if !env.encrypted {
        let val = env
            .payload
            .clone()
            .ok_or_else(|| anyhow!("明文备份文件缺少 payload 数据"))?;
        if !val.is_object() {
            bail!("备份文件 payload 格式无效（应为 JSON 对象）");
        }
        return Ok(val);
    }

    let pass = passphrase
        .filter(|p| !p.is_empty())
        .ok_or_else(|| anyhow!("该备份已加密，请输入备份密码"))?;
    if pass.len() > MAX_PASSPHRASE_BYTES {
        bail!("密码长度超出限制");
    }
    let meta = env
        .crypto
        .as_ref()
        .ok_or_else(|| anyhow!("加密备份缺少 crypto 元数据"))?;
    let ct_b64 = env
        .ciphertext_b64
        .as_deref()
        .ok_or_else(|| anyhow!("加密备份缺少密文数据"))?;

    if !meta.kdf.eq_ignore_ascii_case("pbkdf2-hmac-sha256") {
        bail!("不支持的密钥派生算法：{}", meta.kdf);
    }
    if !meta.cipher.eq_ignore_ascii_case("aes-256-gcm") {
        bail!("不支持的加密算法：{}", meta.cipher);
    }
    if !meta.compression.eq_ignore_ascii_case("gzip") {
        bail!("不支持的压缩格式：{}", meta.compression);
    }
    if meta.iterations < MIN_PBKDF2_ITERATIONS || meta.iterations > MAX_PBKDF2_ITERATIONS {
        bail!("PBKDF2 迭代次数超出安全允许范围（{}）", meta.iterations);
    }

    let salt = BASE64_STD
        .decode(meta.salt_b64.trim())
        .context("备份 salt Base64 解码失败")?;
    if salt.len() != SALT_LEN {
        bail!("备份 salt 长度无效（期望 {SALT_LEN} 字节）");
    }
    let nonce: [u8; NONCE_LEN] = decode_fixed_b64(&meta.nonce_b64, "nonce")?;
    let tag: [u8; TAG_LEN] = decode_fixed_b64(&meta.tag_b64, "tag")?;
    let ciphertext = BASE64_STD
        .decode(ct_b64.trim())
        .context("备份密文 Base64 解码失败")?;

    let key = derive_key_pbkdf2_sha256(pass, &salt, meta.iterations)?;
    let aad = envelope_aad(env.schema_version, env.min_reader_schema, env.includes_secrets);
    let compressed = aes_256_gcm_decrypt(&key, &nonce, &aad, &ciphertext, &tag)?;
    let plain_bytes =
        Zeroizing::new(gzip_decompress_bounded(&compressed, MAX_DECOMPRESSED_BACKUP_BYTES)?);
    let val: Value =
        serde_json::from_slice(&plain_bytes).context("解密成功，但内部备份数据 JSON 解析失败")?;
    if !val.is_object() {
        bail!("解密后的备份 payload 不是 JSON 对象");
    }
    Ok(val)
}

/// Sequential schema migration hook for older schema versions -> `CURRENT_BACKUP_SCHEMA_VERSION`.
fn migrate_backup_payload_json(schema_version: u32, payload: &mut Value) -> Result<()> {
    let v = schema_version;
    if v < CURRENT_BACKUP_SCHEMA_VERSION {
        // Future v1 -> v2 structural JSON transforms go here.
    }
    let _ = payload;
    Ok(())
}

fn collect_unknown_object_keys(
    val: &Value,
    prefix: &str,
    known: &[&str],
    out: &mut BTreeSet<String>,
) {
    let Some(map) = val.as_object() else {
        return;
    };
    for key in map.keys() {
        if out.len() >= MAX_UNKNOWN_FIELD_REPORT {
            return;
        }
        if !known.contains(&key.as_str()) {
            let dotted = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}.{key}")
            };
            out.insert(dotted);
        }
    }
}

fn scan_unknown_fields(payload: &Value) -> Vec<String> {
    let mut out = BTreeSet::new();

    collect_unknown_object_keys(
        payload,
        "",
        &[
            "app_config",
            "mihomo_config",
            "profiles",
            "routing_templates",
            "presets",
            "automation",
            "ui_prefs",
        ],
        &mut out,
    );

    if let Some(app_cfg) = payload.get("app_config") {
        collect_unknown_object_keys(
            app_cfg,
            "app_config",
            &[
                "engine_enabled",
                "default_proxy_id",
                "default_app_policy",
                "proxies",
                "custom_proxy_groups",
                "rules",
                "block_ipv6_on_proxy",
                "scan_app_dir_for_kill_switch",
                "system_updater",
                "wsl_proxy",
                "custom_listeners",
                "direct_bypass",
            ],
            &mut out,
        );
        if let Some(groups) = app_cfg.get("custom_proxy_groups").and_then(Value::as_array) {
            for (idx, item) in groups.iter().enumerate() {
                collect_unknown_object_keys(
                    item,
                    &format!("app_config.custom_proxy_groups[{idx}]"),
                    &[
                        "id",
                        "name",
                        "group_type",
                        "members",
                        "sources",
                        "interval_secs",
                        "tolerance_ms",
                        "strategy",
                    ],
                    &mut out,
                );
                if let Some(sources) = item.get("sources").and_then(Value::as_array) {
                    for (sidx, sitem) in sources.iter().enumerate() {
                        collect_unknown_object_keys(
                            sitem,
                            &format!("app_config.custom_proxy_groups[{idx}].sources[{sidx}]"),
                            &[
                                "profile_id",
                                "include_filter",
                                "exclude_filter",
                                "include_providers",
                            ],
                            &mut out,
                        );
                    }
                }
            }
        }
        if let Some(listeners) = app_cfg.get("custom_listeners").and_then(Value::as_array) {
            for (idx, item) in listeners.iter().enumerate() {
                collect_unknown_object_keys(
                    item,
                    &format!("app_config.custom_listeners[{idx}]"),
                    &[
                        "id",
                        "name",
                        "enabled",
                        "protocol",
                        "port",
                        "listen_scope",
                        "udp",
                        "username",
                        "password",
                        "target_override",
                        "bypass_lan",
                        "fail_closed",
                    ],
                    &mut out,
                );
            }
        }
        if let Some(wsl) = app_cfg.get("wsl_proxy") {
            collect_unknown_object_keys(
                wsl,
                "app_config.wsl_proxy",
                &[
                    "enabled",
                    "mode",
                    "target_override",
                    "fallback_proxy_id",
                    "proxy_dns",
                    "bypass_lan",
                    "port_enabled",
                    "port",
                ],
                &mut out,
            );
        }
        if let Some(sys_upd) = app_cfg.get("system_updater") {
            collect_unknown_object_keys(
                sys_upd,
                "app_config.system_updater",
                &[
                    "enabled",
                    "target_override",
                    "fallback_proxy_id",
                    "bypass_microsoft_update",
                ],
                &mut out,
            );
        }
        if let Some(direct_bypass) = app_cfg.get("direct_bypass") {
            if !direct_bypass.is_null() {
                collect_unknown_object_keys(
                    direct_bypass,
                    "app_config.direct_bypass",
                    &[
                        "lan_targets",
                        "exclude_default_gateway",
                        "allow_during_kill_switch",
                    ],
                    &mut out,
                );
            }
        }
        if let Some(proxies) = app_cfg.get("proxies").and_then(Value::as_array) {
            for (idx, item) in proxies.iter().enumerate() {
                collect_unknown_object_keys(
                    item,
                    &format!("app_config.proxies[{idx}]"),
                    &[
                        "id",
                        "name",
                        "protocol",
                        "host",
                        "port",
                        "username",
                        "password",
                        "udp_enabled",
                        "probe_target",
                        "tls",
                        "tls_server_name",
                        "mihomo_type",
                        "mihomo_node_yaml",
                        "mihomo_node_summary",
                        "dialer_proxy",
                    ],
                    &mut out,
                );
            }
        }
        if let Some(rules) = app_cfg.get("rules").and_then(Value::as_array) {
            for (idx, item) in rules.iter().enumerate() {
                collect_unknown_object_keys(
                    item,
                    &format!("app_config.rules[{idx}]"),
                    &[
                        "id",
                        "name",
                        "enabled",
                        "match_mode",
                        "pattern",
                        "include_children",
                        "kill_switch",
                        "action",
                        "mihomo_target",
                        "allow_quic",
                        "bypass_tailscale",
                        "bypass_lan_direct",
                        "split_lanes",
                        "exit_guard",
                        "process_filter",
                        "target_scope",
                    ],
                    &mut out,
                );
            }
        }
    }

    if let Some(mihomo_cfg) = payload.get("mihomo_config") {
        collect_unknown_object_keys(
            mihomo_cfg,
            "mihomo_config",
            &[
                "enabled",
                "custom_binary_path",
                "bundled_binary_name",
                "mode",
                "log_level",
                "mixed_port_enabled",
                "mixed_port",
                "mixed_allow_lan",
                "mixed_default_policy",
                "active_profile_id",
                "active_profile_name",
                "active_routing_template_id",
                "active_routing_template_name",
                "delay_test_url",
                "delay_test_timeout_ms",
                "unified_delay",
                "dns",
                "custom_rules",
            ],
            &mut out,
        );
        if let Some(dns) = mihomo_cfg.get("dns") {
            collect_unknown_object_keys(
                dns,
                "mihomo_config.dns",
                &[
                    "scope",
                    "enhanced_mode",
                    "block_dot_853",
                    "fail_closed",
                    "default_nameservers",
                    "nameservers",
                    "fallback",
                    "fake_ip_filter",
                    "nameserver_policy",
                    "sync_windows_nrpt",
                ],
                &mut out,
            );
            if let Some(policies) = dns.get("nameserver_policy").and_then(Value::as_array) {
                for (idx, item) in policies.iter().enumerate() {
                    collect_unknown_object_keys(
                        item,
                        &format!("mihomo_config.dns.nameserver_policy[{idx}]"),
                        &["pattern", "servers"],
                        &mut out,
                    );
                }
            }
        }
    }

    if let Some(profiles) = payload.get("profiles") {
        if !profiles.is_null() {
            collect_unknown_object_keys(
                profiles,
                "profiles",
                &["active_profile_id", "items", "yaml_files"],
                &mut out,
            );
            if let Some(items) = profiles.get("items").and_then(Value::as_array) {
                for (idx, item) in items.iter().enumerate() {
                    collect_unknown_object_keys(
                        item,
                        &format!("profiles.items[{idx}]"),
                        &[
                            "id",
                            "name",
                            "source_type",
                            "url",
                            "user_agent",
                            "update_interval_minutes",
                            "use_proxy_for_update",
                            "updated_at_ms",
                            "subscription_info",
                            "home_page",
                            "last_error",
                        ],
                        &mut out,
                    );
                }
            }
        }
    }

    if let Some(tpls) = payload.get("routing_templates") {
        if !tpls.is_null() {
            collect_unknown_object_keys(
                tpls,
                "routing_templates",
                &["active_template_id", "items", "yaml_files"],
                &mut out,
            );
            if let Some(items) = tpls.get("items").and_then(Value::as_array) {
                for (idx, item) in items.iter().enumerate() {
                    collect_unknown_object_keys(
                        item,
                        &format!("routing_templates.items[{idx}]"),
                        &[
                            "id",
                            "name",
                            "description",
                            "kind",
                            "updated_at_ms",
                            "group_count",
                            "rule_provider_count",
                            "rule_count",
                            "has_sniffer",
                        ],
                        &mut out,
                    );
                }
            }
        }
    }

    if let Some(presets) = payload.get("presets") {
        if !presets.is_null() {
            collect_unknown_object_keys(
                presets,
                "presets",
                &["active_preset_id", "revision", "presets"],
                &mut out,
            );
            if let Some(items) = presets.get("presets").and_then(Value::as_array) {
                for (idx, item) in items.iter().enumerate() {
                    collect_unknown_object_keys(
                        item,
                        &format!("presets.presets[{idx}]"),
                        &[
                            "id",
                            "name",
                            "default_app_policy",
                            "rules",
                            "active_profile_id",
                            "active_routing_template_id",
                            "mihomo_mode",
                            "group_selections",
                            "group_selections_state",
                            "allow_standard_user_switch",
                            "pending_selection_caller_elevated",
                            "pending_unverified_groups",
                            "created_at_ms",
                            "updated_at_ms",
                        ],
                        &mut out,
                    );
                }
            }
        }
    }

    if let Some(automation) = payload.get("automation") {
        if !automation.is_null() {
            collect_unknown_object_keys(
                automation,
                "automation",
                &["enabled", "fallback", "rules", "wifi_rules", "lan_guard"],
                &mut out,
            );
            if let Some(rules) = automation.get("rules").and_then(Value::as_array) {
                for (idx, item) in rules.iter().enumerate() {
                    collect_unknown_object_keys(
                        item,
                        &format!("automation.rules[{idx}]"),
                        &[
                            "id",
                            "enabled",
                            "name",
                            "condition",
                            "target_preset_id",
                            "trusted_for_lan",
                        ],
                        &mut out,
                    );
                }
            }
            if let Some(rules) = automation.get("wifi_rules").and_then(Value::as_array) {
                for (idx, item) in rules.iter().enumerate() {
                    collect_unknown_object_keys(
                        item,
                        &format!("automation.wifi_rules[{idx}]"),
                        &["id", "enabled", "ssid", "target_preset_id"],
                        &mut out,
                    );
                }
            }
            if let Some(lan_guard) = automation.get("lan_guard") {
                if !lan_guard.is_null() {
                    collect_unknown_object_keys(
                        lan_guard,
                        "automation.lan_guard",
                        &["enabled", "mode"],
                        &mut out,
                    );
                }
            }
        }
    }

    if let Some(ui_prefs) = payload.get("ui_prefs") {
        if !ui_prefs.is_null() {
            collect_unknown_object_keys(
                ui_prefs,
                "ui_prefs",
                &[
                    "locale",
                    "theme_mode",
                    "theme_palette",
                    "auto_check_update",
                    "include_prerelease",
                    "update_use_proxy",
                    "lightweight_mode",
                    "proxy_groups_default_collapsed",
                    "desktop_notifications_enabled",
                ],
                &mut out,
            );
        }
    }

    out.into_iter().collect()
}

#[derive(Debug, Deserialize)]
struct TolerantAppConfigShell {
    #[serde(default = "default_true_fn")]
    engine_enabled: bool,
    #[serde(default)]
    default_proxy_id: Option<Uuid>,
    #[serde(default)]
    default_app_policy: Value,
    #[serde(default)]
    proxies: Vec<Value>,
    #[serde(default)]
    custom_proxy_groups: Vec<Value>,
    #[serde(default)]
    rules: Vec<Value>,
    #[serde(default = "default_true_fn")]
    block_ipv6_on_proxy: bool,
    #[serde(default = "default_true_fn")]
    scan_app_dir_for_kill_switch: bool,
    #[serde(default)]
    system_updater: Option<Value>,
    #[serde(default)]
    wsl_proxy: Option<Value>,
    #[serde(default)]
    custom_listeners: Option<Value>,
    #[serde(default)]
    direct_bypass: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct TolerantPresetShell {
    id: Uuid,
    name: String,
    #[serde(default)]
    default_app_policy: Value,
    #[serde(default)]
    rules: Vec<Value>,
    #[serde(default)]
    active_profile_id: Option<Uuid>,
    #[serde(default)]
    active_routing_template_id: Option<Uuid>,
    #[serde(default)]
    mihomo_mode: MihomoMode,
    #[serde(default)]
    group_selections: HashMap<String, String>,
    #[serde(default)]
    group_selections_state: GroupSelectionsState,
    #[serde(default)]
    allow_standard_user_switch: bool,
    #[serde(default)]
    created_at_ms: u64,
    #[serde(default)]
    updated_at_ms: u64,
}

#[derive(Debug, Deserialize)]
struct TolerantPresetRegistryShell {
    active_preset_id: Uuid,
    #[serde(default = "default_revision_one_fn")]
    revision: u64,
    #[serde(default)]
    presets: Vec<Value>,
}

fn default_revision_one_fn() -> u64 {
    1
}

#[derive(Debug, Deserialize)]
struct TolerantProfilesShell {
    #[serde(default)]
    active_profile_id: Option<Uuid>,
    #[serde(default)]
    items: Vec<Value>,
    #[serde(default)]
    yaml_files: HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct TolerantRoutingTemplatesShell {
    #[serde(default)]
    active_template_id: Option<Uuid>,
    #[serde(default)]
    items: Vec<Value>,
    #[serde(default)]
    yaml_files: HashMap<String, String>,
}

fn default_true_fn() -> bool {
    true
}

fn item_label(val: &Value, fallback: &str) -> String {
    val.get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| fallback.to_string())
}

fn parse_tolerant_app_config(
    raw: Value,
    skipped_items: &mut Vec<String>,
) -> Result<(AppConfig, HashSet<Uuid>)> {
    let shell: TolerantAppConfigShell =
        serde_json::from_value(raw).context("解析 app_config 基础字段失败")?;
    if shell.proxies.len() > MAX_IMPORT_PROXIES {
        bail!("独立代理服务器数量超过上限（{}）", MAX_IMPORT_PROXIES);
    }
    if shell.rules.len() > MAX_IMPORT_RULES {
        bail!("应用规则数量超过上限（{}）", MAX_IMPORT_RULES);
    }

    let mut proxies = Vec::with_capacity(shell.proxies.len());
    let mut skipped_proxy_ids = HashSet::new();
    for (idx, item) in shell.proxies.into_iter().enumerate() {
        let maybe_id = item
            .get("id")
            .and_then(Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok());
        let label = item_label(&item, &format!("proxy#{idx}"));
        match serde_json::from_value::<ProxyServerConfig>(item) {
            Ok(p) => proxies.push(p),
            Err(e) => {
                if let Some(pid) = maybe_id {
                    skipped_proxy_ids.insert(pid);
                }
                skipped_items.push(format!("独立代理「{label}」({e})"));
            }
        }
    }

    let mut custom_proxy_groups = Vec::with_capacity(shell.custom_proxy_groups.len());
    for (idx, item) in shell.custom_proxy_groups.into_iter().enumerate() {
        let label = item_label(&item, &format!("custom_proxy_group#{idx}"));
        match serde_json::from_value::<antlane_common::CustomProxyGroupConfig>(item) {
            Ok(g) => custom_proxy_groups.push(g),
            Err(e) => {
                skipped_items.push(format!("自定义代理组「{label}」({e})"));
            }
        }
    }

    let mut rules = Vec::with_capacity(shell.rules.len());
    for (idx, item) in shell.rules.into_iter().enumerate() {
        let label = item_label(&item, &format!("rule#{idx}"));
        match serde_json::from_value::<AppRule>(item) {
            Ok(r) => rules.push(r),
            Err(e) => {
                skipped_items.push(format!("应用规则「{label}」({e})"));
            }
        }
    }

    let system_updater = match shell.system_updater {
        None | Some(Value::Null) => SystemUpdaterProxyConfig::default(),
        Some(val) => match serde_json::from_value::<SystemUpdaterProxyConfig>(val) {
            Ok(parsed) => parsed,
            Err(e) => {
                skipped_items.push(format!("系统应用更新通道配置 ({e})"));
                SystemUpdaterProxyConfig::default()
            }
        },
    };

    let direct_bypass = match shell.direct_bypass {
        None | Some(Value::Null) => DirectBypassConfig::default(),
        Some(val) => serde_json::from_value::<DirectBypassConfig>(val)
            .context("解析 app_config.direct_bypass 配置失败")?,
    };
    let wsl_proxy = match shell.wsl_proxy {
        None | Some(Value::Null) => antlane_common::WslProxyConfig::default(),
        Some(val) => serde_json::from_value::<antlane_common::WslProxyConfig>(val)
            .context("解析 app_config.wsl_proxy 配置失败")?,
    };
    let custom_listeners = match shell.custom_listeners {
        None | Some(Value::Null) => Vec::new(),
        Some(val) => serde_json::from_value::<Vec<CustomListenerConfig>>(val)
            .context("解析 app_config.custom_listeners 配置失败")?,
    };

    let default_app_policy = if shell.default_app_policy.is_null() {
        DefaultAppPolicy::default()
    } else {
        serde_json::from_value::<DefaultAppPolicy>(shell.default_app_policy)
            .context("解析 app_config.default_app_policy 失败")?
    };

    Ok((
        AppConfig {
            engine_enabled: shell.engine_enabled,
            default_proxy_id: shell.default_proxy_id,
            default_app_policy,
            proxies,
            custom_proxy_groups,
            rules,
            block_ipv6_on_proxy: shell.block_ipv6_on_proxy,
            scan_app_dir_for_kill_switch: shell.scan_app_dir_for_kill_switch,
            system_updater,
            wsl_proxy,
            direct_bypass,
            custom_listeners,
        },
        skipped_proxy_ids,
    ))
}

fn parse_tolerant_preset_registry(
    raw: Value,
    skipped_items: &mut Vec<String>,
) -> Result<PresetRegistry> {
    let shell: TolerantPresetRegistryShell =
        serde_json::from_value(raw).context("解析 presets 索引基础字段失败")?;
    if shell.presets.is_empty() {
        bail!("备份中的预设列表不能为空");
    }
    if shell.presets.len() > MAX_PRESETS {
        bail!("预设数量超过上限（{}）", MAX_PRESETS);
    }
    let mut presets = Vec::with_capacity(shell.presets.len());
    for (idx, item) in shell.presets.into_iter().enumerate() {
        let label = item_label(&item, &format!("preset#{idx}"));
        let p_shell: TolerantPresetShell = match serde_json::from_value(item) {
            Ok(p) => p,
            Err(e) => {
                skipped_items.push(format!("预设「{label}」({e})"));
                continue;
            }
        };
        if p_shell.rules.len() > MAX_IMPORT_RULES {
            bail!(
                "预设「{}」规则数量超过上限（{}）",
                p_shell.name,
                MAX_IMPORT_RULES
            );
        }
        let default_app_policy = if p_shell.default_app_policy.is_null() {
            DefaultAppPolicy::default()
        } else {
            serde_json::from_value::<DefaultAppPolicy>(p_shell.default_app_policy)
                .with_context(|| format!("解析预设「{}」的默认策略失败", p_shell.name))?
        };
        let mut rules = Vec::with_capacity(p_shell.rules.len());
        for (r_idx, r_item) in p_shell.rules.into_iter().enumerate() {
            let r_label = item_label(&r_item, &format!("rule#{r_idx}"));
            match serde_json::from_value::<AppRule>(r_item) {
                Ok(r) => rules.push(r),
                Err(e) => {
                    skipped_items.push(format!("预设「{}」规则「{}」({e})", p_shell.name, r_label));
                }
            }
        }
        presets.push(ConfigPreset {
            id: p_shell.id,
            name: p_shell.name,
            default_app_policy,
            rules,
            active_profile_id: p_shell.active_profile_id,
            active_routing_template_id: p_shell.active_routing_template_id,
            mihomo_mode: p_shell.mihomo_mode,
            group_selections: p_shell.group_selections,
            group_selections_state: p_shell.group_selections_state,
            allow_standard_user_switch: p_shell.allow_standard_user_switch,
            pending_selection_caller_elevated: None,
            pending_unverified_groups: Vec::new(),
            created_at_ms: p_shell.created_at_ms,
            updated_at_ms: p_shell.updated_at_ms,
        });
    }
    if presets.is_empty() {
        bail!("备份中没有可导入的有效预设");
    }
    Ok(PresetRegistry {
        active_preset_id: shell.active_preset_id,
        revision: shell.revision.max(1),
        presets,
    })
}

fn validate_and_normalize_default_app_policy(
    policy: &mut DefaultAppPolicy,
    valid_proxy_ids: &HashSet<Uuid>,
    skipped_proxy_ids: &HashSet<Uuid>,
    warnings: &mut Vec<BackupWarning>,
    context_label: &str,
) -> Result<()> {
    if let DefaultAppPolicy::Proxy {
        ref mut mihomo_target,
        ..
    } = policy
    {
        *mihomo_target = mihomo_target
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(ref target) = mihomo_target {
            if !is_valid_rule_target_input(target) {
                bail!("{context_label}指定的策略组或节点名称包含非法字符");
            }
            if target
                .to_ascii_lowercase()
                .starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
            {
                let Some(custom_id) = parse_custom_proxy_mihomo_name(target) else {
                    bail!("{context_label}引用的独立代理标识格式无效");
                };
                if !valid_proxy_ids.contains(&custom_id) {
                    if skipped_proxy_ids.contains(&custom_id) {
                        *mihomo_target = None;
                        warnings.push(BackupWarning {
                            code: "default_policy_target_cleared".to_string(),
                            message: format!("{context_label}引用的独立代理因版本不兼容被跳过，已重置为由内置策略组决定。"),
                        });
                    } else {
                        bail!("{context_label}引用的独立代理服务器（{custom_id}）不存在于备份中");
                    }
                }
            } else if is_cross_profile_mihomo_name(target)
                && parse_cross_profile_node_mihomo_name(target).is_none()
            {
                bail!("{context_label}引用的跨订阅节点标识格式无效");
            }
        }
    }
    Ok(())
}

fn validate_and_normalize_rules(
    raw_rules: Vec<AppRule>,
    valid_proxy_ids: &HashSet<Uuid>,
    skipped_proxy_ids: &HashSet<Uuid>,
    active_mihomo_exe: Option<&Path>,
    preset_name: Option<&str>,
    skipped_items: &mut Vec<String>,
    missing_local_paths: &mut Vec<String>,
) -> Result<Vec<AppRule>> {
    let mut seen_entity_ids = HashSet::new();
    let mut validated_rules = Vec::with_capacity(raw_rules.len());
    for mut rule in raw_rules {
        if crate::engine::is_reserved_rule_id(rule.id) {
            bail!("备份包含系统保留的应用规则 ID：{}", rule.id);
        }
        if !seen_entity_ids.insert(rule.id) {
            bail!("备份包含重复或与副通道冲突的应用规则 ID：{}", rule.id);
        }
        if rule.name.chars().any(|c| c.is_control()) {
            bail!("应用规则名称包含非法控制字符");
        }
        rule.name = rule.name.trim().to_string();
        if rule.name.chars().count() > 256 {
            bail!("应用规则「{}」名称长度超过 256 字符限制", rule.id);
        }
        if rule.pattern.chars().any(|c| c.is_control()) {
            bail!("应用规则匹配路径或进程名包含非法控制字符");
        }
        if rule.pattern.len() > 1024 {
            bail!("应用规则匹配路径或进程名长度超过 1024 字节限制");
        }
        rule.pattern = AppConfig::normalize_pattern(rule.match_mode, &rule.pattern);
        if rule.pattern.is_empty() {
            bail!("备份中存在路径或进程名为空的规则（ID: {}）", rule.id);
        }
        if matches!(
            rule.match_mode,
            antlane_common::MatchMode::ExecutablePath | antlane_common::MatchMode::ProcessName
        ) && is_script_wrapper_target(&rule.pattern)
        {
            let display_name = if rule.name.is_empty() {
                rule.pattern.as_str()
            } else {
                rule.name.as_str()
            };
            let entry = match preset_name {
                Some(pn) => format!(
                    "预设「{}」应用规则「{}」(脚本包装器目标 {} 不再支持，已跳过；请改用原生 .exe 或 antlane run --fail-closed)",
                    pn, display_name, rule.pattern
                ),
                None => format!(
                    "应用规则「{}」(脚本包装器目标 {} 不再支持，已跳过；请改用原生 .exe 或 antlane run --fail-closed)",
                    display_name, rule.pattern
                ),
            };
            skipped_items.push(entry);
            continue;
        }
        if matches!(rule.match_mode, antlane_common::MatchMode::ProcessName)
            && (rule.pattern.contains('\\') || rule.pattern.contains('/'))
        {
            bail!("进程名规则「{}」不能包含路径分隔符", rule.pattern);
        }
        validate_rule_target(rule.match_mode, &rule.pattern, active_mihomo_exe)?;
        if let Some(ref pf) = rule.process_filter {
            let norm_pf = normalize_and_validate_process_filter(pf)
                .map_err(|e| anyhow!("规则「{}」精细进程过滤配置无效: {e}", rule.name))?;
            if norm_pf.is_some() && rule.match_mode == antlane_common::MatchMode::PackageFamily {
                bail!(
                    "规则「{}」为 MSIX 应用包规则，不支持精细进程过滤",
                    rule.name
                );
            }
            rule.process_filter = norm_pf;
        }
        if let Some(ref scope) = rule.target_scope {
            rule.target_scope = normalize_and_validate_flow_target_criteria(scope)
                .map_err(|e| anyhow!("规则「{}」目标范围配置无效：{e}", rule.name))?;
        }
        if rule.has_target_scope() {
            match rule.action {
                RuleAction::Direct => {
                    bail!("规则「{}」为直连规则，无需配置「仅指定目标」过滤条件", rule.name);
                }
                RuleAction::Proxy { .. } | RuleAction::Block => {
                    if rule.kill_switch {
                        bail!(
                            "规则「{}」仅针对指定目标生效，不支持开启防泄露（Kill Switch）",
                            rule.name
                        );
                    }
                    if !rule.split_lanes.is_empty() {
                        bail!(
                            "规则「{}」仅针对指定目标生效，暂不支持同时配置副通道分流例外（Split-Lane）",
                            rule.name
                        );
                    }
                }
            }
        }
        if rule.name.is_empty() {
            rule.name = match rule.match_mode {
                antlane_common::MatchMode::ExecutablePath
                | antlane_common::MatchMode::ProcessName => Path::new(&rule.pattern)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&rule.pattern)
                    .to_string(),
                antlane_common::MatchMode::DirectoryPrefix => rule.pattern.clone(),
                antlane_common::MatchMode::PackageFamily => rule
                    .pattern
                    .rsplit_once('_')
                    .map(|(n, _)| n)
                    .unwrap_or(&rule.pattern)
                    .to_string(),
            };
        }

        match rule.action {
            RuleAction::Proxy { proxy_id } => {
                if proxy_id != BUILTIN_MIHOMO_PROXY_ID {
                    bail!("规则「{}」引用了无效代理 ID", rule.name);
                }
                rule.mihomo_target = rule
                    .mihomo_target
                    .take()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                if let Some(ref target) = rule.mihomo_target {
                    if !is_valid_rule_target_input(target) {
                        bail!("规则「{}」的策略组或节点名称包含非法字符", rule.name);
                    }
                    if target
                        .to_ascii_lowercase()
                        .starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
                    {
                        let Some(custom_id) = parse_custom_proxy_mihomo_name(target) else {
                            bail!("规则「{}」引用的独立代理标识格式无效", rule.name);
                        };
                        if !valid_proxy_ids.contains(&custom_id) {
                            if skipped_proxy_ids.contains(&custom_id) {
                                let entry = match preset_name {
                                    Some(pn) => format!(
                                        "预设「{}」应用规则「{}」(所引用的独立代理因版本不兼容被跳过)",
                                        pn, rule.name
                                    ),
                                    None => format!(
                                        "应用规则「{}」(所引用的独立代理因版本不兼容被跳过)",
                                        rule.name
                                    ),
                                };
                                skipped_items.push(entry);
                                continue;
                            }
                            bail!(
                                "规则「{}」引用的独立代理服务器（{}）不存在于备份中",
                                rule.name,
                                custom_id
                            );
                        }
                    } else if is_cross_profile_mihomo_name(target)
                        && parse_cross_profile_node_mihomo_name(target).is_none()
                    {
                        bail!("规则「{}」引用的跨订阅节点标识格式无效", rule.name);
                    }
                }
                if !rule.split_lanes.is_empty() {
                    let normalized_lanes = normalize_and_validate_split_lanes(&rule.split_lanes)
                        .map_err(|e| anyhow!("规则「{}」副通道配置无效: {e}", rule.name))?;
                    let mut valid_lanes = Vec::with_capacity(normalized_lanes.len());
                    let mut skip_rule_for_missing_proxy = false;
                    for lane in normalized_lanes {
                        if lane.id == rule.id || crate::engine::is_reserved_rule_id(lane.id) {
                            bail!(
                                "规则「{}」副通道「{}」的 ID 与规则或系统保留 ID 冲突",
                                rule.name,
                                lane.name
                            );
                        }
                        if !seen_entity_ids.insert(lane.id) {
                            bail!(
                                "规则「{}」副通道「{}」的 ID（{}）与其他规则或副通道 ID 冲突",
                                rule.name,
                                lane.name,
                                lane.id
                            );
                        }
                        if let SplitLaneTarget::Proxy { ref mihomo_target } = lane.target {
                            if !is_valid_rule_target_input(mihomo_target) {
                                bail!(
                                    "规则「{}」副通道「{}」的策略组或节点名称包含非法字符",
                                    rule.name,
                                    lane.name
                                );
                            }
                            if rule.kill_switch
                                && crate::mihomo::is_direct_like_outbound(mihomo_target)
                            {
                                bail!(
                                    "开启防泄露（Kill Switch）的规则「{}」不允许副通道「{}」代理目标直接绑定 DIRECT / PASS / COMPATIBLE",
                                    rule.name,
                                    lane.name
                                );
                            }
                            if mihomo_target
                                .to_ascii_lowercase()
                                .starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
                            {
                                let Some(custom_id) =
                                    parse_custom_proxy_mihomo_name(mihomo_target)
                                else {
                                    bail!(
                                        "规则「{}」副通道「{}」引用的独立代理标识格式无效",
                                        rule.name,
                                        lane.name
                                    );
                                };
                                if !valid_proxy_ids.contains(&custom_id) {
                                    if skipped_proxy_ids.contains(&custom_id) {
                                        let entry = match preset_name {
                                            Some(pn) => format!(
                                                "预设「{}」应用规则「{}」副通道「{}」(所引用的独立代理因版本不兼容被跳过)",
                                                pn, rule.name, lane.name
                                            ),
                                            None => format!(
                                                "应用规则「{}」副通道「{}」(所引用的独立代理因版本不兼容被跳过)",
                                                rule.name, lane.name
                                            ),
                                        };
                                        skipped_items.push(entry);
                                        skip_rule_for_missing_proxy = true;
                                        break;
                                    }
                                    bail!(
                                        "规则「{}」副通道「{}」引用的独立代理服务器（{}）不存在于备份中",
                                        rule.name,
                                        lane.name,
                                        custom_id
                                    );
                                }
                            } else if is_cross_profile_mihomo_name(mihomo_target)
                                && parse_cross_profile_node_mihomo_name(mihomo_target).is_none()
                            {
                                bail!(
                                    "规则「{}」副通道「{}」引用的跨订阅节点标识格式无效",
                                    rule.name,
                                    lane.name
                                );
                            }
                        }
                        valid_lanes.push(lane);
                    }
                    if skip_rule_for_missing_proxy {
                        continue;
                    }
                    rule.split_lanes = valid_lanes;
                }
                if let Some(ref eg) = rule.exit_guard {
                    let norm_eg = normalize_and_validate_exit_guard(eg)
                        .map_err(|e| anyhow!("规则「{}」Exit Guard 配置无效: {e}", rule.name))?;
                    let mut skip_rule_for_missing_eg_proxy = false;
                    if let ExitGuardAction::Failover {
                        ref fallback_target,
                        ..
                    } = norm_eg.action
                    {
                        if !fallback_target.is_empty() {
                            if !is_valid_rule_target_input(fallback_target) {
                                bail!(
                                    "规则「{}」Exit Guard 备用出口目标名称包含非法字符",
                                    rule.name
                                );
                            }
                            if rule.kill_switch
                                && crate::mihomo::is_direct_like_outbound(fallback_target)
                            {
                                bail!(
                                    "开启防泄露（Kill Switch）的规则「{}」不允许 Exit Guard 备用出口直接绑定 DIRECT / PASS / COMPATIBLE",
                                    rule.name
                                );
                            }
                            if fallback_target
                                .to_ascii_lowercase()
                                .starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
                            {
                                let Some(custom_id) =
                                    parse_custom_proxy_mihomo_name(fallback_target)
                                else {
                                    bail!(
                                        "规则「{}」Exit Guard 备用出口引用的独立代理标识格式无效",
                                        rule.name
                                    );
                                };
                                if !valid_proxy_ids.contains(&custom_id) {
                                    if skipped_proxy_ids.contains(&custom_id) {
                                        let entry = match preset_name {
                                            Some(pn) => format!(
                                                "预设「{}」应用规则「{}」Exit Guard 备用出口(所引用的独立代理因版本不兼容被跳过)",
                                                pn, rule.name
                                            ),
                                            None => format!(
                                                "应用规则「{}」Exit Guard 备用出口(所引用的独立代理因版本不兼容被跳过)",
                                                rule.name
                                            ),
                                        };
                                        skipped_items.push(entry);
                                        skip_rule_for_missing_eg_proxy = true;
                                    } else {
                                        bail!(
                                            "规则「{}」Exit Guard 备用出口引用的独立代理服务器（{}）不存在于备份中",
                                            rule.name,
                                            custom_id
                                        );
                                    }
                                }
                            } else if is_cross_profile_mihomo_name(fallback_target)
                                && parse_cross_profile_node_mihomo_name(fallback_target).is_none()
                            {
                                bail!(
                                    "规则「{}」Exit Guard 备用出口引用的跨订阅节点标识格式无效",
                                    rule.name
                                );
                            }
                        }
                    }
                    if skip_rule_for_missing_eg_proxy {
                        continue;
                    }
                    rule.exit_guard = Some(norm_eg);
                }
            }
            RuleAction::Direct | RuleAction::Block => {
                if !rule.split_lanes.is_empty() {
                    bail!(
                        "规则「{}」为非代理规则，不允许配置副通道分流例外（split_lanes）",
                        rule.name
                    );
                }
                if rule.exit_guard.is_some() {
                    bail!(
                        "规则「{}」为非代理规则，不允许配置 AI 出口风控守护（exit_guard）",
                        rule.name
                    );
                }
                rule.mihomo_target = None;
                rule.allow_quic = false;
                rule.bypass_tailscale = false;
                rule.bypass_lan_direct = false;
                rule.split_lanes.clear();
                rule.exit_guard = None;
            }
        }

        if matches!(
            rule.match_mode,
            antlane_common::MatchMode::ExecutablePath | antlane_common::MatchMode::DirectoryPrefix
        ) && !Path::new(&rule.pattern).exists()
            && !missing_local_paths.contains(&rule.pattern)
        {
            missing_local_paths.push(rule.pattern.clone());
        }

        validated_rules.push(rule);
    }
    Ok(validated_rules)
}

/// Reconciles imported presets against the local machine's existing profile/template registries
/// after a sanitized cross-machine backup import, degrading missing IDs to non-blocking warnings.
pub fn reconcile_imported_presets_with_local_registries(
    presets: &mut PresetRegistry,
    local_profiles: &MihomoProfileRegistry,
    local_templates: &RoutingTemplateRegistry,
    warnings: &mut Vec<BackupWarning>,
) {
    let valid_profile_ids: HashSet<Uuid> = local_profiles.profiles.iter().map(|p| p.id).collect();
    let valid_template_ids: HashSet<Uuid> =
        local_templates.templates.iter().map(|t| t.id).collect();
    let active_preset_id = presets.active_preset_id;
    let mut missing_profiles_count = 0usize;
    let mut missing_templates_count = 0usize;
    let mut missing_cross_profile_refs_count = 0usize;

    for preset in &mut presets.presets {
        let is_active = preset.id == active_preset_id;
        if let Some(pid) = preset.active_profile_id {
            if !valid_profile_ids.contains(&pid) {
                missing_profiles_count += 1;
                if is_active {
                    preset.active_profile_id = local_profiles
                        .active_profile_id
                        .filter(|id| valid_profile_ids.contains(id))
                        .or_else(|| local_profiles.profiles.first().map(|p| p.id));
                }
                preset.group_selections.clear();
                preset.group_selections_state = GroupSelectionsState::FreshBlank;
            }
        }
        for rule in &preset.rules {
            if let Some((pid, _)) = rule
                .mihomo_target
                .as_deref()
                .and_then(parse_cross_profile_node_mihomo_name)
            {
                if !valid_profile_ids.contains(&pid) {
                    missing_cross_profile_refs_count += 1;
                }
            }
            for lane in &rule.split_lanes {
                if let SplitLaneTarget::Proxy { ref mihomo_target } = lane.target {
                    if let Some((pid, _)) = parse_cross_profile_node_mihomo_name(mihomo_target) {
                        if !valid_profile_ids.contains(&pid) {
                            missing_cross_profile_refs_count += 1;
                        }
                    }
                }
            }
            if let Some(ref eg) = rule.exit_guard {
                if let ExitGuardAction::Failover {
                    ref fallback_target,
                    ..
                } = eg.action
                {
                    if let Some((pid, _)) = parse_cross_profile_node_mihomo_name(fallback_target) {
                        if !valid_profile_ids.contains(&pid) {
                            missing_cross_profile_refs_count += 1;
                        }
                    }
                }
            }
        }
        if let DefaultAppPolicy::Proxy {
            mihomo_target: Some(ref t),
            ..
        } = preset.default_app_policy
        {
            if let Some((pid, _)) = parse_cross_profile_node_mihomo_name(t) {
                if !valid_profile_ids.contains(&pid) {
                    missing_cross_profile_refs_count += 1;
                }
            }
        }
        if let Some(tid) = preset.active_routing_template_id {
            if !is_builtin_template_id(tid) && !valid_template_ids.contains(&tid) {
                missing_templates_count += 1;
                if is_active {
                    preset.active_routing_template_id = local_templates
                        .active_template_id
                        .filter(|id| is_builtin_template_id(*id) || valid_template_ids.contains(id));
                }
                preset.group_selections.clear();
                preset.group_selections_state = GroupSelectionsState::FreshBlank;
            }
        }
    }

    if missing_profiles_count > 0 {
        warnings.push(BackupWarning {
            code: "presets_missing_local_profiles".to_string(),
            message: format!(
                "有 {missing_profiles_count} 个预设引用的订阅在本机不存在（脱敏备份不包含订阅内容）；当前激活方案已对齐到本机现有订阅，未激活方案已保留缺失引用，需重新绑定订阅后才可切换。"
            ),
        });
    }
    if missing_templates_count > 0 {
        warnings.push(BackupWarning {
            code: "presets_missing_local_templates".to_string(),
            message: format!(
                "有 {missing_templates_count} 个预设引用的自定义规则模板在本机不存在（脱敏备份不包含自定义模板）；当前激活方案已对齐到本机现有模板，未激活方案已保留缺失引用，需重新绑定模板后才可切换。"
            ),
        });
    }
    if missing_cross_profile_refs_count > 0 {
        warnings.push(BackupWarning {
            code: "cross_profile_missing_local_profiles".to_string(),
            message: format!(
                "有 {missing_cross_profile_refs_count} 条规则或默认策略引用的跨订阅节点来源订阅在本机不存在；已保留原目标（开启防泄露的规则将保持阻断），请重新绑定。"
            ),
        });
    }
}

fn parse_tolerant_profiles(
    raw: Value,
    skipped_items: &mut Vec<String>,
) -> Result<BackupProfilesPayload> {
    let shell: TolerantProfilesShell =
        serde_json::from_value(raw).context("解析 profiles 数据失败")?;
    if shell.items.len() > MAX_PROFILES {
        bail!("订阅/配置数量超过上限（{}）", MAX_PROFILES);
    }
    let mut items = Vec::with_capacity(shell.items.len());
    for (idx, item) in shell.items.into_iter().enumerate() {
        let label = item_label(&item, &format!("profile#{idx}"));
        match serde_json::from_value::<MihomoProfile>(item) {
            Ok(p) => items.push(p),
            Err(e) => {
                skipped_items.push(format!("订阅「{label}」({e})"));
            }
        }
    }
    let mut yaml_files = HashMap::with_capacity(shell.yaml_files.len());
    for (raw_key, yaml_val) in shell.yaml_files {
        match Uuid::parse_str(raw_key.trim()) {
            Ok(id) => {
                yaml_files.insert(id, yaml_val);
            }
            Err(_) => {
                skipped_items.push(format!("订阅 YAML 键值「{raw_key}」(非有效 UUID)"));
            }
        }
    }
    Ok(BackupProfilesPayload {
        active_profile_id: shell.active_profile_id,
        items,
        yaml_files,
    })
}

fn parse_tolerant_routing_templates(
    raw: Value,
    skipped_items: &mut Vec<String>,
) -> Result<BackupRoutingTemplatesPayload> {
    let shell: TolerantRoutingTemplatesShell =
        serde_json::from_value(raw).context("解析 routing_templates 数据失败")?;
    if shell.items.len() > MAX_ROUTING_TEMPLATES {
        bail!("自定义规则模板数量超过上限（{}）", MAX_ROUTING_TEMPLATES);
    }
    let mut items = Vec::with_capacity(shell.items.len());
    for (idx, item) in shell.items.into_iter().enumerate() {
        let label = item_label(&item, &format!("template#{idx}"));
        match serde_json::from_value::<RoutingTemplate>(item) {
            Ok(t) => items.push(t),
            Err(e) => {
                skipped_items.push(format!("规则模板「{label}」({e})"));
            }
        }
    }
    let mut yaml_files = HashMap::with_capacity(shell.yaml_files.len());
    for (raw_key, yaml_val) in shell.yaml_files {
        match Uuid::parse_str(raw_key.trim()) {
            Ok(id) => {
                yaml_files.insert(id, yaml_val);
            }
            Err(_) => {
                skipped_items.push(format!("规则模板 YAML 键值「{raw_key}」(非有效 UUID)"));
            }
        }
    }
    Ok(BackupRoutingTemplatesPayload {
        active_template_id: shell.active_template_id,
        items,
        yaml_files,
    })
}

fn is_valid_backup_theme_palette(palette: &str) -> bool {
    if matches!(palette, "default" | "atelier" | "spring" | "eve") {
        return true;
    }
    let Some(slug) = palette.strip_prefix("custom:") else {
        return false;
    };
    if slug.is_empty() || slug.len() > 40 || slug == "default" || slug == "atelier" {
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

fn parse_tolerant_ui_prefs(raw: Option<Value>, warnings: &mut Vec<BackupWarning>) -> Option<BackupUiPrefs> {
    let mut val = raw.filter(|v| !v.is_null())?;
    let mut dropped = Vec::new();
    if let Value::Object(ref mut obj) = val {
        if let Some(raw_palette) = obj.get("theme_palette") {
            if !raw_palette.is_null() {
                let valid = raw_palette
                    .as_str()
                    .is_some_and(is_valid_backup_theme_palette);
                if !valid {
                    let raw_repr = raw_palette
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| raw_palette.to_string());
                    dropped.push(format!("theme_palette={raw_repr}"));
                    obj.remove("theme_palette");
                }
            }
        }
    }
    let Ok(mut prefs) = serde_json::from_value::<BackupUiPrefs>(val) else {
        warnings.push(BackupWarning {
            code: "ui_prefs_ignored".to_string(),
            message: "备份中的界面偏好字段格式不兼容，已忽略界面偏好还原。".to_string(),
        });
        return None;
    };

    if let Some(ref loc) = prefs.locale {
        if !matches!(loc.as_str(), "zh-CN" | "zh-TW" | "en" | "ru") {
            dropped.push(format!("locale={loc}"));
            prefs.locale = None;
        }
    }
    if let Some(ref theme) = prefs.theme_mode {
        if !matches!(theme.as_str(), "system" | "light" | "dark") {
            dropped.push(format!("theme_mode={theme}"));
            prefs.theme_mode = None;
        }
    }
    if !dropped.is_empty() {
        warnings.push(BackupWarning {
            code: "ui_prefs_partial".to_string(),
            message: format!(
                "已跳过当前版本不支持的界面偏好值：{}",
                dropped.join(", ")
            ),
        });
    }
    Some(prefs)
}

fn sanitize_future_enum_field<T: for<'de> Deserialize<'de>>(
    obj: &mut serde_json::Map<String, Value>,
    key: &str,
    dotted_path: &str,
    fallbacks: &mut Vec<String>,
) {
    let Some(val) = obj.get(key) else {
        return;
    };
    if val.is_null() {
        return;
    }
    if serde_json::from_value::<T>(val.clone()).is_err() {
        let raw_repr = val
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| val.to_string());
        obj.remove(key);
        fallbacks.push(format!("{dotted_path}={raw_repr}"));
    }
}

fn parse_tolerant_mihomo_config(
    mut raw: Value,
    warnings: &mut Vec<BackupWarning>,
) -> Result<MihomoConfig> {
    let mut fallbacks = Vec::new();
    if let Some(obj) = raw.as_object_mut() {
        sanitize_future_enum_field::<MihomoMode>(obj, "mode", "mihomo_config.mode", &mut fallbacks);
        sanitize_future_enum_field::<MihomoLogLevel>(
            obj,
            "log_level",
            "mihomo_config.log_level",
            &mut fallbacks,
        );
        sanitize_future_enum_field::<MixedDefaultPolicy>(
            obj,
            "mixed_default_policy",
            "mihomo_config.mixed_default_policy",
            &mut fallbacks,
        );
        if let Some(dns_obj) = obj.get_mut("dns").and_then(Value::as_object_mut) {
            sanitize_future_enum_field::<DnsProxyScope>(
                dns_obj,
                "scope",
                "mihomo_config.dns.scope",
                &mut fallbacks,
            );
            sanitize_future_enum_field::<DnsEnhancedMode>(
                dns_obj,
                "enhanced_mode",
                "mihomo_config.dns.enhanced_mode",
                &mut fallbacks,
            );
        }
    }
    if !fallbacks.is_empty() {
        warnings.push(BackupWarning {
            code: "enum_fallback".to_string(),
            message: format!(
                "已将当前版本不支持的配置枚举值回退为默认值：{}",
                fallbacks.join(", ")
            ),
        });
    }
    serde_json::from_value(raw).context("解析 mihomo_config 失败")
}

/// Decrypts, migrates, parses (with high->low tolerant compatibility), and fully validates a backup JSON.
pub fn prepare_backup_import(
    json_content: &str,
    passphrase: Option<&str>,
    relay_port: u16,
    blocked_internal_ports: &[u16],
    active_mihomo_exe: Option<&Path>,
) -> Result<PreparedBackupImport> {
    let env = parse_envelope(json_content)?;
    let envelope_info = inspect_envelope_struct(&env);
    if !envelope_info.compatible {
        bail!(
            "{}",
            envelope_info
                .incompatibility_reason
                .unwrap_or_else(|| "备份格式版本过高，无法导入".to_string())
        );
    }

    let mut payload_val = decrypt_envelope_payload(&env, passphrase)?;
    migrate_backup_payload_json(env.schema_version, &mut payload_val)?;

    let unknown_fields = scan_unknown_fields(&payload_val);
    let mut skipped_items = Vec::new();
    let mut warnings = Vec::new();
    let mut missing_local_paths = Vec::new();
    let mut proxies_missing_passwords = Vec::new();

    if envelope_info.newer_version {
        warnings.push(BackupWarning {
            code: "newer_version".to_string(),
            message: format!(
                "该备份来自较新版本 Antlane（v{} / schema v{}），当前版本（v{}）将尽力兼容导入并跳过未知项。",
                envelope_info.app_version,
                envelope_info.schema_version,
                env!("CARGO_PKG_VERSION")
            ),
        });
    }

    let payload_obj = payload_val
        .as_object_mut()
        .ok_or_else(|| anyhow!("备份 payload 必须为 JSON 对象"))?;

    let app_raw = payload_obj
        .remove("app_config")
        .ok_or_else(|| anyhow!("备份缺少 app_config"))?;
    let mihomo_raw = payload_obj
        .remove("mihomo_config")
        .ok_or_else(|| anyhow!("备份缺少 mihomo_config"))?;
    let profiles_raw = payload_obj.remove("profiles").filter(|v| !v.is_null());
    let routing_templates_raw = payload_obj
        .remove("routing_templates")
        .filter(|v| !v.is_null());
    let presets_raw = payload_obj.remove("presets").filter(|v| !v.is_null());
    let automation_raw = payload_obj.remove("automation").filter(|v| !v.is_null());
    let ui_prefs_raw = payload_obj.remove("ui_prefs");

    let custom_binary_present = mihomo_raw
        .get("custom_binary_path")
        .and_then(Value::as_str)
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let bundled_alias_present = mihomo_raw
        .get("bundled_binary_name")
        .and_then(Value::as_str)
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);

    let (mut app_config, skipped_proxy_ids) =
        parse_tolerant_app_config(app_raw, &mut skipped_items)?;
    let mut mihomo_config = parse_tolerant_mihomo_config(mihomo_raw, &mut warnings)?;
    mihomo_config.custom_binary_path = None;
    mihomo_config.bundled_binary_name = None;
    if custom_binary_present {
        warnings.push(BackupWarning {
            code: "custom_binary_ignored".to_string(),
            message: "出于安全原因，备份中的自定义内核路径已忽略，将保留当前机器内核设置。".to_string(),
        });
    }
    if bundled_alias_present {
        warnings.push(BackupWarning {
            code: "bundled_binary_name_ignored".to_string(),
            message: "出于安全原因，备份中的内置内核自定义文件名已忽略，将保留当前机器内核设置。".to_string(),
        });
    }

    let mut profiles = match profiles_raw {
        Some(raw) => Some(parse_tolerant_profiles(raw, &mut skipped_items)?),
        None => None,
    };
    let mut routing_templates = match routing_templates_raw {
        Some(raw) => Some(parse_tolerant_routing_templates(raw, &mut skipped_items)?),
        None => None,
    };
    let ui_prefs = parse_tolerant_ui_prefs(ui_prefs_raw, &mut warnings);

    // 1. Validate Mihomo core config before proxy loopback port check so mixed_port is validated.
    if mihomo_config.mixed_port_enabled && mihomo_config.mixed_port == 0 {
        bail!("Mixed 端口必须在 1..=65535 之间");
    }
    if mihomo_config.mixed_port_enabled
        && (mihomo_config.mixed_port == relay_port
            || (mihomo_config.enabled && blocked_internal_ports.contains(&mihomo_config.mixed_port)))
    {
        bail!(
            "Mixed 端口（{}）与 Antlane 或内置内核内部监听端口冲突",
            mihomo_config.mixed_port
        );
    }
    let trimmed_url = mihomo_config.delay_test_url.trim().to_string();
    if trimmed_url.is_empty() {
        mihomo_config.delay_test_url = "https://www.gstatic.com/generate_204".to_string();
    } else {
        validate_http_url(&trimmed_url)?;
        mihomo_config.delay_test_url = trimmed_url;
    }
    mihomo_config.delay_test_timeout_ms = mihomo_config.delay_test_timeout_ms.clamp(500, 15000);
    validate_dns_config(&mut mihomo_config.dns)?;
    validate_custom_rules(&mut mihomo_config.custom_rules)?;

    // 2. Validate custom proxies cleanly & prevent loopback loops.
    let mut seen_proxy_ids = HashSet::new();
    let mut normalized_proxies = Vec::with_capacity(app_config.proxies.len());
    for mut proxy in app_config.proxies.drain(..) {
        if !seen_proxy_ids.insert(proxy.id) {
            bail!("备份包含重复的独立代理服务器 ID：{}", proxy.id);
        }
        if let Some(p) = proxy.password.as_deref() {
            if p.starts_with("dpapi:") || p == PASSWORD_MASK || p.is_empty() {
                proxy.password = None;
            }
        }
        if let Some(y) = proxy.mihomo_node_yaml.as_deref() {
            if y.starts_with("dpapi:") || y == PASSWORD_MASK || y.trim().is_empty() {
                proxy.mihomo_node_yaml = None;
            }
        }
        let proxy =
            crate::engine::normalize_and_validate_custom_proxy_for_import(proxy)?;
        if is_loopback_host_str(&proxy.host)
            && (proxy.port == relay_port
                || (mihomo_config.enabled && blocked_internal_ports.contains(&proxy.port))
                || (mihomo_config.enabled
                    && mihomo_config.mixed_port_enabled
                    && proxy.port == mihomo_config.mixed_port))
        {
            bail!(
                "独立代理「{}」的监听端口（{}）与 Antlane 或内置内核监听端口冲突",
                proxy.name,
                proxy.port
            );
        }
        if (proxy.username.is_some() && proxy.password.is_none())
            || (proxy.is_mihomo_node() && proxy.mihomo_node_yaml.is_none())
        {
            proxies_missing_passwords.push(proxy.name.clone());
        }
        normalized_proxies.push(proxy);
    }
    app_config.proxies = normalized_proxies;
    let valid_proxy_ids: HashSet<Uuid> = app_config.proxies.iter().map(|p| p.id).collect();

    // 3. Migrate legacy v0.1 direct-proxy rules, then validate every AppRule and DefaultAppPolicy.
    // For v3 backups containing `presets`, `app_config.rules` is a projection of the active preset
    // and will be overwritten after preset validation; collect its skipped entries separately so
    // active-preset skipped rules are not reported twice.
    let _ = migrate_legacy_external_proxy_rules(&mut app_config);
    let mut raw_rules = Vec::new();
    std::mem::swap(&mut raw_rules, &mut app_config.rules);
    let mut discarded_projection_skipped = Vec::new();
    let mut discarded_projection_missing = Vec::new();
    let (top_skipped, top_missing) = if presets_raw.is_some() {
        (&mut discarded_projection_skipped, &mut discarded_projection_missing)
    } else {
        (&mut skipped_items, &mut missing_local_paths)
    };
    app_config.rules = validate_and_normalize_rules(
        raw_rules,
        &valid_proxy_ids,
        &skipped_proxy_ids,
        active_mihomo_exe,
        None,
        top_skipped,
        top_missing,
    )?;
    validate_and_normalize_default_app_policy(
        &mut app_config.default_app_policy,
        &valid_proxy_ids,
        &skipped_proxy_ids,
        &mut warnings,
        "默认策略",
    )?;

    let (normalized_direct_bypass, _) =
        normalize_and_validate_direct_bypass_config(&app_config.direct_bypass)
            .map_err(|e| anyhow!("备份中的直连旁路策略无效：{e}"))?;
    app_config.direct_bypass = normalized_direct_bypass;

    app_config.system_updater.target_override = app_config
        .system_updater
        .target_override
        .take()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref target) = app_config.system_updater.target_override {
        if !is_valid_rule_target_input(target) {
            bail!("备份中系统应用更新通道指定的策略组或节点名称包含非法字符");
        }
        if target.eq_ignore_ascii_case("REJECT")
            || target.eq_ignore_ascii_case("PASS")
            || target.eq_ignore_ascii_case("COMPATIBLE")
            || target.eq_ignore_ascii_case(SYSTEM_UPDATER_LISTENER_NAME)
        {
            bail!("备份中系统应用更新通道指定的保留目标 '{}' 无效", target);
        }
        if target
            .to_ascii_lowercase()
            .starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
        {
            let Some(custom_id) = parse_custom_proxy_mihomo_name(target) else {
                bail!("备份中系统应用更新通道引用的独立代理标识格式无效");
            };
            if !valid_proxy_ids.contains(&custom_id) {
                if skipped_proxy_ids.contains(&custom_id) {
                    app_config.system_updater.target_override = None;
                    warnings.push(BackupWarning {
                        code: "system_updater_target_cleared".into(),
                        message: "系统应用更新通道引用的独立代理因不兼容被跳过，已重置为自动路由".into(),
                    });
                } else {
                    bail!(
                        "备份中系统应用更新通道引用的独立代理服务器（{}）不存在",
                        custom_id
                    );
                }
            }
        } else if is_cross_profile_mihomo_name(target)
            && parse_cross_profile_node_mihomo_name(target).is_none()
        {
            bail!("备份中系统应用更新通道引用的跨订阅节点标识格式无效");
        }
    }
    if let Some(fb_id) = app_config.system_updater.fallback_proxy_id {
        if !valid_proxy_ids.contains(&fb_id) {
            app_config.system_updater.fallback_proxy_id = None;
        }
    }

    app_config.wsl_proxy.target_override = app_config
        .wsl_proxy
        .target_override
        .take()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref target) = app_config.wsl_proxy.target_override {
        if !is_valid_rule_target_input(target) {
            bail!("备份中 WSL 代理指定的策略组或节点名称包含非法字符");
        }
        if target.eq_ignore_ascii_case("REJECT")
            || target.eq_ignore_ascii_case("PASS")
            || target.eq_ignore_ascii_case("COMPATIBLE")
            || target.eq_ignore_ascii_case(antlane_common::WSL_PROXY_LISTENER_NAME)
            || target.eq_ignore_ascii_case(SYSTEM_UPDATER_LISTENER_NAME)
            || target.eq_ignore_ascii_case(MIXED_PORT_LISTENER_NAME)
            || target
                .to_ascii_lowercase()
                .starts_with(antlane_common::WSL_MIXED_LISTENER_PREFIX)
        {
            bail!("备份中 WSL 代理指定的保留目标 '{}' 无效", target);
        }
        if target
            .to_ascii_lowercase()
            .starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
        {
            let Some(custom_id) = parse_custom_proxy_mihomo_name(target) else {
                bail!("备份中 WSL 代理引用的独立代理标识格式无效");
            };
            if !valid_proxy_ids.contains(&custom_id) {
                app_config.wsl_proxy.target_override = None;
                warnings.push(BackupWarning {
                    code: "wsl_proxy_target_cleared".into(),
                    message: "WSL 代理引用的独立代理不存在，已重置为跟随规则".into(),
                });
            }
        } else if is_cross_profile_mihomo_name(target)
            && parse_cross_profile_node_mihomo_name(target).is_none()
        {
            bail!("备份中 WSL 代理引用的跨订阅节点标识格式无效");
        }
    }
    if let Some(fb_id) = app_config.wsl_proxy.fallback_proxy_id {
        if !valid_proxy_ids.contains(&fb_id) {
            app_config.wsl_proxy.fallback_proxy_id = None;
        }
    }
    if app_config.wsl_proxy.port == 0 {
        app_config.wsl_proxy.port = 7898;
    }
    let mut reserved_wsl_ports: HashSet<u16> = blocked_internal_ports.iter().copied().collect();
    reserved_wsl_ports.insert(relay_port);
    if mihomo_config.mixed_port_enabled && mihomo_config.mixed_port > 0 {
        reserved_wsl_ports.insert(mihomo_config.mixed_port);
    }
    for proxy in &app_config.proxies {
        if proxy.port > 0 && is_loopback_host_str(&proxy.host) {
            reserved_wsl_ports.insert(proxy.port);
        }
    }
    if crate::wsl::wsl_config_reserves_mixed_port(&app_config.wsl_proxy)
        && reserved_wsl_ports.contains(&app_config.wsl_proxy.port)
    {
        let original = app_config.wsl_proxy.port;
        let mut replacement = 7898u16;
        loop {
            if replacement != 0 && !reserved_wsl_ports.contains(&replacement) {
                break;
            }
            replacement = replacement.wrapping_add(1);
            if replacement == 0 {
                replacement = 1;
            }
        }
        app_config.wsl_proxy.port = replacement;
        warnings.push(BackupWarning {
            code: "wsl_proxy_port_reassigned".into(),
            message: format!(
                "WSL 混合端口 {original} 与内置内核或中继端口冲突，已自动重新分配为 {replacement}"
            ),
        });
    }

    // 3b. Validate and normalize managed custom inbound listeners.
    if app_config.custom_listeners.len() > MAX_CUSTOM_LISTENERS {
        bail!(
            "备份中自定义入站监听器数量超过上限（{}）",
            MAX_CUSTOM_LISTENERS
        );
    }
    let mut reserved_listener_ports = reserved_wsl_ports;
    if crate::wsl::wsl_config_reserves_mixed_port(&app_config.wsl_proxy)
        && app_config.wsl_proxy.port > 0
    {
        reserved_listener_ports.insert(app_config.wsl_proxy.port);
    }
    let mut seen_listener_ids = HashSet::with_capacity(app_config.custom_listeners.len());
    let mut normalized_listeners = Vec::with_capacity(app_config.custom_listeners.len());
    for mut listener in app_config.custom_listeners.drain(..) {
        if !seen_listener_ids.insert(listener.id) {
            bail!("备份包含重复的自定义入站监听器 ID：{}", listener.id);
        }
        listener.name = listener.name.trim().to_string();
        if listener.name.is_empty()
            || listener.name.chars().count() > 64
            || listener.name.chars().any(|c| c.is_control())
        {
            bail!("备份中自定义入站监听器名称无效（ID: {}）", listener.id);
        }
        if listener.port == 0 {
            bail!(
                "备份中自定义入站监听器「{}」端口无效（不能为 0）",
                listener.name
            );
        }

        listener.username = listener
            .username
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(ref u) = listener.username {
            if u.chars().count() > 128 || u.chars().any(|c| c.is_control()) {
                bail!(
                    "备份中自定义入站监听器「{}」用户名包含非法字符或超出长度上限",
                    listener.name
                );
            }
        }
        if let Some(p) = listener.password.as_deref() {
            if p.starts_with("dpapi:") || p == PASSWORD_MASK || p.is_empty() {
                listener.password = None;
            }
        }
        if let Some(ref p) = listener.password {
            if p.chars().count() > 128 || p.chars().any(|c| c.is_control()) {
                bail!(
                    "备份中自定义入站监听器「{}」密码包含非法字符或超出长度上限",
                    listener.name
                );
            }
        }
        match (listener.username.is_some(), listener.password.is_some()) {
            (false, true) => {
                bail!(
                    "备份中自定义入站监听器「{}」配置了密码但缺少用户名",
                    listener.name
                );
            }
            (true, false) => {
                if listener.enabled {
                    listener.enabled = false;
                    warnings.push(BackupWarning {
                        code: "custom_listener_missing_password".into(),
                        message: format!(
                            "自定义入站监听器「{}」缺少认证密码，已自动禁用以避免未授权暴露；重新填写密码后可重新启用",
                            listener.name
                        ),
                    });
                }
            }
            _ => {}
        }

        listener.target_override = listener
            .target_override
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(ref target) = listener.target_override {
            if !is_valid_rule_target_input(target) {
                bail!(
                    "备份中自定义入站监听器「{}」指定的策略组或节点名称包含非法字符",
                    listener.name
                );
            }
            let lower = target.to_ascii_lowercase();
            if target.eq_ignore_ascii_case("PASS")
                || target.eq_ignore_ascii_case("COMPATIBLE")
                || target.eq_ignore_ascii_case(antlane_common::WSL_PROXY_LISTENER_NAME)
                || target.eq_ignore_ascii_case(SYSTEM_UPDATER_LISTENER_NAME)
                || target.eq_ignore_ascii_case(MIXED_PORT_LISTENER_NAME)
                || target.eq_ignore_ascii_case(SPLIT_DIRECT_LISTENER_NAME)
                || lower.starts_with(antlane_common::WSL_MIXED_LISTENER_PREFIX)
                || lower.starts_with(CUSTOM_LISTENER_PREFIX)
            {
                bail!(
                    "备份中自定义入站监听器「{}」指定的保留目标 '{}' 无效",
                    listener.name,
                    target
                );
            }
            if lower.starts_with(CUSTOM_PROXY_MIHOMO_PREFIX) {
                let Some(custom_id) = parse_custom_proxy_mihomo_name(target) else {
                    bail!(
                        "备份中自定义入站监听器「{}」引用的独立代理标识格式无效",
                        listener.name
                    );
                };
                if !valid_proxy_ids.contains(&custom_id) {
                    if listener.fail_closed {
                        listener.enabled = false;
                        warnings.push(BackupWarning {
                            code: "custom_listener_target_missing_disabled".into(),
                            message: format!(
                                "自定义入站监听器「{}」引用的独立代理不存在，为保持严格防串线已保留目标并自动禁用，请重新选择出口后再启用",
                                listener.name
                            ),
                        });
                    } else {
                        listener.target_override = None;
                        warnings.push(BackupWarning {
                            code: "custom_listener_target_cleared".into(),
                            message: format!(
                                "自定义入站监听器「{}」引用的独立代理不存在，已重置为跟随规则",
                                listener.name
                            ),
                        });
                    }
                }
            } else if is_cross_profile_mihomo_name(target)
                && parse_cross_profile_node_mihomo_name(target).is_none()
            {
                bail!(
                    "备份中自定义入站监听器「{}」引用的跨订阅节点标识格式无效",
                    listener.name
                );
            }
        }

        if listener.enabled {
            if reserved_listener_ports.contains(&listener.port) {
                let original = listener.port;
                match find_free_port(original, &reserved_listener_ports) {
                    Some(replacement) => {
                        listener.port = replacement;
                        reserved_listener_ports.insert(replacement);
                        warnings.push(BackupWarning {
                            code: "custom_listener_port_reassigned".into(),
                            message: format!(
                                "自定义入站监听器「{}」端口 {original} 与其他端口冲突，已自动重新分配为 {replacement}",
                                listener.name
                            ),
                        });
                    }
                    None => {
                        listener.enabled = false;
                        warnings.push(BackupWarning {
                            code: "custom_listener_disabled".into(),
                            message: format!(
                                "自定义入站监听器「{}」端口 {original} 冲突且无可用空闲端口，已自动禁用",
                                listener.name
                            ),
                        });
                    }
                }
            } else {
                reserved_listener_ports.insert(listener.port);
            }
        }
        normalized_listeners.push(listener);
    }
    app_config.custom_listeners = normalized_listeners;

    // 4. Verify referential integrity from mihomo custom_rules -> imported proxies.
    let valid_custom_names: HashSet<String> = app_config
        .proxies
        .iter()
        .map(|p| custom_proxy_mihomo_name(p.id).to_ascii_lowercase())
        .collect();
    let mut filtered_custom_rules = Vec::with_capacity(mihomo_config.custom_rules.len());
    for rule in mihomo_config.custom_rules.drain(..) {
        if let Some(target) = extract_custom_rule_target(&rule) {
            let lower = target.to_ascii_lowercase();
            if lower.starts_with(CUSTOM_PROXY_MIHOMO_PREFIX) && !valid_custom_names.contains(&lower) {
                if parse_custom_proxy_mihomo_name(target)
                    .is_some_and(|cid| skipped_proxy_ids.contains(&cid))
                {
                    skipped_items.push(format!("自定义分流规则「{rule}」(依赖的独立代理已跳过)"));
                    continue;
                }
                bail!("自定义分流规则「{rule}」引用的独立代理服务器不存在");
            }
        }
        filtered_custom_rules.push(rule);
    }
    mihomo_config.custom_rules = filtered_custom_rules;

    // 5. Validate imported profiles + YAML payloads (if included).
    let profiles_count = if let Some(ref mut prof_payload) = profiles {
        let mut seen_prof_ids = HashSet::new();
        for profile in &mut prof_payload.items {
            if !seen_prof_ids.insert(profile.id) {
                bail!("备份包含重复的订阅 ID：{}", profile.id);
            }
            profile.name = sanitize_profile_name(&profile.name)?;
            profile.user_agent = validate_user_agent(profile.user_agent.as_deref())?;
            profile.update_interval_minutes = profile.update_interval_minutes.min(720 * 60);
            profile.home_page = profile
                .home_page
                .as_deref()
                .and_then(sanitize_home_page_url);
            profile.last_error = None;
            if profile.source_type == ProfileSourceType::Remote {
                let raw_url = profile
                    .url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| anyhow!("远程订阅「{}」缺少 URL", profile.name))?;
                let parsed = validate_http_url(raw_url)?;
                profile.url = Some(parsed.to_string());
            } else {
                profile.url = None;
            }
        }

        prof_payload
            .yaml_files
            .retain(|id, _| seen_prof_ids.contains(id));

        for profile in &prof_payload.items {
            let Some(yaml) = prof_payload.yaml_files.get(&profile.id) else {
                bail!("订阅「{}」缺少对应的 YAML 配置内容", profile.name);
            };
            if yaml.trim().is_empty() {
                bail!("订阅「{}」的 YAML 配置为空", profile.name);
            }
            if yaml.len() > MAX_SUBSCRIPTION_YAML_BYTES {
                bail!(
                    "订阅「{}」的 YAML 超过 {} MiB 大小限制",
                    profile.name,
                    MAX_SUBSCRIPTION_YAML_BYTES / (1024 * 1024)
                );
            }
            let parsed_yaml: serde_yaml::Value = serde_yaml::from_str(yaml)
                .with_context(|| format!("订阅「{}」YAML 解析失败", profile.name))?;
            if !parsed_yaml.is_mapping() {
                bail!("订阅「{}」YAML 根节点不是有效映射", profile.name);
            }
        }

        if let Some(aid) = prof_payload.active_profile_id {
            if !seen_prof_ids.contains(&aid) {
                prof_payload.active_profile_id = prof_payload.items.first().map(|p| p.id);
                warnings.push(BackupWarning {
                    code: "active_profile_reassigned".to_string(),
                    message: "原激活订阅不在可导入列表中，已自动切换到首个可用订阅。".to_string(),
                });
            }
        }
        mihomo_config.active_profile_id = prof_payload.active_profile_id;
        mihomo_config.active_profile_name = prof_payload
            .active_profile_id
            .and_then(|aid| prof_payload.items.iter().find(|p| p.id == aid))
            .map(|p| p.name.clone());
        prof_payload.items.len()
    } else {
        warnings.push(BackupWarning {
            code: "profiles_omitted_keep_existing".to_string(),
            message: "该脱敏备份不包含订阅地址与节点 YAML，导入时将保留当前机器现有的订阅配置。".to_string(),
        });
        0
    };

    // 6. Validate imported custom routing templates + YAML payloads (if included).
    if let Some(ref mut tpl_payload) = routing_templates {
        let mut seen_tpl_ids = HashSet::new();
        for tpl in &mut tpl_payload.items {
            if is_builtin_template_id(tpl.id) {
                bail!("备份中自定义规则模板使用了系统内置模板 ID：{}", tpl.id);
            }
            if !seen_tpl_ids.insert(tpl.id) {
                bail!("备份包含重复的规则模板 ID：{}", tpl.id);
            }
            tpl.name = sanitize_template_name(&tpl.name)?;
            tpl.description = sanitize_template_description(&tpl.description)?;
            tpl.kind = RoutingTemplateKind::Custom;
        }

        tpl_payload
            .yaml_files
            .retain(|id, _| seen_tpl_ids.contains(id));

        for tpl in &mut tpl_payload.items {
            let Some(raw_yaml) = tpl_payload.yaml_files.get(&tpl.id) else {
                bail!("规则模板「{}」缺少对应的 YAML 配置内容", tpl.name);
            };
            let extracted = extract_and_validate_routing_template_yaml(raw_yaml)
                .with_context(|| format!("规则模板「{}」YAML 校验失败", tpl.name))?;
            tpl.group_count = extracted.stats.group_count;
            tpl.rule_provider_count = extracted.stats.rule_provider_count;
            tpl.rule_count = extracted.stats.rule_count;
            tpl.has_sniffer = extracted.stats.has_sniffer;
            tpl_payload.yaml_files.insert(tpl.id, extracted.yaml_content);
        }

        let requested_active = tpl_payload
            .active_template_id
            .or(mihomo_config.active_routing_template_id);
        let (reconciled_id, reconciled_name) = match requested_active {
            Some(tid) => {
                if let Some((builtin, _)) = find_builtin_template(tid) {
                    (Some(tid), Some(builtin.name))
                } else if let Some(custom) = tpl_payload.items.iter().find(|t| t.id == tid) {
                    (Some(tid), Some(custom.name.clone()))
                } else {
                    warnings.push(BackupWarning {
                        code: "active_routing_template_cleared".to_string(),
                        message: "原激活规则模板不在可导入列表中，已重置为使用订阅自带分流规则。"
                            .to_string(),
                    });
                    (None, None)
                }
            }
            None => (None, None),
        };
        tpl_payload.active_template_id = reconciled_id;
        mihomo_config.active_routing_template_id = reconciled_id;
        mihomo_config.active_routing_template_name = reconciled_name;
    }

    // 7. Validate imported presets (or wrap v1/v2 app_config + mihomo_config into "Default" preset).
    let had_presets_payload = presets_raw.is_some();
    let mut presets = if let Some(raw_presets) = presets_raw {
        let mut reg = parse_tolerant_preset_registry(raw_presets, &mut skipped_items)?;
        let mut seen_preset_ids = HashSet::new();
        let mut seen_preset_names = HashSet::new();
        for preset in &mut reg.presets {
            if !seen_preset_ids.insert(preset.id) {
                bail!("备份包含重复的预设 ID：{}", preset.id);
            }
            if preset.name.chars().any(|c| c.is_control()) {
                bail!("预设「{}」名称包含非法控制字符", preset.name);
            }
            preset.name = preset.name.trim().to_string();
            if preset.name.is_empty() {
                bail!("备份中存在名称为空的预设（ID: {}）", preset.id);
            }
            if preset.name.chars().count() > MAX_PRESET_NAME_CHARS {
                bail!(
                    "预设「{}」名称长度超过 {} 字符限制",
                    preset.name,
                    MAX_PRESET_NAME_CHARS
                );
            }
            if !seen_preset_names.insert(preset.name.to_ascii_lowercase()) {
                bail!("备份包含重复的预设名称：「{}」", preset.name);
            }
            let mut preset_rules = Vec::new();
            std::mem::swap(&mut preset_rules, &mut preset.rules);
            preset.rules = validate_and_normalize_rules(
                preset_rules,
                &valid_proxy_ids,
                &skipped_proxy_ids,
                active_mihomo_exe,
                Some(&preset.name),
                &mut skipped_items,
                &mut missing_local_paths,
            )?;
            let ctx_label = format!("预设「{}」默认策略", preset.name);
            validate_and_normalize_default_app_policy(
                &mut preset.default_app_policy,
                &valid_proxy_ids,
                &skipped_proxy_ids,
                &mut warnings,
                &ctx_label,
            )?;

            if let Some(ref prof_payload) = profiles {
                if let Some(pid) = preset.active_profile_id {
                    if !prof_payload.items.iter().any(|p| p.id == pid) {
                        bail!("预设「{}」引用的订阅配置（{}）不存在于备份中", preset.name, pid);
                    }
                }
            }
            if let Some(ref tpl_payload) = routing_templates {
                if let Some(tid) = preset.active_routing_template_id {
                    if !is_builtin_template_id(tid)
                        && !tpl_payload.items.iter().any(|t| t.id == tid)
                    {
                        bail!("预设「{}」引用的规则模板（{}）不存在于备份中", preset.name, tid);
                    }
                }
            }
        }
        strip_pending_selection_auth_in_registry(&mut reg);

        if !reg.presets.iter().any(|p| p.id == reg.active_preset_id) {
            let fallback_id = reg
                .presets
                .iter()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap_or(&reg.presets[0])
                .id;
            reg.active_preset_id = fallback_id;
            warnings.push(BackupWarning {
                code: "active_preset_reassigned".to_string(),
                message: "备份中原激活预设不在可导入列表中，已自动切换到首个可用预设。".to_string(),
            });
        }
        if let Some(active_preset) = reg.presets.iter().find(|p| p.id == reg.active_preset_id) {
            materialize_app_config_from_preset(&mut app_config, active_preset);
            let prof_name = active_preset.active_profile_id.and_then(|pid| {
                profiles
                    .as_ref()
                    .and_then(|p| p.items.iter().find(|item| item.id == pid))
                    .map(|item| item.name.clone())
            });
            let tpl_name = active_preset.active_routing_template_id.and_then(|tid| {
                find_builtin_template(tid).map(|(t, _)| t.name).or_else(|| {
                    routing_templates
                        .as_ref()
                        .and_then(|t| t.items.iter().find(|item| item.id == tid))
                        .map(|item| item.name.clone())
                })
            });
            materialize_mihomo_config_from_preset(
                &mut mihomo_config,
                active_preset,
                prof_name,
                tpl_name,
            );
            if let Some(ref mut prof_payload) = profiles {
                prof_payload.active_profile_id = active_preset.active_profile_id;
            }
            if let Some(ref mut tpl_payload) = routing_templates {
                tpl_payload.active_template_id = active_preset.active_routing_template_id;
            }
        }
        reg
    } else {
        let now_ms = now_unix_ms();
        PresetRegistry {
            active_preset_id: DEFAULT_PRESET_ID,
            revision: 1,
            presets: vec![ConfigPreset {
                id: DEFAULT_PRESET_ID,
                name: "Default".to_string(),
                default_app_policy: app_config.default_app_policy.clone(),
                rules: app_config.rules.clone(),
                active_profile_id: mihomo_config.active_profile_id,
                active_routing_template_id: mihomo_config.active_routing_template_id,
                mihomo_mode: mihomo_config.mode,
                group_selections: HashMap::new(),
                group_selections_state: GroupSelectionsState::FreshBlank,
                allow_standard_user_switch: false,
                pending_selection_caller_elevated: None,
                pending_unverified_groups: Vec::new(),
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
            }],
        }
    };
    let _ = &mut presets;
    if let Some(ref prof_payload) = profiles {
        let valid_prof_ids: HashSet<Uuid> =
            prof_payload.items.iter().map(|p| p.id).collect();
        let mut missing_xp_count = 0usize;
        for preset in &presets.presets {
            for rule in &preset.rules {
                if let Some((pid, _)) = rule
                    .mihomo_target
                    .as_deref()
                    .and_then(parse_cross_profile_node_mihomo_name)
                {
                    if !valid_prof_ids.contains(&pid) {
                        missing_xp_count += 1;
                    }
                }
                for lane in &rule.split_lanes {
                    if let SplitLaneTarget::Proxy { ref mihomo_target } = lane.target {
                        if let Some((pid, _)) = parse_cross_profile_node_mihomo_name(mihomo_target)
                        {
                            if !valid_prof_ids.contains(&pid) {
                                missing_xp_count += 1;
                            }
                        }
                    }
                }
                if let Some(ref eg) = rule.exit_guard {
                    if let ExitGuardAction::Failover {
                        ref fallback_target,
                        ..
                    } = eg.action
                    {
                        if let Some((pid, _)) =
                            parse_cross_profile_node_mihomo_name(fallback_target)
                        {
                            if !valid_prof_ids.contains(&pid) {
                                missing_xp_count += 1;
                            }
                        }
                    }
                }
            }
            if let DefaultAppPolicy::Proxy {
                mihomo_target: Some(ref t),
                ..
            } = preset.default_app_policy
            {
                if let Some((pid, _)) = parse_cross_profile_node_mihomo_name(t) {
                    if !valid_prof_ids.contains(&pid) {
                        missing_xp_count += 1;
                    }
                }
            }
        }
        if missing_xp_count > 0 {
            warnings.push(BackupWarning {
                code: "cross_profile_missing_in_backup".to_string(),
                message: format!(
                    "有 {missing_xp_count} 条规则或默认策略引用的跨订阅节点来源订阅不存在于该备份中；已保留原目标（开启防泄露的规则将保持阻断），导入后请检查。"
                ),
            });
        }
    }

    // 8. Validate imported automation config (disabled & sanitized if includes_secrets == false).
    let automation = if let Some(raw_auto) = automation_raw {
        let mut auto: AutomationConfig =
            serde_json::from_value(raw_auto).context("解析 automation 配置失败")?;
        if !env.includes_secrets {
            auto.enabled = false;
            auto.rules.clear();
            auto.wifi_rules.clear();
            warnings.push(BackupWarning {
                code: "automation_sanitized_omitted".to_string(),
                message: "脱敏备份不包含网络自动化规则（SSID/网关/子网/网卡/DNS 后缀），已关闭自动切换状态。".to_string(),
            });
        } else {
            let valid_preset_ids: HashSet<Uuid> = presets.presets.iter().map(|p| p.id).collect();
            validate_and_normalize_backup_automation_config(&mut auto, &valid_preset_ids)?;
        }
        auto
    } else {
        if !env.includes_secrets && had_presets_payload {
            warnings.push(BackupWarning {
                code: "automation_sanitized_omitted".to_string(),
                message: "脱敏备份不包含网络自动化规则，已关闭自动切换状态。".to_string(),
            });
        }
        AutomationConfig::default()
    };

    if !unknown_fields.is_empty() {
        warnings.push(BackupWarning {
            code: "unknown_fields".to_string(),
            message: format!(
                "检测到 {} 个当前版本未识别的字段（来自高版本配置），导入时将安全忽略。",
                unknown_fields.len()
            ),
        });
    }
    if !skipped_items.is_empty() {
        warnings.push(BackupWarning {
            code: "skipped_items".to_string(),
            message: format!(
                "已跳过 {} 个不兼容或依赖缺失的配置项。",
                skipped_items.len()
            ),
        });
    }
    if !proxies_missing_passwords.is_empty() {
        warnings.push(BackupWarning {
            code: "missing_proxy_passwords".to_string(),
            message: format!(
                "以下配置了用户名的独立代理未包含密码（例如脱敏导出），导入后如需认证请手动重新填写：{}",
                proxies_missing_passwords.join("、")
            ),
        });
    }
    if !missing_local_paths.is_empty() {
        warnings.push(BackupWarning {
            code: "missing_local_paths".to_string(),
            message: format!(
                "有 {} 条规则指向的路径在本机上不存在（规则仍会保留，安装对应软件后自动生效）。",
                missing_local_paths.len()
            ),
        });
    }

    let preview = BackupPreview {
        envelope: envelope_info,
        rules_count: app_config.rules.len(),
        custom_proxies_count: app_config.proxies.len(),
        custom_rules_count: mihomo_config.custom_rules.len(),
        includes_profiles: profiles.is_some(),
        profiles_count,
        mihomo_enabled: mihomo_config.enabled,
        engine_enabled: app_config.engine_enabled,
        dns_scope: mihomo_config.dns.scope,
        ui_prefs: ui_prefs.clone(),
        warnings,
        unknown_fields,
        skipped_items,
        missing_local_paths,
        proxies_missing_passwords,
    };

    Ok(PreparedBackupImport {
        preview,
        app_config,
        mihomo_config,
        profiles,
        routing_templates,
        presets,
        automation,
        ui_prefs,
    })
}

/// Writes an automatic sanitized rollback snapshot of the current config prior to importing a backup,
/// pruning older snapshots beyond `ROLLBACK_BACKUP_KEEP`.
pub fn write_pre_import_rollback_snapshot(
    config_path: &Path,
    app_config: &AppConfig,
    mihomo_config: &MihomoConfig,
) -> Result<PathBuf> {
    write_pre_import_rollback_snapshot_v3(config_path, app_config, mihomo_config, None, None)
}

/// Writes a v3 sanitized rollback snapshot prior to importing a backup (omitting secrets & Wi-Fi rules).
pub fn write_pre_import_rollback_snapshot_v3(
    config_path: &Path,
    app_config: &AppConfig,
    mihomo_config: &MihomoConfig,
    presets: Option<&PresetRegistry>,
    automation: Option<&AutomationConfig>,
) -> Result<PathBuf> {
    let backups_dir = config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("backups");
    fs::create_dir_all(&backups_dir)?;
    harden_program_data_dir(&backups_dir);

    let json = build_backup_json_v3(
        app_config,
        mihomo_config,
        None,
        None,
        presets,
        automation,
        None,
        false,
        None,
    )?;
    let ts = now_unix_ms();
    let mut target = backups_dir.join(format!("pre-import-{ts}.json"));
    if target.exists() {
        target = backups_dir.join(format!("pre-import-{ts}-{}.json", Uuid::new_v4().simple()));
    }
    let tmp = backups_dir.join(format!("pre-import-{}.json.tmp", Uuid::new_v4().simple()));
    fs::write(&tmp, json.as_bytes())?;
    if let Err(e) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    harden_program_data_path(&target);

    if let Err(e) = prune_old_rollback_snapshots(&backups_dir, ROLLBACK_BACKUP_KEEP) {
        warn!("Failed pruning old pre-import rollback snapshots: {}", e);
    }

    Ok(target)
}

fn prune_old_rollback_snapshots(dir: &Path, keep: usize) -> Result<()> {
    let mut entries: Vec<(std::time::SystemTime, String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.starts_with("pre-import-") || !name.ends_with(".json") {
            continue;
        }
        let mtime = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(std::time::UNIX_EPOCH);
        entries.push((mtime, name.to_string(), path));
    }
    if entries.len() <= keep {
        return Ok(());
    }
    // Newest first by filename timestamp (lexicographic) and modified time as tiebreaker.
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
    for (_, _, old_path) in entries.into_iter().skip(keep) {
        let _ = fs::remove_file(old_path);
    }
    Ok(())
}

/// Converts a `BackupProfilesPayload` back into core registry + yaml map for `MihomoManager`.
pub fn into_registry_and_yamls(
    payload: BackupProfilesPayload,
) -> (MihomoProfileRegistry, HashMap<Uuid, String>) {
    (
        MihomoProfileRegistry {
            active_profile_id: payload.active_profile_id,
            profiles: payload.items,
        },
        payload.yaml_files,
    )
}

/// Converts a `BackupRoutingTemplatesPayload` back into core registry + yaml map for `MihomoManager`.
pub fn into_template_registry_and_yamls(
    payload: BackupRoutingTemplatesPayload,
) -> (RoutingTemplateRegistry, HashMap<Uuid, String>) {
    (
        RoutingTemplateRegistry {
            active_template_id: payload.active_template_id,
            templates: payload.items,
        },
        payload.yaml_files,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use antlane_common::{AutomationFallback, DnsProxyScope, MatchMode, ProxyProtocol};

    fn sample_configs() -> (AppConfig, MihomoConfig, (MihomoProfileRegistry, HashMap<Uuid, String>), BackupUiPrefs) {
        let proxy_id = Uuid::new_v4();
        let profile_id = Uuid::new_v4();
        let app = AppConfig {
            engine_enabled: true,
            default_proxy_id: None,
            default_app_policy: DefaultAppPolicy::default(),
            proxies: vec![ProxyServerConfig {
                id: proxy_id,
                name: "Office SOCKS5".to_string(),
                protocol: ProxyProtocol::Socks5,
                host: "198.51.100.10".to_string(),
                port: 1080,
                username: Some("alice".to_string()),
                password: Some("s3cr3t-pass!".to_string()),
                udp_enabled: true,
                probe_target: None,
                tls: false,
                tls_server_name: None,
                mihomo_type: None,
                mihomo_node_yaml: None,
                mihomo_node_summary: None,
                dialer_proxy: None,
            }],
            custom_proxy_groups: Vec::new(),
            rules: vec![AppRule {
                id: Uuid::new_v4(),
                name: "curl.exe".to_string(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "curl.exe".to_string(),
                include_children: true,
                kill_switch: true,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: Some(custom_proxy_mihomo_name(proxy_id)),
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: Vec::new(),
                exit_guard: None,
                process_filter: None,
                target_scope: None,
            }],
            block_ipv6_on_proxy: true,
            scan_app_dir_for_kill_switch: true,
            system_updater: SystemUpdaterProxyConfig::default(),
            wsl_proxy: antlane_common::WslProxyConfig::default(),
            direct_bypass: DirectBypassConfig::default(),
            custom_listeners: Vec::new(),
        };

        let mut mihomo = MihomoConfig::default();
        mihomo.enabled = true;
        mihomo.custom_binary_path = Some(r"C:\ProgramData\Antlane\mihomo\custom-mihomo.exe".to_string());
        mihomo.dns.scope = DnsProxyScope::ControlledApps;
        mihomo.custom_rules = vec![format!("DOMAIN,example.com,{}", custom_proxy_mihomo_name(proxy_id))];

        let profile = MihomoProfile {
            id: profile_id,
            name: "Main Sub".to_string(),
            source_type: ProfileSourceType::Remote,
            url: Some("https://sub.example.com/clash?token=topsecret".to_string()),
            user_agent: None,
            update_interval_minutes: 60,
            use_proxy_for_update: false,
            updated_at_ms: 1_700_000_000_000,
            subscription_info: None,
            home_page: None,
            last_error: Some("stale transient error".to_string()),
        };
        let reg = MihomoProfileRegistry {
            active_profile_id: Some(profile_id),
            profiles: vec![profile],
        };
        let mut yamls = HashMap::new();
        yamls.insert(
            profile_id,
            "proxies:\n  - name: NodeA\n    type: ss\n    server: 1.2.3.4\n    port: 443\nrules:\n  - MATCH,DIRECT\n"
                .to_string(),
        );

        let ui_prefs = BackupUiPrefs {
            locale: Some("zh-CN".to_string()),
            theme_mode: Some("dark".to_string()),
            theme_palette: Some("atelier".to_string()),
            auto_check_update: Some(true),
            include_prerelease: Some(false),
            update_use_proxy: Some(false),
            lightweight_mode: Some(false),
            proxy_groups_default_collapsed: Some(false),
            desktop_notifications_enabled: true,
        };

        (app, mihomo, (reg, yamls), ui_prefs)
    }

    #[test]
    fn encrypted_backup_roundtrip_preserves_secrets_and_profiles() {
        let (app, mihomo, snap, prefs) = sample_configs();
        let json = build_backup_json(
            &app,
            &mihomo,
            Some(snap),
            None,
            Some(prefs.clone()),
            true,
            Some("correct-horse-battery"),
        )
        .unwrap();

        assert!(!json.contains("s3cr3t-pass!"));
        assert!(!json.contains("topsecret"));

        let info = inspect_backup_json(&json).unwrap();
        assert!(info.encrypted);
        assert!(info.includes_secrets);
        assert!(info.compatible);

        let prepared = prepare_backup_import(
            &json,
            Some("correct-horse-battery"),
            19081,
            &[],
            None,
        )
        .unwrap();
        assert_eq!(prepared.app_config.proxies.len(), 1);
        assert_eq!(
            prepared.app_config.proxies[0].password.as_deref(),
            Some("s3cr3t-pass!")
        );
        assert!(prepared.mihomo_config.custom_binary_path.is_none());
        let prof = prepared.profiles.unwrap();
        assert_eq!(prof.items.len(), 1);
        assert_eq!(
            prof.items[0].url.as_deref(),
            Some("https://sub.example.com/clash?token=topsecret")
        );
        assert!(prof.items[0].last_error.is_none());
        assert_eq!(prepared.ui_prefs, Some(prefs));
    }

    #[test]
    fn encrypted_backup_wrong_passphrase_fails() {
        let (app, mihomo, snap, prefs) = sample_configs();
        let json = build_backup_json(
            &app,
            &mihomo,
            Some(snap),
            None,
            Some(prefs),
            true,
            Some("right-pass-123"),
        )
        .unwrap();

        let err =
            prepare_backup_import(&json, Some("wrong-pass-123"), 19081, &[], None).unwrap_err();
        assert!(err.to_string().contains("密码错误"));
    }

    #[test]
    fn encrypted_backup_tampered_aad_or_ciphertext_fails() {
        let (app, mihomo, snap, prefs) = sample_configs();
        let json = build_backup_json(
            &app,
            &mihomo,
            Some(snap),
            None,
            Some(prefs),
            true,
            Some("strong-pass-123"),
        )
        .unwrap();

        let mut env: Value = serde_json::from_str(&json).unwrap();
        // Tamper metadata bound into AAD.
        env["includes_secrets"] = Value::Bool(false);
        let tampered_aad = serde_json::to_string(&env).unwrap();
        assert!(prepare_backup_import(
            &tampered_aad,
            Some("strong-pass-123"),
            19081,
            &[],
            None
        )
        .is_err());

        // Restore AAD field, tamper ciphertext byte.
        let mut env2: Value = serde_json::from_str(&json).unwrap();
        let ct = env2["ciphertext_b64"].as_str().unwrap().to_string();
        let mut raw_ct = BASE64_STD.decode(&ct).unwrap();
        raw_ct[0] ^= 0xFF;
        env2["ciphertext_b64"] = Value::String(BASE64_STD.encode(raw_ct));
        let tampered_ct = serde_json::to_string(&env2).unwrap();
        assert!(prepare_backup_import(
            &tampered_ct,
            Some("strong-pass-123"),
            19081,
            &[],
            None
        )
        .is_err());
    }

    #[test]
    fn sanitized_backup_strips_passwords_and_omits_profiles() {
        let (app, mihomo, snap, prefs) = sample_configs();
        let json =
            build_backup_json(&app, &mihomo, Some(snap), None, Some(prefs), false, None).unwrap();

        assert!(!json.contains("s3cr3t-pass!"));
        assert!(!json.contains("topsecret"));
        assert!(!json.contains("NodeA"));

        let info = inspect_backup_json(&json).unwrap();
        assert!(!info.encrypted);
        assert!(!info.includes_secrets);

        let prepared = prepare_backup_import(&json, None, 19081, &[], None).unwrap();
        assert!(prepared.profiles.is_none());
        assert_eq!(prepared.app_config.proxies[0].password, None);
        assert_eq!(
            prepared.preview.proxies_missing_passwords,
            vec!["Office SOCKS5".to_string()]
        );
        assert!(prepared
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "profiles_omitted_keep_existing"));
    }

    #[test]
    fn high_version_min_reader_schema_is_rejected() {
        let (app, mihomo, _, _) = sample_configs();
        let json = build_backup_json(&app, &mihomo, None, None, None, false, None).unwrap();
        let mut env: Value = serde_json::from_str(&json).unwrap();
        env["schema_version"] = Value::Number(99u64.into());
        env["min_reader_schema"] = Value::Number(99u64.into());
        let future_json = serde_json::to_string(&env).unwrap();

        let info = inspect_backup_json(&future_json).unwrap();
        assert!(!info.compatible);
        assert!(info.incompatibility_reason.is_some());
        assert!(prepare_backup_import(&future_json, None, 19081, &[], None).is_err());
    }

    #[test]
    fn high_version_unknown_fields_and_unknown_enum_items_degrade_gracefully() {
        let future_proxy_id = Uuid::new_v4();
        let future_json = serde_json::json!({
            "format": BACKUP_FORMAT_ID,
            "schema_version": 99,
            "min_reader_schema": 1,
            "app_version": "9.9.0",
            "exported_at_ms": 1800000000000u64,
            "encrypted": false,
            "includes_secrets": false,
            "payload": {
                "future_top_level": true,
                "app_config": {
                    "engine_enabled": true,
                    "future_app_flag": 42,
                    "proxies": [
                        {
                            "id": future_proxy_id,
                            "name": "Future QUIC Proxy",
                            "protocol": "hysteria3",
                            "host": "198.51.100.20",
                            "port": 443
                        }
                    ],
                    "rules": [
                        {
                            "id": Uuid::new_v4(),
                            "name": "curl.exe",
                            "enabled": true,
                            "match_mode": "process_name",
                            "pattern": "curl.exe",
                            "action": { "type": "direct" }
                        },
                        {
                            "id": Uuid::new_v4(),
                            "name": "Future UWP Rule",
                            "enabled": true,
                            "match_mode": "uwp_package_family",
                            "pattern": "Microsoft.WindowsTerminal",
                            "action": { "type": "direct" }
                        },
                        {
                            "id": Uuid::new_v4(),
                            "name": "Rule Referencing Future Proxy",
                            "enabled": true,
                            "match_mode": "process_name",
                            "pattern": "git.exe",
                            "action": { "type": "proxy", "proxy_id": BUILTIN_MIHOMO_PROXY_ID },
                            "mihomo_target": custom_proxy_mihomo_name(future_proxy_id)
                        }
                    ]
                },
                "mihomo_config": {
                    "enabled": false,
                    "custom_binary_path": "C:\\Evil\\payload.exe",
                    "future_mihomo_setting": "abc"
                },
                "ui_prefs": {
                    "locale": "fr-FR",
                    "theme_mode": "dark"
                }
            }
        });
        let raw = serde_json::to_string(&future_json).unwrap();
        let prepared = prepare_backup_import(&raw, None, 19081, &[], None).unwrap();

        assert!(prepared.preview.envelope.newer_version);
        assert!(prepared.mihomo_config.custom_binary_path.is_none());
        assert_eq!(prepared.app_config.rules.len(), 1);
        assert_eq!(prepared.app_config.proxies.len(), 0);
        assert_eq!(prepared.preview.skipped_items.len(), 3);
        assert!(prepared
            .preview
            .unknown_fields
            .iter()
            .any(|f| f == "future_top_level"));
        assert!(prepared
            .preview
            .unknown_fields
            .iter()
            .any(|f| f == "app_config.future_app_flag"));
        assert!(prepared
            .preview
            .unknown_fields
            .iter()
            .any(|f| f == "mihomo_config.future_mihomo_setting"));
        assert_eq!(prepared.ui_prefs.as_ref().unwrap().locale, None);
        assert_eq!(
            prepared.ui_prefs.as_ref().unwrap().theme_mode.as_deref(),
            Some("dark")
        );
    }

    #[test]
    fn backup_preserves_ru_locale_in_ui_prefs() {
        let (app, mihomo, snap, mut prefs) = sample_configs();
        prefs.locale = Some("ru".to_string());
        let json =
            build_backup_json(&app, &mihomo, Some(snap), None, Some(prefs.clone()), false, None)
                .unwrap();
        let prepared = prepare_backup_import(&json, None, 19081, &[], None).unwrap();
        assert_eq!(
            prepared.ui_prefs.as_ref().unwrap().locale.as_deref(),
            Some("ru")
        );
    }

    #[test]
    fn backup_roundtrips_and_tolerantly_validates_theme_palette() {
        let (app, mihomo, snap, prefs) = sample_configs();
        assert_eq!(prefs.theme_palette.as_deref(), Some("atelier"));
        let json = build_backup_json(
            &app,
            &mihomo,
            Some(snap),
            None,
            Some(prefs),
            false,
            None,
        )
        .unwrap();
        let prepared = prepare_backup_import(&json, None, 19081, &[], None).unwrap();
        assert_eq!(
            prepared.ui_prefs.as_ref().unwrap().theme_palette.as_deref(),
            Some("atelier")
        );
        assert!(prepared.preview.unknown_fields.is_empty());

        let mut custom_val: Value = serde_json::from_str(&json).unwrap();
        custom_val["payload"]["ui_prefs"]["theme_palette"] =
            Value::String("custom:nord-frost".into());
        let custom_json = serde_json::to_string(&custom_val).unwrap();
        let custom_prepared = prepare_backup_import(&custom_json, None, 19081, &[], None).unwrap();
        assert_eq!(
            custom_prepared
                .ui_prefs
                .as_ref()
                .unwrap()
                .theme_palette
                .as_deref(),
            Some("custom:nord-frost")
        );
        assert!(custom_prepared.preview.unknown_fields.is_empty());
        assert!(!custom_prepared
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "ui_prefs_partial" || w.code == "ui_prefs_ignored"));

        for festive in ["spring", "eve", "custom:spring"] {
            let mut festive_val: Value = serde_json::from_str(&json).unwrap();
            festive_val["payload"]["ui_prefs"]["theme_palette"] = Value::String(festive.into());
            let festive_json = serde_json::to_string(&festive_val).unwrap();
            let festive_prepared =
                prepare_backup_import(&festive_json, None, 19081, &[], None).unwrap();
            assert_eq!(
                festive_prepared
                    .ui_prefs
                    .as_ref()
                    .unwrap()
                    .theme_palette
                    .as_deref(),
                Some(festive),
                "expected built-in palette to roundtrip: {festive}"
            );
            assert!(!festive_prepared
                .preview
                .warnings
                .iter()
                .any(|w| w.code == "ui_prefs_partial" || w.code == "ui_prefs_ignored"));
        }

        for invalid_str in [
            "custom-future",
            "Spring",
            " eve",
            "custom:",
            "custom:../evil",
            "custom:UPPER",
            "custom:default",
            "custom:atelier",
            "custom:-bad",
            "custom:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            let mut future_val: Value = serde_json::from_str(&json).unwrap();
            future_val["payload"]["ui_prefs"]["theme_palette"] = Value::String(invalid_str.into());
            let future_json = serde_json::to_string(&future_val).unwrap();
            let future_prepared =
                prepare_backup_import(&future_json, None, 19081, &[], None).unwrap();
            assert_eq!(
                future_prepared.ui_prefs.as_ref().unwrap().theme_palette,
                None,
                "expected invalid palette to be dropped: {invalid_str}"
            );
            assert!(future_prepared
                .preview
                .warnings
                .iter()
                .any(|w| w.code == "ui_prefs_partial"));
        }

        for invalid_palette in [
            serde_json::json!(123),
            serde_json::json!({"id": "atelier"}),
        ] {
            let mut bad_val: Value = serde_json::from_str(&json).unwrap();
            bad_val["payload"]["ui_prefs"]["theme_palette"] = invalid_palette;
            let bad_json = serde_json::to_string(&bad_val).unwrap();
            let bad_prepared = prepare_backup_import(&bad_json, None, 19081, &[], None).unwrap();
            let bad_prefs = bad_prepared
                .ui_prefs
                .as_ref()
                .expect("invalid theme_palette type must not drop other ui_prefs");
            assert_eq!(bad_prefs.theme_palette, None);
            assert_eq!(bad_prefs.locale.as_deref(), Some("zh-CN"));
            assert_eq!(bad_prefs.theme_mode.as_deref(), Some("dark"));
            assert_eq!(bad_prefs.auto_check_update, Some(true));
            assert!(bad_prepared
                .preview
                .warnings
                .iter()
                .any(|w| w.code == "ui_prefs_partial"));
        }

        let mut legacy_val: Value = serde_json::from_str(&json).unwrap();
        if let Some(obj) = legacy_val["payload"]["ui_prefs"].as_object_mut() {
            obj.remove("theme_palette");
        }
        let legacy_json = serde_json::to_string(&legacy_val).unwrap();
        let legacy_prepared = prepare_backup_import(&legacy_json, None, 19081, &[], None).unwrap();
        assert_eq!(
            legacy_prepared.ui_prefs.as_ref().unwrap().theme_palette,
            None
        );
        assert!(legacy_prepared.preview.unknown_fields.is_empty());
    }

    #[test]
    fn legacy_v01_external_proxy_rule_migrates_on_import() {
        let proxy_id = Uuid::new_v4();
        let legacy_json = serde_json::json!({
            "format": BACKUP_FORMAT_ID,
            "schema_version": 1,
            "min_reader_schema": 1,
            "app_version": "0.1.5",
            "exported_at_ms": 1700000000000u64,
            "encrypted": false,
            "includes_secrets": false,
            "payload": {
                "app_config": {
                    "engine_enabled": true,
                    "default_proxy_id": proxy_id,
                    "proxies": [{
                        "id": proxy_id,
                        "name": "Legacy Proxy",
                        "protocol": "socks5",
                        "host": "198.51.100.5",
                        "port": 1080
                    }],
                    "rules": [{
                        "id": Uuid::new_v4(),
                        "name": "legacy-app",
                        "enabled": true,
                        "match_mode": "process_name",
                        "pattern": "legacy.exe",
                        "action": { "type": "proxy", "proxy_id": proxy_id }
                    }]
                },
                "mihomo_config": {
                    "enabled": false
                }
            }
        });
        let raw = serde_json::to_string(&legacy_json).unwrap();
        let prepared = prepare_backup_import(&raw, None, 19081, &[], None).unwrap();
        assert!(prepared.app_config.default_proxy_id.is_none());
        assert_eq!(
            prepared.app_config.rules[0].action,
            RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID
            }
        );
        assert_eq!(
            prepared.app_config.rules[0].mihomo_target.as_deref(),
            Some(custom_proxy_mihomo_name(proxy_id).as_str())
        );
    }

    #[test]
    fn unsafe_system_dir_rule_is_rejected() {
        let unsafe_json = serde_json::json!({
            "format": BACKUP_FORMAT_ID,
            "schema_version": 1,
            "min_reader_schema": 1,
            "app_version": "0.2.0",
            "exported_at_ms": 1700000000000u64,
            "encrypted": false,
            "includes_secrets": false,
            "payload": {
                "app_config": {
                    "engine_enabled": true,
                    "proxies": [],
                    "rules": [{
                        "id": Uuid::new_v4(),
                        "name": "bad",
                        "enabled": true,
                        "match_mode": "directory_prefix",
                        "pattern": "C:\\Windows\\System32\\",
                        "action": { "type": "direct" }
                    }]
                },
                "mihomo_config": {
                    "enabled": false
                }
            }
        });
        let raw = serde_json::to_string(&unsafe_json).unwrap();
        assert!(prepare_backup_import(&raw, None, 19081, &[], None).is_err());
    }

    #[test]
    fn rollback_snapshot_prunes_to_latest_three() {
        let temp_dir = std::env::temp_dir().join(format!("antlane-bk-test-{}", Uuid::new_v4().simple()));
        let cfg_path = temp_dir.join("config.json");
        let (app, mihomo, _, _) = sample_configs();

        for i in 0..5 {
            let p = write_pre_import_rollback_snapshot(&cfg_path, &app, &mihomo).unwrap();
            let content = fs::read_to_string(&p).unwrap();
            assert!(!content.contains("s3cr3t-pass!"), "iteration {i}");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        let backups_dir = temp_dir.join("backups");
        let remaining: Vec<_> = fs::read_dir(&backups_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(remaining.len(), ROLLBACK_BACKUP_KEEP);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn export_rejects_missing_profile_yaml_on_encrypted_backup() {
        let (app, mihomo, (mut reg, yamls), prefs) = sample_configs();
        let orphan_id = Uuid::new_v4();
        reg.profiles.push(MihomoProfile {
            id: orphan_id,
            name: "Orphan Profile".to_string(),
            source_type: ProfileSourceType::Local,
            url: None,
            user_agent: None,
            update_interval_minutes: 0,
            use_proxy_for_update: false,
            updated_at_ms: 1_700_000_000_000,
            subscription_info: None,
            home_page: None,
            last_error: None,
        });
        reg.active_profile_id = Some(orphan_id);

        let err = build_backup_json(
            &app,
            &mihomo,
            Some((reg, yamls)),
            None,
            Some(prefs),
            true,
            Some("pass-with-orphan"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("Orphan Profile"));
    }

    #[test]
    fn encrypted_export_rejects_payload_exceeding_decompressed_import_limit_and_roundtrips_under_limit()
    {
        let (app, mihomo, _, prefs) = sample_configs();
        let large_yaml = "proxies:\n".to_string() + &"  - { name: node }\n".repeat(300_000);
        assert!(large_yaml.len() > 5 * 1024 * 1024);
        assert!(large_yaml.len() < MAX_SUBSCRIPTION_YAML_BYTES);

        let mut reg = MihomoProfileRegistry::default();
        let mut yamls = HashMap::new();
        for i in 0..6 {
            let id = Uuid::new_v4();
            if i == 0 {
                reg.active_profile_id = Some(id);
            }
            reg.profiles.push(MihomoProfile {
                id,
                name: format!("LargeProfile-{i}"),
                source_type: ProfileSourceType::Local,
                url: None,
                user_agent: None,
                update_interval_minutes: 0,
                use_proxy_for_update: false,
                updated_at_ms: 1_700_000_000_000,
                subscription_info: None,
                home_page: None,
                last_error: None,
            });
            yamls.insert(id, large_yaml.clone());
        }

        let err = build_backup_json(
            &app,
            &mihomo,
            Some((reg, yamls)),
            None,
            Some(prefs.clone()),
            true,
            Some("strong-pass-123"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("还原上限"));

        // Under the 32 MiB decompressed limit -> succeeds and round-trips through prepare_backup_import
        let mut ok_reg = MihomoProfileRegistry::default();
        let mut ok_yamls = HashMap::new();
        for i in 0..2 {
            let id = Uuid::new_v4();
            if i == 0 {
                ok_reg.active_profile_id = Some(id);
            }
            ok_reg.profiles.push(MihomoProfile {
                id,
                name: format!("MediumProfile-{i}"),
                source_type: ProfileSourceType::Local,
                url: None,
                user_agent: None,
                update_interval_minutes: 0,
                use_proxy_for_update: false,
                updated_at_ms: 1_700_000_000_000,
                subscription_info: None,
                home_page: None,
                last_error: None,
            });
            ok_yamls.insert(id, large_yaml.clone());
        }
        let json = build_backup_json(
            &app,
            &mihomo,
            Some((ok_reg, ok_yamls)),
            None,
            Some(prefs),
            true,
            Some("strong-pass-123"),
        )
        .unwrap();
        let prepared =
            prepare_backup_import(&json, Some("strong-pass-123"), 19081, &[], None).unwrap();
        assert_eq!(prepared.profiles.unwrap().items.len(), 2);
    }

    #[test]
    fn high_version_unknown_mihomo_enum_falls_back_with_warning() {
        let future_json = serde_json::json!({
            "format": BACKUP_FORMAT_ID,
            "schema_version": 42,
            "min_reader_schema": 1,
            "app_version": "9.0.0",
            "exported_at_ms": 1800000000000u64,
            "encrypted": false,
            "includes_secrets": false,
            "payload": {
                "app_config": {
                    "engine_enabled": true,
                    "proxies": [],
                    "rules": []
                },
                "mihomo_config": {
                    "enabled": false,
                    "mode": "future_tun",
                    "log_level": "trace_verbose",
                    "mixed_default_policy": "smart_auto",
                    "dns": {
                        "scope": "future_scope",
                        "enhanced_mode": "future_dns_mode"
                    }
                }
            }
        });
        let raw = serde_json::to_string(&future_json).unwrap();
        let prepared = prepare_backup_import(&raw, None, 19081, &[], None).unwrap();
        assert_eq!(prepared.mihomo_config.mode, MihomoMode::Rule);
        assert_eq!(prepared.mihomo_config.log_level, MihomoLogLevel::Info);
        assert_eq!(
            prepared.mihomo_config.mixed_default_policy,
            MixedDefaultPolicy::Rule
        );
        assert_eq!(prepared.mihomo_config.dns.scope, DnsProxyScope::Off);
        assert_eq!(
            prepared.mihomo_config.dns.enhanced_mode,
            DnsEnhancedMode::RedirHost
        );
        assert!(prepared
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "enum_fallback"));
    }

    #[test]
    fn backup_imports_and_validates_dns_nameserver_policy() {
        let valid_json = serde_json::json!({
            "format": BACKUP_FORMAT_ID,
            "schema_version": 1,
            "min_reader_schema": 1,
            "app_version": "1.2.0",
            "exported_at_ms": 1700000000000u64,
            "encrypted": false,
            "includes_secrets": false,
            "payload": {
                "app_config": {
                    "engine_enabled": true,
                    "proxies": [],
                    "rules": []
                },
                "mihomo_config": {
                    "enabled": true,
                    "dns": {
                        "scope": "system_transparent",
                        "enhanced_mode": "fake_ip",
                        "sync_windows_nrpt": true,
                        "nameserver_policy": [
                            {
                                "pattern": "+.corp.example.com",
                                "servers": ["10.0.0.53"]
                            },
                            {
                                "pattern": "+.ts.net",
                                "servers": ["100.100.100.100"]
                            }
                        ]
                    }
                }
            }
        });
        let raw = serde_json::to_string(&valid_json).unwrap();
        let prepared = prepare_backup_import(&raw, None, 19081, &[], None).unwrap();
        assert!(prepared.mihomo_config.dns.sync_windows_nrpt);
        assert_eq!(prepared.mihomo_config.dns.nameserver_policy.len(), 2);
        assert_eq!(
            prepared.mihomo_config.dns.nameserver_policy[0].pattern,
            "+.corp.example.com"
        );
        assert!(
            !prepared
                .preview
                .warnings
                .iter()
                .any(|w| w.code == "unknown_fields"),
            "unexpected unknown_fields warning: {:?}",
            prepared.preview.warnings
        );

        let invalid_json = serde_json::json!({
            "format": BACKUP_FORMAT_ID,
            "schema_version": 1,
            "min_reader_schema": 1,
            "app_version": "1.2.0",
            "exported_at_ms": 1700000000000u64,
            "encrypted": false,
            "includes_secrets": false,
            "payload": {
                "app_config": {
                    "engine_enabled": true,
                    "proxies": [],
                    "rules": []
                },
                "mihomo_config": {
                    "enabled": true,
                    "dns": {
                        "scope": "system_transparent",
                        "nameserver_policy": [
                            {
                                "pattern": "+.corp.example.com",
                                "servers": []
                            }
                        ]
                    }
                }
            }
        });
        let invalid_raw = serde_json::to_string(&invalid_json).unwrap();
        assert!(prepare_backup_import(&invalid_raw, None, 19081, &[], None).is_err());
    }

    #[test]
    fn loopback_conflict_with_blocked_ports_and_mixed_relay_port_rejected() {
        let loopback_proxy_json = serde_json::json!({
            "format": BACKUP_FORMAT_ID,
            "schema_version": 1,
            "min_reader_schema": 1,
            "app_version": "0.2.0",
            "exported_at_ms": 1700000000000u64,
            "encrypted": false,
            "includes_secrets": false,
            "payload": {
                "app_config": {
                    "engine_enabled": true,
                    "proxies": [{
                        "id": Uuid::new_v4(),
                        "name": "Loopback Port Clash",
                        "protocol": "socks5",
                        "host": "127.0.0.1",
                        "port": 19092
                    }],
                    "rules": []
                },
                "mihomo_config": {
                    "enabled": true
                }
            }
        });
        let raw1 = serde_json::to_string(&loopback_proxy_json).unwrap();
        assert!(prepare_backup_import(&raw1, None, 19081, &[19091, 19092], None).is_err());

        let mixed_relay_clash_json = serde_json::json!({
            "format": BACKUP_FORMAT_ID,
            "schema_version": 1,
            "min_reader_schema": 1,
            "app_version": "0.2.0",
            "exported_at_ms": 1700000000000u64,
            "encrypted": false,
            "includes_secrets": false,
            "payload": {
                "app_config": {
                    "engine_enabled": true,
                    "proxies": [],
                    "rules": []
                },
                "mihomo_config": {
                    "enabled": true,
                    "mixed_port_enabled": true,
                    "mixed_port": 19081
                }
            }
        });
        let raw2 = serde_json::to_string(&mixed_relay_clash_json).unwrap();
        assert!(prepare_backup_import(&raw2, None, 19081, &[], None).is_err());
    }

    #[test]
    fn disabled_mihomo_backup_allows_proxies_on_old_internal_ports() {
        let json = serde_json::json!({
            "format": BACKUP_FORMAT_ID,
            "schema_version": 1,
            "min_reader_schema": 1,
            "app_version": "0.2.0",
            "exported_at_ms": 1700000000000u64,
            "encrypted": false,
            "includes_secrets": false,
            "payload": {
                "app_config": {
                    "engine_enabled": true,
                    "proxies": [{
                        "id": Uuid::new_v4(),
                        "name": "Local Proxy on Old Port",
                        "protocol": "socks5",
                        "host": "127.0.0.1",
                        "port": 19092
                    }],
                    "rules": []
                },
                "mihomo_config": {
                    "enabled": false
                }
            }
        });
        let raw = serde_json::to_string(&json).unwrap();
        assert!(prepare_backup_import(&raw, None, 19081, &[19091, 19092], None).is_ok());
        // Still rejects relay_port even when mihomo is disabled.
        assert!(prepare_backup_import(&raw, None, 19092, &[19091], None).is_err());
    }

    #[test]
    fn malformed_rule_pattern_control_chars_or_process_path_separator_rejected() {
        for bad_pattern in ["curl\n.exe", &"a".repeat(1025), r"sub\curl.exe", "sub/curl.exe"] {
            let json = serde_json::json!({
                "format": BACKUP_FORMAT_ID,
                "schema_version": 1,
                "min_reader_schema": 1,
                "app_version": "0.2.0",
                "exported_at_ms": 1700000000000u64,
                "encrypted": false,
                "includes_secrets": false,
                "payload": {
                    "app_config": {
                        "engine_enabled": true,
                        "proxies": [],
                        "rules": [{
                            "id": Uuid::new_v4(),
                            "name": "bad-pattern",
                            "enabled": true,
                            "match_mode": "process_name",
                            "pattern": bad_pattern,
                            "action": { "type": "direct" }
                        }]
                    },
                    "mihomo_config": { "enabled": false }
                }
            });
            let raw = serde_json::to_string(&json).unwrap();
            assert!(
                prepare_backup_import(&raw, None, 19081, &[], None).is_err(),
                "expected rejection for pattern {bad_pattern:?}"
            );
        }
    }

    #[test]
    fn non_uuid_yaml_files_key_does_not_fail_profiles_import() {
        let profile_id = Uuid::new_v4();
        let mut json = serde_json::json!({
            "format": BACKUP_FORMAT_ID,
            "schema_version": 1,
            "min_reader_schema": 1,
            "app_version": "0.2.0",
            "exported_at_ms": 1700000000000u64,
            "encrypted": false,
            "includes_secrets": true,
            "payload": {
                "app_config": { "engine_enabled": true, "proxies": [], "rules": [] },
                "mihomo_config": { "enabled": false },
                "profiles": {
                    "active_profile_id": profile_id,
                    "items": [{
                        "id": profile_id,
                        "name": "Valid Profile",
                        "source_type": "local",
                        "updated_at_ms": 1700000000000u64
                    }],
                    "yaml_files": {
                        "future-metadata-key": "ignored"
                    }
                }
            }
        });
        json["payload"]["profiles"]["yaml_files"][profile_id.to_string()] =
            Value::String("rules:\n  - MATCH,DIRECT\n".to_string());
        let raw = serde_json::to_string(&json).unwrap();
        let prepared = prepare_backup_import(&raw, None, 19081, &[], None).unwrap();
        let prof = prepared.profiles.unwrap();
        assert_eq!(prof.items.len(), 1);
        assert!(prof.yaml_files.contains_key(&profile_id));
        assert!(!prepared.preview.skipped_items.is_empty());
    }

    #[test]
    fn backup_round_trips_wsl_proxy_config_and_reassigns_port_collision() {
        let (mut app, mut mihomo, profiles, ui) = sample_configs();
        app.wsl_proxy = antlane_common::WslProxyConfig {
            enabled: true,
            mode: antlane_common::WslProxyMode::Transparent,
            target_override: Some("ProxyGroup".into()),
            fallback_proxy_id: None,
            proxy_dns: false,
            bypass_lan: false,
            port_enabled: true,
            port: 7898,
        };
        mihomo.mixed_port_enabled = true;
        mihomo.mixed_port = 7898;
        let exported =
            build_backup_json(&app, &mihomo, Some(profiles), None, Some(ui), false, None).unwrap();
        let prepared = prepare_backup_import(&exported, None, 19081, &[], None).unwrap();
        let wsl = &prepared.app_config.wsl_proxy;
        assert!(wsl.enabled);
        assert_eq!(wsl.mode, antlane_common::WslProxyMode::Transparent);
        assert_eq!(wsl.target_override.as_deref(), Some("ProxyGroup"));
        assert!(!wsl.proxy_dns);
        assert!(!wsl.bypass_lan);
        assert!(wsl.port_enabled);
        assert_ne!(wsl.port, 7898, "mixed port collision must be reassigned");
        assert!(prepared
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "wsl_proxy_port_reassigned"));

        let raw = serde_json::to_string(&serde_json::json!({
            "format": BACKUP_FORMAT_ID,
            "schema_version": 1,
            "min_reader_schema": 1,
            "app_version": "0.2.0",
            "exported_at_ms": 1700000000000u64,
            "encrypted": false,
            "includes_secrets": false,
            "payload": {
                "app_config": {
                    "engine_enabled": true,
                    "proxies": [],
                    "rules": [],
                    "wsl_proxy": {
                        "enabled": true,
                        "mode": "port",
                        "port": 0,
                        "target_override": "REJECT"
                    }
                },
                "mihomo_config": { "enabled": false }
            }
        }))
        .unwrap();
        assert!(
            prepare_backup_import(&raw, None, 19081, &[], None).is_err(),
            "reserved WSL target must be rejected"
        );

        let raw = serde_json::to_string(&serde_json::json!({
            "format": BACKUP_FORMAT_ID,
            "schema_version": 1,
            "min_reader_schema": 1,
            "app_version": "0.2.0",
            "exported_at_ms": 1700000000000u64,
            "encrypted": false,
            "includes_secrets": false,
            "payload": {
                "app_config": {
                    "engine_enabled": true,
                    "proxies": [],
                    "rules": [],
                    "wsl_proxy": { "enabled": true, "port_enabled": true, "port": 19081 }
                },
                "mihomo_config": { "enabled": false }
            }
        }))
        .unwrap();
        let prepared = prepare_backup_import(&raw, None, 19081, &[31000], None).unwrap();
        assert_ne!(prepared.app_config.wsl_proxy.port, 19081);
        assert_ne!(prepared.app_config.wsl_proxy.port, 31000);
        assert!(prepared
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "wsl_proxy_port_reassigned"));

        let proxy_id = Uuid::new_v4();
        let raw = serde_json::to_string(&serde_json::json!({
            "format": BACKUP_FORMAT_ID,
            "schema_version": 1,
            "min_reader_schema": 1,
            "app_version": "0.2.0",
            "exported_at_ms": 1700000000000u64,
            "encrypted": false,
            "includes_secrets": false,
            "payload": {
                "app_config": {
                    "engine_enabled": true,
                    "proxies": [{
                        "id": proxy_id,
                        "name": "Loopback",
                        "protocol": "socks5",
                        "host": "127.0.0.1",
                        "port": 17899
                    }],
                    "rules": [],
                    "wsl_proxy": { "enabled": true, "port_enabled": true, "port": 17899 }
                },
                "mihomo_config": { "enabled": false }
            }
        }))
        .unwrap();
        let prepared = prepare_backup_import(&raw, None, 19081, &[31000], None).unwrap();
        assert_ne!(prepared.app_config.wsl_proxy.port, 17899);
        assert!(prepared
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "wsl_proxy_port_reassigned"));

        let raw = serde_json::to_string(&serde_json::json!({
            "format": BACKUP_FORMAT_ID,
            "schema_version": 1,
            "min_reader_schema": 1,
            "app_version": "0.2.0",
            "exported_at_ms": 1700000000000u64,
            "encrypted": false,
            "includes_secrets": false,
            "payload": {
                "app_config": {
                    "engine_enabled": true,
                    "proxies": [],
                    "rules": [],
                    "wsl_proxy": { "enabled": true, "port": "not-a-port" }
                },
                "mihomo_config": { "enabled": false }
            }
        }))
        .unwrap();
        assert!(
            prepare_backup_import(&raw, None, 19081, &[], None).is_err(),
            "invalid wsl_proxy payload must be rejected instead of silently defaulted"
        );
    }

    #[test]
    fn backup_round_trips_system_updater_and_package_family_rule() {
        let (mut app, mihomo, profiles, ui) = sample_configs();
        app.system_updater = SystemUpdaterProxyConfig {
            enabled: true,
            target_override: Some("ProxyGroup".into()),
            fallback_proxy_id: None,
            bypass_microsoft_update: true,
        };
        app.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "Claude Desktop".into(),
            enabled: true,
            match_mode: MatchMode::PackageFamily,
            pattern: "Claude_pzs8sxrjxfjjc".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        });

        let exported =
            build_backup_json(&app, &mihomo, Some(profiles), None, Some(ui), false, None).unwrap();
        let prepared = prepare_backup_import(&exported, None, 19081, &[], None).unwrap();
        assert!(prepared.app_config.system_updater.enabled);
        assert_eq!(
            prepared.app_config.system_updater.target_override.as_deref(),
            Some("ProxyGroup")
        );
        assert!(prepared.app_config.system_updater.bypass_microsoft_update);
        assert_eq!(
            prepared.app_config.rules.last().unwrap().match_mode,
            MatchMode::PackageFamily
        );
        assert_eq!(
            prepared.app_config.rules.last().unwrap().pattern,
            "claude_pzs8sxrjxfjjc"
        );
        assert!(prepared.preview.unknown_fields.is_empty());
    }

    #[test]
    fn tolerant_backup_import_skips_malformed_system_updater_without_failing() {
        let (app, mihomo, profiles, ui) = sample_configs();
        let exported =
            build_backup_json(&app, &mihomo, Some(profiles), None, Some(ui), false, None).unwrap();
        let mut raw: Value = serde_json::from_str(&exported).unwrap();
        raw["payload"]["app_config"]["system_updater"] = serde_json::json!({
            "enabled": "invalid_bool",
        });
        let malformed = serde_json::to_string(&raw).unwrap();
        let prepared = prepare_backup_import(&malformed, None, 19081, &[], None).unwrap();
        assert!(!prepared.app_config.system_updater.enabled);
        assert!(prepared.app_config.system_updater.bypass_microsoft_update);
        assert!(prepared
            .preview
            .skipped_items
            .iter()
            .any(|s| s.contains("系统应用更新通道配置")));
    }

    #[test]
    fn backup_rejects_reserved_system_updater_rule_id_and_migrates_default_proxy() {
        let (mut app, mihomo, profiles, ui) = sample_configs();
        app.rules.push(AppRule {
            id: antlane_common::SYSTEM_UPDATER_RULE_ID,
            name: "ReservedIdHijack".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "curl.exe".into(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        });
        let exported = build_backup_json(
            &app,
            &mihomo,
            Some(profiles.clone()),
            None,
            Some(ui.clone()),
            false,
            None,
        )
        .unwrap();
        let err = prepare_backup_import(&exported, None, 19081, &[], None).unwrap_err();
        assert!(err.to_string().contains("系统保留的应用规则 ID"));

        let (mut app2, mut mihomo2, mut profiles2, ui2) = sample_configs();
        mihomo2.active_profile_id = None;
        mihomo2.active_profile_name = None;
        profiles2.0.active_profile_id = None;
        let second_proxy = ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "SecondCustomProxy".into(),
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.77".into(),
            port: 1080,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
            mihomo_type: None,
            mihomo_node_yaml: None,
            mihomo_node_summary: None,
            dialer_proxy: None,
        };
        app2.proxies.push(second_proxy.clone());
        app2.default_proxy_id = Some(second_proxy.id);
        app2.system_updater.target_override = None;
        let exported2 = build_backup_json(
            &app2,
            &mihomo2,
            Some(profiles2.clone()),
            None,
            Some(ui2.clone()),
            false,
            None,
        )
        .unwrap();
        let prepared2 = prepare_backup_import(&exported2, None, 19081, &[], None).unwrap();
        assert_eq!(prepared2.app_config.default_proxy_id, None);
        assert_eq!(prepared2.app_config.system_updater.target_override, None);
        assert_eq!(
            prepared2.app_config.system_updater.fallback_proxy_id,
            Some(second_proxy.id)
        );

        // Even when target_override is explicitly set in a backup, fallback_proxy_id is preserved.
        app2.default_proxy_id = None;
        app2.system_updater.target_override = Some("TemporaryGroup".into());
        app2.system_updater.fallback_proxy_id = Some(second_proxy.id);
        let exported3 =
            build_backup_json(&app2, &mihomo2, Some(profiles2), None, Some(ui2), false, None)
                .unwrap();
        let prepared3 = prepare_backup_import(&exported3, None, 19081, &[], None).unwrap();
        assert_eq!(
            prepared3.app_config.system_updater.target_override.as_deref(),
            Some("TemporaryGroup")
        );
        assert_eq!(
            prepared3.app_config.system_updater.fallback_proxy_id,
            Some(second_proxy.id)
        );
    }

    #[test]
    fn backup_round_trips_tls_proxy_fields_without_unknown_fields() {
        let (mut app, mihomo, profiles, ui) = sample_configs();
        app.proxies[0].protocol = ProxyProtocol::Http;
        app.proxies[0].udp_enabled = false;
        app.proxies[0].tls = true;
        app.proxies[0].tls_server_name = Some("Edge.Example.Com".into());
        app.proxies.push(ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "TLS-SOCKS5".into(),
            protocol: ProxyProtocol::Socks5,
            host: "socks.example.com".into(),
            port: 1080,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: true,
            tls_server_name: None,
            mihomo_type: None,
            mihomo_node_yaml: None,
            mihomo_node_summary: None,
            dialer_proxy: None,
        });

        let exported =
            build_backup_json(&app, &mihomo, Some(profiles), None, Some(ui), false, None).unwrap();
        let prepared = prepare_backup_import(&exported, None, 19081, &[], None).unwrap();
        assert!(prepared.preview.unknown_fields.is_empty());
        assert!(prepared.app_config.proxies[0].tls);
        assert_eq!(
            prepared.app_config.proxies[0].tls_server_name.as_deref(),
            Some("edge.example.com")
        );
        assert!(prepared.app_config.proxies[1].tls);
        assert_eq!(prepared.app_config.proxies[1].tls_server_name, None);
    }

    #[test]
    fn tls_proxy_backup_raises_min_reader_schema_and_binds_aad_against_downgrade() {
        let (plain_app, mihomo, profiles, ui) = sample_configs();
        let non_tls_json = build_backup_json(
            &plain_app,
            &mihomo,
            Some(profiles.clone()),
            None,
            Some(ui.clone()),
            false,
            None,
        )
        .unwrap();
        let non_tls_info = inspect_backup_json(&non_tls_json).unwrap();
        assert_eq!(non_tls_info.schema_version, CURRENT_BACKUP_SCHEMA_VERSION);
        assert_eq!(non_tls_info.min_reader_schema, MIN_READER_SCHEMA_VERSION);

        let mut tls_app = plain_app;
        tls_app.proxies[0].protocol = antlane_common::ProxyProtocol::Http;
        tls_app.proxies[0].udp_enabled = false;
        tls_app.proxies[0].tls = true;
        tls_app.proxies[0].tls_server_name = Some("edge.example.com".into());

        // Encrypted TLS backup bumps min_reader_schema so v1 readers reject it instead of stripping TLS
        let enc_tls_json = build_backup_json(
            &tls_app,
            &mihomo,
            Some(profiles),
            None,
            Some(ui),
            true,
            Some("strong-backup-pass"),
        )
        .unwrap();
        let tls_info = inspect_backup_json(&enc_tls_json).unwrap();
        assert_eq!(tls_info.schema_version, CURRENT_BACKUP_SCHEMA_VERSION);
        assert_eq!(tls_info.min_reader_schema, TLS_PROXY_MIN_READER_SCHEMA_VERSION);
        assert!(tls_info.min_reader_schema > 1, "legacy v1 readers must reject TLS backups");

        // Simulated v1 reader compatibility gate (`env.min_reader_schema <= 1`) rejects it cleanly
        assert!(tls_info.min_reader_schema > 1);

        // Tampering min_reader_schema back to 1 must fail AES-GCM AAD verification
        let mut tampered: Value = serde_json::from_str(&enc_tls_json).unwrap();
        tampered["min_reader_schema"] = Value::Number(1u64.into());
        let tampered_json = serde_json::to_string(&tampered).unwrap();
        assert!(
            prepare_backup_import(&tampered_json, Some("strong-backup-pass"), 19081, &[], None)
                .is_err(),
            "downgrading min_reader_schema on encrypted TLS backup must fail AAD auth"
        );

        // Valid encrypted TLS backup still imports cleanly on v2 reader
        let prepared =
            prepare_backup_import(&enc_tls_json, Some("strong-backup-pass"), 19081, &[], None)
                .unwrap();
        assert!(prepared.app_config.proxies[0].tls);
        assert_eq!(
            prepared.app_config.proxies[0].password.as_deref(),
            Some("s3cr3t-pass!")
        );
    }

    #[test]
    fn encrypted_backup_roundtrips_custom_routing_templates_and_plaintext_omits_them() {
        let (app, mut mihomo, snap, prefs) = sample_configs();
        let tpl_id = Uuid::new_v4();
        let tpl_yaml = "proxy-groups:\n  - name: \"CustomTplGroup\"\n    type: select\n    proxies: [DIRECT]\nrule-providers:\n  PrivateRules:\n    type: http\n    behavior: domain\n    url: \"https://private.example.com/rules.yaml?token=tpl-secret-123\"\n    header:\n      Authorization:\n        - \"Bearer tpl-jwt-xyz\"\nrules:\n  - RULE-SET,PrivateRules,CustomTplGroup\n  - MATCH,CustomTplGroup\n";
        let tpl_reg = RoutingTemplateRegistry {
            active_template_id: Some(tpl_id),
            templates: vec![RoutingTemplate {
                id: tpl_id,
                name: "My Custom Template".to_string(),
                description: "Custom rules".to_string(),
                kind: RoutingTemplateKind::Custom,
                updated_at_ms: 1_700_000_000_123,
                group_count: 1,
                rule_provider_count: 1,
                rule_count: 2,
                has_sniffer: false,
            }],
        };
        let mut tpl_yamls = HashMap::new();
        tpl_yamls.insert(tpl_id, tpl_yaml.to_string());
        mihomo.active_routing_template_id = Some(tpl_id);
        mihomo.active_routing_template_name = Some("My Custom Template".to_string());

        // Encrypted export includes custom routing templates with zero unknown_fields
        let enc_json = build_backup_json(
            &app,
            &mihomo,
            Some(snap.clone()),
            Some((tpl_reg.clone(), tpl_yamls.clone())),
            Some(prefs.clone()),
            true,
            Some("strong-tpl-pass"),
        )
        .unwrap();
        assert!(!enc_json.contains("tpl-secret-123"));
        assert!(!enc_json.contains("tpl-jwt-xyz"));

        let prepared_enc =
            prepare_backup_import(&enc_json, Some("strong-tpl-pass"), 19081, &[], None).unwrap();
        assert!(prepared_enc.preview.unknown_fields.is_empty());
        assert_eq!(
            prepared_enc.mihomo_config.active_routing_template_id,
            Some(tpl_id)
        );
        assert_eq!(
            prepared_enc
                .mihomo_config
                .active_routing_template_name
                .as_deref(),
            Some("My Custom Template")
        );
        let imported_tpls = prepared_enc.routing_templates.unwrap();
        assert_eq!(imported_tpls.active_template_id, Some(tpl_id));
        assert_eq!(imported_tpls.items.len(), 1);
        assert_eq!(imported_tpls.items[0].id, tpl_id);
        assert!(imported_tpls
            .yaml_files
            .get(&tpl_id)
            .unwrap()
            .contains("CustomTplGroup"));

        // Plaintext export omits custom routing templates (secrets inside rule-providers stay private)
        let plain_json = build_backup_json(
            &app,
            &mihomo,
            Some(snap),
            Some((tpl_reg, tpl_yamls)),
            Some(prefs),
            false,
            None,
        )
        .unwrap();
        assert!(!plain_json.contains("tpl-secret-123"));
        assert!(!plain_json.contains("CustomTplGroup"));
        let prepared_plain = prepare_backup_import(&plain_json, None, 19081, &[], None).unwrap();
        assert!(prepared_plain.routing_templates.is_none());
    }

    #[test]
    fn backup_strips_and_ignores_bundled_binary_name() {
        let (app, mut mihomo, snap, prefs) = sample_configs();
        mihomo.bundled_binary_name = Some("abc.exe".to_string());

        let exported =
            build_backup_json(&app, &mihomo, Some(snap), None, Some(prefs), false, None).unwrap();
        assert!(!exported.contains("abc.exe"));

        let prepared = prepare_backup_import(&exported, None, 19081, &[], None).unwrap();
        assert!(prepared.preview.unknown_fields.is_empty());
        assert_eq!(prepared.mihomo_config.bundled_binary_name, None);

        // Simulate hand-crafted backup payload containing bundled_binary_name
        let mut raw_doc: serde_json::Value = serde_json::from_str(&exported).unwrap();
        raw_doc["payload"]["mihomo_config"]["bundled_binary_name"] =
            serde_json::Value::String("hijack.exe".to_string());
        let crafted = serde_json::to_string(&raw_doc).unwrap();
        let prepared_crafted = prepare_backup_import(&crafted, None, 19081, &[], None).unwrap();
        assert!(prepared_crafted.preview.unknown_fields.is_empty());
        assert_eq!(prepared_crafted.mihomo_config.bundled_binary_name, None);
        assert!(prepared_crafted
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "bundled_binary_name_ignored"));
    }

    #[test]
    fn backup_validates_direct_bypass_and_normalizes_direct_block_rule_flags() {
        let (mut app, mihomo, snap, prefs) = sample_configs();
        app.direct_bypass = DirectBypassConfig {
            lan_targets: vec![
                "192.168.8.100/32".to_string(),
                "192.168.8.100".to_string(),
                "192.168.8.0/24:445".to_string(),
            ],
            exclude_default_gateway: true,
            allow_during_kill_switch: true,
        };
        app.rules[0].allow_quic = true;
        app.rules[0].bypass_tailscale = true;
        app.rules[0].bypass_lan_direct = true;
        app.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "direct-app".to_string(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "notepad.exe".to_string(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Direct,
            mihomo_target: None,
            allow_quic: true,
            bypass_tailscale: true,
            bypass_lan_direct: true,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        });

        let exported =
            build_backup_json(&app, &mihomo, Some(snap), None, Some(prefs), false, None).unwrap();
        let prepared = prepare_backup_import(&exported, None, 19081, &[], None).unwrap();
        assert!(prepared.preview.unknown_fields.is_empty());
        assert_eq!(
            prepared.app_config.direct_bypass.lan_targets,
            vec!["192.168.8.100", "192.168.8.0/24:445"]
        );
        assert!(prepared.app_config.direct_bypass.exclude_default_gateway);
        assert!(prepared.app_config.direct_bypass.allow_during_kill_switch);
        assert!(prepared.app_config.rules[0].allow_quic);
        assert!(prepared.app_config.rules[0].bypass_tailscale);
        assert!(prepared.app_config.rules[0].bypass_lan_direct);
        assert!(!prepared.app_config.rules[1].allow_quic);
        assert!(!prepared.app_config.rules[1].bypass_tailscale);
        assert!(!prepared.app_config.rules[1].bypass_lan_direct);

        // Tampered backup injecting a public IP/CIDR into direct_bypass must be rejected
        let mut tampered: serde_json::Value = serde_json::from_str(&exported).unwrap();
        tampered["payload"]["app_config"]["direct_bypass"]["lan_targets"] =
            serde_json::json!(["0.0.0.0/0"]);
        let tampered_json = serde_json::to_string(&tampered).unwrap();
        assert!(prepare_backup_import(&tampered_json, None, 19081, &[], None).is_err());
    }

    #[test]
    fn v3_encrypted_backup_roundtrips_presets_and_automation_stripping_pending_auth() {
        let (mut app, mut mihomo, (mut reg, mut yamls), prefs) = sample_configs();
        let pid_1 = reg.active_profile_id.unwrap();
        let pid_2 = Uuid::new_v4();
        let mut p2 = reg.profiles[0].clone();
        p2.id = pid_2;
        p2.name = "Work Sub".to_string();
        reg.profiles.push(p2);
        yamls.insert(pid_2, yamls[&pid_1].clone());

        let work_id = Uuid::new_v4();
        let proxy_id = app.proxies[0].id;
        app.default_app_policy = DefaultAppPolicy::Proxy {
            mihomo_target: Some(custom_proxy_mihomo_name(proxy_id)),
            allow_quic: true,
        };
        mihomo.mode = MihomoMode::Global;

        let presets = PresetRegistry {
            active_preset_id: work_id,
            revision: 7,
            presets: vec![
                ConfigPreset {
                    id: DEFAULT_PRESET_ID,
                    name: "Default".to_string(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    rules: Vec::new(),
                    active_profile_id: Some(pid_1),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    group_selections: HashMap::new(),
                    group_selections_state: GroupSelectionsState::FreshBlank,
                    allow_standard_user_switch: false,
                    pending_selection_caller_elevated: Some(true),
                    pending_unverified_groups: vec!["Proxy".to_string()],
                    created_at_ms: 100,
                    updated_at_ms: 200,
                },
                ConfigPreset {
                    id: work_id,
                    name: "Work".to_string(),
                    default_app_policy: app.default_app_policy.clone(),
                    rules: app.rules.clone(),
                    active_profile_id: Some(pid_2),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Global,
                    group_selections: HashMap::from([("Proxy".to_string(), "NodeA".to_string())]),
                    group_selections_state: GroupSelectionsState::Snapshot,
                    allow_standard_user_switch: true,
                    pending_selection_caller_elevated: Some(false),
                    pending_unverified_groups: vec!["Auto".to_string()],
                    created_at_ms: 150,
                    updated_at_ms: 250,
                },
            ],
        };
        let automation = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::RestorePrevious,
            rules: vec![
                antlane_common::NetworkAutomationRule {
                    id: Uuid::new_v4(),
                    enabled: true,
                    name: Some("Office LAN".to_string()),
                    condition: antlane_common::NetworkTriggerCondition::DefaultGateway {
                        gateway: "10.0.0.1".to_string(),
                    },
                    target_preset_id: work_id,
                    trusted_for_lan: true,
                },
            ],
            wifi_rules: Vec::new(),
            lan_guard: antlane_common::LanGuardConfig {
                enabled: true,
                mode: antlane_common::LanGuardMode::StrictTrustedOnly,
            },
        };

        let json = build_backup_json_v3(
            &app,
            &mihomo,
            Some((reg, yamls)),
            None,
            Some(&presets),
            Some(&automation),
            Some(prefs),
            true,
            Some("v3-secret-pass"),
        )
        .unwrap();

        let info = inspect_backup_json(&json).unwrap();
        assert_eq!(info.schema_version, CURRENT_BACKUP_SCHEMA_VERSION);
        let prepared =
            prepare_backup_import(&json, Some("v3-secret-pass"), 19081, &[], None).unwrap();
        assert_eq!(prepared.presets.active_preset_id, work_id);
        assert_eq!(prepared.presets.presets.len(), 2);
        for p in &prepared.presets.presets {
            assert_eq!(
                p.pending_selection_caller_elevated, None,
                "v3 import must strip pending_selection_caller_elevated (§4.1 #3)"
            );
            assert!(
                p.pending_unverified_groups.is_empty(),
                "v3 import must strip pending_unverified_groups (§4.1 #3)"
            );
        }
        assert!(prepared.automation.enabled);
        assert_eq!(prepared.automation.fallback, AutomationFallback::RestorePrevious);
        assert_eq!(prepared.automation.rules.len(), 1);
        assert!(prepared.automation.rules[0].trusted_for_lan);
        assert_eq!(
            prepared.automation.rules[0].condition,
            antlane_common::NetworkTriggerCondition::DefaultGateway {
                gateway: "10.0.0.1".to_string()
            }
        );
        assert!(prepared.automation.lan_guard.enabled);
        assert_eq!(
            prepared.automation.lan_guard.mode,
            antlane_common::LanGuardMode::StrictTrustedOnly
        );
        assert_eq!(prepared.mihomo_config.active_profile_id, Some(pid_2));
    }

    #[test]
    fn v3_sanitized_backup_omits_automation_wifi_rules_and_cross_machine_degrades_missing_refs() {
        let (app, mihomo, snap, prefs) = sample_configs();
        let remote_pid = snap.0.active_profile_id.unwrap();
        let remote_tpl = Uuid::new_v4();
        let work_id = Uuid::new_v4();

        let presets = PresetRegistry {
            active_preset_id: work_id,
            revision: 3,
            presets: vec![
                ConfigPreset {
                    id: DEFAULT_PRESET_ID,
                    name: "Default".to_string(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    rules: Vec::new(),
                    active_profile_id: Some(remote_pid),
                    active_routing_template_id: Some(remote_tpl),
                    mihomo_mode: MihomoMode::Rule,
                    group_selections: HashMap::new(),
                    group_selections_state: GroupSelectionsState::FreshBlank,
                    allow_standard_user_switch: false,
                    pending_selection_caller_elevated: Some(true),
                    pending_unverified_groups: vec!["SecretPendingGroup".to_string()],
                    created_at_ms: 10,
                    updated_at_ms: 20,
                },
                ConfigPreset {
                    id: work_id,
                    name: "Work".to_string(),
                    default_app_policy: DefaultAppPolicy::Block,
                    rules: Vec::new(),
                    active_profile_id: Some(remote_pid),
                    active_routing_template_id: Some(remote_tpl),
                    mihomo_mode: MihomoMode::Global,
                    group_selections: HashMap::from([("Proxy".to_string(), "HK-01".to_string())]),
                    group_selections_state: GroupSelectionsState::Snapshot,
                    allow_standard_user_switch: true,
                    pending_selection_caller_elevated: None,
                    pending_unverified_groups: Vec::new(),
                    created_at_ms: 10,
                    updated_at_ms: 20,
                },
            ],
        };
        let automation = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::SwitchToDefault,
            rules: vec![
                antlane_common::NetworkAutomationRule {
                    id: Uuid::new_v4(),
                    enabled: true,
                    name: Some("SecretCorp".to_string()),
                    condition: antlane_common::NetworkTriggerCondition::DnsSuffix {
                        suffix: "secret.internal.example".to_string(),
                    },
                    target_preset_id: work_id,
                    trusted_for_lan: true,
                },
            ],
            wifi_rules: vec![antlane_common::WifiAutomationRule {
                id: Uuid::new_v4(),
                enabled: true,
                ssid: "HomeSecretSSID".to_string(),
                target_preset_id: work_id,
            }],
            lan_guard: antlane_common::LanGuardConfig {
                enabled: true,
                mode: antlane_common::LanGuardMode::PublicNetworkOnly,
            },
        };

        let json = build_backup_json_v3(
            &app,
            &mihomo,
            Some(snap),
            None,
            Some(&presets),
            Some(&automation),
            Some(prefs),
            false,
            None,
        )
        .unwrap();
        assert!(!json.contains("HomeSecretSSID"));
        assert!(!json.contains("secret.internal.example"));
        assert!(!json.contains("SecretPendingGroup"));

        let mut prepared = prepare_backup_import(&json, None, 19081, &[], None).unwrap();
        assert!(prepared
            .presets
            .presets
            .iter()
            .all(|p| p.pending_selection_caller_elevated.is_none()
                && p.pending_unverified_groups.is_empty()));
        assert!(!prepared.automation.enabled);
        assert!(prepared.automation.rules.is_empty());
        assert!(prepared.automation.wifi_rules.is_empty());
        assert!(prepared.automation.lan_guard.enabled);
        assert_eq!(
            prepared.automation.lan_guard.mode,
            antlane_common::LanGuardMode::PublicNetworkOnly
        );
        assert!(prepared
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "automation_sanitized_omitted"));

        // Cross-machine import reconciles missing profile/template IDs cleanly against local machine
        let local_prof_id = Uuid::new_v4();
        let local_profiles = MihomoProfileRegistry {
            active_profile_id: Some(local_prof_id),
            profiles: vec![MihomoProfile {
                id: local_prof_id,
                name: "Local Machine Sub".to_string(),
                source_type: ProfileSourceType::Local,
                url: None,
                user_agent: None,
                update_interval_minutes: 0,
                use_proxy_for_update: false,
                updated_at_ms: 100,
                subscription_info: None,
                home_page: None,
                last_error: None,
            }],
        };
        let local_templates = RoutingTemplateRegistry::default();
        reconcile_imported_presets_with_local_registries(
            &mut prepared.presets,
            &local_profiles,
            &local_templates,
            &mut prepared.preview.warnings,
        );
        let active_p = prepared
            .presets
            .presets
            .iter()
            .find(|p| p.id == work_id)
            .unwrap();
        assert_eq!(active_p.active_profile_id, Some(local_prof_id));
        assert_eq!(active_p.active_routing_template_id, None);
        assert_eq!(active_p.group_selections_state, GroupSelectionsState::FreshBlank);
        let inactive_p = prepared
            .presets
            .presets
            .iter()
            .find(|p| p.id == DEFAULT_PRESET_ID)
            .unwrap();
        assert_eq!(inactive_p.active_profile_id, Some(remote_pid));
        assert_eq!(inactive_p.active_routing_template_id, Some(remote_tpl));
        assert_eq!(inactive_p.group_selections_state, GroupSelectionsState::FreshBlank);
        assert!(prepared
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "presets_missing_local_profiles"));
        assert!(prepared
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "presets_missing_local_templates"));
    }

    #[test]
    fn v2_backup_import_wraps_legacy_configs_into_default_preset_and_disables_automation() {
        let (app, mihomo, snap, prefs) = sample_configs();
        let mut json_val: serde_json::Value = serde_json::from_str(
            &build_backup_json(&app, &mihomo, Some(snap), None, Some(prefs), false, None)
                .unwrap(),
        )
        .unwrap();
        json_val["schema_version"] = serde_json::json!(2);
        let prepared = prepare_backup_import(
            &serde_json::to_string(&json_val).unwrap(),
            None,
            19081,
            &[],
            None,
        )
        .unwrap();
        assert_eq!(prepared.presets.active_preset_id, DEFAULT_PRESET_ID);
        assert_eq!(prepared.presets.presets.len(), 1);
        assert_eq!(prepared.presets.presets[0].id, DEFAULT_PRESET_ID);
        assert_eq!(prepared.presets.presets[0].name, "Default");
        assert!(!prepared.presets.presets[0].allow_standard_user_switch);
        assert!(!prepared.automation.enabled);
        assert!(prepared.automation.wifi_rules.is_empty());
    }

    #[test]
    fn backup_import_rejects_default_policy_reserved_rule_id() {
        let (mut app, mihomo, snap, prefs) = sample_configs();
        let mut rule = app.rules[0].clone();
        rule.id = antlane_common::DEFAULT_POLICY_RULE_ID;
        app.rules.push(rule);
        let json = build_backup_json(&app, &mihomo, Some(snap), None, Some(prefs), false, None)
            .unwrap();
        let err = prepare_backup_import(&json, None, 19081, &[], None)
            .expect_err("DEFAULT_POLICY_RULE_ID must be rejected on backup import");
        assert!(
            err.to_string().contains("系统保留的应用规则 ID"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn encrypted_v3_export_rejects_dangling_preset_profile_template_and_automation_refs() {
        let (app, mihomo, snap, prefs) = sample_configs();
        let valid_pid = snap.0.active_profile_id.unwrap();
        let missing_pid = Uuid::new_v4();
        let missing_tid = Uuid::new_v4();
        let builtin_tid = crate::mihomo_templates::builtin_templates()[0].0.id;
        let work_id = Uuid::new_v4();

        let base_presets = PresetRegistry {
            active_preset_id: DEFAULT_PRESET_ID,
            revision: 2,
            presets: vec![
                ConfigPreset {
                    id: DEFAULT_PRESET_ID,
                    name: "Default".to_string(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    rules: Vec::new(),
                    active_profile_id: Some(valid_pid),
                    active_routing_template_id: Some(builtin_tid),
                    mihomo_mode: MihomoMode::Rule,
                    group_selections: HashMap::new(),
                    group_selections_state: GroupSelectionsState::FreshBlank,
                    allow_standard_user_switch: false,
                    pending_selection_caller_elevated: None,
                    pending_unverified_groups: Vec::new(),
                    created_at_ms: 10,
                    updated_at_ms: 10,
                },
                ConfigPreset {
                    id: work_id,
                    name: "Work".to_string(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    rules: Vec::new(),
                    active_profile_id: Some(missing_pid),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    group_selections: HashMap::new(),
                    group_selections_state: GroupSelectionsState::FreshBlank,
                    allow_standard_user_switch: false,
                    pending_selection_caller_elevated: None,
                    pending_unverified_groups: Vec::new(),
                    created_at_ms: 10,
                    updated_at_ms: 10,
                },
            ],
        };

        // 1) Missing profile reference on inactive preset must fail encrypted export.
        let err_prof = build_backup_json_v3(
            &app,
            &mihomo,
            Some(snap.clone()),
            Some((RoutingTemplateRegistry::default(), HashMap::new())),
            Some(&base_presets),
            None,
            Some(prefs.clone()),
            true,
            Some("SecretPass123!"),
        )
        .expect_err("encrypted export must reject preset referencing missing profile");
        assert!(err_prof.to_string().contains("Work"));
        assert!(err_prof.to_string().contains(&missing_pid.to_string()));

        // 2) Missing custom routing template reference on inactive preset must fail encrypted export.
        let mut tpl_presets = base_presets.clone();
        tpl_presets.presets[1].active_profile_id = Some(valid_pid);
        tpl_presets.presets[1].active_routing_template_id = Some(missing_tid);
        let err_tpl = build_backup_json_v3(
            &app,
            &mihomo,
            Some(snap.clone()),
            Some((RoutingTemplateRegistry::default(), HashMap::new())),
            Some(&tpl_presets),
            None,
            Some(prefs.clone()),
            true,
            Some("SecretPass123!"),
        )
        .expect_err("encrypted export must reject preset referencing missing custom template");
        assert!(err_tpl.to_string().contains("Work"));
        assert!(err_tpl.to_string().contains(&missing_tid.to_string()));

        // 3) Automation rule referencing nonexistent preset must fail encrypted export.
        let mut valid_presets = base_presets;
        valid_presets.presets[1].active_profile_id = Some(valid_pid);
        let bad_auto = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            rules: Vec::new(),
            wifi_rules: vec![antlane_common::WifiAutomationRule {
                id: Uuid::new_v4(),
                enabled: true,
                ssid: "Office-5G".to_string(),
                target_preset_id: Uuid::new_v4(),
            }],
            lan_guard: antlane_common::LanGuardConfig::default(),
        };
        let err_auto = build_backup_json_v3(
            &app,
            &mihomo,
            Some(snap.clone()),
            Some((RoutingTemplateRegistry::default(), HashMap::new())),
            Some(&valid_presets),
            Some(&bad_auto),
            Some(prefs.clone()),
            true,
            Some("SecretPass123!"),
        )
        .expect_err("encrypted export must reject automation rule referencing missing preset");
        assert!(err_auto.to_string().contains("Office-5G"));

        // 4) Valid refs + built-in template ID succeed and roundtrip through prepare_backup_import.
        let ok_json = build_backup_json_v3(
            &app,
            &mihomo,
            Some(snap),
            Some((RoutingTemplateRegistry::default(), HashMap::new())),
            Some(&valid_presets),
            None,
            Some(prefs),
            true,
            Some("SecretPass123!"),
        )
        .unwrap();
        prepare_backup_import(&ok_json, Some("SecretPass123!"), 19081, &[], None).unwrap();
    }

    #[test]
    fn encrypted_v3_export_and_import_share_automation_validation_and_normalization() {
        let (app, mihomo, snap, prefs) = sample_configs();
        let valid_pid = snap.0.active_profile_id.unwrap();
        let presets = PresetRegistry {
            active_preset_id: DEFAULT_PRESET_ID,
            revision: 1,
            presets: vec![ConfigPreset {
                id: DEFAULT_PRESET_ID,
                name: "Default".to_string(),
                default_app_policy: DefaultAppPolicy::Direct,
                rules: Vec::new(),
                active_profile_id: Some(valid_pid),
                active_routing_template_id: None,
                mihomo_mode: MihomoMode::Rule,
                group_selections: HashMap::new(),
                group_selections_state: GroupSelectionsState::FreshBlank,
                allow_standard_user_switch: false,
                pending_selection_caller_elevated: None,
                pending_unverified_groups: Vec::new(),
                created_at_ms: 10,
                updated_at_ms: 10,
            }],
        };

        // 1) Duplicate rule ID must be rejected on encrypted export.
        let dup_id = Uuid::new_v4();
        let dup_auto = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            rules: Vec::new(),
            wifi_rules: vec![
                antlane_common::WifiAutomationRule {
                    id: dup_id,
                    enabled: true,
                    ssid: "Office-5G".to_string(),
                    target_preset_id: DEFAULT_PRESET_ID,
                },
                antlane_common::WifiAutomationRule {
                    id: dup_id,
                    enabled: true,
                    ssid: "Home-5G".to_string(),
                    target_preset_id: DEFAULT_PRESET_ID,
                },
            ],
            lan_guard: antlane_common::LanGuardConfig::default(),
        };
        let err_dup = build_backup_json_v3(
            &app,
            &mihomo,
            Some(snap.clone()),
            Some((RoutingTemplateRegistry::default(), HashMap::new())),
            Some(&presets),
            Some(&dup_auto),
            Some(prefs.clone()),
            true,
            Some("SecretPass123!"),
        )
        .expect_err("encrypted export must reject duplicate Wi-Fi rule IDs");
        assert!(err_dup.to_string().contains("重复 ID"), "err={err_dup}");

        // 2) Whitespace-only SSID must be rejected on encrypted export.
        let blank_ssid_auto = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            rules: Vec::new(),
            wifi_rules: vec![antlane_common::WifiAutomationRule {
                id: Uuid::new_v4(),
                enabled: true,
                ssid: "   ".to_string(),
                target_preset_id: DEFAULT_PRESET_ID,
            }],
            lan_guard: antlane_common::LanGuardConfig::default(),
        };
        let err_blank = build_backup_json_v3(
            &app,
            &mihomo,
            Some(snap.clone()),
            Some((RoutingTemplateRegistry::default(), HashMap::new())),
            Some(&presets),
            Some(&blank_ssid_auto),
            Some(prefs.clone()),
            true,
            Some("SecretPass123!"),
        )
        .expect_err("encrypted export must reject whitespace-only SSID");
        assert!(err_blank.to_string().contains("不能为空"), "err={err_blank}");

        // 3) Control characters in SSID must be rejected on encrypted export.
        let ctrl_ssid_auto = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            rules: Vec::new(),
            wifi_rules: vec![antlane_common::WifiAutomationRule {
                id: Uuid::new_v4(),
                enabled: true,
                ssid: "Office\n5G".to_string(),
                target_preset_id: DEFAULT_PRESET_ID,
            }],
            lan_guard: antlane_common::LanGuardConfig::default(),
        };
        let err_ctrl = build_backup_json_v3(
            &app,
            &mihomo,
            Some(snap.clone()),
            Some((RoutingTemplateRegistry::default(), HashMap::new())),
            Some(&presets),
            Some(&ctrl_ssid_auto),
            Some(prefs.clone()),
            true,
            Some("SecretPass123!"),
        )
        .expect_err("encrypted export must reject SSID control characters");
        assert!(err_ctrl.to_string().contains("控制字符"), "err={err_ctrl}");

        // 4) Oversized SSID (> MAX_SSID_CHARS) must be rejected.
        let long_ssid_auto = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            rules: Vec::new(),
            wifi_rules: vec![antlane_common::WifiAutomationRule {
                id: Uuid::new_v4(),
                enabled: true,
                ssid: "A".repeat(crate::automation::MAX_SSID_CHARS + 1),
                target_preset_id: DEFAULT_PRESET_ID,
            }],
            lan_guard: antlane_common::LanGuardConfig::default(),
        };
        let err_long = build_backup_json_v3(
            &app,
            &mihomo,
            Some(snap.clone()),
            Some((RoutingTemplateRegistry::default(), HashMap::new())),
            Some(&presets),
            Some(&long_ssid_auto),
            Some(prefs.clone()),
            true,
            Some("SecretPass123!"),
        )
        .expect_err("encrypted export must reject oversized SSID");
        assert!(err_long.to_string().contains("不能超过"), "err={err_long}");

        // 5) Excessive rules (> MAX_AUTOMATION_RULES) must be rejected.
        let too_many_auto = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            rules: Vec::new(),
            wifi_rules: (0..=crate::automation::MAX_AUTOMATION_RULES)
                .map(|idx| antlane_common::WifiAutomationRule {
                    id: Uuid::new_v4(),
                    enabled: true,
                    ssid: format!("SSID-{idx}"),
                    target_preset_id: DEFAULT_PRESET_ID,
                })
                .collect(),
            lan_guard: antlane_common::LanGuardConfig::default(),
        };
        let err_many = build_backup_json_v3(
            &app,
            &mihomo,
            Some(snap.clone()),
            Some((RoutingTemplateRegistry::default(), HashMap::new())),
            Some(&presets),
            Some(&too_many_auto),
            Some(prefs.clone()),
            true,
            Some("SecretPass123!"),
        )
        .expect_err("encrypted export must reject > MAX_AUTOMATION_RULES");
        assert!(err_many.to_string().contains("超过上限"), "err={err_many}");

        // 6) Valid legacy SSID with surrounding spaces is migrated to rules and trimmed on export/import.
        let padded_auto = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::SwitchToDefault,
            rules: Vec::new(),
            wifi_rules: vec![antlane_common::WifiAutomationRule {
                id: Uuid::new_v4(),
                enabled: true,
                ssid: "  Office-5G  ".to_string(),
                target_preset_id: DEFAULT_PRESET_ID,
            }],
            lan_guard: antlane_common::LanGuardConfig::default(),
        };
        let json = build_backup_json_v3(
            &app,
            &mihomo,
            Some(snap.clone()),
            Some((RoutingTemplateRegistry::default(), HashMap::new())),
            Some(&presets),
            Some(&padded_auto),
            Some(prefs.clone()),
            true,
            Some("SecretPass123!"),
        )
        .unwrap();
        let prepared =
            prepare_backup_import(&json, Some("SecretPass123!"), 19081, &[], None).unwrap();
        assert!(prepared.automation.wifi_rules.is_empty());
        assert_eq!(
            prepared.automation.rules[0].condition,
            antlane_common::NetworkTriggerCondition::WifiSsid {
                ssid: "Office-5G".to_string()
            }
        );

        // 7) Even when presets_snapshot is None, encrypted export validates target_preset_id against DEFAULT_PRESET_ID.
        let non_default_auto = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            rules: Vec::new(),
            wifi_rules: vec![antlane_common::WifiAutomationRule {
                id: Uuid::new_v4(),
                enabled: true,
                ssid: "Office-5G".to_string(),
                target_preset_id: Uuid::new_v4(),
            }],
            lan_guard: antlane_common::LanGuardConfig::default(),
        };
        let err_no_presets = build_backup_json_v3(
            &app,
            &mihomo,
            Some(snap.clone()),
            Some((RoutingTemplateRegistry::default(), HashMap::new())),
            None,
            Some(&non_default_auto),
            Some(prefs.clone()),
            true,
            Some("SecretPass123!"),
        )
        .expect_err("encrypted export with presets_snapshot=None must reject non-DEFAULT_PRESET_ID rule target");
        assert!(err_no_presets.to_string().contains("Office-5G"));

        let ok_no_presets_json = build_backup_json_v3(
            &app,
            &mihomo,
            Some(snap),
            Some((RoutingTemplateRegistry::default(), HashMap::new())),
            None,
            Some(&padded_auto),
            Some(prefs),
            true,
            Some("SecretPass123!"),
        )
        .unwrap();
        let prepared_no_presets =
            prepare_backup_import(&ok_no_presets_json, Some("SecretPass123!"), 19081, &[], None)
                .unwrap();
        assert_eq!(
            prepared_no_presets.automation.rules[0].target_preset_id,
            DEFAULT_PRESET_ID
        );
    }

    #[test]
    fn prepare_backup_import_skips_legacy_script_wrapper_rules_without_failing_restore() {
        let valid_rule = AppRule {
            id: Uuid::new_v4(),
            name: "ClaudeNative".to_string(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: r"C:\Users\alice\.local\bin\claude.exe".to_string(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let legacy_cmd_rule = AppRule {
            id: Uuid::new_v4(),
            name: "LegacyCodexCmd".to_string(),
            pattern: r"C:\Users\alice\AppData\Roaming\npm\codex.cmd".to_string(),
            ..valid_rule.clone()
        };
        let legacy_ps1_proc_rule = AppRule {
            id: Uuid::new_v4(),
            name: "LegacyClaudePs1".to_string(),
            match_mode: MatchMode::ProcessName,
            pattern: "claude.ps1".to_string(),
            ..valid_rule.clone()
        };
        let legacy_path_proc_rule = AppRule {
            id: Uuid::new_v4(),
            name: "LegacyPathProcCmd".to_string(),
            match_mode: MatchMode::ProcessName,
            pattern: r"C:\Tools\cli.cmd".to_string(),
            ..valid_rule.clone()
        };
        let legacy_quoted_proc_rule = AppRule {
            id: Uuid::new_v4(),
            name: "LegacyQuotedProcCmd".to_string(),
            match_mode: MatchMode::ProcessName,
            pattern: "\"cli.cmd\"".to_string(),
            ..valid_rule.clone()
        };
        let second_preset_id = Uuid::new_v4();
        let second_valid_rule = AppRule {
            id: Uuid::new_v4(),
            name: "CodexNative".to_string(),
            pattern: r"D:\Tools\codex.exe".to_string(),
            ..valid_rule.clone()
        };
        let second_legacy_js_rule = AppRule {
            id: Uuid::new_v4(),
            name: "LegacyCliJs".to_string(),
            pattern: r"C:\Users\alice\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex.js".to_string(),
            ..valid_rule.clone()
        };

        let mut app = AppConfig::default();
        app.rules = vec![
            valid_rule.clone(),
            legacy_cmd_rule,
            legacy_ps1_proc_rule,
            legacy_path_proc_rule,
            legacy_quoted_proc_rule,
        ];
        let mihomo = MihomoConfig::default();
        let presets = PresetRegistry {
            active_preset_id: DEFAULT_PRESET_ID,
            revision: 1,
            presets: vec![
                ConfigPreset {
                    id: DEFAULT_PRESET_ID,
                    name: "Default".to_string(),
                    default_app_policy: app.default_app_policy.clone(),
                    rules: app.rules.clone(),
                    active_profile_id: None,
                    active_routing_template_id: None,
                    mihomo_mode: mihomo.mode,
                    group_selections: HashMap::new(),
                    group_selections_state: GroupSelectionsState::FreshBlank,
                    allow_standard_user_switch: false,
                    pending_selection_caller_elevated: None,
                    pending_unverified_groups: Vec::new(),
                    created_at_ms: 1,
                    updated_at_ms: 1,
                },
                ConfigPreset {
                    id: second_preset_id,
                    name: "Work".to_string(),
                    default_app_policy: app.default_app_policy.clone(),
                    rules: vec![second_valid_rule.clone(), second_legacy_js_rule],
                    active_profile_id: None,
                    active_routing_template_id: None,
                    mihomo_mode: mihomo.mode,
                    group_selections: HashMap::new(),
                    group_selections_state: GroupSelectionsState::FreshBlank,
                    allow_standard_user_switch: false,
                    pending_selection_caller_elevated: None,
                    pending_unverified_groups: Vec::new(),
                    created_at_ms: 1,
                    updated_at_ms: 1,
                },
            ],
        };

        let json = build_backup_json_v3(
            &app,
            &mihomo,
            None,
            None,
            Some(&presets),
            None,
            None,
            false,
            None,
        )
        .expect("export legacy backup JSON");

        let prepared = prepare_backup_import(&json, None, 19081, &[], None)
            .expect("legacy script wrapper rules must be skipped instead of failing restore");
        assert_eq!(prepared.app_config.rules.len(), 1);
        assert_eq!(prepared.app_config.rules[0].name, "ClaudeNative");
        let work_preset = prepared
            .presets
            .presets
            .iter()
            .find(|p| p.id == second_preset_id)
            .unwrap();
        assert_eq!(work_preset.rules.len(), 1);
        assert_eq!(work_preset.rules[0].name, "CodexNative");
        assert_eq!(
            prepared.preview.skipped_items.len(),
            5,
            "expected exact 5 unique skipped items (no double-counting active preset), got: {:?}",
            prepared.preview.skipped_items
        );
        let unique_skipped: HashSet<&String> = prepared.preview.skipped_items.iter().collect();
        assert_eq!(
            unique_skipped.len(),
            prepared.preview.skipped_items.len(),
            "skipped_items must not contain duplicate entries: {:?}",
            prepared.preview.skipped_items
        );
        for expected in [
            "LegacyCodexCmd",
            "LegacyClaudePs1",
            "LegacyPathProcCmd",
            "LegacyQuotedProcCmd",
            "LegacyCliJs",
        ] {
            assert!(
                prepared
                    .preview
                    .skipped_items
                    .iter()
                    .any(|s| s.contains(expected)),
                "missing skipped item for {expected}: {:?}",
                prepared.preview.skipped_items
            );
        }

        // Single-rule v3 backup with one cli.cmd must produce exactly 1 skipped entry.
        let single_legacy = AppRule {
            id: Uuid::new_v4(),
            name: "SingleCliCmd".to_string(),
            match_mode: MatchMode::ProcessName,
            pattern: "cli.cmd".to_string(),
            ..valid_rule
        };
        let mut single_app = AppConfig::default();
        single_app.rules = vec![single_legacy];
        let single_presets = PresetRegistry {
            active_preset_id: DEFAULT_PRESET_ID,
            revision: 1,
            presets: vec![ConfigPreset {
                id: DEFAULT_PRESET_ID,
                name: "Default".to_string(),
                default_app_policy: single_app.default_app_policy.clone(),
                rules: single_app.rules.clone(),
                active_profile_id: None,
                active_routing_template_id: None,
                mihomo_mode: mihomo.mode,
                group_selections: HashMap::new(),
                group_selections_state: GroupSelectionsState::FreshBlank,
                allow_standard_user_switch: false,
                pending_selection_caller_elevated: None,
                pending_unverified_groups: Vec::new(),
                created_at_ms: 1,
                updated_at_ms: 1,
            }],
        };
        let single_json = build_backup_json_v3(
            &single_app,
            &mihomo,
            None,
            None,
            Some(&single_presets),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let single_prepared = prepare_backup_import(&single_json, None, 19081, &[], None).unwrap();
        assert_eq!(single_prepared.app_config.rules.len(), 0);
        assert_eq!(
            single_prepared.preview.skipped_items.len(),
            1,
            "single cli.cmd v3 backup must produce exactly 1 skipped entry, got: {:?}",
            single_prepared.preview.skipped_items
        );

        // Two distinct rules (different UUIDs, different enabled flags) with the same name and
        // pattern in the same preset must BOTH be reported (never collapsed by message text).
        let dup_a = AppRule {
            id: Uuid::new_v4(),
            name: "SameName".to_string(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "cli.cmd".to_string(),
            ..single_app.rules[0].clone()
        };
        let dup_b = AppRule {
            id: Uuid::new_v4(),
            name: "SameName".to_string(),
            enabled: false,
            match_mode: MatchMode::ProcessName,
            pattern: "cli.cmd".to_string(),
            ..dup_a.clone()
        };
        let mut two_app = AppConfig::default();
        two_app.rules = vec![dup_a, dup_b];
        let two_presets = PresetRegistry {
            active_preset_id: DEFAULT_PRESET_ID,
            revision: 1,
            presets: vec![ConfigPreset {
                id: DEFAULT_PRESET_ID,
                name: "Default".to_string(),
                default_app_policy: two_app.default_app_policy.clone(),
                rules: two_app.rules.clone(),
                active_profile_id: None,
                active_routing_template_id: None,
                mihomo_mode: mihomo.mode,
                group_selections: HashMap::new(),
                group_selections_state: GroupSelectionsState::FreshBlank,
                allow_standard_user_switch: false,
                pending_selection_caller_elevated: None,
                pending_unverified_groups: Vec::new(),
                created_at_ms: 1,
                updated_at_ms: 1,
            }],
        };
        let two_json = build_backup_json_v3(
            &two_app,
            &mihomo,
            None,
            None,
            Some(&two_presets),
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let two_prepared = prepare_backup_import(&two_json, None, 19081, &[], None).unwrap();
        assert_eq!(two_prepared.app_config.rules.len(), 0);
        assert_eq!(
            two_prepared.preview.skipped_items.len(),
            2,
            "two distinct rules with identical name/pattern must both be reported, got: {:?}",
            two_prepared.preview.skipped_items
        );
    }

    #[test]
    fn backup_custom_listeners_encrypted_round_trip_and_desensitized_scrub() {
        let (mut app, mihomo, profiles, ui) = sample_configs();
        let lid = Uuid::new_v4();
        app.custom_listeners = vec![CustomListenerConfig {
            id: lid,
            name: "LAN Mixed".to_string(),
            enabled: true,
            protocol: antlane_common::InboundListenerProtocol::Mixed,
            port: 10888,
            listen_scope: antlane_common::InboundListenScope::Lan,
            udp: true,
            username: Some("  devuser  ".to_string()),
            password: Some("s3cr3t-listener!".to_string()),
            target_override: Some("ProxyGroup".to_string()),
            bypass_lan: true,
            fail_closed: true,
        }];

        // Encrypted round-trip preserves plaintext password and trims username on import.
        let enc_json = build_backup_json(
            &app,
            &mihomo,
            Some(profiles.clone()),
            None,
            Some(ui.clone()),
            true,
            Some("strong-pass"),
        )
        .unwrap();
        let enc_prepared =
            prepare_backup_import(&enc_json, Some("strong-pass"), 19081, &[], None).unwrap();
        assert_eq!(enc_prepared.app_config.custom_listeners.len(), 1);
        let enc_l = &enc_prepared.app_config.custom_listeners[0];
        assert_eq!(enc_l.id, lid);
        assert!(enc_l.enabled);
        assert_eq!(enc_l.username.as_deref(), Some("devuser"));
        assert_eq!(enc_l.password.as_deref(), Some("s3cr3t-listener!"));
        assert_eq!(enc_l.port, 10888);
        assert!(enc_l.fail_closed);

        // Desensitized export scrubs password; re-importing disables auth listener fail-safe.
        let plain_json =
            build_backup_json(&app, &mihomo, Some(profiles), None, Some(ui), false, None).unwrap();
        assert!(
            !plain_json.contains("s3cr3t-listener!"),
            "desensitized export must scrub custom listener password"
        );
        let plain_prepared = prepare_backup_import(&plain_json, None, 19081, &[], None).unwrap();
        let plain_l = &plain_prepared.app_config.custom_listeners[0];
        assert_eq!(plain_l.password, None);
        assert_eq!(plain_l.username.as_deref(), Some("devuser"));
        assert!(!plain_l.enabled);
        assert!(plain_prepared
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "custom_listener_missing_password"));
    }

    #[test]
    fn backup_custom_listeners_legacy_default_malformed_reject_and_conflicts() {
        // Legacy backup without custom_listeners defaults to empty vec.
        let legacy_raw = serde_json::to_string(&serde_json::json!({
            "format": BACKUP_FORMAT_ID,
            "schema_version": 1,
            "min_reader_schema": 1,
            "app_version": "0.2.0",
            "exported_at_ms": 1700000000000u64,
            "encrypted": false,
            "includes_secrets": false,
            "payload": {
                "app_config": { "engine_enabled": true, "proxies": [], "rules": [] },
                "mihomo_config": { "enabled": false }
            }
        }))
        .unwrap();
        let legacy_prepared = prepare_backup_import(&legacy_raw, None, 19081, &[], None).unwrap();
        assert!(legacy_prepared.app_config.custom_listeners.is_empty());

        // Malformed custom_listeners payload must be rejected strictly.
        let bad_raw = serde_json::to_string(&serde_json::json!({
            "format": BACKUP_FORMAT_ID,
            "schema_version": 1,
            "min_reader_schema": 1,
            "app_version": "0.2.0",
            "exported_at_ms": 1700000000000u64,
            "encrypted": false,
            "includes_secrets": false,
            "payload": {
                "app_config": {
                    "engine_enabled": true,
                    "proxies": [],
                    "rules": [],
                    "custom_listeners": [{
                        "id": Uuid::new_v4(),
                        "name": "Bad",
                        "port": "not-a-port"
                    }]
                },
                "mihomo_config": { "enabled": false }
            }
        }))
        .unwrap();
        assert!(
            prepare_backup_import(&bad_raw, None, 19081, &[], None).is_err(),
            "malformed custom_listeners payload must be rejected"
        );

        // Dangling custom proxy target is cleared with warning, and port collisions with
        // mixed_port / wsl_proxy.port / loopback custom proxy / earlier listener are reassigned.
        let loopback_proxy_id = Uuid::new_v4();
        let missing_proxy_id = Uuid::new_v4();
        let l1 = Uuid::new_v4();
        let l2 = Uuid::new_v4();
        let l3 = Uuid::new_v4();
        let l4 = Uuid::new_v4();
        let conflict_raw = serde_json::to_string(&serde_json::json!({
            "format": BACKUP_FORMAT_ID,
            "schema_version": 1,
            "min_reader_schema": 1,
            "app_version": "0.2.0",
            "exported_at_ms": 1700000000000u64,
            "encrypted": false,
            "includes_secrets": false,
            "payload": {
                "app_config": {
                    "engine_enabled": true,
                    "proxies": [{
                        "id": loopback_proxy_id,
                        "name": "LocalSocks",
                        "protocol": "socks5",
                        "host": "127.0.0.1",
                        "port": 18080
                    }],
                    "rules": [],
                    "wsl_proxy": { "enabled": true, "port_enabled": true, "port": 17898 },
                    "custom_listeners": [
                        {
                            "id": l1,
                            "name": "HitMixed",
                            "enabled": true,
                            "protocol": "mixed",
                            "port": 17890,
                            "target_override": custom_proxy_mihomo_name(missing_proxy_id)
                        },
                        {
                            "id": l2,
                            "name": "HitWsl",
                            "enabled": true,
                            "protocol": "socks5",
                            "port": 17898
                        },
                        {
                            "id": l3,
                            "name": "HitLoopback",
                            "enabled": true,
                            "protocol": "http",
                            "port": 18080
                        },
                        {
                            "id": l4,
                            "name": "DupWithL3",
                            "enabled": true,
                            "protocol": "mixed",
                            "port": 18080
                        }
                    ]
                },
                "mihomo_config": {
                    "enabled": true,
                    "mixed_port_enabled": true,
                    "mixed_port": 17890
                }
            }
        }))
        .unwrap();
        let prepared = prepare_backup_import(&conflict_raw, None, 19081, &[], None).unwrap();
        assert_eq!(prepared.app_config.custom_listeners.len(), 4);
        let res_l1 = &prepared.app_config.custom_listeners[0];
        let res_l2 = &prepared.app_config.custom_listeners[1];
        let res_l3 = &prepared.app_config.custom_listeners[2];
        let res_l4 = &prepared.app_config.custom_listeners[3];

        assert_eq!(res_l1.target_override, None);
        assert!(prepared
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "custom_listener_target_cleared"));

        assert_ne!(res_l1.port, 17890);
        assert_ne!(res_l2.port, 17898);
        assert_ne!(res_l3.port, 18080);
        assert_ne!(res_l4.port, 18080);
        let unique_ports: HashSet<u16> = [res_l1.port, res_l2.port, res_l3.port, res_l4.port]
            .into_iter()
            .collect();
        assert_eq!(unique_ports.len(), 4, "all enabled listeners must get unique ports");
        let reassigned_count = prepared
            .preview
            .warnings
            .iter()
            .filter(|w| w.code == "custom_listener_port_reassigned")
            .count();
        assert_eq!(reassigned_count, 4);
    }

    #[test]
    fn backup_custom_listeners_fail_closed_missing_target_and_reject_target() {
        let missing_proxy_id = Uuid::new_v4();
        let missing_target = custom_proxy_mihomo_name(missing_proxy_id);
        let l_fail_closed = Uuid::new_v4();
        let l_normal = Uuid::new_v4();
        let l_reject = Uuid::new_v4();

        let (mut app, mihomo, profiles, ui) = sample_configs();
        app.custom_listeners = vec![
            CustomListenerConfig {
                id: l_fail_closed,
                name: "StrictMissing".to_string(),
                enabled: true,
                protocol: antlane_common::InboundListenerProtocol::Mixed,
                port: 10901,
                listen_scope: antlane_common::InboundListenScope::Loopback,
                udp: true,
                username: None,
                password: None,
                target_override: Some(missing_target.clone()),
                bypass_lan: true,
                fail_closed: true,
            },
            CustomListenerConfig {
                id: l_normal,
                name: "NormalMissing".to_string(),
                enabled: true,
                protocol: antlane_common::InboundListenerProtocol::Socks5,
                port: 10902,
                listen_scope: antlane_common::InboundListenScope::Loopback,
                udp: true,
                username: None,
                password: None,
                target_override: Some(missing_target.clone()),
                bypass_lan: true,
                fail_closed: false,
            },
            CustomListenerConfig {
                id: l_reject,
                name: "ExplicitReject".to_string(),
                enabled: true,
                protocol: antlane_common::InboundListenerProtocol::Http,
                port: 10903,
                listen_scope: antlane_common::InboundListenScope::Loopback,
                udp: false,
                username: None,
                password: None,
                target_override: Some("REJECT".to_string()),
                bypass_lan: true,
                fail_closed: true,
            },
        ];

        let exported =
            build_backup_json(&app, &mihomo, Some(profiles), None, Some(ui), false, None).unwrap();
        let prepared = prepare_backup_import(&exported, None, 19081, &[], None).unwrap();
        assert_eq!(prepared.app_config.custom_listeners.len(), 3);

        let strict_res = &prepared.app_config.custom_listeners[0];
        assert_eq!(strict_res.id, l_fail_closed);
        assert_eq!(strict_res.target_override.as_deref(), Some(missing_target.as_str()));
        assert!(!strict_res.enabled);
        assert!(prepared
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "custom_listener_target_missing_disabled"));

        let normal_res = &prepared.app_config.custom_listeners[1];
        assert_eq!(normal_res.id, l_normal);
        assert_eq!(normal_res.target_override, None);
        assert!(normal_res.enabled);
        assert!(prepared
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "custom_listener_target_cleared"));

        let reject_res = &prepared.app_config.custom_listeners[2];
        assert_eq!(reject_res.id, l_reject);
        assert_eq!(reject_res.target_override.as_deref(), Some("REJECT"));
        assert!(reject_res.enabled);
    }

    #[test]
    fn backup_round_trips_mixed_allow_lan_without_unknown_key_warning() {
        let (app_cfg, mut mihomo_cfg, snap, prefs) = sample_configs();
        mihomo_cfg.mixed_port_enabled = true;
        mihomo_cfg.mixed_port = 7897;
        mihomo_cfg.mixed_allow_lan = true;

        let json = build_backup_json(
            &app_cfg,
            &mihomo_cfg,
            Some(snap),
            None,
            Some(prefs),
            false,
            None,
        )
        .unwrap();
        let prepared = prepare_backup_import(&json, None, 19080, &[], None).unwrap();
        assert!(prepared.mihomo_config.mixed_allow_lan);
        assert!(!prepared
            .preview
            .warnings
            .iter()
            .any(|w| w.message.contains("mixed_allow_lan")));

        // Legacy backup without mixed_allow_lan defaults to false.
        let mut val: Value = serde_json::from_str(&json).unwrap();
        if let Some(mcfg) = val
            .get_mut("payload")
            .and_then(|p| p.get_mut("mihomo_config"))
            .and_then(Value::as_object_mut)
        {
            mcfg.remove("mixed_allow_lan");
        }
        let legacy_json = serde_json::to_string(&val).unwrap();
        let legacy_prepared = prepare_backup_import(&legacy_json, None, 19080, &[], None).unwrap();
        assert!(!legacy_prepared.mihomo_config.mixed_allow_lan);
    }

    #[test]
    fn backup_validates_and_warns_missing_cross_profile_node_targets() {
        let missing_pid = Uuid::new_v4();
        let valid_xp =
            antlane_common::cross_profile_node_mihomo_name(missing_pid, "NodeX").unwrap();
        let rule = AppRule {
            id: Uuid::new_v4(),
            name: "CrossProfileRule".to_string(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "curl.exe".to_string(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: Some(valid_xp.clone()),
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let app_cfg = AppConfig {
            rules: vec![rule],
            ..AppConfig::default()
        };
        let mihomo_cfg = MihomoConfig::default();

        // Sanitized backup export/import preserves target and warns on missing local profile
        let json = build_backup_json(
            &app_cfg,
            &mihomo_cfg,
            None,
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let mut prepared = prepare_backup_import(&json, None, 19080, &[], None).unwrap();
        assert_eq!(
            prepared.presets.presets[0].rules[0].mihomo_target.as_deref(),
            Some(valid_xp.as_str())
        );
        reconcile_imported_presets_with_local_registries(
            &mut prepared.presets,
            &MihomoProfileRegistry::default(),
            &RoutingTemplateRegistry::default(),
            &mut prepared.preview.warnings,
        );
        assert!(prepared
            .preview
            .warnings
            .iter()
            .any(|w| w.code == "cross_profile_missing_local_profiles"));
        assert_eq!(
            prepared.presets.presets[0].rules[0].mihomo_target.as_deref(),
            Some(valid_xp.as_str())
        );

        // Malformed antlane-xp-* target is rejected
        let bad_cfg = AppConfig {
            rules: vec![AppRule {
                id: Uuid::new_v4(),
                name: "BadXP".to_string(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "curl.exe".to_string(),
                include_children: true,
                kill_switch: false,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: Some("antlane-xp-n-bad".to_string()),
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: Vec::new(),
                exit_guard: None,
                process_filter: None,
                target_scope: None,
            }],
            ..AppConfig::default()
        };
        let bad_json = build_backup_json(
            &bad_cfg,
            &mihomo_cfg,
            None,
            None,
            None,
            false,
            None,
        )
        .unwrap();
        assert!(prepare_backup_import(&bad_json, None, 19080, &[], None).is_err());
    }

    #[test]
    fn backup_v3_round_trips_split_lanes_and_validates_references() {
        use antlane_common::{
            cross_profile_node_mihomo_name, AppSplitLaneRule, SplitLaneCombineMode,
            SplitLaneMatchCriteria,
        };

        let proxy_id = Uuid::new_v4();
        let prof_id = Uuid::new_v4();
        let xp_target = cross_profile_node_mihomo_name(prof_id, "JP-Bulk").unwrap();
        let custom_target = custom_proxy_mihomo_name(proxy_id);

        let app_cfg = AppConfig {
            proxies: vec![ProxyServerConfig {
                id: proxy_id,
                name: "BulkProxy".into(),
                protocol: ProxyProtocol::Socks5,
                host: "198.51.100.5".into(),
                port: 1080,
                username: None,
                password: None,
                udp_enabled: true,
                probe_target: None,
                tls: false,
                tls_server_name: None,
                mihomo_type: None,
                mihomo_node_yaml: None,
                mihomo_node_summary: None,
                dialer_proxy: None,
            }],
            rules: vec![AppRule {
                id: Uuid::new_v4(),
                name: "Cursor".into(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "cursor.exe".into(),
                include_children: true,
                kill_switch: true,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: Some("MainGroup".into()),
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: vec![
                    AppSplitLaneRule {
                        id: Uuid::new_v4(),
                        name: "Git Direct".into(),
                        enabled: true,
                        criteria: SplitLaneMatchCriteria {
                            child_processes: vec!["git.exe".into()],
                            domains: vec!["+.crates.io".into()],
                            domain_presets: vec!["dev_packages".into()],
                            ip_targets: Vec::new(),
                            ports: Vec::new(),
                            combine_mode: SplitLaneCombineMode::All,
                        },
                        target: SplitLaneTarget::Direct,
                    },
                    AppSplitLaneRule {
                        id: Uuid::new_v4(),
                        name: "Custom Bulk".into(),
                        enabled: true,
                        criteria: SplitLaneMatchCriteria {
                            domain_presets: vec!["github_assets".into()],
                            ip_targets: Vec::new(),
                            ports: Vec::new(),
                            ..Default::default()
                        },
                        target: SplitLaneTarget::Proxy {
                            mihomo_target: custom_target.clone(),
                        },
                    },
                    AppSplitLaneRule {
                        id: Uuid::new_v4(),
                        name: "XP Hub".into(),
                        enabled: true,
                        criteria: SplitLaneMatchCriteria {
                            domain_presets: vec!["ai_model_hubs".into()],
                            ip_targets: Vec::new(),
                            ports: Vec::new(),
                            ..Default::default()
                        },
                        target: SplitLaneTarget::Proxy {
                            mihomo_target: xp_target.clone(),
                        },
                    },
                ],
                exit_guard: None,
                process_filter: None,
                target_scope: None,
            }],
            ..AppConfig::default()
        };
        let mihomo_cfg = MihomoConfig::default();

        // Sanitized backup export + import preserves split lanes and warns on missing local cross-profile
        let json = build_backup_json(
            &app_cfg,
            &mihomo_cfg,
            None,
            None,
            None,
            false,
            None,
        )
        .unwrap();
        let mut prepared = prepare_backup_import(&json, None, 19080, &[], None).unwrap();
        assert_eq!(prepared.app_config.rules[0].split_lanes.len(), 3);
        assert_eq!(
            prepared.app_config.rules[0].split_lanes[0].criteria.combine_mode,
            SplitLaneCombineMode::All
        );
        assert_eq!(
            prepared.app_config.rules[0].split_lanes[1].target,
            SplitLaneTarget::Proxy {
                mihomo_target: custom_target,
            }
        );

        let mut warnings = Vec::new();
        reconcile_imported_presets_with_local_registries(
            &mut prepared.presets,
            &MihomoProfileRegistry::default(),
            &RoutingTemplateRegistry::default(),
            &mut warnings,
        );
        assert!(warnings
            .iter()
            .any(|w| w.code == "cross_profile_missing_local_profiles"));

        // Reject split_lanes referencing missing custom proxy
        let bad_cfg = AppConfig {
            rules: vec![AppRule {
                id: Uuid::new_v4(),
                name: "BadSplit".into(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "cursor.exe".into(),
                include_children: true,
                kill_switch: false,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: None,
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: vec![AppSplitLaneRule {
                    id: Uuid::new_v4(),
                    name: "MissingCustom".into(),
                    enabled: true,
                    criteria: SplitLaneMatchCriteria {
                        child_processes: vec!["git.exe".into()],
                        ..Default::default()
                    },
                    target: SplitLaneTarget::Proxy {
                        mihomo_target: custom_proxy_mihomo_name(Uuid::new_v4()),
                    },
                }],
                exit_guard: None,
                process_filter: None,
                target_scope: None,
            }],
            ..AppConfig::default()
        };
        let bad_json = build_backup_json(
            &bad_cfg,
            &mihomo_cfg,
            None,
            None,
            None,
            false,
            None,
        )
        .unwrap();
        assert!(prepare_backup_import(&bad_json, None, 19080, &[], None).is_err());

        // Reject KS rule with SplitLaneTarget::Proxy { mihomo_target: "DIRECT" }
        let ks_direct_cfg = AppConfig {
            rules: vec![AppRule {
                id: Uuid::new_v4(),
                name: "KsDirectSplit".into(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "cursor.exe".into(),
                include_children: true,
                kill_switch: true,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: Some("MainGroup".into()),
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: vec![AppSplitLaneRule {
                    id: Uuid::new_v4(),
                    name: "BadDirectProxy".into(),
                    enabled: true,
                    criteria: SplitLaneMatchCriteria {
                        child_processes: vec!["git.exe".into()],
                        ..Default::default()
                    },
                    target: SplitLaneTarget::Proxy {
                        mihomo_target: "DIRECT".into(),
                    },
                }],
                exit_guard: None,
                process_filter: None,
                target_scope: None,
            }],
            ..AppConfig::default()
        };
        let ks_direct_json = build_backup_json(
            &ks_direct_cfg,
            &mihomo_cfg,
            None,
            None,
            None,
            false,
            None,
        )
        .unwrap();
        assert!(prepare_backup_import(&ks_direct_json, None, 19080, &[], None).is_err());

        // Reject cross-rule ID collision (shared lane.id across two rules, or lane.id == other rule.id)
        let shared_id = Uuid::new_v4();
        let collision_cfg = AppConfig {
            rules: vec![
                AppRule {
                    id: Uuid::new_v4(),
                    name: "RuleA".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "a.exe".into(),
                    include_children: true,
                    kill_switch: false,
                    action: RuleAction::Proxy {
                        proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                    },
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                    split_lanes: vec![AppSplitLaneRule {
                        id: shared_id,
                        name: "LaneA".into(),
                        enabled: true,
                        criteria: SplitLaneMatchCriteria {
                            child_processes: vec!["git.exe".into()],
                            ..Default::default()
                        },
                        target: SplitLaneTarget::Direct,
                    }],
                    exit_guard: None,
                    process_filter: None,
                    target_scope: None,
                },
                AppRule {
                    id: shared_id,
                    name: "RuleB".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "b.exe".into(),
                    include_children: true,
                    kill_switch: false,
                    action: RuleAction::Direct,
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                    split_lanes: Vec::new(),
                    exit_guard: None,
                    process_filter: None,
                    target_scope: None,
                },
            ],
            ..AppConfig::default()
        };
        let collision_json = build_backup_json(
            &collision_cfg,
            &mihomo_cfg,
            None,
            None,
            None,
            false,
            None,
        )
        .unwrap();
        assert!(prepare_backup_import(&collision_json, None, 19080, &[], None).is_err());
    }

    #[test]
    fn backup_v3_round_trips_exit_guard_and_validates_constraints() {
        use antlane_common::{ExitDriftMode, ExitGuardAction, RuleExitGuardConfig};
        let custom_proxy_id = Uuid::new_v4();
        let custom_target = custom_proxy_mihomo_name(custom_proxy_id);
        let cfg = AppConfig {
            proxies: vec![ProxyServerConfig {
                id: custom_proxy_id,
                name: "BackupProxy".into(),
                protocol: ProxyProtocol::Socks5,
                host: "198.51.100.5".into(),
                port: 1080,
                username: None,
                password: None,
                udp_enabled: true,
                probe_target: None,
                tls: false,
                tls_server_name: None,
                mihomo_type: None,
                mihomo_node_yaml: None,
                mihomo_node_summary: None,
                dialer_proxy: None,
            }],
            rules: vec![AppRule {
                id: Uuid::new_v4(),
                name: "Cursor".into(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "cursor.exe".into(),
                include_children: true,
                kill_switch: true,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: Some("US-Primary".into()),
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: Vec::new(),
                exit_guard: Some(RuleExitGuardConfig {
                    enabled: true,
                    allowed_countries: vec!["us".into(), "jp".into()],
                    required_ai_services: vec!["claude".into(), "chatgpt".into()],
                    max_risk_score: Some(45),
                    reject_datacenter: true,
                    drift_mode: ExitDriftMode::Country,
                    pinned_ip: Some("203.0.113.10".into()),
                    pinned_country_code: Some("us".into()),
                    check_interval_minutes: 10,
                    probe_error_threshold: 2,
                    block_until_verified: true,
                    action: ExitGuardAction::Failover {
                        fallback_target: custom_target.clone(),
                        block_if_fallback_fails: true,
                    },
                }),
                process_filter: None,
                target_scope: None,
            }],
            ..AppConfig::default()
        };
        let mihomo_cfg = MihomoConfig::default();
        let ui_prefs = BackupUiPrefs {
            desktop_notifications_enabled: false,
            ..BackupUiPrefs::default()
        };
        let json = build_backup_json(
            &cfg,
            &mihomo_cfg,
            None,
            None,
            Some(ui_prefs.clone()),
            false,
            None,
        )
        .unwrap();
        let prepared = prepare_backup_import(&json, None, 19080, &[], None).unwrap();
        assert!(
            prepared.preview.unknown_fields.is_empty(),
            "exit_guard & desktop_notifications_enabled must not be flagged as unknown fields: {:?}",
            prepared.preview.unknown_fields
        );
        let eg = prepared.app_config.rules[0].exit_guard.as_ref().unwrap();
        assert_eq!(eg.allowed_countries, vec!["US", "JP"]);
        assert_eq!(eg.pinned_country_code.as_deref(), Some("US"));
        assert!(!prepared.ui_prefs.as_ref().unwrap().desktop_notifications_enabled);

        // Reject exit_guard on Direct rule
        let mut bad_direct = cfg.clone();
        bad_direct.rules[0].action = RuleAction::Direct;
        let bad_direct_json =
            build_backup_json(&bad_direct, &mihomo_cfg, None, None, None, false, None).unwrap();
        assert!(prepare_backup_import(&bad_direct_json, None, 19080, &[], None).is_err());

        // Reject KS Failover pointing to DIRECT
        let mut bad_ks_direct = cfg.clone();
        bad_ks_direct.rules[0].exit_guard.as_mut().unwrap().action = ExitGuardAction::Failover {
            fallback_target: "DIRECT".into(),
            block_if_fallback_fails: true,
        };
        let bad_ks_json =
            build_backup_json(&bad_ks_direct, &mihomo_cfg, None, None, None, false, None).unwrap();
        assert!(prepare_backup_import(&bad_ks_json, None, 19080, &[], None).is_err());

        // Reject missing custom proxy in fallback_target
        let mut bad_missing_proxy = cfg.clone();
        bad_missing_proxy.rules[0].exit_guard.as_mut().unwrap().action =
            ExitGuardAction::Failover {
                fallback_target: custom_proxy_mihomo_name(Uuid::new_v4()),
                block_if_fallback_fails: true,
            };
        let bad_missing_json = build_backup_json(
            &bad_missing_proxy,
            &mihomo_cfg,
            None,
            None,
            None,
            false,
            None,
        )
        .unwrap();
        assert!(prepare_backup_import(&bad_missing_json, None, 19080, &[], None).is_err());

        // Reject reserved Exit Guard failover binding UUID in rule.id
        let mut bad_reserved_id = cfg.clone();
        bad_reserved_id.rules[0].id = antlane_common::exit_guard_failover_binding_id(Uuid::new_v4());
        let bad_reserved_json = build_backup_json(
            &bad_reserved_id,
            &mihomo_cfg,
            None,
            None,
            None,
            false,
            None,
        )
        .unwrap();
        assert!(prepare_backup_import(&bad_reserved_json, None, 19080, &[], None).is_err());
    }

    #[test]
    fn backup_round_trips_process_filter_and_rejects_on_package_family() {
        use antlane_common::{MatchMode, ProcessFilterCombineMode, ProcessRuntimeFilter};

        let mut cfg = AppConfig::default();
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "Node Codex".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "node.exe".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: Some(ProcessRuntimeFilter {
                cmdline_patterns: vec!["  codex  ".into(), "CODEX".into()],
                cwd_prefixes: vec!["C:/Work/AI".into()],
                combine_mode: ProcessFilterCombineMode::All,
            }),
            target_scope: None,
        });
        let mihomo_cfg = MihomoConfig::default();
        let json = build_backup_json(&cfg, &mihomo_cfg, None, None, None, false, None).unwrap();
        let prepared = prepare_backup_import(&json, None, 19080, &[], None).unwrap();
        let pf = prepared.app_config.rules[0]
            .process_filter
            .as_ref()
            .expect("process_filter preserved");
        assert_eq!(pf.cmdline_patterns, vec!["codex"]);
        assert_eq!(pf.cwd_prefixes, vec![r"C:\Work\AI\"]);

        // Reject process_filter on PackageFamily rule
        let mut bad = cfg.clone();
        bad.rules[0].match_mode = MatchMode::PackageFamily;
        bad.rules[0].pattern = "claude_pzs8sxrjxfjjc".into();
        let bad_json = build_backup_json(&bad, &mihomo_cfg, None, None, None, false, None).unwrap();
        assert!(prepare_backup_import(&bad_json, None, 19080, &[], None).is_err());
    }

    #[test]
    fn p1_backup_plaintext_strips_node_yaml_encrypted_preserves_and_bumps_schema() {
        let mut cfg = AppConfig::default();
        let node_id = Uuid::new_v4();
        cfg.proxies.push(ProxyServerConfig {
            id: node_id,
            name: "MultiNode".into(),
            protocol: ProxyProtocol::MihomoNode,
            host: "vless.example.com".into(),
            port: 443,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: true,
            tls_server_name: None,
            mihomo_type: Some("vless".into()),
            mihomo_node_yaml: Some("type: vless\nserver: vless.example.com\nport: 443\nuuid: 11111111-1111-1111-1111-111111111111\ntls: true\n".into()),
            mihomo_node_summary: Some("TLS".into()),
            dialer_proxy: Some(" Relay Group ".into()),
        });
        let mihomo_cfg = MihomoConfig::default();

        // Plaintext export strips mihomo_node_yaml and bumps min_reader_schema to 3
        let plain_json = build_backup_json(&cfg, &mihomo_cfg, None, None, None, false, None).unwrap();
        assert!(!plain_json.contains("11111111-1111-1111-1111-111111111111"), "plaintext backup leaked node YAML secret");
        let plain_info = inspect_backup_json(&plain_json).unwrap();
        assert_eq!(plain_info.min_reader_schema, MULTI_PROTOCOL_PROXY_MIN_READER_SCHEMA_VERSION);
        let plain_prepared = prepare_backup_import(&plain_json, None, 19080, &[], None).unwrap();
        assert!(
            plain_prepared.preview.unknown_fields.is_empty(),
            "plaintext preview reported unexpected unknown_fields: {:?}",
            plain_prepared.preview.unknown_fields
        );
        assert!(plain_prepared.app_config.proxies[0].mihomo_node_yaml.is_none());
        assert_eq!(plain_prepared.app_config.proxies[0].dialer_proxy.as_deref(), Some(" Relay Group "));

        // Encrypted export preserves mihomo_node_yaml and dialer_proxy cleanly
        let enc_json = build_backup_json(&cfg, &mihomo_cfg, None, None, None, true, Some("secret-pass")).unwrap();
        let enc_info = inspect_backup_json(&enc_json).unwrap();
        assert_eq!(enc_info.min_reader_schema, MULTI_PROTOCOL_PROXY_MIN_READER_SCHEMA_VERSION);
        let enc_prepared = prepare_backup_import(&enc_json, Some("secret-pass"), 19080, &[], None).unwrap();
        assert!(
            enc_prepared.preview.unknown_fields.is_empty(),
            "encrypted preview reported unexpected unknown_fields: {:?}",
            enc_prepared.preview.unknown_fields
        );
        let restored = &enc_prepared.app_config.proxies[0];
        assert_eq!(restored.protocol, ProxyProtocol::MihomoNode);
        assert_eq!(restored.mihomo_type.as_deref(), Some("vless"));
        assert!(restored.mihomo_node_yaml.as_deref().unwrap().contains("11111111-1111-1111-1111-111111111111"));
        assert_eq!(restored.dialer_proxy.as_deref(), Some(" Relay Group "));
        assert_eq!(enc_info.schema_version, 6);
        assert_eq!(CURRENT_BACKUP_SCHEMA_VERSION, 6);
        assert_eq!(MULTI_PROTOCOL_PROXY_MIN_READER_SCHEMA_VERSION, 4);
        assert_eq!(CUSTOM_PROXY_GROUP_MIN_READER_SCHEMA_VERSION, 5);
        assert_eq!(CUSTOM_PROXY_GROUP_SOURCES_MIN_READER_SCHEMA_VERSION, 6);

        // Plain Socks5 without dialer_proxy keeps min_reader_schema == 1 (readable by older releases)
        let mut simple_cfg = AppConfig::default();
        simple_cfg.proxies.push(ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "PlainSocks".into(),
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.2".into(),
            port: 1080,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
            mihomo_type: None,
            mihomo_node_yaml: None,
            mihomo_node_summary: None,
            dialer_proxy: None,
        });
        let simple_json = build_backup_json(&simple_cfg, &mihomo_cfg, None, None, None, false, None).unwrap();
        let simple_info = inspect_backup_json(&simple_json).unwrap();
        assert_eq!(simple_info.schema_version, 6);
        assert!(simple_info.min_reader_schema < 4);

        // Socks5 WITH dialer_proxy bumps min_reader_schema to 4 so v1.8.0 schema-3 readers reject it
        simple_cfg.proxies[0].dialer_proxy = Some("Relay".into());
        let dp_json = build_backup_json(&simple_cfg, &mihomo_cfg, None, None, None, false, None).unwrap();
        let dp_info = inspect_backup_json(&dp_json).unwrap();
        assert_eq!(dp_info.schema_version, 6);
        assert_eq!(dp_info.min_reader_schema, 4);

        // Hysteria 1 plaintext backup export must NOT leak obfs secret via mihomo_node_summary
        let hy1_yaml = "name: Hy1\ntype: hysteria\nserver: hy1.example.com\nport: 443\nobfs: super-secret-obfs-pw\n";
        let hy1_preview = crate::mihomo_uri::parse_single_custom_proxy_input(hy1_yaml).unwrap();
        let mut hy1_cfg = AppConfig::default();
        hy1_cfg.proxies.push(ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "Hy1".into(),
            protocol: ProxyProtocol::MihomoNode,
            host: hy1_preview.host,
            port: hy1_preview.port,
            username: None,
            password: None,
            udp_enabled: hy1_preview.udp_enabled,
            probe_target: None,
            tls: hy1_preview.tls,
            tls_server_name: None,
            mihomo_type: Some(hy1_preview.mihomo_type),
            mihomo_node_yaml: Some(hy1_preview.normalized_yaml),
            mihomo_node_summary: hy1_preview.summary,
            dialer_proxy: None,
        });
        let hy1_plain = build_backup_json(&hy1_cfg, &mihomo_cfg, None, None, None, false, None).unwrap();
        assert!(!hy1_plain.contains("super-secret-obfs-pw"), "plaintext backup leaked Hysteria 1 obfs secret");
    }

    #[test]
    fn p2_backup_schema_v5_custom_proxy_groups_roundtrip() {
        use antlane_common::{CustomProxyGroupConfig, CustomProxyGroupType};
        let mihomo_cfg = MihomoConfig::default();

        // Empty custom_proxy_groups stays below schema v5
        let empty_cfg = AppConfig::default();
        let empty_json =
            build_backup_json(&empty_cfg, &mihomo_cfg, None, None, None, false, None).unwrap();
        let empty_info = inspect_backup_json(&empty_json).unwrap();
        assert_eq!(empty_info.schema_version, 6);
        assert!(empty_info.min_reader_schema < 5);

        // Non-empty custom_proxy_groups without sources keeps min_reader_schema at 5
        let mut cfg = AppConfig::default();
        let group = CustomProxyGroupConfig {
            id: Uuid::new_v4(),
            name: "中转入口".into(),
            group_type: CustomProxyGroupType::UrlTest,
            members: vec!["SubHK".into(), "SubJP".into()],
            sources: Vec::new(),
            interval_secs: Some(180),
            tolerance_ms: Some(40),
            strategy: None,
        };
        cfg.custom_proxy_groups.push(group.clone());

        // Plaintext roundtrip
        let plain_json =
            build_backup_json(&cfg, &mihomo_cfg, None, None, None, false, None).unwrap();
        let plain_info = inspect_backup_json(&plain_json).unwrap();
        assert_eq!(plain_info.schema_version, 6);
        assert_eq!(plain_info.min_reader_schema, 5);
        let plain_prepared =
            prepare_backup_import(&plain_json, None, 19080, &[], None).unwrap();
        assert!(plain_prepared.preview.unknown_fields.is_empty());
        assert_eq!(plain_prepared.app_config.custom_proxy_groups, vec![group.clone()]);

        // Encrypted roundtrip
        let enc_json =
            build_backup_json(&cfg, &mihomo_cfg, None, None, None, true, Some("strong-pass")).unwrap();
        let enc_info = inspect_backup_json(&enc_json).unwrap();
        assert_eq!(enc_info.schema_version, 6);
        assert_eq!(enc_info.min_reader_schema, 5);
        let enc_prepared =
            prepare_backup_import(&enc_json, Some("strong-pass"), 19080, &[], None).unwrap();
        assert!(enc_prepared.preview.unknown_fields.is_empty());
        assert_eq!(enc_prepared.app_config.custom_proxy_groups, vec![group]);
    }

    #[test]
    fn backup_schema_v6_custom_proxy_group_sources_roundtrip() {
        use antlane_common::{CustomProxyGroupConfig, CustomProxyGroupSource, CustomProxyGroupType};
        let mihomo_cfg = MihomoConfig::default();
        let sub_id = Uuid::new_v4();
        let mut cfg = AppConfig::default();
        let group = CustomProxyGroupConfig {
            id: Uuid::new_v4(),
            name: "香港自动".into(),
            group_type: CustomProxyGroupType::UrlTest,
            members: Vec::new(),
            sources: vec![
                CustomProxyGroupSource {
                    profile_id: None,
                    include_filter: Some("(?i)香港|HK".into()),
                    exclude_filter: Some("过期|流量".into()),
                    include_providers: true,
                },
                CustomProxyGroupSource {
                    profile_id: Some(sub_id),
                    include_filter: Some("(?i)港|HKG".into()),
                    exclude_filter: None,
                    include_providers: false,
                },
            ],
            interval_secs: Some(300),
            tolerance_ms: Some(50),
            strategy: None,
        };
        cfg.custom_proxy_groups.push(group.clone());

        let plain_json =
            build_backup_json(&cfg, &mihomo_cfg, None, None, None, false, None).unwrap();
        let plain_info = inspect_backup_json(&plain_json).unwrap();
        assert_eq!(plain_info.schema_version, 6);
        assert_eq!(plain_info.min_reader_schema, 6);
        let plain_prepared =
            prepare_backup_import(&plain_json, None, 19080, &[], None).unwrap();
        assert!(
            plain_prepared.preview.unknown_fields.is_empty(),
            "unexpected unknown fields: {:?}",
            plain_prepared.preview.unknown_fields
        );
        assert_eq!(plain_prepared.app_config.custom_proxy_groups, vec![group.clone()]);

        let enc_json =
            build_backup_json(&cfg, &mihomo_cfg, None, None, None, true, Some("strong-pass")).unwrap();
        let enc_info = inspect_backup_json(&enc_json).unwrap();
        assert_eq!(enc_info.schema_version, 6);
        assert_eq!(enc_info.min_reader_schema, 6);
        let enc_prepared =
            prepare_backup_import(&enc_json, Some("strong-pass"), 19080, &[], None).unwrap();
        assert!(enc_prepared.preview.unknown_fields.is_empty());
        assert_eq!(enc_prepared.app_config.custom_proxy_groups, vec![group]);
    }

    #[test]
    fn backup_schema_v6_load_balance_custom_proxy_group_roundtrip() {
        use antlane_common::{CustomProxyGroupConfig, CustomProxyGroupType, LoadBalanceStrategy};
        let mihomo_cfg = MihomoConfig::default();
        let mut cfg = AppConfig::default();
        let group = CustomProxyGroupConfig {
            id: Uuid::new_v4(),
            name: "均衡出口".into(),
            group_type: CustomProxyGroupType::LoadBalance,
            members: vec!["SubHK".into(), "SubJP".into()],
            sources: Vec::new(),
            interval_secs: Some(240),
            tolerance_ms: None,
            strategy: Some(LoadBalanceStrategy::StickySessions),
        };
        cfg.custom_proxy_groups.push(group.clone());

        let plain_json =
            build_backup_json(&cfg, &mihomo_cfg, None, None, None, false, None).unwrap();
        let plain_info = inspect_backup_json(&plain_json).unwrap();
        assert_eq!(plain_info.schema_version, 6);
        assert_eq!(plain_info.min_reader_schema, 6);
        let plain_prepared =
            prepare_backup_import(&plain_json, None, 19080, &[], None).unwrap();
        assert!(
            plain_prepared.preview.unknown_fields.is_empty(),
            "unexpected unknown fields: {:?}",
            plain_prepared.preview.unknown_fields
        );
        assert_eq!(
            plain_prepared.app_config.custom_proxy_groups,
            vec![group.clone()]
        );

        let enc_json =
            build_backup_json(&cfg, &mihomo_cfg, None, None, None, true, Some("strong-pass"))
                .unwrap();
        let enc_info = inspect_backup_json(&enc_json).unwrap();
        assert_eq!(enc_info.schema_version, 6);
        assert_eq!(enc_info.min_reader_schema, 6);
        let enc_prepared =
            prepare_backup_import(&enc_json, Some("strong-pass"), 19080, &[], None).unwrap();
        assert!(
            enc_prepared.preview.unknown_fields.is_empty(),
            "unexpected unknown fields: {:?}",
            enc_prepared.preview.unknown_fields
        );
        assert_eq!(enc_prepared.app_config.custom_proxy_groups, vec![group]);
    }

    #[test]
    fn backup_round_trips_target_scope_and_split_lane_block_ip_ports() {
        let mut cfg = AppConfig::default();
        let mihomo_cfg = MihomoConfig::default();
        let scope = antlane_common::FlowTargetCriteria {
            domains: vec!["API.EXAMPLE.COM.".into()],
            domain_presets: vec!["dev_packages".into()],
            ip_targets: vec!["192.168.1.*".into()],
            ports: vec!["443".into(), "8000-8080".into()],
        };
        let block_lane = antlane_common::AppSplitLaneRule {
            id: Uuid::new_v4(),
            name: "Block Telemetry".into(),
            enabled: true,
            criteria: antlane_common::SplitLaneMatchCriteria {
                child_processes: Vec::new(),
                domains: Vec::new(),
                domain_presets: Vec::new(),
                ip_targets: vec!["10.20.*".into()],
                ports: vec!["443".into()],
                combine_mode: antlane_common::SplitLaneCombineMode::Any,
            },
            target: SplitLaneTarget::Block,
        };
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "Cond Proxy".into(),
            enabled: true,
            match_mode: antlane_common::MatchMode::ProcessName,
            pattern: "curl.exe".into(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: Some(scope),
        });
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "Main Proxy".into(),
            enabled: true,
            match_mode: antlane_common::MatchMode::ProcessName,
            pattern: "app.exe".into(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: vec![block_lane],
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        });

        let json = build_backup_json(&cfg, &mihomo_cfg, None, None, None, false, None).unwrap();
        let prepared = prepare_backup_import(&json, None, 19080, &[], None).unwrap();
        assert!(
            prepared.preview.unknown_fields.is_empty(),
            "unexpected unknown fields: {:?}",
            prepared.preview.unknown_fields
        );
        let cond_scope = prepared.app_config.rules[0]
            .target_scope
            .as_ref()
            .expect("target_scope preserved");
        assert_eq!(cond_scope.domains, vec!["api.example.com"]);
        assert_eq!(cond_scope.ip_targets, vec!["192.168.1.0/24"]);
        assert_eq!(cond_scope.ports, vec!["443", "8000-8080"]);

        let lane = &prepared.app_config.rules[1].split_lanes[0];
        assert_eq!(lane.target, SplitLaneTarget::Block);
        assert_eq!(lane.criteria.ip_targets, vec!["10.20.0.0/16"]);
        assert_eq!(lane.criteria.ports, vec!["443"]);
    }
}
