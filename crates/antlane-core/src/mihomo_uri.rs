use anyhow::{anyhow, bail, Result};
use serde_yaml::{Mapping, Value};
use std::collections::{HashMap, HashSet};

const MAX_SHARE_INPUT_BYTES: usize = 512 * 1024;
const MAX_SHARE_NODES: usize = 256;
pub const MAX_REMOTE_SHARE_NODES: usize = 2048;

pub fn is_supported_share_uri_line(line: &str) -> bool {
    let trimmed = line.trim_start_matches('\u{feff}').trim();
    let Some((scheme, _)) = trimmed.split_once("://") else {
        return false;
    };
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "vless" | "vmess" | "ss" | "trojan" | "hysteria2" | "hy2" | "tuic" | "socks5" | "socks"
    )
}

fn format_input_limit(bytes: usize) -> String {
    if bytes.is_multiple_of(1024 * 1024) {
        format!("{} MB", bytes / (1024 * 1024))
    } else {
        format!("{} KB", bytes.div_ceil(1024))
    }
}

fn decode_base64_flexible(raw: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = raw
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return None;
    }

    let mut out = Vec::with_capacity((cleaned.len() * 3) / 4);
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    let mut data_len = 0usize;
    let mut seen_pad = false;
    let mut pad_count = 0usize;

    for &b in &cleaned {
        if b == b'=' {
            seen_pad = true;
            pad_count += 1;
            if pad_count > 2 {
                return None;
            }
            continue;
        }
        if seen_pad {
            return None;
        }
        let val: u8 = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        data_len += 1;
        acc = (acc << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    if data_len == 0 || data_len % 4 == 1 || bits >= 6 {
        return None;
    }
    Some(out)
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let hex_val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn sanitize_text(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

fn parse_query_map(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.trim().is_empty() {
            continue;
        }
        let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
        let key = sanitize_text(&percent_decode(k_raw)).to_ascii_lowercase();
        let val = sanitize_text(&percent_decode(v_raw));
        if !key.is_empty() {
            map.insert(key, val);
        }
    }
    map
}

fn split_host_port(raw: &str) -> Result<(String, u16)> {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (host_part, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("无效 IPv6 主机端口格式"))?;
        let port_str = tail
            .strip_prefix(':')
            .ok_or_else(|| anyhow!("缺少端口号"))?;
        let host = sanitize_text(host_part);
        let port: u16 = port_str.parse().map_err(|_| anyhow!("无效端口号"))?;
        if host.is_empty() || port == 0 {
            bail!("主机或端口无效");
        }
        return Ok((host, port));
    }
    let (host_part, port_str) = s
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("缺少端口号"))?;
    let host = sanitize_text(host_part);
    let port: u16 = port_str.parse().map_err(|_| anyhow!("无效端口号"))?;
    if host.is_empty() || port == 0 {
        bail!("主机或端口无效");
    }
    Ok((host, port))
}

type UriAuthorityTail<'a> = (
    Option<&'a str>,
    &'a str,
    HashMap<String, String>,
    Option<String>,
);

fn split_uri_authority_tail(body: &str) -> Result<UriAuthorityTail<'_>> {
    let (before_frag, frag) = match body.split_once('#') {
        Some((a, f)) => {
            let decoded = sanitize_text(&percent_decode(f));
            (a, if decoded.is_empty() { None } else { Some(decoded) })
        }
        None => (body, None),
    };
    let (auth_and_path, query_map) = match before_frag.split_once('?') {
        Some((a, q)) => (a, parse_query_map(q)),
        None => (before_frag, HashMap::new()),
    };
    if auth_and_path.contains('@') {
        for (idx, _) in auth_and_path.rmatch_indices('@') {
            let left = &auth_and_path[..idx];
            let right = &auth_and_path[idx + 1..];
            let hp = right.split('/').next().unwrap_or(right).trim();
            if split_host_port(hp).is_ok() {
                return Ok((Some(left), hp, query_map, frag));
            }
        }
        if let Some((left, right)) = auth_and_path.rsplit_once('@') {
            let hp = right.split('/').next().unwrap_or(right).trim();
            return Ok((Some(left), hp, query_map, frag));
        }
    }
    Ok((None, auth_and_path.trim(), query_map, frag))
}

fn is_truthy(val: Option<&String>) -> bool {
    matches!(
        val.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("1") | Some("true") | Some("yes")
    )
}

fn insert_alpn(map: &mut Mapping, val: Option<&String>) {
    let Some(raw) = val else {
        return;
    };
    let list: Vec<Value> = raw
        .split(',')
        .map(sanitize_text)
        .filter(|s| !s.is_empty())
        .map(Value::String)
        .collect();
    if !list.is_empty() {
        map.insert(Value::String("alpn".into()), Value::Sequence(list));
    }
}

fn apply_transport_opts(
    map: &mut Mapping,
    network: &str,
    path: Option<&str>,
    host: Option<&str>,
    service_name: Option<&str>,
) {
    let net = network.trim().to_ascii_lowercase();
    match net.as_str() {
        "ws" => {
            map.insert(Value::String("network".into()), Value::String("ws".into()));
            let mut ws = Mapping::new();
            ws.insert(
                Value::String("path".into()),
                Value::String(path.filter(|s| !s.is_empty()).unwrap_or("/").to_string()),
            );
            if let Some(h) = host.filter(|s| !s.is_empty()) {
                let mut hdrs = Mapping::new();
                hdrs.insert(Value::String("Host".into()), Value::String(h.to_string()));
                ws.insert(Value::String("headers".into()), Value::Mapping(hdrs));
            }
            map.insert(Value::String("ws-opts".into()), Value::Mapping(ws));
        }
        "grpc" => {
            map.insert(Value::String("network".into()), Value::String("grpc".into()));
            if let Some(svc) = service_name.or(path).filter(|s| !s.is_empty()) {
                let mut grpc = Mapping::new();
                grpc.insert(
                    Value::String("grpc-service-name".into()),
                    Value::String(svc.to_string()),
                );
                map.insert(Value::String("grpc-opts".into()), Value::Mapping(grpc));
            }
        }
        "h2" => {
            map.insert(Value::String("network".into()), Value::String("h2".into()));
            let mut h2 = Mapping::new();
            if let Some(p) = path.filter(|s| !s.is_empty()) {
                h2.insert(Value::String("path".into()), Value::String(p.to_string()));
            }
            if let Some(h) = host.filter(|s| !s.is_empty()) {
                h2.insert(
                    Value::String("host".into()),
                    Value::Sequence(vec![Value::String(h.to_string())]),
                );
            }
            if !h2.is_empty() {
                map.insert(Value::String("h2-opts".into()), Value::Mapping(h2));
            }
        }
        "http" => {
            map.insert(Value::String("network".into()), Value::String("http".into()));
            let mut http = Mapping::new();
            if let Some(p) = path.filter(|s| !s.is_empty()) {
                http.insert(
                    Value::String("path".into()),
                    Value::Sequence(vec![Value::String(p.to_string())]),
                );
            }
            if let Some(h) = host.filter(|s| !s.is_empty()) {
                let mut hdrs = Mapping::new();
                hdrs.insert(
                    Value::String("Host".into()),
                    Value::Sequence(vec![Value::String(h.to_string())]),
                );
                http.insert(Value::String("headers".into()), Value::Mapping(hdrs));
            }
            if !http.is_empty() {
                map.insert(Value::String("http-opts".into()), Value::Mapping(http));
            }
        }
        _ => {}
    }
}

fn parse_vless_uri(body: &str) -> Result<(String, Mapping)> {
    let (userinfo, hostport, q, frag) = split_uri_authority_tail(body)?;
    let uuid = userinfo
        .map(|u| sanitize_text(&percent_decode(u)))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("VLESS 缺少 UUID"))?;
    let (server, port) = split_host_port(hostport)?;
    let name = frag.unwrap_or_else(|| format!("{server}:{port}"));

    let mut m = Mapping::new();
    m.insert(Value::String("type".into()), Value::String("vless".into()));
    m.insert(Value::String("server".into()), Value::String(server));
    m.insert(Value::String("port".into()), Value::Number(port.into()));
    m.insert(Value::String("uuid".into()), Value::String(uuid));
    m.insert(Value::String("udp".into()), Value::Bool(true));

    let security = q
        .get("security")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if security == "tls" || security == "reality" {
        m.insert(Value::String("tls".into()), Value::Bool(true));
    }
    if security == "reality" {
        let pbk = q
            .get("pbk")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("VLESS Reality 缺少公钥 (pbk)"))?;
        let mut r_opts = Mapping::new();
        r_opts.insert(
            Value::String("public-key".into()),
            Value::String(pbk.clone()),
        );
        if let Some(sid) = q.get("sid").filter(|s| !s.is_empty()) {
            r_opts.insert(Value::String("short-id".into()), Value::String(sid.clone()));
        }
        m.insert(Value::String("reality-opts".into()), Value::Mapping(r_opts));
    }
    if let Some(sni) = q
        .get("sni")
        .or_else(|| q.get("servername"))
        .filter(|s| !s.is_empty())
    {
        m.insert(
            Value::String("servername".into()),
            Value::String(sni.clone()),
        );
    }
    if let Some(fp) = q.get("fp").filter(|s| !s.is_empty()) {
        m.insert(
            Value::String("client-fingerprint".into()),
            Value::String(fp.clone()),
        );
    }
    if let Some(flow) = q.get("flow").filter(|s| !s.is_empty()) {
        m.insert(Value::String("flow".into()), Value::String(flow.clone()));
    }
    if is_truthy(q.get("allowinsecure")) {
        m.insert(Value::String("skip-cert-verify".into()), Value::Bool(true));
    }
    insert_alpn(&mut m, q.get("alpn"));

    let net = q.get("type").map(String::as_str).unwrap_or("tcp");
    apply_transport_opts(
        &mut m,
        net,
        q.get("path").map(String::as_str),
        q.get("host").map(String::as_str),
        q.get("servicename").map(String::as_str),
    );
    Ok((name, m))
}

fn json_string_or_u64(val: Option<&serde_json::Value>) -> Option<String> {
    match val? {
        serde_json::Value::String(s) => Some(sanitize_text(s)),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn parse_vmess_uri(body: &str) -> Result<(String, Mapping)> {
    let raw_bytes = decode_base64_flexible(body.trim())
        .ok_or_else(|| anyhow!("VMess Base64 解码失败"))?;
    let json: serde_json::Value =
        serde_json::from_slice(&raw_bytes).map_err(|_| anyhow!("VMess JSON 格式无效"))?;
    let server = json_string_or_u64(json.get("add"))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("VMess 缺少服务器地址"))?;
    let port_str = json_string_or_u64(json.get("port"))
        .ok_or_else(|| anyhow!("VMess 缺少端口"))?;
    let port: u16 = port_str.parse().map_err(|_| anyhow!("VMess 无效端口"))?;
    if port == 0 {
        bail!("VMess 端口不能为 0");
    }
    let uuid = json_string_or_u64(json.get("id"))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("VMess 缺少 UUID"))?;
    let aid: u64 = json_string_or_u64(json.get("aid"))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let cipher = json_string_or_u64(json.get("scy"))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "auto".to_string());
    let name = json_string_or_u64(json.get("ps"))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));

    let mut m = Mapping::new();
    m.insert(Value::String("type".into()), Value::String("vmess".into()));
    m.insert(Value::String("server".into()), Value::String(server));
    m.insert(Value::String("port".into()), Value::Number(port.into()));
    m.insert(Value::String("uuid".into()), Value::String(uuid));
    m.insert(Value::String("alterId".into()), Value::Number(aid.into()));
    m.insert(Value::String("cipher".into()), Value::String(cipher));
    m.insert(Value::String("udp".into()), Value::Bool(true));

    let tls_val = json_string_or_u64(json.get("tls"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    if tls_val == "tls" || tls_val == "1" || tls_val == "true" {
        m.insert(Value::String("tls".into()), Value::Bool(true));
    }
    if let Some(sni) = json_string_or_u64(json.get("sni")).filter(|s| !s.is_empty()) {
        m.insert(Value::String("servername".into()), Value::String(sni));
    }
    if let Some(fp) = json_string_or_u64(json.get("fp")).filter(|s| !s.is_empty()) {
        m.insert(
            Value::String("client-fingerprint".into()),
            Value::String(fp),
        );
    }
    let alpn_val = json_string_or_u64(json.get("alpn"));
    insert_alpn(&mut m, alpn_val.as_ref());

    let net = json_string_or_u64(json.get("net")).unwrap_or_default();
    let host = json_string_or_u64(json.get("host"));
    let path = json_string_or_u64(json.get("path"));
    apply_transport_opts(
        &mut m,
        &net,
        path.as_deref(),
        host.as_deref(),
        path.as_deref(),
    );
    Ok((name, m))
}

fn parse_ss_uri(body: &str) -> Result<(String, Mapping)> {
    let (userinfo, hostport, q, frag) = split_uri_authority_tail(body)?;
    if q.get("plugin").map(|s| !s.trim().is_empty()).unwrap_or(false) {
        bail!("暂不支持带 plugin 插件参数的 Shadowsocks 分享链接，请直接导入 Clash YAML 配置");
    }
    let (cipher, password, server, port) = if let Some(raw_creds) = userinfo {
        let unescaped = percent_decode(raw_creds);
        let decoded_creds = if unescaped.contains(':') {
            unescaped
        } else {
            let b = decode_base64_flexible(raw_creds)
                .or_else(|| decode_base64_flexible(&unescaped))
                .ok_or_else(|| anyhow!("Shadowsocks 凭据解码失败"))?;
            String::from_utf8(b).map_err(|_| anyhow!("Shadowsocks 凭据非 UTF-8"))?
        };
        let (method, pass) = decoded_creds
            .split_once(':')
            .ok_or_else(|| anyhow!("Shadowsocks 缺少加密方式或密码"))?;
        let (srv, p) = split_host_port(hostport)?;
        (sanitize_text(method), sanitize_text(pass), srv, p)
    } else {
        // Legacy format: ss://base64(method:password@host:port)#name
        let b = decode_base64_flexible(hostport)
            .ok_or_else(|| anyhow!("Shadowsocks URI 解码失败"))?;
        let text = String::from_utf8(b).map_err(|_| anyhow!("Shadowsocks URI 非 UTF-8"))?;
        let (creds, hp) = text
            .rsplit_once('@')
            .ok_or_else(|| anyhow!("Shadowsocks 缺少 @ 分隔符"))?;
        let (method, pass) = creds
            .split_once(':')
            .ok_or_else(|| anyhow!("Shadowsocks 缺少加密方式或密码"))?;
        let (srv, p) = split_host_port(hp)?;
        (sanitize_text(method), sanitize_text(pass), srv, p)
    };

    if cipher.is_empty() || password.is_empty() {
        bail!("Shadowsocks 加密方式与密码不能为空");
    }

    let name = frag.unwrap_or_else(|| format!("{server}:{port}"));
    let mut m = Mapping::new();
    m.insert(Value::String("type".into()), Value::String("ss".into()));
    m.insert(Value::String("server".into()), Value::String(server));
    m.insert(Value::String("port".into()), Value::Number(port.into()));
    m.insert(Value::String("cipher".into()), Value::String(cipher));
    m.insert(Value::String("password".into()), Value::String(password));
    m.insert(Value::String("udp".into()), Value::Bool(true));
    Ok((name, m))
}

fn parse_trojan_uri(body: &str) -> Result<(String, Mapping)> {
    let (userinfo, hostport, q, frag) = split_uri_authority_tail(body)?;
    let password = userinfo
        .map(|u| sanitize_text(&percent_decode(u)))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("Trojan 缺少密码"))?;
    let (server, port) = split_host_port(hostport)?;
    let name = frag.unwrap_or_else(|| format!("{server}:{port}"));

    let mut m = Mapping::new();
    m.insert(Value::String("type".into()), Value::String("trojan".into()));
    m.insert(Value::String("server".into()), Value::String(server));
    m.insert(Value::String("port".into()), Value::Number(port.into()));
    m.insert(Value::String("password".into()), Value::String(password));
    m.insert(Value::String("udp".into()), Value::Bool(true));

    if let Some(sni) = q.get("sni").filter(|s| !s.is_empty()) {
        m.insert(Value::String("sni".into()), Value::String(sni.clone()));
    }
    if let Some(fp) = q.get("fp").filter(|s| !s.is_empty()) {
        m.insert(
            Value::String("client-fingerprint".into()),
            Value::String(fp.clone()),
        );
    }
    if is_truthy(q.get("allowinsecure")) {
        m.insert(Value::String("skip-cert-verify".into()), Value::Bool(true));
    }
    insert_alpn(&mut m, q.get("alpn"));

    let net = q.get("type").map(String::as_str).unwrap_or("tcp");
    apply_transport_opts(
        &mut m,
        net,
        q.get("path").map(String::as_str),
        q.get("host").map(String::as_str),
        q.get("servicename").map(String::as_str),
    );
    Ok((name, m))
}

fn parse_hysteria2_uri(body: &str) -> Result<(String, Mapping)> {
    let (userinfo, hostport, q, frag) = split_uri_authority_tail(body)?;
    let password = userinfo
        .map(|u| sanitize_text(&percent_decode(u)))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("Hysteria2 缺少认证密码"))?;
    let (server, port) = split_host_port(hostport)?;
    let name = frag.unwrap_or_else(|| format!("{server}:{port}"));

    let mut m = Mapping::new();
    m.insert(
        Value::String("type".into()),
        Value::String("hysteria2".into()),
    );
    m.insert(Value::String("server".into()), Value::String(server));
    m.insert(Value::String("port".into()), Value::Number(port.into()));
    m.insert(Value::String("password".into()), Value::String(password));
    m.insert(Value::String("udp".into()), Value::Bool(true));

    if let Some(sni) = q.get("sni").filter(|s| !s.is_empty()) {
        m.insert(Value::String("sni".into()), Value::String(sni.clone()));
    }
    if let Some(obfs) = q
        .get("obfs")
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
    {
        m.insert(Value::String("obfs".into()), Value::String(obfs.clone()));
        if let Some(obfs_pass) = q.get("obfs-password").filter(|s| !s.is_empty()) {
            m.insert(
                Value::String("obfs-password".into()),
                Value::String(obfs_pass.clone()),
            );
        }
    }
    if let Some(mport) = q.get("mport").filter(|s| !s.is_empty()) {
        m.insert(Value::String("ports".into()), Value::String(mport.clone()));
    }
    if is_truthy(q.get("insecure").or_else(|| q.get("allowinsecure"))) {
        m.insert(Value::String("skip-cert-verify".into()), Value::Bool(true));
    }
    insert_alpn(&mut m, q.get("alpn"));
    Ok((name, m))
}

fn parse_tuic_uri(body: &str) -> Result<(String, Mapping)> {
    let (userinfo, hostport, q, frag) = split_uri_authority_tail(body)?;
    let raw_creds = userinfo
        .map(percent_decode)
        .ok_or_else(|| anyhow!("TUIC 缺少 UUID 与密码"))?;
    let (uuid_raw, pass_raw) = raw_creds
        .split_once(':')
        .ok_or_else(|| anyhow!("TUIC 凭据格式应为 uuid:password"))?;
    let uuid = sanitize_text(uuid_raw);
    let password = sanitize_text(pass_raw);
    if uuid.is_empty() || password.is_empty() {
        bail!("TUIC UUID 与密码不能为空");
    }
    let (server, port) = split_host_port(hostport)?;
    let name = frag.unwrap_or_else(|| format!("{server}:{port}"));

    let mut m = Mapping::new();
    m.insert(Value::String("type".into()), Value::String("tuic".into()));
    m.insert(Value::String("server".into()), Value::String(server));
    m.insert(Value::String("port".into()), Value::Number(port.into()));
    m.insert(Value::String("uuid".into()), Value::String(uuid));
    m.insert(Value::String("password".into()), Value::String(password));
    m.insert(Value::String("udp".into()), Value::Bool(true));

    if let Some(sni) = q.get("sni").filter(|s| !s.is_empty()) {
        m.insert(Value::String("sni".into()), Value::String(sni.clone()));
    }
    if let Some(cc) = q.get("congestion_control").filter(|s| !s.is_empty()) {
        m.insert(
            Value::String("congestion-controller".into()),
            Value::String(cc.clone()),
        );
    }
    if let Some(mode) = q.get("udp_relay_mode").filter(|s| !s.is_empty()) {
        m.insert(
            Value::String("udp-relay-mode".into()),
            Value::String(mode.clone()),
        );
    }
    if is_truthy(
        q.get("allow_insecure")
            .or_else(|| q.get("allowinsecure"))
            .or_else(|| q.get("insecure")),
    ) {
        m.insert(Value::String("skip-cert-verify".into()), Value::Bool(true));
    }
    insert_alpn(&mut m, q.get("alpn"));
    Ok((name, m))
}

fn parse_socks_uri(body: &str) -> Result<(String, Mapping)> {
    let (userinfo, hostport, _q, frag) = split_uri_authority_tail(body)?;
    let hp = if userinfo.is_none() {
        hostport.split('/').next().unwrap_or(hostport).trim()
    } else {
        hostport
    };
    let (server, port) = split_host_port(hp)?;
    let name = frag.unwrap_or_else(|| format!("{server}:{port}"));

    let mut m = Mapping::new();
    m.insert(Value::String("type".into()), Value::String("socks5".into()));
    m.insert(Value::String("server".into()), Value::String(server));
    m.insert(Value::String("port".into()), Value::Number(port.into()));
    m.insert(Value::String("udp".into()), Value::Bool(true));

    if let Some(raw_creds) = userinfo {
        let unescaped = percent_decode(raw_creds);
        let decoded = if unescaped.contains(':') {
            unescaped
        } else if let Some(b) =
            decode_base64_flexible(raw_creds).or_else(|| decode_base64_flexible(&unescaped))
        {
            match String::from_utf8(b) {
                Ok(s) if s.contains(':') => s,
                _ => unescaped,
            }
        } else {
            unescaped
        };
        if let Some((u, p)) = decoded.split_once(':') {
            let user = sanitize_text(u);
            let pass = sanitize_text(p);
            if !user.is_empty() {
                m.insert(Value::String("username".into()), Value::String(user));
                m.insert(Value::String("password".into()), Value::String(pass));
            }
        }
    }
    Ok((name, m))
}

fn parse_single_share_uri(line: &str) -> Result<(String, Mapping)> {
    let trimmed = line.trim();
    let (scheme, body) = trimmed
        .split_once("://")
        .ok_or_else(|| anyhow!("缺少协议前缀"))?;
    match scheme.to_ascii_lowercase().as_str() {
        "vless" => parse_vless_uri(body),
        "vmess" => parse_vmess_uri(body),
        "ss" => parse_ss_uri(body),
        "trojan" => parse_trojan_uri(body),
        "hysteria2" | "hy2" => parse_hysteria2_uri(body),
        "tuic" => parse_tuic_uri(body),
        "socks5" | "socks" => parse_socks_uri(body),
        other => {
            if other.len() <= 16
                && other
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'+')
            {
                bail!("不支持的节点协议: {other}")
            } else {
                bail!("不支持的节点协议")
            }
        }
    }
}

/// Parses one or more newline-separated proxy share URIs (or a Base64 bundle of URIs)
/// into a standalone Clash/mihomo profile YAML string and returns `(yaml, node_count)`.
pub fn parse_share_links_to_yaml(raw_input: &str) -> Result<(String, usize)> {
    parse_share_links_to_yaml_with_limits(raw_input, MAX_SHARE_INPUT_BYTES, MAX_SHARE_NODES, false)
}

/// Parses a remote subscription payload containing newline-separated proxy share URIs
/// (or a Base64 bundle of URIs) using the remote subscription size limit and a higher node cap.
pub fn parse_remote_share_links_to_yaml(raw_input: &str) -> Result<(String, usize)> {
    parse_share_links_to_yaml_with_limits(
        raw_input,
        crate::mihomo_profiles::MAX_SUBSCRIPTION_YAML_BYTES,
        MAX_REMOTE_SHARE_NODES,
        true,
    )
}

fn is_uri_shaped_line(line: &str) -> bool {
    let trimmed = line.trim_start_matches('\u{feff}').trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return false;
    };
    !scheme.is_empty()
        && scheme.len() <= 24
        && !rest.trim().is_empty()
        && scheme.as_bytes()[0].is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn is_html_or_xml_line(line: &str) -> bool {
    line.starts_with("<!")
        || line.starts_with("<?")
        || (line.starts_with("</") && line.contains('>'))
        || (line.starts_with('<')
            && line.as_bytes().get(1).is_some_and(|b| b.is_ascii_alphabetic())
            && line.contains('>'))
}

fn has_unbalanced_brackets(line: &str) -> bool {
    let mut square = 0i32;
    let mut curly = 0i32;
    for b in line.bytes() {
        match b {
            b'[' => square += 1,
            b']' => {
                square -= 1;
                if square < 0 {
                    return true;
                }
            }
            b'{' => curly += 1,
            b'}' => {
                curly -= 1;
                if curly < 0 {
                    return true;
                }
            }
            _ => {}
        }
    }
    square != 0 || curly != 0
}

fn is_clash_yaml_structure_line(line: &str) -> bool {
    if line == "---" || line == "..." {
        return true;
    }
    if line.strip_prefix("- ").is_some_and(|rest| rest.contains(':')) {
        return true;
    }
    if line.split_once(':').is_some_and(|(key, rest)| {
        crate::mihomo_profiles::is_clash_profile_key(key)
            && (rest.is_empty() || rest.starts_with([' ', '\t']))
    }) {
        return true;
    }
    has_unbalanced_brackets(line)
}

const MAX_REMOTE_METADATA_LINES: usize = 8;

fn is_valid_metadata_key(raw_key: &str) -> bool {
    let key = raw_key.trim();
    if key.is_empty()
        || key.len() > 32
        || !key.as_bytes()[0].is_ascii_alphabetic()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return false;
    }
    if crate::mihomo_profiles::is_clash_profile_key(key) {
        return false;
    }
    !matches!(
        key.to_ascii_lowercase().as_str(),
        "error"
            | "error_code"
            | "error-code"
            | "errcode"
            | "err"
            | "errno"
            | "exception"
            | "detail"
            | "reason"
            | "traceback"
            | "stack"
            | "warning"
            | "fail"
            | "failed"
            | "failure"
    )
}

fn is_valid_metadata_pair(raw_key: &str, raw_val: &str) -> bool {
    if !is_valid_metadata_key(raw_key) || raw_val.trim().is_empty() {
        return false;
    }
    match raw_key.trim().to_ascii_lowercase().as_str() {
        "status" | "state" => !crate::mihomo_profiles::is_error_status_text(raw_val),
        "code" | "status_code" | "status-code" | "http_code" | "http-code" | "ret" | "retcode" => {
            !crate::mihomo_profiles::is_error_code_text(raw_val)
        }
        "success" | "ok" => !crate::mihomo_profiles::is_falsy_bool_text(raw_val),
        "message" | "msg" => !crate::mihomo_profiles::is_error_message_text(raw_val),
        _ => true,
    }
}

fn is_subscription_metadata_line(line: &str) -> bool {
    if (line.contains('<') && line.contains('>')) || has_unbalanced_brackets(line) {
        return false;
    }
    if line
        .split_once('=')
        .is_some_and(|(key, val)| is_valid_metadata_pair(key, val))
    {
        return true;
    }
    line.split_once(':').is_some_and(|(key, val)| {
        let trimmed_val = val.trim();
        is_valid_metadata_pair(key, trimmed_val) && !trimmed_val.ends_with(':')
    })
}

fn validate_remote_share_uri_document(expanded: &str) -> Result<()> {
    let mut supported_uri_lines = 0usize;
    let mut metadata_lines = 0usize;

    for raw_line in expanded.lines() {
        let line = raw_line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if is_uri_shaped_line(line) {
            if is_supported_share_uri_line(line) {
                supported_uri_lines += 1;
            }
            continue;
        }
        if line.starts_with('{') || line.starts_with('[') {
            bail!("订阅内容疑似 JSON 响应，不是有效的节点列表");
        }
        if is_html_or_xml_line(line) {
            bail!("订阅内容包含 HTML/XML 标记，不是有效的节点列表");
        }
        if is_clash_yaml_structure_line(line) {
            bail!("订阅内容疑似损坏的 Clash/mihomo YAML，已拒绝按分享链接降级解析");
        }
        if is_subscription_metadata_line(line) {
            metadata_lines += 1;
        } else {
            bail!("订阅内容包含无法识别的非节点文本行，已拒绝按节点列表解析");
        }
    }

    if supported_uri_lines == 0 {
        bail!("未识别到有效代理分享链接（支持 vless://, vmess://, ss://, trojan://, hysteria2://, tuic://, socks5://）");
    }
    if metadata_lines > MAX_REMOTE_METADATA_LINES {
        bail!("订阅内容包含过多非节点文本行，已拒绝按节点列表解析");
    }
    Ok(())
}

fn parse_share_links_to_yaml_with_limits(
    raw_input: &str,
    max_input_bytes: usize,
    max_nodes: usize,
    strict_remote_document: bool,
) -> Result<(String, usize)> {
    if raw_input.len() > max_input_bytes {
        bail!(
            "分享链接内容超出大小限制（最大 {}）",
            format_input_limit(max_input_bytes)
        );
    }
    let trimmed = raw_input.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        bail!("分享链接内容不能为空");
    }

    let expanded = if trimmed
        .lines()
        .any(|l| l.trim_start_matches('\u{feff}').trim().contains("://"))
    {
        trimmed.to_string()
    } else if let Some(decoded_bytes) = decode_base64_flexible(trimmed) {
        let decoded_raw = String::from_utf8(decoded_bytes)
            .map_err(|_| anyhow!("Base64 内容解码后不是有效 UTF-8 文本"))?;
        let decoded = decoded_raw.trim_start_matches('\u{feff}').to_string();
        if !decoded
            .lines()
            .any(|l| l.trim_start_matches('\u{feff}').trim().contains("://"))
        {
            bail!("未识别到有效代理分享链接（支持 vless://, vmess://, ss://, trojan://, hysteria2://, tuic://, socks5://）");
        }
        decoded
    } else {
        bail!("未识别到有效代理分享链接（支持 vless://, vmess://, ss://, trojan://, hysteria2://, tuic://, socks5://）");
    };

    if strict_remote_document {
        validate_remote_share_uri_document(&expanded)?;
    }

    let mut proxies_seq: Vec<Value> = Vec::new();
    let mut node_names: Vec<Value> = Vec::new();
    let mut used_names_lower: HashSet<String> = [
        "proxy",
        "auto",
        "direct",
        "reject",
        "reject-drop",
        "pass",
        "compatible",
        "global",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let mut next_suffix_by_base_lower: HashMap<String, usize> = HashMap::new();
    let mut first_err: Option<String> = None;

    for raw_line in expanded.lines() {
        let line = raw_line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_single_share_uri(line) {
            Ok((base_name, mut proxy_map)) => {
                if proxies_seq.len() >= max_nodes {
                    bail!("单次最多导入 {max_nodes} 个节点");
                }
                let base_clean = if base_name.is_empty() {
                    format!("Node-{}", proxies_seq.len() + 1)
                } else {
                    base_name
                };
                let base_lower = base_clean.to_ascii_lowercase();
                let (unique, unique_lower) = if !used_names_lower.contains(&base_lower) {
                    (base_clean, base_lower)
                } else {
                    let next_suffix = next_suffix_by_base_lower.entry(base_lower).or_insert(2);
                    loop {
                        let candidate = format!("{base_clean} ({})", *next_suffix);
                        let candidate_lower = candidate.to_ascii_lowercase();
                        *next_suffix += 1;
                        if !used_names_lower.contains(&candidate_lower) {
                            break (candidate, candidate_lower);
                        }
                    }
                };
                used_names_lower.insert(unique_lower);
                proxy_map.insert(Value::String("name".into()), Value::String(unique.clone()));
                node_names.push(Value::String(unique));
                proxies_seq.push(Value::Mapping(proxy_map));
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e.to_string());
                }
            }
        }
    }

    if proxies_seq.is_empty() {
        bail!(
            "未能解析出任何有效节点{}",
            first_err
                .map(|e| format!(": {e}"))
                .unwrap_or_default()
        );
    }

    let mut auto_group = Mapping::new();
    auto_group.insert(Value::String("name".into()), Value::String("Auto".into()));
    auto_group.insert(
        Value::String("type".into()),
        Value::String("url-test".into()),
    );
    auto_group.insert(
        Value::String("proxies".into()),
        Value::Sequence(node_names.clone()),
    );
    auto_group.insert(
        Value::String("url".into()),
        Value::String("https://www.gstatic.com/generate_204".into()),
    );
    auto_group.insert(
        Value::String("interval".into()),
        Value::Number(300u64.into()),
    );

    let mut select_proxies = vec![
        Value::String("Auto".into()),
        Value::String("DIRECT".into()),
    ];
    select_proxies.extend(node_names);
    let mut select_group = Mapping::new();
    select_group.insert(Value::String("name".into()), Value::String("Proxy".into()));
    select_group.insert(
        Value::String("type".into()),
        Value::String("select".into()),
    );
    select_group.insert(
        Value::String("proxies".into()),
        Value::Sequence(select_proxies),
    );

    let count = proxies_seq.len();
    let mut root = Mapping::new();
    root.insert(Value::String("proxies".into()), Value::Sequence(proxies_seq));
    root.insert(
        Value::String("proxy-groups".into()),
        Value::Sequence(vec![
            Value::Mapping(select_group),
            Value::Mapping(auto_group),
        ]),
    );
    root.insert(
        Value::String("rules".into()),
        Value::Sequence(vec![
            Value::String("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".into()),
            Value::String("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".into()),
            Value::String("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".into()),
            Value::String("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".into()),
            Value::String("MATCH,Proxy".into()),
        ]),
    );

    let yaml = serde_yaml::to_string(&Value::Mapping(root))
        .map_err(|e| anyhow!("序列化节点 YAML 失败: {e}"))?;
    Ok((yaml, count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn parses_all_seven_share_schemes_and_dedups_names() {
        let vless = "vless://11111111-1111-1111-1111-111111111111@vless.example.com:443?security=reality&sni=cdn.example.com&fp=chrome&pbk=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789&sid=a1b2&flow=xtls-rprx-vision&type=tcp#EdgeNode";
        let vmess_json = r#"{"v":"2","ps":"EdgeNode","add":"vmess.example.com","port":"443","id":"22222222-2222-2222-2222-222222222222","aid":"0","scy":"auto","net":"ws","type":"none","host":"ws.example.com","path":"/ws","tls":"tls","sni":"ws.example.com"}"#;
        let vmess_b64 = encode_test_b64(vmess_json.as_bytes());
        let ss_b64 = encode_test_b64(b"aes-128-gcm:secret-pass");
        let ss = format!("ss://{ss_b64}@ss.example.com:8388#SSNode");
        let trojan = "trojan://my-trojan-pass@trojan.example.com:443?sni=trojan.example.com&type=grpc&serviceName=grpcSvc#TrojanNode";
        let hy2 = "hy2://hy2-pass@hy2.example.com:443?sni=hy2.example.com&obfs=salamander&obfs-password=obfspass&insecure=1#Hy2Node";
        let tuic = "tuic://33333333-3333-3333-3333-333333333333:tuic-pass@tuic.example.com:443?sni=tuic.example.com&congestion_control=bbr&alpn=h3#TuicNode";
        let socks = "socks5://user1:pass1@[::1]:1080#LocalSocks";

        let combined = format!("{vless}\nvmess://{vmess_b64}\n{ss}\n{trojan}\n{hy2}\n{tuic}\n{socks}");
        let (yaml, count) = parse_share_links_to_yaml(&combined).unwrap();
        assert_eq!(count, 7);

        let parsed: Value = serde_yaml::from_str(&yaml).unwrap();
        let proxies = parsed.get("proxies").unwrap().as_sequence().unwrap();
        assert_eq!(proxies.len(), 7);
        assert_eq!(
            proxies[0].get("name").and_then(|v| v.as_str()),
            Some("EdgeNode")
        );
        assert_eq!(
            proxies[1].get("name").and_then(|v| v.as_str()),
            Some("EdgeNode (2)")
        );
        assert_eq!(
            proxies[2].get("type").and_then(|v| v.as_str()),
            Some("ss")
        );
        assert_eq!(
            proxies[4].get("type").and_then(|v| v.as_str()),
            Some("hysteria2")
        );
        assert_eq!(
            proxies[6].get("server").and_then(|v| v.as_str()),
            Some("::1")
        );

        // Also test full Base64 bundle decoding
        let bundle = encode_test_b64(format!("{ss}\n{trojan}").as_bytes());
        let (_, bundle_count) = parse_share_links_to_yaml(&bundle).unwrap();
        assert_eq!(bundle_count, 2);
    }

    #[test]
    fn rejects_empty_and_invalid_share_links() {
        assert!(parse_share_links_to_yaml("").is_err());
        assert!(parse_share_links_to_yaml("not-a-valid-link").is_err());
        assert!(parse_share_links_to_yaml("vless://missing-at:443").is_err());
        assert!(parse_share_links_to_yaml("ss://invalid!!!@host:443").is_err());

        // Must never echo credentials from malformed URIs
        let err = parse_share_links_to_yaml("trojan://TOP_SECRET_PASSWORD_12345")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("TOP_SECRET_PASSWORD_12345"), "error leaked secret: {err}");

        // VLESS Reality without pbk must fail
        assert!(parse_share_links_to_yaml(
            "vless://11111111-1111-1111-1111-111111111111@1.0.0.1:443?security=reality#NoPbk"
        )
        .is_err());

        // Shadowsocks with plugin= query param must fail explicitly instead of silently dropping it
        let ss_plugin = format!(
            "ss://{}@ss.example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp#SSPlugin",
            encode_test_b64(b"aes-256-gcm:pass")
        );
        let plugin_err = parse_share_links_to_yaml(&ss_plugin)
            .unwrap_err()
            .to_string();
        assert!(
            plugin_err.contains("plugin"),
            "expected explicit plugin error, got: {plugin_err}"
        );
    }

    #[test]
    fn parses_base64_with_slash_percent_ss_and_dedups_reserved_names() {
        let sip002_creds = "aes-256-gcm:pass???";
        let sip002_b64 = encode_test_b64(sip002_creds.as_bytes());
        assert!(sip002_b64.contains('/'), "test vector must contain '/' in base64");

        let legacy_full = "aes-256-gcm:pass???@8.8.8.8:8388";
        let legacy_b64 = encode_test_b64(legacy_full.as_bytes());
        assert!(legacy_b64.contains('/'), "legacy test vector must contain '/' in base64");

        let input = format!(
            "ss://{sip002_b64}@ss1.example.com:8388#Proxy\n\
             ss://{legacy_b64}#DIRECT\n\
             ss://aes-256-gcm%3AmyPass@ss2.example.com:8388#auto\n\
             hy2://hy2pass@hy.example.com:443?obfs=none&obfs-password=ignored#HyNone"
        );
        let (yaml, count) = parse_share_links_to_yaml(&input).unwrap();
        assert_eq!(count, 4);

        let parsed: Value = serde_yaml::from_str(&yaml).unwrap();
        let proxies = parsed.get("proxies").unwrap().as_sequence().unwrap();
        assert_eq!(proxies[0].get("name").and_then(|v| v.as_str()), Some("Proxy (2)"));
        assert_eq!(proxies[0].get("password").and_then(|v| v.as_str()), Some("pass???"));
        assert_eq!(proxies[1].get("name").and_then(|v| v.as_str()), Some("DIRECT (2)"));
        assert_eq!(proxies[1].get("server").and_then(|v| v.as_str()), Some("8.8.8.8"));
        assert_eq!(proxies[1].get("password").and_then(|v| v.as_str()), Some("pass???"));
        assert_eq!(proxies[2].get("name").and_then(|v| v.as_str()), Some("auto (2)"));
        assert_eq!(proxies[2].get("password").and_then(|v| v.as_str()), Some("myPass"));
        assert!(proxies[3].get("obfs").is_none());
        assert!(proxies[3].get("obfs-password").is_none());
    }

    #[tokio::test]
    async fn verify_uri_generated_yaml_passes_mihomo_test() {
        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("runtime")
            .join("mihomo")
            .join("x64")
            .join("mihomo.exe");
        if !bin.is_file() {
            println!("SKIP: bundled mihomo.exe not present");
            return;
        }
        let vmess_json = r#"{"v":"2","ps":"VMessTest","add":"1.1.1.1","port":"443","id":"22222222-2222-2222-2222-222222222222","aid":"0","scy":"auto","net":"ws","host":"cdn.test","path":"/ws","tls":"tls"}"#;
        let ss_b64 = encode_test_b64(b"aes-256-gcm:secret-pass");
        let input = format!(
            "vless://11111111-1111-1111-1111-111111111111@1.0.0.1:443?security=tls&sni=example.com#VLESS\n\
             vmess://{}\n\
             ss://{}@8.8.8.8:8388#SS\n\
             trojan://tpass@9.9.9.9:443?sni=example.com#Trojan\n\
             hysteria2://hpass@1.1.1.1:8443?sni=example.com#Hy2\n\
             tuic://33333333-3333-3333-3333-333333333333:tpass@1.1.1.1:9443?sni=example.com&congestion_control=bbr#TUIC\n\
             socks5://u:p@127.0.0.1:1080#Socks",
            encode_test_b64(vmess_json.as_bytes()),
            ss_b64
        );
        let (profile_yaml, count) = parse_share_links_to_yaml(&input).unwrap();
        assert_eq!(count, 7);

        let dir = std::env::temp_dir().join(format!("antlane-uri-mihomo-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = antlane_common::MihomoConfig::default();
        cfg.dns.scope = antlane_common::DnsProxyScope::Off;
        let built = crate::mihomo::build_runtime_yaml_with_bindings(
            Some(&profile_yaml),
            &cfg,
            true,
            19180,
            "pass",
            19190,
            "secret",
            &[],
        )
        .unwrap();
        let candidate = dir.join("uri.runtime.yaml");
        std::fs::write(&candidate, &built.yaml).unwrap();
        let output = tokio::process::Command::new(&bin)
            .arg("-t")
            .arg("-d")
            .arg(&dir)
            .arg("-f")
            .arg(&candidate)
            .output()
            .await
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            output.status.success(),
            "mihomo -t rejected generated URI YAML: stdout={stdout} stderr={stderr}"
        );
        println!("URI_GENERATED_YAML_MIHOMO_TEST_PASSED nodes={count}");
    }

    #[test]
    fn recognizes_supported_share_uri_lines_and_handles_bom_and_remote_limits() {
        for line in [
            "vless://11111111-1111-1111-1111-111111111111@1.0.0.1:443#N1",
            "VLESS://11111111-1111-1111-1111-111111111111@1.0.0.1:443#N2",
            "\u{feff}vmess://e30=",
            "ss://YWVzLTI1Ni1nY206cGFzcw==@1.0.0.1:8388#SS",
            "trojan://pass@1.0.0.1:443#T",
            "hysteria2://pass@1.0.0.1:443#H1",
            "hy2://pass@1.0.0.1:443#H2",
            "tuic://11111111-1111-1111-1111-111111111111:pass@1.0.0.1:443#TU",
            "socks5://1.0.0.1:1080#S5",
            "SOCKS://1.0.0.1:1080#S",
        ] {
            assert!(is_supported_share_uri_line(line), "should match: {line}");
        }
        for line in [
            "http://example.com/sub",
            "https://example.com/sub",
            "proxies:",
            "mixed-port: 7890",
            "not-a-uri",
            "",
        ] {
            assert!(!is_supported_share_uri_line(line), "should reject: {line}");
        }

        // UTF-8 BOM on raw plaintext and inside Base64 payload
        let raw_with_bom = "\u{feff}socks5://127.0.0.1:1080#BomRaw\n\u{feff}trojan://pass@1.1.1.1:443#BomLine";
        let (_, raw_count) = parse_share_links_to_yaml(raw_with_bom).unwrap();
        assert_eq!(raw_count, 2);

        let b64_with_inner_bom = format!(
            "\u{feff}{}",
            encode_test_b64("\u{feff}socks5://127.0.0.1:1080#InnerBom\ntrojan://pass@1.1.1.1:443#Inner2".as_bytes())
        );
        let (_, b64_count) = parse_share_links_to_yaml(&b64_with_inner_bom).unwrap();
        assert_eq!(b64_count, 2);

        // Remote limit allows > 256 nodes while manual import still caps at 256
        let many_nodes: String = (0..300)
            .map(|i| format!("socks5://127.0.0.1:{}#Node-{i}", 10000 + i))
            .collect::<Vec<_>>()
            .join("\n");
        let manual_err = parse_share_links_to_yaml(&many_nodes)
            .unwrap_err()
            .to_string();
        assert!(manual_err.contains("256"), "expected 256 limit error, got: {manual_err}");

        let (remote_yaml, remote_count) = parse_remote_share_links_to_yaml(&many_nodes).unwrap();
        assert_eq!(remote_count, 300);
        let parsed: Value = serde_yaml::from_str(&remote_yaml).unwrap();
        assert_eq!(parsed.get("proxies").unwrap().as_sequence().unwrap().len(), 300);
    }

    #[test]
    fn deduplicates_2048_same_name_nodes_and_handles_explicit_collisions_and_angle_brackets() {
        // 2048 duplicate-name nodes (P3 regression)
        let dup_nodes: String = (0..MAX_REMOTE_SHARE_NODES)
            .map(|i| format!("socks5://127.0.0.1:{}#Dup", 10000 + i))
            .collect::<Vec<_>>()
            .join("\n");
        let (dup_yaml, dup_count) = parse_remote_share_links_to_yaml(&dup_nodes).unwrap();
        assert_eq!(dup_count, MAX_REMOTE_SHARE_NODES);
        let parsed_dup: Value = serde_yaml::from_str(&dup_yaml).unwrap();
        let dup_proxies = parsed_dup.get("proxies").unwrap().as_sequence().unwrap();
        assert_eq!(dup_proxies.len(), MAX_REMOTE_SHARE_NODES);
        assert_eq!(dup_proxies[0].get("name").and_then(|v| v.as_str()), Some("Dup"));
        for (i, proxy) in dup_proxies.iter().enumerate().skip(1) {
            let expected = format!("Dup ({})", i + 1);
            assert_eq!(
                proxy.get("name").and_then(|v| v.as_str()),
                Some(expected.as_str())
            );
        }

        // Explicit pre-existing suffix collision & case-insensitive dedup
        let collision_nodes = "socks5://127.0.0.1:1080#Dup\n\
                               socks5://127.0.0.1:1081#Dup (2)\n\
                               socks5://127.0.0.1:1082#Dup\n\
                               socks5://127.0.0.1:1083#dup";
        let (col_yaml, col_count) = parse_remote_share_links_to_yaml(collision_nodes).unwrap();
        assert_eq!(col_count, 4);
        let parsed_col: Value = serde_yaml::from_str(&col_yaml).unwrap();
        let col_names: Vec<&str> = parsed_col
            .get("proxies")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .map(|p| p.get("name").and_then(|v| v.as_str()).unwrap())
            .collect();
        assert_eq!(col_names, vec!["Dup", "Dup (2)", "Dup (3)", "dup (4)"]);

        // Angle brackets in #fragment must NOT be falsely rejected as HTML
        let angle_uri = "vless://11111111-1111-1111-1111-111111111111@1.0.0.1:443?security=tls&sni=example.com#<HK> Node";
        let (angle_yaml, angle_count) = parse_remote_share_links_to_yaml(angle_uri).unwrap();
        assert_eq!(angle_count, 1);
        let parsed_angle: Value = serde_yaml::from_str(&angle_yaml).unwrap();
        assert_eq!(
            parsed_angle.get("proxies").unwrap().as_sequence().unwrap()[0]
                .get("name")
                .and_then(|v| v.as_str()),
            Some("<HK> Node")
        );
    }

    fn encode_test_b64(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }
}
