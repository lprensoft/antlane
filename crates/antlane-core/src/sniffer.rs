const MAX_TLS_RECORD_PAYLOAD_LEN: usize = 16384;
const MAX_TLS_HANDSHAKE_RECORDS: usize = 16;
pub const MAX_TLS_CLIENT_HELLO_SNIFF_LEN: usize = 5 + MAX_TLS_RECORD_PAYLOAD_LEN;
pub const MAX_HTTP_HEADER_SNIFF_LEN: usize = 4096;

const HTTP_REQUEST_METHODS: &[&[u8]] = &[
    b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffedHost {
    pub domain: String,
    /// True when the packet is a TLS ClientHello carrying extension 0xfe0d
    /// (`encrypted_client_hello`) with outer type byte 0x00.
    /// IMPORTANT: Chrome GREASE ECH also sends outer 0xfe0d alongside the real site SNI,
    /// so callers MUST NOT discard `domain` solely because this flag is true.
    pub has_tls_ech_outer: bool,
}

/// Zero-MITM first-packet sniffer for TLS ClientHello SNI and HTTP Host header.
pub fn sniff_domain(buf: &[u8]) -> Option<String> {
    sniff_domain_info(buf).map(|h| h.domain)
}

/// Zero-MITM first-packet sniffer returning both the sniffed domain and TLS ECH metadata.
pub fn sniff_domain_info(buf: &[u8]) -> Option<SniffedHost> {
    extract_tls_sni_info(buf).or_else(|| {
        extract_http_host(buf).map(|domain| SniffedHost {
            domain,
            has_tls_ech_outer: false,
        })
    })
}

/// Returns true for widely known TLS ECH outer `public_name` placeholders.
pub fn is_known_ech_public_name(domain: &str) -> bool {
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    normalized == "cloudflare-ech.com"
        || normalized.ends_with(".cloudflare-ech.com")
        || normalized == "public.tls-ech.dev"
        || normalized == "ech.cloudflare.com"
}

fn is_valid_tls_record_minor_version(minor: u8) -> bool {
    minor <= 0x04
}

pub fn tls_client_hello_expected_len(buf: &[u8]) -> Option<usize> {
    if buf.is_empty() || buf[0] != 0x16 {
        return None;
    }
    if buf.len() >= 2 && buf[1] != 0x03 {
        return None;
    }
    if buf.len() >= 3 && !is_valid_tls_record_minor_version(buf[2]) {
        return None;
    }
    if buf.len() < 5 {
        return Some(5);
    }
    let first_record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if first_record_len == 0 || first_record_len > MAX_TLS_RECORD_PAYLOAD_LEN {
        return None;
    }
    if buf.len() >= 6 && buf[5] != 0x01 {
        return None;
    }
    if first_record_len >= 4 {
        if buf.len() < 9 {
            return Some((5 + first_record_len).max(9).min(MAX_TLS_CLIENT_HELLO_SNIFF_LEN));
        }
        let hs_len = ((buf[6] as usize) << 16)
            | ((buf[7] as usize) << 8)
            | (buf[8] as usize);
        let needed_hs = 4usize.saturating_add(hs_len);
        if first_record_len >= needed_hs {
            return Some((5 + first_record_len).min(MAX_TLS_CLIENT_HELLO_SNIFF_LEN));
        }
    }

    let mut offset = 0usize;
    let mut acc_hs = 0usize;
    let mut hs_hdr = [0u8; 4];
    let mut hs_hdr_len = 0usize;
    let mut needed_hs: Option<usize> = None;
    let mut records_seen = 0usize;

    while offset < MAX_TLS_CLIENT_HELLO_SNIFF_LEN {
        if records_seen >= MAX_TLS_HANDSHAKE_RECORDS {
            return None;
        }
        if offset >= buf.len() {
            return Some((offset + 5).min(MAX_TLS_CLIENT_HELLO_SNIFF_LEN));
        }
        if buf[offset] != 0x16 {
            return None;
        }
        let rem = buf.len() - offset;
        if rem >= 2 && buf[offset + 1] != 0x03 {
            return None;
        }
        if rem >= 3 && !is_valid_tls_record_minor_version(buf[offset + 2]) {
            return None;
        }
        if rem < 5 {
            return Some((offset + 5).min(MAX_TLS_CLIENT_HELLO_SNIFF_LEN));
        }
        let rec_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
        if rec_len == 0 || rec_len > MAX_TLS_RECORD_PAYLOAD_LEN {
            return None;
        }
        records_seen += 1;
        let payload_start = offset + 5;
        let payload_end = payload_start.saturating_add(rec_len);
        if hs_hdr_len < 4 && buf.len() > payload_start {
            let avail = buf.len().min(payload_end) - payload_start;
            let take = avail.min(4 - hs_hdr_len);
            hs_hdr[hs_hdr_len..hs_hdr_len + take]
                .copy_from_slice(&buf[payload_start..payload_start + take]);
            hs_hdr_len += take;
            if hs_hdr_len >= 1 && hs_hdr[0] != 0x01 {
                return None;
            }
            if hs_hdr_len == 4 {
                let hs_len = ((hs_hdr[1] as usize) << 16)
                    | ((hs_hdr[2] as usize) << 8)
                    | (hs_hdr[3] as usize);
                needed_hs = Some(4usize.saturating_add(hs_len));
            }
        }
        acc_hs = acc_hs.saturating_add(rec_len);
        if let Some(target_hs) = needed_hs {
            if acc_hs >= target_hs || payload_end > buf.len() {
                return Some(payload_end.min(MAX_TLS_CLIENT_HELLO_SNIFF_LEN));
            }
        } else if payload_end > buf.len() {
            return Some(payload_end.min(MAX_TLS_CLIENT_HELLO_SNIFF_LEN));
        }
        offset = payload_end;
    }

    Some(MAX_TLS_CLIENT_HELLO_SNIFF_LEN)
}

/// Returns true when `buf` starts with a valid TLS ClientHello handshake prefix whose declared
/// handshake length has not been fully received yet (including when truncated by
/// `MAX_TLS_CLIENT_HELLO_SNIFF_LEN` across multiple TLS handshake records).
pub fn is_tls_client_hello_incomplete(buf: &[u8]) -> bool {
    if buf.is_empty() || buf[0] != 0x16 {
        return false;
    }
    if buf.len() >= 2 && buf[1] != 0x03 {
        return false;
    }
    if buf.len() >= 3 && !is_valid_tls_record_minor_version(buf[2]) {
        return false;
    }
    if buf.len() < 5 {
        return true;
    }

    let mut offset = 0usize;
    let mut received_hs = 0usize;
    let mut hs_hdr = [0u8; 4];
    let mut hs_hdr_len = 0usize;
    let mut needed_hs: Option<usize> = None;
    let mut records_seen = 0usize;

    loop {
        if records_seen >= MAX_TLS_HANDSHAKE_RECORDS {
            return needed_hs.is_some_and(|target| received_hs < target);
        }
        if offset >= buf.len() {
            return true;
        }
        if buf[offset] != 0x16 {
            return false;
        }
        let rem = buf.len() - offset;
        if rem >= 2 && buf[offset + 1] != 0x03 {
            return false;
        }
        if rem >= 3 && !is_valid_tls_record_minor_version(buf[offset + 2]) {
            return false;
        }
        if rem < 5 {
            return true;
        }
        let rec_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
        if rec_len == 0 || rec_len > MAX_TLS_RECORD_PAYLOAD_LEN {
            return false;
        }
        records_seen += 1;
        let payload_start = offset + 5;
        let payload_end = payload_start.saturating_add(rec_len);
        let avail_end = buf.len().min(payload_end);
        let avail = avail_end.saturating_sub(payload_start);

        if hs_hdr_len < 4 && avail > 0 {
            let take = avail.min(4 - hs_hdr_len);
            hs_hdr[hs_hdr_len..hs_hdr_len + take]
                .copy_from_slice(&buf[payload_start..payload_start + take]);
            hs_hdr_len += take;
            if hs_hdr[0] != 0x01 {
                return false;
            }
            if hs_hdr_len == 4 {
                let hs_len = ((hs_hdr[1] as usize) << 16)
                    | ((hs_hdr[2] as usize) << 8)
                    | (hs_hdr[3] as usize);
                needed_hs = Some(4usize.saturating_add(hs_len));
            }
        }

        received_hs = received_hs.saturating_add(avail);
        if let Some(target_hs) = needed_hs {
            if received_hs >= target_hs {
                return false;
            }
        }
        if payload_end > buf.len() {
            return true;
        }
        offset = payload_end;
    }
}

pub fn extract_tls_sni(buf: &[u8]) -> Option<String> {
    extract_tls_sni_info(buf).map(|h| h.domain)
}

pub fn extract_tls_sni_info(buf: &[u8]) -> Option<SniffedHost> {
    // TLS record header: ContentType (1B = 0x16 Handshake), Version (2B = 0x03 0x00..0x04), Length (2B)
    if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 || !is_valid_tls_record_minor_version(buf[2]) {
        return None;
    }
    let first_record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if first_record_len == 0 || first_record_len > MAX_TLS_RECORD_PAYLOAD_LEN {
        return None;
    }
    let limit = buf.len().min(MAX_TLS_CLIENT_HELLO_SNIFF_LEN);
    let first_end = (5 + first_record_len).min(limit);

    if first_record_len >= 4 {
        if first_end < 9 || buf[5] != 0x01 {
            return None;
        }
        let hs_len = ((buf[6] as usize) << 16)
            | ((buf[7] as usize) << 8)
            | (buf[8] as usize);
        let needed_hs = 4usize.saturating_add(hs_len);
        if first_record_len >= needed_hs || 5 + first_record_len >= limit {
            return extract_tls_sni_info_from_handshake(&buf[5..first_end]);
        }
    }

    let mut reassembled = Vec::with_capacity(first_record_len.min(limit));
    let mut offset = 0usize;
    let mut needed_hs: Option<usize> = None;
    let mut records_seen = 0usize;
    while offset + 5 <= limit {
        if records_seen >= MAX_TLS_HANDSHAKE_RECORDS {
            return None;
        }
        if buf[offset] != 0x16
            || buf[offset + 1] != 0x03
            || !is_valid_tls_record_minor_version(buf[offset + 2])
        {
            return None;
        }
        let rec_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
        if rec_len == 0 || rec_len > MAX_TLS_RECORD_PAYLOAD_LEN {
            return None;
        }
        records_seen += 1;
        let payload_start = offset + 5;
        let payload_end = payload_start.saturating_add(rec_len).min(limit);
        reassembled.extend_from_slice(&buf[payload_start..payload_end]);
        if needed_hs.is_none() && reassembled.len() >= 4 {
            if reassembled[0] != 0x01 {
                return None;
            }
            let hs_len = ((reassembled[1] as usize) << 16)
                | ((reassembled[2] as usize) << 8)
                | (reassembled[3] as usize);
            needed_hs = Some(4usize.saturating_add(hs_len));
        }
        if needed_hs.is_some_and(|target| reassembled.len() >= target) {
            break;
        }
        if payload_end < payload_start.saturating_add(rec_len) {
            break;
        }
        offset = payload_end;
    }
    extract_tls_sni_info_from_handshake(&reassembled)
}

fn extract_tls_sni_info_from_handshake(hs: &[u8]) -> Option<SniffedHost> {
    let mut pos = 0usize;
    // Handshake header: MsgType (1B = 0x01 ClientHello), Length (3B)
    if pos + 4 > hs.len() || hs[pos] != 0x01 {
        return None;
    }
    let hs_len = ((hs[pos + 1] as usize) << 16)
        | ((hs[pos + 2] as usize) << 8)
        | (hs[pos + 3] as usize);
    pos += 4;
    let hs_end = pos.saturating_add(hs_len).min(hs.len());

    // ClientHello: Version (2B) + Random (32B)
    if pos + 34 > hs_end {
        return None;
    }
    pos += 34;

    // SessionID: 1B len + data
    if pos + 1 > hs_end {
        return None;
    }
    let sid_len = hs[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > hs_end {
        return None;
    }

    // CipherSuites: 2B len + data
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > hs_end {
        return None;
    }

    // CompressionMethods: 1B len + data
    let comp_len = hs[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > hs_end {
        return None;
    }

    // Extensions: 2B total len
    let ext_total_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total_len).min(hs_end);

    let mut sni: Option<String> = None;
    let mut has_tls_ech_outer = false;

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && sni.is_none() {
            // ServerName extension: ServerNameList length (2B)
            let mut sni_pos = pos;
            let sni_end = pos + ext_len;
            if sni_pos + 2 <= sni_end {
                let list_len = u16::from_be_bytes([hs[sni_pos], hs[sni_pos + 1]]) as usize;
                sni_pos += 2;
                let list_end = (sni_pos + list_len).min(sni_end);
                while sni_pos + 3 <= list_end {
                    let name_type = hs[sni_pos];
                    let name_len = u16::from_be_bytes([hs[sni_pos + 1], hs[sni_pos + 2]]) as usize;
                    sni_pos += 3;
                    if sni_pos + name_len > list_end {
                        break;
                    }
                    if name_type == 0x00 && name_len > 0 {
                        if let Ok(s) = std::str::from_utf8(&hs[sni_pos..sni_pos + name_len]) {
                            if let Some(host) = normalize_and_validate_domain(s, false) {
                                sni = Some(host);
                                break;
                            }
                        }
                    }
                    sni_pos += name_len;
                }
            }
        } else if ext_type == 0xfe0d && ext_len >= 1 && hs[pos] == 0x00 {
            has_tls_ech_outer = true;
        }
        pos += ext_len;
    }

    sni.map(|domain| SniffedHost {
        domain,
        has_tls_ech_outer,
    })
}

fn parse_http_connect_authority(line_bytes: &[u8]) -> Option<String> {
    let after = line_bytes.strip_prefix(b"CONNECT ")?;
    let line = std::str::from_utf8(after).ok()?;
    let authority = line.split_whitespace().next()?;
    parse_host_authority(authority)
}

fn parse_http_host_header(line_bytes: &[u8]) -> Option<String> {
    let colon = line_bytes.iter().position(|&b| b == b':')?;
    let name = std::str::from_utf8(&line_bytes[..colon]).ok()?;
    if !name.trim().eq_ignore_ascii_case("host") {
        return None;
    }
    let value = std::str::from_utf8(&line_bytes[colon + 1..]).ok()?;
    parse_host_authority(value.trim())
}

/// Returns true when `buf` starts with (or is a partial prefix of) an HTTP request method
/// and the `\n`-terminated complete lines in the header block do not yet contain a valid
/// `Host:` header line, a valid `CONNECT` request line, or the end-of-headers empty line.
pub fn is_http_request_head_incomplete(buf: &[u8]) -> bool {
    if buf.is_empty() || buf.len() >= MAX_HTTP_HEADER_SNIFF_LEN {
        return false;
    }
    if HTTP_REQUEST_METHODS
        .iter()
        .any(|m| buf.len() < m.len() && m.starts_with(buf))
    {
        return true;
    }
    if !HTTP_REQUEST_METHODS.iter().any(|m| buf.starts_with(m)) {
        return false;
    }
    let mut rest = &buf[..buf.len().min(MAX_HTTP_HEADER_SNIFF_LEN)];
    let mut line_idx = 0usize;
    while let Some(nl_pos) = rest.iter().position(|&b| b == b'\n') {
        let line_bytes = rest[..nl_pos]
            .strip_suffix(b"\r")
            .unwrap_or(&rest[..nl_pos]);
        rest = &rest[nl_pos + 1..];
        if line_idx == 0 {
            if parse_http_connect_authority(line_bytes).is_some() {
                return false;
            }
        } else if line_bytes.is_empty() {
            return false;
        } else if parse_http_host_header(line_bytes).is_some() {
            return false;
        }
        line_idx += 1;
    }
    true
}

/// Extracts a valid HTTP `Host` header (or `CONNECT` target authority) strictly from
/// `\n`-terminated complete lines within the first `MAX_HTTP_HEADER_SNIFF_LEN` bytes,
/// stopping at the blank header terminator line without running UTF-8 validation on body bytes.
pub fn extract_http_host(buf: &[u8]) -> Option<String> {
    if !HTTP_REQUEST_METHODS.iter().any(|m| buf.starts_with(m)) {
        return None;
    }
    let mut rest = &buf[..buf.len().min(MAX_HTTP_HEADER_SNIFF_LEN)];
    let mut first_line_bytes: Option<&[u8]> = None;
    let mut line_idx = 0usize;
    while let Some(nl_pos) = rest.iter().position(|&b| b == b'\n') {
        let line_bytes = rest[..nl_pos]
            .strip_suffix(b"\r")
            .unwrap_or(&rest[..nl_pos]);
        rest = &rest[nl_pos + 1..];
        if line_idx == 0 {
            first_line_bytes = Some(line_bytes);
        } else if line_bytes.is_empty() {
            break;
        } else if let Some(host) = parse_http_host_header(line_bytes) {
            return Some(host);
        }
        line_idx += 1;
    }
    first_line_bytes.and_then(parse_http_connect_authority)
}

fn parse_host_authority(host_raw: &str) -> Option<String> {
    if host_raw.starts_with('[') {
        return None;
    }
    let host = if let Some((h, port)) = host_raw.split_once(':') {
        let port = port.trim();
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        h
    } else {
        host_raw
    };
    normalize_and_validate_domain(host, true)
}

pub(crate) fn normalize_and_validate_domain(raw: &str, allow_trim: bool) -> Option<String> {
    let s = if allow_trim {
        raw.trim()
    } else {
        if raw.trim() != raw {
            return None;
        }
        raw
    };
    let no_root = s.strip_suffix('.').unwrap_or(s);
    if no_root.is_empty() || no_root.len() > 253 {
        return None;
    }
    let lower = no_root.to_ascii_lowercase();
    if lower.parse::<std::net::IpAddr>().is_ok()
        || lower == "localhost"
        || lower.ends_with(".localhost")
    {
        return None;
    }
    for label in lower.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
    }
    Some(lower)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_tls_client_hello_with_padding(sni: &str, padding_len: usize) -> Vec<u8> {
        let name_bytes = sni.as_bytes();
        let mut sni_ext_data = Vec::new();
        let list_len = (1 + 2 + name_bytes.len()) as u16;
        sni_ext_data.extend_from_slice(&list_len.to_be_bytes());
        sni_ext_data.push(0x00);
        sni_ext_data.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        sni_ext_data.extend_from_slice(name_bytes);

        let mut extensions = Vec::new();
        // Prepend a dummy extension (e.g. post-quantum key_share / padding) before SNI
        extensions.extend_from_slice(&0x0033u16.to_be_bytes());
        extensions.extend_from_slice(&(padding_len as u16).to_be_bytes());
        extensions.extend_from_slice(&vec![0x55u8; padding_len]);

        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext_data);

        let mut hello_body = Vec::new();
        hello_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        hello_body.extend_from_slice(&[0xAA; 32]); // Random
        hello_body.push(0x00); // SessionID len
        hello_body.extend_from_slice(&2u16.to_be_bytes());
        hello_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        hello_body.push(0x01); // Compression len
        hello_body.push(0x00);
        hello_body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello_body.extend_from_slice(&extensions);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hs_len = hello_body.len() as u32;
        hs.push(((hs_len >> 16) & 0xFF) as u8);
        hs.push(((hs_len >> 8) & 0xFF) as u8);
        hs.push((hs_len & 0xFF) as u8);
        hs.extend_from_slice(&hello_body);

        let mut record = Vec::new();
        record.push(0x16); // Handshake
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    fn build_tls_client_hello(sni: &str) -> Vec<u8> {
        build_tls_client_hello_with_padding(sni, 1600)
    }

    #[test]
    fn extracts_tls_sni_reliably() {
        let pkt = build_tls_client_hello("api.Anthropic.com");
        assert!(pkt.len() > 1650);
        assert_eq!(tls_client_hello_expected_len(&pkt), Some(pkt.len()));
        assert_eq!(sniff_domain(&pkt), Some("api.anthropic.com".to_string()));
    }

    #[test]
    fn handles_short_prefix_large_client_hello_and_multi_record_fragments() {
        let large_pkt = build_tls_client_hello_with_padding("gemini.google.com", 9000);
        assert!(large_pkt.len() > 8192);
        assert_eq!(tls_client_hello_expected_len(&large_pkt[..1]), Some(5));
        assert_eq!(tls_client_hello_expected_len(&large_pkt[..4]), Some(5));
        assert_eq!(tls_client_hello_expected_len(&large_pkt), Some(large_pkt.len()));
        assert_eq!(sniff_domain(&large_pkt), Some("gemini.google.com".to_string()));
        assert_eq!(tls_client_hello_expected_len(&[0xFF, 0x00, 0x12, 0x34]), None);

        // Split the same ClientHello handshake message across 3 consecutive TLS 0x16 records
        let hs = &large_pkt[5..];
        let chunk_sizes = [900usize, 4000usize, hs.len() - 4900];
        let mut wire = Vec::new();
        let mut off = 0usize;
        for sz in chunk_sizes {
            wire.push(0x16);
            wire.extend_from_slice(&[0x03, 0x01]);
            wire.extend_from_slice(&(sz as u16).to_be_bytes());
            wire.extend_from_slice(&hs[off..off + sz]);
            off += sz;
        }
        let first_rec_end = 5 + 900;
        assert_eq!(tls_client_hello_expected_len(&wire[..first_rec_end]), Some(first_rec_end + 5));
        assert_eq!(sniff_domain(&wire[..first_rec_end]), None);
        let second_rec_end = first_rec_end + 5 + 4000;
        assert_eq!(tls_client_hello_expected_len(&wire[..second_rec_end]), Some(second_rec_end + 5));
        assert_eq!(sniff_domain(&wire[..second_rec_end]), None);
        assert_eq!(tls_client_hello_expected_len(&wire), Some(wire.len()));
        assert_eq!(sniff_domain(&wire), Some("gemini.google.com".to_string()));

        // Malformed zero-length second TLS record must fail closed without infinite loop
        let mut malformed = Vec::new();
        malformed.extend_from_slice(&wire[..first_rec_end]);
        malformed.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x00]);
        assert_eq!(tls_client_hello_expected_len(&malformed), None);
        assert_eq!(sniff_domain(&malformed), None);
    }

    #[test]
    fn extracts_http_host_and_handles_truncated_buffers() {
        let req = b"GET /v1/models HTTP/1.1\r\nHost: api.openai.com:8080\r\nUser-Agent: curl\r\n\r\n";
        assert_eq!(sniff_domain(req), Some("api.openai.com".to_string()));

        let connect_req = b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nProxy-Connection: keep-alive\r\n\r\n";
        assert_eq!(sniff_domain(connect_req), Some("api.anthropic.com".to_string()));

        let truncated = &build_tls_client_hello("cursor.sh")[..42];
        assert_eq!(sniff_domain(truncated), None);
        assert_eq!(sniff_domain(&[0xFF, 0x00, 0x12, 0x34]), None);
    }

    #[test]
    fn rejects_ip_literals_localhost_and_malformed_tls_records_to_prevent_ssrf_and_dos() {
        // RFC 6066 / SSRF guard: never coerce IP literals or localhost names from SNI or HTTP Host
        for forbidden in ["127.0.0.1", "localhost", "api.localhost", " example.com ", "-bad.example.com", "a..b.com"] {
            let pkt = build_tls_client_hello_with_padding(forbidden, 0);
            assert_eq!(sniff_domain(&pkt), None, "expected TLS SNI '{forbidden}' to be rejected");
        }
        assert_eq!(
            sniff_domain(&build_tls_client_hello_with_padding("gemini.google.com.", 0)),
            Some("gemini.google.com".to_string())
        );

        for host_hdr in [
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1:59553\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: localhost:59553\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: sub.localhost.\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n".as_slice(),
        ] {
            assert_eq!(sniff_domain(host_hdr), None);
        }

        // RFC 8446 record length (>16384), invalid minor version, non-0x16 continuation, and excessive record split
        let mut oversized_hdr = build_tls_client_hello("gemini.google.com");
        oversized_hdr[3..5].copy_from_slice(&16385u16.to_be_bytes());
        assert_eq!(tls_client_hello_expected_len(&oversized_hdr), None);
        assert_eq!(sniff_domain(&oversized_hdr), None);

        let bad_minor = [0x16, 0x03, 0x09, 0x00, 0x20];
        assert_eq!(tls_client_hello_expected_len(&bad_minor), None);
        assert_eq!(sniff_domain(&bad_minor), None);

        let pkt = build_tls_client_hello("gemini.google.com");
        let hs = &pkt[5..];
        let mut mixed_content = Vec::new();
        mixed_content.push(0x16);
        mixed_content.extend_from_slice(&[0x03, 0x01]);
        mixed_content.extend_from_slice(&100u16.to_be_bytes());
        mixed_content.extend_from_slice(&hs[..100]);
        mixed_content.push(0x17); // ApplicationData instead of Handshake continuation
        mixed_content.extend_from_slice(&[0x03, 0x01]);
        mixed_content.extend_from_slice(&((hs.len() - 100) as u16).to_be_bytes());
        mixed_content.extend_from_slice(&hs[100..]);
        assert_eq!(tls_client_hello_expected_len(&mixed_content), None);
        assert_eq!(sniff_domain(&mixed_content), None);

        // > MAX_TLS_HANDSHAKE_RECORDS (16) tiny records must fail closed without O(N^2) drip-feeding
        let mut drip = Vec::new();
        let mut off = 0usize;
        for i in 0..17 {
            let chunk_len = if i == 16 { hs.len() - off } else { 40 };
            drip.push(0x16);
            drip.extend_from_slice(&[0x03, 0x01]);
            drip.extend_from_slice(&(chunk_len as u16).to_be_bytes());
            drip.extend_from_slice(&hs[off..off + chunk_len]);
            off += chunk_len;
        }
        assert_eq!(tls_client_hello_expected_len(&drip), None);
        assert_eq!(sniff_domain(&drip), None);
    }

    fn build_tls_client_hello_with_ech(
        sni: &str,
        ech_before_sni: bool,
        ech_type_byte: Option<u8>,
    ) -> Vec<u8> {
        let name_bytes = sni.as_bytes();
        let mut sni_ext_data = Vec::new();
        let list_len = (1 + 2 + name_bytes.len()) as u16;
        sni_ext_data.extend_from_slice(&list_len.to_be_bytes());
        sni_ext_data.push(0x00);
        sni_ext_data.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        sni_ext_data.extend_from_slice(name_bytes);

        let push_sni = |exts: &mut Vec<u8>| {
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
            exts.extend_from_slice(&sni_ext_data);
        };
        let push_ech = |exts: &mut Vec<u8>, t: u8| {
            let payload = [t, 0x00, 0x01, 0x00, 0x01];
            exts.extend_from_slice(&0xfe0du16.to_be_bytes());
            exts.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            exts.extend_from_slice(&payload);
        };

        let mut extensions = Vec::new();
        if ech_before_sni {
            if let Some(t) = ech_type_byte {
                push_ech(&mut extensions, t);
            }
            push_sni(&mut extensions);
        } else {
            push_sni(&mut extensions);
            if let Some(t) = ech_type_byte {
                push_ech(&mut extensions, t);
            }
        }

        let mut hello_body = Vec::new();
        hello_body.extend_from_slice(&[0x03, 0x03]);
        hello_body.extend_from_slice(&[0xBB; 32]);
        hello_body.push(0x00);
        hello_body.extend_from_slice(&2u16.to_be_bytes());
        hello_body.extend_from_slice(&[0x13, 0x01]);
        hello_body.push(0x01);
        hello_body.push(0x00);
        hello_body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello_body.extend_from_slice(&extensions);

        let mut hs = Vec::new();
        hs.push(0x01);
        let hs_len = hello_body.len() as u32;
        hs.push(((hs_len >> 16) & 0xFF) as u8);
        hs.push(((hs_len >> 8) & 0xFF) as u8);
        hs.push((hs_len & 0xFF) as u8);
        hs.extend_from_slice(&hello_body);

        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn detects_tls_ech_outer_regardless_of_extension_order() {
        let cf_ech = build_tls_client_hello_with_ech("cloudflare-ech.com", false, Some(0x00));
        assert_eq!(
            sniff_domain_info(&cf_ech),
            Some(SniffedHost {
                domain: "cloudflare-ech.com".to_string(),
                has_tls_ech_outer: true,
            })
        );
        assert_eq!(sniff_domain(&cf_ech), Some("cloudflare-ech.com".to_string()));

        let grease = build_tls_client_hello_with_ech("github.com", true, Some(0x00));
        assert_eq!(
            sniff_domain_info(&grease),
            Some(SniffedHost {
                domain: "github.com".to_string(),
                has_tls_ech_outer: true,
            })
        );

        let inner = build_tls_client_hello_with_ech("example.com", false, Some(0x01));
        assert_eq!(
            sniff_domain_info(&inner),
            Some(SniffedHost {
                domain: "example.com".to_string(),
                has_tls_ech_outer: false,
            })
        );

        let plain = build_tls_client_hello_with_ech("example.com", false, None);
        assert_eq!(
            sniff_domain_info(&plain),
            Some(SniffedHost {
                domain: "example.com".to_string(),
                has_tls_ech_outer: false,
            })
        );
    }

    #[test]
    fn identifies_known_ech_public_names() {
        assert!(is_known_ech_public_name("cloudflare-ech.com"));
        assert!(is_known_ech_public_name("CLOUDFLARE-ECH.COM."));
        assert!(is_known_ech_public_name("sub.cloudflare-ech.com"));
        assert!(is_known_ech_public_name("public.tls-ech.dev"));
        assert!(is_known_ech_public_name("ech.cloudflare.com"));
        assert!(!is_known_ech_public_name("cdk.hybgzs.com"));
        assert!(!is_known_ech_public_name("github.com"));
        assert!(!is_known_ech_public_name("mycloudflare-ech.com"));
    }

    #[test]
    fn detects_incomplete_tls_client_hello_beyond_sniff_buffer_cap() {
        let plain = build_tls_client_hello_with_ech("example.com", false, None);
        assert!(!is_tls_client_hello_incomplete(&plain));
        assert!(is_tls_client_hello_incomplete(&plain[..4]));
        assert!(is_tls_client_hello_incomplete(&plain[..plain.len() - 1]));
        assert!(!is_tls_client_hello_incomplete(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"));
        assert!(!is_tls_client_hello_incomplete(&[0xFF, 0x00, 0x12, 0x34]));

        // Construct a 2-record ClientHello totaling MAX_TLS_CLIENT_HELLO_SNIFF_LEN + 14 bytes
        // with SNI in record 1 (16384B payload) and ECH (0xfe0d, outer=0x00) in record 2 (9B payload).
        let sni = "cloudflare-ech.com";
        let mut sni_ext_data = Vec::new();
        let list_len = (1 + 2 + sni.len()) as u16;
        sni_ext_data.extend_from_slice(&list_len.to_be_bytes());
        sni_ext_data.push(0x00);
        sni_ext_data.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext_data.extend_from_slice(sni.as_bytes());

        let ech_payload = [0x00u8, 0x00, 0x01, 0x00, 0x01]; // 5B -> ext total = 9B
        let ech_ext_total_len = 4 + ech_payload.len();
        assert_eq!(ech_ext_total_len, 9);

        // Fixed ClientHello bytes before extensions:
        // handshake hdr(4) + version(2) + random(32) + sid_len(1) + cs_len(2) + cs(2)
        // + comp_len(1) + comp(1) + exts_len(2) = 47 bytes
        let sni_ext_total_len = 4 + sni_ext_data.len();
        let padding_data_len = MAX_TLS_RECORD_PAYLOAD_LEN - 47 - sni_ext_total_len - 4;
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext_data);
        extensions.extend_from_slice(&0x0033u16.to_be_bytes());
        extensions.extend_from_slice(&(padding_data_len as u16).to_be_bytes());
        extensions.extend_from_slice(&vec![0x55u8; padding_data_len]);
        extensions.extend_from_slice(&0xfe0du16.to_be_bytes());
        extensions.extend_from_slice(&(ech_payload.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&ech_payload);

        let mut hello_body = Vec::new();
        hello_body.extend_from_slice(&[0x03, 0x03]);
        hello_body.extend_from_slice(&[0xAA; 32]);
        hello_body.push(0x00);
        hello_body.extend_from_slice(&2u16.to_be_bytes());
        hello_body.extend_from_slice(&[0x13, 0x01]);
        hello_body.push(0x01);
        hello_body.push(0x00);
        hello_body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello_body.extend_from_slice(&extensions);

        let mut hs = Vec::new();
        hs.push(0x01);
        let hs_len = hello_body.len() as u32;
        hs.push(((hs_len >> 16) & 0xFF) as u8);
        hs.push(((hs_len >> 8) & 0xFF) as u8);
        hs.push((hs_len & 0xFF) as u8);
        hs.extend_from_slice(&hello_body);
        assert_eq!(hs.len(), MAX_TLS_RECORD_PAYLOAD_LEN + 9);

        let mut wire = Vec::new();
        wire.push(0x16);
        wire.extend_from_slice(&[0x03, 0x01]);
        wire.extend_from_slice(&(MAX_TLS_RECORD_PAYLOAD_LEN as u16).to_be_bytes());
        wire.extend_from_slice(&hs[..MAX_TLS_RECORD_PAYLOAD_LEN]);
        wire.push(0x16);
        wire.extend_from_slice(&[0x03, 0x01]);
        wire.extend_from_slice(&9u16.to_be_bytes());
        wire.extend_from_slice(&hs[MAX_TLS_RECORD_PAYLOAD_LEN..]);
        assert_eq!(wire.len(), MAX_TLS_CLIENT_HELLO_SNIFF_LEN + 14);

        assert!(is_tls_client_hello_incomplete(&wire[..MAX_TLS_CLIENT_HELLO_SNIFF_LEN]));
        assert!(!is_tls_client_hello_incomplete(&wire));
    }

    #[test]
    fn http_request_head_completeness_handles_splits_headers_and_cap() {
        assert!(!is_http_request_head_incomplete(b""));
        assert!(!is_http_request_head_incomplete(b"SSH-2.0-OpenSSH_9.0\r\n"));

        // Split HTTP method prefix
        assert!(is_http_request_head_incomplete(b"GE"));
        assert!(is_http_request_head_incomplete(b"CON"));
        assert!(is_http_request_head_incomplete(b"GET "));

        // Unterminated Host line must remain incomplete (never accept "api.op")
        assert!(is_http_request_head_incomplete(b"GET / HTTP/1.1\r\nHost: api.op"));
        assert!(!is_http_request_head_incomplete(
            b"GET / HTTP/1.1\r\nHost: api.openai.com\r\n"
        ));
        assert!(!is_http_request_head_incomplete(
            b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n"
        ));

        // Split across multiple header lines
        assert!(is_http_request_head_incomplete(
            b"GET / HTTP/1.1\r\nUser-Agent: curl\r\n"
        ));
        assert!(!is_http_request_head_incomplete(
            b"GET / HTTP/1.1\r\nUser-Agent: curl\r\nHost: tracker.ads.example\r\n\r\n"
        ));

        // Complete header without Host stops immediately
        assert!(!is_http_request_head_incomplete(b"GET / HTTP/1.1\r\n\r\n"));
        assert!(!is_http_request_head_incomplete(b"GET / HTTP/1.1\n\n"));

        // 4096-byte cap stops reading cleanly
        let mut big = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
        big.resize(MAX_HTTP_HEADER_SNIFF_LEN, b'a');
        assert!(!is_http_request_head_incomplete(&big));

        // Unterminated Host fragment MUST return None (never "api.op")
        assert_eq!(extract_http_host(b"GET / HTTP/1.1\r\nHost: api.op"), None);
        assert!(is_http_request_head_incomplete(b"GET / HTTP/1.1\r\nHost: api.op"));

        // Coalesced HTTP POST header + CRLFCRLF + non-UTF-8 binary body
        let mut post_bin = b"POST /upload HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 4\r\n\r\n".to_vec();
        post_bin.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x80]);
        assert_eq!(
            extract_http_host(&post_bin),
            Some("api.example.com".to_string())
        );
        assert!(!is_http_request_head_incomplete(&post_bin));

        // Missing Host with binary body after CRLFCRLF stops cleanly at empty line
        let mut no_host_bin = b"POST /upload HTTP/1.1\r\nContent-Length: 4\r\n\r\n".to_vec();
        no_host_bin.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x80]);
        assert_eq!(extract_http_host(&no_host_bin), None);
        assert!(!is_http_request_head_incomplete(&no_host_bin));
    }
}
