/// Zero-MITM first-packet sniffer for TLS ClientHello SNI and HTTP Host header.
pub fn sniff_domain(buf: &[u8]) -> Option<String> {
    extract_tls_sni(buf).or_else(|| extract_http_host(buf))
}

pub fn tls_client_hello_expected_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    if buf.len() >= 6 && buf[5] != 0x01 {
        return None;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    Some((5 + record_len).min(8192))
}

pub fn extract_tls_sni(buf: &[u8]) -> Option<String> {
    // TLS record header: ContentType (1B = 0x16 Handshake), Version (2B), Length (2B)
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let record_end = (5 + record_len).min(buf.len());
    let mut pos = 5;

    // Handshake header: MsgType (1B = 0x01 ClientHello), Length (3B)
    if pos + 4 > record_end || buf[pos] != 0x01 {
        return None;
    }
    let hs_len = ((buf[pos + 1] as usize) << 16)
        | ((buf[pos + 2] as usize) << 8)
        | (buf[pos + 3] as usize);
    pos += 4;
    let hs_end = (pos + hs_len).min(record_end);

    // ClientHello: Version (2B) + Random (32B)
    if pos + 34 > hs_end {
        return None;
    }
    pos += 34;

    // SessionID: 1B len + data
    if pos + 1 > hs_end {
        return None;
    }
    let sid_len = buf[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > hs_end {
        return None;
    }

    // CipherSuites: 2B len + data
    let cs_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > hs_end {
        return None;
    }

    // CompressionMethods: 1B len + data
    let comp_len = buf[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > hs_end {
        return None;
    }

    // Extensions: 2B total len
    let ext_total_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total_len).min(hs_end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ext_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            // ServerName extension: ServerNameList length (2B)
            let mut sni_pos = pos;
            let sni_end = pos + ext_len;
            if sni_pos + 2 > sni_end {
                return None;
            }
            let list_len = u16::from_be_bytes([buf[sni_pos], buf[sni_pos + 1]]) as usize;
            sni_pos += 2;
            let list_end = (sni_pos + list_len).min(sni_end);
            while sni_pos + 3 <= list_end {
                let name_type = buf[sni_pos];
                let name_len = u16::from_be_bytes([buf[sni_pos + 1], buf[sni_pos + 2]]) as usize;
                sni_pos += 3;
                if sni_pos + name_len > list_end {
                    break;
                }
                if name_type == 0x00 && name_len > 0 {
                    if let Ok(s) = std::str::from_utf8(&buf[sni_pos..sni_pos + name_len]) {
                        let trimmed = s.trim();
                        if is_valid_hostname(trimmed) {
                            return Some(trimmed.to_ascii_lowercase());
                        }
                    }
                }
                sni_pos += name_len;
            }
        }
        pos += ext_len;
    }

    None
}

pub fn extract_http_host(buf: &[u8]) -> Option<String> {
    const METHODS: &[&[u8]] = &[
        b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ",
    ];
    if !METHODS.iter().any(|m| buf.starts_with(m)) {
        return None;
    }
    let text = std::str::from_utf8(&buf[..buf.len().min(4096)]).ok()?;
    let mut lines = text.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("host") {
                if let Some(host) = parse_host_authority(value.trim()) {
                    return Some(host);
                }
            }
        }
    }
    if let Some(rest) = first_line.strip_prefix("CONNECT ") {
        if let Some(authority) = rest.split_whitespace().next() {
            return parse_host_authority(authority);
        }
    }
    None
}

fn parse_host_authority(host_raw: &str) -> Option<String> {
    if host_raw.starts_with('[') {
        return None;
    }
    let host = if let Some((h, _port)) = host_raw.split_once(':') {
        h.trim()
    } else {
        host_raw.trim()
    };
    if is_valid_hostname(host) && host.parse::<std::net::IpAddr>().is_err() {
        Some(host.to_ascii_lowercase())
    } else {
        None
    }
}

fn is_valid_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_tls_client_hello(sni: &str) -> Vec<u8> {
        let name_bytes = sni.as_bytes();
        let mut sni_ext_data = Vec::new();
        let list_len = (1 + 2 + name_bytes.len()) as u16;
        sni_ext_data.extend_from_slice(&list_len.to_be_bytes());
        sni_ext_data.push(0x00);
        sni_ext_data.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        sni_ext_data.extend_from_slice(name_bytes);

        let mut extensions = Vec::new();
        // Prepend a large dummy post-quantum key_share extension (1600B) to verify >1800B ClientHello
        extensions.extend_from_slice(&0x0033u16.to_be_bytes());
        extensions.extend_from_slice(&1600u16.to_be_bytes());
        extensions.extend_from_slice(&vec![0x55u8; 1600]);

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

    #[test]
    fn extracts_tls_sni_reliably() {
        let pkt = build_tls_client_hello("api.Anthropic.com");
        assert!(pkt.len() > 1650);
        assert_eq!(tls_client_hello_expected_len(&pkt), Some(pkt.len()));
        assert_eq!(sniff_domain(&pkt), Some("api.anthropic.com".to_string()));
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
}
