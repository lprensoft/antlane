use antlane_common::{ProxyHealthStatus, ProxyProtocol, ProxyServerConfig};
use anyhow::{anyhow, Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Semaphore};
use tokio::time::{timeout, timeout_at, Instant as TokioInstant};
use uuid::Uuid;

pub enum ProxyStream {
    Plain(TcpStream),
    Tls {
        stream: Box<tokio_native_tls::TlsStream<TcpStream>>,
        local_addr: Option<SocketAddr>,
        peer_addr: Option<SocketAddr>,
    },
}

impl ProxyStream {
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match self {
            ProxyStream::Plain(tcp) => tcp.local_addr(),
            ProxyStream::Tls { local_addr, .. } => local_addr.ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotConnected,
                    "TLS proxy stream has no local address",
                )
            }),
        }
    }

    pub fn peer_addr(&self) -> std::io::Result<SocketAddr> {
        match self {
            ProxyStream::Plain(tcp) => tcp.peer_addr(),
            ProxyStream::Tls { peer_addr, .. } => peer_addr.ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotConnected,
                    "TLS proxy stream has no peer address",
                )
            }),
        }
    }
}

impl AsyncRead for ProxyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ProxyStream::Plain(tcp) => Pin::new(tcp).poll_read(cx, buf),
            ProxyStream::Tls { stream, .. } => Pin::new(&mut **stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ProxyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            ProxyStream::Plain(tcp) => Pin::new(tcp).poll_write(cx, buf),
            ProxyStream::Tls { stream, .. } => Pin::new(&mut **stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ProxyStream::Plain(tcp) => Pin::new(tcp).poll_flush(cx),
            ProxyStream::Tls { stream, .. } => Pin::new(&mut **stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ProxyStream::Plain(tcp) => Pin::new(tcp).poll_shutdown(cx),
            ProxyStream::Tls { stream, .. } => Pin::new(&mut **stream).poll_shutdown(cx),
        }
    }
}

pub(crate) fn format_proxy_socket_addr(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') && !trimmed.ends_with(']') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

pub(crate) fn resolve_tls_server_name(proxy: &ProxyServerConfig) -> Result<String> {
    if proxy.protocol == ProxyProtocol::Http {
        let custom_sni = proxy
            .tls_server_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(sni) = custom_sni {
            return Ok(sni.to_string());
        }
    }
    let fallback = proxy
        .host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim();
    if fallback.is_empty() {
        return Err(anyhow!("TLS proxy host/SNI is empty"));
    }
    Ok(fallback.to_string())
}

async fn connect_proxy_transport_until(
    proxy: &ProxyServerConfig,
    deadline: TokioInstant,
) -> Result<ProxyStream> {
    let proxy_addr = format_proxy_socket_addr(&proxy.host, proxy.port);
    let tcp = timeout_at(deadline, TcpStream::connect(&proxy_addr))
        .await
        .with_context(|| format!("Timed out connecting to proxy {proxy_addr}"))?
        .with_context(|| format!("Failed connecting to proxy {proxy_addr}"))?;
    let _ = tcp.set_nodelay(true);

    if !proxy.tls {
        return Ok(ProxyStream::Plain(tcp));
    }

    let local_addr = tcp.local_addr().ok();
    let peer_addr = tcp.peer_addr().ok();
    let server_name = resolve_tls_server_name(proxy)?;
    let connector = native_tls::TlsConnector::builder()
        .min_protocol_version(Some(native_tls::Protocol::Tlsv12))
        .build()
        .context("Failed to initialize TLS connector")?;
    let tokio_connector = tokio_native_tls::TlsConnector::from(connector);
    let tls_stream = timeout_at(deadline, tokio_connector.connect(&server_name, tcp))
        .await
        .with_context(|| {
            format!("Timed out during TLS handshake with proxy {proxy_addr} (SNI: {server_name})")
        })?
        .with_context(|| {
            format!("TLS handshake failed with proxy {proxy_addr} (SNI: {server_name})")
        })?;

    Ok(ProxyStream::Tls {
        stream: Box::new(tls_stream),
        local_addr,
        peer_addr,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Domain(String, u16),
    Ip(IpAddr, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            TargetAddr::Domain(_, p) | TargetAddr::Ip(_, p) => *p,
        }
    }

    pub fn format_host_port(&self) -> String {
        match self {
            TargetAddr::Domain(d, p) => format!("{d}:{p}"),
            TargetAddr::Ip(IpAddr::V4(ip), p) => format!("{ip}:{p}"),
            TargetAddr::Ip(IpAddr::V6(ip), p) => format!("[{ip}]:{p}"),
        }
    }
}

pub async fn connect_via_proxy(
    proxy: &ProxyServerConfig,
    target: &TargetAddr,
    connect_timeout: Duration,
) -> Result<ProxyStream> {
    let deadline = TokioInstant::now() + connect_timeout;
    let mut stream = connect_proxy_transport_until(proxy, deadline).await?;

    match proxy.protocol {
        ProxyProtocol::Socks5 => {
            timeout_at(
                deadline,
                socks5_handshake_and_connect(&mut stream, proxy, target),
            )
            .await
            .context("SOCKS5 handshake timed out")??;
        }
        ProxyProtocol::Http => {
            timeout_at(
                deadline,
                http_connect_handshake(&mut stream, proxy, target),
            )
            .await
            .context("HTTP CONNECT handshake timed out")??;
        }
    }

    Ok(stream)
}

async fn socks5_handshake_and_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &ProxyServerConfig,
    target: &TargetAddr,
) -> Result<()> {
    socks5_auth_negotiate(stream, proxy).await?;

    // CONNECT request: VER(5), CMD(1=CONNECT), RSV(0), ATYP, DST.ADDR, DST.PORT
    let mut req = Vec::with_capacity(64);
    req.push(0x05);
    req.push(0x01);
    req.push(0x00);
    encode_socks5_addr(&mut req, target)?;
    stream.write_all(&req).await?;

    let _bound = read_socks5_reply(stream).await?;
    Ok(())
}

async fn socks5_auth_negotiate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &ProxyServerConfig,
) -> Result<()> {
    let has_auth = proxy
        .username
        .as_deref()
        .map(|u| !u.is_empty())
        .unwrap_or(false);

    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }

    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).await?;
    if method_resp[0] != 0x05 {
        return Err(anyhow!("Invalid SOCKS5 version {}", method_resp[0]));
    }
    match method_resp[1] {
        0x00 => Ok(()),
        0x02 => {
            let user = proxy.username.as_deref().unwrap_or("");
            let pass = proxy.password.as_deref().unwrap_or("");
            let u_bytes = user.as_bytes();
            let p_bytes = pass.as_bytes();
            if u_bytes.len() > 255 || p_bytes.len() > 255 {
                return Err(anyhow!("SOCKS5 credentials exceed 255 bytes"));
            }
            let mut auth_buf = Vec::with_capacity(3 + u_bytes.len() + p_bytes.len());
            auth_buf.push(0x01);
            auth_buf.push(u_bytes.len() as u8);
            auth_buf.extend_from_slice(u_bytes);
            auth_buf.push(p_bytes.len() as u8);
            auth_buf.extend_from_slice(p_bytes);
            stream.write_all(&auth_buf).await?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[1] != 0x00 {
                return Err(anyhow!(
                    "SOCKS5 username/password authentication rejected (status {})",
                    auth_resp[1]
                ));
            }
            Ok(())
        }
        0xFF => Err(anyhow!("SOCKS5 server rejected all authentication methods")),
        other => Err(anyhow!("Unsupported SOCKS5 auth method 0x{:02x}", other)),
    }
}

async fn read_socks5_reply<S: AsyncRead + Unpin>(stream: &mut S) -> Result<TargetAddr> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(anyhow!("Invalid SOCKS5 reply version {}", head[0]));
    }
    if head[1] != 0x00 {
        return Err(anyhow!("SOCKS5 request failed with reply code 0x{:02x}", head[1]));
    }
    enum BoundHost {
        Ip(IpAddr),
        Domain(String),
    }
    let host = match head[3] {
        0x01 => {
            let mut addr = [0u8; 4];
            stream.read_exact(&mut addr).await?;
            BoundHost::Ip(IpAddr::V4(Ipv4Addr::from(addr)))
        }
        0x04 => {
            let mut addr = [0u8; 16];
            stream.read_exact(&mut addr).await?;
            BoundHost::Ip(IpAddr::V6(Ipv6Addr::from(addr)))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            stream.read_exact(&mut domain).await?;
            let domain = String::from_utf8(domain)
                .map_err(|_| anyhow!("Invalid UTF-8 in SOCKS5 reply domain"))?;
            if domain.is_empty() {
                return Err(anyhow!("Empty domain in SOCKS5 reply"));
            }
            BoundHost::Domain(domain)
        }
        atyp => return Err(anyhow!("Unsupported SOCKS5 ATYP 0x{:02x}", atyp)),
    };
    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);
    Ok(match host {
        BoundHost::Ip(ip) => TargetAddr::Ip(ip, port),
        BoundHost::Domain(domain) => TargetAddr::Domain(domain, port),
    })
}

fn encode_socks5_addr(buf: &mut Vec<u8>, target: &TargetAddr) -> Result<()> {
    match target {
        TargetAddr::Domain(domain, port) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(anyhow!("Invalid SOCKS5 domain length"));
            }
            buf.push(0x03);
            buf.push(bytes.len() as u8);
            buf.extend_from_slice(bytes);
            buf.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Ip(IpAddr::V4(ip), port) => {
            buf.push(0x01);
            buf.extend_from_slice(&ip.octets());
            buf.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Ip(IpAddr::V6(ip), port) => {
            buf.push(0x04);
            buf.extend_from_slice(&ip.octets());
            buf.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

fn format_proxy_auth_header(proxy: &ProxyServerConfig) -> Option<String> {
    let user = proxy.username.as_deref().filter(|u| !u.is_empty())?;
    let pass = proxy.password.as_deref().unwrap_or("");
    let encoded = base64_encode(format!("{user}:{pass}").as_bytes());
    Some(format!("Proxy-Authorization: Basic {encoded}\r\n"))
}

async fn http_connect_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &ProxyServerConfig,
    target: &TargetAddr,
) -> Result<()> {
    let authority = target.format_host_port();
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let Some(auth_hdr) = format_proxy_auth_header(proxy) {
        req.push_str(&auth_hdr);
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;

    let mut resp_buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while resp_buf.len() < 8192 {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(anyhow!("HTTP proxy closed connection during CONNECT"));
        }
        resp_buf.push(byte[0]);
        if resp_buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let header_str = String::from_utf8_lossy(&resp_buf);
    let status_line = header_str.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&code) {
        return Err(anyhow!("HTTP CONNECT rejected: {status_line}"));
    }
    Ok(())
}

async fn resolve_socks5_udp_relay_addr(
    bound: TargetAddr,
    control_peer: SocketAddr,
    connect_timeout: Duration,
) -> Result<SocketAddr> {
    if bound.port() == 0 {
        return Err(anyhow!("SOCKS5 UDP ASSOCIATE returned port 0"));
    }
    match bound {
        TargetAddr::Ip(ip, port) => {
            let resolved_ip = if ip.is_unspecified() {
                control_peer.ip()
            } else {
                ip
            };
            Ok(SocketAddr::new(resolved_ip, port))
        }
        TargetAddr::Domain(domain, port) => {
            let addrs: Vec<SocketAddr> = timeout(
                connect_timeout,
                tokio::net::lookup_host((domain.as_str(), port)),
            )
            .await
            .context("Timed out resolving SOCKS5 UDP relay domain")??
            .collect();
            addrs
                .iter()
                .copied()
                .find(|a| a.is_ipv4() == control_peer.is_ipv4())
                .or_else(|| addrs.iter().copied().find(|a| a.is_ipv4()))
                .or_else(|| addrs.into_iter().next())
                .ok_or_else(|| anyhow!("Failed resolving SOCKS5 UDP relay domain {domain}:{port}"))
        }
    }
}

pub struct Socks5UdpRelay {
    control_closed_rx: watch::Receiver<bool>,
    control_watcher: tokio::task::JoinHandle<()>,
    udp_socket: UdpSocket,
    relay_addr: SocketAddr,
}

impl Drop for Socks5UdpRelay {
    fn drop(&mut self) {
        self.control_watcher.abort();
    }
}

const MAX_UNEXPECTED_SOCKS5_CONTROL_BYTES: usize = 1024;

impl Socks5UdpRelay {
    fn spawn_control_watcher(
        mut control: ProxyStream,
    ) -> (watch::Receiver<bool>, tokio::task::JoinHandle<()>) {
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let mut unexpected_bytes: usize = 0;
            loop {
                match control.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        unexpected_bytes = unexpected_bytes.saturating_add(n);
                        if unexpected_bytes > MAX_UNEXPECTED_SOCKS5_CONTROL_BYTES {
                            break;
                        }
                    }
                }
            }
            let _ = tx.send(true);
        });
        (rx, handle)
    }

    pub async fn establish(proxy: &ProxyServerConfig, connect_timeout: Duration) -> Result<Self> {
        let deadline = TokioInstant::now() + connect_timeout;
        let mut control = connect_proxy_transport_until(proxy, deadline)
            .await
            .context("Failed connecting SOCKS5 UDP control")?;

        timeout_at(deadline, socks5_auth_negotiate(&mut control, proxy))
            .await
            .context("SOCKS5 UDP auth timed out")??;

        // CMD = 0x03 (UDP ASSOCIATE) with 0.0.0.0:0
        timeout_at(
            deadline,
            control.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]),
        )
        .await
        .context("SOCKS5 UDP ASSOCIATE send timed out")??;

        let bound_relay = timeout_at(deadline, read_socks5_reply(&mut control))
            .await
            .context("SOCKS5 UDP ASSOCIATE reply timed out")??;
        let remaining = deadline.saturating_duration_since(TokioInstant::now());
        let relay_addr =
            resolve_socks5_udp_relay_addr(bound_relay, control.peer_addr()?, remaining)
                .await?;

        let bind_ip = if relay_addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let udp_socket = UdpSocket::bind(bind_ip).await?;
        udp_socket.connect(relay_addr).await?;

        let (control_closed_rx, control_watcher) = Self::spawn_control_watcher(control);

        Ok(Self {
            control_closed_rx,
            control_watcher,
            udp_socket,
            relay_addr,
        })
    }

    pub fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }

    pub fn local_udp_port(&self) -> Option<u16> {
        self.udp_socket.local_addr().ok().map(|a| a.port())
    }

    pub async fn wait_control_closed(&self) {
        let mut rx = self.control_closed_rx.clone();
        let _ = rx.wait_for(|&closed| closed).await;
    }

    pub async fn send_to(&self, target: &TargetAddr, payload: &[u8]) -> Result<usize> {
        let mut packet = Vec::with_capacity(32 + payload.len());
        packet.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV=0, FRAG=0
        encode_socks5_addr(&mut packet, target)?;
        packet.extend_from_slice(payload);
        Ok(self.udp_socket.send(&packet).await?)
    }

    pub async fn recv_from(&self, out_buf: &mut [u8]) -> Result<(TargetAddr, usize)> {
        let mut raw = vec![0u8; out_buf.len() + 264];
        let n = self.udp_socket.recv(&mut raw).await?;
        if n < 10 {
            return Err(anyhow!("SOCKS5 UDP datagram too short"));
        }
        let (target, header_len) = decode_socks5_udp_header(&raw[..n])?;
        let payload_len = n - header_len;
        out_buf[..payload_len].copy_from_slice(&raw[header_len..n]);
        Ok((target, payload_len))
    }
}

fn decode_socks5_udp_header(pkt: &[u8]) -> Result<(TargetAddr, usize)> {
    if pkt.len() < 4 || pkt[2] != 0x00 {
        return Err(anyhow!("Unsupported or fragmented SOCKS5 UDP packet"));
    }
    match pkt[3] {
        0x01 => {
            if pkt.len() < 10 {
                return Err(anyhow!("Truncated IPv4 SOCKS5 UDP header"));
            }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Ok((TargetAddr::Ip(IpAddr::V4(ip), port), 10))
        }
        0x04 => {
            if pkt.len() < 22 {
                return Err(anyhow!("Truncated IPv6 SOCKS5 UDP header"));
            }
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&pkt[4..20]);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Ok((TargetAddr::Ip(IpAddr::V6(Ipv6Addr::from(arr)), port), 22))
        }
        0x03 => {
            if pkt.len() < 5 {
                return Err(anyhow!("Truncated domain SOCKS5 UDP header"));
            }
            let dlen = pkt[4] as usize;
            if pkt.len() < 7 + dlen {
                return Err(anyhow!("Truncated domain SOCKS5 UDP header"));
            }
            let domain = String::from_utf8_lossy(&pkt[5..5 + dlen]).into_owned();
            let port = u16::from_be_bytes([pkt[5 + dlen], pkt[6 + dlen]]);
            Ok((TargetAddr::Domain(domain, port), 7 + dlen))
        }
        atyp => Err(anyhow!("Unsupported SOCKS5 UDP ATYP 0x{:02x}", atyp)),
    }
}

async fn read_http_status_line<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(u16, String)> {
    let mut line_buf = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    while line_buf.len() < 1024 {
        let n = stream
            .read(&mut byte)
            .await
            .context("HTTP proxy read failed")?;
        if n == 0 {
            if line_buf.is_empty() {
                return Err(anyhow!("HTTP proxy closed connection without status line"));
            }
            break;
        }
        line_buf.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
    }
    let line = String::from_utf8_lossy(&line_buf)
        .trim_end_matches(['\r', '\n'])
        .to_string();
    if !(line.starts_with("HTTP/1.0 ") || line.starts_with("HTTP/1.1 ")) {
        return Err(anyhow!("Invalid HTTP proxy response banner: {line}"));
    }
    let code = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|c| (100..=599).contains(c))
        .ok_or_else(|| anyhow!("Invalid HTTP proxy status code: {line}"))?;
    Ok((code, line))
}

pub const DEFAULT_HTTP_PROBE_TARGET: &str = "cp.cloudflare.com:443";

fn is_valid_probe_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

pub fn normalize_and_validate_probe_target(raw: Option<&str>) -> Result<Option<String>> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@' | '?' | '#'))
    {
        return Err(anyhow!(
            "HTTP 探测目标 \"{}\" 包含非法字符，请仅填写 host:port（如 internal.corp.example:443）",
            trimmed
        ));
    }
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return Err(anyhow!(
            "HTTP 探测目标 \"{}\" 必须包含端口号（格式：host:port，例如 cp.cloudflare.com:443）",
            trimmed
        ));
    };
    let port: u16 = port_str
        .parse()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| anyhow!("HTTP 探测目标端口 \"{}\" 无效，必须在 1..=65535 之间", port_str))?;

    let valid_host = if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner.parse::<Ipv6Addr>().is_ok()
    } else if host.contains('[') || host.contains(']') || host.contains(':') {
        false
    } else {
        is_valid_probe_hostname(host)
    };

    if !valid_host {
        return Err(anyhow!("HTTP 探测目标主机 \"{}\" 格式无效", host));
    }
    Ok(Some(format!("{host}:{port}")))
}

pub fn resolve_http_probe_target(proxy: &ProxyServerConfig) -> Result<String> {
    Ok(normalize_and_validate_probe_target(proxy.probe_target.as_deref())?
        .unwrap_or_else(|| DEFAULT_HTTP_PROBE_TARGET.to_string()))
}

async fn probe_http_connect_stream_until<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &ProxyServerConfig,
    deadline: TokioInstant,
) -> Result<()> {
    let target = resolve_http_probe_target(proxy)?;
    let mut conn_req = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: close\r\n"
    );
    if let Some(hdr) = format_proxy_auth_header(proxy) {
        conn_req.push_str(&hdr);
    }
    conn_req.push_str("\r\n");
    timeout_at(deadline, stream.write_all(conn_req.as_bytes()))
        .await
        .context("HTTP CONNECT probe write timeout")??;

    let (conn_code, conn_line) = timeout_at(deadline, read_http_status_line(stream))
        .await
        .context("HTTP CONNECT probe response timeout")??;
    if conn_code == 401 || conn_code == 407 {
        return Err(anyhow!(
            "HTTP proxy authentication rejected: {conn_line}"
        ));
    }
    if (200..300).contains(&conn_code) {
        return Ok(());
    }
    Err(anyhow!("HTTP proxy CONNECT rejected: {conn_line}"))
}

#[cfg(test)]
async fn probe_http_connect_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &ProxyServerConfig,
) -> Result<()> {
    probe_http_connect_stream_until(stream, proxy, TokioInstant::now() + Duration::from_secs(3))
        .await
}

pub async fn probe_proxy(proxy: &ProxyServerConfig) -> ProxyHealthStatus {
    let started = Instant::now();
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let deadline = TokioInstant::now() + Duration::from_secs(5);
    let res: Result<()> = async {
        let mut stream = connect_proxy_transport_until(proxy, deadline).await?;
        match proxy.protocol {
            ProxyProtocol::Socks5 => {
                timeout_at(deadline, socks5_auth_negotiate(&mut stream, proxy))
                    .await
                    .context("SOCKS5 auth timeout")??;
            }
            ProxyProtocol::Http => {
                probe_http_connect_stream_until(&mut stream, proxy, deadline).await?;
            }
        }
        Ok(())
    }
    .await;

    match res {
        Ok(()) => ProxyHealthStatus {
            proxy_id: proxy.id,
            healthy: true,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            last_checked_ms: now_ms,
            last_error: None,
        },
        Err(e) => ProxyHealthStatus {
            proxy_id: proxy.id,
            healthy: false,
            latency_ms: None,
            last_checked_ms: now_ms,
            last_error: Some(e.to_string()),
        },
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

const GITHUB_BRIDGE_ALLOWED_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: usize = a.len() ^ b.len();
    for i in 0..max_len {
        let ba = *a.get(i).unwrap_or(&0);
        let bb = *b.get(i).unwrap_or(&0);
        diff |= (ba ^ bb) as usize;
    }
    diff == 0
}

fn is_allowed_bridge_target(authority: &str) -> Option<String> {
    let (host, port_str) = authority.trim().rsplit_once(':')?;
    if port_str != "443" {
        return None;
    }
    let lower = host.trim().to_ascii_lowercase();
    if GITHUB_BRIDGE_ALLOWED_HOSTS.contains(&lower.as_str()) {
        Some(lower)
    } else {
        None
    }
}

async fn handle_github_bridge_conn<S: AsyncRead + AsyncWrite + Unpin>(
    mut client: S,
    proxy: ProxyServerConfig,
    expected_auth: Arc<String>,
) {
    let read_res = timeout(Duration::from_secs(10), async {
        let mut buf = Vec::with_capacity(1024);
        let mut byte = [0u8; 1];
        while buf.len() < 8192 {
            let n = client.read(&mut byte).await?;
            if n == 0 {
                return Err(anyhow!("Unexpected EOF reading CONNECT request"));
            }
            buf.push(byte[0]);
            if buf.ends_with(b"\r\n\r\n") {
                return Ok(buf);
            }
        }
        Err(anyhow!("CONNECT request headers exceed 8192 bytes"))
    })
    .await;

    let Ok(Ok(raw)) = read_res else {
        return;
    };

    let req_text = String::from_utf8_lossy(&raw);
    let mut lines = req_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let authority = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if !method.eq_ignore_ascii_case("CONNECT")
        || !(version.eq_ignore_ascii_case("HTTP/1.1") || version.eq_ignore_ascii_case("HTTP/1.0"))
        || parts.next().is_some()
    {
        let _ = client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return;
    }

    let auth_header = lines.find_map(|line| {
        let (name, val) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("proxy-authorization") {
            Some(val.trim())
        } else {
            None
        }
    });

    if !auth_header
        .is_some_and(|val| constant_time_eq(val.as_bytes(), expected_auth.as_bytes()))
    {
        let _ = client
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Antlane\"\r\nConnection: close\r\n\r\n",
            )
            .await;
        return;
    }

    let Some(host) = is_allowed_bridge_target(authority) else {
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };

    let target = TargetAddr::Domain(host, 443);
    let mut upstream = match connect_via_proxy(&proxy, &target, Duration::from_secs(10)).await {
        Ok(s) => s,
        Err(_) => {
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await;
            return;
        }
    };

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }
    let _ = timeout(
        Duration::from_secs(600),
        tokio::io::copy_bidirectional(&mut client, &mut upstream),
    )
    .await;
}

/// Spawn a short-lived, authenticated local HTTP CONNECT bridge scoped strictly to GitHub Release hosts.
/// Keeps real upstream proxy passwords inside the privileged service instead of exposing them over IPC.
pub async fn spawn_github_proxy_bridge(proxy: ProxyServerConfig) -> Result<(u16, String)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let expected_auth = Arc::new(format!(
        "Basic {}",
        base64_encode(format!("antlane:{token}").as_bytes())
    ));
    let semaphore = Arc::new(Semaphore::new(16));

    tokio::spawn(async move {
        let ttl = tokio::time::sleep(Duration::from_secs(300));
        tokio::pin!(ttl);
        loop {
            tokio::select! {
                _ = &mut ttl => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        break;
                    };
                    let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let proxy_cfg = proxy.clone();
                    let auth = expected_auth.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_github_bridge_conn(stream, proxy_cfg, auth).await;
                    });
                }
            }
        }
    });

    Ok((port, token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[tokio::test]
    async fn socks5_auth_domain_connect_and_udp_framing() {
        let (mut client_stream, mut server_stream) = tokio::io::duplex(4096);

        let srv = tokio::spawn(async move {
            let mut greet = [0u8; 4];
            server_stream.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet[0], 0x05);
            server_stream.write_all(&[0x05, 0x02]).await.unwrap();

            let mut ver = [0u8; 2];
            server_stream.read_exact(&mut ver).await.unwrap();
            let mut u = vec![0u8; ver[1] as usize];
            server_stream.read_exact(&mut u).await.unwrap();
            let mut plen = [0u8; 1];
            server_stream.read_exact(&mut plen).await.unwrap();
            let mut p = vec![0u8; plen[0] as usize];
            server_stream.read_exact(&mut p).await.unwrap();
            assert_eq!(u, b"cursor_rule");
            assert_eq!(p, b"secret");
            server_stream.write_all(&[0x01, 0x00]).await.unwrap();

            let mut req_head = [0u8; 4];
            server_stream.read_exact(&mut req_head).await.unwrap();
            assert_eq!(req_head[1], 0x01);
            assert_eq!(req_head[3], 0x03);
            let mut dlen = [0u8; 1];
            server_stream.read_exact(&mut dlen).await.unwrap();
            let mut d = vec![0u8; dlen[0] as usize];
            server_stream.read_exact(&mut d).await.unwrap();
            let mut port = [0u8; 2];
            server_stream.read_exact(&mut port).await.unwrap();
            assert_eq!(d, b"api.anthropic.com");
            assert_eq!(u16::from_be_bytes(port), 443);

            server_stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();

            let mut payload = [0u8; 4];
            server_stream.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"ping");
            server_stream.write_all(b"pong").await.unwrap();
        });

        let proxy = ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "test-socks5".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 1080,
            username: Some("cursor_rule".into()),
            password: Some("secret".into()),
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };

        socks5_handshake_and_connect(
            &mut client_stream,
            &proxy,
            &TargetAddr::Domain("api.anthropic.com".into(), 443),
        )
        .await
        .unwrap();

        client_stream.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 4];
        client_stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");
        srv.await.unwrap();

        // Verify SOCKS5 UDP header encode/decode roundtrip
        let mut udp_pkt = vec![0x00, 0x00, 0x00];
        encode_socks5_addr(
            &mut udp_pkt,
            &TargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
        )
        .unwrap();
        udp_pkt.extend_from_slice(b"hello-udp");

        let (target, hdr_len) = decode_socks5_udp_header(&udp_pkt).unwrap();
        assert_eq!(target.format_host_port(), "1.1.1.1:53");
        assert_eq!(&udp_pkt[hdr_len..], b"hello-udp");
    }

    #[tokio::test]
    async fn http_connect_with_basic_auth() {
        let (mut client_stream, mut server_stream) = tokio::io::duplex(4096);
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let n = server_stream.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.contains("CONNECT example.com:443 HTTP/1.1"));
            assert!(req.contains("Proxy-Authorization: Basic dXNlcjpwYXNz"));
            server_stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
        });

        let proxy = ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "test-http".into(),
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".into(),
            port: 8080,
            username: Some("user".into()),
            password: Some("pass".into()),
            udp_enabled: false,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };

        http_connect_handshake(
            &mut client_stream,
            &proxy,
            &TargetAddr::Domain("example.com".into(), 443),
        )
        .await
        .unwrap();
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn github_proxy_bridge_rejects_bad_auth_and_non_github_hosts() {
        let proxy = ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "test-http".into(),
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".into(),
            port: 1,
            username: Some("user".into()),
            password: Some("real-secret".into()),
            udp_enabled: false,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        let token = "test-bridge-token".to_string();
        let expected_auth = Arc::new(format!(
            "Basic {}",
            base64_encode(format!("antlane:{token}").as_bytes())
        ));

        // 1. Missing/bad auth -> 407
        let (mut c1, s1) = tokio::io::duplex(4096);
        let h1 = tokio::spawn(handle_github_bridge_conn(
            s1,
            proxy.clone(),
            expected_auth.clone(),
        ));
        c1.write_all(b"CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut buf1 = [0u8; 256];
        let n1 = c1.read(&mut buf1).await.unwrap();
        assert!(String::from_utf8_lossy(&buf1[..n1]).starts_with("HTTP/1.1 407"));
        h1.await.unwrap();

        // 2. Valid auth + non-GitHub host -> 403
        let (mut c2, s2) = tokio::io::duplex(4096);
        let h2 = tokio::spawn(handle_github_bridge_conn(
            s2,
            proxy,
            expected_auth,
        ));
        let auth = base64_encode(format!("antlane:{token}").as_bytes());
        let req2 = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
        );
        c2.write_all(req2.as_bytes()).await.unwrap();
        let mut buf2 = [0u8; 256];
        let n2 = c2.read(&mut buf2).await.unwrap();
        assert!(String::from_utf8_lossy(&buf2[..n2]).starts_with("HTTP/1.1 403"));
        h2.await.unwrap();
    }

    #[test]
    fn constant_time_eq_rejects_256_byte_length_difference() {
        let short = vec![0u8; 4];
        let long = vec![0u8; 260];
        assert!(!constant_time_eq(&short, &long));
        assert!(!constant_time_eq(&long, &short));
        assert!(constant_time_eq(&long, &long));
        assert!(constant_time_eq(b"Basic dGVzdA==", b"Basic dGVzdA=="));
        assert!(!constant_time_eq(b"Basic dGVzdA==", b"Basic dGVzdB=="));
    }

    #[tokio::test]
    async fn read_socks5_reply_preserves_domain_address() {
        let (mut client, mut server) = tokio::io::duplex(256);
        let srv = tokio::spawn(async move {
            let mut reply = vec![0x05, 0x00, 0x00, 0x03];
            let host = b"udp-relay.example.net";
            reply.push(host.len() as u8);
            reply.extend_from_slice(host);
            reply.extend_from_slice(&45678u16.to_be_bytes());
            server.write_all(&reply).await.unwrap();
        });

        let target = read_socks5_reply(&mut client).await.unwrap();
        assert_eq!(
            target,
            TargetAddr::Domain("udp-relay.example.net".to_string(), 45678)
        );
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn resolve_socks5_udp_relay_addr_resolves_domain_and_falls_back_for_unspecified_ip() {
        let control_peer: SocketAddr = "127.0.0.1:1080".parse().unwrap();

        let unspecified = resolve_socks5_udp_relay_addr(
            TargetAddr::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 12000),
            control_peer,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(unspecified, "127.0.0.1:12000".parse::<SocketAddr>().unwrap());

        let domain_resolved = resolve_socks5_udp_relay_addr(
            TargetAddr::Domain("localhost".to_string(), 13000),
            control_peer,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(domain_resolved.port(), 13000);
        assert!(domain_resolved.ip().is_loopback());
    }

    #[tokio::test]
    async fn http_probe_rejects_407_503_and_non_connect_servers_and_verifies_auth() {
        let mk_proxy = |user: Option<&str>, pass: Option<&str>, probe_target: Option<&str>| {
            ProxyServerConfig {
                id: Uuid::new_v4(),
                name: "http-probe".into(),
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".into(),
                port: 8080,
                username: user.map(str::to_string),
                password: pass.map(str::to_string),
                udp_enabled: false,
                probe_target: probe_target.map(str::to_string),
                tls: false,
                tls_server_name: None,
            }
        };

        for bad_resp in [
            "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
            "HTTP/1.1 503 Service Unavailable\r\n\r\n",
            "HTTP/1.1 502 Bad Gateway\r\n\r\n",
            "HTTP/1.1 403 Forbidden\r\n\r\n",
            "HTTP/1.1 405 Method Not Allowed\r\n\r\n",
        ] {
            let (mut c, mut s) = tokio::io::duplex(4096);
            let h = tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.starts_with(&format!("CONNECT {DEFAULT_HTTP_PROBE_TARGET} HTTP/1.1")));
                s.write_all(bad_resp.as_bytes()).await.unwrap();
            });
            let proxy = mk_proxy(Some("user"), Some("wrong"), None);
            assert!(probe_http_connect_stream(&mut c, &proxy).await.is_err());
            h.await.unwrap();
        }

        // Valid Basic auth with direct 200 Connection Established (no OPTIONS pre-flight) -> healthy
        let (mut c_ok, mut s_ok) = tokio::io::duplex(4096);
        let h_ok = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let n = s_ok.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with(&format!("CONNECT {DEFAULT_HTTP_PROBE_TARGET} HTTP/1.1")));
            assert!(req.contains("Proxy-Authorization: Basic dXNlcjpwYXNz"));
            assert!(!req.starts_with("OPTIONS "));
            s_ok.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
        });
        let valid_proxy = mk_proxy(Some("user"), Some("pass"), None);
        probe_http_connect_stream(&mut c_ok, &valid_proxy)
            .await
            .unwrap();
        h_ok.await.unwrap();

        // Allowlist enterprise proxy with custom per-proxy probe_target -> uses configured CONNECT target
        let (mut c_custom, mut s_custom) = tokio::io::duplex(4096);
        let h_custom = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let n = s_custom.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("CONNECT corp-api.internal:8443 HTTP/1.1"));
            assert!(req.contains("Host: corp-api.internal:8443"));
            s_custom
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
        });
        let corp_proxy = mk_proxy(None, None, Some("  corp-api.internal:8443  "));
        probe_http_connect_stream(&mut c_custom, &corp_proxy)
            .await
            .unwrap();
        h_custom.await.unwrap();
    }

    #[test]
    fn normalize_and_validate_probe_target_validates_host_port_and_rejects_injection() {
        assert_eq!(normalize_and_validate_probe_target(None).unwrap(), None);
        assert_eq!(normalize_and_validate_probe_target(Some("   ")).unwrap(), None);
        assert_eq!(
            normalize_and_validate_probe_target(Some("  corp.internal:443 ")).unwrap(),
            Some("corp.internal:443".into())
        );
        assert_eq!(
            normalize_and_validate_probe_target(Some("10.0.0.5:8443")).unwrap(),
            Some("10.0.0.5:8443".into())
        );
        assert_eq!(
            normalize_and_validate_probe_target(Some("[::1]:443")).unwrap(),
            Some("[::1]:443".into())
        );

        for invalid in [
            "corp.internal",
            "corp.internal:0",
            "corp.internal:abc",
            "https://corp.internal:443",
            "corp.internal:443\r\nInjected: 1",
            "corp internal:443",
            ":443",
        ] {
            assert!(
                normalize_and_validate_probe_target(Some(invalid)).is_err(),
                "expected {invalid:?} to fail validation"
            );
        }
    }

    #[test]
    fn tls_sni_and_socket_addr_helpers_handle_ipv6_and_custom_sni() {
        assert_eq!(format_proxy_socket_addr("::1", 443), "[::1]:443");
        assert_eq!(format_proxy_socket_addr(" [::1] ", 443), "[::1]:443");
        assert_eq!(
            format_proxy_socket_addr("proxy.example.com", 8443),
            "proxy.example.com:8443"
        );

        let with_custom_sni = ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "tls-sni".into(),
            protocol: ProxyProtocol::Http,
            host: "[2001:db8::1]".into(),
            port: 443,
            username: None,
            password: None,
            udp_enabled: false,
            probe_target: None,
            tls: true,
            tls_server_name: Some("  edge.example.com  ".into()),
        };
        assert_eq!(
            resolve_tls_server_name(&with_custom_sni).unwrap(),
            "edge.example.com"
        );

        let socks_ignores_custom_sni = ProxyServerConfig {
            protocol: ProxyProtocol::Socks5,
            host: "socks-host.example.com".into(),
            tls_server_name: Some("ignored-sni.example.com".into()),
            ..with_custom_sni.clone()
        };
        assert_eq!(
            resolve_tls_server_name(&socks_ignores_custom_sni).unwrap(),
            "socks-host.example.com"
        );

        let fallback_host = ProxyServerConfig {
            tls_server_name: None,
            host: " proxy.example.org ".into(),
            ..with_custom_sni
        };
        assert_eq!(
            resolve_tls_server_name(&fallback_host).unwrap(),
            "proxy.example.org"
        );
    }

    #[tokio::test]
    async fn tls_proxy_sends_client_hello_with_custom_sni_and_never_leaks_plaintext_credentials() {
        for protocol in [ProxyProtocol::Http, ProxyProtocol::Socks5] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (tx, rx) = tokio::sync::oneshot::channel::<Vec<u8>>();

            let server = tokio::spawn(async move {
                let (mut sock, _) = timeout(Duration::from_secs(3), listener.accept())
                    .await
                    .expect("timed out waiting for TLS proxy test connection")
                    .unwrap();
                let mut buf = vec![0u8; 2048];
                let n = timeout(Duration::from_secs(2), sock.read(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                buf.truncate(n);
                let _ = tx.send(buf);
                drop(sock);
            });

            let proxy = ProxyServerConfig {
                id: Uuid::new_v4(),
                name: "tls-test".into(),
                protocol,
                host: "127.0.0.1".into(),
                port,
                username: Some("alice".into()),
                password: Some("super-secret-pass".into()),
                udp_enabled: false,
                probe_target: None,
                tls: true,
                tls_server_name: if protocol == ProxyProtocol::Http {
                    Some("custom-sni.example.test".into())
                } else {
                    None
                },
            };

            let status = probe_proxy(&proxy).await;
            assert!(!status.healthy, "TLS handshake against closing dummy server must fail");

            let client_bytes = match timeout(Duration::from_secs(3), rx).await {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(e)) => {
                    server.abort();
                    panic!("server task dropped sender without capturing ClientHello: {e}");
                }
                Err(_) => {
                    server.abort();
                    panic!("timed out waiting for ClientHello bytes from proxy probe");
                }
            };
            server.await.unwrap();
            assert!(
                client_bytes.len() > 5 && client_bytes[0] == 0x16 && client_bytes[1] == 0x03,
                "expected TLS ClientHello record header for {protocol:?}, got: {:?}",
                &client_bytes[..client_bytes.len().min(16)]
            );
            if protocol == ProxyProtocol::Http {
                assert!(
                    client_bytes
                        .windows(b"custom-sni.example.test".len())
                        .any(|w| w == b"custom-sni.example.test"),
                    "expected SNI extension to carry custom-sni.example.test for HTTP+TLS"
                );
            }
            assert!(
                !client_bytes
                    .windows(b"super-secret-pass".len())
                    .any(|w| w == b"super-secret-pass"),
                "plaintext password must never appear before TLS handshake completes"
            );
            assert!(
                !client_bytes
                    .windows(b"CONNECT".len())
                    .any(|w| w == b"CONNECT"),
                "HTTP CONNECT must not be sent in plaintext before TLS handshake"
            );
            assert!(
                !client_bytes.starts_with(&[0x05, 0x02]),
                "SOCKS5 greeting must not be sent in plaintext before TLS handshake"
            );
        }
    }

    #[tokio::test]
    async fn socks5_udp_relay_wait_control_closed_wakes_on_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accept_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(sock);
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let (rx, watcher) = Socks5UdpRelay::spawn_control_watcher(ProxyStream::Plain(tcp));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = Socks5UdpRelay {
            control_closed_rx: rx,
            control_watcher: watcher,
            udp_socket: udp,
            relay_addr: addr,
        };

        timeout(Duration::from_secs(2), relay.wait_control_closed())
            .await
            .expect("wait_control_closed should wake when control socket closes");
        accept_task.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_udp_relay_control_watcher_closes_on_unexpected_data_flood() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accept_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let flood = vec![b'A'; MAX_UNEXPECTED_SOCKS5_CONTROL_BYTES + 256];
            let _ = sock.write_all(&flood).await;
            // Keep socket open briefly to prove closure came from the flood guard, not EOF
            tokio::time::sleep(Duration::from_millis(500)).await;
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let (rx, watcher) = Socks5UdpRelay::spawn_control_watcher(ProxyStream::Plain(tcp));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = Socks5UdpRelay {
            control_closed_rx: rx,
            control_watcher: watcher,
            udp_socket: udp,
            relay_addr: addr,
        };

        timeout(Duration::from_millis(350), relay.wait_control_closed())
            .await
            .expect("wait_control_closed should trip promptly when control channel floods");
        accept_task.await.unwrap();
    }
}
