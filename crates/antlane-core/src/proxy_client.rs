use antlane_common::{
    AiServiceProbeResult, AiServiceProbeStatus, ExitIpInfo, ExitIpNetworkType, MihomoMode,
    ProxyHealthStatus, ProxyProtocol, ProxyServerConfig,
};
use anyhow::{anyhow, Context, Result};
use flate2::read::GzDecoder;
use std::io::Read;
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

pub(crate) fn configure_tcp_keepalive(stream: &TcpStream) {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive);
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
    configure_tcp_keepalive(&tcp);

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

pub const SOCKS5_UDP_HEADER_MAX_LEN: usize = 264;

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
        self.send_to_with_buf(target, payload, &mut packet).await
    }

    pub async fn send_to_with_buf(
        &self,
        target: &TargetAddr,
        payload: &[u8],
        scratch: &mut Vec<u8>,
    ) -> Result<usize> {
        scratch.clear();
        scratch.reserve(32 + payload.len());
        scratch.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV=0, FRAG=0
        encode_socks5_addr(scratch, target)?;
        scratch.extend_from_slice(payload);
        Ok(self.udp_socket.send(scratch).await?)
    }

    pub async fn recv_from_into_raw(
        &self,
        raw_buf: &mut [u8],
    ) -> Result<(TargetAddr, std::ops::Range<usize>)> {
        let n = self.udp_socket.recv(raw_buf).await?;
        if n < 10 {
            return Err(anyhow!("SOCKS5 UDP datagram too short"));
        }
        let (target, header_len) = decode_socks5_udp_header(&raw_buf[..n])?;
        Ok((target, header_len..n))
    }

    pub async fn recv_from(&self, out_buf: &mut [u8]) -> Result<(TargetAddr, usize)> {
        let mut raw = vec![0u8; out_buf.len().saturating_add(SOCKS5_UDP_HEADER_MAX_LEN)];
        let (target, payload_range) = self.recv_from_into_raw(&mut raw).await?;
        let payload_len = payload_range.len();
        if payload_len > out_buf.len() {
            return Err(anyhow!("SOCKS5 UDP payload exceeds output buffer"));
        }
        out_buf[..payload_len].copy_from_slice(&raw[payload_range]);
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

const MAX_EXIT_IP_HEADER_BYTES: usize = 16 * 1024;
const MAX_GEMINI_HEADER_BYTES: usize = 128 * 1024;
const MAX_EXIT_IP_RESP_BYTES: usize = 64 * 1024;
const MAX_GEMINI_RAW_RESP_BYTES: usize = 1024 * 1024;
const MAX_GEMINI_DECOMPRESSED_BYTES: usize = 3 * 1024 * 1024;
const EXIT_IP_PROVIDER_TIMEOUT: Duration = Duration::from_millis(3500);
const EXIT_IP_TOTAL_TIMEOUT: Duration = Duration::from_secs(16);
const AI_TRACE_PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const AI_PROBE_TIMEOUT: Duration = Duration::from_secs(6);
const AI_BROWSER_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

#[derive(Debug, Clone, PartialEq, Eq)]
enum ChunkDecodeStatus {
    Complete(Vec<u8>),
    Incomplete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedHttpHeaders {
    status_code: u16,
    is_chunked: bool,
    content_length: Option<usize>,
    content_encoding: Option<String>,
    location: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FlexHttpResponse {
    status_code: u16,
    location: Option<String>,
    body: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
struct FlexHttpOptions<'a> {
    user_agent: &'a str,
    accept: &'a str,
    accept_encoding: &'a str,
    accept_language: Option<&'a str>,
    extra_headers: &'a [(&'a str, &'a str)],
    max_header_bytes: usize,
    max_raw_bytes: usize,
    max_decompressed_bytes: usize,
    allow_non_2xx: bool,
    allow_gzip: bool,
}

impl<'a> Default for FlexHttpOptions<'a> {
    fn default() -> Self {
        Self {
            user_agent: concat!("Antlane/", env!("CARGO_PKG_VERSION")),
            accept: "application/json, text/plain",
            accept_encoding: "identity",
            accept_language: None,
            extra_headers: &[],
            max_header_bytes: MAX_EXIT_IP_HEADER_BYTES,
            max_raw_bytes: MAX_EXIT_IP_RESP_BYTES,
            max_decompressed_bytes: MAX_EXIT_IP_RESP_BYTES,
            allow_non_2xx: false,
            allow_gzip: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedExitIp {
    ip: String,
    country: Option<String>,
    country_code: Option<String>,
    region: Option<String>,
    city: Option<String>,
    isp: Option<String>,
    asn: Option<u32>,
    organization: Option<String>,
    risk_score: Option<u8>,
    risk_provider: Option<String>,
    network_type: Option<ExitIpNetworkType>,
    is_native: Option<bool>,
}

fn sanitize_geo_text(input: Option<&str>, max_chars: usize) -> Option<String> {
    let raw = input?.trim();
    if raw.is_empty() {
        return None;
    }
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn sanitize_country_code(input: Option<&str>) -> Option<String> {
    let raw = input?.trim();
    if raw.len() != 2 || !raw.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let upper = raw.to_ascii_uppercase();
    if matches!(upper.as_str(), "XX" | "T1") {
        return None;
    }
    Some(upper)
}

fn validate_ip_string(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let addr: IpAddr = trimmed
        .parse()
        .map_err(|_| anyhow!("GeoIP provider returned invalid IP address '{trimmed}'"))?;
    Ok(addr.to_string())
}

fn try_decode_chunked_body_with_limit(raw: &[u8], max_bytes: usize) -> Result<ChunkDecodeStatus> {
    let mut out = Vec::new();
    let mut rest = raw;
    loop {
        let Some(crlf_pos) = rest.windows(2).position(|w| w == b"\r\n") else {
            return Ok(ChunkDecodeStatus::Incomplete);
        };
        let size_line = std::str::from_utf8(&rest[..crlf_pos])
            .map_err(|_| anyhow!("Invalid UTF-8 in chunk size header"))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| anyhow!("Invalid HTTP chunk length '{hex_part}'"))?;
        rest = &rest[crlf_pos + 2..];
        if chunk_len == 0 {
            if rest.starts_with(b"\r\n") || rest.windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(ChunkDecodeStatus::Complete(out));
            }
            return Ok(ChunkDecodeStatus::Incomplete);
        }
        if chunk_len > max_bytes || out.len().saturating_add(chunk_len) > max_bytes {
            return Err(anyhow!("Chunked response body exceeded limit"));
        }
        let needed = chunk_len
            .checked_add(2)
            .ok_or_else(|| anyhow!("HTTP chunk length overflow"))?;
        if rest.len() < needed {
            return Ok(ChunkDecodeStatus::Incomplete);
        }
        out.extend_from_slice(&rest[..chunk_len]);
        if &rest[chunk_len..needed] != b"\r\n" {
            return Err(anyhow!("Malformed HTTP chunk terminator"));
        }
        rest = &rest[needed..];
    }
}

fn decode_chunked_body_with_limit(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    match try_decode_chunked_body_with_limit(raw, max_bytes)? {
        ChunkDecodeStatus::Complete(bytes) => Ok(bytes),
        ChunkDecodeStatus::Incomplete => Err(anyhow!("Malformed or truncated HTTP chunked response")),
    }
}

#[cfg(test)]
fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>> {
    decode_chunked_body_with_limit(raw, MAX_EXIT_IP_RESP_BYTES)
}

fn parse_http_headers_flex(
    header_bytes: &[u8],
    host: &str,
    max_raw_bytes: usize,
    allow_non_2xx: bool,
    allow_gzip: bool,
) -> Result<ParsedHttpHeaders> {
    let header_str =
        std::str::from_utf8(header_bytes).map_err(|_| anyhow!("Non-UTF8 HTTP headers from {host}"))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("Invalid HTTP status line from {host}: {status_line}"))?;
    if !allow_non_2xx && !(200..300).contains(&status_code) {
        return Err(anyhow!("HTTP {status_code} from {host}"));
    }

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    let mut content_encoding: Option<String> = None;
    let mut location: Option<String> = None;
    for line in lines {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let header_name = name.trim();
        let header_val = val.trim();
        if header_name.eq_ignore_ascii_case("transfer-encoding")
            && header_val.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        } else if header_name.eq_ignore_ascii_case("content-length") {
            let parsed_len = header_val
                .parse::<usize>()
                .map_err(|_| anyhow!("Invalid Content-Length '{header_val}' from {host}"))?;
            if parsed_len > max_raw_bytes {
                return Err(anyhow!(
                    "Content-Length {parsed_len} from {host} exceeded {max_raw_bytes} byte limit"
                ));
            }
            content_length = Some(parsed_len);
        } else if header_name.eq_ignore_ascii_case("content-encoding")
            && !header_val.is_empty()
            && !header_val.eq_ignore_ascii_case("identity")
        {
            if allow_gzip && header_val.eq_ignore_ascii_case("gzip") {
                content_encoding = Some("gzip".to_string());
            } else {
                return Err(anyhow!(
                    "Unsupported Content-Encoding '{header_val}' from {host}"
                ));
            }
        } else if header_name.eq_ignore_ascii_case("location") && !header_val.is_empty() {
            location = Some(header_val.to_string());
        }
    }

    Ok(ParsedHttpHeaders {
        status_code,
        is_chunked,
        content_length,
        content_encoding,
        location,
    })
}

fn finalize_http_body(
    host: &str,
    hdrs: &ParsedHttpHeaders,
    raw_body: Vec<u8>,
    max_decompressed_bytes: usize,
) -> Result<FlexHttpResponse> {
    let body = if hdrs.content_encoding.as_deref() == Some("gzip") {
        let mut decoder = GzDecoder::new(&raw_body[..]).take(max_decompressed_bytes as u64 + 1);
        let mut decompressed = Vec::new();
        decoder
            .read_to_end(&mut decompressed)
            .with_context(|| format!("Failed decompressing gzip response from {host}"))?;
        if decompressed.len() > max_decompressed_bytes {
            return Err(anyhow!(
                "Decompressed HTTP response from {host} exceeded {max_decompressed_bytes} byte limit"
            ));
        }
        decompressed
    } else {
        raw_body
    };

    Ok(FlexHttpResponse {
        status_code: hdrs.status_code,
        location: hdrs.location.clone(),
        body,
    })
}

async fn read_http_response_flex_from_stream<S: AsyncRead + Unpin>(
    stream: &mut S,
    host: &str,
    deadline: TokioInstant,
    max_header_bytes: usize,
    max_raw_bytes: usize,
    max_decompressed_bytes: usize,
    allow_non_2xx: bool,
    allow_gzip: bool,
) -> Result<FlexHttpResponse> {
    let mut raw = Vec::with_capacity(2048);
    let mut buf = [0u8; 16384];
    let mut parsed_headers: Option<(usize, ParsedHttpHeaders)> = None;

    loop {
        if let Some((body_start, ref hdrs)) = parsed_headers {
            let body_slice = &raw[body_start..];
            if hdrs.is_chunked {
                if let ChunkDecodeStatus::Complete(bytes) =
                    try_decode_chunked_body_with_limit(body_slice, max_raw_bytes)?
                {
                    return finalize_http_body(host, hdrs, bytes, max_decompressed_bytes);
                }
            } else if let Some(expected_len) = hdrs.content_length {
                if body_slice.len() >= expected_len {
                    let bytes = body_slice[..expected_len].to_vec();
                    return finalize_http_body(host, hdrs, bytes, max_decompressed_bytes);
                }
            }
        }

        let n = timeout_at(deadline, stream.read(&mut buf))
            .await
            .context("Timed out reading GeoIP HTTP response")??;
        if n == 0 {
            let Some((body_start, hdrs)) = parsed_headers else {
                return Err(anyhow!(
                    "Malformed HTTP response from {host}: missing header terminator"
                ));
            };
            let body_slice = &raw[body_start..];
            let body_bytes = if hdrs.is_chunked {
                decode_chunked_body_with_limit(body_slice, max_raw_bytes)?
            } else if let Some(expected_len) = hdrs.content_length {
                if body_slice.len() < expected_len {
                    return Err(anyhow!(
                        "Truncated HTTP response from {host}: got {} of {expected_len} bytes",
                        body_slice.len()
                    ));
                }
                body_slice[..expected_len].to_vec()
            } else {
                body_slice.to_vec()
            };
            return finalize_http_body(host, &hdrs, body_bytes, max_decompressed_bytes);
        }

        if raw.len().saturating_add(n) > max_raw_bytes {
            return Err(anyhow!(
                "GeoIP HTTP response exceeded {max_raw_bytes} byte limit"
            ));
        }
        raw.extend_from_slice(&buf[..n]);

        if parsed_headers.is_none() {
            if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                if hdr_end > max_header_bytes {
                    return Err(anyhow!(
                        "HTTP response headers from {host} exceeded {max_header_bytes} byte limit"
                    ));
                }
                let hdrs = parse_http_headers_flex(
                    &raw[..hdr_end],
                    host,
                    max_raw_bytes,
                    allow_non_2xx,
                    allow_gzip,
                )?;
                parsed_headers = Some((hdr_end + 4, hdrs));
            } else if raw.len() > max_header_bytes.saturating_add(3) {
                return Err(anyhow!(
                    "HTTP response headers from {host} exceeded {max_header_bytes} byte limit"
                ));
            }
        }
    }
}

#[cfg(test)]
async fn read_http_response_body_until<S: AsyncRead + Unpin>(
    stream: &mut S,
    host: &str,
    deadline: TokioInstant,
) -> Result<String> {
    let resp = read_http_response_flex_from_stream(
        stream,
        host,
        deadline,
        MAX_EXIT_IP_HEADER_BYTES,
        MAX_EXIT_IP_RESP_BYTES,
        MAX_EXIT_IP_RESP_BYTES,
        false,
        false,
    )
    .await?;
    String::from_utf8(resp.body).map_err(|_| anyhow!("Non-UTF8 response body from {host}"))
}

fn parse_asn_value(val: &serde_json::Value) -> Option<u32> {
    if let Some(n) = val.as_u64() {
        return u32::try_from(n).ok();
    }
    let s = val.as_str()?.trim();
    let stripped = s
        .strip_prefix("AS")
        .or_else(|| s.strip_prefix("as"))
        .unwrap_or(s)
        .trim();
    stripped.parse::<u32>().ok()
}

fn parse_risk_score(val: Option<&serde_json::Value>) -> Option<u8> {
    let v = val?;
    if let Some(n) = v.as_u64() {
        return Some(n.min(100) as u8);
    }
    if let Some(n) = v.as_i64() {
        return Some(n.clamp(0, 100) as u8);
    }
    if let Some(f) = v.as_f64() {
        if f.is_finite() {
            return Some(f.round().clamp(0.0, 100.0) as u8);
        }
    }
    None
}

fn parse_ippure_info(body: &str) -> Result<ParsedExitIp> {
    let v: serde_json::Value =
        serde_json::from_str(body.trim()).context("Invalid JSON from my.ippure.com")?;
    let ip_str = v
        .get("ip")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("Missing 'ip' in my.ippure.com response"))?;
    let ip = validate_ip_string(ip_str)?;
    let country_raw = v.get("country").and_then(|x| x.as_str());
    let country_code = sanitize_country_code(
        v.get("countryCode")
            .or_else(|| v.get("country_code"))
            .and_then(|x| x.as_str()),
    )
    .or_else(|| sanitize_country_code(country_raw));
    let asn = v.get("asn").and_then(parse_asn_value);
    let organization = sanitize_geo_text(
        v.get("asOrganization")
            .or_else(|| v.get("organization"))
            .or_else(|| v.get("org"))
            .and_then(|x| x.as_str()),
        120,
    );
    let isp = sanitize_geo_text(v.get("isp").and_then(|x| x.as_str()), 120)
        .or_else(|| organization.clone());
    let risk_score = parse_risk_score(v.get("fraudScore"));
    let risk_provider = risk_score.map(|_| "IPPure".to_string());
    let is_residential = v.get("isResidential").and_then(|x| x.as_bool());
    let is_mobile = v
        .get("isMobile")
        .or_else(|| v.get("is_mobile"))
        .and_then(|x| x.as_bool());
    let is_datacenter = v
        .get("isDataCenter")
        .or_else(|| v.get("isDatacenter"))
        .and_then(|x| x.as_bool());
    let network_type = if is_residential == Some(true) {
        Some(ExitIpNetworkType::Residential)
    } else if is_mobile == Some(true) {
        Some(ExitIpNetworkType::Mobile)
    } else if is_datacenter == Some(true) {
        Some(ExitIpNetworkType::Datacenter)
    } else if is_residential == Some(false)
        || is_mobile == Some(false)
        || is_datacenter == Some(false)
    {
        Some(ExitIpNetworkType::Unknown)
    } else {
        None
    };
    let is_native = v.get("isBroadcast").and_then(|x| x.as_bool()).map(|b| !b);

    Ok(ParsedExitIp {
        ip,
        country: sanitize_geo_text(country_raw, 80),
        country_code,
        region: sanitize_geo_text(
            v.get("region")
                .or_else(|| v.get("regionName"))
                .and_then(|x| x.as_str()),
            80,
        ),
        city: sanitize_geo_text(v.get("city").and_then(|x| x.as_str()), 80),
        isp,
        asn,
        organization,
        risk_score,
        risk_provider,
        network_type,
        is_native,
    })
}

fn parse_ipquery_info(body: &str) -> Result<ParsedExitIp> {
    let v: serde_json::Value =
        serde_json::from_str(body.trim()).context("Invalid JSON from api.ipquery.io")?;
    let ip_str = v
        .get("ip")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("Missing 'ip' in api.ipquery.io response"))?;
    let ip = validate_ip_string(ip_str)?;
    let loc = v.get("location");
    let isp_obj = v.get("isp");
    let risk_obj = v.get("risk");

    let asn = isp_obj.and_then(|i| i.get("asn")).and_then(parse_asn_value);
    let risk_score = parse_risk_score(risk_obj.and_then(|r| r.get("risk_score")));
    let risk_provider = risk_score.map(|_| "ipquery.io".to_string());
    let is_mobile = risk_obj
        .and_then(|r| r.get("is_mobile"))
        .and_then(|x| x.as_bool());
    let is_datacenter = risk_obj
        .and_then(|r| r.get("is_datacenter"))
        .and_then(|x| x.as_bool());
    let network_type = if is_mobile == Some(true) {
        Some(ExitIpNetworkType::Mobile)
    } else if is_datacenter == Some(true) {
        Some(ExitIpNetworkType::Datacenter)
    } else if is_mobile == Some(false) || is_datacenter == Some(false) {
        Some(ExitIpNetworkType::Unknown)
    } else {
        None
    };

    Ok(ParsedExitIp {
        ip,
        country: sanitize_geo_text(
            loc.and_then(|l| l.get("country")).and_then(|x| x.as_str()),
            80,
        ),
        country_code: sanitize_country_code(
            loc.and_then(|l| l.get("country_code"))
                .and_then(|x| x.as_str()),
        ),
        region: sanitize_geo_text(
            loc.and_then(|l| l.get("state")).and_then(|x| x.as_str()),
            80,
        ),
        city: sanitize_geo_text(
            loc.and_then(|l| l.get("city")).and_then(|x| x.as_str()),
            80,
        ),
        isp: sanitize_geo_text(
            isp_obj.and_then(|i| i.get("isp")).and_then(|x| x.as_str()),
            120,
        ),
        asn,
        organization: sanitize_geo_text(
            isp_obj.and_then(|i| i.get("org")).and_then(|x| x.as_str()),
            120,
        ),
        risk_score,
        risk_provider,
        network_type,
        is_native: None,
    })
}

fn parse_ipsb_geoip(body: &str) -> Result<ParsedExitIp> {
    let v: serde_json::Value =
        serde_json::from_str(body.trim()).context("Invalid JSON from api.ip.sb")?;
    let ip_str = v
        .get("ip")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("Missing 'ip' in api.ip.sb response"))?;
    let ip = validate_ip_string(ip_str)?;
    let asn = v
        .get("asn")
        .and_then(|x| x.as_u64())
        .and_then(|n| u32::try_from(n).ok());
    Ok(ParsedExitIp {
        ip,
        country: sanitize_geo_text(v.get("country").and_then(|x| x.as_str()), 80),
        country_code: sanitize_country_code(v.get("country_code").and_then(|x| x.as_str())),
        region: sanitize_geo_text(v.get("region").and_then(|x| x.as_str()), 80),
        city: sanitize_geo_text(v.get("city").and_then(|x| x.as_str()), 80),
        isp: sanitize_geo_text(v.get("isp").and_then(|x| x.as_str()), 120),
        asn,
        organization: sanitize_geo_text(v.get("organization").and_then(|x| x.as_str()), 120),
        risk_score: None,
        risk_provider: None,
        network_type: None,
        is_native: None,
    })
}

fn parse_ipwhois_geoip(body: &str) -> Result<ParsedExitIp> {
    let v: serde_json::Value =
        serde_json::from_str(body.trim()).context("Invalid JSON from ipwho.is")?;
    if v.get("success").and_then(|x| x.as_bool()) == Some(false) {
        let msg = sanitize_geo_text(v.get("message").and_then(|x| x.as_str()), 120)
            .unwrap_or_else(|| "lookup failed".to_string());
        return Err(anyhow!("ipwho.is returned error: {msg}"));
    }
    let ip_str = v
        .get("ip")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("Missing 'ip' in ipwho.is response"))?;
    let ip = validate_ip_string(ip_str)?;
    let conn = v.get("connection");
    let asn = conn
        .and_then(|c| c.get("asn"))
        .and_then(|x| x.as_u64())
        .and_then(|n| u32::try_from(n).ok());
    Ok(ParsedExitIp {
        ip,
        country: sanitize_geo_text(v.get("country").and_then(|x| x.as_str()), 80),
        country_code: sanitize_country_code(v.get("country_code").and_then(|x| x.as_str())),
        region: sanitize_geo_text(v.get("region").and_then(|x| x.as_str()), 80),
        city: sanitize_geo_text(v.get("city").and_then(|x| x.as_str()), 80),
        isp: sanitize_geo_text(conn.and_then(|c| c.get("isp")).and_then(|x| x.as_str()), 120),
        asn,
        organization: sanitize_geo_text(
            conn.and_then(|c| c.get("org")).and_then(|x| x.as_str()),
            120,
        ),
        risk_score: None,
        risk_provider: None,
        network_type: None,
        is_native: None,
    })
}

fn parse_cloudflare_trace(body: &str) -> Result<ParsedExitIp> {
    let mut ip_raw: Option<&str> = None;
    let mut loc_raw: Option<&str> = None;
    for line in body.lines() {
        if let Some(val) = line.strip_prefix("ip=") {
            ip_raw = Some(val.trim());
        } else if let Some(val) = line.strip_prefix("loc=") {
            loc_raw = Some(val.trim());
        }
    }
    let ip = validate_ip_string(
        ip_raw.ok_or_else(|| anyhow!("Missing 'ip=' in Cloudflare trace response"))?,
    )?;
    Ok(ParsedExitIp {
        ip,
        country: None,
        country_code: sanitize_country_code(loc_raw),
        region: None,
        city: None,
        isp: None,
        asn: None,
        organization: None,
        risk_score: None,
        risk_provider: None,
        network_type: None,
        is_native: None,
    })
}

async fn https_get_over_proxy_flex_until(
    proxy: &ProxyServerConfig,
    host: &str,
    path: &str,
    deadline: TokioInstant,
    opts: &FlexHttpOptions<'_>,
) -> Result<FlexHttpResponse> {
    let remaining = deadline.saturating_duration_since(TokioInstant::now());
    if remaining.is_zero() {
        return Err(anyhow!("Exit IP request timed out before connecting"));
    }
    let tunnel = connect_via_proxy(proxy, &TargetAddr::Domain(host.to_string(), 443), remaining)
        .await
        .with_context(|| format!("Failed tunneling HTTPS to {host}:443"))?;

    let native_connector = native_tls::TlsConnector::builder()
        .build()
        .context("Failed creating TLS connector")?;
    let tls_connector = tokio_native_tls::TlsConnector::from(native_connector);
    let mut tls_stream = timeout_at(deadline, tls_connector.connect(host, tunnel))
        .await
        .with_context(|| format!("TLS handshake to {host} timed out"))?
        .with_context(|| format!("TLS handshake to {host} failed"))?;

    let lang_hdr = opts
        .accept_language
        .map(|l| format!("Accept-Language: {l}\r\n"))
        .unwrap_or_default();
    let mut extra_hdrs = String::new();
    for (name, val) in opts.extra_headers {
        extra_hdrs.push_str(name);
        extra_hdrs.push_str(": ");
        extra_hdrs.push_str(val);
        extra_hdrs.push_str("\r\n");
    }
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {}\r\nAccept: {}\r\n{}{}Accept-Encoding: {}\r\nConnection: close\r\n\r\n",
        opts.user_agent, opts.accept, lang_hdr, extra_hdrs, opts.accept_encoding
    );
    timeout_at(deadline, tls_stream.write_all(req.as_bytes()))
        .await
        .context("Timed out writing HTTP request")??;
    timeout_at(deadline, tls_stream.flush())
        .await
        .context("Timed out flushing HTTP request")??;

    read_http_response_flex_from_stream(
        &mut tls_stream,
        host,
        deadline,
        opts.max_header_bytes,
        opts.max_raw_bytes,
        opts.max_decompressed_bytes,
        opts.allow_non_2xx,
        opts.allow_gzip,
    )
    .await
}

async fn https_get_over_proxy_until(
    proxy: &ProxyServerConfig,
    host: &str,
    path: &str,
    deadline: TokioInstant,
) -> Result<String> {
    let resp = https_get_over_proxy_flex_until(
        proxy,
        host,
        path,
        deadline,
        &FlexHttpOptions::default(),
    )
    .await?;
    String::from_utf8(resp.body).map_err(|_| anyhow!("Non-UTF8 response body from {host}"))
}

async fn https_get_over_proxy(
    proxy: &ProxyServerConfig,
    host: &str,
    path: &str,
    req_timeout: Duration,
) -> Result<String> {
    https_get_over_proxy_until(proxy, host, path, TokioInstant::now() + req_timeout).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AiRegionPolicy {
    Supported,
    Unsupported,
    Unknown,
}

fn is_shared_supported_country(cc: &str) -> bool {
    matches!(
        cc,
        "AD" | "AE"
            | "AG"
            | "AL"
            | "AM"
            | "AO"
            | "AR"
            | "AS"
            | "AT"
            | "AU"
            | "AZ"
            | "BA"
            | "BB"
            | "BD"
            | "BE"
            | "BF"
            | "BG"
            | "BH"
            | "BI"
            | "BJ"
            | "BN"
            | "BO"
            | "BR"
            | "BS"
            | "BT"
            | "BW"
            | "BZ"
            | "CA"
            | "CD"
            | "CF"
            | "CG"
            | "CH"
            | "CI"
            | "CL"
            | "CM"
            | "CO"
            | "CR"
            | "CV"
            | "CY"
            | "CZ"
            | "DE"
            | "DJ"
            | "DK"
            | "DM"
            | "DO"
            | "DZ"
            | "EC"
            | "EE"
            | "EG"
            | "ER"
            | "ES"
            | "ET"
            | "FI"
            | "FJ"
            | "FM"
            | "FR"
            | "GA"
            | "GB"
            | "GD"
            | "GE"
            | "GH"
            | "GM"
            | "GN"
            | "GQ"
            | "GR"
            | "GT"
            | "GU"
            | "GW"
            | "GY"
            | "HN"
            | "HR"
            | "HT"
            | "HU"
            | "ID"
            | "IE"
            | "IL"
            | "IN"
            | "IQ"
            | "IS"
            | "IT"
            | "JM"
            | "JO"
            | "JP"
            | "KE"
            | "KG"
            | "KH"
            | "KI"
            | "KM"
            | "KN"
            | "KR"
            | "KW"
            | "KZ"
            | "LA"
            | "LB"
            | "LC"
            | "LI"
            | "LK"
            | "LR"
            | "LS"
            | "LT"
            | "LU"
            | "LV"
            | "LY"
            | "MA"
            | "MC"
            | "MD"
            | "ME"
            | "MG"
            | "MH"
            | "MK"
            | "ML"
            | "MN"
            | "MP"
            | "MR"
            | "MT"
            | "MU"
            | "MV"
            | "MW"
            | "MX"
            | "MY"
            | "MZ"
            | "NA"
            | "NE"
            | "NG"
            | "NI"
            | "NL"
            | "NO"
            | "NP"
            | "NR"
            | "NZ"
            | "OM"
            | "PA"
            | "PE"
            | "PG"
            | "PH"
            | "PK"
            | "PL"
            | "PR"
            | "PS"
            | "PT"
            | "PW"
            | "PY"
            | "QA"
            | "RO"
            | "RS"
            | "RW"
            | "SA"
            | "SB"
            | "SC"
            | "SD"
            | "SE"
            | "SG"
            | "SI"
            | "SK"
            | "SL"
            | "SM"
            | "SN"
            | "SO"
            | "SR"
            | "SS"
            | "ST"
            | "SV"
            | "SZ"
            | "TD"
            | "TG"
            | "TH"
            | "TJ"
            | "TL"
            | "TM"
            | "TN"
            | "TO"
            | "TR"
            | "TT"
            | "TV"
            | "TW"
            | "TZ"
            | "UA"
            | "UG"
            | "US"
            | "UY"
            | "UZ"
            | "VA"
            | "VC"
            | "VI"
            | "VN"
            | "VU"
            | "WS"
            | "ZA"
            | "ZM"
            | "ZW"
    )
}

fn is_supported_sovereign_territory(cc: &str) -> bool {
    matches!(
        cc,
        // UK Overseas Territories & Crown Dependencies
        "AI" | "BM"
            | "FK"
            | "GG"
            | "GI"
            | "IM"
            | "JE"
            | "KY"
            | "MS"
            | "PN"
            | "SH"
            | "TC"
            | "VG"
            // Kingdom of Denmark
            | "FO"
            | "GL"
            // Kingdom of the Netherlands
            | "AW"
            | "BQ"
            | "CW"
            | "SX"
            // French Overseas Territories / Collectivities
            | "BL"
            | "GF"
            | "GP"
            | "MF"
            | "MQ"
            | "NC"
            | "PF"
            | "PM"
            | "RE"
            | "WF"
            | "YT"
            // Finland / Australia / New Zealand territories
            | "AX"
            | "CC"
            | "CK"
            | "CX"
            | "NF"
            | "NU"
            | "TK"
    )
}

fn openai_region_policy(cc: &str) -> AiRegionPolicy {
    if matches!(
        cc,
        "BY" | "CN" | "CU" | "HK" | "IR" | "KP" | "MO" | "RU" | "SY" | "VE"
    ) {
        AiRegionPolicy::Unsupported
    } else if is_shared_supported_country(cc)
        || matches!(cc, "AF" | "MM" | "YE" | "AW" | "BM" | "FO" | "GL" | "KY")
    {
        AiRegionPolicy::Supported
    } else {
        AiRegionPolicy::Unknown
    }
}

fn anthropic_region_policy(cc: &str) -> AiRegionPolicy {
    if matches!(
        cc,
        "AF" | "BY" | "CN" | "CU" | "HK" | "IR" | "KP" | "MM" | "MO" | "RU" | "SY" | "VE" | "YE"
    ) {
        AiRegionPolicy::Unsupported
    } else if is_shared_supported_country(cc) || is_supported_sovereign_territory(cc) {
        AiRegionPolicy::Supported
    } else {
        AiRegionPolicy::Unknown
    }
}

fn gemini_region_policy(cc: &str) -> AiRegionPolicy {
    // Matches Google's official "Where you can use the Gemini web app" list
    // (https://support.google.com/gemini/answer/13575153?hl=en):
    // Mainland China (CN) is Workspace-only; AF/BY/CU/IR/KP/RU/SY are unsupported.
    if matches!(cc, "AF" | "BY" | "CN" | "CU" | "IR" | "KP" | "RU" | "SY") {
        AiRegionPolicy::Unsupported
    } else if is_shared_supported_country(cc)
        || is_supported_sovereign_territory(cc)
        || matches!(
            cc,
            "AQ" | "EH"
                | "GS"
                | "HK"
                | "HM"
                | "IO"
                | "MM"
                | "MO"
                | "SJ"
                | "TF"
                | "UM"
                | "VE"
                | "XK"
                | "YE"
        )
    {
        AiRegionPolicy::Supported
    } else {
        AiRegionPolicy::Unknown
    }
}

fn iso_alpha3_to_alpha2(code: &str) -> Option<&'static str> {
    match code {
        "ABW" => Some("AW"),
        "AFG" => Some("AF"),
        "AGO" => Some("AO"),
        "AIA" => Some("AI"),
        "ALA" => Some("AX"),
        "ALB" => Some("AL"),
        "AND" => Some("AD"),
        "ARE" => Some("AE"),
        "ARG" => Some("AR"),
        "ARM" => Some("AM"),
        "ASM" => Some("AS"),
        "ATA" => Some("AQ"),
        "ATF" => Some("TF"),
        "ATG" => Some("AG"),
        "AUS" => Some("AU"),
        "AUT" => Some("AT"),
        "AZE" => Some("AZ"),
        "BDI" => Some("BI"),
        "BEL" => Some("BE"),
        "BEN" => Some("BJ"),
        "BES" => Some("BQ"),
        "BFA" => Some("BF"),
        "BGD" => Some("BD"),
        "BGR" => Some("BG"),
        "BHR" => Some("BH"),
        "BHS" => Some("BS"),
        "BIH" => Some("BA"),
        "BLM" => Some("BL"),
        "BLR" => Some("BY"),
        "BLZ" => Some("BZ"),
        "BMU" => Some("BM"),
        "BOL" => Some("BO"),
        "BRA" => Some("BR"),
        "BRB" => Some("BB"),
        "BRN" => Some("BN"),
        "BTN" => Some("BT"),
        "BVT" => Some("BV"),
        "BWA" => Some("BW"),
        "CAF" => Some("CF"),
        "CAN" => Some("CA"),
        "CCK" => Some("CC"),
        "CHE" => Some("CH"),
        "CHL" => Some("CL"),
        "CHN" => Some("CN"),
        "CIV" => Some("CI"),
        "CMR" => Some("CM"),
        "COD" => Some("CD"),
        "COG" => Some("CG"),
        "COK" => Some("CK"),
        "COL" => Some("CO"),
        "COM" => Some("KM"),
        "CPV" => Some("CV"),
        "CRI" => Some("CR"),
        "CUB" => Some("CU"),
        "CUW" => Some("CW"),
        "CXR" => Some("CX"),
        "CYM" => Some("KY"),
        "CYP" => Some("CY"),
        "CZE" => Some("CZ"),
        "DEU" => Some("DE"),
        "DJI" => Some("DJ"),
        "DMA" => Some("DM"),
        "DNK" => Some("DK"),
        "DOM" => Some("DO"),
        "DZA" => Some("DZ"),
        "ECU" => Some("EC"),
        "EGY" => Some("EG"),
        "ERI" => Some("ER"),
        "ESH" => Some("EH"),
        "ESP" => Some("ES"),
        "EST" => Some("EE"),
        "ETH" => Some("ET"),
        "FIN" => Some("FI"),
        "FJI" => Some("FJ"),
        "FLK" => Some("FK"),
        "FRA" => Some("FR"),
        "FRO" => Some("FO"),
        "FSM" => Some("FM"),
        "GAB" => Some("GA"),
        "GBR" => Some("GB"),
        "GEO" => Some("GE"),
        "GGY" => Some("GG"),
        "GHA" => Some("GH"),
        "GIB" => Some("GI"),
        "GIN" => Some("GN"),
        "GLP" => Some("GP"),
        "GMB" => Some("GM"),
        "GNB" => Some("GW"),
        "GNQ" => Some("GQ"),
        "GRC" => Some("GR"),
        "GRD" => Some("GD"),
        "GRL" => Some("GL"),
        "GTM" => Some("GT"),
        "GUF" => Some("GF"),
        "GUM" => Some("GU"),
        "GUY" => Some("GY"),
        "HKG" => Some("HK"),
        "HMD" => Some("HM"),
        "HND" => Some("HN"),
        "HRV" => Some("HR"),
        "HTI" => Some("HT"),
        "HUN" => Some("HU"),
        "IDN" => Some("ID"),
        "IMN" => Some("IM"),
        "IND" => Some("IN"),
        "IOT" => Some("IO"),
        "IRL" => Some("IE"),
        "IRN" => Some("IR"),
        "IRQ" => Some("IQ"),
        "ISL" => Some("IS"),
        "ISR" => Some("IL"),
        "ITA" => Some("IT"),
        "JAM" => Some("JM"),
        "JEY" => Some("JE"),
        "JOR" => Some("JO"),
        "JPN" => Some("JP"),
        "KAZ" => Some("KZ"),
        "KEN" => Some("KE"),
        "KGZ" => Some("KG"),
        "KHM" => Some("KH"),
        "KIR" => Some("KI"),
        "KNA" => Some("KN"),
        "KOR" => Some("KR"),
        "KWT" => Some("KW"),
        "LAO" => Some("LA"),
        "LBN" => Some("LB"),
        "LBR" => Some("LR"),
        "LBY" => Some("LY"),
        "LCA" => Some("LC"),
        "LIE" => Some("LI"),
        "LKA" => Some("LK"),
        "LSO" => Some("LS"),
        "LTU" => Some("LT"),
        "LUX" => Some("LU"),
        "LVA" => Some("LV"),
        "MAC" => Some("MO"),
        "MAF" => Some("MF"),
        "MAR" => Some("MA"),
        "MCO" => Some("MC"),
        "MDA" => Some("MD"),
        "MDG" => Some("MG"),
        "MDV" => Some("MV"),
        "MEX" => Some("MX"),
        "MHL" => Some("MH"),
        "MKD" => Some("MK"),
        "MLI" => Some("ML"),
        "MLT" => Some("MT"),
        "MMR" => Some("MM"),
        "MNE" => Some("ME"),
        "MNG" => Some("MN"),
        "MNP" => Some("MP"),
        "MOZ" => Some("MZ"),
        "MRT" => Some("MR"),
        "MSR" => Some("MS"),
        "MTQ" => Some("MQ"),
        "MUS" => Some("MU"),
        "MWI" => Some("MW"),
        "MYS" => Some("MY"),
        "MYT" => Some("YT"),
        "NAM" => Some("NA"),
        "NCL" => Some("NC"),
        "NER" => Some("NE"),
        "NFK" => Some("NF"),
        "NGA" => Some("NG"),
        "NIC" => Some("NI"),
        "NIU" => Some("NU"),
        "NLD" => Some("NL"),
        "NOR" => Some("NO"),
        "NPL" => Some("NP"),
        "NRU" => Some("NR"),
        "NZL" => Some("NZ"),
        "OMN" => Some("OM"),
        "PAK" => Some("PK"),
        "PAN" => Some("PA"),
        "PCN" => Some("PN"),
        "PER" => Some("PE"),
        "PHL" => Some("PH"),
        "PLW" => Some("PW"),
        "PNG" => Some("PG"),
        "POL" => Some("PL"),
        "PRI" => Some("PR"),
        "PRK" => Some("KP"),
        "PRT" => Some("PT"),
        "PRY" => Some("PY"),
        "PSE" => Some("PS"),
        "PYF" => Some("PF"),
        "QAT" => Some("QA"),
        "REU" => Some("RE"),
        "ROU" => Some("RO"),
        "RUS" => Some("RU"),
        "RWA" => Some("RW"),
        "SAU" => Some("SA"),
        "SDN" => Some("SD"),
        "SEN" => Some("SN"),
        "SGP" => Some("SG"),
        "SGS" => Some("GS"),
        "SHN" => Some("SH"),
        "SJM" => Some("SJ"),
        "SLB" => Some("SB"),
        "SLE" => Some("SL"),
        "SLV" => Some("SV"),
        "SMR" => Some("SM"),
        "SOM" => Some("SO"),
        "SPM" => Some("PM"),
        "SRB" => Some("RS"),
        "SSD" => Some("SS"),
        "STP" => Some("ST"),
        "SUR" => Some("SR"),
        "SVK" => Some("SK"),
        "SVN" => Some("SI"),
        "SWE" => Some("SE"),
        "SWZ" => Some("SZ"),
        "SXM" => Some("SX"),
        "SYC" => Some("SC"),
        "SYR" => Some("SY"),
        "TCA" => Some("TC"),
        "TCD" => Some("TD"),
        "TGO" => Some("TG"),
        "THA" => Some("TH"),
        "TJK" => Some("TJ"),
        "TKL" => Some("TK"),
        "TKM" => Some("TM"),
        "TLS" => Some("TL"),
        "TON" => Some("TO"),
        "TTO" => Some("TT"),
        "TUN" => Some("TN"),
        "TUR" => Some("TR"),
        "TUV" => Some("TV"),
        "TWN" => Some("TW"),
        "TZA" => Some("TZ"),
        "UGA" => Some("UG"),
        "UKR" => Some("UA"),
        "UMI" => Some("UM"),
        "URY" => Some("UY"),
        "USA" => Some("US"),
        "UZB" => Some("UZ"),
        "VAT" => Some("VA"),
        "VCT" => Some("VC"),
        "VEN" => Some("VE"),
        "VGB" => Some("VG"),
        "VIR" => Some("VI"),
        "VNM" => Some("VN"),
        "VUT" => Some("VU"),
        "WLF" => Some("WF"),
        "WSM" => Some("WS"),
        "XKX" => Some("XK"),
        "YEM" => Some("YE"),
        "ZAF" => Some("ZA"),
        "ZMB" => Some("ZM"),
        "ZWE" => Some("ZW"),
        _ => None,
    }
}

fn classify_ai_trace_result(
    service: &str,
    parsed: ParsedExitIp,
    latency_ms: u64,
    policy: fn(&str) -> AiRegionPolicy,
) -> AiServiceProbeResult {
    match parsed.country_code {
        Some(cc) => match policy(&cc) {
            AiRegionPolicy::Supported => AiServiceProbeResult {
                service: service.to_string(),
                status: AiServiceProbeStatus::Available,
                country_code: Some(cc),
                exit_ip: Some(parsed.ip),
                latency_ms,
                detail: Some("region_supported".to_string()),
                region_inferred: true,
            },
            AiRegionPolicy::Unsupported => AiServiceProbeResult {
                service: service.to_string(),
                status: AiServiceProbeStatus::Restricted,
                country_code: Some(cc),
                exit_ip: Some(parsed.ip),
                latency_ms,
                detail: Some("region_unsupported".to_string()),
                region_inferred: true,
            },
            AiRegionPolicy::Unknown => AiServiceProbeResult {
                service: service.to_string(),
                status: AiServiceProbeStatus::Unknown,
                country_code: Some(cc),
                exit_ip: Some(parsed.ip),
                latency_ms,
                detail: Some("region_unverified".to_string()),
                region_inferred: true,
            },
        },
        None => AiServiceProbeResult {
            service: service.to_string(),
            status: AiServiceProbeStatus::Error,
            country_code: None,
            exit_ip: Some(parsed.ip),
            latency_ms,
            detail: Some("unknown_region".to_string()),
            region_inferred: false,
        },
    }
}

async fn probe_trace_ai_service(
    proxy: &ProxyServerConfig,
    service: &str,
    host: &str,
    policy: fn(&str) -> AiRegionPolicy,
) -> AiServiceProbeResult {
    let started = Instant::now();
    let res = https_get_over_proxy(proxy, host, "/cdn-cgi/trace", AI_TRACE_PROBE_TIMEOUT)
        .await
        .and_then(|body| parse_cloudflare_trace(&body));
    let latency_ms = started.elapsed().as_millis() as u64;
    match res {
        Ok(parsed) => classify_ai_trace_result(service, parsed, latency_ms, policy),
        Err(e) => AiServiceProbeResult {
            service: service.to_string(),
            status: AiServiceProbeStatus::Error,
            country_code: None,
            exit_ip: None,
            latency_ms,
            detail: sanitize_geo_text(Some(&e.to_string()), 120),
            region_inferred: false,
        },
    }
}

fn extract_gemini_country_code(html: &str) -> Option<String> {
    for marker in [",2,1,200,\"", ",2,1,200,\\\""] {
        for (idx, _) in html.match_indices(marker) {
            let after = &html[idx + marker.len()..];
            if let Some(candidate) = after.get(..3) {
                if candidate.bytes().all(|b| b.is_ascii_alphabetic()) {
                    let upper = candidate.to_ascii_uppercase();
                    if let Some(cc) = iso_alpha3_to_alpha2(&upper) {
                        return Some(cc.to_string());
                    }
                }
            }
        }
    }

    for marker in ["\"countryCode\":\"", "\\\"countryCode\\\":\\\""] {
        for (idx, _) in html.match_indices(marker) {
            let after = &html[idx + marker.len()..];
            if let Some(candidate) = after.get(..2) {
                if let Some(cc) = sanitize_country_code(Some(candidate)) {
                    return Some(cc);
                }
            }
        }
    }

    for (start_marker, end_marker) in [
        (r#""vXmutd":"%.@.\""#, r#"\""#),
        (r#"\"vXmutd\":\"%.@.\\\""#, r#"\\\""#),
    ] {
        for (idx, _) in html.match_indices(start_marker) {
            let after = &html[idx + start_marker.len()..];
            if let Some(candidate) = after.get(..2) {
                if after
                    .get(2..)
                    .is_some_and(|rest| rest.starts_with(end_marker))
                {
                    if let Some(cc) = sanitize_country_code(Some(candidate)) {
                        return Some(cc);
                    }
                }
            }
        }
    }

    None
}

fn has_conflicting_gemini_markers(html: &str) -> bool {
    let has_true = html.contains("45631641,null,true")
        || html.contains("\\\"45631641\\\":true")
        || html.contains("\"45631641\":true");
    let has_false = html.contains("45631641,null,false")
        || html.contains("\\\"45631641\\\":false")
        || html.contains("\"45631641\":false");
    has_true && has_false
}

fn is_gemini_restricted_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let without_fragment = lower.split('#').next().unwrap_or(&lower);
    let (path_only, query) = match without_fragment.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_fragment, None),
    };
    let restricted_path = ["/unavailable", "/unsupported", "/accessrestricted"]
        .iter()
        .any(|prefix| {
            path_only == *prefix
                || path_only
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        });
    if restricted_path {
        return true;
    }
    query.is_some_and(|q| q.split('&').any(|param| param == "p=no_access"))
}

fn is_gemini_web_app_html(html: &str) -> bool {
    html.contains("window.WIZ_global_data")
        && (html.contains("BardChatUi")
            || html.contains("gemini-web-uiserver")
            || html.contains("<chat-app-orchestrator"))
}

fn classify_gemini_html_response(
    host: &str,
    path: &str,
    html: &str,
) -> Option<(
    AiServiceProbeStatus,
    Option<String>,
    Option<&'static str>,
    bool,
)> {
    if has_conflicting_gemini_markers(html) {
        return None;
    }
    if let Some((status, country_code)) = parse_gemini_html(html) {
        let detail = if status == AiServiceProbeStatus::Restricted {
            Some("region_unsupported")
        } else {
            None
        };
        return Some((status, country_code, detail, false));
    }
    let is_gemini_host = host.eq_ignore_ascii_case("gemini.google.com");
    let country_code = extract_gemini_country_code(html);
    if is_gemini_host && is_gemini_restricted_path(path) {
        return Some((
            AiServiceProbeStatus::Restricted,
            country_code,
            Some("region_unsupported"),
            false,
        ));
    }
    if is_gemini_host && is_gemini_web_app_html(html) {
        if let Some(cc) = country_code {
            return match gemini_region_policy(&cc) {
                AiRegionPolicy::Supported => Some((
                    AiServiceProbeStatus::Available,
                    Some(cc),
                    Some("region_supported"),
                    true,
                )),
                AiRegionPolicy::Unsupported => Some((
                    AiServiceProbeStatus::Restricted,
                    Some(cc),
                    Some("region_unsupported"),
                    true,
                )),
                AiRegionPolicy::Unknown => Some((
                    AiServiceProbeStatus::Unknown,
                    Some(cc),
                    Some("region_unverified"),
                    true,
                )),
            };
        }
    }
    None
}

fn parse_gemini_html(html: &str) -> Option<(AiServiceProbeStatus, Option<String>)> {
    let has_true = html.contains("45631641,null,true")
        || html.contains("\\\"45631641\\\":true")
        || html.contains("\"45631641\":true");
    let has_false = html.contains("45631641,null,false")
        || html.contains("\\\"45631641\\\":false")
        || html.contains("\"45631641\":false");
    let country_code = extract_gemini_country_code(html);

    if has_true && has_false {
        return None;
    }
    if has_true {
        return Some((AiServiceProbeStatus::Available, country_code));
    }
    if has_false {
        return Some((AiServiceProbeStatus::Restricted, country_code));
    }
    None
}

fn resolve_allowed_gemini_redirect(current_host: &str, location: &str) -> Option<(String, String)> {
    let loc = location.trim();
    if loc.starts_with('/') {
        return Some((current_host.to_string(), loc.to_string()));
    }
    let rest = loc.strip_prefix("https://")?;
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.contains('@') || authority.contains('?') || authority.contains('#') {
        return None;
    }
    let host_only = authority.strip_suffix(":443").unwrap_or(authority);
    if host_only.is_empty()
        || host_only.contains(':')
        || !host_only
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    let lower_host = host_only.to_ascii_lowercase();
    if lower_host == "gemini.google.com" || lower_host.ends_with(".google.com") {
        Some((lower_host, path_part.to_string()))
    } else {
        None
    }
}

async fn probe_gemini_exit(proxy: &ProxyServerConfig) -> AiServiceProbeResult {
    const GEMINI_HTML_HEADERS: &[(&str, &str)] = &[
        ("Cookie", "SOCS=CAESEwgDEgk0ODE3Nzk3MjQaAmVuIAEaBgiA_LyaBg"),
        ("Sec-Fetch-Dest", "document"),
        ("Sec-Fetch-Mode", "navigate"),
        ("Sec-Fetch-Site", "none"),
    ];
    let started = Instant::now();
    let total_deadline = TokioInstant::now() + AI_PROBE_TIMEOUT;
    let html_opts = FlexHttpOptions {
        user_agent: AI_BROWSER_USER_AGENT,
        accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        accept_encoding: "gzip",
        accept_language: Some("en-US,en;q=0.9"),
        extra_headers: GEMINI_HTML_HEADERS,
        max_header_bytes: MAX_GEMINI_HEADER_BYTES,
        max_raw_bytes: MAX_GEMINI_RAW_RESP_BYTES,
        max_decompressed_bytes: MAX_GEMINI_DECOMPRESSED_BYTES,
        allow_non_2xx: true,
        allow_gzip: true,
    };

    let mut host = "gemini.google.com".to_string();
    let mut path = "/".to_string();
    let mut html_error: Option<String> = None;
    let mut last_country_code: Option<String> = None;
    let mut saw_2xx_without_marker = false;

    for _hop in 0..=2 {
        match https_get_over_proxy_flex_until(proxy, &host, &path, total_deadline, &html_opts).await
        {
            Ok(resp) => {
                if matches!(resp.status_code, 301 | 302 | 303 | 307 | 308) {
                    if let Some(loc) = resp.location.as_deref() {
                        if let Some((next_host, next_path)) =
                            resolve_allowed_gemini_redirect(&host, loc)
                        {
                            if next_host == "gemini.google.com"
                                && is_gemini_restricted_path(&next_path)
                            {
                                return AiServiceProbeResult {
                                    service: "gemini".to_string(),
                                    status: AiServiceProbeStatus::Restricted,
                                    country_code: None,
                                    exit_ip: None,
                                    latency_ms: started.elapsed().as_millis() as u64,
                                    detail: Some("region_unsupported".to_string()),
                                    region_inferred: false,
                                };
                            }
                            if next_host == host && next_path == path {
                                html_error = Some("redirect_loop".to_string());
                                break;
                            }
                            host = next_host;
                            path = next_path;
                            continue;
                        }
                        html_error = Some(format!("HTTP {} redirect blocked", resp.status_code));
                    } else {
                        html_error = Some(format!("HTTP {} missing Location", resp.status_code));
                    }
                    break;
                }
                if (200..300).contains(&resp.status_code) {
                    let html = String::from_utf8_lossy(&resp.body);
                    if let Some((status, country_code, detail, region_inferred)) =
                        classify_gemini_html_response(&host, &path, &html)
                    {
                        return AiServiceProbeResult {
                            service: "gemini".to_string(),
                            status,
                            country_code,
                            exit_ip: None,
                            latency_ms: started.elapsed().as_millis() as u64,
                            detail: detail.map(str::to_string),
                            region_inferred,
                        };
                    }
                    last_country_code = extract_gemini_country_code(&html);
                    saw_2xx_without_marker = true;
                } else {
                    html_error = Some(format!("HTTP {}", resp.status_code));
                }
                break;
            }
            Err(e) => {
                html_error = sanitize_geo_text(Some(&e.to_string()), 120);
                break;
            }
        }
    }

    if saw_2xx_without_marker {
        return AiServiceProbeResult {
            service: "gemini".to_string(),
            status: AiServiceProbeStatus::Unknown,
            country_code: last_country_code,
            exit_ip: None,
            latency_ms: started.elapsed().as_millis() as u64,
            detail: None,
            region_inferred: false,
        };
    }

    AiServiceProbeResult {
        service: "gemini".to_string(),
        status: AiServiceProbeStatus::Error,
        country_code: None,
        exit_ip: None,
        latency_ms: started.elapsed().as_millis() as u64,
        detail: html_error.or_else(|| Some("redirect_limit_exceeded".to_string())),
        region_inferred: false,
    }
}

fn merge_purity_enrichment(primary: &mut ParsedExitIp, enriched: ParsedExitIp) {
    if primary.ip != enriched.ip {
        return;
    }
    if primary.risk_score.is_none() {
        primary.risk_score = enriched.risk_score;
        primary.risk_provider = enriched.risk_provider;
    }
    let should_fill_network = primary.network_type.is_none()
        || (primary.network_type == Some(ExitIpNetworkType::Unknown)
            && enriched
                .network_type
                .is_some_and(|t| t != ExitIpNetworkType::Unknown));
    if should_fill_network {
        primary.network_type = enriched.network_type;
    }
    if primary.is_native.is_none() {
        primary.is_native = enriched.is_native;
    }
    let primary_has_any_geo = primary.country_code.is_some()
        || primary.country.is_some()
        || primary.region.is_some()
        || primary.city.is_some();
    let can_merge_geo = if !primary_has_any_geo {
        true
    } else {
        match (&primary.country_code, &enriched.country_code) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            (None, None) => match (&primary.country, &enriched.country) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => false,
            },
            _ => false,
        }
    };
    if can_merge_geo {
        if primary.country.is_none() {
            primary.country = enriched.country;
        }
        if primary.country_code.is_none() {
            primary.country_code = enriched.country_code;
        }
        if primary.region.is_none() {
            primary.region = enriched.region;
        }
        if primary.city.is_none() {
            primary.city = enriched.city;
        }
    }
    if primary.isp.is_none() {
        primary.isp = enriched.isp;
    }
    if primary.asn.is_none() {
        primary.asn = enriched.asn;
    }
    if primary.organization.is_none() {
        primary.organization = enriched.organization;
    }
}

fn is_ipv6_addr(ip: &str) -> bool {
    ip.parse::<IpAddr>().is_ok_and(|addr| addr.is_ipv6())
}

fn needs_purity_enrichment(parsed: &ParsedExitIp) -> bool {
    parsed.risk_score.is_none()
        || matches!(parsed.network_type, None | Some(ExitIpNetworkType::Unknown))
}

fn compute_exit_ip_hop_deadline(
    now: TokioInstant,
    total_deadline: TokioInstant,
) -> Option<TokioInstant> {
    if now >= total_deadline {
        return None;
    }
    Some((now + EXIT_IP_PROVIDER_TIMEOUT).min(total_deadline))
}

fn has_location_data(parsed: &ParsedExitIp) -> bool {
    parsed.country_code.is_some() || parsed.country.is_some()
}

fn has_concrete_network_type(parsed: &ParsedExitIp) -> bool {
    parsed
        .network_type
        .is_some_and(|t| t != ExitIpNetworkType::Unknown)
}

fn should_adopt_different_ip_secondary(
    primary: &ParsedExitIp,
    secondary: &ParsedExitIp,
) -> bool {
    if !is_ipv6_addr(&primary.ip) {
        return false;
    }
    if has_location_data(primary) && !has_location_data(secondary) {
        return false;
    }
    if primary.risk_score.is_some() {
        return !is_ipv6_addr(&secondary.ip) && secondary.risk_score.is_some();
    }
    secondary.risk_score.is_some()
        || (!has_concrete_network_type(primary) && has_concrete_network_type(secondary))
}

fn resolve_ipquery_secondary(
    mut primary: ParsedExitIp,
    primary_provider: String,
    primary_latency_ms: u64,
    secondary: ParsedExitIp,
    secondary_latency_ms: u64,
) -> (ParsedExitIp, String, u64) {
    if secondary.ip == primary.ip {
        merge_purity_enrichment(&mut primary, secondary);
        return (primary, primary_provider, primary_latency_ms);
    }

    if should_adopt_different_ip_secondary(&primary, &secondary) {
        return (secondary, "ipquery.io".to_string(), secondary_latency_ms);
    }

    (primary, primary_provider, primary_latency_ms)
}

async fn lookup_primary_exit_ip(proxy: &ProxyServerConfig) -> Result<(ParsedExitIp, String, u64)> {
    type ParserFn = fn(&str) -> Result<ParsedExitIp>;
    let providers: &[(&str, &str, &str, ParserFn)] = &[
        ("IPPure", "my.ippure.com", "/v1/info", parse_ippure_info),
        (
            "ipquery.io",
            "api.ipquery.io",
            "/?format=json",
            parse_ipquery_info,
        ),
        ("api.ip.sb", "api.ip.sb", "/geoip", parse_ipsb_geoip),
        ("ipwho.is", "ipwho.is", "/", parse_ipwhois_geoip),
        (
            "cloudflare",
            "www.cloudflare.com",
            "/cdn-cgi/trace",
            parse_cloudflare_trace,
        ),
    ];

    let total_deadline = TokioInstant::now() + EXIT_IP_TOTAL_TIMEOUT;
    let mut ipquery_attempted = false;
    let mut errors = Vec::new();
    for (name, host, path, parser) in providers {
        let Some(hop_deadline) =
            compute_exit_ip_hop_deadline(TokioInstant::now(), total_deadline)
        else {
            errors.push("total exit IP timeout exceeded".to_string());
            break;
        };
        if *name == "ipquery.io" {
            ipquery_attempted = true;
        }
        let started = Instant::now();
        match https_get_over_proxy_until(proxy, host, path, hop_deadline).await {
            Ok(body) => match parser(&body) {
                Ok(parsed) => {
                    let latency_ms = started.elapsed().as_millis() as u64;
                    if !ipquery_attempted
                        && (is_ipv6_addr(&parsed.ip) || needs_purity_enrichment(&parsed))
                    {
                        if let Some(secondary_deadline) =
                            compute_exit_ip_hop_deadline(TokioInstant::now(), total_deadline)
                        {
                            let secondary_started = Instant::now();
                            if let Ok(secondary_body) = https_get_over_proxy_until(
                                proxy,
                                "api.ipquery.io",
                                "/?format=json",
                                secondary_deadline,
                            )
                            .await
                            {
                                if let Ok(secondary) = parse_ipquery_info(&secondary_body) {
                                    let secondary_latency_ms =
                                        secondary_started.elapsed().as_millis() as u64;
                                    return Ok(resolve_ipquery_secondary(
                                        parsed,
                                        (*name).to_string(),
                                        latency_ms,
                                        secondary,
                                        secondary_latency_ms,
                                    ));
                                }
                            }
                        }
                    }
                    return Ok((parsed, (*name).to_string(), latency_ms));
                }
                Err(e) => errors.push(format!("{name}: {e}")),
            },
            Err(e) => errors.push(format!("{name}: {e}")),
        }
    }

    Err(anyhow!("出口 IP 查询失败（{}）", errors.join("；")))
}

pub async fn lookup_exit_ip_via_proxy(
    proxy: &ProxyServerConfig,
    via_kind: String,
    via_label: String,
    mihomo_mode: Option<MihomoMode>,
) -> Result<ExitIpInfo> {
    let (parsed, provider, latency_ms) = lookup_primary_exit_ip(proxy).await?;
    let checked_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    Ok(ExitIpInfo {
        ip: parsed.ip,
        country: parsed.country,
        country_code: parsed.country_code,
        region: parsed.region,
        city: parsed.city,
        isp: parsed.isp,
        asn: parsed.asn,
        organization: parsed.organization,
        via_kind,
        via_label,
        mihomo_mode,
        provider,
        latency_ms,
        checked_at_ms,
        risk_score: parsed.risk_score,
        risk_provider: parsed.risk_provider,
        network_type: parsed.network_type,
        is_native: parsed.is_native,
        ai_probes: Vec::new(),
    })
}

pub async fn probe_ai_exits_via_proxy(proxy: &ProxyServerConfig) -> Vec<AiServiceProbeResult> {
    let (chatgpt_probe, claude_probe, gemini_probe) = tokio::join!(
        probe_trace_ai_service(proxy, "chatgpt", "chatgpt.com", openai_region_policy),
        probe_trace_ai_service(proxy, "claude", "claude.ai", anthropic_region_policy),
        probe_gemini_exit(proxy),
    );
    vec![chatgpt_probe, claude_probe, gemini_probe]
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

    #[test]
    fn decode_chunked_body_parses_single_and_multi_chunks_and_rejects_malformed() {
        let body = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(body).unwrap(), b"hello world");

        let with_ext = b"4;ext=1\r\nping\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(with_ext).unwrap(), b"ping");

        assert!(decode_chunked_body(b"zz\r\nbad\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked_body(b"5\r\nhi").is_err());
        assert!(decode_chunked_body(b"2\r\nhix\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked_body(b"ffffffffffffffff\r\nab\r\n").is_err());
        assert!(decode_chunked_body(b"fffffffffffffffe\r\nab\r\n").is_err());
    }

    #[test]
    fn exit_ip_provider_parsers_validate_ip_and_extract_geo_fields() {
        let ipsb_json = r#"{
            "ip": "104.28.14.88",
            "country": "Japan",
            "country_code": "jp",
            "region": "Tokyo",
            "city": "Tokyo",
            "asn": 13335,
            "isp": "Cloudflare, Inc.",
            "organization": "Cloudflare, Inc."
        }"#;
        let parsed = parse_ipsb_geoip(ipsb_json).unwrap();
        assert_eq!(parsed.ip, "104.28.14.88");
        assert_eq!(parsed.country_code.as_deref(), Some("JP"));
        assert_eq!(parsed.city.as_deref(), Some("Tokyo"));
        assert_eq!(parsed.asn, Some(13335));
        assert_eq!(parsed.isp.as_deref(), Some("Cloudflare, Inc."));

        let ipwhois_ok = r#"{
            "ip": "2001:4860:4860::8888",
            "success": true,
            "country": "United States",
            "country_code": "US",
            "region": "California",
            "city": "Mountain View",
            "connection": {
                "asn": 15169,
                "org": "Google LLC",
                "isp": "Google LLC"
            }
        }"#;
        let parsed_v6 = parse_ipwhois_geoip(ipwhois_ok).unwrap();
        assert_eq!(parsed_v6.ip, "2001:4860:4860::8888");
        assert_eq!(parsed_v6.country_code.as_deref(), Some("US"));
        assert_eq!(parsed_v6.asn, Some(15169));
        assert_eq!(parsed_v6.organization.as_deref(), Some("Google LLC"));

        let ipwhois_fail = r#"{"ip":"1.2.3.4","success":false,"message":"reserved range"}"#;
        assert!(parse_ipwhois_geoip(ipwhois_fail).is_err());

        let cf_trace = "fl=21f123\nh=www.cloudflare.com\nip=198.51.100.7\nloc=SG\ntls=TLSv1.3\n";
        let cf_parsed = parse_cloudflare_trace(cf_trace).unwrap();
        assert_eq!(cf_parsed.ip, "198.51.100.7");
        assert_eq!(cf_parsed.country_code.as_deref(), Some("SG"));

        let cf_unknown_loc = "ip=198.51.100.7\nloc=XX\n";
        let cf_parsed2 = parse_cloudflare_trace(cf_unknown_loc).unwrap();
        assert_eq!(cf_parsed2.country_code, None);

        assert!(parse_ipsb_geoip(r#"{"ip":"not-an-ip"}"#).is_err());
        assert!(parse_cloudflare_trace("ip=bad-ip\nloc=US\n").is_err());
    }

    #[tokio::test]
    async fn read_http_response_body_completes_without_eof_for_content_length_and_chunked() {
        // 1. Keep-alive HTTP/1.1 response with Content-Length where server holds socket open
        let (mut client, mut server) = tokio::io::duplex(4096);
        let payload = r#"{"ip":"104.28.14.88"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
            payload.len(),
            payload
        );
        server.write_all(resp.as_bytes()).await.unwrap();
        let body = timeout(
            Duration::from_millis(300),
            read_http_response_body_until(&mut client, "api.ip.sb", TokioInstant::now() + Duration::from_secs(2)),
        )
        .await
        .expect("Content-Length response must return without waiting for EOF")
        .unwrap();
        assert_eq!(body, payload);
        drop(server);

        // 2. Keep-alive HTTP/1.1 Transfer-Encoding: chunked without EOF
        let (mut client2, mut server2) = tokio::io::duplex(4096);
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n6\r\n{\"ip\":\r\n8\r\n\"1.1.1\"}\r\n0\r\n\r\n";
        server2.write_all(chunked.as_bytes()).await.unwrap();
        let body2 = timeout(
            Duration::from_millis(300),
            read_http_response_body_until(&mut client2, "ipwho.is", TokioInstant::now() + Duration::from_secs(2)),
        )
        .await
        .expect("Chunked response must return on 0-chunk terminator without waiting for EOF")
        .unwrap();
        assert_eq!(body2, r#"{"ip":"1.1.1"}"#);
        drop(server2);

        // 3. Reject unsupported Content-Encoding and oversized Content-Length
        let (mut client3, mut server3) = tokio::io::duplex(4096);
        server3
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nabcd")
            .await
            .unwrap();
        let gzip_err = read_http_response_body_until(
            &mut client3,
            "api.ip.sb",
            TokioInstant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        assert!(gzip_err.to_string().contains("Content-Encoding"));

        let (mut client4, mut server4) = tokio::io::duplex(4096);
        server4
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9999999\r\n\r\n")
            .await
            .unwrap();
        let big_err = read_http_response_body_until(
            &mut client4,
            "api.ip.sb",
            TokioInstant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        assert!(big_err.to_string().contains("Content-Length"));
    }

    #[test]
    fn purity_providers_parse_risk_score_network_type_and_native_flags() {
        let ippure_res = r#"{
            "ip": "73.15.22.10",
            "asn": 7922,
            "asOrganization": "Comcast Cable Communications, LLC",
            "country": "United States",
            "countryCode": "us",
            "region": "California",
            "city": "San Jose",
            "fraudScore": 12.6,
            "isResidential": true,
            "isBroadcast": false,
            "isDataCenter": false
        }"#;
        let parsed = parse_ippure_info(ippure_res).unwrap();
        assert_eq!(parsed.ip, "73.15.22.10");
        assert_eq!(parsed.country_code.as_deref(), Some("US"));
        assert_eq!(parsed.asn, Some(7922));
        assert_eq!(parsed.risk_score, Some(13));
        assert_eq!(parsed.risk_provider.as_deref(), Some("IPPure"));
        assert_eq!(parsed.network_type, Some(ExitIpNetworkType::Residential));
        assert_eq!(parsed.is_native, Some(true));

        let ippure_dc = r#"{
            "ip": "104.129.15.251",
            "asn": "AS36352",
            "asOrganization": "HostPapa",
            "country": "US",
            "fraudScore": 150,
            "isResidential": false,
            "isDataCenter": true,
            "isBroadcast": true
        }"#;
        let parsed_dc = parse_ippure_info(ippure_dc).unwrap();
        assert_eq!(parsed_dc.country_code.as_deref(), Some("US"));
        assert_eq!(parsed_dc.asn, Some(36352));
        assert_eq!(parsed_dc.risk_score, Some(100));
        assert_eq!(parsed_dc.network_type, Some(ExitIpNetworkType::Datacenter));
        assert_eq!(parsed_dc.is_native, Some(false));

        let ippure_nonres_ambiguous = r#"{
            "ip": "198.51.100.10",
            "asn": 64512,
            "asOrganization": "Campus Net",
            "country": "US",
            "fraudScore": 10,
            "isResidential": false
        }"#;
        let parsed_amb = parse_ippure_info(ippure_nonres_ambiguous).unwrap();
        assert_eq!(parsed_amb.network_type, Some(ExitIpNetworkType::Unknown));

        assert!(parse_ippure_info(r#"{"ip":"invalid"}"#).is_err());

        let ipquery_dc = r#"{
            "ip": "1.1.1.1",
            "isp": { "asn": "AS13335", "org": "Cloudflare, Inc.", "isp": "Cloudflare" },
            "location": { "country": "Australia", "country_code": "AU", "state": "NSW", "city": "Sydney" },
            "risk": { "is_mobile": false, "is_datacenter": true, "risk_score": 55 }
        }"#;
        let parsed_iq = parse_ipquery_info(ipquery_dc).unwrap();
        assert_eq!(parsed_iq.asn, Some(13335));
        assert_eq!(parsed_iq.country_code.as_deref(), Some("AU"));
        assert_eq!(parsed_iq.risk_score, Some(55));
        assert_eq!(parsed_iq.risk_provider.as_deref(), Some("ipquery.io"));
        assert_eq!(parsed_iq.network_type, Some(ExitIpNetworkType::Datacenter));
        assert_eq!(parsed_iq.is_native, None);

        let ipquery_mob = r#"{
            "ip": "172.56.1.2",
            "isp": { "asn": 21928, "org": "T-Mobile USA", "isp": "T-Mobile" },
            "location": { "country": "United States", "country_code": "US", "state": "TX", "city": "Dallas" },
            "risk": { "is_mobile": true, "is_datacenter": false, "risk_score": 8 }
        }"#;
        let parsed_mob = parse_ipquery_info(ipquery_mob).unwrap();
        assert_eq!(parsed_mob.asn, Some(21928));
        assert_eq!(parsed_mob.network_type, Some(ExitIpNetworkType::Mobile));
        assert_eq!(parsed_mob.risk_score, Some(8));

        let ipquery_unknown = r#"{
            "ip": "24.5.1.2",
            "isp": { "asn": 7922, "org": "Comcast" },
            "location": { "country_code": "US" },
            "risk": { "is_mobile": false, "is_datacenter": false, "risk_score": 0 }
        }"#;
        let parsed_unk = parse_ipquery_info(ipquery_unknown).unwrap();
        assert_eq!(parsed_unk.network_type, Some(ExitIpNetworkType::Unknown));
    }

    #[test]
    fn ai_exit_probe_parsers_and_classifiers_work_for_chatgpt_claude_and_gemini() {
        let cf_us = parse_cloudflare_trace("ip=73.15.22.10\nloc=US\n").unwrap();
        let gpt_us =
            classify_ai_trace_result("chatgpt", cf_us.clone(), 42, openai_region_policy);
        assert_eq!(gpt_us.status, AiServiceProbeStatus::Available);
        assert_eq!(gpt_us.country_code.as_deref(), Some("US"));
        assert_eq!(gpt_us.exit_ip.as_deref(), Some("73.15.22.10"));
        assert!(gpt_us.region_inferred);

        // Divergent policy regions: AF & MM are supported on OpenAI, restricted on Anthropic
        for cc in ["AF", "MM", "YE"] {
            let trace = parse_cloudflare_trace(&format!("ip=103.5.1.1\nloc={cc}\n")).unwrap();
            let gpt = classify_ai_trace_result("chatgpt", trace.clone(), 20, openai_region_policy);
            let claude = classify_ai_trace_result("claude", trace, 20, anthropic_region_policy);
            assert_eq!(gpt.status, AiServiceProbeStatus::Available, "{cc} for OpenAI");
            assert_eq!(
                claude.status,
                AiServiceProbeStatus::Restricted,
                "{cc} for Anthropic"
            );
        }

        // Officially supported on both OpenAI and Anthropic (including CF, ER, SD, SS, LY, SO)
        for cc in ["CF", "ER", "LY", "SD", "SO", "SS"] {
            let trace = parse_cloudflare_trace(&format!("ip=198.51.100.2\nloc={cc}\n")).unwrap();
            assert_eq!(
                classify_ai_trace_result("chatgpt", trace.clone(), 15, openai_region_policy).status,
                AiServiceProbeStatus::Available,
                "{cc} for OpenAI"
            );
            assert_eq!(
                classify_ai_trace_result("claude", trace, 15, anthropic_region_policy).status,
                AiServiceProbeStatus::Available,
                "{cc} for Anthropic"
            );
        }

        // Territories of supported sovereign states (supported on both OpenAI and Anthropic)
        for cc in ["AW", "BM", "FO", "GL", "KY"] {
            let trace = parse_cloudflare_trace(&format!("ip=198.51.100.4\nloc={cc}\n")).unwrap();
            let gpt = classify_ai_trace_result("chatgpt", trace.clone(), 12, openai_region_policy);
            let claude = classify_ai_trace_result("claude", trace, 12, anthropic_region_policy);
            assert_eq!(
                gpt.status,
                AiServiceProbeStatus::Available,
                "{cc} for OpenAI"
            );
            assert_eq!(
                claude.status,
                AiServiceProbeStatus::Available,
                "{cc} for Anthropic"
            );
        }

        // Unlisted / ambiguous territories return Unknown (region_unverified) for both
        for cc in ["AQ", "EH", "XK"] {
            let trace = parse_cloudflare_trace(&format!("ip=198.51.100.3\nloc={cc}\n")).unwrap();
            let gpt = classify_ai_trace_result("chatgpt", trace.clone(), 12, openai_region_policy);
            let claude = classify_ai_trace_result("claude", trace, 12, anthropic_region_policy);
            assert_eq!(gpt.status, AiServiceProbeStatus::Unknown);
            assert_eq!(gpt.detail.as_deref(), Some("region_unverified"));
            assert!(gpt.region_inferred);
            assert_eq!(claude.status, AiServiceProbeStatus::Unknown);
            assert_eq!(claude.detail.as_deref(), Some("region_unverified"));
            assert!(claude.region_inferred);
        }

        let cf_hk = parse_cloudflare_trace("ip=45.64.240.1\nloc=HK\n").unwrap();
        let claude_hk = classify_ai_trace_result("claude", cf_hk, 35, anthropic_region_policy);
        assert_eq!(claude_hk.status, AiServiceProbeStatus::Restricted);
        assert_eq!(claude_hk.country_code.as_deref(), Some("HK"));
        assert_eq!(claude_hk.detail.as_deref(), Some("region_unsupported"));
        assert!(claude_hk.region_inferred);

        let cf_cn = parse_cloudflare_trace("ip=223.5.5.5\nloc=CN\n").unwrap();
        let gpt_cn = classify_ai_trace_result("chatgpt", cf_cn, 10, openai_region_policy);
        assert_eq!(gpt_cn.status, AiServiceProbeStatus::Restricted);

        // Gemini web supports HK & MO; HTML parser supports both legacy array and modern JSON map markers
        assert_eq!(
            parse_gemini_html("...45631641,null,true,[[...],2,1,200,\"USA\",0]..."),
            Some((AiServiceProbeStatus::Available, Some("US".to_string())))
        );
        assert_eq!(
            parse_gemini_html("...45631641,null,true,[[...],2,1,200,\"HKG\",0]..."),
            Some((AiServiceProbeStatus::Available, Some("HK".to_string())))
        );
        assert_eq!(
            parse_gemini_html("...45631641,null,false,[[...],2,1,200,\"HKG\",0]..."),
            Some((AiServiceProbeStatus::Restricted, Some("HK".to_string())))
        );
        assert_eq!(
            parse_gemini_html(
                r#"..."45772048\":false,\"45631641\":true,\"45841483\":true...["",2,1,200,"TWN",null]..."#
            ),
            Some((AiServiceProbeStatus::Available, Some("TW".to_string())))
        );
        assert_eq!(
            parse_gemini_html(r#"..."45631641":true...["",2,1,200,"JPN",null]..."#),
            Some((AiServiceProbeStatus::Available, Some("JP".to_string())))
        );
        assert_eq!(
            parse_gemini_html(r#"..."45631641\":false...["",2,1,200,"RUS",null]..."#).is_none(),
            true
        );
        assert_eq!(
            parse_gemini_html(r#"..."45631641":false...["",2,1,200,"RUS",null]..."#),
            Some((AiServiceProbeStatus::Restricted, Some("RU".to_string())))
        );
        assert_eq!(
            parse_gemini_html(r#"..."\"45631641\":false...["",2,1,200,"RUS",null]..."#),
            Some((AiServiceProbeStatus::Restricted, Some("RU".to_string())))
        );
        // Conflicting legacy and JSON markers in the same HTML must return None
        assert_eq!(
            parse_gemini_html(r#"...45631641,null,true..."45631641":false...["",2,1,200,"USA",null]..."#),
            None
        );
        assert_eq!(
            parse_gemini_html(r#"...45631641,null,false..."\"45631641\":true...["",2,1,200,"RUS",null]..."#),
            None
        );
        assert_eq!(parse_gemini_html("<html><body>consent</body></html>"), None);

        // UTF-8 multi-byte boundary safety regression tests (must never panic)
        assert_eq!(
            parse_gemini_html("...45631641,null,true,[[...],2,1,200,\"中文测试\",0]..."),
            Some((AiServiceProbeStatus::Available, None))
        );
        assert_eq!(
            parse_gemini_html("...45631641,null,true,\"countryCode\":\"中\"..."),
            Some((AiServiceProbeStatus::Available, None))
        );
        assert_eq!(
            parse_gemini_html("...45631641,null,true,2,1,200,\"中\",2,1,200,\"SGP\"..."),
            Some((AiServiceProbeStatus::Available, Some("SG".to_string())))
        );

        // Modern Gemini HTML (flag 45631641 removed in boq_gemini-web-uiserver_20261218.13_p0)
        // infers regional availability from real Google-returned region markers on gemini.google.com.
        assert_eq!(
            classify_gemini_html_response(
                "gemini.google.com",
                "/",
                r#"<script>window.WIZ_global_data = {"MUE6Ne":"gemini-web-uiserver"};</script>BardChatUi["",2,1,200,"TWN",null]"#
            ),
            Some((
                AiServiceProbeStatus::Available,
                Some("TW".to_string()),
                Some("region_supported"),
                true
            ))
        );
        // Fallback country extraction from WIZ_global_data.vXmutd when ,2,1,200, is absent
        assert_eq!(
            classify_gemini_html_response(
                "gemini.google.com",
                "/",
                r#"<script>window.WIZ_global_data = {"vXmutd":"%.@.\"TW\",\"ZZ\",\"abc\"","qwAQke":"BardChatUi"};</script>"#
            ),
            Some((
                AiServiceProbeStatus::Available,
                Some("TW".to_string()),
                Some("region_supported"),
                true
            ))
        );
        // Officially supported Gemini web app regions without 45631641
        for (alpha3, alpha2) in [
            ("HKG", "HK"),
            ("MAC", "MO"),
            ("VEN", "VE"),
            ("XKX", "XK"),
            ("ATA", "AQ"),
            ("ESH", "EH"),
        ] {
            let html = format!(
                r#"<script>window.WIZ_global_data = {{}};</script>BardChatUi["",2,1,200,"{alpha3}",null]"#
            );
            assert_eq!(
                classify_gemini_html_response("gemini.google.com", "/", &html),
                Some((
                    AiServiceProbeStatus::Available,
                    Some(alpha2.to_string()),
                    Some("region_supported"),
                    true
                )),
                "{alpha3} should be Available"
            );
        }
        // Explicit server-side 45631641:false must still override static region policy
        assert_eq!(
            classify_gemini_html_response(
                "gemini.google.com",
                "/",
                r#"<script>window.WIZ_global_data = {};</script>BardChatUi "45631641":false ["",2,1,200,"HKG",null]"#
            ),
            Some((
                AiServiceProbeStatus::Restricted,
                Some("HK".to_string()),
                Some("region_unsupported"),
                false
            ))
        );
        // Unsupported regions infer Restricted without 45631641
        for (alpha3, alpha2) in [
            ("AFG", "AF"),
            ("BLR", "BY"),
            ("CHN", "CN"),
            ("CUB", "CU"),
            ("IRN", "IR"),
            ("PRK", "KP"),
            ("RUS", "RU"),
            ("SYR", "SY"),
        ] {
            let html = format!(
                r#"<script>window.WIZ_global_data = {{}};</script>BardChatUi["",2,1,200,"{alpha3}",null]"#
            );
            assert_eq!(
                classify_gemini_html_response("gemini.google.com", "/", &html),
                Some((
                    AiServiceProbeStatus::Restricted,
                    Some(alpha2.to_string()),
                    Some("region_unsupported"),
                    true
                )),
                "{alpha3} should be Restricted"
            );
        }
        // Unlisted / ambiguous territories infer Unknown (region_unverified)
        assert_eq!(
            classify_gemini_html_response(
                "gemini.google.com",
                "/",
                r#"<script>window.WIZ_global_data = {};</script>BardChatUi["",2,1,200,"BVT",null]"#
            ),
            Some((
                AiServiceProbeStatus::Unknown,
                Some("BV".to_string()),
                Some("region_unverified"),
                true
            ))
        );
        // Non-Gemini host or non-app HTML must return None
        assert_eq!(
            classify_gemini_html_response(
                "consent.google.com",
                "/",
                r#"<script>window.WIZ_global_data = {};</script>BardChatUi["",2,1,200,"TWN",null]"#
            ),
            None
        );
        assert_eq!(
            classify_gemini_html_response(
                "gemini.google.com",
                "/",
                "<html><body>consent</body></html>"
            ),
            None
        );
        // Conflicting 45631641 markers must still return None even inside BardChatUi HTML
        assert_eq!(
            classify_gemini_html_response(
                "gemini.google.com",
                "/",
                r#"<script>window.WIZ_global_data = {};</script>BardChatUi 45631641,null,true "45631641":false ["",2,1,200,"TWN",null]"#
            ),
            None
        );
        // Explicit restricted paths return Restricted directly; non-matching paths do not
        assert!(is_gemini_restricted_path("/unavailable"));
        assert!(is_gemini_restricted_path("/accessRestricted?foo=1"));
        assert!(is_gemini_restricted_path("/?p=no_access"));
        assert!(!is_gemini_restricted_path("/?p=no_access_other"));
        assert!(!is_gemini_restricted_path("/app"));
        for path in ["/unavailable", "/accessRestricted?foo=1", "/?p=no_access"] {
            assert_eq!(
                classify_gemini_html_response("gemini.google.com", path, "<html></html>"),
                Some((
                    AiServiceProbeStatus::Restricted,
                    None,
                    Some("region_unsupported"),
                    false
                )),
                "{path} should classify as Restricted"
            );
        }
        // Double-escaped vXmutd parsing, delimiter pairing, 3-letter rejection, and UTF-8 safety
        assert_eq!(
            extract_gemini_country_code(r#"\"vXmutd\":\"%.@.\\\"TW\\\",\\\"ZZ\\\"\""#),
            Some("TW".to_string())
        );
        assert_eq!(
            classify_gemini_html_response(
                "gemini.google.com",
                "/",
                r#"<script>window.WIZ_global_data = {};</script>BardChatUi \"vXmutd\":\"%.@.\\\"TW\\\",\\\"ZZ\\\"\""#
            ),
            Some((
                AiServiceProbeStatus::Available,
                Some("TW".to_string()),
                Some("region_supported"),
                true
            ))
        );
        assert_eq!(
            extract_gemini_country_code(r#"\"vXmutd\":\"%.@.\\\"TW\""#),
            None
        );
        assert_eq!(
            extract_gemini_country_code(r#""vXmutd":"%.@.\"TWN\"""#),
            None
        );
        assert_eq!(
            extract_gemini_country_code(r#""vXmutd":"%.@.\"中\"""#),
            None
        );
        assert_eq!(
            extract_gemini_country_code(r#"\"vXmutd\":\"%.@.\\\"中\\\""#),
            None
        );
    }

    #[test]
    fn exit_ip_secondary_enrichment_and_deadline_logic() {
        // IPv6 purity enrichment: fills risk & network_type when primary IPPure omits them, ignores mismatched IP
        let mut ippure_v6 = parse_ippure_info(
            r#"{
                "ip": "2a0c:4e04:8807:1a01:b99b:a5b2:538d:9ae5",
                "asn": 21859,
                "asOrganization": "UAB Linama",
                "country": "Taiwan",
                "countryCode": "TW",
                "city": "Taipei"
            }"#,
        )
        .unwrap();
        assert_eq!(ippure_v6.risk_score, None);
        assert_eq!(ippure_v6.network_type, None);

        let ipquery_wrong_ip = parse_ipquery_info(
            r#"{
                "ip": "79.176.81.141",
                "risk": { "is_mobile": false, "is_datacenter": true, "risk_score": 40 }
            }"#,
        )
        .unwrap();
        merge_purity_enrichment(&mut ippure_v6, ipquery_wrong_ip);
        assert_eq!(ippure_v6.risk_score, None);

        let ipquery_v6 = parse_ipquery_info(
            r#"{
                "ip": "2a0c:4e04:8807:1a01:b99b:a5b2:538d:9ae5",
                "isp": { "asn": "AS21859", "org": "Zenlayer Inc", "isp": "Zenlayer Inc" },
                "location": { "country": "Taiwan", "country_code": "TW", "city": "Taipei" },
                "risk": { "is_mobile": false, "is_datacenter": true, "risk_score": 0 }
            }"#,
        )
        .unwrap();
        merge_purity_enrichment(&mut ippure_v6, ipquery_v6);
        assert_eq!(ippure_v6.risk_score, Some(0));
        assert_eq!(ippure_v6.risk_provider.as_deref(), Some("ipquery.io"));
        assert_eq!(ippure_v6.network_type, Some(ExitIpNetworkType::Datacenter));
        assert_eq!(ippure_v6.organization.as_deref(), Some("UAB Linama"));

        // Purity enrichment trigger coverage (missing risk_score OR missing/Unknown network_type)
        let make_probe_ip =
            |ip: &str, risk_score: Option<u8>, network_type: Option<ExitIpNetworkType>| {
                ParsedExitIp {
                    ip: ip.to_string(),
                    country: Some("United States".to_string()),
                    country_code: Some("US".to_string()),
                    region: None,
                    city: Some("Los Angeles".to_string()),
                    isp: Some("Example ISP".to_string()),
                    asn: Some(64512),
                    organization: Some("Example Org".to_string()),
                    risk_score,
                    risk_provider: risk_score.map(|_| "IPPure".to_string()),
                    network_type,
                    is_native: Some(true),
                }
            };
        assert!(needs_purity_enrichment(&make_probe_ip("1.1.1.1", None, None)));
        assert!(needs_purity_enrichment(&make_probe_ip(
            "1.1.1.1",
            None,
            Some(ExitIpNetworkType::Unknown)
        )));
        assert!(needs_purity_enrichment(&make_probe_ip(
            "1.1.1.1",
            None,
            Some(ExitIpNetworkType::Datacenter)
        )));
        assert!(needs_purity_enrichment(&make_probe_ip("1.1.1.1", Some(10), None)));
        assert!(needs_purity_enrichment(&make_probe_ip(
            "1.1.1.1",
            Some(10),
            Some(ExitIpNetworkType::Unknown)
        )));
        assert!(!needs_purity_enrichment(&make_probe_ip(
            "1.1.1.1",
            Some(10),
            Some(ExitIpNetworkType::Residential)
        )));
        assert!(!needs_purity_enrichment(&make_probe_ip(
            "1.1.1.1",
            Some(10),
            Some(ExitIpNetworkType::Datacenter)
        )));
        assert!(!needs_purity_enrichment(&make_probe_ip(
            "1.1.1.1",
            Some(10),
            Some(ExitIpNetworkType::Mobile)
        )));

        // IPv6 primary (incomplete purity) + IPv4 secondary (complete) adopts secondary completely
        let v6_primary_incomplete = ParsedExitIp {
            ip: "2a0c:4e04:8807:1a01:b99b:a5b2:538d:9ae5".to_string(),
            country: Some("Taiwan".to_string()),
            country_code: Some("TW".to_string()),
            region: None,
            city: Some("Taipei".to_string()),
            isp: Some("UAB Linama".to_string()),
            asn: Some(21859),
            organization: Some("UAB Linama".to_string()),
            risk_score: None,
            risk_provider: None,
            network_type: None,
            is_native: Some(false),
        };
        let v4_secondary = parse_ipquery_info(
            r#"{
                "ip": "79.176.81.141",
                "isp": { "asn": "AS13335", "org": "Cloudflare", "isp": "Cloudflare" },
                "location": { "country": "United States", "country_code": "US", "city": "San Jose" },
                "risk": { "is_mobile": false, "is_datacenter": true, "risk_score": 12 }
            }"#,
        )
        .unwrap();
        let (resolved_v4, resolved_provider, resolved_latency) = resolve_ipquery_secondary(
            v6_primary_incomplete.clone(),
            "IPPure".to_string(),
            120,
            v4_secondary,
            85,
        );
        assert_eq!(resolved_provider, "ipquery.io");
        assert_eq!(resolved_latency, 85);
        assert_eq!(resolved_v4.ip, "79.176.81.141");
        assert_eq!(resolved_v4.country_code.as_deref(), Some("US"));
        assert_eq!(resolved_v4.risk_score, Some(12));
        assert_eq!(resolved_v4.network_type, Some(ExitIpNetworkType::Datacenter));
        assert_eq!(resolved_v4.is_native, None);

        // IPv6 primary (incomplete) + same-IPv6 secondary merges into primary, preserving primary provider/latency
        let v6_secondary_partial = ParsedExitIp {
            ip: "2a0c:4e04:8807:1a01:b99b:a5b2:538d:9ae5".to_string(),
            country: None,
            country_code: Some("TW".to_string()),
            region: None,
            city: None,
            isp: None,
            asn: None,
            organization: None,
            risk_score: Some(0),
            risk_provider: Some("ipquery.io".to_string()),
            network_type: Some(ExitIpNetworkType::Datacenter),
            is_native: None,
        };
        let (resolved_same_v6, same_v6_provider, same_v6_latency) = resolve_ipquery_secondary(
            v6_primary_incomplete.clone(),
            "IPPure".to_string(),
            120,
            v6_secondary_partial,
            95,
        );
        assert_eq!(same_v6_provider, "IPPure");
        assert_eq!(same_v6_latency, 120);
        assert_eq!(resolved_same_v6.risk_score, Some(0));
        assert_eq!(
            resolved_same_v6.risk_provider.as_deref(),
            Some("ipquery.io")
        );
        assert_eq!(
            resolved_same_v6.network_type,
            Some(ExitIpNetworkType::Datacenter)
        );
        assert_eq!(resolved_same_v6.country.as_deref(), Some("Taiwan"));
        assert_eq!(resolved_same_v6.city.as_deref(), Some("Taipei"));
        assert_eq!(resolved_same_v6.asn, Some(21859));
        assert_eq!(resolved_same_v6.is_native, Some(false));

        // Boundary 1 & 2: bare IPv4 secondary (only IP) must NOT overwrite complete or incomplete IPv6 primary
        let v6_primary_complete = ParsedExitIp {
            ip: "2a0c:4e04:8807:1a01:b99b:a5b2:538d:9ae5".to_string(),
            country: Some("Taiwan".to_string()),
            country_code: Some("TW".to_string()),
            region: None,
            city: Some("Taipei".to_string()),
            isp: Some("UAB Linama".to_string()),
            asn: Some(21859),
            organization: Some("UAB Linama".to_string()),
            risk_score: Some(15),
            risk_provider: Some("IPPure".to_string()),
            network_type: Some(ExitIpNetworkType::Residential),
            is_native: Some(true),
        };
        let bare_v4_secondary = parse_ipquery_info(r#"{"ip": "79.176.81.141"}"#).unwrap();
        let (keep_complete_v6, keep_complete_provider, keep_complete_latency) =
            resolve_ipquery_secondary(
                v6_primary_complete.clone(),
                "IPPure".to_string(),
                120,
                bare_v4_secondary.clone(),
                75,
            );
        assert_eq!(keep_complete_provider, "IPPure");
        assert_eq!(keep_complete_latency, 120);
        assert_eq!(keep_complete_v6.ip, "2a0c:4e04:8807:1a01:b99b:a5b2:538d:9ae5");
        assert_eq!(keep_complete_v6.risk_score, Some(15));
        assert_eq!(keep_complete_v6.country_code.as_deref(), Some("TW"));

        let (keep_incomplete_v6, keep_incomplete_provider, keep_incomplete_latency) =
            resolve_ipquery_secondary(
                v6_primary_incomplete.clone(),
                "IPPure".to_string(),
                120,
                bare_v4_secondary,
                75,
            );
        assert_eq!(keep_incomplete_provider, "IPPure");
        assert_eq!(keep_incomplete_latency, 120);
        assert_eq!(
            keep_incomplete_v6.ip,
            "2a0c:4e04:8807:1a01:b99b:a5b2:538d:9ae5"
        );
        assert_eq!(keep_incomplete_v6.city.as_deref(), Some("Taipei"));

        // Boundary 3: different bare IPv6 secondary must NOT overwrite complete IPv6 primary
        let bare_other_v6 = parse_ipquery_info(r#"{"ip": "2a0c:4e04::2"}"#).unwrap();
        let (keep_vs_bare_v6, keep_bare_v6_provider, keep_bare_v6_latency) =
            resolve_ipquery_secondary(
                v6_primary_complete.clone(),
                "IPPure".to_string(),
                120,
                bare_other_v6,
                70,
            );
        assert_eq!(keep_bare_v6_provider, "IPPure");
        assert_eq!(keep_bare_v6_latency, 120);
        assert_eq!(keep_vs_bare_v6.ip, "2a0c:4e04:8807:1a01:b99b:a5b2:538d:9ae5");
        assert_eq!(keep_vs_bare_v6.risk_score, Some(15));

        // Boundary 4: complete IPv6 primary + same-IPv6 secondary with different risk preserves primary score/provider
        let same_v6_different_score = parse_ipquery_info(
            r#"{
                "ip": "2a0c:4e04:8807:1a01:b99b:a5b2:538d:9ae5",
                "risk": { "is_mobile": false, "is_datacenter": true, "risk_score": 40 }
            }"#,
        )
        .unwrap();
        let (preserved_v6, preserved_provider, preserved_latency) = resolve_ipquery_secondary(
            v6_primary_complete.clone(),
            "IPPure".to_string(),
            120,
            same_v6_different_score,
            80,
        );
        assert_eq!(preserved_provider, "IPPure");
        assert_eq!(preserved_latency, 120);
        assert_eq!(preserved_v6.risk_score, Some(15));
        assert_eq!(preserved_v6.risk_provider.as_deref(), Some("IPPure"));
        assert_eq!(preserved_v6.network_type, Some(ExitIpNetworkType::Residential));

        // Boundary 5: incomplete IPv6 primary + different IPv6 secondary WITH location & purity adopts secondary
        let other_v6_with_purity = parse_ipquery_info(
            r#"{
                "ip": "2a0c:4e04::2",
                "location": { "country": "Singapore", "country_code": "SG" },
                "risk": { "is_mobile": false, "is_datacenter": true, "risk_score": 5 }
            }"#,
        )
        .unwrap();
        let (adopted_other_v6, adopted_provider, adopted_latency) = resolve_ipquery_secondary(
            v6_primary_incomplete.clone(),
            "IPPure".to_string(),
            120,
            other_v6_with_purity,
            65,
        );
        assert_eq!(adopted_provider, "ipquery.io");
        assert_eq!(adopted_latency, 65);
        assert_eq!(adopted_other_v6.ip, "2a0c:4e04::2");
        assert_eq!(adopted_other_v6.risk_score, Some(5));

        // Boundary 6 (geo consistency): same IP with conflicting country codes keeps primary geo intact, still fills purity
        let mut geo_conflict_primary = make_probe_ip("79.176.81.141", None, None);
        geo_conflict_primary.country = Some("Taiwan".to_string());
        geo_conflict_primary.country_code = Some("TW".to_string());
        geo_conflict_primary.city = None;
        let geo_conflict_secondary = parse_ipquery_info(
            r#"{
                "ip": "79.176.81.141",
                "location": { "country": "United States", "country_code": "US", "state": "California", "city": "San Jose" },
                "risk": { "is_mobile": false, "is_datacenter": true, "risk_score": 20 }
            }"#,
        )
        .unwrap();
        merge_purity_enrichment(&mut geo_conflict_primary, geo_conflict_secondary);
        assert_eq!(geo_conflict_primary.country_code.as_deref(), Some("TW"));
        assert_eq!(geo_conflict_primary.country.as_deref(), Some("Taiwan"));
        assert_eq!(geo_conflict_primary.region, None);
        assert_eq!(geo_conflict_primary.city, None);
        assert_eq!(geo_conflict_primary.risk_score, Some(20));
        assert_eq!(
            geo_conflict_primary.network_type,
            Some(ExitIpNetworkType::Datacenter)
        );

        // Boundary 7: same IP with matching country codes (case-insensitive) backfills missing city/region
        let mut geo_match_primary = make_probe_ip("79.176.81.141", None, None);
        geo_match_primary.country = Some("Taiwan".to_string());
        geo_match_primary.country_code = Some("TW".to_string());
        geo_match_primary.city = None;
        let geo_match_secondary = parse_ipquery_info(
            r#"{
                "ip": "79.176.81.141",
                "location": { "country": "Taiwan", "country_code": "tw", "city": "Taipei" }
            }"#,
        )
        .unwrap();
        merge_purity_enrichment(&mut geo_match_primary, geo_match_secondary);
        assert_eq!(geo_match_primary.city.as_deref(), Some("Taipei"));

        // Boundary 8: same IP where primary has TW and secondary lacks country_code does NOT fill foreign city
        let mut geo_missing_cc_primary = make_probe_ip("79.176.81.141", None, None);
        geo_missing_cc_primary.country = Some("Taiwan".to_string());
        geo_missing_cc_primary.country_code = Some("TW".to_string());
        geo_missing_cc_primary.city = None;
        let geo_missing_cc_secondary = parse_ipquery_info(
            r#"{
                "ip": "79.176.81.141",
                "location": { "city": "San Jose" }
            }"#,
        )
        .unwrap();
        merge_purity_enrichment(&mut geo_missing_cc_primary, geo_missing_cc_secondary);
        assert_eq!(geo_missing_cc_primary.city, None);

        // Boundary 9: complete IPv6 primary + partial IPv4 secondary (Datacenter only, no location/risk/ASN) keeps IPv6
        let partial_v4_datacenter_only = parse_ipquery_info(
            r#"{
                "ip": "79.176.81.141",
                "risk": { "is_mobile": false, "is_datacenter": true }
            }"#,
        )
        .unwrap();
        let (keep_vs_partial_v4, p9, l9) = resolve_ipquery_secondary(
            v6_primary_complete.clone(),
            "IPPure".to_string(),
            120,
            partial_v4_datacenter_only,
            60,
        );
        assert_eq!(p9, "IPPure");
        assert_eq!(l9, 120);
        assert_eq!(keep_vs_partial_v4.ip, "2a0c:4e04:8807:1a01:b99b:a5b2:538d:9ae5");
        assert_eq!(keep_vs_partial_v4.risk_score, Some(15));

        // Boundary 10: incomplete IPv6 primary + ASN-only IPv4 secondary (no location/risk/network_type) keeps IPv6
        let asn_only_v4 = parse_ipquery_info(
            r#"{
                "ip": "79.176.81.141",
                "isp": { "asn": "AS13335", "org": "Cloudflare", "isp": "Cloudflare" }
            }"#,
        )
        .unwrap();
        let (keep_vs_asn_v4, p10, l10) = resolve_ipquery_secondary(
            v6_primary_incomplete.clone(),
            "IPPure".to_string(),
            120,
            asn_only_v4,
            60,
        );
        assert_eq!(p10, "IPPure");
        assert_eq!(l10, 120);
        assert_eq!(keep_vs_asn_v4.ip, "2a0c:4e04:8807:1a01:b99b:a5b2:538d:9ae5");

        // Boundary 11: complete IPv6 primary (risk=15) + IPv4 secondary with US + Datacenter but no risk_score keeps IPv6
        let v4_no_risk = parse_ipquery_info(
            r#"{
                "ip": "79.176.81.141",
                "location": { "country": "United States", "country_code": "US" },
                "risk": { "is_mobile": false, "is_datacenter": true }
            }"#,
        )
        .unwrap();
        let (keep_vs_no_risk_v4, p11, l11) = resolve_ipquery_secondary(
            v6_primary_complete,
            "IPPure".to_string(),
            120,
            v4_no_risk,
            60,
        );
        assert_eq!(p11, "IPPure");
        assert_eq!(l11, 120);
        assert_eq!(keep_vs_no_risk_v4.ip, "2a0c:4e04:8807:1a01:b99b:a5b2:538d:9ae5");
        assert_eq!(keep_vs_no_risk_v4.risk_score, Some(15));

        // Boundary 12: incomplete IPv6 primary + different IPv6 secondary with risk=5 but no location keeps primary IPv6
        let other_v6_no_location = parse_ipquery_info(
            r#"{
                "ip": "2a0c:4e04::2",
                "risk": { "is_mobile": false, "is_datacenter": true, "risk_score": 5 }
            }"#,
        )
        .unwrap();
        let (keep_vs_no_loc_v6, p12, l12) = resolve_ipquery_secondary(
            v6_primary_incomplete,
            "IPPure".to_string(),
            120,
            other_v6_no_location,
            60,
        );
        assert_eq!(p12, "IPPure");
        assert_eq!(l12, 120);
        assert_eq!(keep_vs_no_loc_v6.ip, "2a0c:4e04:8807:1a01:b99b:a5b2:538d:9ae5");

        // IPv4 primary (risk=25, network=Unknown) + same-IPv4 secondary upgrades Unknown -> Datacenter while preserving primary risk/native/provider
        let v4_primary_unknown = make_probe_ip(
            "79.176.81.141",
            Some(25),
            Some(ExitIpNetworkType::Unknown),
        );
        let v4_same_secondary = parse_ipquery_info(
            r#"{
                "ip": "79.176.81.141",
                "risk": { "is_mobile": false, "is_datacenter": true, "risk_score": 40 }
            }"#,
        )
        .unwrap();
        let (merged_v4, merged_provider, merged_latency) = resolve_ipquery_secondary(
            v4_primary_unknown.clone(),
            "IPPure".to_string(),
            110,
            v4_same_secondary,
            90,
        );
        assert_eq!(merged_provider, "IPPure");
        assert_eq!(merged_latency, 110);
        assert_eq!(merged_v4.risk_score, Some(25));
        assert_eq!(merged_v4.risk_provider.as_deref(), Some("IPPure"));
        assert_eq!(merged_v4.is_native, Some(true));
        assert_eq!(merged_v4.network_type, Some(ExitIpNetworkType::Datacenter));

        // IPv4 primary + different-IPv4 secondary leaves primary untouched
        let v4_other_secondary = parse_ipquery_info(
            r#"{
                "ip": "8.8.8.8",
                "risk": { "is_mobile": false, "is_datacenter": true, "risk_score": 40 }
            }"#,
        )
        .unwrap();
        let (untouched_v4, untouched_provider, untouched_latency) = resolve_ipquery_secondary(
            v4_primary_unknown,
            "IPPure".to_string(),
            110,
            v4_other_secondary,
            90,
        );
        assert_eq!(untouched_provider, "IPPure");
        assert_eq!(untouched_latency, 110);
        assert_eq!(untouched_v4.ip, "79.176.81.141");
        assert_eq!(untouched_v4.network_type, Some(ExitIpNetworkType::Unknown));

        // Total deadline clamping for sequential exit-IP hops
        let base_now = TokioInstant::now();
        let short_total = base_now + Duration::from_millis(1200);
        assert_eq!(
            compute_exit_ip_hop_deadline(base_now, short_total),
            Some(short_total)
        );
        let long_total = base_now + Duration::from_secs(16);
        assert_eq!(
            compute_exit_ip_hop_deadline(base_now, long_total),
            Some(base_now + EXIT_IP_PROVIDER_TIMEOUT)
        );
        assert_eq!(compute_exit_ip_hop_deadline(short_total, short_total), None);
        assert_eq!(
            compute_exit_ip_hop_deadline(short_total + Duration::from_millis(1), short_total),
            None
        );
    }

    #[tokio::test]
    async fn flex_http_reader_decompresses_gzip_and_rejects_oversized_gzip() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let html_payload = b"<html>45631641,null,true,2,1,200,\"SGP\"</html>";
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(html_payload).unwrap();
        let gz_bytes = encoder.finish().unwrap();

        let (mut client, mut server) = tokio::io::duplex(4096);
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gz_bytes.len()
        );
        server.write_all(hdr.as_bytes()).await.unwrap();
        server.write_all(&gz_bytes).await.unwrap();
        drop(server);

        let resp = read_http_response_flex_from_stream(
            &mut client,
            "gemini.google.com",
            TokioInstant::now() + Duration::from_secs(2),
            MAX_EXIT_IP_HEADER_BYTES,
            1024,
            1024,
            true,
            true,
        )
        .await
        .unwrap();
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.body, html_payload);

        // Oversized decompressed payload check (gzip bomb guard)
        let large_payload = vec![b'A'; 512];
        let mut encoder2 = GzEncoder::new(Vec::new(), Compression::default());
        encoder2.write_all(&large_payload).unwrap();
        let gz_large = encoder2.finish().unwrap();

        let (mut client2, mut server2) = tokio::io::duplex(4096);
        let hdr2 = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gz_large.len()
        );
        server2.write_all(hdr2.as_bytes()).await.unwrap();
        server2.write_all(&gz_large).await.unwrap();
        drop(server2);

        let err = read_http_response_flex_from_stream(
            &mut client2,
            "gemini.google.com",
            TokioInstant::now() + Duration::from_secs(2),
            MAX_EXIT_IP_HEADER_BYTES,
            1024,
            128,
            true,
            true,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("Decompressed HTTP response"));

        // Large Gemini-style CSP headers (>16 KB) must succeed with MAX_GEMINI_HEADER_BYTES and fail under 16 KB
        let big_csp = "https://www.google.com ".repeat(1400); // ~32 KB header
        let chunked_hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Security-Policy: {big_csp}\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
        assert!(chunked_hdr.len() > MAX_EXIT_IP_HEADER_BYTES);
        let chunked_body_head = format!("{:x}\r\n", gz_bytes.len());

        let (mut client3, mut server3) = tokio::io::duplex(65536);
        server3.write_all(chunked_hdr.as_bytes()).await.unwrap();
        server3.write_all(chunked_body_head.as_bytes()).await.unwrap();
        server3.write_all(&gz_bytes).await.unwrap();
        server3.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        drop(server3);

        let resp3 = read_http_response_flex_from_stream(
            &mut client3,
            "gemini.google.com",
            TokioInstant::now() + Duration::from_secs(2),
            MAX_GEMINI_HEADER_BYTES,
            MAX_GEMINI_RAW_RESP_BYTES,
            MAX_GEMINI_DECOMPRESSED_BYTES,
            true,
            true,
        )
        .await
        .unwrap();
        assert_eq!(resp3.status_code, 200);
        assert_eq!(resp3.body, html_payload);

        let (mut client4, mut server4) = tokio::io::duplex(65536);
        server4.write_all(chunked_hdr.as_bytes()).await.unwrap();
        server4.write_all(chunked_body_head.as_bytes()).await.unwrap();
        server4.write_all(&gz_bytes).await.unwrap();
        server4.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        drop(server4);

        let err4 = read_http_response_flex_from_stream(
            &mut client4,
            "gemini.google.com",
            TokioInstant::now() + Duration::from_secs(2),
            MAX_EXIT_IP_HEADER_BYTES,
            MAX_GEMINI_RAW_RESP_BYTES,
            MAX_GEMINI_DECOMPRESSED_BYTES,
            true,
            true,
        )
        .await
        .unwrap_err();
        assert!(err4.to_string().contains("HTTP response headers"));

        // Exact max_header_bytes with \r\n\r\n terminator split across reads (after byte 1, 2, or 3) must succeed; +1 byte must fail
        let exact_limit = 512usize;
        let prefix = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Pad: ",
            html_payload.len()
        );
        let exact_hdr = format!("{prefix}{}", "a".repeat(exact_limit - prefix.len()));
        assert_eq!(exact_hdr.len(), exact_limit);

        for split_in_term in [1usize, 2, 3] {
            let (mut client_split, mut server_split) = tokio::io::duplex(4096);
            let hdr_clone = exact_hdr.clone();
            let payload_vec = html_payload.to_vec();
            tokio::spawn(async move {
                server_split.write_all(hdr_clone.as_bytes()).await.unwrap();
                server_split
                    .write_all(&b"\r\n\r\n"[..split_in_term])
                    .await
                    .unwrap();
                server_split.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
                server_split
                    .write_all(&b"\r\n\r\n"[split_in_term..])
                    .await
                    .unwrap();
                server_split.write_all(&payload_vec).await.unwrap();
                server_split.flush().await.unwrap();
            });

            let resp_split = read_http_response_flex_from_stream(
                &mut client_split,
                "gemini.google.com",
                TokioInstant::now() + Duration::from_secs(2),
                exact_limit,
                1024,
                1024,
                true,
                true,
            )
            .await
            .unwrap();
            assert_eq!(resp_split.status_code, 200);
            assert_eq!(resp_split.body, html_payload);
        }

        let over_hdr = format!("{exact_hdr}b\r\n\r\n");
        let (mut client_over, mut server_over) = tokio::io::duplex(4096);
        server_over.write_all(over_hdr.as_bytes()).await.unwrap();
        server_over.write_all(html_payload).await.unwrap();
        drop(server_over);

        let err_over = read_http_response_flex_from_stream(
            &mut client_over,
            "gemini.google.com",
            TokioInstant::now() + Duration::from_secs(2),
            exact_limit,
            1024,
            1024,
            true,
            true,
        )
        .await
        .unwrap_err();
        assert!(err_over.to_string().contains("HTTP response headers"));
    }

    #[tokio::test]
    async fn configure_tcp_keepalive_succeeds_on_loopback_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = accept.await.unwrap();

        let keepalive = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(60))
            .with_interval(Duration::from_secs(15));
        socket2::SockRef::from(&client)
            .set_tcp_keepalive(&keepalive)
            .expect("set_tcp_keepalive should succeed on loopback client socket");
        configure_tcp_keepalive(&client);
        configure_tcp_keepalive(&server);
    }

    #[tokio::test]
    async fn socks5_udp_relay_buffer_reuse_and_bounds_check() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_sock.local_addr().unwrap();
        client_sock.connect(peer_addr).await.unwrap();

        let (control_tx, control_rx) = watch::channel(false);
        let control_watcher = tokio::spawn(std::future::pending::<()>());
        let relay = Socks5UdpRelay {
            control_closed_rx: control_rx,
            control_watcher,
            udp_socket: client_sock,
            relay_addr: peer_addr,
        };

        // send_to_with_buf reuses scratch buffer capacity across multiple packets
        let mut scratch = Vec::with_capacity(256);
        let initial_cap = scratch.capacity();
        let target_v4 = TargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 5353);
        let sent1 = relay
            .send_to_with_buf(&target_v4, b"hello", &mut scratch)
            .await
            .unwrap();
        assert_eq!(sent1, 15);
        assert_eq!(scratch.capacity(), initial_cap);
        let mut recv_tmp = [0u8; 256];
        let (n1, _) = peer.recv_from(&mut recv_tmp).await.unwrap();
        assert_eq!(
            &recv_tmp[..n1],
            &[0, 0, 0, 0x01, 1, 2, 3, 4, 0x14, 0xe9, b'h', b'e', b'l', b'l', b'o']
        );

        let target_v6 = TargetAddr::Ip(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
            443,
        );
        let sent2 = relay
            .send_to_with_buf(&target_v6, b"world!", &mut scratch)
            .await
            .unwrap();
        assert_eq!(sent2, 28);
        assert_eq!(scratch.capacity(), initial_cap);
        let (n2, _) = peer.recv_from(&mut recv_tmp).await.unwrap();
        assert_eq!(n2, 28);
        assert_eq!(&recv_tmp[22..n2], b"world!");

        // recv_from_into_raw decodes IPv4, IPv6, and Domain headers without copying payload
        let mut raw_buf = vec![0u8; 512 + SOCKS5_UDP_HEADER_MAX_LEN];

        let mut pkt_v4 = vec![0, 0, 0, 0x01, 8, 8, 8, 8, 0x00, 0x35];
        pkt_v4.extend_from_slice(b"dns-reply");
        peer.send_to(&pkt_v4, client_addr).await.unwrap();
        let (addr, range) = relay.recv_from_into_raw(&mut raw_buf).await.unwrap();
        assert_eq!(addr, TargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53));
        assert_eq!(&raw_buf[range], b"dns-reply");

        let mut pkt_v6 = vec![0, 0, 0, 0x04];
        pkt_v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        pkt_v6.extend_from_slice(&8443u16.to_be_bytes());
        pkt_v6.extend_from_slice(b"v6-data");
        peer.send_to(&pkt_v6, client_addr).await.unwrap();
        let (addr, range) = relay.recv_from_into_raw(&mut raw_buf).await.unwrap();
        assert_eq!(addr, TargetAddr::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST), 8443));
        assert_eq!(&raw_buf[range], b"v6-data");

        let domain = b"example.com";
        let mut pkt_dom = vec![0, 0, 0, 0x03, domain.len() as u8];
        pkt_dom.extend_from_slice(domain);
        pkt_dom.extend_from_slice(&443u16.to_be_bytes());
        pkt_dom.extend_from_slice(b"quic");
        peer.send_to(&pkt_dom, client_addr).await.unwrap();
        let (addr, range) = relay.recv_from_into_raw(&mut raw_buf).await.unwrap();
        assert_eq!(addr, TargetAddr::Domain("example.com".to_string(), 443));
        assert_eq!(&raw_buf[range], b"quic");

        // recv_from returns Err instead of panicking when payload exceeds out_buf
        let mut oversized = vec![0, 0, 0, 0x01, 1, 1, 1, 1, 0x00, 0x50];
        oversized.extend_from_slice(&[0xAB; 32]);
        peer.send_to(&oversized, client_addr).await.unwrap();
        let mut tiny = [0u8; 8];
        let err = relay.recv_from(&mut tiny).await.unwrap_err();
        assert!(err.to_string().contains("exceeds output buffer"));

        drop(control_tx);
    }
}
