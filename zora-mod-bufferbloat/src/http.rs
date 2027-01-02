//! Lean pure-Rust HTTP/1.1 + rustls streaming client for bufferbloat probing and load generation.
//!
//! Designed strictly for low-memory OpenWrt musl targets (`<= 32 MiB` RSS):
//! - Zero OpenSSL system dependency (`rustls` + `ring` + `webpki-roots`).
//! - Upload workers stream a single static 64 KiB buffer (`UPLOAD_CHUNK`) with zero heap
//!   allocation per stream.
//! - Probe client maintains an independent HTTP/1.1 keep-alive connection (`TCP_NODELAY`) so
//!   each 200 ms latency sample measures pure wire + queue RTT instead of repeated TLS handshakes.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// Fixed 64 KiB static payload reused by all upload workers (zero heap allocation).
pub static UPLOAD_CHUNK: [u8; 65536] = [0x5A; 65536];

/// Per-request upload body size (1 MiB) looped until the upload phase deadline.
pub const UPLOAD_REQ_BYTES: usize = 1024 * 1024;

/// Maximum redirects followed for GET download streams.
const MAX_REDIRECTS: usize = 3;

const USER_AGENT: &str = "zora-mod-bufferbloat/0.2";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl ParsedUrl {
    /// Strict HTTP/HTTPS URL parser rejecting control chars, whitespace, and unsupported schemes.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() || s.len() > 1024 {
            return Err("URL must be 1..1024 bytes".to_string());
        }
        if s.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err("URL must not contain whitespace or control characters".to_string());
        }
        let (https, rest) = if let Some(r) = s.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = s.strip_prefix("http://") {
            (false, r)
        } else {
            return Err("URL must start with http:// or https://".to_string());
        };
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err("URL authority is empty or contains unsupported userinfo".to_string());
        }
        let default_port = if https { 443 } else { 80 };
        let (host, port) = if authority.starts_with('[') {
            let close = authority
                .find(']')
                .ok_or_else(|| "unterminated IPv6 literal in URL".to_string())?;
            let h = &authority[1..close];
            let tail = &authority[close + 1..];
            let p = if tail.is_empty() {
                default_port
            } else if let Some(ps) = tail.strip_prefix(':') {
                ps.parse::<u16>()
                    .map_err(|_| "invalid port in URL".to_string())?
            } else {
                return Err("invalid IPv6 authority syntax".to_string());
            };
            (h.to_string(), p)
        } else if let Some((h, ps)) = authority.rsplit_once(':') {
            let p = ps
                .parse::<u16>()
                .map_err(|_| "invalid port in URL".to_string())?;
            (h.to_string(), p)
        } else {
            (authority.to_string(), default_port)
        };
        if host.is_empty() || port == 0 {
            return Err("URL host or port is invalid".to_string());
        }
        Ok(Self {
            https,
            host,
            port,
            path: if path.is_empty() {
                "/".to_string()
            } else {
                path.to_string()
            },
        })
    }

    pub fn host_header(&self) -> String {
        let is_default = (self.https && self.port == 443) || (!self.https && self.port == 80);
        let h = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if is_default {
            h
        } else {
            format!("{h}:{}", self.port)
        }
    }

    pub fn resolve_redirect(&self, location: &str) -> Result<Self, String> {
        let loc = location.trim();
        if loc.starts_with("http://") || loc.starts_with("https://") {
            return Self::parse(loc);
        }
        if loc.starts_with("//") {
            let scheme = if self.https { "https:" } else { "http:" };
            return Self::parse(&format!("{scheme}{loc}"));
        }
        let scheme = if self.https { "https" } else { "http" };
        let path = if loc.starts_with('/') {
            loc.to_string()
        } else {
            format!("/{loc}")
        };
        Self::parse(&format!("{scheme}://{}{path}", self.host_header()))
    }
}

// `ring` is kept intentionally for zero-CMake static `x86_64`/`aarch64-unknown-linux-musl` builds.
#[allow(deprecated)]
fn shared_tls_config() -> Arc<ClientConfig> {
    static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    Arc::clone(CFG.get_or_init(|| {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("rustls safe default TLS protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        // Force HTTP/1.1 ALPN so our lean streaming client speaks standard HTTP/1.1 everywhere.
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }))
}

/// Resolve probe host addresses and sort IPv4 before IPv6 for deterministic WAN routing.
pub fn resolve_probe_addrs(url: &ParsedUrl) -> Result<Vec<SocketAddr>, String> {
    let mut addrs: Vec<SocketAddr> = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {}:{} failed: {e}", url.host, url.port))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no addresses resolved for {}", url.host));
    }
    addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
    Ok(addrs)
}

pub enum HttpTransport {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl HttpTransport {
    pub fn connect(
        url: &ParsedUrl,
        connect_timeout: Duration,
        io_timeout: Duration,
        pinned_addr: Option<SocketAddr>,
    ) -> Result<Self, String> {
        let tcp = if let Some(addr) = pinned_addr {
            // Connect directly to the pinned edge socket without re-running DNS,
            // preserving `url.host` for TLS SNI and HTTP Host headers.
            TcpStream::connect_timeout(&addr, connect_timeout)
                .map_err(|e| format!("connect {} ({addr}) failed ({e})", url.host))?
        } else {
            let sorted = resolve_probe_addrs(url)?;
            let mut last_err = String::new();
            let mut stream_opt = None;
            let connect_deadline = Instant::now() + connect_timeout;
            for addr in sorted.into_iter().take(4) {
                let rem = connect_deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    if last_err.is_empty() {
                        last_err = "connect timeout".to_string();
                    }
                    break;
                }
                match TcpStream::connect_timeout(&addr, rem) {
                    Ok(s) => {
                        stream_opt = Some(s);
                        break;
                    }
                    Err(e) => last_err = format!("{addr}: {e}"),
                }
            }
            stream_opt.ok_or_else(|| format!("connect {} failed ({last_err})", url.host))?
        };
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(io_timeout));
        let _ = tcp.set_write_timeout(Some(io_timeout));

        if !url.https {
            return Ok(Self::Plain(tcp));
        }

        let server_name = if let Ok(ip) = url.host.parse::<IpAddr>() {
            ServerName::from(ip)
        } else {
            ServerName::try_from(url.host.clone())
                .map_err(|_| format!("invalid TLS SNI host '{}'", url.host))?
        };
        let conn = ClientConnection::new(shared_tls_config(), server_name)
            .map_err(|e| format!("TLS init failed: {e}"))?;
        let mut tls = StreamOwned::new(conn, tcp);
        // Complete TLS handshake up front (and flush client Finished) so probe RTT doesn't include handshake cost.
        while tls.conn.is_handshaking() || tls.conn.wants_write() {
            tls.conn
                .complete_io(&mut tls.sock)
                .map_err(|e| format!("TLS handshake failed: {e}"))?;
        }
        Ok(Self::Tls(Box::new(tls)))
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Plain(s) => s.local_addr().ok(),
            Self::Tls(s) => s.sock.local_addr().ok(),
        }
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Plain(s) => s.peer_addr().ok(),
            Self::Tls(s) => s.sock.peer_addr().ok(),
        }
    }

    pub fn set_io_timeout(&self, io_timeout: Duration) {
        let sock = match self {
            Self::Plain(s) => s,
            Self::Tls(s) => &s.sock,
        };
        let _ = sock.set_read_timeout(Some(io_timeout));
        let _ = sock.set_write_timeout(Some(io_timeout));
    }
}

impl Read for HttpTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for HttpTransport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResponseHead {
    pub status: u16,
    pub content_length: Option<u64>,
    pub chunked: bool,
    pub close: bool,
    pub location: Option<String>,
}

fn is_reconnectable_io_error(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
    )
}

enum ProbeError {
    /// Server closed an idle/keep-alive connection (EOF / UnexpectedEof / ConnectionReset / BrokenPipe).
    ConnectionClosed(String),
    /// Non-reconnectable failure (timeout, HTTP 5xx, malformed headers).
    Other(String),
}

impl ProbeError {
    fn into_message(self) -> String {
        match self {
            Self::ConnectionClosed(s) | Self::Other(s) => s,
        }
    }
}

fn parse_response_head_after_status<R: BufRead>(
    reader: &mut R,
    status_line: &str,
) -> Result<ResponseHead, String> {
    let mut parts = status_line.split_whitespace();
    let _ver = parts
        .next()
        .ok_or_else(|| "malformed HTTP status line".to_string())?;
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("invalid HTTP status '{}'", status_line.trim()))?;

    let mut content_length = None;
    let mut chunked = false;
    let mut close = false;
    let mut location = None;

    for _ in 0..64 {
        let mut line = String::new();
        let bytes = reader
            .read_line(&mut line)
            .map_err(|e| format!("read HTTP header failed: {e}"))?;
        if bytes == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "content-length" => content_length = val.parse::<u64>().ok(),
                "transfer-encoding" => {
                    if val.to_ascii_lowercase().contains("chunked") {
                        chunked = true;
                    }
                }
                "connection" => {
                    if val.to_ascii_lowercase().contains("close") {
                        close = true;
                    }
                }
                "location" => location = Some(val.to_string()),
                _ => {}
            }
        }
    }

    Ok(ResponseHead {
        status,
        content_length,
        chunked,
        close,
        location,
    })
}

fn read_response_head<R: BufRead>(reader: &mut R) -> Result<ResponseHead, String> {
    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .map_err(|e| format!("read HTTP status failed: {e}"))?;
    if n == 0 {
        return Err("EOF reading HTTP status".to_string());
    }
    parse_response_head_after_status(reader, &status_line)
}

fn read_response_head_probe<R: BufRead>(reader: &mut R) -> Result<ResponseHead, ProbeError> {
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line).map_err(|e| {
        let msg = format!("read HTTP status failed: {e}");
        if is_reconnectable_io_error(e.kind()) {
            ProbeError::ConnectionClosed(msg)
        } else {
            ProbeError::Other(msg)
        }
    })?;
    if n == 0 {
        return Err(ProbeError::ConnectionClosed(
            "EOF reading HTTP status".to_string(),
        ));
    }
    parse_response_head_after_status(reader, &status_line).map_err(ProbeError::Other)
}

fn drain_small_body<R: BufRead>(reader: &mut R, head: &ResponseHead) -> Result<(), String> {
    if head.status == 204 || head.status == 304 || (100..200).contains(&head.status) {
        return Ok(());
    }
    let mut scratch = [0u8; 4096];
    if head.chunked {
        let mut total = 0usize;
        loop {
            let mut size_line = String::new();
            let n = reader
                .read_line(&mut size_line)
                .map_err(|e| format!("read chunk size failed: {e}"))?;
            if n == 0 {
                break;
            }
            let hex = size_line.split(';').next().unwrap_or("").trim();
            let mut rem = usize::from_str_radix(hex, 16)
                .map_err(|_| format!("invalid chunk size '{hex}'"))?;
            if rem == 0 {
                let mut crlf = String::new();
                let _ = reader.read_line(&mut crlf);
                break;
            }
            while rem > 0 {
                let want = rem.min(scratch.len());
                let got = reader
                    .read(&mut scratch[..want])
                    .map_err(|e| format!("read chunk body failed: {e}"))?;
                if got == 0 {
                    return Err("EOF in chunked body".to_string());
                }
                rem -= got;
                total += got;
                if total > 512 * 1024 {
                    return Err("probe body exceeded 512 KiB".to_string());
                }
            }
            let mut crlf = String::new();
            let _ = reader.read_line(&mut crlf);
        }
        return Ok(());
    }
    if let Some(mut rem) = head.content_length {
        if rem > 512 * 1024 {
            return Err("probe Content-Length exceeded 512 KiB".to_string());
        }
        while rem > 0 {
            let want = (rem as usize).min(scratch.len());
            let got = reader
                .read(&mut scratch[..want])
                .map_err(|e| format!("drain probe body failed: {e}"))?;
            if got == 0 {
                return Err("EOF draining probe body".to_string());
            }
            rem -= got as u64;
        }
    }
    Ok(())
}

/// Independent persistent HTTP/1.1 keep-alive RTT probe client.
pub struct ProbeClient {
    url: ParsedUrl,
    default_timeout: Duration,
    pinned_addr: Option<SocketAddr>,
    conn: Option<BufReader<HttpTransport>>,
    local_addr: Option<SocketAddr>,
    peer_addr: Option<SocketAddr>,
    #[cfg(test)]
    connect_delay_for_test: Duration,
}

impl ProbeClient {
    pub fn new(url: ParsedUrl) -> Self {
        Self::new_pinned(url, Duration::from_millis(1500), None)
    }

    pub fn new_pinned(
        url: ParsedUrl,
        timeout: Duration,
        pinned_addr: Option<SocketAddr>,
    ) -> Self {
        Self {
            url,
            default_timeout: timeout,
            pinned_addr,
            conn: None,
            local_addr: None,
            peer_addr: None,
            #[cfg(test)]
            connect_delay_for_test: Duration::ZERO,
        }
    }

    pub fn set_pinned_addr(&mut self, addr: Option<SocketAddr>) {
        self.pinned_addr = addr;
    }

    pub fn pinned_addr(&self) -> Option<SocketAddr> {
        self.pinned_addr
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer_addr
    }

    /// Establish the underlying TCP (+ TLS) transport using the client's default timeout.
    pub fn ensure_connected(&mut self) -> Result<(), String> {
        self.connect(self.default_timeout)
    }

    /// Establish the underlying TCP (+ TLS) transport up front if not already connected.
    pub fn connect(&mut self, timeout: Duration) -> Result<(), String> {
        if self.conn.is_some() {
            return Ok(());
        }
        #[cfg(test)]
        if !self.connect_delay_for_test.is_zero() {
            std::thread::sleep(self.connect_delay_for_test);
        }
        let t = HttpTransport::connect(&self.url, timeout, timeout, self.pinned_addr)?;
        self.local_addr = t.local_addr();
        self.peer_addr = t.peer_addr();
        self.conn = Some(BufReader::with_capacity(4096, t));
        Ok(())
    }

    fn reset_conn(&mut self) {
        self.conn = None;
        self.local_addr = None;
        self.peer_addr = None;
    }

    /// Send one HTTP/1.1 probe on an already-established transport, timing strictly
    /// around request write + response header read (never TCP/TLS handshake setup).
    fn send_and_read_probe(
        &mut self,
        timeout: Duration,
        require_2xx: bool,
    ) -> Result<f64, ProbeError> {
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n",
            self.url.path,
            self.url.host_header()
        );
        let Some(reader) = self.conn.as_mut() else {
            return Err(ProbeError::ConnectionClosed(
                "probe transport not connected".to_string(),
            ));
        };
        reader.get_ref().set_io_timeout(timeout);
        let t0 = Instant::now();
        let write_res = reader
            .get_mut()
            .write_all(req.as_bytes())
            .and_then(|_| reader.get_mut().flush());
        if let Err(e) = write_res {
            let msg = format!("probe write failed: {e}");
            return Err(if is_reconnectable_io_error(e.kind()) {
                ProbeError::ConnectionClosed(msg)
            } else {
                ProbeError::Other(msg)
            });
        }
        let head = read_response_head_probe(reader)?;
        let rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let drain_ok = drain_small_body(reader, &head).is_ok();
        let bad_status = if require_2xx {
            !(200..300).contains(&head.status)
        } else {
            head.status >= 500
        };
        if head.close || !drain_ok || bad_status {
            self.reset_conn();
        }
        if bad_status {
            return Err(ProbeError::Other(format!("probe HTTP {}", head.status)));
        }
        Ok(rtt_ms)
    }

    fn measure_rtt_inner(&mut self, timeout: Duration, require_2xx: bool) -> Result<f64, String> {
        if self.conn.is_none() {
            self.connect(timeout)?;
        }
        match self.send_and_read_probe(timeout, require_2xx) {
            Ok(rtt_ms) => Ok(rtt_ms),
            Err(ProbeError::ConnectionClosed(_)) => {
                // Server closed an idle/keep-alive socket after N requests: silently drop,
                // reconnect outside the timer, and retry once with a fresh Instant::now().
                self.reset_conn();
                self.connect(timeout)?;
                match self.send_and_read_probe(timeout, require_2xx) {
                    Ok(rtt_ms) => Ok(rtt_ms),
                    Err(e) => {
                        self.reset_conn();
                        Err(e.into_message())
                    }
                }
            }
            Err(ProbeError::Other(e)) => {
                self.reset_conn();
                Err(e)
            }
        }
    }

    /// Perform one HTTP/1.1 keep-alive probe and return RTT in milliseconds.
    ///
    /// Ensures TCP+TLS transport setup (and any silent reconnect after server keep-alive
    /// close) completes strictly BEFORE `Instant::now()` starts so handshake time is never
    /// reported as a latency spike.
    pub fn measure_rtt_ms(&mut self, timeout: Duration) -> Result<f64, String> {
        self.measure_rtt_inner(timeout, false)
    }

    /// Like `measure_rtt_ms`, but rejects non-2xx responses (used for OoklaServer `/hello` checks).
    pub fn measure_rtt_ms_2xx(&mut self, timeout: Duration) -> Result<f64, String> {
        self.measure_rtt_inner(timeout, true)
    }
}

fn read_bounded_body<R: BufRead>(
    reader: &mut R,
    head: &ResponseHead,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    if head.status == 204 || head.status == 304 || (100..200).contains(&head.status) {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut scratch = [0u8; 4096];

    if head.chunked {
        loop {
            if Instant::now() >= deadline {
                return Err("HTTP GET timed out reading chunked body".to_string());
            }
            let mut size_line = String::new();
            let n = reader
                .read_line(&mut size_line)
                .map_err(|e| format!("read chunk size failed: {e}"))?;
            if n == 0 {
                break;
            }
            let hex = size_line.split(';').next().unwrap_or("").trim();
            if hex.is_empty() {
                continue;
            }
            let mut rem = usize::from_str_radix(hex, 16)
                .map_err(|_| format!("invalid chunk size '{hex}'"))?;
            if rem == 0 {
                let mut crlf = String::new();
                let _ = reader.read_line(&mut crlf);
                break;
            }
            if out.len().saturating_add(rem) > max_bytes {
                return Err(format!("response exceeded {max_bytes} byte cap"));
            }
            while rem > 0 {
                if Instant::now() >= deadline {
                    return Err("HTTP GET timed out reading chunk payload".to_string());
                }
                let want = rem.min(scratch.len());
                let got = reader
                    .read(&mut scratch[..want])
                    .map_err(|e| format!("read chunk payload failed: {e}"))?;
                if got == 0 {
                    return Err("EOF in chunked response body".to_string());
                }
                out.extend_from_slice(&scratch[..got]);
                rem -= got;
            }
            let mut crlf = String::new();
            let _ = reader.read_line(&mut crlf);
        }
        return Ok(out);
    }

    if let Some(cl) = head.content_length {
        if cl > max_bytes as u64 {
            return Err(format!(
                "response Content-Length {cl} exceeded {max_bytes} byte cap"
            ));
        }
        let mut rem = cl as usize;
        out.reserve(rem.min(32 * 1024));
        while rem > 0 {
            if Instant::now() >= deadline {
                return Err("HTTP GET timed out reading response body".to_string());
            }
            let want = rem.min(scratch.len());
            let got = reader
                .read(&mut scratch[..want])
                .map_err(|e| format!("read response body failed: {e}"))?;
            if got == 0 {
                return Err("EOF reading response body".to_string());
            }
            out.extend_from_slice(&scratch[..got]);
            rem -= got;
        }
        return Ok(out);
    }

    loop {
        if Instant::now() >= deadline {
            return Err("HTTP GET timed out reading EOF response".to_string());
        }
        let got = reader
            .read(&mut scratch)
            .map_err(|e| format!("read response body failed: {e}"))?;
        if got == 0 {
            break;
        }
        if out.len().saturating_add(got) > max_bytes {
            return Err(format!("response exceeded {max_bytes} byte cap"));
        }
        out.extend_from_slice(&scratch[..got]);
    }
    Ok(out)
}

/// Perform a bounded HTTP/HTTPS GET request and return the UTF-8 response body.
/// Supports redirects (up to `MAX_REDIRECTS`), `Content-Length`, and `Transfer-Encoding: chunked`.
pub fn fetch_text_get(url: &str, timeout_ms: u64, max_bytes: usize) -> Result<String, String> {
    let mut active_url = ParsedUrl::parse(url)?;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(200));

    for _hop in 0..=MAX_REDIRECTS {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("HTTP GET timed out".to_string());
        }
        let mut transport = HttpTransport::connect(&active_url, rem, rem, None)?;
        let io_rem = deadline.saturating_duration_since(Instant::now());
        if io_rem.is_zero() {
            return Err("HTTP GET timed out after connect".to_string());
        }
        transport.set_io_timeout(io_rem);

        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nAccept: application/json, */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            active_url.path,
            active_url.host_header()
        );
        transport
            .write_all(req.as_bytes())
            .and_then(|_| transport.flush())
            .map_err(|e| format!("HTTP GET write failed: {e}"))?;

        let mut reader = BufReader::with_capacity(8192, transport);
        let head = read_response_head(&mut reader)?;
        if matches!(head.status, 301 | 302 | 303 | 307 | 308) && head.location.is_some() {
            let loc = head.location.as_deref().unwrap_or("");
            active_url = active_url.resolve_redirect(loc)?;
            continue;
        }
        if !(200..300).contains(&head.status) {
            return Err(format!("HTTP {}", head.status));
        }
        let bytes = read_bounded_body(&mut reader, &head, max_bytes, deadline)?;
        return String::from_utf8(bytes)
            .map_err(|e| format!("HTTP response is not valid UTF-8: {e}"));
    }

    Err("too many HTTP redirects".to_string())
}

#[allow(clippy::too_many_arguments)]
fn stream_download_body(
    reader: &mut BufReader<HttpTransport>,
    head: &ResponseHead,
    buf: &mut [u8],
    deadline: Instant,
    byte_cap: u64,
    total_bytes: &Arc<AtomicU64>,
    cancel: &Arc<AtomicBool>,
    last_err: &mut Option<String>,
) -> bool {
    if head.chunked {
        loop {
            if cancel.load(Ordering::Acquire)
                || Instant::now() >= deadline
                || total_bytes.load(Ordering::Relaxed) >= byte_cap
            {
                return false;
            }
            let mut size_line = String::new();
            match reader.read_line(&mut size_line) {
                Ok(0) => return false,
                Ok(_) => {}
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    continue;
                }
                Err(e) => {
                    *last_err = Some(format!("download chunk size error: {e}"));
                    return false;
                }
            }
            let hex = size_line.split(';').next().unwrap_or("").trim();
            if hex.is_empty() {
                continue;
            }
            let Ok(mut rem) = usize::from_str_radix(hex, 16) else {
                *last_err = Some(format!("invalid download chunk size '{hex}'"));
                return false;
            };
            if rem == 0 {
                // Consume trailer lines until blank line so the keep-alive stream stays framed.
                for _ in 0..16 {
                    let mut trailer = String::new();
                    match reader.read_line(&mut trailer) {
                        Ok(0) => return false,
                        Ok(_) if trailer == "\r\n" || trailer == "\n" => return !head.close,
                        Ok(_) => {}
                        Err(_) => return false,
                    }
                }
                return false;
            }
            while rem > 0 {
                if cancel.load(Ordering::Acquire)
                    || Instant::now() >= deadline
                    || total_bytes.load(Ordering::Relaxed) >= byte_cap
                {
                    return false;
                }
                let want = buf.len().min(rem);
                match reader.read(&mut buf[..want]) {
                    Ok(0) => return false,
                    Ok(n) => {
                        rem -= n;
                        total_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::TimedOut =>
                    {
                        continue;
                    }
                    Err(e) => {
                        *last_err = Some(format!("download chunk read error: {e}"));
                        return false;
                    }
                }
            }
            let mut crlf = String::new();
            if reader.read_line(&mut crlf).is_err() {
                return false;
            }
        }
    }

    if let Some(mut rem) = head.content_length {
        while rem > 0
            && !cancel.load(Ordering::Acquire)
            && Instant::now() < deadline
            && total_bytes.load(Ordering::Relaxed) < byte_cap
        {
            let want = buf.len().min(rem as usize);
            match reader.read(&mut buf[..want]) {
                Ok(0) => return false,
                Ok(n) => {
                    rem -= n as u64;
                    total_bytes.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    continue;
                }
                Err(e) => {
                    *last_err = Some(format!("download read error: {e}"));
                    return false;
                }
            }
        }
        return rem == 0 && !head.close;
    }

    // Unknown length: stream until EOF (connection cannot be safely reused).
    while !cancel.load(Ordering::Acquire)
        && Instant::now() < deadline
        && total_bytes.load(Ordering::Relaxed) < byte_cap
    {
        match reader.read(buf) {
            Ok(0) => break,
            Ok(n) => {
                total_bytes.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => {
                *last_err = Some(format!("download read error: {e}"));
                break;
            }
        }
    }
    false
}

/// Stream HTTP GET traffic on one worker until `deadline`, `byte_cap`, or `cancel`.
/// Reuses keep-alive connections on the same host/port to avoid redundant TLS handshakes.
pub fn run_download_worker(
    initial_url: &ParsedUrl,
    deadline: Instant,
    byte_cap: u64,
    total_bytes: &Arc<AtomicU64>,
    cancel: &Arc<AtomicBool>,
) -> Result<(), String> {
    let mut buf = [0u8; 65536];
    let mut active_url = initial_url.clone();
    let mut last_err: Option<String> = None;
    let mut had_success = false;
    let mut reusable: Option<BufReader<HttpTransport>> = None;

    while !cancel.load(Ordering::Acquire)
        && Instant::now() < deadline
        && total_bytes.load(Ordering::Relaxed) < byte_cap
    {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let io_to = remaining.min(Duration::from_millis(1200));
        let conn_to = remaining.min(Duration::from_millis(2500));

        let mut stream_head: Option<(BufReader<HttpTransport>, ResponseHead)> = None;

        // Try reusing an existing keep-alive connection first to skip TLS handshake overhead.
        if let Some(mut reader) = reusable.take() {
            reader.get_ref().set_io_timeout(io_to);
            let req = format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nAccept-Encoding: identity\r\nConnection: keep-alive\r\n\r\n",
                active_url.path,
                active_url.host_header()
            );
            let write_ok = reader
                .get_mut()
                .write_all(req.as_bytes())
                .and_then(|_| reader.get_mut().flush())
                .is_ok();
            if write_ok {
                if let Ok(head) = read_response_head(&mut reader) {
                    if (200..300).contains(&head.status) {
                        stream_head = Some((reader, head));
                    }
                }
            }
        }

        // Fresh connection + redirect resolution path when no keep-alive socket was reused.
        if stream_head.is_none() {
            let mut redirect_hops = 0usize;
            while redirect_hops <= MAX_REDIRECTS {
                let mut transport = match HttpTransport::connect(&active_url, conn_to, io_to, None) {
                    Ok(t) => t,
                    Err(e) => {
                        last_err = Some(e);
                        break;
                    }
                };
                let req = format!(
                    "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nAccept-Encoding: identity\r\nConnection: keep-alive\r\n\r\n",
                    active_url.path,
                    active_url.host_header()
                );
                if let Err(e) = transport.write_all(req.as_bytes()).and_then(|_| transport.flush())
                {
                    last_err = Some(format!("download request failed: {e}"));
                    break;
                }
                let mut reader = BufReader::with_capacity(16384, transport);
                match read_response_head(&mut reader) {
                    Ok(head)
                        if matches!(head.status, 301 | 302 | 303 | 307 | 308)
                            && head.location.is_some() =>
                    {
                        let loc = head.location.as_deref().unwrap_or("");
                        match active_url.resolve_redirect(loc) {
                            Ok(next) => {
                                active_url = next;
                                redirect_hops += 1;
                                continue;
                            }
                            Err(e) => {
                                last_err = Some(e);
                                break;
                            }
                        }
                    }
                    Ok(head) if (200..300).contains(&head.status) => {
                        stream_head = Some((reader, head));
                        break;
                    }
                    Ok(head) => {
                        last_err = Some(format!("HTTP {}", head.status));
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                        break;
                    }
                }
            }
        }

        let Some((mut reader, head)) = stream_head else {
            // Brief backoff before retry if deadline allows.
            std::thread::sleep(Duration::from_millis(120));
            continue;
        };
        had_success = true;

        let keep_alive_ok = stream_download_body(
            &mut reader,
            &head,
            &mut buf,
            deadline,
            byte_cap,
            total_bytes,
            cancel,
            &mut last_err,
        );
        if keep_alive_ok {
            reusable = Some(reader);
        }
    }

    if had_success {
        Ok(())
    } else {
        Err(last_err.unwrap_or_else(|| "download failed".to_string()))
    }
}

/// Stream HTTP POST traffic on one worker using the static 64 KiB `UPLOAD_CHUNK` buffer.
/// Honestly returns an error if the server rejects with 403/429/5xx or times out.
pub fn run_upload_worker(
    url: &ParsedUrl,
    deadline: Instant,
    byte_cap: u64,
    total_bytes: &Arc<AtomicU64>,
    cancel: &Arc<AtomicBool>,
) -> Result<(), String> {
    let mut last_err: Option<String> = None;
    let mut accepted_bytes = 0u64;

    while !cancel.load(Ordering::Acquire)
        && Instant::now() < deadline
        && total_bytes.load(Ordering::Relaxed) < byte_cap
    {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let io_to = remaining.min(Duration::from_millis(1500));
        let conn_to = remaining.min(Duration::from_millis(2500));

        let mut transport = match HttpTransport::connect(url, conn_to, io_to, None) {
            Ok(t) => t,
            Err(e) => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(150));
                continue;
            }
        };

        let left_cap = byte_cap.saturating_sub(total_bytes.load(Ordering::Relaxed));
        let body_len = (left_cap as usize).clamp(UPLOAD_CHUNK.len(), UPLOAD_REQ_BYTES);
        let req_head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nContent-Type: application/octet-stream\r\nContent-Length: {body_len}\r\nConnection: close\r\n\r\n",
            url.path,
            url.host_header()
        );
        if let Err(e) = transport.write_all(req_head.as_bytes()) {
            last_err = Some(format!("upload header write failed: {e}"));
            break;
        }

        let mut sent_this_req = 0usize;
        let mut aborted_early = false;
        while sent_this_req < body_len {
            if cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
                aborted_early = true;
                break;
            }
            let want = (body_len - sent_this_req).min(UPLOAD_CHUNK.len());
            match transport.write(&UPLOAD_CHUNK[..want]) {
                Ok(0) => {
                    last_err = Some("upload socket closed early".to_string());
                    aborted_early = true;
                    break;
                }
                Ok(n) => {
                    sent_this_req += n;
                    total_bytes.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    if Instant::now() >= deadline {
                        aborted_early = true;
                        break;
                    }
                    continue;
                }
                Err(e) => {
                    last_err = Some(format!("upload write failed: {e}"));
                    aborted_early = true;
                    break;
                }
            }
        }
        let _ = transport.flush();

        // Check response status on completed requests (and also peek if server already rejected mid-body).
        let mut reader = BufReader::with_capacity(2048, transport);
        match read_response_head(&mut reader) {
            Ok(head) if (200..300).contains(&head.status) => {
                accepted_bytes = accepted_bytes.saturating_add(sent_this_req as u64);
            }
            Ok(head) => {
                // Server explicitly rejected (e.g. 403/405/429/500) — subtract unaccepted bytes!
                total_bytes.fetch_sub(
                    (sent_this_req as u64).min(total_bytes.load(Ordering::Relaxed)),
                    Ordering::Relaxed,
                );
                last_err = Some(format!("HTTP {}", head.status));
                break;
            }
            Err(e) => {
                let ended_normally =
                    Instant::now() >= deadline || cancel.load(Ordering::Acquire);
                if aborted_early && ended_normally && sent_this_req > 0 {
                    // Phase deadline/cancel reached mid-upload after server accepted TCP stream.
                    accepted_bytes = accepted_bytes.saturating_add(sent_this_req as u64);
                    break;
                }
                if aborted_early && sent_this_req > 0 {
                    total_bytes.fetch_sub(
                        (sent_this_req as u64).min(total_bytes.load(Ordering::Relaxed)),
                        Ordering::Relaxed,
                    );
                }
                last_err = Some(e);
                break;
            }
        }
    }

    if accepted_bytes > 0 {
        Ok(())
    } else {
        Err(last_err.unwrap_or_else(|| "upload failed".to_string()))
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::atomic::AtomicUsize;
    use std::thread;

    use super::*;

    #[test]
    fn probe_client_exposes_addrs_and_download_reuses_keep_alive() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let dl_conns = Arc::new(AtomicUsize::new(0));
        let dl_conns_bg = Arc::clone(&dl_conns);
        let dl_reqs = Arc::new(AtomicUsize::new(0));
        let dl_reqs_bg = Arc::clone(&dl_reqs);

        let srv = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let s_stop = Arc::clone(&stop_bg);
                        let c_cnt = Arc::clone(&dl_conns_bg);
                        let r_cnt = Arc::clone(&dl_reqs_bg);
                        thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
                            let _ = stream.set_write_timeout(Some(Duration::from_millis(400)));
                            let mut reader = BufReader::new(stream);
                            let mut counted_dl = false;
                            while !s_stop.load(Ordering::Acquire) {
                                let mut req_line = String::new();
                                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                                    break;
                                }
                                let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                                loop {
                                    let mut h = String::new();
                                    if reader.read_line(&mut h).unwrap_or(0) == 0
                                        || h == "\r\n"
                                        || h == "\n"
                                    {
                                        break;
                                    }
                                }
                                if path == "/probe" {
                                    let resp = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                                    if reader.get_mut().write_all(resp).is_err() {
                                        break;
                                    }
                                } else if path == "/dl" {
                                    if !counted_dl {
                                        c_cnt.fetch_add(1, Ordering::Relaxed);
                                        counted_dl = true;
                                    }
                                    r_cnt.fetch_add(1, Ordering::Relaxed);
                                    let body = [0x41u8; 32768];
                                    let head = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                        body.len()
                                    );
                                    if reader.get_mut().write_all(head.as_bytes()).is_err()
                                        || reader.get_mut().write_all(&body).is_err()
                                    {
                                        break;
                                    }
                                } else {
                                    break;
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let probe_url = ParsedUrl::parse(&format!("http://127.0.0.1:{port}/probe")).unwrap();
        let mut pc = ProbeClient::new(probe_url);
        assert!(pc.local_addr().is_none());
        assert!(pc.peer_addr().is_none());
        pc.connect(Duration::from_millis(500)).expect("connect");
        let local1 = pc.local_addr().expect("local_addr");
        let peer1 = pc.peer_addr().expect("peer_addr");
        assert_eq!(peer1.port(), port);
        assert!(local1.port() > 0);
        let rtt = pc.measure_rtt_ms(Duration::from_millis(500)).expect("probe");
        assert!(rtt >= 0.0);
        assert_eq!(pc.local_addr(), Some(local1));

        let dl_url = ParsedUrl::parse(&format!("http://127.0.0.1:{port}/dl")).unwrap();
        let total = Arc::new(AtomicU64::new(0));
        let cancel = Arc::new(AtomicBool::new(false));
        let deadline = Instant::now() + Duration::from_millis(250);
        run_download_worker(&dl_url, deadline, 512 * 1024, &total, &cancel).expect("dl");
        assert!(total.load(Ordering::Relaxed) >= 65536);
        assert!(dl_reqs.load(Ordering::Relaxed) >= 2);
        assert_eq!(
            dl_conns.load(Ordering::Relaxed),
            1,
            "download worker should reuse single keep-alive TCP connection"
        );

        stop.store(true, Ordering::Release);
        let _ = srv.join();
    }

    #[test]
    fn probe_reconnect_excludes_handshake_delay_from_rtt() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let accepted_conns = Arc::new(AtomicUsize::new(0));
        let accepted_bg = Arc::clone(&accepted_conns);

        let srv = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let conn_num = accepted_bg.fetch_add(1, Ordering::AcqRel) + 1;
                        let s_stop = Arc::clone(&stop_bg);
                        thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(600)));
                            let _ = stream.set_write_timeout(Some(Duration::from_millis(600)));
                            let mut reader = BufReader::new(stream);
                            let mut req_on_conn = 0usize;
                            while !s_stop.load(Ordering::Acquire) {
                                let mut req_line = String::new();
                                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                                    break;
                                }
                                loop {
                                    let mut h = String::new();
                                    if reader.read_line(&mut h).unwrap_or(0) == 0
                                        || h == "\r\n"
                                        || h == "\n"
                                    {
                                        break;
                                    }
                                }
                                req_on_conn += 1;
                                // On connection #1, close the keep-alive socket silently when request #2 arrives!
                                if conn_num == 1 && req_on_conn == 2 {
                                    break;
                                }
                                let resp = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                                if reader.get_mut().write_all(resp).is_err() {
                                    break;
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let probe_url = ParsedUrl::parse(&format!("http://127.0.0.1:{port}/probe")).unwrap();
        let mut pc = ProbeClient::new(probe_url);
        pc.connect_delay_for_test = Duration::from_millis(120);

        // Request #1: starts unconnected, connects with 120 ms simulated TCP+TLS delay,
        // yet reported RTT must exclude the 120 ms connect setup time!
        let wall1 = Instant::now();
        let rtt1 = pc
            .measure_rtt_ms(Duration::from_millis(800))
            .expect("probe #1");
        assert!(
            wall1.elapsed() >= Duration::from_millis(110),
            "expected simulated initial connect delay to execute"
        );
        assert!(
            rtt1 < 80.0,
            "initial connect delay must be excluded from RTT, got {rtt1:.1} ms"
        );
        let local1 = pc.local_addr().expect("local_addr after probe #1");

        // Request #2: server silently closes keep-alive socket #1 on request #2; client must
        // drop the stale socket, reconnect with 120 ms handshake delay, reset Instant::now(),
        // and retry cleanly so the 120 ms reconnect setup time is NEVER counted in rtt_ms!
        let wall2 = Instant::now();
        let rtt2 = pc
            .measure_rtt_ms(Duration::from_millis(800))
            .expect("probe #2 after silent keep-alive close");
        assert!(
            wall2.elapsed() >= Duration::from_millis(110),
            "expected simulated reconnect delay to execute"
        );
        assert!(
            rtt2 < 80.0,
            "silent keep-alive reconnect handshake must be excluded from RTT, got {rtt2:.1} ms"
        );
        let local2 = pc.local_addr().expect("local_addr after probe #2");
        assert_ne!(
            local1, local2,
            "expected new local ephemeral port after silent keep-alive reconnect"
        );
        assert_eq!(accepted_conns.load(Ordering::Acquire), 2);

        stop.store(true, Ordering::Release);
        let _ = srv.join();
    }

    #[test]
    fn fetch_text_get_handles_content_length_chunked_redirect_and_cap() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let srv = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                        let mut reader = BufReader::new(stream);
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                            continue;
                        }
                        let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                        loop {
                            let mut h = String::new();
                            if reader.read_line(&mut h).unwrap_or(0) == 0
                                || h == "\r\n"
                                || h == "\n"
                            {
                                break;
                            }
                        }
                        let resp: Vec<u8> = match path {
                            "/cl" => b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}".to_vec(),
                            "/chunked" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\n[{\"a\"\r\n4\r\n:1}]\r\n0\r\n\r\n".to_vec(),
                            "/redir" => b"HTTP/1.1 302 Found\r\nLocation: /chunked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                            "/big" => b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\n0123456789012345678901234567890123456789012345678901234567890123".to_vec(),
                            _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                        };
                        let _ = reader.get_mut().write_all(&resp);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let cl = fetch_text_get(&format!("http://127.0.0.1:{port}/cl"), 2000, 1024).unwrap();
        assert_eq!(cl, "{\"ok\":true}");

        let ch = fetch_text_get(&format!("http://127.0.0.1:{port}/chunked"), 2000, 1024).unwrap();
        assert_eq!(ch, "[{\"a\":1}]");

        let rd = fetch_text_get(&format!("http://127.0.0.1:{port}/redir"), 2000, 1024).unwrap();
        assert_eq!(rd, "[{\"a\":1}]");

        assert!(fetch_text_get(&format!("http://127.0.0.1:{port}/big"), 2000, 16).is_err());
        assert!(fetch_text_get(&format!("http://127.0.0.1:{port}/404"), 2000, 1024).is_err());

        stop.store(true, Ordering::Release);
        let _ = srv.join();
    }

    #[test]
    fn probe_client_pinned_addr_skips_dns_preserves_host_and_reuses_ip_on_reconnect() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let pinned = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        // Also confirm resolve_probe_addrs resolves numeric loopback cleanly with IPv4 first.
        let numeric_url =
            ParsedUrl::parse(&format!("http://127.0.0.1:{}/probe", pinned.port())).unwrap();
        let resolved = resolve_probe_addrs(&numeric_url).expect("resolve loopback");
        assert_eq!(resolved.first().copied(), Some(pinned));

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let seen_hosts: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_hosts_bg = Arc::clone(&seen_hosts);
        let accepted_conns = Arc::new(AtomicUsize::new(0));
        let accepted_bg = Arc::clone(&accepted_conns);

        let srv = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let conn_num = accepted_bg.fetch_add(1, Ordering::AcqRel) + 1;
                        let s_stop = Arc::clone(&stop_bg);
                        let hosts = Arc::clone(&seen_hosts_bg);
                        thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                            let mut reader = BufReader::new(stream);
                            let mut req_on_conn = 0usize;
                            while !s_stop.load(Ordering::Acquire) {
                                let mut req_line = String::new();
                                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                                    break;
                                }
                                let mut host_hdr = String::new();
                                loop {
                                    let mut h = String::new();
                                    if reader.read_line(&mut h).unwrap_or(0) == 0
                                        || h == "\r\n"
                                        || h == "\n"
                                    {
                                        break;
                                    }
                                    let Some((k, v)) = h.split_once(':') else {
                                        continue;
                                    };
                                    if k.trim().eq_ignore_ascii_case("host") {
                                        host_hdr = v.trim().to_string();
                                    }
                                }
                                req_on_conn += 1;
                                // Force a silent keep-alive close on connection #1's 3rd request
                                // so ProbeClient reconnects using its pinned SocketAddr.
                                if conn_num == 1 && req_on_conn == 3 {
                                    break;
                                }
                                hosts.lock().unwrap().push(host_hdr);
                                let resp = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                                if reader.get_mut().write_all(resp).is_err() {
                                    break;
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        // Non-resolvable virtual domain: must succeed strictly via pinned SocketAddr without DNS.
        let virtual_url = ParsedUrl::parse("http://probe.example.test/probe").unwrap();
        let mut pc = ProbeClient::new_pinned(virtual_url, Duration::from_millis(500), Some(pinned));
        assert_eq!(pc.pinned_addr(), Some(pinned));

        pc.ensure_connected().expect("pinned initial connect");
        assert_eq!(pc.peer_addr(), Some(pinned));
        let local1 = pc.local_addr().expect("local_addr #1");

        // Probe #1 & #2 reuse the initial keep-alive connection.
        assert!(pc.measure_rtt_ms(Duration::from_millis(500)).is_ok());
        assert!(pc.measure_rtt_ms(Duration::from_millis(500)).is_ok());
        assert_eq!(pc.local_addr(), Some(local1));
        assert_eq!(pc.peer_addr(), Some(pinned));

        // Probe #3 triggers silent close -> reconnect must stay pinned to the exact same SocketAddr.
        assert!(pc.measure_rtt_ms(Duration::from_millis(500)).is_ok());
        let local2 = pc.local_addr().expect("local_addr #2");
        assert_ne!(local1, local2, "expected reconnect on new local port");
        assert_eq!(pc.peer_addr(), Some(pinned));
        assert_eq!(accepted_conns.load(Ordering::Acquire), 2);

        let hosts = seen_hosts.lock().unwrap().clone();
        assert_eq!(hosts.len(), 3);
        assert!(
            hosts.iter().all(|h| h == "probe.example.test"),
            "all pinned probes must send virtual Host header, got {hosts:?}"
        );

        stop.store(true, Ordering::Release);
        let _ = srv.join();
    }
}
