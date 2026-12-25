use base64::Engine;
use rand::{thread_rng, Rng};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};
use std::io;
use std::io::Cursor;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    ReadBuf, ReadHalf, WriteHalf,
};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

pub const OP_CONT: u8 = 0x0;
pub const OP_TEXT: u8 = 0x1;
pub const OP_BINARY: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xA;

pub const MAX_MESSAGE_LEN: usize = 16 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum WsError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("handshake failed: HTTP {status} {line}")]
    Handshake {
        status: u16,
        line: String,
        location: Option<String>,
    },
    #[error("connection closed")]
    Closed,
    #[error("message too large: {0} bytes")]
    TooLarge(usize),
    #[error("timed out")]
    Timeout,
}

impl WsError {
    pub fn is_redirect(&self) -> bool {
        matches!(self, WsError::Handshake { status, .. } if matches!(*status, 301 | 302 | 303 | 307 | 308))
    }
}

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub struct Frame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

fn xor_mask_in_place(data: &mut [u8], mask: [u8; 4]) {
    let mut chunks = data.chunks_exact_mut(4);
    for chunk in &mut chunks {
        for (byte, mask_byte) in chunk.iter_mut().zip(mask) {
            *byte ^= mask_byte;
        }
    }
    for (byte, mask_byte) in chunks.into_remainder().iter_mut().zip(mask) {
        *byte ^= mask_byte;
    }
}

pub fn xor_mask(data: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let mut output = data.to_vec();
    xor_mask_in_place(&mut output, mask);
    output
}

pub fn build_frame(opcode: u8, data: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let len = data.len();
    let mask_bit: u8 = if mask.is_some() { 0x80 } else { 0x00 };
    let mut out = Vec::with_capacity(len + 14);
    out.push(0x80 | opcode);
    if len < 126 {
        out.push(mask_bit | len as u8);
    } else if len < 65536 {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    match mask {
        Some(key) => {
            out.extend_from_slice(&key);
            let payload_start = out.len();
            out.extend_from_slice(data);
            xor_mask_in_place(&mut out[payload_start..], key);
        }
        None => out.extend_from_slice(data),
    }
    out
}

pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Frame> {
    let mut hdr = [0u8; 2];
    r.read_exact(&mut hdr).await?;
    let fin = hdr[0] & 0x80 != 0;
    let opcode = hdr[0] & 0x0F;
    let masked = hdr[1] & 0x80 != 0;
    let mut len = (hdr[1] & 0x7F) as u64;
    if len == 126 {
        let mut b = [0u8; 2];
        r.read_exact(&mut b).await?;
        len = u16::from_be_bytes(b) as u64;
    } else if len == 127 {
        let mut b = [0u8; 8];
        r.read_exact(&mut b).await?;
        len = u64::from_be_bytes(b);
    }
    if len as usize > MAX_MESSAGE_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame too large: {len} bytes"),
        ));
    }
    let mut mask = [0u8; 4];
    if masked {
        r.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload).await?;
    if masked {
        xor_mask_in_place(&mut payload, mask);
    }
    Ok(Frame {
        fin,
        opcode,
        payload,
    })
}

#[cfg(test)]
pub fn parse_close(payload: &[u8]) -> (Option<u16>, String) {
    if payload.len() < 2 {
        return (None, String::new());
    }
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    (
        Some(code),
        String::from_utf8_lossy(&payload[2..]).into_owned(),
    )
}

pub struct WebSocket<S> {
    io: BufReader<S>,
    closed: bool,
    frag: Vec<u8>,
}

impl<S: AsyncStream> WebSocket<S> {
    #[cfg(test)]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn probe(&mut self) -> bool {
        if self.closed {
            return false;
        }
        let mut cx = Context::from_waker(Waker::noop());
        let alive = match Pin::new(&mut self.io).poll_fill_buf(&mut cx) {
            // Nothing to read: an idle connection, as expected.
            Poll::Pending => true,
            Poll::Ready(Ok(buf)) => !buf.is_empty() && buf[0] & 0x0F != OP_CLOSE,
            Poll::Ready(Err(_)) => false,
        };
        if !alive {
            self.closed = true;
        }
        alive
    }

    pub async fn handshake(stream: S, host: &str, path: &str) -> Result<Self, WsError> {
        let mut io = BufReader::new(stream);

        let key_bytes: [u8; 16] = thread_rng().gen();
        let key = base64::engine::general_purpose::STANDARD.encode(key_bytes);
        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: binary\r\n\
             \r\n"
        );
        io.get_mut().write_all(req.as_bytes()).await?;
        io.get_mut().flush().await?;

        let mut lines: Vec<String> = Vec::new();
        let mut total = 0usize;
        loop {
            let mut line = String::new();
            let n = io.read_line(&mut line).await?;
            if n == 0 {
                break;
            }
            total += n;
            if total > MAX_HEADER_BYTES {
                return Err(WsError::Handshake {
                    status: 0,
                    line: "headers too large".into(),
                    location: None,
                });
            }
            let t = line.trim_end().to_string();
            if t.is_empty() {
                break;
            }
            lines.push(t);
        }

        let first = lines.first().cloned().unwrap_or_default();
        if first.is_empty() {
            return Err(WsError::Handshake {
                status: 0,
                line: "empty response".into(),
                location: None,
            });
        }
        let status: u16 = first
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if status == 101 {
            return Ok(Self {
                io,
                closed: false,
                frag: Vec::new(),
            });
        }
        let location = lines.iter().skip(1).find_map(|h| {
            let (k, v) = h.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("location")
                .then(|| v.trim().to_string())
        });
        Err(WsError::Handshake {
            status,
            line: first,
            location,
        })
    }

    pub fn split(self) -> WsSplit<S> {
        let leftover = self.io.buffer().to_vec();
        let (read, write) = tokio::io::split(self.io.into_inner());
        let sink = WsSink::new(write, self.closed);
        let rx = WsReceiver {
            io: BufReader::new(Prefixed::new(leftover, read)),
            sink: sink.clone(),
            frag: self.frag,
        };
        (rx, sink)
    }
}

type WsSplit<S> = (
    WsReceiver<Prefixed<ReadHalf<S>>, WriteHalf<S>>,
    WsSink<WriteHalf<S>>,
);

/// Yields `prefix` first, then reads from `inner`.
///
/// Stands in for `tokio::io::Chain`, which older tokio releases do not
/// re-export, so the crate builds with any tokio 1.x the manifest allows.
pub struct Prefixed<R> {
    prefix: Cursor<Vec<u8>>,
    inner: R,
}

impl<R> Prefixed<R> {
    pub(crate) fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix: Cursor::new(prefix),
            inner,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Prefixed<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let pos = self.prefix.position() as usize;
        let len = self.prefix.get_ref().len();
        if pos < len {
            let n = (len - pos).min(buf.remaining());
            buf.put_slice(&self.prefix.get_ref()[pos..pos + n]);
            self.prefix.set_position((pos + n) as u64);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

fn mask_key() -> [u8; 4] {
    thread_rng().gen()
}

const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

pub struct WsSink<W> {
    io: Arc<Mutex<W>>,
    closed: Arc<AtomicBool>,
}

impl<W> Clone for WsSink<W> {
    fn clone(&self) -> Self {
        Self {
            io: Arc::clone(&self.io),
            closed: Arc::clone(&self.closed),
        }
    }
}

impl<W: AsyncWrite + Unpin + Send> WsSink<W> {
    fn new(io: W, closed: bool) -> Self {
        Self {
            io: Arc::new(Mutex::new(io)),
            closed: Arc::new(AtomicBool::new(closed)),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    async fn write_frames(&self, frames: &[u8]) -> Result<(), WsError> {
        let mut w = self.io.lock().await;
        w.write_all(frames).await?;
        w.flush().await?;
        Ok(())
    }

    pub async fn send(&self, data: &[u8]) -> Result<(), WsError> {
        if self.is_closed() {
            return Err(WsError::Closed);
        }
        let frame = build_frame(OP_BINARY, data, Some(mask_key()));
        self.write_frames(&frame).await
    }

    pub async fn send_batch(&self, parts: &[Vec<u8>]) -> Result<(), WsError> {
        if self.is_closed() {
            return Err(WsError::Closed);
        }
        let mut buf = Vec::new();
        for part in parts {
            buf.extend_from_slice(&build_frame(OP_BINARY, part, Some(mask_key())));
        }
        self.write_frames(&buf).await
    }

    async fn write_control(&self, opcode: u8, payload: &[u8]) {
        let frame = build_frame(opcode, payload, Some(mask_key()));
        let _ = self.write_frames(&frame).await;
    }

    pub async fn close(&self) {
        if !self.closed.swap(true, Ordering::Relaxed) {
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, self.write_control(OP_CLOSE, &[])).await;
        }
        let mut w = self.io.lock().await;
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, w.shutdown()).await;
    }
}

pub struct WsReceiver<R, W> {
    io: BufReader<R>,
    sink: WsSink<W>,
    frag: Vec<u8>,
}

impl<R, W> WsReceiver<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    pub async fn recv(&mut self) -> Result<Option<Vec<u8>>, WsError> {
        loop {
            if self.sink.is_closed() {
                return Ok(None);
            }
            let frame = read_frame(&mut self.io).await?;
            match frame.opcode {
                OP_CLOSE => {
                    let echo = if frame.payload.len() >= 2 {
                        frame.payload[..2].to_vec()
                    } else {
                        Vec::new()
                    };
                    self.sink.closed.store(true, Ordering::Relaxed);
                    self.sink.write_control(OP_CLOSE, &echo).await;
                    return Ok(None);
                }
                OP_PING => self.sink.write_control(OP_PONG, &frame.payload).await,
                OP_PONG => {}
                OP_CONT | OP_TEXT | OP_BINARY => {
                    if frame.fin && self.frag.is_empty() {
                        return Ok(Some(frame.payload));
                    }
                    self.frag.extend_from_slice(&frame.payload);
                    if self.frag.len() > MAX_MESSAGE_LEN {
                        return Err(WsError::TooLarge(self.frag.len()));
                    }
                    if frame.fin {
                        return Ok(Some(std::mem::take(&mut self.frag)));
                    }
                }
                _ => {}
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConnectOptions<'a> {
    pub connect_host: &'a str,
    pub domain: &'a str,
    pub sni: Option<&'a str>,
    pub path: &'a str,
    pub secure: bool,
    /// TCP port. `None` = 443 with TLS, 80 without.
    pub port: Option<u16>,
    /// Socket buffer size in bytes; `0` keeps the OS defaults.
    pub buffer_bytes: usize,
    pub timeout: Duration,
}

#[derive(Debug)]
struct ChainOnlyVerifier(Arc<rustls::client::WebPkiServerVerifier>);

impl ServerCertVerifier for ChainOnlyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match self
            .0
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

/// Shared client config: built once per kind, as loading the root store on
/// every connection is wasted work.
pub(crate) fn tls_config(check_name: bool) -> Arc<rustls::ClientConfig> {
    static STRICT: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    static FRONTING: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    let cell = if check_name { &STRICT } else { &FRONTING };
    Arc::clone(cell.get_or_init(|| build_tls_config(check_name)))
}

fn build_tls_config(check_name: bool) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let roots = Arc::new(roots);
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let versions = || {
        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("ring provides safe default protocol versions")
    };
    if check_name {
        return Arc::new(
            versions()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
    }
    let verifier =
        rustls::client::WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
            .build()
            .expect("bundled root store is valid");
    Arc::new(
        versions()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ChainOnlyVerifier(verifier)))
            .with_no_client_auth(),
    )
}

pub async fn connect(
    opts: &ConnectOptions<'_>,
) -> Result<WebSocket<Box<dyn AsyncStream>>, WsError> {
    let port: u16 = opts.port.unwrap_or(if opts.secure { 443 } else { 80 });
    let tcp = tokio::time::timeout(
        opts.timeout.min(Duration::from_secs(10)),
        TcpStream::connect((opts.connect_host, port)),
    )
    .await
    .map_err(|_| WsError::Timeout)??;
    crate::net::tune_socket(&tcp, opts.buffer_bytes);

    let stream: Box<dyn AsyncStream> = if opts.secure {
        let sni = opts.sni.unwrap_or(opts.domain).to_string();
        let name = ServerName::try_from(sni)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let tls = TlsConnector::from(tls_config(opts.sni.is_none()))
            .connect(name, tcp)
            .await?;
        Box::new(tls)
    } else {
        Box::new(tcp)
    };

    tokio::time::timeout(
        opts.timeout,
        WebSocket::handshake(stream, opts.domain, opts.path),
    )
    .await
    .map_err(|_| WsError::Timeout)?
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;
    use tokio::io::{duplex, DuplexStream};
    async fn drain_upgrade_request(server: &mut DuplexStream) {
        let mut seen = Vec::new();
        let mut buf = [0u8; 512];
        while !seen.ends_with(b"\r\n\r\n") {
            let n = server.read(&mut buf).await.unwrap();
            assert!(n > 0, "client closed during the upgrade");
            seen.extend_from_slice(&buf[..n]);
        }
    }

    struct FailingWrites {
        inner: DuplexStream,
        fail: Arc<AtomicBool>,
    }

    impl AsyncRead for FailingWrites {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for FailingWrites {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.fail.load(Ordering::Relaxed) {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            Pin::new(&mut self.inner).poll_write(cx, data)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.fail.load(Ordering::Relaxed) {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    pub async fn ws_pair_failing_writes() -> (WebSocket<Box<dyn AsyncStream>>, DuplexStream) {
        let (client, mut server) = duplex(64 * 1024);
        server
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
            .await
            .unwrap();
        let fail = Arc::new(AtomicBool::new(false));
        let stream: Box<dyn AsyncStream> = Box::new(FailingWrites {
            inner: client,
            fail: Arc::clone(&fail),
        });
        let ws = WebSocket::handshake(stream, "kws2.web.telegram.org", "/apiws")
            .await
            .unwrap();
        drain_upgrade_request(&mut server).await;
        fail.store(true, Ordering::Relaxed);
        (ws, server)
    }

    pub async fn ws_pair() -> (WebSocket<Box<dyn AsyncStream>>, DuplexStream) {
        let (client, mut server) = duplex(64 * 1024);
        server
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
            .await
            .unwrap();
        let stream: Box<dyn AsyncStream> = Box::new(client);
        let ws = WebSocket::handshake(stream, "kws2.web.telegram.org", "/apiws")
            .await
            .unwrap();
        drain_upgrade_request(&mut server).await;
        (ws, server)
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::ws_pair;
    use super::*;
    use tokio::io::duplex;

    /// Self-signed test CA and a `real.example` leaf it issued (public
    /// certificates only, valid for 100 years).
    const TEST_CA: &str =
        "MIIBjTCCATOgAwIBAgIULvrs7uOakfKkzpCwWALrg3f0KKswCgYIKoZIzj0EAwIwGzEZMBcGA1UE\
        AwwQVmVyZXRlbm8gdGVzdCBDQTAgFw0yNjEyMjUyMTI0NTRaGA8yMTI2MTIwMTIxMjQ1NFowGzEZ\
        MBcGA1UEAwwQVmVyZXRlbm8gdGVzdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABNIsCx9t\
        5OT3Xy6O11lYnLOVPy9SViEkynt9GHNvailjEF+iqOpn9VzRDLg5H9wQUMmCOMb/GpuMn9Pe0oD6\
        fMKjUzBRMB0GA1UdDgQWBBTUYCPqpE3ujwdBME7Wm2Pm8WVIITAfBgNVHSMEGDAWgBTUYCPqpE3u\
        jwdBME7Wm2Pm8WVIITAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIFNY5zo3sjn1\
        U5pNZz/cZuC18KQo6Fa2Zh/YNCqurAunAiEAlbHQUZz3Ayh4l4VeJWp4uNunovjCwHJo7BXcQD4e\
        jpU=";
    const TEST_LEAF: &str =
        "MIIBsDCCAVegAwIBAgIUbOIBH2RxR13YMGsGEfasZbOZRgAwCgYIKoZIzj0EAwIwGzEZMBcGA1UE\
        AwwQVmVyZXRlbm8gdGVzdCBDQTAgFw0yNjEyMjUyMTI0NTRaGA8yMTI2MTIwMTIxMjQ1NFowFzEV\
        MBMGA1UEAwwMcmVhbC5leGFtcGxlMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7g32kG7aal4+\
        V5HJrs8XVajsn1sp7w07qN6OmNE9LnK6gNaScTINa2D4NrWhCKY0A1v9G6H2nO1C+GN7ZEAV86N7\
        MHkwFwYDVR0RBBAwDoIMcmVhbC5leGFtcGxlMAkGA1UdEwQCMAAwEwYDVR0lBAwwCgYIKwYBBQUH\
        AwEwHQYDVR0OBBYEFIj+u2Ic3bB5GZP1SWqGLYD92oYtMB8GA1UdIwQYMBaAFNRgI+qkTe6PB0Ew\
        TtabY+bxZUghMAoGCCqGSM49BAMCA0cAMEQCIB5RAU9BFs9DChZfFqMVTSO+cybjchnDV+pg+6X7\
        +5frAiBb4WwpQtxfzDU20F11gFBNrqDvYpaLvcCBYuUqmw/74A==";

    fn der(b64: &str) -> CertificateDer<'static> {
        CertificateDer::from(
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap(),
        )
    }

    fn chain_only_verify(trusted_ca: bool, name: &str) -> bool {
        let mut roots = rustls::RootCertStore::empty();
        if trusted_ca {
            roots.add(der(TEST_CA)).unwrap();
        } else {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let inner =
            rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .unwrap();
        ChainOnlyVerifier(inner)
            .verify_server_cert(
                &der(TEST_LEAF),
                &[],
                &ServerName::try_from(name).unwrap(),
                &[],
                // Fixed instant inside the test certificates' validity.
                UnixTime::since_unix_epoch(Duration::from_secs(1_800_000_000)),
            )
            .is_ok()
    }

    #[test]
    fn fronting_accepts_a_trusted_chain_under_another_name() {
        assert!(chain_only_verify(true, "real.example"));
        assert!(chain_only_verify(true, "front.example"));
    }

    #[test]
    fn fronting_still_rejects_an_untrusted_chain() {
        assert!(!chain_only_verify(false, "real.example"));
        assert!(!chain_only_verify(false, "front.example"));
    }

    #[tokio::test]
    async fn probe_idle_connection_is_alive_and_repeatable() {
        let (mut ws, _server) = ws_pair().await;
        assert!(ws.probe());
        assert!(ws.probe());
        assert!(!ws.is_closed());
    }

    #[tokio::test]
    async fn probe_detects_peer_hangup() {
        let (mut ws, server) = ws_pair().await;
        drop(server);
        assert!(!ws.probe());
        assert!(ws.is_closed());
        assert!(!ws.probe());
    }

    #[tokio::test]
    async fn probe_detects_pending_close_frame() {
        let (mut ws, mut server) = ws_pair().await;
        server
            .write_all(&build_frame(OP_CLOSE, &[0x03, 0xE8], None))
            .await
            .unwrap();
        assert!(!ws.probe());
        assert!(ws.is_closed());
    }

    #[tokio::test]
    async fn probe_detects_hangup_on_a_real_socket() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (hang_up, hang_up_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut seen = Vec::new();
            let mut buf = [0u8; 512];
            while !seen.ends_with(b"\r\n\r\n") {
                let n = sock.read(&mut buf).await.unwrap();
                seen.extend_from_slice(&buf[..n]);
            }
            sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
                .await
                .unwrap();
            let _ = hang_up_rx.await;
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let stream: Box<dyn AsyncStream> = Box::new(tcp);
        let mut ws = WebSocket::handshake(stream, "kws2.web.telegram.org", "/apiws")
            .await
            .unwrap();
        assert!(ws.probe(), "idle and open");

        hang_up.send(()).unwrap();
        let mut dead = false;
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if !ws.probe() {
                dead = true;
                break;
            }
        }
        assert!(dead, "hangup was never noticed");
        assert!(ws.is_closed());
    }

    #[tokio::test]
    async fn probe_leaves_pending_frames_for_the_receiver() {
        let (mut ws, mut server) = ws_pair().await;
        server
            .write_all(&build_frame(OP_PING, b"hi", None))
            .await
            .unwrap();
        assert!(ws.probe());
        let frame = read_frame(&mut ws.io).await.unwrap();
        assert_eq!(frame.opcode, OP_PING);
        assert_eq!(frame.payload, b"hi");
    }

    #[tokio::test]
    async fn prefixed_reads_prefix_then_inner() {
        let mut r = Prefixed::new(b"abc".to_vec(), &b"defg"[..]);
        let mut out = Vec::new();
        r.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"abcdefg");
    }

    #[tokio::test]
    async fn prefixed_respects_small_buffers() {
        let mut r = Prefixed::new(b"abc".to_vec(), &b"d"[..]);
        let mut one = [0u8; 2];
        assert_eq!(r.read(&mut one).await.unwrap(), 2);
        assert_eq!(&one, b"ab");
        let mut rest = Vec::new();
        r.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"cd");
    }

    #[test]
    fn xor_is_involution() {
        let data = b"hello world".to_vec();
        let k = [1, 2, 3, 4];
        assert_eq!(xor_mask(&xor_mask(&data, k), k), data);
    }

    #[test]
    fn frame_length_encodings() {
        assert_eq!(build_frame(OP_BINARY, &[0; 5], None)[1], 5);
        let mid = build_frame(OP_BINARY, &vec![0; 300], None);
        assert_eq!(mid[1], 126);
        assert_eq!(u16::from_be_bytes([mid[2], mid[3]]), 300);
        let big = build_frame(OP_BINARY, &vec![0; 70000], None);
        assert_eq!(big[1], 127);
        assert_eq!(u64::from_be_bytes(big[2..10].try_into().unwrap()), 70000);
    }

    #[tokio::test]
    async fn masked_frame_round_trips() {
        let payload = vec![7u8; 1000];
        let wire = build_frame(OP_BINARY, &payload, Some([9, 8, 7, 6]));
        let mut r = &wire[..];
        let f = read_frame(&mut r).await.unwrap();
        assert!(f.fin);
        assert_eq!(f.opcode, OP_BINARY);
        assert_eq!(f.payload, payload);
    }

    #[test]
    fn parse_close_reads_code() {
        assert_eq!(
            parse_close(&[0x03, 0xE8, b'o', b'k']),
            (Some(1000), "ok".into())
        );
        assert_eq!(parse_close(&[]), (None, String::new()));
    }

    #[tokio::test]
    async fn handshake_accepts_101() {
        let (client, mut server) = duplex(4096);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 1024];
            let _ = tokio::io::AsyncReadExt::read(&mut server, &mut buf).await;
            let _ = server
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
                .await;
        });
        assert!(
            WebSocket::handshake(client, "kws2.web.telegram.org", "/apiws")
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn handshake_reports_redirect() {
        let (client, mut server) = duplex(4096);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 1024];
            let _ = tokio::io::AsyncReadExt::read(&mut server, &mut buf).await;
            let _ = server
                .write_all(b"HTTP/1.1 302 Found\r\nLocation: https://x.example/\r\n\r\n")
                .await;
        });
        let err = match WebSocket::handshake(client, "h", "/p").await {
            Err(e) => e,
            Ok(_) => panic!("expected error"),
        };
        assert!(err.is_redirect());
        if let WsError::Handshake { location, .. } = err {
            assert_eq!(location.as_deref(), Some("https://x.example/"));
        }
    }
}
