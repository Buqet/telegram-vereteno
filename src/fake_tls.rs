use hmac::{Hmac, Mac};
use rand::{thread_rng, Rng};
use sha2::Sha256;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

pub const TLS_RECORD_HANDSHAKE: u8 = 0x16;
pub const TLS_RECORD_CCS: u8 = 0x14;
pub const TLS_RECORD_APPDATA: u8 = 0x17;
const TLS_VERSION_12: [u8; 2] = [0x03, 0x03];

const CLIENT_RANDOM_OFFSET: usize = 11;
const CLIENT_RANDOM_LEN: usize = 32;
const SESSION_ID_OFFSET: usize = 44;
const SESSION_ID_LEN: usize = 32;
pub const TIMESTAMP_TOLERANCE_SECS: i64 = 120;
pub const TLS_APPDATA_MAX: usize = 16384;

const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_KEY_SHARE: u16 = 0x0033;
const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519MLKEM768: u16 = 0x11ec;
const X25519_KEY_LEN: usize = 32;
const X25519MLKEM768_CLIENT_SHARE_LEN: usize = 1216;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

const CIPHER_PREFERENCE: [u16; 3] = [0x1301, 0x1303, 0x1302];

const APPDATA_MIN: usize = 64;
const FALLBACK_APPDATA_RANGE: (usize, usize) = (64, 160);

pub const SERVER_HELLO_DELAY_MS: (u64, u64) = (8, 24);

const CCS_FRAME: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
const SH_RANDOM_OFF: usize = 11;

const REPLAY_WINDOW_SECS: u64 = (2 * TIMESTAMP_TOLERANCE_SECS as u64) + 1;
const REPLAY_CACHE_SIZE: usize = 65536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHello {
    pub client_random: [u8; 32],
    pub session_id: Vec<u8>,
    pub timestamp: u32,
}

pub fn verify_client_hello(data: &[u8], secret: &[u8]) -> Option<VerifiedHello> {
    let n = data.len();
    if n < 43 || data[0] != TLS_RECORD_HANDSHAKE || data[5] != 0x01 {
        return None;
    }

    let mut client_random = [0u8; CLIENT_RANDOM_LEN];
    client_random
        .copy_from_slice(&data[CLIENT_RANDOM_OFFSET..CLIENT_RANDOM_OFFSET + CLIENT_RANDOM_LEN]);

    let mut zeroed = data.to_vec();
    zeroed[CLIENT_RANDOM_OFFSET..CLIENT_RANDOM_OFFSET + CLIENT_RANDOM_LEN].fill(0);

    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(&zeroed);
    let expected = mac.finalize().into_bytes();

    if !ct_eq(&expected[..28], &client_random[..28]) {
        return None;
    }

    let mut ts_bytes = [0u8; 4];
    for i in 0..4 {
        ts_bytes[i] = client_random[28 + i] ^ expected[28 + i];
    }
    let timestamp = u32::from_le_bytes(ts_bytes);

    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    if (now - timestamp as i64).abs() > TIMESTAMP_TOLERANCE_SECS {
        return None;
    }

    let session_id = if n >= SESSION_ID_OFFSET + SESSION_ID_LEN && data[43] == 0x20 {
        data[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN].to_vec()
    } else {
        vec![0u8; SESSION_ID_LEN]
    };

    Some(VerifiedHello {
        client_random,
        session_id,
        timestamp,
    })
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientHelloInfo {
    pub cipher_suites: HashSet<u16>,
    pub key_shares: HashMap<u16, usize>,
}

fn u8_at(d: &[u8], p: usize) -> Option<usize> {
    d.get(p).map(|&b| b as usize)
}

fn u16_at(d: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*d.get(p)?, *d.get(p + 1)?]))
}

pub fn parse_client_hello(data: &[u8]) -> ClientHelloInfo {
    parse_inner(data).unwrap_or_default()
}

fn parse_inner(data: &[u8]) -> Option<ClientHelloInfo> {
    let mut pos = 5 + 4 + 2 + CLIENT_RANDOM_LEN;
    pos += 1 + u8_at(data, pos)?;

    let suites_len = u16_at(data, pos)? as usize;
    pos += 2;
    let suites_end = pos + suites_len;
    if suites_end > data.len() {
        return None;
    }
    let cipher_suites: HashSet<u16> = data[pos..suites_end]
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    pos = suites_end;

    pos += 1 + u8_at(data, pos)?;

    let ext_total = u16_at(data, pos)? as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(data.len());

    let mut key_shares: HashMap<u16, usize> = HashMap::new();
    while pos + 4 <= ext_end {
        let ext_type = u16_at(data, pos)?;
        let ext_len = u16_at(data, pos + 2)? as usize;
        pos += 4;
        if ext_type == EXT_KEY_SHARE && pos + 2 <= ext_end {
            let shares_end = (pos + 2 + u16_at(data, pos)? as usize).min(ext_end);
            let mut off = pos + 2;
            while off + 4 <= shares_end {
                let group = u16_at(data, off)?;
                let key_len = u16_at(data, off + 2)? as usize;
                off += 4 + key_len;
                if off <= shares_end {
                    key_shares.entry(group).or_insert(key_len);
                }
            }
        }
        pos += ext_len;
    }

    Some(ClientHelloInfo {
        cipher_suites,
        key_shares,
    })
}

fn select_cipher_suite(info: &ClientHelloInfo) -> u16 {
    CIPHER_PREFERENCE
        .iter()
        .copied()
        .find(|s| info.cipher_suites.contains(s))
        .unwrap_or(CIPHER_PREFERENCE[0])
}

fn x25519_public_key() -> [u8; X25519_KEY_LEN] {
    let mut k = [0u8; X25519_KEY_LEN];
    thread_rng().fill(&mut k[..]);
    k[X25519_KEY_LEN - 1] &= 0x7f;
    k
}

fn server_key_share(info: &ClientHelloInfo) -> (u16, Vec<u8>) {
    if info.key_shares.get(&GROUP_X25519MLKEM768) == Some(&X25519MLKEM768_CLIENT_SHARE_LEN) {
        let mut ct = vec![0u8; MLKEM768_CIPHERTEXT_LEN];
        thread_rng().fill(&mut ct[..]);
        ct.extend_from_slice(&x25519_public_key());
        (GROUP_X25519MLKEM768, ct)
    } else {
        (GROUP_X25519, x25519_public_key().to_vec())
    }
}

static PROFILED_APPDATA_LEN: AtomicUsize = AtomicUsize::new(0);

pub fn set_profiled_appdata_len(len: Option<usize>) {
    let v = match len {
        None => 0,
        Some(l) => l.clamp(APPDATA_MIN, TLS_APPDATA_MAX),
    };
    PROFILED_APPDATA_LEN.store(v, Ordering::Relaxed);
}

fn appdata_len() -> usize {
    let profiled = PROFILED_APPDATA_LEN.load(Ordering::Relaxed);
    if profiled != 0 {
        profiled
    } else {
        thread_rng().gen_range(FALLBACK_APPDATA_RANGE.0..=FALLBACK_APPDATA_RANGE.1)
    }
}

pub fn build_server_hello(
    secret: &[u8],
    client_random: &[u8; 32],
    session_id: &[u8],
    info: &ClientHelloInfo,
) -> Vec<u8> {
    let (group, key_exchange) = server_key_share(info);

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
    extensions.extend_from_slice(&2u16.to_be_bytes());
    extensions.extend_from_slice(&0x0304u16.to_be_bytes());
    extensions.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
    extensions.extend_from_slice(&((4 + key_exchange.len()) as u16).to_be_bytes());
    extensions.extend_from_slice(&group.to_be_bytes());
    extensions.extend_from_slice(&(key_exchange.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&key_exchange);

    let mut body = Vec::new();
    body.extend_from_slice(&TLS_VERSION_12);
    body.extend_from_slice(&[0u8; 32]);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&select_cipher_suite(info).to_be_bytes());
    body.push(0);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut message = vec![0x02];
    message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend_from_slice(&body);

    let mut response = vec![TLS_RECORD_HANDSHAKE];
    response.extend_from_slice(&TLS_VERSION_12);
    response.extend_from_slice(&(message.len() as u16).to_be_bytes());
    response.extend_from_slice(&message);

    response.extend_from_slice(&CCS_FRAME);

    let appdata = appdata_len();
    let mut junk = vec![0u8; appdata];
    thread_rng().fill(&mut junk[..]);
    response.push(TLS_RECORD_APPDATA);
    response.extend_from_slice(&TLS_VERSION_12);
    response.extend_from_slice(&(appdata as u16).to_be_bytes());
    response.extend_from_slice(&junk);

    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(client_random);
    mac.update(&response);
    let server_random = mac.finalize().into_bytes();
    response[SH_RANDOM_OFF..SH_RANDOM_OFF + 32].copy_from_slice(&server_random);

    response
}

pub fn first_appdata_record_len(data: &[u8]) -> Option<usize> {
    let mut pos = 0;
    while pos + 5 <= data.len() {
        let rtype = data[pos];
        let rec_len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
        if rtype == TLS_RECORD_APPDATA {
            return Some(rec_len);
        }
        if rtype != TLS_RECORD_HANDSHAKE && rtype != TLS_RECORD_CCS {
            return Some(0);
        }
        pos += 5 + rec_len;
    }
    None
}

pub fn wrap_tls_record(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 5 * (data.len() / TLS_APPDATA_MAX + 1));
    for chunk in data.chunks(TLS_APPDATA_MAX) {
        out.push(TLS_RECORD_APPDATA);
        out.extend_from_slice(&TLS_VERSION_12);
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

pub struct ReplayCache {
    window: Duration,
    size: usize,
    expiry: VecDeque<([u8; 32], Instant)>,
    seen: HashMap<[u8; 32], Instant>,
}

impl ReplayCache {
    pub fn new(window: Duration, size: usize) -> Self {
        Self {
            window,
            size,
            expiry: VecDeque::new(),
            seen: HashMap::new(),
        }
    }

    pub fn first_seen(&mut self, client_random: &[u8; 32]) -> bool {
        self.first_seen_at(client_random, Instant::now())
    }

    fn first_seen_at(&mut self, client_random: &[u8; 32], now: Instant) -> bool {
        loop {
            match self.expiry.front() {
                Some(&(k, exp)) if exp <= now => {
                    self.expiry.pop_front();
                    self.seen.remove(&k);
                }
                _ => break,
            }
        }
        if self.seen.contains_key(client_random) {
            return false;
        }
        if self.expiry.len() >= self.size {
            if let Some((k, _)) = self.expiry.pop_front() {
                self.seen.remove(&k);
            }
        }
        let exp = now + self.window;
        self.expiry.push_back((*client_random, exp));
        self.seen.insert(*client_random, exp);
        true
    }
}

pub fn replay_cache() -> &'static Mutex<ReplayCache> {
    static CACHE: OnceLock<Mutex<ReplayCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(ReplayCache::new(
            Duration::from_secs(REPLAY_WINDOW_SECS),
            REPLAY_CACHE_SIZE,
        ))
    })
}

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use tokio::io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;

const MASK_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const PROFILE_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

pub struct FakeTlsStream<S> {
    inner: S,
    raw: Vec<u8>,
    plain: Vec<u8>,
    plain_pos: usize,
    eof: bool,
    out: Vec<u8>,
    out_pos: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin> FakeTlsStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            raw: Vec::new(),
            plain: Vec::new(),
            plain_pos: 0,
            eof: false,
            out: Vec::new(),
            out_pos: 0,
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.out[self.out_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_pos += n;
        }
        self.out.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for FakeTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.plain_pos < this.plain.len() {
                let n = buf.remaining().min(this.plain.len() - this.plain_pos);
                buf.put_slice(&this.plain[this.plain_pos..this.plain_pos + n]);
                this.plain_pos += n;
                if this.plain_pos == this.plain.len() {
                    this.plain.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.raw.len() >= 5 {
                let rec_len = u16::from_be_bytes([this.raw[3], this.raw[4]]) as usize;
                if this.raw.len() >= 5 + rec_len {
                    match this.raw[0] {
                        TLS_RECORD_CCS => {}
                        TLS_RECORD_APPDATA => this.plain = this.raw[5..5 + rec_len].to_vec(),
                        _ => this.eof = true,
                    }
                    this.raw.drain(..5 + rec_len);
                    continue;
                }
            }
            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            if rb.filled().is_empty() {
                this.eof = true;
            } else {
                this.raw.extend_from_slice(rb.filled());
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for FakeTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.out = wrap_tls_record(data);
        this.out_pos = 0;
        // The data is buffered; a pending socket is finished by flush.
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

pub async fn proxy_to_masking_domain<S>(
    mut client: S,
    initial: &[u8],
    domain: &str,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut upstream = timeout(MASK_CONNECT_TIMEOUT, TcpStream::connect((domain, 443)))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "masking connect timeout"))??;
    upstream.write_all(initial).await?;
    copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

pub fn http_redirect_reply(domain: &str) -> String {
    format!(
        "HTTP/1.1 301 Moved Permanently\r\nLocation: https://{domain}/\r\n\
         Content-Length: 0\r\nConnection: close\r\n\r\n"
    )
}

pub fn build_probe_client_hello(domain: &str) -> Result<Vec<u8>, String> {
    let mut cfg = (*crate::ws::tls_config(false)).clone();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let name =
        rustls::pki_types::ServerName::try_from(domain.to_string()).map_err(|e| e.to_string())?;
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

pub async fn probe_appdata_len(domain: &str, port: u16) -> Option<usize> {
    let run = async {
        let hello = build_probe_client_hello(domain)?;
        let mut stream = TcpStream::connect((domain, port))
            .await
            .map_err(|e| e.to_string())?;
        stream.write_all(&hello).await.map_err(|e| e.to_string())?;
        let mut flight = Vec::new();
        let mut buf = [0u8; 16384];
        loop {
            let n = stream.read(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Ok::<Option<usize>, String>(None);
            }
            flight.extend_from_slice(&buf[..n]);
            if let Some(len) = first_appdata_record_len(&flight) {
                return Ok(if len == 0 { None } else { Some(len) });
            }
        }
    };
    match timeout(PROFILE_PROBE_TIMEOUT, run).await {
        Ok(Ok(len)) => len,
        Ok(Err(e)) => {
            tracing::warn!("Fake TLS profile: cannot probe {domain}:{port}: {e}");
            None
        }
        Err(_) => {
            tracing::warn!("Fake TLS profile: probe of {domain}:{port} timed out");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_client_hello(secret: &[u8], ts: u32) -> Vec<u8> {
        let mut hello = vec![0u8; 80];
        hello[0] = TLS_RECORD_HANDSHAKE;
        hello[1] = 0x03;
        hello[2] = 0x01;
        hello[3] = 0x00;
        hello[4] = 75;
        hello[5] = 0x01;
        hello[43] = 0x20;

        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(&hello);
        let expected = mac.finalize().into_bytes();

        hello[11..39].copy_from_slice(&expected[..28]);
        let ts_b = ts.to_le_bytes();
        for i in 0..4 {
            hello[39 + i] = ts_b[i] ^ expected[28 + i];
        }
        hello
    }

    fn now_secs() -> u32 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32
    }

    #[test]
    fn verify_accepts_valid_hello() {
        let secret = [7u8; 16];
        let now = now_secs();
        let hello = make_client_hello(&secret, now);
        let v = verify_client_hello(&hello, &secret).expect("valid hello");
        assert_eq!(v.timestamp, now);
        assert_eq!(v.session_id.len(), SESSION_ID_LEN);
    }

    #[test]
    fn verify_rejects_wrong_secret() {
        let hello = make_client_hello(&[7u8; 16], now_secs());
        assert!(verify_client_hello(&hello, &[8u8; 16]).is_none());
    }

    #[test]
    fn verify_rejects_stale_timestamp() {
        let secret = [7u8; 16];
        let hello = make_client_hello(&secret, now_secs() - 1000);
        assert!(verify_client_hello(&hello, &secret).is_none());
    }

    #[test]
    fn server_hello_random_is_keyed_hmac() {
        let secret = [9u8; 16];
        let cr = [3u8; 32];
        let sid = [5u8; 32];
        let out = build_server_hello(&secret, &cr, &sid, &ClientHelloInfo::default());
        assert_eq!(out[0], TLS_RECORD_HANDSHAKE);

        let mut zeroed = out.clone();
        zeroed[11..43].fill(0);
        let mut mac = HmacSha256::new_from_slice(&secret).unwrap();
        mac.update(&cr);
        mac.update(&zeroed);
        let expect = mac.finalize().into_bytes();
        assert_eq!(&out[11..43], &expect[..]);
    }

    #[test]
    fn server_hello_has_ccs_then_appdata() {
        let out = build_server_hello(&[1u8; 16], &[2u8; 32], &[], &ClientHelloInfo::default());
        let hs_len = u16::from_be_bytes([out[3], out[4]]) as usize;
        let ccs_at = 5 + hs_len;
        assert_eq!(&out[ccs_at..ccs_at + 6], &CCS_FRAME[..]);
        let len = first_appdata_record_len(&out).unwrap();
        assert!((64..=160).contains(&len));
    }

    #[test]
    fn wrap_splits_large_payloads() {
        let data = vec![0xAAu8; 20000];
        let out = wrap_tls_record(&data);
        assert_eq!(out[0], TLS_RECORD_APPDATA);
        assert_eq!(out.len(), 20000 + 5 * 2);
    }

    #[test]
    fn replay_cache_refuses_repeat_and_expires() {
        let mut c = ReplayCache::new(Duration::from_secs(10), 2);
        let t0 = Instant::now();
        let r = [1u8; 32];
        assert!(c.first_seen_at(&r, t0));
        assert!(!c.first_seen_at(&r, t0));
        assert!(c.first_seen_at(&r, t0 + Duration::from_secs(11)));
    }

    #[tokio::test]
    async fn stream_skips_ccs_and_joins_partial_records() {
        let (mut a, b) = tokio::io::duplex(1024);
        let mut s = FakeTlsStream::new(b);
        let mut wire = vec![TLS_RECORD_CCS, 3, 3, 0, 1, 1];
        wire.extend(wrap_tls_record(b"hello "));
        wire.extend(wrap_tls_record(b"world"));
        let rest = wire.split_off(9);
        a.write_all(&wire).await.unwrap();
        let writer = tokio::spawn(async move {
            tokio::task::yield_now().await;
            a.write_all(&rest).await.unwrap();
            a.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        writer.await.unwrap();
        assert_eq!(got, b"hello world");
    }

    #[tokio::test]
    async fn stream_non_appdata_record_is_eof() {
        let (mut a, b) = tokio::io::duplex(1024);
        let mut s = FakeTlsStream::new(b);
        a.write_all(&[TLS_RECORD_HANDSHAKE, 3, 3, 0, 2, 9, 9])
            .await
            .unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        assert!(got.is_empty());
    }

    #[tokio::test]
    async fn stream_write_wraps_into_records() {
        let (mut a, b) = tokio::io::duplex(64 * 1024);
        let mut s = FakeTlsStream::new(b);
        let data = vec![7u8; TLS_APPDATA_MAX + 10];
        s.write_all(&data).await.unwrap();
        s.flush().await.unwrap();
        let mut wire = vec![0u8; data.len() + 10];
        a.read_exact(&mut wire).await.unwrap();
        assert_eq!(wire[0], TLS_RECORD_APPDATA);
        assert_eq!(
            u16::from_be_bytes([wire[3], wire[4]]) as usize,
            TLS_APPDATA_MAX
        );
        let second = 5 + TLS_APPDATA_MAX;
        assert_eq!(wire[second], TLS_RECORD_APPDATA);
        assert_eq!(u16::from_be_bytes([wire[second + 3], wire[second + 4]]), 10);
    }

    #[test]
    fn probe_client_hello_is_tls_handshake() {
        let hello = build_probe_client_hello("example.com").unwrap();
        assert_eq!(hello[0], TLS_RECORD_HANDSHAKE);
        assert_eq!(hello[5], 0x01);
        let body = u16::from_be_bytes([hello[3], hello[4]]) as usize;
        assert_eq!(hello.len(), 5 + body);
    }

    #[test]
    fn redirect_reply_names_domain() {
        let r = http_redirect_reply("example.com");
        assert!(r.starts_with("HTTP/1.1 301"));
        assert!(r.contains("Location: https://example.com/\r\n"));
        assert!(r.ends_with("\r\n\r\n"));
    }
}
