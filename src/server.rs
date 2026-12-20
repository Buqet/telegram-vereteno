use crate::bridge::{bridge_ws, Framing, MsgSplitter, WsRelay};
use crate::dc::{ws_domains, WS_PATH, WS_PATH_TEST};
use crate::fallback::{self, Fallback, Target};
use crate::mtproto::{
    build_crypto_ctx, generate_relay_init, parse_client_init, PROTO_TAG_ABRIDGED,
};
use crate::net::NetOpts;
use crate::pool::{Conn, FailureTally, PoolKey, WsFailure, WsPool};
use crate::stats::{inc, Counters};
use crate::ws::{self, ConnectOptions};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
#[cfg(any(feature = "fake-tls", test))]
use tokio::io::AsyncWriteExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;

const INIT_TIMEOUT: Duration = Duration::from_secs(10);
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const BAD_HANDSHAKE_DRAIN_LIMIT: usize = 64 * 1024;
const BAD_HANDSHAKE_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

pub struct ServerCtx {
    pub secret: Vec<u8>,
    pub pool: WsPool,
    pub dc_targets: BTreeMap<i32, Ipv4Addr>,
    pub force_test_dc: bool,
    pub fake_tls_domain: Option<String>,
    pub proxy_protocol: bool,
    pub fallback: Fallback,
    pub net: NetOpts,
    pub stats: Arc<Counters>,
}

pub async fn handle_client(stream: TcpStream, ctx: Arc<ServerCtx>, peer: String) {
    let _active = ctx.stats.session_started();
    if let Err(e) = serve(stream, &ctx, &peer).await {
        tracing::debug!("[{peer}] session ended: {e}");
    }
}

async fn serve(mut stream: TcpStream, ctx: &ServerCtx, peer: &str) -> Result<(), String> {
    let mut label = peer.to_string();
    if ctx.proxy_protocol {
        if let Some(l) = read_proxy_header(&mut stream).await? {
            label = l;
        }
    }
    let peer = label.as_str();

    #[cfg(feature = "fake-tls")]
    if let Some(domain) = ctx.fake_tls_domain.as_deref() {
        return serve_fake_tls(stream, ctx, peer, domain).await;
    }

    let mut handshake = [0u8; 64];
    read_exact_timeout(&mut stream, &mut handshake).await?;
    session(stream, handshake, ctx, peer).await
}

async fn read_exact_timeout<C: AsyncRead + Unpin>(
    stream: &mut C,
    buf: &mut [u8],
) -> Result<(), String> {
    timeout(INIT_TIMEOUT, stream.read_exact(buf))
        .await
        .map_err(|_| "handshake timeout".to_string())?
        .map_err(|e| e.to_string())?;
    Ok(())
}

async fn read_proxy_header(stream: &mut TcpStream) -> Result<Option<String>, String> {
    let read = async {
        let mut line = Vec::with_capacity(108);
        let mut byte = [0u8; 1];
        while line.len() < 107 {
            stream
                .read_exact(&mut byte)
                .await
                .map_err(|e| e.to_string())?;
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
        }
        Ok::<_, String>(line)
    };
    let line = timeout(INIT_TIMEOUT, read)
        .await
        .map_err(|_| "PROXY header timeout".to_string())??;
    let text = String::from_utf8_lossy(&line).trim().to_string();
    if !text.starts_with("PROXY ") {
        tracing::debug!("expected PROXY header, got: {:.60}", text);
        return Ok(None);
    }
    let parts: Vec<&str> = text.split_whitespace().collect();
    if parts.len() >= 6 {
        return Ok(Some(format!("{}:{}", parts[2], parts[4])));
    }
    Ok(None)
}

#[cfg(feature = "fake-tls")]
async fn serve_fake_tls(
    mut stream: TcpStream,
    ctx: &ServerCtx,
    peer: &str,
    domain: &str,
) -> Result<(), String> {
    use crate::fake_tls::{
        build_server_hello, http_redirect_reply, parse_client_hello, proxy_to_masking_domain,
        replay_cache, verify_client_hello, FakeTlsStream, SERVER_HELLO_DELAY_MS,
        TLS_RECORD_HANDSHAKE,
    };
    use rand::{thread_rng, Rng};

    const MAX_HELLO_RECORD: usize = 16384 + 256;

    let mut first = [0u8; 1];
    read_exact_timeout(&mut stream, &mut first).await?;
    if first[0] != TLS_RECORD_HANDSHAKE {
        tracing::debug!("[{peer}] not TLS, redirecting to https://{domain}/");
        let _ = stream
            .write_all(http_redirect_reply(domain).as_bytes())
            .await;
        let _ = stream.shutdown().await;
        return Ok(());
    }

    let mut header = [0u8; 5];
    header[0] = first[0];
    read_exact_timeout(&mut stream, &mut header[1..]).await?;
    let rec_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if rec_len > MAX_HELLO_RECORD {
        tracing::debug!("[{peer}] oversized TLS record, masking");
        inc(&ctx.stats.connections_masked);
        let _ = proxy_to_masking_domain(stream, &header, domain).await;
        return Ok(());
    }
    let mut hello = header.to_vec();
    hello.resize(5 + rec_len, 0);
    read_exact_timeout(&mut stream, &mut hello[5..]).await?;

    let verified = verify_client_hello(&hello, &ctx.secret);
    let verified = match verified {
        Some(v) => {
            let fresh = replay_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .first_seen(&v.client_random);
            if fresh {
                Some(v)
            } else {
                tracing::warn!("[{peer}] replayed Fake-TLS ClientHello, masking");
                None
            }
        }
        None => None,
    };
    let Some(v) = verified else {
        tracing::debug!("[{peer}] Fake-TLS verification failed, masking to {domain}");
        inc(&ctx.stats.connections_masked);
        let _ = proxy_to_masking_domain(stream, &hello, domain).await;
        return Ok(());
    };

    let info = parse_client_hello(&hello);
    let reply = build_server_hello(&ctx.secret, &v.client_random, &v.session_id, &info);
    let delay = thread_rng().gen_range(SERVER_HELLO_DELAY_MS.0..=SERVER_HELLO_DELAY_MS.1);
    tokio::time::sleep(Duration::from_millis(delay)).await;
    stream.write_all(&reply).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    let mut tls = FakeTlsStream::new(stream);
    let mut handshake = [0u8; 64];
    read_exact_timeout(&mut tls, &mut handshake).await?;
    session(tls, handshake, ctx, peer).await
}

async fn session<C>(
    mut stream: C,
    handshake: [u8; 64],
    ctx: &ServerCtx,
    peer: &str,
) -> Result<(), String>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let init = match parse_client_init(&handshake, &ctx.secret) {
        Some(init) => init,
        None => {
            inc(&ctx.stats.connections_bad);
            tracing::warn!("[{peer}] bad handshake (wrong secret or protocol)");
            drain(&mut stream).await;
            return Ok(());
        }
    };

    let is_test = ctx.force_test_dc || init.dc_id >= 10000;
    let dc = if init.dc_id >= 10000 {
        init.dc_id as i32 - 10000
    } else {
        init.dc_id as i32
    };
    let framing = if init.proto_tag == PROTO_TAG_ABRIDGED {
        Framing::Abridged
    } else {
        Framing::Intermediate
    };
    let dc_idx: i16 = (if init.is_media { -dc } else { dc }) as i16;
    let key = PoolKey {
        dc,
        is_media: init.is_media,
        is_test,
    };
    let label = format!(
        "DC{dc}{}{}",
        if is_test { "t" } else { "" },
        if init.is_media { " media" } else { "" }
    );

    let relay_init = generate_relay_init(init.proto_tag, dc_idx);
    let crypto = build_crypto_ctx(&init.prekey_and_iv, &ctx.secret, &relay_init);

    if let Some(relay) = acquire_ws(ctx, key, &relay_init, peer, &label).await {
        inc(&ctx.stats.connections_ws);
        return bridge_ws(
            stream,
            relay,
            crypto,
            MsgSplitter::new(framing),
            Arc::clone(&ctx.stats),
        )
        .await
        .map_err(|e| e.to_string());
    }

    tracing::info!("[{peer}] {label} WebSocket unavailable -> fallback");
    let target = Target {
        peer,
        label: &label,
        dc,
        is_test,
        is_media: init.is_media,
        framing,
    };
    match fallback::run(ctx, stream, &relay_init, crypto, &target).await? {
        true => tracing::info!("[{peer}] {label} fallback closed"),
        false => tracing::warn!("[{peer}] {label} no fallback available"),
    }
    Ok(())
}

async fn acquire_ws(
    ctx: &ServerCtx,
    key: PoolKey,
    init: &[u8],
    peer: &str,
    label: &str,
) -> Option<WsRelay> {
    if !ctx.dc_targets.contains_key(&key.dc) {
        tracing::info!("[{peer}] {label} has no WebSocket target configured");
        return None;
    }
    while let Some(conn) = ctx.pool.get(key) {
        match WsRelay::start(conn, init).await {
            Ok(relay) => {
                tracing::info!("[{peer}] {label} -> WS pool hit");
                return Some(relay);
            }
            Err(e) => tracing::debug!("[{peer}] {label} pooled WS failed on first send: {e}"),
        }
    }
    if ctx.pool.ws_blocked(key) {
        tracing::info!("[{peer}] {label} WebSocket on cooldown, skipping");
        return None;
    }
    let started = match direct_connect(ctx, key).await {
        Ok(conn) => WsRelay::start(conn, init).await.map_err(|e| {
            tracing::debug!("[{peer}] {label} direct WS failed on first send: {e}");
            WsFailure::Other
        }),
        Err(why) => Err(why),
    };
    match started {
        Ok(relay) => {
            ctx.pool.mark_ws_ok(key);
            tracing::info!("[{peer}] {label} -> direct WS");
            Some(relay)
        }
        Err(why) => {
            ctx.pool.mark_ws_failed(key, why);
            tracing::warn!("[{peer}] {label} WebSocket failed ({why:?})");
            None
        }
    }
}

async fn direct_connect(ctx: &ServerCtx, key: PoolKey) -> Result<Conn, WsFailure> {
    let ip = ctx
        .dc_targets
        .get(&key.dc)
        .ok_or(WsFailure::Other)?
        .to_string();
    let path = if key.is_test { WS_PATH_TEST } else { WS_PATH };
    let mut tally = FailureTally::default();
    for domain in ws_domains(key.dc, key.is_media) {
        let opts = ConnectOptions {
            connect_host: &ip,
            domain: &domain,
            sni: None,
            path,
            secure: ctx.net.ws_tls,
            port: ctx.net.ws_port,
            buffer_bytes: ctx.net.buffer_bytes,
            timeout: DIRECT_CONNECT_TIMEOUT,
        };
        match ws::connect(&opts).await {
            Ok(conn) => return Ok(conn),
            Err(e) => {
                tracing::debug!("direct WS {domain}{path} via {ip}: {e}");
                tally.record(&e);
            }
        }
    }
    Err(tally.verdict())
}

async fn drain<C: AsyncRead + Unpin>(stream: &mut C) {
    let mut remaining = BAD_HANDSHAKE_DRAIN_LIMIT;
    let mut buf = [0u8; 4096];
    let _ = timeout(BAD_HANDSHAKE_DRAIN_TIMEOUT, async {
        while remaining > 0 {
            let want = remaining.min(buf.len());
            match stream.read(&mut buf[..want]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => remaining -= n,
            }
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dc::TcpTargets;
    use crate::mtproto::testutil::{dc_ciphers, test_client};
    use crate::mtproto::PROTO_TAG_INTERMEDIATE;
    use crate::ws::testutil::{ws_pair, ws_pair_failing_writes};
    use crate::ws::{read_frame, OP_BINARY};
    use ctr::cipher::StreamCipher;
    use std::net::SocketAddr;
    use tokio::io::duplex;
    use tokio::net::TcpListener;

    const STEP: Duration = Duration::from_secs(5);

    fn ctx(
        secret: &[u8],
        dc_targets: BTreeMap<i32, Ipv4Addr>,
        tcp_targets: Option<TcpTargets>,
    ) -> ServerCtx {
        ServerCtx {
            secret: secret.to_vec(),
            pool: WsPool::new(4, dc_targets.clone()),
            dc_targets,
            force_test_dc: false,
            fake_tls_domain: None,
            proxy_protocol: false,
            fallback: Fallback::new(tcp_targets),
            net: NetOpts::default(),
            stats: Arc::default(),
        }
    }

    async fn expect_tcp_session(ctx: ServerCtx, secret: &[u8], dc_listener: TcpListener) {
        let mut client = test_client(secret, PROTO_TAG_INTERMEDIATE, 2);
        let handshake = client.handshake;
        let (mut client_io, server_io) = duplex(8192);
        let task = tokio::spawn(async move { session(server_io, handshake, &ctx, "test").await });

        let (mut dc, _) = timeout(STEP, dc_listener.accept()).await.unwrap().unwrap();
        let mut init = [0u8; 64];
        timeout(STEP, dc.read_exact(&mut init))
            .await
            .unwrap()
            .unwrap();
        let (mut dc_dec, mut dc_enc) = dc_ciphers(&init);

        let mut msg = b"ping".to_vec();
        client.enc.apply_keystream(&mut msg);
        client_io.write_all(&msg).await.unwrap();
        let mut at_dc = [0u8; 4];
        timeout(STEP, dc.read_exact(&mut at_dc))
            .await
            .unwrap()
            .unwrap();
        dc_dec.apply_keystream(&mut at_dc);
        assert_eq!(&at_dc, b"ping");

        let mut reply = b"pong".to_vec();
        dc_enc.apply_keystream(&mut reply);
        dc.write_all(&reply).await.unwrap();
        let mut at_client = [0u8; 4];
        timeout(STEP, client_io.read_exact(&mut at_client))
            .await
            .unwrap()
            .unwrap();
        client.dec.apply_keystream(&mut at_client);
        assert_eq!(&at_client, b"pong");

        // Close both test peers so the full-duplex bridge
        // can finish both directions independently.
        dc.shutdown().await.unwrap();
        drop(client_io);

        timeout(STEP, task)
            .await
            .expect("session did not finish after both peers closed")
            .expect("session task panicked")
            .expect("session returned an error");
    }

    #[tokio::test]
    async fn dc_without_ws_target_goes_straight_to_tcp() {
        let secret = [9u8; 16];
        let dc = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let targets = TcpTargets::new(
            BTreeMap::from([(2, dc.local_addr().unwrap())]),
            BTreeMap::new(),
        );
        let ctx = ctx(&secret, BTreeMap::new(), Some(targets));
        expect_tcp_session(ctx, &secret, dc).await;
    }

    #[tokio::test]
    async fn ws_on_cooldown_is_skipped_for_tcp() {
        let secret = [9u8; 16];
        let dc = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let targets = TcpTargets::new(
            BTreeMap::from([(2, dc.local_addr().unwrap())]),
            BTreeMap::new(),
        );
        let ws_ip = Ipv4Addr::new(192, 0, 2, 1);
        let ctx = ctx(&secret, BTreeMap::from([(2, ws_ip)]), Some(targets));
        let key = PoolKey {
            dc: 2,
            is_media: false,
            is_test: false,
        };
        ctx.pool.mark_ws_failed(key, WsFailure::Redirect);
        expect_tcp_session(ctx, &secret, dc).await;
    }

    fn dc2_key() -> PoolKey {
        PoolKey {
            dc: 2,
            is_media: false,
            is_test: false,
        }
    }

    fn ctx_ws_on_cooldown(secret: &[u8], dc_addr: SocketAddr) -> ServerCtx {
        let targets = TcpTargets::new(BTreeMap::from([(2, dc_addr)]), BTreeMap::new());
        let ws_ip = Ipv4Addr::new(192, 0, 2, 1);
        let ctx = ctx(secret, BTreeMap::from([(2, ws_ip)]), Some(targets));
        ctx.pool.mark_ws_failed(dc2_key(), WsFailure::Other);
        ctx
    }

    #[tokio::test]
    async fn pooled_connection_failing_its_first_send_is_replaced() {
        let ctx = ctx_ws_on_cooldown(&[9u8; 16], "127.0.0.1:1".parse().unwrap());
        let (broken, _broken_server) = ws_pair_failing_writes().await;
        let (good, mut good_server) = ws_pair().await;
        ctx.pool.push_idle(dc2_key(), broken);
        ctx.pool.push_idle(dc2_key(), good);

        let init = [0x5Au8; 64];
        let relay = acquire_ws(&ctx, dc2_key(), &init, "test", "DC2").await;
        assert!(relay.is_some(), "the second pooled connection is used");

        let frame = timeout(STEP, read_frame(&mut good_server))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame.opcode, OP_BINARY);
        assert_eq!(frame.payload, init);
    }

    #[tokio::test]
    async fn pooled_ws_failing_its_first_send_falls_back_to_tcp() {
        let secret = [9u8; 16];
        let dc = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctx = ctx_ws_on_cooldown(&secret, dc.local_addr().unwrap());
        let (broken, _server) = ws_pair_failing_writes().await;
        ctx.pool.push_idle(dc2_key(), broken);
        expect_tcp_session(ctx, &secret, dc).await;
    }

    #[tokio::test]
    async fn pooled_ws_closed_by_peer_falls_back_to_tcp() {
        let secret = [9u8; 16];
        let dc = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctx = ctx_ws_on_cooldown(&secret, dc.local_addr().unwrap());
        let (dead, server) = ws_pair().await;
        ctx.pool.push_idle(dc2_key(), dead);
        drop(server);
        expect_tcp_session(ctx, &secret, dc).await;
    }

    #[tokio::test]
    async fn disabled_fallback_drops_the_client() {
        let secret = [9u8; 16];
        let ctx = ctx(&secret, BTreeMap::new(), None);
        let client = test_client(&secret, PROTO_TAG_INTERMEDIATE, 2);
        let (_client_io, server_io) = duplex(8192);
        let res = timeout(STEP, session(server_io, client.handshake, &ctx, "test"))
            .await
            .unwrap();
        assert!(res.is_ok());
    }
}
