use crate::mtproto::CryptoCtx;
use crate::pool::Conn;
use crate::stats::{add, Counters};
use crate::ws::{AsyncStream, Prefixed, WsError, WsReceiver, WsSink};
use ctr::cipher::StreamCipher;
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Notify;

const READ_BUF: usize = 64 * 1024;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    Abridged,
    Intermediate,
}

pub struct MsgSplitter {
    framing: Framing,
    cipher_buf: Vec<u8>,
    plain_buf: Vec<u8>,
    disabled: bool,
}

impl MsgSplitter {
    pub fn new(framing: Framing) -> Self {
        Self {
            framing,
            cipher_buf: Vec::new(),
            plain_buf: Vec::new(),
            disabled: false,
        }
    }

    /// A splitter that never splits: every chunk becomes one frame.
    #[cfg(test)]
    pub fn disabled() -> Self {
        Self {
            disabled: true,
            ..Self::new(Framing::Intermediate)
        }
    }

    pub fn split(&mut self, cipher: &[u8], plain: &[u8]) -> Vec<Vec<u8>> {
        debug_assert_eq!(
            cipher.len(),
            plain.len(),
            "cipher and plain chunks must have equal length"
        );
        if cipher.is_empty() {
            return Vec::new();
        }
        if self.disabled {
            return vec![cipher.to_vec()];
        }
        self.cipher_buf.extend_from_slice(cipher);
        self.plain_buf.extend_from_slice(plain);
        debug_assert_eq!(self.cipher_buf.len(), self.plain_buf.len());

        let mut parts = Vec::new();
        let buf_len = self.cipher_buf.len();
        let mut offset = 0;
        while offset < buf_len {
            match self.next_packet_len(offset, buf_len - offset) {
                None => break,
                Some(0) => {
                    parts.push(self.cipher_buf[offset..].to_vec());
                    self.disabled = true;
                    offset = buf_len;
                    break;
                }
                Some(n) => {
                    parts.push(self.cipher_buf[offset..offset + n].to_vec());
                    offset += n;
                }
            }
        }
        if offset > 0 {
            self.cipher_buf.drain(..offset);
            self.plain_buf.drain(..offset);
        }
        parts
    }

    pub fn flush(&mut self) -> Option<Vec<u8>> {
        self.plain_buf.clear();
        if self.cipher_buf.is_empty() {
            None
        } else {
            Some(std::mem::take(&mut self.cipher_buf))
        }
    }

    fn next_packet_len(&self, offset: usize, avail: usize) -> Option<usize> {
        match self.framing {
            Framing::Abridged => {
                let first = self.plain_buf[offset];
                let (header, payload) = if first == 0x7F || first == 0xFF {
                    if avail < 4 {
                        return None;
                    }
                    let p = &self.plain_buf[offset + 1..offset + 4];
                    let words = p[0] as usize | ((p[1] as usize) << 8) | ((p[2] as usize) << 16);
                    (4, words * 4)
                } else {
                    (1, (first & 0x7F) as usize * 4)
                };
                if payload == 0 {
                    return Some(0);
                }
                let packet = header + payload;
                if avail < packet {
                    None
                } else {
                    Some(packet)
                }
            }
            Framing::Intermediate => {
                if avail < 4 {
                    return None;
                }
                let p = &self.plain_buf[offset..offset + 4];
                let payload = (u32::from_le_bytes([p[0], p[1], p[2], p[3]]) & 0x7FFF_FFFF) as usize;
                if payload == 0 {
                    return Some(0);
                }
                let packet = 4 + payload;
                if avail < packet {
                    None
                } else {
                    Some(packet)
                }
            }
        }
    }
}

type DynStream = Box<dyn AsyncStream>;
type RelayRx = WsReceiver<Prefixed<ReadHalf<DynStream>>, WriteHalf<DynStream>>;
type RelayTx = WsSink<WriteHalf<DynStream>>;

pub struct WsRelay {
    rx: RelayRx,
    tx: RelayTx,
}

impl WsRelay {
    pub async fn start(conn: Conn, init: &[u8]) -> Result<Self, WsError> {
        let (rx, tx) = conn.split();
        tx.send(init).await?;
        Ok(Self { rx, tx })
    }
}

pub async fn bridge_ws<C>(
    client: C,
    relay: WsRelay,
    crypto: CryptoCtx,
    mut splitter: MsgSplitter,
    stats: Arc<Counters>,
) -> Result<(), WsError>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let CryptoCtx {
        mut clt_dec,
        mut clt_enc,
        mut tg_enc,
        mut tg_dec,
    } = crypto;
    let (mut client_rd, mut client_wr) = tokio::io::split(client);
    let WsRelay { mut rx, tx } = relay;

    // Only the receive task signals this notifier: when the WebSocket closes
    // or writing to the client fails, there is no useful upstream route left.
    let stop_upstream = Arc::new(Notify::new());
    let stop_upstream_for_down = stop_upstream.clone();
    let up_stats = Arc::clone(&stats);
    let down_stats = stats;

    let up = async move {
        let up_tx = tx;
        let mut buf = vec![0u8; READ_BUF];
        let mut stopped_by_peer = false;

        loop {
            let n = tokio::select! {
                _ = stop_upstream.notified() => {
                    stopped_by_peer = true;
                    break;
                }
                result = client_rd.read(&mut buf) => {
                    match result {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    }
                }
            };

            add(&up_stats.bytes_up, n);
            let mut plain = buf[..n].to_vec();
            clt_dec.apply_keystream(&mut plain);
            let mut cipher = plain.clone();
            tg_enc.apply_keystream(&mut cipher);

            let sent = tokio::select! {
                _ = stop_upstream.notified() => {
                    stopped_by_peer = true;
                    break;
                }
                result = async {
                    let parts = splitter.split(&cipher, &plain);
                    match parts.len() {
                        0 => Ok(()),
                        1 => up_tx.send(&parts[0]).await,
                        _ => up_tx.send_batch(&parts).await,
                    }
                } => result,
            };

            if sent.is_err() {
                break;
            }
        }

        if !stopped_by_peer {
            if let Some(tail) = splitter.flush() {
                let _ = up_tx.send(&tail).await;
            }
        }
        let _ = up_tx.close().await;
    };

    let down = async move {
        loop {
            let data = match rx.recv().await {
                Ok(Some(data)) => data,
                _ => {
                    stop_upstream_for_down.notify_one();
                    break;
                }
            };

            add(&down_stats.bytes_down, data.len());
            let mut plain = data;
            tg_dec.apply_keystream(&mut plain);
            clt_enc.apply_keystream(&mut plain);
            if client_wr.write_all(&plain).await.is_err() || client_wr.flush().await.is_err() {
                stop_upstream_for_down.notify_one();
                break;
            }
        }
        let _ = client_wr.shutdown().await;
    };

    tokio::join!(up, down);
    Ok(())
}

pub async fn bridge_tcp<C, T>(
    client: C,
    remote: T,
    init: &[u8],
    crypto: CryptoCtx,
    stats: Arc<Counters>,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let CryptoCtx {
        mut clt_dec,
        mut clt_enc,
        mut tg_enc,
        mut tg_dec,
    } = crypto;
    let (mut client_rd, mut client_wr) = tokio::io::split(client);
    let (mut remote_rd, mut remote_wr) = tokio::io::split(remote);

    let abort_up = Arc::new(Notify::new());
    let abort_down = Arc::new(Notify::new());
    let abort_up_for_down = abort_up.clone();
    let abort_down_for_up = abort_down.clone();
    let up_stats = Arc::clone(&stats);
    let down_stats = stats;

    remote_wr.write_all(init).await?;
    remote_wr.flush().await?;

    let up = async move {
        let mut buf = vec![0u8; READ_BUF];

        loop {
            let read = tokio::select! {
                _ = abort_up.notified() => {
                    let _ = remote_wr.shutdown().await;
                    return Ok(());
                }
                result = client_rd.read(&mut buf) => result,
            };

            let n = match read {
                Ok(0) => break,
                Ok(n) => n,
                Err(error) => {
                    abort_down_for_up.notify_one();
                    return Err(error);
                }
            };

            add(&up_stats.bytes_up, n);
            clt_dec.apply_keystream(&mut buf[..n]);
            tg_enc.apply_keystream(&mut buf[..n]);

            if let Err(error) = remote_wr.write_all(&buf[..n]).await {
                abort_down_for_up.notify_one();
                return Err(error);
            }
            if let Err(error) = remote_wr.flush().await {
                abort_down_for_up.notify_one();
                return Err(error);
            }
        }

        if let Err(error) = remote_wr.shutdown().await {
            abort_down_for_up.notify_one();
            return Err(error);
        }
        Ok(())
    };

    let down = async move {
        let mut buf = vec![0u8; READ_BUF];

        loop {
            let read = tokio::select! {
                _ = abort_down.notified() => {
                    let _ = client_wr.shutdown().await;
                    return Ok(());
                }
                result = remote_rd.read(&mut buf) => result,
            };

            let n = match read {
                Ok(0) => break,
                Ok(n) => n,
                Err(error) => {
                    abort_up_for_down.notify_one();
                    return Err(error);
                }
            };

            add(&down_stats.bytes_down, n);
            tg_dec.apply_keystream(&mut buf[..n]);
            clt_enc.apply_keystream(&mut buf[..n]);

            if let Err(error) = client_wr.write_all(&buf[..n]).await {
                abort_up_for_down.notify_one();
                return Err(error);
            }
            if let Err(error) = client_wr.flush().await {
                abort_up_for_down.notify_one();
                return Err(error);
            }
        }

        if let Err(error) = client_wr.shutdown().await {
            abort_up_for_down.notify_one();
            return Err(error);
        }
        Ok(())
    };

    let (up_result, down_result) = tokio::join!(up, down);
    up_result?;
    down_result?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mtproto::testutil::{dc_ciphers, test_client};
    use crate::mtproto::{
        build_crypto_ctx, generate_relay_init, parse_client_init, PROTO_TAG_INTERMEDIATE,
    };
    use std::time::Duration;
    use tokio::io::duplex;
    use tokio::time::timeout;

    #[test]
    fn disabled_splitter_passes_every_chunk_through() {
        let mut splitter = MsgSplitter::disabled();
        let chunk = vec![1u8, 2, 3, 4, 5];
        assert_eq!(splitter.split(&chunk, &chunk), vec![chunk.clone()]);
        assert!(splitter.flush().is_none());
    }

    #[tokio::test]
    async fn tcp_bridge_reencrypts_both_ways() {
        let secret = [7u8; 16];
        let mut client = test_client(&secret, PROTO_TAG_INTERMEDIATE, 2);
        let parsed = parse_client_init(&client.handshake, &secret).expect("valid init");
        let relay_init = generate_relay_init(parsed.proto_tag, 2);
        let crypto = build_crypto_ctx(&parsed.prekey_and_iv, &secret, &relay_init);

        let (mut client_io, proxy_client_side) = duplex(8192);
        let (proxy_dc_side, mut dc_io) = duplex(8192);
        let init = relay_init.to_vec();
        let task = tokio::spawn(async move {
            bridge_tcp(
                proxy_client_side,
                proxy_dc_side,
                &init,
                crypto,
                Arc::default(),
            )
            .await
        });

        // The DC first sees the relay init verbatim.
        let mut got_init = [0u8; 64];
        timeout(Duration::from_secs(5), dc_io.read_exact(&mut got_init))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_init, relay_init);
        let (mut dc_dec, mut dc_enc) = dc_ciphers(&got_init);

        let mut msg = b"ping from client".to_vec();
        client.enc.apply_keystream(&mut msg);
        client_io.write_all(&msg).await.unwrap();
        let mut at_dc = vec![0u8; msg.len()];
        timeout(Duration::from_secs(5), dc_io.read_exact(&mut at_dc))
            .await
            .unwrap()
            .unwrap();
        dc_dec.apply_keystream(&mut at_dc);
        assert_eq!(at_dc, b"ping from client");

        client_io.shutdown().await.unwrap();
        let mut eof_probe = [0u8; 1];
        assert_eq!(
            timeout(Duration::from_secs(5), dc_io.read(&mut eof_probe))
                .await
                .unwrap()
                .unwrap(),
            0
        );

        let mut reply = b"pong after client EOF".to_vec();
        dc_enc.apply_keystream(&mut reply);
        dc_io.write_all(&reply).await.unwrap();
        let mut at_client = vec![0u8; reply.len()];
        timeout(Duration::from_secs(5), client_io.read_exact(&mut at_client))
            .await
            .unwrap()
            .unwrap();
        client.dec.apply_keystream(&mut at_client);
        assert_eq!(at_client, b"pong after client EOF");

        dc_io.shutdown().await.unwrap();
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let mut rest = Vec::new();
        timeout(Duration::from_secs(5), client_io.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
        assert!(rest.is_empty());
    }

    const WS_TOTAL: usize = 64 * 1024 * 1024;
    const WS_CHUNK: usize = 64 * 1024;

    fn report(name: &str, elapsed: Duration) {
        let mbps = WS_TOTAL as f64 * 8.0 / elapsed.as_secs_f64() / 1_000_000.0;
        eprintln!("throughput: {name}; Mbit/s={mbps:.2}");
    }

    async fn ws_bench_setup() -> (
        crate::mtproto::testutil::TestClient,
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
        [u8; 64],
        tokio::task::JoinHandle<Result<(), WsError>>,
    ) {
        let secret = [7u8; 16];
        let client = test_client(&secret, PROTO_TAG_INTERMEDIATE, 2);
        let parsed = parse_client_init(&client.handshake, &secret).expect("valid init");
        let relay_init = generate_relay_init(parsed.proto_tag, 2);
        let crypto = build_crypto_ctx(&parsed.prekey_and_iv, &secret, &relay_init);
        let (ws, mut server) = crate::ws::testutil::ws_pair().await;
        let relay = WsRelay::start(ws, &relay_init).await.unwrap();
        let init = crate::ws::read_frame(&mut server).await.unwrap().payload;
        assert_eq!(init, relay_init);
        let (client_io, proxy_side) = duplex(1024 * 1024);
        let task = tokio::spawn(bridge_ws(
            proxy_side,
            relay,
            crypto,
            MsgSplitter::new(Framing::Intermediate),
            Arc::default(),
        ));
        (client, client_io, server, relay_init, task)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "throughput benchmark"]
    async fn bridge_ws_upload_throughput() {
        let (mut client, mut client_io, mut server, _, task) = ws_bench_setup().await;
        // One intermediate-framed packet per chunk, so the splitter does real work.
        let mut packet = vec![0x5Au8; WS_CHUNK];
        packet[..4].copy_from_slice(&((WS_CHUNK - 4) as u32).to_le_bytes());

        let started = std::time::Instant::now();
        let writer = tokio::spawn(async move {
            for _ in 0..WS_TOTAL / WS_CHUNK {
                let mut data = packet.clone();
                client.enc.apply_keystream(&mut data);
                client_io.write_all(&data).await.unwrap();
            }
            client_io
        });
        let mut received = 0;
        while received < WS_TOTAL {
            received += crate::ws::read_frame(&mut server).await.unwrap().payload.len();
        }
        report("bridge_ws upload", started.elapsed());
        assert_eq!(received, WS_TOTAL);
        drop(writer.await.unwrap());
        drop(server);
        task.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "throughput benchmark"]
    async fn bridge_ws_download_throughput() {
        let (_client, mut client_io, mut server, _, task) = ws_bench_setup().await;
        let frame = crate::ws::build_frame(crate::ws::OP_BINARY, &vec![0x5Au8; WS_CHUNK], None);

        let started = std::time::Instant::now();
        let writer = tokio::spawn(async move {
            for _ in 0..WS_TOTAL / WS_CHUNK {
                server.write_all(&frame).await.unwrap();
            }
            server
        });
        let mut buf = vec![0u8; WS_CHUNK];
        let mut received = 0;
        while received < WS_TOTAL {
            let n = client_io.read(&mut buf).await.unwrap();
            assert!(n > 0, "bridge closed early");
            received += n;
        }
        report("bridge_ws download", started.elapsed());
        drop(writer.await.unwrap());
        drop(client_io);
        task.await.unwrap().unwrap();
    }

    #[test]
    fn abridged_splits_two_packets() {
        let mut bytes = vec![0x02u8];
        bytes.extend([0u8; 8]);
        bytes.push(0x01);
        bytes.extend([0u8; 4]);
        let mut s = MsgSplitter::new(Framing::Abridged);
        let parts = s.split(&bytes, &bytes);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].len(), 9);
        assert_eq!(parts[1].len(), 5);
    }

    #[test]
    fn intermediate_waits_for_full_packet() {
        let mut s = MsgSplitter::new(Framing::Intermediate);
        let head = [4u8, 0, 0, 0, 1, 2];
        assert!(s.split(&head, &head).is_empty());
        let rest = [3u8, 4];
        let parts = s.split(&rest, &rest);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].len(), 8);
    }

    #[test]
    fn invalid_framing_passes_through() {
        let mut s = MsgSplitter::new(Framing::Intermediate);
        let zero = [0u8, 0, 0, 0, 9];
        let parts = s.split(&zero, &zero);
        assert_eq!(parts, vec![zero.to_vec()]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "throughput benchmark; run with cargo test --release bridge_tcp_upload_throughput -- --ignored --nocapture"]
    async fn bridge_tcp_upload_throughput() {
        use std::time::Instant;

        const TOTAL_BYTES: usize = 64 * 1024 * 1024;
        const CHUNK_BYTES: usize = 64 * 1024;
        const DUPLEX_CAPACITY: usize = 1024 * 1024;

        let secret = [7u8; 16];
        let mut client = test_client(&secret, PROTO_TAG_INTERMEDIATE, 2);
        let parsed = parse_client_init(&client.handshake, &secret).expect("valid init");
        let relay_init = generate_relay_init(parsed.proto_tag, 2);
        let crypto = build_crypto_ctx(&parsed.prekey_and_iv, &secret, &relay_init);

        let (mut client_io, proxy_client_side) = duplex(DUPLEX_CAPACITY);
        let (proxy_dc_side, mut dc_io) = duplex(DUPLEX_CAPACITY);
        let init = relay_init.to_vec();
        let bridge_task = tokio::spawn(async move {
            bridge_tcp(
                proxy_client_side,
                proxy_dc_side,
                &init,
                crypto,
                Arc::default(),
            )
            .await
        });

        let mut got_init = [0u8; 64];
        dc_io.read_exact(&mut got_init).await.unwrap();
        assert_eq!(got_init, relay_init);
        let (mut dc_dec, _) = dc_ciphers(&got_init);

        let writer = tokio::spawn(async move {
            let mut payload = vec![0x5Au8; CHUNK_BYTES];
            let started = Instant::now();
            let mut sent = 0;
            while sent < TOTAL_BYTES {
                let n = (TOTAL_BYTES - sent).min(CHUNK_BYTES);
                payload[..n].fill(0x5A);
                client.enc.apply_keystream(&mut payload[..n]);
                client_io.write_all(&payload[..n]).await.unwrap();
                sent += n;
            }
            client_io.shutdown().await.unwrap();
            started
        });

        let started = Instant::now();
        let mut received = 0usize;
        let mut buf = vec![0u8; CHUNK_BYTES];
        while received < TOTAL_BYTES {
            let n = dc_io.read(&mut buf).await.unwrap();
            assert!(n > 0, "bridge closed before benchmark payload completed");
            dc_dec.apply_keystream(&mut buf[..n]);
            assert!(buf[..n].iter().all(|byte| *byte == 0x5A));
            received += n;
        }
        let elapsed = started.elapsed();
        let writer_started = writer.await.unwrap();
        let writer_elapsed = writer_started.elapsed();
        dc_io.shutdown().await.unwrap();
        bridge_task.await.unwrap().unwrap();

        let mib_s = received as f64 / elapsed.as_secs_f64() / 1024.0 / 1024.0;
        let mbps = received as f64 / elapsed.as_secs_f64() / 1_000_000.0 * 8.0;
        eprintln!(
            "throughput: bridge_tcp upload; bytes={received}; elapsed_ms={}; writer_elapsed_ms={}; MiB/s={mib_s:.2}; Mbit/s={mbps:.2}",
            elapsed.as_secs_f64() * 1000.0,
            writer_elapsed.as_secs_f64() * 1000.0,
        );
    }
}
