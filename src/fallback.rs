//! What to do when no WebSocket route to Telegram is available (port of
//! `do_fallback` and `_tcp_fallback` from proxy/bridge.py): fall back to a
//! plain TCP connection to the datacenter, with backoff so a blocked
//! address is not hammered.

use crate::bridge::{bridge_tcp, Framing};
use crate::dc::TcpTargets;
use crate::mtproto::CryptoCtx;
use crate::net::{tune_socket, NetOpts};
use crate::server::ServerCtx;
use crate::stats::inc;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;

const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_BACKOFF_INITIAL: Duration = Duration::from_secs(30);
const TCP_BACKOFF_MAX: Duration = Duration::from_secs(3600);

/// Where the client wanted to go, for routing and logging.
pub struct Target<'a> {
    pub peer: &'a str,
    pub label: &'a str,
    pub dc: i32,
    pub is_test: bool,
    pub is_media: bool,
    pub framing: Framing,
}

/// Fallback routing table and per-destination backoff state.
pub struct Fallback {
    /// Direct datacenter addresses; `None` disables the TCP fallback.
    targets: Option<TcpTargets>,
    tcp: TcpBackoff,
}

impl Fallback {
    pub fn new(targets: Option<TcpTargets>) -> Self {
        Self {
            targets,
            tcp: TcpBackoff::default(),
        }
    }

    /// Direct address of a datacenter, if the fallback is on and it is known.
    pub fn dst(&self, dc: i32, is_test: bool) -> Option<SocketAddr> {
        self.targets.as_ref()?.get(dc, is_test)
    }
}

/// Try the fallback routes in order. `Ok(true)` means a route was found and
/// the session has run to its end; `Ok(false)` means nothing was available
/// and the client was not touched.
pub async fn run<C>(
    ctx: &ServerCtx,
    client: C,
    relay_init: &[u8],
    crypto: CryptoCtx,
    target: &Target<'_>,
) -> Result<bool, String>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (peer, label) = (target.peer, target.label);
    let Some(dst) = ctx.fallback.dst(target.dc, target.is_test) else {
        tracing::warn!("[{peer}] {label} no route (WebSocket unavailable, no TCP target)");
        return Ok(false);
    };
    let Some(remote) = ctx.fallback.tcp.connect(dst, &ctx.net, peer).await else {
        return Ok(false);
    };
    tracing::info!("[{peer}] {label} -> TCP fallback {dst}");
    inc(&ctx.stats.connections_tcp_fallback);
    bridge_tcp(client, remote, relay_init, crypto, Arc::clone(&ctx.stats))
        .await
        .map_err(|e| e.to_string())?;
    Ok(true)
}

#[derive(Default)]
struct BackoffState {
    connecting: HashSet<SocketAddr>,
    failures: HashMap<SocketAddr, u32>,
    retry_after: HashMap<SocketAddr, Instant>,
}

impl BackoffState {
    fn cooling(&self, dst: SocketAddr) -> bool {
        self.retry_after
            .get(&dst)
            .is_some_and(|until| Instant::now() < *until)
    }
}

/// Remembers failed TCP destinations. While one is cooling down, attempts are
/// skipped; after that, one session at a time probes it until a connect
/// succeeds. Destinations with no recent failure take parallel connects.
#[derive(Default)]
pub struct TcpBackoff {
    state: Mutex<BackoffState>,
}

/// Cool-down after the `failures`-th consecutive failure: 30 s doubling up
/// to an hour.
pub fn backoff_delay(failures: u32) -> Duration {
    let exp = failures.saturating_sub(1).min(7);
    (TCP_BACKOFF_INITIAL * 2u32.pow(exp)).min(TCP_BACKOFF_MAX)
}

/// Marks a failed destination as being probed; clears the mark on drop, so
/// a session aborted mid-connect does not block the destination forever.
struct Connecting<'a> {
    backoff: &'a TcpBackoff,
    dst: SocketAddr,
}

impl Drop for Connecting<'_> {
    fn drop(&mut self) {
        self.backoff.lock().connecting.remove(&self.dst);
    }
}

impl TcpBackoff {
    fn lock(&self) -> MutexGuard<'_, BackoffState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Open a TCP connection to `dst`. `None` if the destination is cooling
    /// down, already being probed, or the attempt failed.
    pub async fn connect(&self, dst: SocketAddr, net: &NetOpts, peer: &str) -> Option<TcpStream> {
        let _probe = {
            let mut st = self.lock();
            if st.cooling(dst) {
                tracing::debug!("[{peer}] TCP fallback to {dst} skipped (backoff)");
                return None;
            }
            if st.failures.contains_key(&dst) {
                if !st.connecting.insert(dst) {
                    tracing::debug!("[{peer}] TCP fallback to {dst} skipped (probe in progress)");
                    return None;
                }
                Some(Connecting { backoff: self, dst })
            } else {
                None
            }
        };

        let attempt = async {
            let stream = timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(dst))
                .await
                .map_err(|_| "connect timeout".to_string())?
                .map_err(|e| e.to_string())?;
            tune_socket(&stream, net.buffer_bytes);
            Ok::<_, String>(stream)
        }
        .await;

        let mut st = self.lock();
        match attempt {
            Ok(stream) => {
                st.failures.remove(&dst);
                st.retry_after.remove(&dst);
                Some(stream)
            }
            Err(e) => {
                // Parallel connects that fail together count as one failure,
                // otherwise a single outage would jump to the longest delay.
                if st.cooling(dst) {
                    return None;
                }
                let failures = st.failures.entry(dst).or_insert(0);
                *failures += 1;
                let delay = backoff_delay(*failures);
                st.retry_after.insert(dst, Instant::now() + delay);
                tracing::warn!(
                    "[{peer}] TCP fallback to {dst} failed: {e}; retry in {}s",
                    delay.as_secs()
                );
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;

    #[test]
    fn backoff_doubles_and_caps() {
        assert_eq!(backoff_delay(1), Duration::from_secs(30));
        assert_eq!(backoff_delay(2), Duration::from_secs(60));
        assert_eq!(backoff_delay(4), Duration::from_secs(240));
        assert_eq!(backoff_delay(8), Duration::from_secs(3600));
        assert_eq!(backoff_delay(50), Duration::from_secs(3600));
    }

    #[test]
    fn test_dcs_use_their_own_table() {
        let fb = Fallback::new(Some(TcpTargets::official()));
        assert_eq!(
            fb.dst(2, false),
            Some("149.154.167.51:443".parse().unwrap())
        );
        assert_eq!(fb.dst(2, true), Some("149.154.167.40:443".parse().unwrap()));
        assert_eq!(
            fb.dst(203, false),
            Some("91.105.192.100:443".parse().unwrap())
        );
        assert_eq!(fb.dst(203, true), None);
        assert_eq!(fb.dst(9, false), None);
    }

    #[test]
    fn disabled_fallback_has_no_destinations() {
        assert_eq!(Fallback::new(None).dst(2, false), None);
    }

    #[tokio::test]
    async fn connect_succeeds_and_clears_failures() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = listener.local_addr().unwrap();
        let backoff = TcpBackoff::default();
        let stream = backoff.connect(dst, &NetOpts::default(), "t").await;
        assert!(stream.is_some());
        let (_accepted, _) = listener.accept().await.unwrap();
        let st = backoff.lock();
        assert!(st.retry_after.is_empty() && st.connecting.is_empty());
    }

    #[tokio::test]
    async fn healthy_destination_takes_parallel_connects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = listener.local_addr().unwrap();
        let backoff = TcpBackoff::default();
        let net = NetOpts::default();
        let (a, b, c) = tokio::join!(
            backoff.connect(dst, &net, "1"),
            backoff.connect(dst, &net, "2"),
            backoff.connect(dst, &net, "3"),
        );
        assert!(a.is_some() && b.is_some() && c.is_some());
    }

    #[tokio::test]
    async fn previously_failed_destination_is_probed_by_one_session() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = listener.local_addr().unwrap();
        let backoff = TcpBackoff::default();
        let net = NetOpts::default();
        // Failed before, cool-down already over.
        backoff.lock().failures.insert(dst, 1);
        let (a, b) = tokio::join!(
            backoff.connect(dst, &net, "1"),
            backoff.connect(dst, &net, "2"),
        );
        assert!(a.is_some() != b.is_some());
        // The probe succeeded, so the destination is healthy again.
        assert!(backoff.lock().failures.is_empty());
        assert!(backoff.lock().connecting.is_empty());
    }

    #[tokio::test]
    async fn parallel_failures_count_once() {
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let dst = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let backoff = TcpBackoff::default();
        let net = NetOpts::default();
        let (a, b, c) = tokio::join!(
            backoff.connect(dst, &net, "1"),
            backoff.connect(dst, &net, "2"),
            backoff.connect(dst, &net, "3"),
        );
        assert!(a.is_none() && b.is_none() && c.is_none());
        assert_eq!(backoff.lock().failures[&dst], 1);
    }

    #[tokio::test]
    async fn failed_destination_is_skipped_until_cooldown_ends() {
        // Grab a free port, then close it so connecting is refused.
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let dst = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let backoff = TcpBackoff::default();
        let net = NetOpts::default();
        assert!(backoff.connect(dst, &net, "t").await.is_none());
        assert_eq!(backoff.lock().failures[&dst], 1);
        assert!(backoff.lock().connecting.is_empty());

        // Second try must not even attempt a connection: bring a listener up
        // on the same port and check that nothing connects to it.
        let listener = TcpListener::bind(dst).await.unwrap();
        assert!(backoff.connect(dst, &net, "t").await.is_none());
        let pending = timeout(Duration::from_millis(100), listener.accept()).await;
        assert!(pending.is_err(), "cooling-down destination was contacted");
    }
}
