//! Asynchronous service startup and instance lifecycle management.
//!
//! The main entry point is [`start()`]. A successful startup returns
//! a [`Handle`] that owns the instance control interface.

use crate::config::{decode_hex, Config};
use crate::dc::TcpTargets;
use crate::fallback::Fallback;
use crate::net::{tune_socket, NetOpts};
use crate::pool::WsPool;
use crate::server::{handle_client, ServerCtx};
use crate::stats::Counters;
#[cfg(test)]
use crate::Error;
use crate::{ConfigError, Stats};
use rand::{thread_rng, Rng};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};

const STATS_LOG_INTERVAL: Duration = Duration::from_secs(60);
/// Breathing room after a failed `accept` (e.g. out of file descriptors).
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);

/// Control handle for a running Vereteno instance.
///
/// Retain this value while the instance should remain active.
/// Call [`Handle::stop`] to request shutdown and await the listener task.
///
/// Dropping the handle does not wait for shutdown completion.
///
/// # Sensitive data
///
/// The instance secret and connection links are available through
/// explicit accessors. Treat both as sensitive information.
#[must_use = "keep the handle alive or call stop().await"]
pub struct Handle {
    local_addr: SocketAddr,
    secret: String,
    links: Vec<String>,
    shutdown: oneshot::Sender<()>,
    listener_task: JoinHandle<()>,
    counters: Arc<Counters>,
}

impl Handle {
    /// Return the actual local address of the listener.
    ///
    /// This includes the assigned port when [`crate::Config::port`]
    /// was set to zero.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Return the effective instance secret.
    ///
    /// This value is sensitive. Avoid including it in diagnostic
    /// logs, crash reports or public screenshots.
    pub fn secret(&self) -> &str {
        &self.secret
    }

    /// Return the generated connection links for this instance.
    ///
    /// These links may contain sensitive connection information.
    pub fn links(&self) -> &[String] {
        &self.links
    }

    /// Return a snapshot of this instance's runtime counters.
    ///
    /// The returned value is independent of future counter updates.
    /// Individual counters are sampled independently.
    pub fn stats(&self) -> Stats {
        self.counters.snapshot()
    }

    /// Stop accepting, abort every live session, close the WebSocket pool
    /// and wait until all of it has wound down. The listening port is free
    /// again when this returns. Dropping the handle does the same, just
    /// without waiting.
    pub async fn stop(self) {
        let _ = self.shutdown.send(());

        if let Err(error) = self.listener_task.await {
            tracing::warn!(%error, "listener task ended unexpectedly");
        }
    }
}

/// Start a new Vereteno instance using the supplied configuration.
///
/// The configuration is validated before the listener is created.
/// A secret is generated when no explicit secret is configured.
///
/// Call this function within a Tokio runtime with I/O and timer
/// support. Keep the returned [`Handle`] alive for the lifetime
/// of the service.
///
/// # Errors
///
/// Returns [`crate::Error::Config`] when configuration validation
/// fails or a required optional feature is unavailable.
///
/// Returns [`crate::Error::Io`] if the listener cannot be bound
/// or its local address cannot be obtained.
///
/// # Panics
///
/// Tokio operations may panic when called outside a suitable runtime.
pub async fn start(cfg: Config) -> crate::Result<Handle> {
    cfg.validate()?;
    let secret_hex = cfg.secret.clone().unwrap_or_else(random_secret);
    let secret = decode_hex(&secret_hex).ok_or(ConfigError::InvalidSecret)?;

    #[cfg(feature = "fake-tls")]
    if let Some(domain) = cfg.fake_tls_domain.as_deref() {
        let len = crate::fake_tls::probe_appdata_len(domain, 443).await;
        crate::fake_tls::set_profiled_appdata_len(len);
        match len {
            Some(n) => tracing::info!("Fake TLS profile: first encrypted record {n} bytes"),
            None => {
                tracing::info!("Fake TLS profile unavailable, ServerHello uses random record sizes")
            }
        }
    }
    #[cfg(not(feature = "fake-tls"))]
    if cfg.fake_tls_domain.is_some() {
        return Err(ConfigError::MissingFeature("fake-tls").into());
    }

    let listener = TcpListener::bind((cfg.host, cfg.port)).await?;
    let local_addr = listener.local_addr()?;

    let net = NetOpts {
        buffer_bytes: cfg.buffer_kb.saturating_mul(1024),
        ws_port: cfg.ws_port,
        ws_tls: cfg.ws_tls,
    };
    let counters = Arc::new(Counters::default());
    let pool = WsPool::with_net(
        cfg.pool_size,
        cfg.dc_redirects.clone(),
        net,
        Arc::clone(&counters),
    );
    pool.spawn_maintenance();
    pool.warmup(cfg.force_test_dc);

    let server = Arc::new(ServerCtx {
        secret,
        pool,
        dc_targets: cfg.dc_redirects.clone(),
        force_test_dc: cfg.force_test_dc,
        fake_tls_domain: cfg.fake_tls_domain.clone(),
        proxy_protocol: cfg.proxy_protocol,
        fallback: Fallback::new(cfg.tcp_fallback.then(|| {
            TcpTargets::from_ips(
                &cfg.dc_fallback_ips,
                &cfg.dc_fallback_test_ips,
                cfg.tcp_fallback_port,
            )
        })),
        net,
        stats: Arc::clone(&counters),
    });
    let links = build_links(&cfg, local_addr, &secret_hex);

    let (tx, mut rx) = oneshot::channel::<()>();
    let stats_counters = Arc::clone(&counters);
    let listener_task = tokio::spawn(async move {
        let mut sessions = JoinSet::new();
        let mut stats_tick = tokio::time::interval(STATS_LOG_INTERVAL);
        // The first tick completes immediately; skip it.
        stats_tick.tick().await;
        loop {
            tokio::select! {
                // Both an explicit signal and a dropped sender request shutdown.
                _ = &mut rx => break,
                _ = stats_tick.tick() => {
                    tracing::info!("stats: {}", stats_counters.snapshot().summary());
                }
                // Reap finished sessions so the set does not grow forever.
                Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
                accepted = listener.accept() => match accepted {
                    Ok((stream, addr)) => {
                        tune_socket(&stream, net.buffer_bytes);
                        let ctx = Arc::clone(&server);
                        sessions.spawn(handle_client(stream, ctx, addr.to_string()));
                    }
                    Err(e) => {
                        tracing::warn!("accept failed: {e}");
                        tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                    }
                },
            }
        }

        drop(listener);
        server.pool.close();
        sessions.shutdown().await;
    });

    Ok(Handle {
        local_addr,
        secret: secret_hex,
        links,
        shutdown: tx,
        listener_task,
        counters,
    })
}

fn random_secret() -> String {
    let bytes: [u8; 16] = thread_rng().gen();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn link_host(addr: SocketAddr) -> String {
    if addr.ip().is_unspecified() {
        let probe = std::net::UdpSocket::bind("0.0.0.0:0")
            .and_then(|s| s.connect("8.8.8.8:80").map(|_| s))
            .and_then(|s| s.local_addr());
        return probe
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|_| "127.0.0.1".into());
    }
    addr.ip().to_string()
}

fn build_links(cfg: &Config, addr: SocketAddr, secret_hex: &str) -> Vec<String> {
    let base = format!("tg://proxy?server={}&port={}", link_host(addr), addr.port());
    // With Fake TLS on, the server redirects anything that is not TLS, so a
    // plain or `dd` link would not connect.
    let secret = match cfg.fake_tls_domain.as_deref() {
        Some(domain) => {
            let domain_hex: String = domain.bytes().map(|b| format!("{b:02x}")).collect();
            format!("ee{secret_hex}{domain_hex}")
        }
        None if cfg.secure => format!("dd{secret_hex}"),
        None => secret_hex.to_string(),
    };
    vec![format!("{base}&secret={secret}")]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;
    use tokio::time::timeout;

    const STEP: Duration = Duration::from_secs(5);

    fn local_config() -> Config {
        Config {
            host: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            pool_size: 0,
            ..Config::default()
        }
    }

    #[tokio::test]
    async fn new_instance_has_zero_statistics() {
        let handle = start(local_config()).await.unwrap();

        let snapshot = handle.stats();

        assert_eq!(snapshot, Stats::default());
        assert!(snapshot.byte_counters_available());

        timeout(STEP, handle.stop())
            .await
            .expect("listener did not stop");
    }

    #[tokio::test]
    async fn start_reports_bound_address() {
        let handle = start(local_config()).await.unwrap();
        let addr = handle.local_addr();

        assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(addr.port(), 0);

        timeout(STEP, handle.stop())
            .await
            .expect("listener did not stop");
    }

    #[tokio::test]
    async fn stop_releases_listener_socket() {
        let handle = start(local_config()).await.unwrap();
        let addr = handle.local_addr();

        timeout(STEP, handle.stop())
            .await
            .expect("listener did not stop");

        let rebound = TcpListener::bind(addr)
            .await
            .expect("listening socket was not released");

        assert_eq!(rebound.local_addr().unwrap(), addr);
    }

    #[tokio::test]
    async fn drop_eventually_releases_listener_socket() {
        let handle = start(local_config()).await.unwrap();
        let addr = handle.local_addr();

        drop(handle);

        let rebound = timeout(STEP, async {
            loop {
                match TcpListener::bind(addr).await {
                    Ok(listener) => break listener,
                    Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(error) => panic!("unexpected bind error: {error}"),
                }
            }
        })
        .await
        .expect("dropping Handle did not release the listener");

        assert_eq!(rebound.local_addr().unwrap(), addr);
    }

    #[tokio::test]
    async fn occupied_port_returns_io_error() {
        let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

        let cfg = Config {
            port: occupied.local_addr().unwrap().port(),
            ..local_config()
        };

        match start(cfg).await {
            Err(Error::Io(error)) => {
                assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
            }
            Err(error) => panic!("unexpected error: {error}"),
            Ok(handle) => {
                handle.stop().await;
                panic!("start unexpectedly succeeded on an occupied port");
            }
        }
    }

    fn links_for(cfg: &Config) -> Vec<String> {
        let addr: SocketAddr = "127.0.0.1:1443".parse().unwrap();
        build_links(cfg, addr, "00112233445566778899aabbccddeeff")
    }

    #[test]
    fn link_without_fake_tls_follows_the_secure_flag() {
        let mut cfg = Config::default();
        assert_eq!(
            links_for(&cfg),
            ["tg://proxy?server=127.0.0.1&port=1443&secret=dd00112233445566778899aabbccddeeff"]
        );
        cfg.secure = false;
        assert_eq!(
            links_for(&cfg),
            ["tg://proxy?server=127.0.0.1&port=1443&secret=00112233445566778899aabbccddeeff"]
        );
    }

    #[test]
    fn fake_tls_offers_only_the_ee_link() {
        let cfg = Config {
            fake_tls_domain: Some("a.io".into()),
            ..Config::default()
        };
        assert_eq!(
            links_for(&cfg),
            ["tg://proxy?server=127.0.0.1&port=1443&secret=ee00112233445566778899aabbccddeeff612e696f"]
        );
    }
}
