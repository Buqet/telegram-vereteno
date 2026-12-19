use crate::config::{decode_hex, Config};
use crate::dc::TcpTargets;
use crate::pool::WsPool;
use crate::server::{handle_client, ServerCtx};
use crate::stats::RuntimeStats;
#[cfg(test)]
use crate::Error;
use crate::{ConfigError, Stats};
use rand::{thread_rng, Rng};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

#[must_use = "keep the handle alive or call stop().await"]
pub struct Handle {
    local_addr: SocketAddr,
    secret: String,
    links: Vec<String>,
    shutdown: oneshot::Sender<()>,
    listener_task: JoinHandle<()>,
    stats: Arc<RuntimeStats>,
}

impl Handle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn secret(&self) -> &str {
        &self.secret
    }

    pub fn links(&self) -> &[String] {
        &self.links
    }

    pub fn stats(&self) -> Stats {
        self.stats.snapshot()
    }

    pub async fn stop(self) {
        let _ = self.shutdown.send(());

        if let Err(error) = self.listener_task.await {
            tracing::warn!(%error, "listener task ended unexpectedly");
        }
    }
}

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

    let pool = WsPool::new(cfg.pool_size, cfg.dc_redirects.clone());
    pool.spawn_maintenance();
    pool.warmup(cfg.force_test_dc);

    let server = Arc::new(ServerCtx {
        secret,
        pool,
        dc_targets: cfg.dc_redirects.clone(),
        force_test_dc: cfg.force_test_dc,
        fake_tls_domain: cfg.fake_tls_domain.clone(),
        proxy_protocol: cfg.proxy_protocol,
        tcp_targets: cfg.tcp_fallback.then(TcpTargets::official),
    });
    let links = build_links(&cfg, local_addr, &secret_hex);

    let (tx, mut rx) = oneshot::channel::<()>();
    let stats = Arc::new(RuntimeStats::default());
    let listener_stats = Arc::clone(&stats);

    let listener_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                // Both an explicit signal and a dropped sender request shutdown.
                _ = &mut rx => break,
                accepted = listener.accept() => match accepted {
                    Ok((stream, addr)) => {
                        let ctx = Arc::clone(&server);
                        let registration = listener_stats.connection();
                        tokio::spawn(async move {
                            let _registration = registration;
                            handle_client(stream, ctx, addr.to_string()).await;
                        });
                    }
                    Err(e) => tracing::warn!("accept failed: {e}"),
                },
            }
        }

        drop(listener);
        server.pool.stop();
    });

    Ok(Handle {
        local_addr,
        secret: secret_hex,
        links,
        shutdown: tx,
        listener_task,
        stats,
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
    let mut links = Vec::new();
    if cfg.secure {
        links.push(format!("{base}&secret=dd{secret_hex}"));
    } else {
        links.push(format!("{base}&secret={secret_hex}"));
    }
    if let Some(domain) = cfg.fake_tls_domain.as_deref() {
        let domain_hex: String = domain.bytes().map(|b| format!("{b:02x}")).collect();
        links.push(format!("{base}&secret=ee{secret_hex}{domain_hex}"));
    }
    links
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
        assert!(!snapshot.byte_counters_available());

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

    #[test]
    fn links_cover_secure_and_fake_tls() {
        let cfg = Config {
            fake_tls_domain: Some("a.io".into()),
            ..Config::default()
        };
        let addr: SocketAddr = "127.0.0.1:1443".parse().unwrap();
        let links = build_links(&cfg, addr, "00112233445566778899aabbccddeeff");
        assert_eq!(
            links[0],
            "tg://proxy?server=127.0.0.1&port=1443&secret=dd00112233445566778899aabbccddeeff"
        );
        assert_eq!(
            links[1],
            "tg://proxy?server=127.0.0.1&port=1443&secret=ee00112233445566778899aabbccddeeff612e696f"
        );
    }
}
