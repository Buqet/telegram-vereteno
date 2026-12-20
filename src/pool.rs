use crate::dc::{ws_domains, WS_PATH, WS_PATH_TEST};
use crate::net::NetOpts;
use crate::stats::{inc, Counters};
use crate::ws::{self, AsyncStream, ConnectOptions, WebSocket, WsError};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

pub type Conn = WebSocket<Box<dyn AsyncStream>>;

const MAX_AGE: Duration = Duration::from_secs(120);
const CHECK_INTERVAL: Duration = Duration::from_secs(5);
const BACKOFF_INITIAL: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(3600);
const FRONT_SNI: &str = "sprinthost.ru";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const FRONT_TIMEOUT: Duration = Duration::from_secs(7);
const REDIRECT_COOLDOWN: Duration = Duration::from_secs(3600);
const FAILURE_COOLDOWN: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PoolKey {
    pub dc: i32,
    pub is_media: bool,
    pub is_test: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsFailure {
    Redirect,
    Other,
}

#[derive(Debug, Default)]
pub struct FailureTally {
    total: usize,
    redirects: usize,
}

impl FailureTally {
    pub fn record(&mut self, err: &WsError) {
        self.total += 1;
        if err.is_redirect() {
            self.redirects += 1;
        }
    }

    pub fn verdict(&self) -> WsFailure {
        if self.total > 0 && self.redirects == self.total {
            WsFailure::Redirect
        } else {
            WsFailure::Other
        }
    }
}

#[derive(Default)]
struct Bucket {
    idle: VecDeque<(Conn, Instant)>,
    refilling: bool,
    failures: u32,
    refill_after: Option<Instant>,
}

struct Inner {
    pool_size: usize,
    dc_targets: BTreeMap<i32, Ipv4Addr>,
    net: NetOpts,
    stats: Arc<Counters>,
    buckets: Mutex<HashMap<PoolKey, Bucket>>,
    blocked: Mutex<HashMap<PoolKey, Instant>>,
    fronting_first: AtomicBool,
    maintenance_shutdown: watch::Sender<bool>,
    /// Set by `close`: no more refills, `get` yields nothing.
    closed: AtomicBool,
}

#[derive(Clone)]
pub struct WsPool {
    inner: Arc<Inner>,
}

fn is_stale(conn: &mut Conn, created: Instant, now: Instant) -> bool {
    now.duration_since(created) >= MAX_AGE || !conn.probe()
}

impl WsPool {
    #[cfg(test)]
    pub fn new(pool_size: usize, dc_targets: BTreeMap<i32, Ipv4Addr>) -> Self {
        Self::with_net(pool_size, dc_targets, NetOpts::default(), Arc::default())
    }

    pub fn with_net(
        pool_size: usize,
        dc_targets: BTreeMap<i32, Ipv4Addr>,
        net: NetOpts,
        stats: Arc<Counters>,
    ) -> Self {
        let (maintenance_shutdown, _) = watch::channel(false);
        Self {
            inner: Arc::new(Inner {
                pool_size,
                dc_targets,
                net,
                stats,
                buckets: Mutex::new(HashMap::new()),
                blocked: Mutex::new(HashMap::new()),
                fronting_first: AtomicBool::new(false),
                maintenance_shutdown,
                closed: AtomicBool::new(false),
            }),
        }
    }

    pub fn get(&self, key: PoolKey) -> Option<Conn> {
        if self.is_closed()
            || self.inner.pool_size == 0
            || !self.inner.dc_targets.contains_key(&key.dc)
        {
            return None;
        }
        let now = Instant::now();
        let conn = {
            let mut map = self.inner.buckets.lock().unwrap();
            let bucket = map.entry(key).or_default();
            let mut found = None;
            while let Some((mut conn, created)) = bucket.idle.pop_front() {
                if !is_stale(&mut conn, created, now) {
                    found = Some(conn);
                    break;
                }
            }
            found
        };
        inc(if conn.is_some() {
            &self.inner.stats.pool_hits
        } else {
            &self.inner.stats.pool_misses
        });
        self.schedule_refill(key);
        conn
    }

    pub fn spawn_maintenance(&self) {
        let this = self.clone();
        let mut shutdown = self.inner.maintenance_shutdown.subscribe();
        tokio::spawn(async move {
            if *shutdown.borrow() {
                return;
            }

            let mut interval = tokio::time::interval_at(
                tokio::time::Instant::now() + CHECK_INTERVAL,
                CHECK_INTERVAL,
            );
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    _ = interval.tick() => this.rotate(),
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });
    }

    pub fn stop(&self) {
        self.inner.maintenance_shutdown.send_replace(true);
    }

    pub fn warmup(&self, force_test_dc: bool) {
        let dcs: Vec<i32> = self.inner.dc_targets.keys().copied().collect();
        for dc in dcs {
            for is_media in [false, true] {
                self.schedule_refill(PoolKey {
                    dc,
                    is_media,
                    is_test: force_test_dc,
                });
            }
        }
    }

    pub fn ws_blocked(&self, key: PoolKey) -> bool {
        self.blocked_at(key, Instant::now())
    }

    fn blocked_at(&self, key: PoolKey, now: Instant) -> bool {
        let mut map = self.inner.blocked.lock().unwrap();
        match map.get(&key) {
            Some(until) if now < *until => true,
            Some(_) => {
                map.remove(&key);
                false
            }
            None => false,
        }
    }

    pub fn mark_ws_failed(&self, key: PoolKey, why: WsFailure) {
        self.mark_failed_at(key, why, Instant::now());
    }

    fn mark_failed_at(&self, key: PoolKey, why: WsFailure, now: Instant) {
        let cooldown = match why {
            WsFailure::Redirect => REDIRECT_COOLDOWN,
            WsFailure::Other => FAILURE_COOLDOWN,
        };
        let until = now + cooldown;
        let mut map = self.inner.blocked.lock().unwrap();
        let slot = map.entry(key).or_insert(until);
        if until > *slot {
            *slot = until;
        }
    }

    pub fn mark_ws_ok(&self, key: PoolKey) {
        self.inner.blocked.lock().unwrap().remove(&key);
    }

    #[cfg(test)]
    pub(crate) fn push_idle(&self, key: PoolKey, conn: Conn) {
        let mut map = self.inner.buckets.lock().unwrap();
        map.entry(key)
            .or_default()
            .idle
            .push_back((conn, Instant::now()));
    }

    /// Drop all idle connections; refills may start again afterwards.
    pub fn clear(&self) {
        self.inner.buckets.lock().unwrap().clear();
    }

    /// Shut the pool down for good: stop maintenance, drop idle connections,
    /// and discard whatever in-flight refills still produce.
    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Relaxed);
        self.stop();
        self.clear();
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Relaxed)
    }

    fn rotate(&self) {
        let now = Instant::now();
        let keys: Vec<PoolKey> = self.inner.buckets.lock().unwrap().keys().copied().collect();
        for key in keys {
            let needs_refill = {
                let mut map = self.inner.buckets.lock().unwrap();
                match map.get_mut(&key) {
                    Some(bucket) => {
                        bucket
                            .idle
                            .retain_mut(|(c, created)| !is_stale(c, *created, now));
                        bucket.idle.len() < self.inner.pool_size
                    }
                    None => false,
                }
            };
            if needs_refill {
                self.schedule_refill(key);
            }
        }
    }

    fn schedule_refill(&self, key: PoolKey) {
        if self.is_closed() {
            return;
        }
        let ip = match self.inner.dc_targets.get(&key.dc) {
            Some(ip) => *ip,
            None => return,
        };
        if self.ws_blocked(key) {
            return;
        }
        {
            let mut map = self.inner.buckets.lock().unwrap();
            let bucket = map.entry(key).or_default();
            if bucket.refilling {
                return;
            }
            if let Some(after) = bucket.refill_after {
                if Instant::now() < after {
                    return;
                }
            }
            bucket.refilling = true;
        }
        let this = self.clone();
        tokio::spawn(async move {
            this.refill(key, ip).await;
        });
    }

    async fn refill(&self, key: PoolKey, ip: Ipv4Addr) {
        let needed = {
            let map = self.inner.buckets.lock().unwrap();
            let have = map.get(&key).map_or(0, |b| b.idle.len());
            self.inner.pool_size.saturating_sub(have)
        };

        let mut connected: Vec<Conn> = Vec::new();
        let (mut redirects, mut others) = (0usize, 0usize);
        if needed > 0 {
            let mut set = tokio::task::JoinSet::new();
            for _ in 0..needed {
                let this = self.clone();
                set.spawn(async move { this.connect_one(key, ip).await });
            }
            while let Some(res) = set.join_next().await {
                match res {
                    Ok(Ok(conn)) => connected.push(conn),
                    Ok(Err(WsFailure::Redirect)) => redirects += 1,
                    _ => others += 1,
                }
            }
        }
        if !connected.is_empty() {
            self.mark_ws_ok(key);
        } else if redirects > 0 && others == 0 {
            self.mark_ws_failed(key, WsFailure::Redirect);
        }

        let now = Instant::now();
        let mut map = self.inner.buckets.lock().unwrap();
        let bucket = map.entry(key).or_default();
        bucket.refilling = false;
        if self.is_closed() {
            return;
        }
        if !connected.is_empty() {
            bucket.failures = 0;
            bucket.refill_after = None;
            for conn in connected {
                bucket.idle.push_back((conn, now));
            }
        } else if needed > 0 {
            bucket.failures += 1;
            let exp = (bucket.failures - 1).min(12);
            let delay = (BACKOFF_INITIAL * 2u32.pow(exp)).min(BACKOFF_MAX);
            bucket.refill_after = Some(now + delay);
            tracing::info!(
                "WS pool refill failed for DC{}{}{}, retry in {:?}",
                key.dc,
                if key.is_test { "t" } else { "" },
                if key.is_media { "m" } else { "" },
                delay
            );
        }
    }

    async fn connect_one(&self, key: PoolKey, ip: Ipv4Addr) -> Result<Conn, WsFailure> {
        let path = if key.is_test { WS_PATH_TEST } else { WS_PATH };
        let ip_str = ip.to_string();
        let front_first = self.inner.fronting_first.load(Ordering::Relaxed);
        let mut tally = FailureTally::default();
        for domain in ws_domains(key.dc, key.is_media) {
            let modes = if front_first {
                [true, false]
            } else {
                [false, true]
            };
            for fronted in modes {
                let opts = ConnectOptions {
                    connect_host: &ip_str,
                    domain: &domain,
                    sni: fronted.then_some(FRONT_SNI),
                    path,
                    secure: self.inner.net.ws_tls,
                    port: self.inner.net.ws_port,
                    buffer_bytes: self.inner.net.buffer_bytes,
                    timeout: if fronted {
                        FRONT_TIMEOUT
                    } else {
                        CONNECT_TIMEOUT
                    },
                };
                match ws::connect(&opts).await {
                    Ok(conn) => {
                        if fronted {
                            inc(&self.inner.stats.connections_fronting);
                        }
                        self.inner.fronting_first.store(fronted, Ordering::Relaxed);
                        return Ok(conn);
                    }
                    Err(e) => {
                        inc(&self.inner.stats.ws_errors);
                        tracing::debug!(
                            "WS pool connect {domain}{path} via {ip_str} (fronting={fronted}): {e}"
                        );
                        tally.record(&e);
                    }
                }
            }
        }
        Err(tally.verdict())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ws::testutil::ws_pair;

    fn key() -> PoolKey {
        PoolKey {
            dc: 2,
            is_media: false,
            is_test: false,
        }
    }

    fn handshake_err(status: u16) -> WsError {
        WsError::Handshake {
            status,
            line: String::new(),
            location: None,
        }
    }

    #[test]
    fn tally_is_redirect_only_when_every_attempt_redirected() {
        let mut t = FailureTally::default();
        assert_eq!(t.verdict(), WsFailure::Other);
        t.record(&handshake_err(302));
        t.record(&handshake_err(301));
        assert_eq!(t.verdict(), WsFailure::Redirect);
        t.record(&WsError::Timeout);
        assert_eq!(t.verdict(), WsFailure::Other);
        let mut forbidden = FailureTally::default();
        forbidden.record(&handshake_err(403));
        assert_eq!(forbidden.verdict(), WsFailure::Other);
    }

    #[tokio::test]
    async fn cooldown_blocks_then_expires() {
        let pool = WsPool::new(0, BTreeMap::new());
        let now = Instant::now();
        assert!(!pool.blocked_at(key(), now));
        pool.mark_failed_at(key(), WsFailure::Other, now);
        assert!(pool.blocked_at(key(), now + Duration::from_secs(29)));
        assert!(!pool.blocked_at(key(), now + Duration::from_secs(31)));
    }

    #[tokio::test]
    async fn redirect_cooldown_outlasts_plain_failure_and_is_not_shortened() {
        let pool = WsPool::new(0, BTreeMap::new());
        let now = Instant::now();
        pool.mark_failed_at(key(), WsFailure::Redirect, now);
        pool.mark_failed_at(key(), WsFailure::Other, now);
        assert!(pool.blocked_at(key(), now + Duration::from_secs(3599)));
        assert!(!pool.blocked_at(key(), now + Duration::from_secs(3601)));
    }

    #[tokio::test]
    async fn success_lifts_cooldown_and_keys_are_independent() {
        let pool = WsPool::new(0, BTreeMap::new());
        let media = PoolKey {
            is_media: true,
            ..key()
        };
        pool.mark_ws_failed(key(), WsFailure::Redirect);
        assert!(pool.ws_blocked(key()));
        assert!(!pool.ws_blocked(media));
        pool.mark_ws_ok(key());
        assert!(!pool.ws_blocked(key()));
    }

    fn pool_with_dc2() -> WsPool {
        WsPool::new(4, BTreeMap::from([(2, Ipv4Addr::new(192, 0, 2, 1))]))
    }

    #[tokio::test]
    async fn get_skips_connections_the_peer_closed() {
        let pool = pool_with_dc2();
        // On cooldown, so taking from the bucket spawns no refill (no network).
        pool.mark_ws_failed(key(), WsFailure::Other);
        let (dead, dead_server) = ws_pair().await;
        let (live, _live_server) = ws_pair().await;
        pool.push_idle(key(), dead);
        pool.push_idle(key(), live);
        drop(dead_server);

        let conn = pool.get(key()).expect("the live connection");
        assert!(!conn.is_closed());
        assert!(pool.get(key()).is_none(), "the dead one was discarded");
    }

    #[tokio::test]
    async fn rotate_drops_connections_closed_while_idle() {
        let pool = pool_with_dc2();
        pool.mark_ws_failed(key(), WsFailure::Other);
        let (dead, dead_server) = ws_pair().await;
        let (live, _live_server) = ws_pair().await;
        pool.push_idle(key(), dead);
        pool.push_idle(key(), live);
        drop(dead_server);

        pool.rotate();
        let idle = pool.inner.buckets.lock().unwrap()[&key()].idle.len();
        assert_eq!(idle, 1);
    }

    #[tokio::test]
    async fn closed_pool_hands_out_nothing_and_stays_empty() {
        let pool = pool_with_dc2();
        let (conn, _server) = ws_pair().await;
        pool.push_idle(key(), conn);
        pool.close();
        assert!(pool.is_closed());
        assert!(pool.get(key()).is_none());
        pool.warmup(false);
        assert!(pool.inner.buckets.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn get_returns_none_when_pool_disabled() {
        let pool = WsPool::new(0, BTreeMap::from([(2, Ipv4Addr::new(149, 154, 167, 51))]));
        let key = PoolKey {
            dc: 2,
            is_media: false,
            is_test: false,
        };
        assert!(pool.get(key).is_none());
    }

    #[tokio::test]
    async fn get_returns_none_for_unknown_dc() {
        let pool = WsPool::new(4, BTreeMap::new());
        let key = PoolKey {
            dc: 9,
            is_media: false,
            is_test: false,
        };
        assert!(pool.get(key).is_none());
    }
}
