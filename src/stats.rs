//! Runtime counters (port of proxy/stats.py). The live counters are lock-free
//! atomics shared by the server, the pools and the bridges; `Stats` is a
//! plain snapshot for callers.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Runtime statistics collected from independently sampled counters.
///
/// This is an owned value, not a live view. Concurrent updates can
/// occur between individual counter reads, so relationships between
/// fields are not guaranteed to represent a single instant.
///
/// Cumulative atomic counters wrap modulo 2^64 on overflow.
/// Formatted byte values are approximate; the underlying snapshot
/// retains integer byte counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    /// Total number of client sessions started.
    pub connections_total: u64,
    /// Number of client sessions currently counted as active.
    pub connections_active: u64,
    /// Sessions bridged over a WebSocket straight to Telegram.
    pub connections_ws: u64,
    /// Sessions served through the plain TCP fallback.
    pub connections_tcp_fallback: u64,
    /// Sessions served through a Cloudflare proxy or worker.
    pub connections_cfproxy: u64,
    /// Pool connections opened through domain fronting.
    pub connections_fronting: u64,
    /// Clients that failed the MTProto handshake.
    pub connections_bad: u64,
    /// Clients relayed to the Fake-TLS masking site.
    pub connections_masked: u64,
    /// Number of recorded WebSocket errors.
    pub ws_errors: u64,
    /// Number of recorded bytes in the upstream direction.
    pub bytes_up: u64,
    /// Number of recorded bytes in the downstream direction.
    pub bytes_down: u64,
    /// Number of recorded connection pool hits.
    pub pool_hits: u64,
    /// Number of recorded connection pool misses.
    pub pool_misses: u64,
    /// Number of recorded Cloudflare pool hits.
    pub cf_pool_hits: u64,
    /// Number of recorded Cloudflare pool misses.
    pub cf_pool_misses: u64,
}

impl Stats {
    /// Byte counters are live: `bytes_up` / `bytes_down` follow the traffic
    /// bridged over WebSocket and TCP fallback.
    pub const fn byte_counters_available(&self) -> bool {
        true
    }
}

/// Internal atomic counters shared by runtime components.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    /// Live counter corresponding to [`Stats::connections_total`].
    pub connections_total: AtomicU64,
    /// Live counter corresponding to [`Stats::connections_active`].
    pub connections_active: AtomicU64,
    /// Live counter corresponding to [`Stats::connections_ws`].
    pub connections_ws: AtomicU64,
    /// Live counter corresponding to [`Stats::connections_tcp_fallback`].
    pub connections_tcp_fallback: AtomicU64,
    /// Live counter corresponding to [`Stats::connections_cfproxy`].
    pub connections_cfproxy: AtomicU64,
    /// Live counter corresponding to [`Stats::connections_fronting`].
    pub connections_fronting: AtomicU64,
    /// Live counter corresponding to [`Stats::connections_bad`].
    pub connections_bad: AtomicU64,
    /// Live counter corresponding to [`Stats::connections_masked`].
    pub connections_masked: AtomicU64,
    /// Live counter corresponding to [`Stats::ws_errors`].
    pub ws_errors: AtomicU64,
    /// Live counter corresponding to [`Stats::bytes_up`].
    pub bytes_up: AtomicU64,
    /// Live counter corresponding to [`Stats::bytes_down`].
    pub bytes_down: AtomicU64,
    /// Live counter corresponding to [`Stats::pool_hits`].
    pub pool_hits: AtomicU64,
    /// Live counter corresponding to [`Stats::pool_misses`].
    pub pool_misses: AtomicU64,
    /// Live counter corresponding to [`Stats::cf_pool_hits`].
    pub cf_pool_hits: AtomicU64,
    /// Live counter corresponding to [`Stats::cf_pool_misses`].
    pub cf_pool_misses: AtomicU64,
}

/// Add one to a counter.
pub(crate) fn inc(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// Add `n` to a counter.
pub(crate) fn add(counter: &AtomicU64, n: usize) {
    counter.fetch_add(n as u64, Ordering::Relaxed);
}

/// Keeps `connections_active` accurate: decrements when dropped.
#[must_use = "keep the guard alive for the lifetime of the connection"]
pub(crate) struct ActiveGuard(Arc<Counters>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.connections_active.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Counters {
    /// Count a new client session; hold the guard until it ends.
    pub fn session_started(self: &Arc<Self>) -> ActiveGuard {
        inc(&self.connections_total);
        inc(&self.connections_active);
        ActiveGuard(Arc::clone(self))
    }

    /// Collect the current counter values into an owned [`Stats`] snapshot.
    ///
    /// Each atomic counter is read independently using relaxed ordering.
    /// The resulting snapshot is not a transaction across all counters.
    pub fn snapshot(&self) -> Stats {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        Stats {
            connections_total: get(&self.connections_total),
            connections_active: get(&self.connections_active),
            connections_ws: get(&self.connections_ws),
            connections_tcp_fallback: get(&self.connections_tcp_fallback),
            connections_cfproxy: get(&self.connections_cfproxy),
            connections_fronting: get(&self.connections_fronting),
            connections_bad: get(&self.connections_bad),
            connections_masked: get(&self.connections_masked),
            ws_errors: get(&self.ws_errors),
            bytes_up: get(&self.bytes_up),
            bytes_down: get(&self.bytes_down),
            pool_hits: get(&self.pool_hits),
            pool_misses: get(&self.pool_misses),
            cf_pool_hits: get(&self.cf_pool_hits),
            cf_pool_misses: get(&self.cf_pool_misses),
        }
    }
}

/// `1536` -> `"1.5KB"`, as in the Python log lines.
fn human_bytes(n: u64) -> String {
    let mut value = n as f64;
    for unit in ["B", "KB", "MB", "GB"] {
        if value.abs() < 1024.0 {
            return format!("{value:.1}{unit}");
        }
        value /= 1024.0;
    }
    format!("{value:.1}TB")
}

fn ratio(hits: u64, misses: u64) -> String {
    let total = u128::from(hits) + u128::from(misses);
    if total == 0 {
        "n/a".into()
    } else {
        format!("{hits}/{total}")
    }
}

impl Stats {
    /// One-line summary for periodic logging.
    pub fn summary(&self) -> String {
        format!(
            "total={} active={} ws={} tcp_fb={} cf={} front={} bad={} masked={} err={} \
             pool={} cf_pool={} up={} down={}",
            self.connections_total,
            self.connections_active,
            self.connections_ws,
            self.connections_tcp_fallback,
            self.connections_cfproxy,
            self.connections_fronting,
            self.connections_bad,
            self.connections_masked,
            self.ws_errors,
            ratio(self.pool_hits, self.pool_misses),
            ratio(self.cf_pool_hits, self.cf_pool_misses),
            human_bytes(self.bytes_up),
            human_bytes(self.bytes_down),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_snapshot_is_zero() {
        let stats = Counters::default();

        assert_eq!(stats.snapshot(), Stats::default());
    }

    #[test]
    fn connection_updates_both_counters() {
        let stats = Arc::new(Counters::default());
        let guard = stats.session_started();

        let snapshot = stats.snapshot();

        assert_eq!(snapshot.connections_total, 1);
        assert_eq!(snapshot.connections_active, 1);

        drop(guard);
    }

    #[test]
    fn dropping_guard_decrements_only_active() {
        let stats = Arc::new(Counters::default());

        let guard = stats.session_started();
        drop(guard);

        let snapshot = stats.snapshot();

        assert_eq!(snapshot.connections_total, 1);
        assert_eq!(snapshot.connections_active, 0);
    }

    #[test]
    fn multiple_connections_are_counted() {
        let stats = Arc::new(Counters::default());

        let first = stats.session_started();
        let second = stats.session_started();
        let third = stats.session_started();

        let snapshot = stats.snapshot();

        assert_eq!(snapshot.connections_total, 3);
        assert_eq!(snapshot.connections_active, 3);

        drop(second);

        assert_eq!(stats.snapshot().connections_active, 2);

        drop(first);
        drop(third);

        let snapshot = stats.snapshot();

        assert_eq!(snapshot.connections_total, 3);
        assert_eq!(snapshot.connections_active, 0);
    }

    #[test]
    fn instances_are_independent() {
        let first = Arc::new(Counters::default());
        let second = Arc::new(Counters::default());

        let _guard = first.session_started();

        assert_eq!(first.snapshot().connections_total, 1);
        assert_eq!(second.snapshot(), Stats::default());
    }

    #[test]
    fn snapshots_do_not_change_retroactively() {
        let stats = Arc::new(Counters::default());

        let before = stats.snapshot();
        let guard = stats.session_started();
        let during = stats.snapshot();

        drop(guard);

        let after = stats.snapshot();

        assert_eq!(before.connections_active, 0);
        assert_eq!(during.connections_active, 1);
        assert_eq!(after.connections_active, 0);
    }

    #[test]
    fn byte_counter_availability_is_explicit() {
        let snapshot = Stats::default();

        assert!(snapshot.byte_counters_available());
        assert_eq!(snapshot.bytes_up, 0);
        assert_eq!(snapshot.bytes_down, 0);
    }

    #[test]
    fn concurrent_updates_preserve_totals() {
        let stats = Arc::new(Counters::default());

        let threads: Vec<_> = (0..8)
            .map(|_| {
                let stats = Arc::clone(&stats);

                std::thread::spawn(move || {
                    for _ in 0..100 {
                        let _guard = stats.session_started();

                        let snapshot = stats.snapshot();

                        assert!(snapshot.connections_active <= 8);
                    }
                })
            })
            .collect();

        for thread in threads {
            thread.join().unwrap();
        }

        let snapshot = stats.snapshot();

        assert_eq!(snapshot.connections_total, 800);
        assert_eq!(snapshot.connections_active, 0);
    }

    #[tokio::test]
    async fn cancelled_task_releases_registration() {
        let stats = Arc::new(Counters::default());

        let guard = stats.session_started();

        let task = tokio::spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });

        task.abort();

        let error = task.await.unwrap_err();

        assert!(error.is_cancelled());

        let snapshot = stats.snapshot();

        assert_eq!(snapshot.connections_total, 1);
        assert_eq!(snapshot.connections_active, 0);
    }

    #[test]
    fn human_bytes_scales() {
        assert_eq!(human_bytes(512), "512.0B");
        assert_eq!(human_bytes(1536), "1.5KB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0MB");
    }

    #[test]
    fn summary_reports_ratios() {
        let c = Counters::default();
        inc(&c.pool_hits);
        inc(&c.pool_hits);
        inc(&c.pool_misses);
        add(&c.bytes_up, 2048);
        let line = c.snapshot().summary();
        assert!(line.contains("pool=2/3"), "{line}");
        assert!(line.contains("cf_pool=n/a"), "{line}");
        assert!(line.contains("up=2.0KB"), "{line}");
    }

    #[test]
    fn byte_counters_reach_the_snapshot() {
        let c = Counters::default();
        add(&c.bytes_up, 10);
        add(&c.bytes_down, 20);
        let s = c.snapshot();
        assert_eq!((s.bytes_up, s.bytes_down), (10, 20));
    }

    #[test]
    fn ratio_zero_total() {
        assert_eq!(ratio(0, 0), "n/a");
    }

    #[test]
    fn ratio_only_hits() {
        assert_eq!(ratio(10, 0), "10/10");
    }

    #[test]
    fn ratio_only_misses() {
        assert_eq!(ratio(0, 10), "0/10");
    }

    #[test]
    fn ratio_maximum_hits() {
        assert_eq!(
            ratio(u64::MAX, 1),
            "18446744073709551615/18446744073709551616"
        );
    }

    #[test]
    fn ratio_maximum_both() {
        assert_eq!(
            ratio(u64::MAX, u64::MAX),
            "18446744073709551615/36893488147419103230"
        );
    }

    #[test]
    fn summary_maximum_counters() {
        let stats = Stats {
            pool_hits: u64::MAX,
            pool_misses: u64::MAX,
            cf_pool_hits: u64::MAX,
            cf_pool_misses: 1,
            bytes_up: u64::MAX,
            bytes_down: u64::MAX,
            ..Stats::default()
        };

        let summary = stats.summary();

        assert!(summary.contains("pool=18446744073709551615/36893488147419103230"));

        assert!(summary.contains("cf_pool=18446744073709551615/18446744073709551616"));

        assert!(!summary.contains("NaN"));
        assert!(!summary.contains("inf"));
    }

    #[test]
    fn human_bytes_boundaries() {
        assert_eq!(human_bytes(0), "0.0B");
        assert_eq!(human_bytes(1), "1.0B");
        assert_eq!(human_bytes(1023), "1023.0B");
        assert_eq!(human_bytes(1024), "1.0KB");
        assert_eq!(human_bytes(1_u64 << 20), "1.0MB");
        assert_eq!(human_bytes(1_u64 << 30), "1.0GB");
        assert_eq!(human_bytes(1_u64 << 40), "1.0TB");
    }

    #[test]
    fn human_bytes_maximum() {
        let formatted = human_bytes(u64::MAX);

        assert!(formatted.ends_with("TB"));
        assert!(!formatted.contains("NaN"));
        assert!(!formatted.contains("inf"));
        assert!(!formatted.starts_with('-'));
    }

    #[test]
    fn cumulative_counters_wrap_on_overflow() {
        let counters = Counters::default();

        counters.bytes_up.store(u64::MAX, Ordering::Relaxed);
        counters.pool_hits.store(u64::MAX, Ordering::Relaxed);

        add(&counters.bytes_up, 2);
        inc(&counters.pool_hits);

        let snapshot = counters.snapshot();

        assert_eq!(snapshot.bytes_up, 1);
        assert_eq!(snapshot.pool_hits, 0);
    }
}
