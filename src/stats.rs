use std::sync::{Arc, Mutex, MutexGuard};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub connections_total: u64,

    pub connections_active: u64,

    pub bytes_up: u64,

    pub bytes_down: u64,
}

impl Stats {
    pub const fn byte_counters_available(&self) -> bool {
        false
    }
}

#[derive(Debug, Default)]
pub(crate) struct RuntimeStats {
    counters: Mutex<Stats>,
}

impl RuntimeStats {
    fn lock(&self) -> MutexGuard<'_, Stats> {
        self.counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn snapshot(&self) -> Stats {
        *self.lock()
    }

    pub(crate) fn connection(self: &Arc<Self>) -> ConnectionGuard {
        {
            let mut counters = self.lock();

            counters.connections_total = counters.connections_total.saturating_add(1);

            counters.connections_active = counters.connections_active.saturating_add(1);
        }

        ConnectionGuard {
            stats: Arc::clone(self),
        }
    }
}

#[must_use = "keep the guard alive for the lifetime of the connection"]
pub(crate) struct ConnectionGuard {
    stats: Arc<RuntimeStats>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let mut counters = self.stats.lock();

        counters.connections_active = counters.connections_active.saturating_sub(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_snapshot_is_zero() {
        let stats = RuntimeStats::default();

        assert_eq!(stats.snapshot(), Stats::default());
    }

    #[test]
    fn connection_updates_both_counters() {
        let stats = Arc::new(RuntimeStats::default());
        let guard = stats.connection();

        let snapshot = stats.snapshot();

        assert_eq!(snapshot.connections_total, 1);
        assert_eq!(snapshot.connections_active, 1);

        drop(guard);
    }

    #[test]
    fn dropping_guard_decrements_only_active() {
        let stats = Arc::new(RuntimeStats::default());

        let guard = stats.connection();
        drop(guard);

        let snapshot = stats.snapshot();

        assert_eq!(snapshot.connections_total, 1);
        assert_eq!(snapshot.connections_active, 0);
    }

    #[test]
    fn multiple_connections_are_counted() {
        let stats = Arc::new(RuntimeStats::default());

        let first = stats.connection();
        let second = stats.connection();
        let third = stats.connection();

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
        let first = Arc::new(RuntimeStats::default());
        let second = Arc::new(RuntimeStats::default());

        let _guard = first.connection();

        assert_eq!(first.snapshot().connections_total, 1);
        assert_eq!(second.snapshot(), Stats::default());
    }

    #[test]
    fn snapshots_do_not_change_retroactively() {
        let stats = Arc::new(RuntimeStats::default());

        let before = stats.snapshot();
        let guard = stats.connection();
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

        assert!(!snapshot.byte_counters_available());
        assert_eq!(snapshot.bytes_up, 0);
        assert_eq!(snapshot.bytes_down, 0);
    }

    #[test]
    fn concurrent_updates_preserve_totals() {
        let stats = Arc::new(RuntimeStats::default());

        let threads: Vec<_> = (0..8)
            .map(|_| {
                let stats = Arc::clone(&stats);

                std::thread::spawn(move || {
                    for _ in 0..100 {
                        let _guard = stats.connection();

                        let snapshot = stats.snapshot();

                        assert!(snapshot.connections_active <= snapshot.connections_total);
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
        let stats = Arc::new(RuntimeStats::default());

        let guard = stats.connection();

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
}
