//! Per-unit write locks (SPEC §28): writes and read-modify-writes of the
//! same unit are serialized, in ascending unit order so they cannot deadlock.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

pub(super) struct UnitLocks {
    locks: parking_lot::Mutex<HashMap<u64, Arc<AsyncMutex<()>>>>,
    /// Table size above which the next idle-entry sweep runs.
    sweep_threshold: AtomicUsize,
    /// Sweeps performed (observability for the amortization test).
    sweeps: AtomicU64,
}

impl UnitLocks {
    pub(super) fn new() -> Self {
        Self {
            locks: parking_lot::Mutex::new(HashMap::new()),
            sweep_threshold: AtomicUsize::new(8192),
            sweeps: AtomicU64::new(0),
        }
    }

    /// Lock a unit range in ascending order.
    ///
    /// Idle entries are swept out amortized: a sweep runs only once the
    /// table has doubled since the last one (never below 8192 entries), so
    /// a workload that *holds* many locks (large requests on small units,
    /// many parallel callbacks) does not pay a full-table scan per unit
    /// (K-04).
    ///
    /// The table is locked once for the whole range: every unit's entry is
    /// taken (and held, so no sweep removes it) before the first wait, and a
    /// sweep that falls due part way through the range runs there.
    pub(super) async fn lock_range(&self, first: u64, last: u64) -> Vec<OwnedMutexGuard<()>> {
        let mutexes: Vec<_> = {
            let mut map = self.locks.lock();
            (first..=last)
                .map(|unit| {
                    if map.len() > self.sweep_threshold.load(Ordering::Relaxed) {
                        map.retain(|_, m| Arc::strong_count(m) > 1);
                        self.sweeps.fetch_add(1, Ordering::Relaxed);
                        self.sweep_threshold
                            .store(map.len().saturating_mul(2).max(8192), Ordering::Relaxed);
                    }
                    map.entry(unit)
                        .or_insert_with(|| Arc::new(AsyncMutex::new(())))
                        .clone()
                })
                .collect()
        };
        let mut guards = Vec::with_capacity(mutexes.len());
        for mutex in mutexes {
            guards.push(mutex.lock_owned().await);
        }
        guards
    }
}

#[cfg(test)]
mod unit_lock_tests {
    use super::*;

    /// Holding many locks must not turn every further acquisition into a
    /// full-table sweep: sweeps stay logarithmic in the table size.
    #[tokio::test]
    async fn sweeps_are_amortized_while_many_locks_are_held() {
        let locks = UnitLocks::new();
        let _held = locks.lock_range(0, 8_999).await;
        let before = locks.sweeps.load(Ordering::Relaxed);
        let _more = locks.lock_range(9_000, 13_095).await;
        let sweeps = locks.sweeps.load(Ordering::Relaxed) - before;
        assert!(sweeps <= 2, "{sweeps} sweeps for 4096 acquisitions");
        // Released entries are eventually reclaimed.
        drop(_more);
        drop(_held);
        let _again = locks.lock_range(50_000, 60_000).await;
        assert!(locks.locks.lock().len() <= 10_001 + 8192);
    }
}
