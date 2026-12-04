//! Manually advanced clock (SPEC §42 `ManualClock`), and an observed variant
//! for tests of the engine's checkpoint worker.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::Notify;

use maki_crypto::clock::{Clock, SleepFuture};

#[derive(Default)]
struct Inner {
    now: Duration,
    next_id: u64,
    /// Keyed by (deadline, registration id), so due sleepers are woken in
    /// one reproducible order.
    sleepers: BTreeMap<(Duration, u64), Option<Waker>>,
}

/// A `Clock` whose time only moves when `advance`/`set` is called.
/// Sleep futures complete exactly when their deadline is reached. Sleepers
/// that become due in one `advance` are woken by deadline, then in the
/// order they were created, so the run order of the woken tasks is the same
/// on every run. Time and deadlines saturate at `Duration::MAX`.
#[derive(Clone, Default)]
pub struct ManualClock {
    inner: Arc<Mutex<Inner>>,
}

impl ManualClock {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn advance(&self, d: Duration) {
        self.update_time(|now| now.saturating_add(d));
    }

    pub fn set(&self, t: Duration) {
        self.update_time(|now| now.max(t));
    }

    fn update_time(&self, next: impl FnOnce(Duration) -> Duration) {
        let wakers: Vec<Waker> = {
            let mut inner = self.inner.lock();
            let now = next(inner.now);
            if now == inner.now {
                return;
            }
            inner.now = now;
            inner
                .sleepers
                .range_mut(..=(now, u64::MAX))
                .filter_map(|(_, waker)| waker.take())
                .collect()
        };
        for w in wakers {
            w.wake();
        }
    }

    /// Number of currently parked sleepers (diagnostics).
    pub fn sleeper_count(&self) -> usize {
        self.inner.lock().sleepers.len()
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Duration {
        self.inner.lock().now
    }

    fn sleep(&self, duration: Duration) -> SleepFuture {
        let mut inner = self.inner.lock();
        let id = inner.next_id;
        inner.next_id += 1;
        let deadline = inner.now.saturating_add(duration);
        inner.sleepers.insert((deadline, id), None);
        drop(inner);
        Box::pin(ManualSleep {
            inner: self.inner.clone(),
            id,
            deadline,
        })
    }
}

struct ManualSleep {
    inner: Arc<Mutex<Inner>>,
    id: u64,
    deadline: Duration,
}

impl Future for ManualSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut inner = self.inner.lock();
        let key = (self.deadline, self.id);
        if inner.now >= self.deadline {
            inner.sleepers.remove(&key);
            Poll::Ready(())
        } else {
            if let Some(waker) = inner.sleepers.get_mut(&key) {
                *waker = Some(cx.waker().clone());
            }
            Poll::Pending
        }
    }
}

impl Drop for ManualSleep {
    fn drop(&mut self) {
        self.inner.lock().sleepers.remove(&(self.deadline, self.id));
    }
}

/// How long [`ObservedClock`] waits, in real time, for the worker to park:
/// a deadlock bound only, never a timing assumption.
const PARK_TIMEOUT: Duration = Duration::from_secs(15);

/// A [`ManualClock`] for tests of maki-core's checkpoint worker: it counts
/// the sleeps it creates, and a test can end the pending one early
/// ("kick") so the worker runs one pass at the current time.
///
/// The worker creates exactly one sleep on its clock at the top of every
/// loop iteration (`engine/worker.rs`) and no other. So a sleep count above
/// the one a test saw earlier, while that sleep is the only one pending,
/// proves that the worker finished the pass in between and parked again:
/// that is what [`ObservedClock::parked`] and [`ObservedClock::kicked_pass`]
/// wait for. A change to the worker's loop (a second sleep, another wake
/// path) changes this rule here, for every test that relies on it.
#[derive(Default)]
pub struct ObservedClock {
    inner: ManualClock,
    sleeps: AtomicUsize,
    kick: Arc<Notify>,
    kicks_taken: Arc<AtomicUsize>,
    last_kicked: Arc<AtomicUsize>,
}

impl ObservedClock {
    pub fn new() -> Self {
        Self::default()
    }

    /// See [`ManualClock::advance`].
    pub fn advance(&self, d: Duration) {
        self.inner.advance(d);
    }

    /// See [`ManualClock::set`].
    pub fn set(&self, t: Duration) {
        self.inner.set(t);
    }

    /// Sleeps created so far: the worker's loop iterations begun.
    pub fn sleeps(&self) -> usize {
        self.sleeps.load(Ordering::SeqCst)
    }

    /// See [`ManualClock::sleeper_count`].
    pub fn sleeper_count(&self) -> usize {
        self.inner.sleeper_count()
    }

    /// Wait until at least `min_sleeps` sleeps were created and the newest
    /// is the only one pending: the worker finished every pass that began
    /// before it and is parked. Pass `sleeps() + 1` taken before an action
    /// to wait for the pass that action wakes.
    pub async fn parked(&self, min_sleeps: usize) {
        tokio::time::timeout(PARK_TIMEOUT, async {
            while self.sleeps() < min_sleeps || self.sleeper_count() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the checkpoint worker did not finish its pass and park");
    }

    /// End the worker's pending sleep and wait until the pass that follows
    /// has finished and the worker is parked again. That pass starts after
    /// everything the caller did before; a pass the worker started on its
    /// own may run before it, never after it without being waited for.
    /// `kicks` counts this test's kicks; start it at 0.
    pub async fn kicked_pass(&self, kicks: &mut usize) {
        *kicks += 1;
        self.kick.notify_one();
        tokio::time::timeout(PARK_TIMEOUT, async {
            loop {
                let last = self.last_kicked.load(Ordering::SeqCst);
                if self.kicks_taken.load(Ordering::SeqCst) == *kicks
                    && self.sleeps() > last
                    && self.sleeper_count() == 1
                {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the checkpoint worker did not finish the kicked pass and park");
    }
}

impl Clock for ObservedClock {
    fn now(&self) -> Duration {
        self.inner.now()
    }

    fn sleep(&self, duration: Duration) -> SleepFuture {
        // Registered before it is counted, so a count that `parked` sees
        // always has its sleeper in `sleeper_count`.
        let sleep = self.inner.sleep(duration);
        let index = self.sleeps.fetch_add(1, Ordering::SeqCst) + 1;
        let kick = self.kick.clone();
        let taken = self.kicks_taken.clone();
        let last = self.last_kicked.clone();
        Box::pin(async move {
            tokio::select! {
                _ = sleep => {}
                _ = kick.notified() => {
                    last.store(index, Ordering::SeqCst);
                    taken.fetch_add(1, Ordering::SeqCst);
                }
            }
        })
    }
}
