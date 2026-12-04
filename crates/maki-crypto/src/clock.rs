//! Injectable time source so retry/backoff/circuit logic is testable with a
//! manual clock (SPEC §42 `ManualClock`).

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex, MutexGuard};

pub type SleepFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// Monotonic clock + sleep facility.
pub trait Clock: Send + Sync + 'static {
    /// Time since an arbitrary fixed epoch. Monotonic.
    fn now(&self) -> Duration;

    /// Completes after `duration` of *this clock's* time has elapsed.
    fn sleep(&self, duration: Duration) -> SleepFuture;
}

/// Run `operation` until the absolute `deadline` on `clock`; `None` when
/// the deadline came first. One absolute budget covers every await. If
/// polling was delayed, both futures can be ready, and even synchronous work
/// in the operation's final poll can take it past the deadline after the
/// timer was checked: a result that arrives at or after the deadline is
/// discarded. With no time left the operation is not polled at all.
pub(crate) async fn deadline_race<T>(
    clock: &dyn Clock,
    deadline: Option<Duration>,
    operation: impl Future<Output = T>,
) -> Option<T> {
    let Some(deadline) = deadline else {
        return Some(operation.await);
    };
    let remaining = deadline.saturating_sub(clock.now());
    if remaining.is_zero() {
        return None;
    }
    tokio::select! {
        biased;
        _ = clock.sleep(remaining) => None,
        result = operation => (clock.now() < deadline).then_some(result),
    }
}

/// Real clock backed by `std::time::Instant` and `tokio::time::sleep`.
///
/// Tokio's timer rounds every deadline up to its one-millisecond tick, so a
/// sleep shorter than a tick (the batch scheduler's default `max_wait` is
/// 150 us) would last about a millisecond. Such a sleep is served by one
/// process-wide timer thread instead, which waits on a condition variable
/// until the exact deadline; a sleep of a tick or more stays on tokio. Only
/// on Linux, where the daemon runs and that wait is a futex wait on
/// high-resolution timers: elsewhere every sleep stays on tokio.
pub struct SystemClock {
    start: std::time::Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            start: std::time::Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        self.start.elapsed()
    }

    fn sleep(&self, duration: Duration) -> SleepFuture {
        if cfg!(target_os = "linux") && !duration.is_zero() && duration < TOKIO_TIMER_TICK {
            if let Some(timer) = PreciseTimer::shared() {
                return Box::pin(PreciseSleep {
                    timer,
                    deadline: Instant::now() + duration,
                    key: None,
                });
            }
        }
        Box::pin(tokio::time::sleep(duration))
    }
}

/// The resolution of tokio's timer wheel: it rounds every deadline up to a
/// whole tick.
const TOKIO_TIMER_TICK: Duration = Duration::from_millis(1);

/// Where the timer thread is.
enum Parked {
    /// Looking at the entries (it takes the lock before it waits again).
    Running,
    /// Waiting for the earliest deadline it saw.
    Until(Instant),
    /// Waiting with no deadline at all.
    Idle,
}

struct Timers {
    /// Wakers by deadline; the id tells sleeps with one deadline apart.
    entries: BTreeMap<(Instant, u64), Waker>,
    next_id: u64,
    parked: Parked,
}

/// One thread that wakes each sub-millisecond sleep at its deadline. A
/// condition variable's timed wait is a futex wait on Linux, which the
/// kernel ends with high-resolution timers (within the thread's timer
/// slack, 50 us by default), not on a millisecond tick.
struct PreciseTimer {
    timers: Mutex<Timers>,
    changed: Condvar,
}

impl PreciseTimer {
    /// The process's timer, started on first use. `None` if its thread
    /// could not be started: sleeps then fall back to tokio's timer.
    fn shared() -> Option<Arc<PreciseTimer>> {
        static TIMER: OnceLock<Option<Arc<PreciseTimer>>> = OnceLock::new();
        TIMER
            .get_or_init(|| {
                let timer = Arc::new(PreciseTimer {
                    timers: Mutex::new(Timers {
                        entries: BTreeMap::new(),
                        next_id: 0,
                        parked: Parked::Running,
                    }),
                    changed: Condvar::new(),
                });
                let worker = timer.clone();
                std::thread::Builder::new()
                    .name("maki-timer".to_string())
                    .spawn(move || worker.run())
                    .ok()
                    .map(|_| timer)
            })
            .clone()
    }

    fn run(&self) {
        let mut due = Vec::new();
        let mut timers = self.timers.lock();
        loop {
            let now = Instant::now();
            while let Some((&(deadline, _), _)) = timers.entries.first_key_value() {
                if deadline > now {
                    break;
                }
                let (_, waker) = timers.entries.pop_first().expect("an entry");
                due.push(waker);
            }
            if !due.is_empty() {
                MutexGuard::unlocked(&mut timers, || due.drain(..).for_each(Waker::wake));
                continue;
            }
            match timers
                .entries
                .first_key_value()
                .map(|(&(deadline, _), _)| deadline)
            {
                Some(deadline) => {
                    timers.parked = Parked::Until(deadline);
                    let _ = self.changed.wait_until(&mut timers, deadline);
                }
                None => {
                    timers.parked = Parked::Idle;
                    self.changed.wait(&mut timers);
                }
            }
            timers.parked = Parked::Running;
        }
    }

    /// Registers (or re-registers) a sleep's waker and returns its key.
    fn register(
        &self,
        deadline: Instant,
        key: Option<(Instant, u64)>,
        waker: &Waker,
    ) -> (Instant, u64) {
        let mut timers = self.timers.lock();
        if let Some(key) = key {
            if let Some(registered) = timers.entries.get_mut(&key) {
                if !registered.will_wake(waker) {
                    *registered = waker.clone();
                }
                return key;
            }
        }
        // First poll, or the thread woke this sleep a moment before its
        // deadline as this poll read the time: register it again.
        let key = (deadline, timers.next_id);
        timers.next_id += 1;
        timers.entries.insert(key, waker.clone());
        // Wake the thread only if it waits past this deadline.
        let earlier = match timers.parked {
            Parked::Running => false,
            Parked::Until(until) => deadline < until,
            Parked::Idle => true,
        };
        if earlier {
            self.changed.notify_one();
        }
        key
    }

    fn cancel(&self, key: (Instant, u64)) {
        // The thread may still wake at the removed deadline; it then finds
        // nothing due and waits again.
        self.timers.lock().entries.remove(&key);
    }
}

struct PreciseSleep {
    timer: Arc<PreciseTimer>,
    deadline: Instant,
    key: Option<(Instant, u64)>,
}

impl Future for PreciseSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if Instant::now() >= self.deadline {
            if let Some(key) = self.key.take() {
                self.timer.cancel(key);
            }
            return Poll::Ready(());
        }
        let key = self.timer.register(self.deadline, self.key, cx.waker());
        self.key = Some(key);
        Poll::Pending
    }
}

impl Drop for PreciseSleep {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.timer.cancel(key);
        }
    }
}
