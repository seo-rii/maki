//! Driving loopback I/O in a test that runs under paused time.
//!
//! A paused tokio runtime that has nothing to do advances its clock to the
//! next timer at once. A test whose call waits on a real socket (a connect,
//! a request on its way to a loopback server) therefore must not simply
//! `.await` it: when the runtime parks before the socket is ready, a timeout
//! fires that the test meant to stay far away. These helpers yield while waiting for the future
//! to be woken, keeping the runtime busy and its clock fixed. A wall-clock
//! bound turns a missing event into a test failure.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

/// How long [`without_advancing`] waits, in wall-clock time, for the future
/// to finish before it fails the test.
pub const WALL_LIMIT: Duration = Duration::from_secs(10);

/// Drive `future` to its end with loopback I/O running while paused time
/// stays where the test put it. Panics if it has not finished after
/// [`WALL_LIMIT`] of wall-clock time.
pub async fn without_advancing<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    match run_for(&mut future, WALL_LIMIT).await {
        Some(output) => output,
        None => panic!("the call made no progress within {WALL_LIMIT:?} of wall-clock time"),
    }
}

struct PollRequested(AtomicBool);

impl Wake for PollRequested {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

/// Poll `future` with loopback I/O running for up to `wall` of wall-clock
/// time, while paused time stays where the test put it. `None` if it has not
/// finished by then; the future can be polled again afterwards.
pub async fn run_for<F: Future + Unpin>(future: &mut F, wall: Duration) -> Option<F::Output> {
    let started = Instant::now();
    let requested = Arc::new(PollRequested(AtomicBool::new(true)));
    let waker = Waker::from(requested.clone());
    loop {
        if requested.0.swap(false, Ordering::AcqRel) {
            if let Poll::Ready(output) =
                Pin::new(&mut *future).poll(&mut Context::from_waker(&waker))
            {
                return Some(output);
            }
        }
        if started.elapsed() >= wall {
            return None;
        }
        tokio::task::yield_now().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pending_without_a_wake_is_polled_only_once() {
        let mut polls = 0;
        let mut future = std::future::poll_fn(|_| {
            polls += 1;
            if polls == 1 {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        });
        assert!(run_for(&mut future, Duration::from_millis(5))
            .await
            .is_none());
        assert_eq!(polls, 1);
    }

    #[tokio::test]
    async fn a_wake_during_the_poll_requests_another_poll() {
        let mut first = true;
        let future = std::future::poll_fn(|cx| {
            if std::mem::take(&mut first) {
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                Poll::Ready(42)
            }
        });
        assert_eq!(without_advancing(future).await, 42);
    }
}
