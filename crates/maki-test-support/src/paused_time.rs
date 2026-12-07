//! Driving loopback I/O in a test that runs under paused time.
//!
//! A paused tokio runtime that has nothing to do advances its clock to the
//! next timer at once. A test whose call waits on a real socket (a connect,
//! a request on its way to a loopback server) therefore must not simply
//! `.await` it: when the runtime parks before the socket is ready, a timeout
//! fires that the test meant to stay far away. These helpers poll the future
//! in a loop that yields, so the runtime is never idle and paused time stays
//! where the test put it, and a wall-clock bound turns a missing event into
//! a failure instead of a hang.

use std::future::Future;
use std::pin::Pin;
use std::task::Poll;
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

/// Poll `future` with loopback I/O running for up to `wall` of wall-clock
/// time, while paused time stays where the test put it. `None` if it has not
/// finished by then; the future can be polled again afterwards.
pub async fn run_for<F: Future + Unpin>(future: &mut F, wall: Duration) -> Option<F::Output> {
    let started = Instant::now();
    loop {
        let polled = std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut *future).poll(cx))).await;
        if let Poll::Ready(output) = polled {
            return Some(output);
        }
        if started.elapsed() >= wall {
            return None;
        }
        tokio::task::yield_now().await;
    }
}
