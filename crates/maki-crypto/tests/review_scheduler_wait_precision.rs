//! The batch scheduler's coalescing window (`crypto.batch.max_wait`, 150 us
//! by default) is waited with the daemon's `SystemClock`. Its sleep was
//! tokio's timer, which rounds every deadline up to a whole millisecond
//! tick, so a lone request below the targets waited about a millisecond
//! (a median of 1.2 ms was measured for a 150 us sleep), several times the
//! configured window. These tests run on the real clock, the only way to
//! see that: each bounds the median of many samples well below a tick and
//! checks that no sample ends before the requested time. Linux only: the
//! daemon runs there, and only there does `SystemClock` serve such a sleep
//! from its own timer thread.
#![cfg(target_os = "linux")]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use maki_crypto::scheduler::{BatchScheduler, SchedulerConfig};
use maki_crypto::{Clock, CryptoContext, CryptoProvider, PlaintextUnit, SecretBuffer, SystemClock};
use maki_test_support::fake_provider::FakeCryptoProvider;

const UNIT: usize = 256;
const WINDOW: Duration = Duration::from_micros(150);
const SAMPLES: usize = 41;
/// Well above the window plus timer slack and a worker wakeup (about
/// 0.25 ms here), below what a millisecond tick gives (the tick alone puts
/// the median of a 150 us sleep at 0.65 ms or more; 1.2 ms was measured).
const MEDIAN_BOUND: Duration = Duration::from_micros(600);
/// A round that a busy host delays (a median of several milliseconds was
/// seen with every CPU taken by other work) is taken again. The tick delays
/// every round, so a later one does not hide it.
const ROUNDS: usize = 5;

fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort();
    samples[samples.len() / 2]
}

/// The lowest median of up to `ROUNDS` rounds of `SAMPLES` waits, stopping
/// at the first round below `MEDIAN_BOUND`. `wait` returns how long one
/// wait took; it is given the sample's number.
async fn best_median<F, W>(mut wait: F) -> Duration
where
    F: FnMut(u64) -> W,
    W: Future<Output = Duration>,
{
    let mut best = Duration::MAX;
    let mut sample = 0;
    for _ in 0..ROUNDS {
        let mut samples = Vec::with_capacity(SAMPLES);
        for _ in 0..SAMPLES {
            samples.push(wait(sample).await);
            sample += 1;
        }
        best = best.min(median(samples));
        if best < MEDIAN_BOUND {
            break;
        }
    }
    best
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sub_millisecond_system_clock_sleep_is_not_rounded_up_to_a_tick() {
    let clock = SystemClock::new();
    // Sleeps that are dropped before they end leave nothing behind that
    // ends a later one early or late.
    for _ in 0..256 {
        let mut abandoned = clock.sleep(Duration::from_micros(900));
        assert!(poll_once(&mut abandoned).await.is_pending());
    }

    let clock = &clock;
    let median = best_median(|_| async move {
        // A later deadline already waited for does not hold back an
        // earlier one registered after it.
        let mut later = clock.sleep(Duration::from_micros(900));
        assert!(poll_once(&mut later).await.is_pending());
        let start = clock.now();
        clock.sleep(WINDOW).await;
        let waited = clock.now() - start;
        assert!(waited >= WINDOW, "a sleep ended early: {waited:?}");
        later.await;
        waited
    })
    .await;
    assert!(
        median < MEDIAN_BOUND,
        "a {WINDOW:?} sleep took {median:?} (median): rounded up to the timer tick"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lone_request_waits_about_max_wait_not_a_timer_tick() {
    let clock = Arc::new(SystemClock::new());
    let provider = Arc::new(FakeCryptoProvider::new(UNIT as u32));
    let scheduler = BatchScheduler::new(
        provider.clone(),
        SchedulerConfig {
            target_items: 64,
            target_bytes: 1 << 20,
            max_items: 64,
            max_bytes: 1 << 20,
            max_wait: WINDOW,
            max_pending_items: 64,
            max_pending_plaintext_bytes: 1 << 20,
            max_pending_ciphertext_bytes: 1 << 20,
            max_inflight_batches: 4,
        },
        clock.clone(),
    );
    let context = CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(7),
        format_version: 1,
        crypto_compatibility_id: "test-profile-v1".to_string(),
    };
    let (clock, scheduler, context) = (&clock, &scheduler, &context);
    let mut requests = 0;
    let median = best_median(|i| {
        requests += 1;
        async move {
            let unit = PlaintextUnit {
                unit_index: i,
                data: SecretBuffer::from_slice(&[i as u8; UNIT]),
            };
            let start = clock.now();
            let sealed = scheduler.encrypt_batch(context, &[unit]).await.unwrap();
            let waited = clock.now() - start;
            assert_eq!(sealed.len(), 1);
            assert!(
                waited >= WINDOW,
                "a lone request left before max_wait: {waited:?}"
            );
            waited
        }
    })
    .await;
    assert_eq!(provider.encrypt_calls(), requests);
    assert!(
        median < MEDIAN_BOUND,
        "a lone request below the targets took {median:?} (median) for a {WINDOW:?} max_wait"
    );
}

/// Polls `future` once, so that a sleep registers its deadline.
async fn poll_once<F: Future + Unpin>(future: &mut F) -> Poll<F::Output> {
    std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut *future).poll(cx))).await
}
