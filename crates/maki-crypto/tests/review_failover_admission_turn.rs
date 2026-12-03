//! An operation failing over after an RPC error excludes the endpoint it
//! just tried for the rest of its pass. When every endpoint left to it was
//! full, it waited for one while holding the FIFO admission turn, and every
//! other operation queued behind it, although the endpoint it had excluded
//! was idle with a closed circuit: one transient error on a healthy endpoint
//! stalled the volume's crypto I/O until the busy peer released a slot (under
//! `stall`) or the waiting operations' deadlines expired (under
//! `bounded-error`).
//!
//! A waiter whose candidates exclude an endpoint now waits for capacity
//! without the turn and queues again when capacity changes, so operations
//! that can use the excluded endpoint are admitted meanwhile. The failing-over
//! operation itself still waits for its peer
//! (`review_admission_deadline_error.rs`).

use std::sync::Arc;
use std::time::Duration;

use maki_crypto::breaker::BreakerConfig;
use maki_crypto::endpoint::{DispatchConfig, EndpointSet};
use maki_crypto::retry::{RetryBudgetConfig, RetryPolicy};
use maki_crypto::{
    CiphertextUnit, CryptoContext, CryptoError, CryptoProvider, PlaintextUnit, SecretBuffer,
};
use maki_test_support::fake_provider::FakeCryptoProvider;
use maki_test_support::ManualClock;

const UNIT: usize = 256;
const RPC: Duration = Duration::from_millis(20);
const SLOW_RPC: Duration = Duration::from_secs(3600);

fn ctx() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0xFA11),
        format_version: 1,
        crypto_compatibility_id: "test-profile-v1".to_string(),
    }
}

fn pt(i: u64) -> PlaintextUnit {
    PlaintextUnit {
        unit_index: i,
        data: SecretBuffer::from_slice(&[(i as u8) ^ 0x3a; UNIT]),
    }
}

/// One RPC slot per endpoint; a breaker far from opening on one failure.
fn cfg(max_operation_time: Option<Duration>) -> DispatchConfig {
    DispatchConfig {
        retry: RetryPolicy {
            initial_delay: Duration::from_millis(10),
            max_delay: Duration::from_millis(10),
        },
        budget: RetryBudgetConfig {
            retry_ratio: 1.0,
            burst: 16,
            min_probe_per_sec: 1.0,
        },
        breaker: BreakerConfig {
            failure_threshold: 8,
            open_initial: Duration::from_secs(60),
            open_max: Duration::from_secs(60),
            half_open_max_requests: 1,
            success_threshold: 1,
        },
        global_max_inflight_batches: 8,
        global_max_inflight_bytes: 1 << 20,
        per_endpoint_max_inflight: 1,
        per_endpoint_max_bytes: 1 << 20,
        max_attempts: None,
        max_operation_time,
        retry_safe: true,
        validation_interval: Duration::from_secs(1),
    }
}

fn spawn_encrypt(
    set: &Arc<EndpointSet>,
    unit: u64,
) -> tokio::task::JoinHandle<Result<Vec<CiphertextUnit>, CryptoError>> {
    let set = set.clone();
    tokio::spawn(async move { set.encrypt_batch(&ctx(), &[pt(unit)]).await })
}

async fn settle() {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
}

/// `healthy` fails the first operation once; `slow`'s only slot is held by
/// another operation for an hour, so the first operation's failover waits
/// for it. A later operation must still be served by `healthy`.
async fn a_later_operation_reaches_the_endpoint_a_failover_excludes(
    max_operation_time: Option<Duration>,
) {
    let clock = Arc::new(ManualClock::new());
    let healthy = Arc::new(FakeCryptoProvider::new(UNIT as u32));
    let slow = Arc::new(FakeCryptoProvider::new(UNIT as u32));
    healthy.set_latency(clock.clone(), RPC);
    healthy.fail_next([CryptoError::Retryable(
        "HTTP 503 from the healthy endpoint".into(),
    )]);
    slow.set_latency(clock.clone(), SLOW_RPC);
    let set = Arc::new(EndpointSet::new(
        vec![
            ("healthy".into(), healthy.clone() as Arc<dyn CryptoProvider>),
            ("slow".into(), slow.clone() as Arc<dyn CryptoProvider>),
        ],
        cfg(max_operation_time),
        clock.clone(),
    ));

    let failing_over = spawn_encrypt(&set, 1);
    settle().await;
    assert_eq!(healthy.encrypt_calls(), 1);

    clock.advance(RPC / 2);
    let occupant = spawn_encrypt(&set, 2);
    settle().await;
    assert_eq!(slow.encrypt_calls(), 1);

    // `healthy` answers 503: the failover waits for `slow`'s slot.
    clock.advance(RPC / 2);
    settle().await;
    assert!(!failing_over.is_finished());
    assert_eq!(slow.encrypt_calls(), 1);

    // `healthy` is idle and its circuit closed: a new operation is sent
    // there at once instead of queueing behind the failover.
    let later = spawn_encrypt(&set, 3);
    settle().await;
    assert_eq!(
        healthy.encrypt_calls(),
        2,
        "the later operation queued behind a failover that waits for another endpoint"
    );
    clock.advance(RPC);
    settle().await;
    assert!(later.is_finished(), "the later operation was not served");
    assert_eq!(later.await.unwrap().unwrap().len(), 1);
    assert_eq!(set.metrics().deadline_exceeded_total(), 0);

    // The failover still waits for `slow`, the endpoint its pass has left.
    assert!(!failing_over.is_finished());
    assert_eq!(slow.encrypt_calls(), 1);
    assert_eq!(healthy.encrypt_calls(), 2);

    match max_operation_time {
        None => {
            // `slow` releases its slot to the waiting failover.
            clock.advance(SLOW_RPC);
            settle().await;
            assert!(occupant.is_finished());
            assert_eq!(occupant.await.unwrap().unwrap().len(), 1);
            assert_eq!(slow.encrypt_calls(), 2);
            clock.advance(SLOW_RPC);
            settle().await;
            assert!(failing_over.is_finished());
            assert_eq!(failing_over.await.unwrap().unwrap().len(), 1);
            assert_eq!(set.metrics().failovers_total(), 1);
        }
        Some(deadline) => {
            clock.advance(deadline);
            settle().await;
            assert!(failing_over.is_finished());
            let error = failing_over.await.unwrap().unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("HTTP 503 from the healthy endpoint"),
                "{error}"
            );
            assert_eq!(slow.encrypt_calls(), 1);
            occupant.abort();
        }
    }
    assert_eq!(healthy.encrypt_calls(), 2);
}

#[tokio::test]
async fn a_stalling_failover_does_not_hold_the_admission_turn() {
    a_later_operation_reaches_the_endpoint_a_failover_excludes(None).await;
}

#[tokio::test]
async fn a_bounded_failover_does_not_spend_other_operations_deadlines() {
    a_later_operation_reaches_the_endpoint_a_failover_excludes(Some(Duration::from_secs(1))).await;
}
