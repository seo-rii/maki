//! Retry budget after an outage: operations stalled through it resume
//! together once the endpoint's circuit closes, not one per probe interval.
//!
//! During a long outage the half-open probes, which are repeat attempts,
//! spend the endpoint's tokens, and only first attempts earn new ones. A
//! closed set of operations stalled through the outage then had nothing but
//! the minimum probe rate left and resumed one per second.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

use async_trait::async_trait;
use maki_crypto::{
    breaker::{BreakerConfig, CircuitState},
    endpoint::{DispatchConfig, EndpointSet},
    retry::{RetryAdmission, RetryBudget, RetryBudgetConfig, RetryPolicy},
    CiphertextUnit, CryptoCapabilities, CryptoContext, CryptoError, CryptoProvider, PlaintextUnit,
    SecretBuffer,
};
use maki_test_support::{fake_provider::FakeCryptoProvider, ManualClock};

const UNIT: u32 = 64;

fn budget(clock: Arc<ManualClock>) -> RetryBudget {
    RetryBudget::new(
        RetryBudgetConfig {
            retry_ratio: 0.2,
            burst: 4,
            min_probe_per_sec: 0.0,
        },
        clock,
    )
}

#[test]
fn a_closed_circuit_fills_the_bucket() {
    let budget = budget(Arc::new(ManualClock::new()));
    assert!(!budget.allow_retry(), "a new bucket is empty");
    budget.refill();
    assert_eq!(budget.tokens(), 4.0);
    for _ in 0..4 {
        assert!(budget.allow_retry());
    }
    assert!(!budget.allow_retry(), "the refill is capped at the burst");
}

#[test]
fn a_budget_that_earns_nothing_is_not_filled() {
    let budget = RetryBudget::new(
        RetryBudgetConfig {
            retry_ratio: 0.0,
            burst: 4,
            min_probe_per_sec: 0.0,
        },
        Arc::new(ManualClock::new()),
    );
    budget.refill();
    assert_eq!(budget.tokens(), 0.0);
    assert!(
        !budget.allow_retry(),
        "retry_ratio 0 leaves retries to the minimum probe rate"
    );
}

#[test]
fn a_successful_retry_returns_its_token_until_the_next_failure() {
    let budget = budget(Arc::new(ManualClock::new()));
    budget.refill();
    for _ in 0..100 {
        let admission = budget.admit_retry().expect("a token is left");
        budget.retry_succeeded(admission);
    }
    assert_eq!(budget.tokens(), 4.0, "a healthy endpoint keeps its bucket");
    budget.note_failure();
    for _ in 0..4 {
        let admission = budget.admit_retry().expect("a token is left");
        budget.retry_succeeded(admission);
    }
    assert!(
        !budget.allow_retry(),
        "after a failure, retries are paid for again"
    );
}

#[test]
fn a_successful_retry_earns_nothing_before_the_circuit_closed() {
    let budget = budget(Arc::new(ManualClock::new()));
    for _ in 0..10 {
        budget.note_request();
    }
    assert_eq!(budget.admit_retry(), Some(RetryAdmission::Token));
    budget.retry_succeeded(RetryAdmission::Token);
    assert!(budget.allow_retry(), "the second earned token");
    assert!(
        !budget.allow_retry(),
        "a retry that succeeded before any recovery returned nothing"
    );
}

#[test]
fn a_probe_admitted_retry_returns_no_token() {
    let clock = Arc::new(ManualClock::new());
    let budget = RetryBudget::new(
        RetryBudgetConfig {
            retry_ratio: 0.2,
            burst: 4,
            min_probe_per_sec: 1.0,
        },
        clock.clone(),
    );
    budget.refill();
    for _ in 0..4 {
        assert_eq!(budget.admit_retry(), Some(RetryAdmission::Token));
    }
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        budget.admit_retry(),
        Some(RetryAdmission::Probe),
        "the minimum probe"
    );
    budget.retry_succeeded(RetryAdmission::Probe);
    assert!(
        !budget.allow_retry(),
        "a probe spent no token, so it returns none"
    );
}

/// The fake provider behind a switch: while `down`, every call fails as a
/// retryable outage.
struct Switched {
    inner: FakeCryptoProvider,
    down: AtomicBool,
}

#[async_trait]
impl CryptoProvider for Switched {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        self.inner.capabilities().await
    }

    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(CryptoError::Retryable("outage".into()));
        }
        self.inner.encrypt_batch(context, items).await
    }

    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(CryptoError::Retryable("outage".into()));
        }
        self.inner.decrypt_batch(context, items).await
    }
}

fn context() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0x5e7),
        format_version: 1,
        crypto_compatibility_id: "test-profile-v1".into(),
    }
}

async fn settle() {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn operations_stalled_through_an_outage_resume_together() {
    const STALLED: usize = 32;
    let clock = Arc::new(ManualClock::new());
    let provider = Arc::new(Switched {
        inner: FakeCryptoProvider::new(UNIT),
        down: AtomicBool::new(true),
    });
    let config = DispatchConfig {
        retry: RetryPolicy {
            initial_delay: Duration::from_millis(50),
            max_delay: Duration::from_secs(1),
        },
        budget: RetryBudgetConfig {
            retry_ratio: 0.2,
            burst: 16,
            min_probe_per_sec: 1.0,
        },
        breaker: BreakerConfig::default(),
        global_max_inflight_batches: 64,
        global_max_inflight_bytes: 1 << 20,
        per_endpoint_max_inflight: 64,
        per_endpoint_max_bytes: 1 << 20,
        max_attempts: None,
        max_operation_time: None,
        retry_safe: true,
        validation_interval: Duration::from_secs(1),
    };
    let set = Arc::new(EndpointSet::new(
        vec![("only".into(), provider.clone())],
        config,
        clock.clone(),
    ));
    let tasks: Vec<_> = (0..STALLED)
        .map(|index| {
            let set = set.clone();
            tokio::spawn(async move {
                set.encrypt_batch(
                    &context(),
                    &[PlaintextUnit {
                        unit_index: index as u64,
                        data: SecretBuffer::zeroed(UNIT as usize),
                    }],
                )
                .await
            })
        })
        .collect();
    // A quarter of an hour of outage: once every operation has had its
    // first attempt, the half-open probes spend every token those earned.
    for _ in 0..9_000 {
        clock.advance(Duration::from_millis(100));
        settle().await;
    }
    assert!(tasks.iter().all(|task| !task.is_finished()));
    assert!(
        set.endpoint_budget_tokens()[0].1 < 1.0,
        "the outage emptied the bucket: {:?}",
        set.endpoint_status()[0]
    );
    provider.down.store(false, Ordering::SeqCst);
    let step = Duration::from_millis(10);
    // The circuit may still be open for up to `open_max` (30 s); then two
    // half-open probes, admitted by the minimum probe rate, close it.
    let mut waited = Duration::ZERO;
    while set.endpoint_status()[0].circuit != CircuitState::Closed {
        assert!(
            waited < Duration::from_secs(40),
            "the circuit did not close after recovery"
        );
        clock.advance(step);
        waited += step;
        settle().await;
    }
    let mut elapsed = Duration::ZERO;
    while !tasks.iter().all(|task| task.is_finished()) {
        assert!(
            elapsed < Duration::from_secs(60),
            "operations still stalled a minute after the circuit closed"
        );
        clock.advance(step);
        elapsed += step;
        settle().await;
    }
    for task in tasks {
        task.await.unwrap().expect("the endpoint recovered");
    }
    // A few backoffs of at most `max_delay` (1 s), not one operation per
    // probe interval.
    assert!(
        elapsed <= Duration::from_secs(5),
        "{STALLED} stalled operations took {elapsed:?} to resume after the circuit closed"
    );
}
