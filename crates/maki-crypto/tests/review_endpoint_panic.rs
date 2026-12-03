//! A provider call that panicked was charged to no endpoint: the panic
//! unwound out of the dispatcher, through the batch scheduler's task, whose
//! caller saw only a dropped request, and the breaker permit was dropped
//! without a verdict. An endpoint whose transport panicked on every call
//! therefore never opened its circuit, and a retry-safe request was never
//! failed over to a healthy peer.
//!
//! The dispatcher now catches a panic of one endpoint's call and treats it
//! as a retryable failure of that endpoint that may have been sent: its
//! breaker counts it, its status shows it, and a retry-safe request fails
//! over, while one that is not retry-safe ends with that error.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use maki_crypto::breaker::{BreakerConfig, CircuitState};
use maki_crypto::endpoint::{DispatchConfig, EndpointSet};
use maki_crypto::retry::{RetryBudgetConfig, RetryPolicy};
use maki_crypto::{
    CiphertextUnit, CryptoCapabilities, CryptoContext, CryptoError, CryptoProvider, ErrorClass,
    PlaintextUnit, SecretBuffer,
};
use maki_test_support::fake_provider::FakeCryptoProvider;
use maki_test_support::ManualClock;

const UNIT: usize = 256;

fn ctx() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0x0a1c),
        format_version: 1,
        crypto_compatibility_id: "test-profile-v1".to_string(),
    }
}

fn pt(i: u64) -> PlaintextUnit {
    PlaintextUnit {
        unit_index: i,
        data: SecretBuffer::from_slice(&[(i as u8) ^ 0x3c; UNIT]),
    }
}

fn cfg(retry_safe: bool) -> DispatchConfig {
    DispatchConfig {
        retry: RetryPolicy {
            initial_delay: Duration::from_millis(50),
            max_delay: Duration::from_secs(1),
        },
        budget: RetryBudgetConfig {
            retry_ratio: 1.0,
            burst: 16,
            min_probe_per_sec: 1.0,
        },
        breaker: BreakerConfig {
            failure_threshold: 3,
            open_initial: Duration::from_secs(60),
            open_max: Duration::from_secs(60),
            half_open_max_requests: 1,
            success_threshold: 1,
        },
        global_max_inflight_batches: 32,
        global_max_inflight_bytes: 32 << 20,
        per_endpoint_max_inflight: 8,
        per_endpoint_max_bytes: 8 << 20,
        max_attempts: Some(1),
        max_operation_time: None,
        retry_safe,
        validation_interval: Duration::from_secs(1),
    }
}

/// Panics in every encrypt and decrypt call, after the call was counted.
struct Panicking {
    inner: FakeCryptoProvider,
    calls: AtomicUsize,
}

#[async_trait]
impl CryptoProvider for Panicking {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        self.inner.capabilities().await
    }

    async fn encrypt_batch(
        &self,
        _: &CryptoContext,
        _: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        tokio::task::yield_now().await;
        panic!("simulated transport panic");
    }

    async fn decrypt_batch(
        &self,
        _: &CryptoContext,
        _: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        panic!("simulated transport panic");
    }
}

fn set(
    broken: &Arc<Panicking>,
    healthy: &Arc<FakeCryptoProvider>,
    retry_safe: bool,
) -> EndpointSet {
    let broken: Arc<dyn CryptoProvider> = broken.clone();
    let healthy: Arc<dyn CryptoProvider> = healthy.clone();
    EndpointSet::new(
        vec![("broken".into(), broken), ("healthy".into(), healthy)],
        cfg(retry_safe),
        Arc::new(ManualClock::new()),
    )
}

fn parts() -> (Arc<Panicking>, Arc<FakeCryptoProvider>) {
    (
        Arc::new(Panicking {
            inner: FakeCryptoProvider::new(UNIT as u32),
            calls: AtomicUsize::new(0),
        }),
        Arc::new(FakeCryptoProvider::new(UNIT as u32)),
    )
}

#[tokio::test]
async fn a_panicking_endpoint_is_charged_and_a_retry_safe_request_fails_over() {
    let (broken, healthy) = parts();
    let set = set(&broken, &healthy, true);
    let threshold = 3;
    for unit in 0..threshold {
        let sealed = set
            .encrypt_batch(&ctx(), &[pt(unit)])
            .await
            .expect("the healthy peer serves the request");
        assert_eq!(sealed.len(), 1);
    }
    assert_eq!(broken.calls.load(Ordering::SeqCst), threshold as usize);
    assert_eq!(healthy.encrypt_calls(), threshold as usize);
    assert_eq!(set.metrics().failovers_total(), threshold);

    let status = &set.endpoint_status()[0];
    assert_eq!(status.name, "broken");
    assert_eq!(
        status.circuit,
        CircuitState::Open,
        "every panic counts toward the breaker"
    );
    assert_eq!(status.inflight, 0, "the panicked call left its slot");
    let failure = status.last_failure.as_ref().expect("the panic is charged");
    assert_eq!(failure.class, ErrorClass::Retryable);
    assert!(failure.message.contains("panicked"), "{}", failure.message);
    assert!(
        !failure.message.contains("simulated"),
        "the panic payload is not carried: {}",
        failure.message
    );

    // With its circuit open the broken endpoint is no longer called.
    set.encrypt_batch(&ctx(), &[pt(9)]).await.unwrap();
    assert_eq!(broken.calls.load(Ordering::SeqCst), threshold as usize);
    assert_eq!(set.global_inflight(), (0, 0));
}

#[tokio::test]
async fn a_panic_ends_a_request_that_is_not_retry_safe_as_maybe_sent() {
    let (broken, healthy) = parts();
    let set = set(&broken, &healthy, false);
    let error = set.encrypt_batch(&ctx(), &[pt(1)]).await.unwrap_err();
    assert_eq!(error.class(), ErrorClass::Retryable, "{error:?}");
    assert!(!error.is_not_sent(), "a panic proves nothing unsent");
    assert_eq!(broken.calls.load(Ordering::SeqCst), 1);
    assert_eq!(healthy.encrypt_calls(), 0, "never re-sent");
    assert_eq!(set.metrics().retries_refused_unsafe_total(), 1);
    assert!(set.endpoint_status()[0].last_failure.is_some());
    assert_eq!(set.endpoint_status()[0].inflight, 0);
}
