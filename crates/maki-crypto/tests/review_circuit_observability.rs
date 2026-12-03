//! An endpoint outage after attach must leave a trace: under the `stall`
//! policy its operations retry without end and never return their errors.
//! Each circuit transition is logged once, with the endpoint's name, the
//! error that opened it and how long it stays open, and the endpoint's
//! status keeps its last failure, how often its circuit opened and its
//! retry-budget tokens, read in the same walk as the rest of the status.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use maki_crypto::breaker::{BreakerConfig, CircuitState};
use maki_crypto::endpoint::{DispatchConfig, EndpointSet};
use maki_crypto::retry::{RetryBudgetConfig, RetryPolicy};
use maki_crypto::{
    CryptoContext, CryptoError, CryptoProvider, ErrorClass, PlaintextUnit, SecretBuffer,
};
use maki_test_support::fake_provider::FakeCryptoProvider;
use maki_test_support::ManualClock;

fn context() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0x5e),
        format_version: 1,
        crypto_compatibility_id: "test-profile-v1".into(),
    }
}

fn plaintext() -> PlaintextUnit {
    PlaintextUnit {
        unit_index: 1,
        data: SecretBuffer::zeroed(64),
    }
}

fn config() -> DispatchConfig {
    DispatchConfig {
        retry: RetryPolicy {
            initial_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
        },
        budget: RetryBudgetConfig {
            retry_ratio: 1.0,
            burst: 16,
            min_probe_per_sec: 1.0,
        },
        breaker: BreakerConfig {
            failure_threshold: 2,
            open_initial: Duration::from_millis(10),
            open_max: Duration::from_millis(100),
            half_open_max_requests: 1,
            success_threshold: 1,
        },
        global_max_inflight_batches: 8,
        global_max_inflight_bytes: 1 << 20,
        per_endpoint_max_inflight: 8,
        per_endpoint_max_bytes: 1 << 20,
        max_attempts: Some(1),
        max_operation_time: None,
        retry_safe: true,
        validation_interval: Duration::from_millis(10),
    }
}

/// Every event's level and message.
#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<(tracing::Level, String)>>>);

impl Events {
    fn take(&self) -> Vec<(tracing::Level, String)> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

impl tracing::Subscriber for Events {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Message(String);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }
        let mut message = Message(String::new());
        event.record(&mut message);
        self.0
            .lock()
            .unwrap()
            .push((*event.metadata().level(), message.0));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// `tracing` caches each callsite's interest process-wide: a test thread
/// that reaches a log statement while another thread's scoped subscriber
/// is being installed or dropped can leave it disabled for the thread that
/// listens. The tests of this file take turns.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn encrypt(set: &EndpointSet) -> Result<(), CryptoError> {
    set.encrypt_batch(&context(), &[plaintext()])
        .await
        .map(|_| ())
}

fn single(clock: &Arc<ManualClock>, provider: &Arc<FakeCryptoProvider>) -> EndpointSet {
    EndpointSet::new(
        vec![(
            "primary".into(),
            provider.clone() as Arc<dyn CryptoProvider>,
        )],
        config(),
        clock.clone(),
    )
}

/// The test runtime is single-threaded, so the thread's default subscriber
/// sees every event the dispatcher emits while the test awaits it.
#[tokio::test]
async fn each_circuit_transition_is_logged_once_with_the_endpoint_and_its_error() {
    let _turn = TURN.lock().await;
    let events = Events::default();
    let _subscriber = tracing::subscriber::set_default(events.clone());
    let clock = Arc::new(ManualClock::new());
    let provider = Arc::new(FakeCryptoProvider::new(64));
    let set = single(&clock, &provider);

    // The first failure is below the threshold: nothing changes, nothing
    // is logged.
    provider.fail_next([CryptoError::Retryable("HTTP 503".into())]);
    assert!(encrypt(&set).await.is_err());
    assert_eq!(set.endpoint_status()[0].circuit, CircuitState::Closed);
    assert_eq!(events.take(), vec![]);

    // The second one opens the circuit: one warning naming the endpoint,
    // the error behind it and the open interval.
    provider.fail_next([CryptoError::EndpointFatal("TLS certificate expired".into()).not_sent()]);
    assert!(encrypt(&set).await.is_err());
    assert_eq!(set.endpoint_status()[0].circuit, CircuitState::Open);
    let logged = events.take();
    assert_eq!(logged.len(), 1, "{logged:?}");
    let (level, message) = &logged[0];
    assert_eq!(*level, tracing::Level::WARN, "{message}");
    for part in ["\"primary\"", "opened", "10ms", "TLS certificate expired"] {
        assert!(message.contains(part), "{part:?} missing from {message:?}");
    }

    // A failed half-open probe opens it again for the doubled interval.
    clock.advance(Duration::from_millis(10));
    provider.fail_next([CryptoError::Retryable("connection refused".into())]);
    assert!(encrypt(&set).await.is_err());
    assert_eq!(set.endpoint_status()[0].circuit, CircuitState::Open);
    let logged = events.take();
    assert_eq!(logged.len(), 1, "{logged:?}");
    let (level, message) = &logged[0];
    assert_eq!(*level, tracing::Level::WARN, "{message}");
    for part in ["\"primary\"", "opened again", "20ms", "connection refused"] {
        assert!(message.contains(part), "{part:?} missing from {message:?}");
    }

    // A successful probe closes it: one informational line.
    clock.advance(Duration::from_millis(20));
    encrypt(&set).await.expect("the endpoint has recovered");
    assert_eq!(set.endpoint_status()[0].circuit, CircuitState::Closed);
    let logged = events.take();
    assert_eq!(logged.len(), 1, "{logged:?}");
    let (level, message) = &logged[0];
    assert_eq!(*level, tracing::Level::INFO, "{message}");
    for part in ["\"primary\"", "closed"] {
        assert!(message.contains(part), "{part:?} missing from {message:?}");
    }

    // Serving while closed logs nothing.
    encrypt(&set).await.unwrap();
    assert_eq!(events.take(), vec![]);
}

/// A contract violation charges the breaker too, and the transition it
/// causes is logged with it.
#[tokio::test]
async fn a_circuit_opened_by_contract_violations_is_logged() {
    let _turn = TURN.lock().await;
    let events = Events::default();
    let _subscriber = tracing::subscriber::set_default(events.clone());
    let clock = Arc::new(ManualClock::new());
    let provider = Arc::new(FakeCryptoProvider::new(64));
    let set = single(&clock, &provider);
    for _ in 0..2 {
        provider.fail_next([CryptoError::Contract("reply has 0 items, sent 1".into())]);
        assert!(encrypt(&set).await.is_err());
    }
    assert_eq!(set.endpoint_status()[0].circuit, CircuitState::Open);
    let logged = events.take();
    assert_eq!(logged.len(), 1, "{logged:?}");
    assert_eq!(logged[0].0, tracing::Level::WARN);
    assert!(logged[0].1.contains("reply has 0 items"), "{logged:?}");
}

#[tokio::test]
async fn status_keeps_the_last_failure_the_openings_and_the_budget_tokens() {
    let _turn = TURN.lock().await;
    let clock = Arc::new(ManualClock::new());
    let provider = Arc::new(FakeCryptoProvider::new(64));
    let set = single(&clock, &provider);

    let status = &set.endpoint_status()[0];
    assert_eq!(status.last_failure, None);
    assert_eq!(status.circuit_opened_total, 0);
    assert_eq!(
        status.retry_budget_tokens,
        set.endpoint_budget_tokens()[0].1
    );

    clock.advance(Duration::from_secs(5));
    provider.fail_next([
        CryptoError::Retryable("HTTP 503".into()),
        CryptoError::Throttled("HTTP 429".into()),
    ]);
    assert!(encrypt(&set).await.is_err());
    assert!(encrypt(&set).await.is_err());
    clock.advance(Duration::from_millis(3));

    let status = &set.endpoint_status()[0];
    assert_eq!(status.circuit, CircuitState::Open);
    assert_eq!(status.circuit_opened_total, 1);
    let failure = status.last_failure.as_ref().expect("a failure was kept");
    assert_eq!(failure.class, ErrorClass::Throttled);
    assert_eq!(failure.message, "throttled: HTTP 429");
    assert_eq!(failure.age, Duration::from_millis(3));
    assert_eq!(
        status.retry_budget_tokens,
        set.endpoint_budget_tokens()[0].1
    );

    // A half-open probe that fails reopens it; one that succeeds keeps the
    // last failure (it says what went wrong last, not what is wrong now).
    clock.advance(Duration::from_millis(10));
    provider.fail_next([CryptoError::Retryable("connection refused".into())]);
    assert!(encrypt(&set).await.is_err());
    clock.advance(Duration::from_millis(20));
    encrypt(&set).await.unwrap();
    let status = &set.endpoint_status()[0];
    assert_eq!(status.circuit, CircuitState::Closed);
    assert_eq!(status.circuit_opened_total, 2);
    let failure = status.last_failure.as_ref().unwrap();
    assert_eq!(failure.class, ErrorClass::Retryable);
    assert_eq!(failure.message, "retryable: connection refused");
    assert_eq!(failure.age, Duration::from_millis(20));
}

/// A request error is not the endpoint's failure: it neither touches the
/// circuit nor becomes the endpoint's last failure.
#[tokio::test]
async fn a_request_error_is_not_kept_as_the_endpoints_failure() {
    let _turn = TURN.lock().await;
    let clock = Arc::new(ManualClock::new());
    let provider = Arc::new(FakeCryptoProvider::new(64));
    let set = single(&clock, &provider);
    provider.fail_next([CryptoError::NonRetryableRequest("HTTP 400".into())]);
    assert!(encrypt(&set).await.is_err());
    assert_eq!(set.endpoint_status()[0].last_failure, None);
}
