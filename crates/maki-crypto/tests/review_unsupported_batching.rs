//! A provider that reports `batch.supported: false` takes one item per call,
//! whatever its `max_items` says. The engine and an `EndpointSet` always
//! read the capability so; the attach self-test, the conformance suite, the
//! cross-endpoint check and the batch scheduler's reported capabilities
//! read `max_items` alone, so the attach probes sent batches the volume
//! never sends and a provider that refuses them failed attach.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use maki_crypto::breaker::BreakerConfig;
use maki_crypto::clock::SystemClock;
use maki_crypto::endpoint::{DispatchConfig, EndpointSet};
use maki_crypto::retry::{RetryBudgetConfig, RetryPolicy};
use maki_crypto::scheduler::{BatchScheduler, SchedulerConfig};
use maki_crypto::selftest::{cross_endpoint_self_test, provider_conformance, provider_self_test};
use maki_crypto::{
    BatchCapability, CiphertextUnit, CryptoCapabilities, CryptoContext, CryptoError,
    CryptoProvider, PlaintextUnit,
};
use maki_test_support::fake_provider::FakeCryptoProvider;
use maki_test_support::ManualClock;

const UNIT: u32 = 4096;
const PROFILE: &str = "test-profile-v1";

/// Declares `max_items: 4` beside `supported: false` and, as such a
/// provider may, refuses any call with more than one item.
struct SingleItemProvider {
    inner: FakeCryptoProvider,
    largest: AtomicUsize,
}

impl SingleItemProvider {
    fn new() -> Self {
        Self {
            inner: FakeCryptoProvider::new(UNIT).with_max_batch(4, 64 * u64::from(UNIT)),
            largest: AtomicUsize::new(0),
        }
    }

    fn admit(&self, count: usize) -> Result<(), CryptoError> {
        self.largest.fetch_max(count, Ordering::SeqCst);
        if count > 1 {
            return Err(CryptoError::NonRetryableRequest(format!(
                "{count} items sent to a provider without batching"
            )));
        }
        Ok(())
    }

    fn largest(&self) -> usize {
        self.largest.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl CryptoProvider for SingleItemProvider {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        let mut caps = self.inner.capabilities().await?;
        caps.batch.supported = false;
        assert_eq!(caps.batch.max_items, 4);
        Ok(caps)
    }

    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        self.admit(items.len())?;
        self.inner.encrypt_batch(context, items).await
    }

    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        self.admit(items.len())?;
        self.inner.decrypt_batch(context, items).await
    }
}

fn context() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0x5eed),
        format_version: 1,
        crypto_compatibility_id: PROFILE.into(),
    }
}

fn dispatch_config() -> DispatchConfig {
    DispatchConfig {
        retry: RetryPolicy {
            initial_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(2),
        },
        budget: RetryBudgetConfig {
            retry_ratio: 1.0,
            burst: 16,
            min_probe_per_sec: 1.0,
        },
        breaker: BreakerConfig {
            failure_threshold: 1,
            open_initial: Duration::from_secs(60),
            open_max: Duration::from_secs(60),
            half_open_max_requests: 1,
            success_threshold: 1,
        },
        global_max_inflight_batches: 8,
        global_max_inflight_bytes: 1 << 20,
        per_endpoint_max_inflight: 8,
        per_endpoint_max_bytes: 1 << 20,
        max_attempts: Some(1),
        max_operation_time: Some(Duration::from_secs(1)),
        retry_safe: true,
        validation_interval: Duration::ZERO,
    }
}

#[test]
fn an_unsupported_batch_carries_one_item_whatever_its_item_limit() {
    let unsupported = BatchCapability {
        supported: false,
        max_items: 4,
        max_bytes: u64::MAX,
    };
    assert_eq!(unsupported.effective_max_items(), 1);
    let supported = BatchCapability {
        supported: true,
        ..unsupported
    };
    assert_eq!(supported.effective_max_items(), 4);
    for supported in [true, false] {
        let zero = BatchCapability {
            supported,
            max_items: 0,
            max_bytes: u64::MAX,
        };
        assert_eq!(
            zero.effective_max_items(),
            0,
            "a zero limit stays visible to the consumers that refuse it"
        );
    }
}

#[tokio::test]
async fn the_self_test_and_conformance_send_one_item_per_call_without_batching() {
    let provider = SingleItemProvider::new();
    provider_self_test(&provider, &context(), UNIT as usize, PROFILE)
        .await
        .expect("the self-test sends what the provider accepts");
    provider_conformance(&provider, &context(), UNIT as usize, PROFILE)
        .await
        .expect("the conformance suite sends what the provider accepts");
    assert_eq!(provider.largest(), 1);
}

#[tokio::test]
async fn the_cross_endpoint_check_sends_one_item_per_call_without_batching() {
    let a = SingleItemProvider::new();
    let b = SingleItemProvider::new();
    cross_endpoint_self_test(&a, &b, &context(), UNIT as usize)
        .await
        .expect("the cross-endpoint check sends what each provider accepts");
    assert_eq!(a.largest(), 1);
    assert_eq!(b.largest(), 1);
}

#[tokio::test]
async fn an_endpoint_set_reports_one_item_without_batching() {
    let provider = Arc::new(SingleItemProvider::new());
    let set = EndpointSet::new(
        vec![("only".into(), provider.clone() as Arc<dyn CryptoProvider>)],
        dispatch_config(),
        Arc::new(SystemClock::new()),
    );
    let caps = set.capabilities().await.unwrap();
    assert!(!caps.batch.supported);
    assert_eq!(caps.batch.max_items, 1);
}

#[tokio::test]
async fn the_scheduler_reports_one_item_over_a_provider_without_batching() {
    let scheduler = BatchScheduler::new(
        Arc::new(SingleItemProvider::new()),
        SchedulerConfig {
            target_items: 8,
            target_bytes: 1 << 20,
            max_items: 16,
            max_bytes: 1 << 20,
            max_wait: Duration::from_millis(5),
            max_pending_items: 64,
            max_pending_plaintext_bytes: 1 << 20,
            max_pending_ciphertext_bytes: 1 << 20,
            max_inflight_batches: 4,
        },
        Arc::new(ManualClock::new()),
    );
    let caps = scheduler.capabilities().await.unwrap();
    assert!(!caps.batch.supported);
    assert_eq!(caps.batch.max_items, 1);
}
