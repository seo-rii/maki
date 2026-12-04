//! Under `bounded-error` every awaited step of an operation races a timer
//! for the time it has left, and each such timer is a heap allocation and a
//! registration with the timer driver. Looking up the endpoints' common
//! contract raced one too, even once the contract was frozen and the lookup
//! could not wait: one timer for every `capabilities`, `encrypt_batch` and
//! `decrypt_batch` call. A frozen contract is now answered without a timer
//! while time is left; with none left the operation still ends at its
//! deadline (`review_deadline_exits.rs`).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use maki_crypto::breaker::BreakerConfig;
use maki_crypto::clock::{Clock, SleepFuture};
use maki_crypto::endpoint::{DispatchConfig, EndpointSet};
use maki_crypto::retry::{RetryBudgetConfig, RetryPolicy};
use maki_crypto::{CryptoContext, CryptoProvider, PlaintextUnit, SecretBuffer};
use maki_test_support::fake_provider::FakeCryptoProvider;
use maki_test_support::ManualClock;

const UNIT: u32 = 256;

#[derive(Default)]
struct CountingClock {
    manual: ManualClock,
    sleeps: AtomicUsize,
}

impl Clock for CountingClock {
    fn now(&self) -> Duration {
        self.manual.now()
    }

    fn sleep(&self, duration: Duration) -> SleepFuture {
        self.sleeps.fetch_add(1, Ordering::SeqCst);
        self.manual.sleep(duration)
    }
}

fn config() -> DispatchConfig {
    DispatchConfig {
        retry: RetryPolicy {
            initial_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(1),
        },
        budget: RetryBudgetConfig {
            retry_ratio: 1.0,
            burst: 16,
            min_probe_per_sec: 1.0,
        },
        breaker: BreakerConfig::default(),
        global_max_inflight_batches: 8,
        global_max_inflight_bytes: 1 << 20,
        per_endpoint_max_inflight: 8,
        per_endpoint_max_bytes: 1 << 20,
        max_attempts: None,
        max_operation_time: Some(Duration::from_secs(10)),
        retry_safe: true,
        validation_interval: Duration::from_secs(1),
    }
}

fn context() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0x7173),
        format_version: 1,
        crypto_compatibility_id: "test-profile-v1".into(),
    }
}

#[tokio::test]
async fn a_frozen_contract_is_answered_without_a_timer() {
    let clock = Arc::new(CountingClock::default());
    let provider = Arc::new(FakeCryptoProvider::new(UNIT));
    let set = EndpointSet::new(
        vec![("only".into(), provider.clone() as Arc<dyn CryptoProvider>)],
        config(),
        clock.clone(),
    );
    // The first lookup freezes the contract under the operation's deadline.
    set.capabilities().await.unwrap();

    let before = clock.sleeps.load(Ordering::SeqCst);
    set.capabilities().await.unwrap();
    assert_eq!(
        clock.sleeps.load(Ordering::SeqCst),
        before,
        "a frozen contract started a timer"
    );

    // One unit, one attempt: the timers of admission and of the RPC, and no
    // third one for the contract.
    let before = clock.sleeps.load(Ordering::SeqCst);
    let items = [PlaintextUnit {
        unit_index: 1,
        data: SecretBuffer::from_slice(&[0x5a; UNIT as usize]),
    }];
    let ciphertext = set.encrypt_batch(&context(), &items).await.unwrap();
    assert_eq!(provider.encrypt_calls(), 1);
    assert_eq!(clock.sleeps.load(Ordering::SeqCst) - before, 2);

    let before = clock.sleeps.load(Ordering::SeqCst);
    set.decrypt_batch(&context(), &ciphertext).await.unwrap();
    assert_eq!(clock.sleeps.load(Ordering::SeqCst) - before, 2);
}
