//! An endpoint that returns from an outage proves itself before it serves.
//!
//! Attach validates every endpoint (its self-test, the volume's key canary,
//! the cross-endpoint check), but an endpoint whose circuit later opened may
//! come back as something else: redeployed with another key, or a load
//! balancer now pointing at another backend. Re-admitted on breaker success
//! alone, it acknowledged writes under a key its peers do not hold, which
//! then failed as `Integrity` through every peer, and a lone endpoint mixed
//! two keys in one volume. A set with a validator therefore validates an
//! endpoint again once its circuit has opened, before it takes a volume
//! request: against a validated, admitting peer when one exists, otherwise
//! on its own (both validation views are of the candidate itself), where
//! the key canary is the evidence. Proof of another contract excludes it
//! for the life of the set; with no endpoint left that can serve, a request
//! fails as `ProviderFatal` instead of waiting for one.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use maki_crypto::breaker::{BreakerConfig, CircuitState};
use maki_crypto::endpoint::{DispatchConfig, EndpointSet, EndpointStatus, EndpointValidator};
use maki_crypto::retry::{RetryBudgetConfig, RetryPolicy};
use maki_crypto::selftest::{cross_endpoint_self_test, provider_self_test};
use maki_crypto::{
    CiphertextUnit, CryptoCapabilities, CryptoContext, CryptoError, CryptoProvider, ErrorClass,
    PlaintextUnit, SecretBuffer,
};
use maki_test_support::fake_provider::FakeCryptoProvider;
use maki_test_support::ManualClock;

const U: usize = 256;
/// Serving requests use unit indices from here on; validation probes use
/// small ones.
const SERVING: u64 = 1 << 20;
const CANARY_UNIT: u64 = 7;
const OPEN: Duration = Duration::from_secs(1);
const OTHER_KEY: u64 = 0xbad_cafe;

fn ctx() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0x7e_7012),
        format_version: 3,
        crypto_compatibility_id: "test-profile-v1".into(),
    }
}

/// One pass per operation, so a failed request returns instead of backing
/// off on the manual clock.
fn cfg() -> DispatchConfig {
    DispatchConfig {
        retry: RetryPolicy {
            initial_delay: Duration::from_millis(10),
            max_delay: Duration::from_millis(100),
        },
        budget: RetryBudgetConfig {
            retry_ratio: 1.0,
            burst: 16,
            min_probe_per_sec: 1.0,
        },
        breaker: BreakerConfig {
            failure_threshold: 2,
            open_initial: OPEN,
            open_max: Duration::from_secs(8),
            half_open_max_requests: 2,
            success_threshold: 2,
        },
        global_max_inflight_batches: 8,
        global_max_inflight_bytes: 1 << 20,
        per_endpoint_max_inflight: 4,
        per_endpoint_max_bytes: 1 << 20,
        max_attempts: Some(1),
        max_operation_time: None,
        retry_safe: true,
        validation_interval: OPEN,
    }
}

fn fake() -> FakeCryptoProvider {
    FakeCryptoProvider::new(U as u32)
}

fn pt(unit: u64) -> PlaintextUnit {
    PlaintextUnit {
        unit_index: unit,
        data: SecretBuffer::from_slice(&[(unit as u8) ^ 0x3c; U]),
    }
}

/// An endpoint that can go down and come back with another backend.
struct Backend {
    current: Mutex<Arc<FakeCryptoProvider>>,
    down: AtomicBool,
    served: Mutex<Vec<u64>>,
}

impl Backend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            current: Mutex::new(Arc::new(fake())),
            down: AtomicBool::new(false),
            served: Mutex::new(Vec::new()),
        })
    }

    fn provider(&self) -> Result<Arc<FakeCryptoProvider>, CryptoError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(CryptoError::Retryable("connection refused".into()));
        }
        Ok(self.current.lock().unwrap().clone())
    }

    fn note(&self, units: impl Iterator<Item = u64>) {
        self.served
            .lock()
            .unwrap()
            .extend(units.filter(|unit| *unit >= SERVING));
    }

    fn served(&self) -> Vec<u64> {
        self.served.lock().unwrap().clone()
    }

    fn go_down(&self) {
        self.down.store(true, Ordering::SeqCst);
    }

    /// Back from the outage, as `provider`.
    fn come_back(&self, provider: FakeCryptoProvider) {
        *self.current.lock().unwrap() = Arc::new(provider);
        self.down.store(false, Ordering::SeqCst);
    }
}

#[async_trait]
impl CryptoProvider for Backend {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        // The set caches the contract at attach; answer while down too.
        let provider = self.current.lock().unwrap().clone();
        provider.capabilities().await
    }

    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        let provider = self.provider()?;
        let out = provider.encrypt_batch(context, items).await?;
        self.note(items.iter().map(|item| item.unit_index));
        Ok(out)
    }

    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        let provider = self.provider()?;
        let out = provider.decrypt_batch(context, items).await?;
        self.note(items.iter().map(|item| item.unit_index));
        Ok(out)
    }
}

/// The daemon's validator: the candidate's self-test, the decrypt of the
/// volume's key canary, then the cross-endpoint check.
fn validator(runs: Arc<AtomicUsize>, canary: Vec<u8>) -> EndpointValidator {
    Arc::new(move |reference, candidate, context| {
        runs.fetch_add(1, Ordering::SeqCst);
        let canary = canary.clone();
        Box::pin(async move {
            provider_self_test(
                candidate.as_ref(),
                &context,
                U,
                &context.crypto_compatibility_id,
            )
            .await?;
            let plain = candidate
                .decrypt_batch(
                    &context,
                    &[CiphertextUnit {
                        unit_index: CANARY_UNIT,
                        data: canary,
                    }],
                )
                .await
                .map_err(|error| match error {
                    CryptoError::Integrity(reason) => CryptoError::ProviderFatal(format!(
                        "endpoint does not match the volume key canary: {reason}"
                    )),
                    other => other,
                })?;
            if plain[0].data != pt(CANARY_UNIT).data {
                return Err(CryptoError::ProviderFatal(
                    "endpoint does not match the volume key canary".into(),
                ));
            }
            cross_endpoint_self_test(reference.as_ref(), candidate.as_ref(), &context, U).await
        })
    })
}

/// A set of attach-validated endpoints whose validator checks the canary
/// that attach established under the volume's key.
async fn set_of(
    backends: &[(&str, &Arc<Backend>)],
    runs: &Arc<AtomicUsize>,
    clock: &Arc<ManualClock>,
) -> EndpointSet {
    let canary = fake()
        .encrypt_batch(&ctx(), &[pt(CANARY_UNIT)])
        .await
        .unwrap()
        .remove(0)
        .data;
    EndpointSet::with_quarantine(
        backends
            .iter()
            .map(|(name, backend)| {
                (
                    name.to_string(),
                    (*backend).clone() as Arc<dyn CryptoProvider>,
                    true,
                )
            })
            .collect(),
        Some(validator(runs.clone(), canary)),
        cfg(),
        clock.clone(),
    )
}

async fn settle() {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
}

fn status(set: &EndpointSet, name: &str) -> EndpointStatus {
    set.endpoint_status()
        .into_iter()
        .find(|status| status.name == name)
        .unwrap()
}

async fn encrypt(set: &EndpointSet, unit: &mut u64) -> Result<(), CryptoError> {
    *unit += 1;
    let request = pt(*unit);
    let out = set
        .encrypt_batch(&ctx(), std::slice::from_ref(&request))
        .await?;
    // Whatever the set acknowledges must decrypt under the volume's key.
    let back = fake()
        .decrypt_batch(&ctx(), &out)
        .await
        .unwrap_or_else(|error| {
            panic!("unit {} was acknowledged under another key: {error}", *unit)
        });
    assert_eq!(back[0].data, request.data);
    Ok(())
}

/// Fail requests until every circuit in `names` is open.
async fn open_circuits(set: &EndpointSet, names: &[&str], unit: &mut u64) {
    for _ in 0..8 {
        if names
            .iter()
            .all(|name| status(set, name).circuit == CircuitState::Open)
        {
            return;
        }
        let _ = encrypt(set, unit).await;
    }
    panic!("circuits did not open: {:?}", set.endpoint_status());
}

#[tokio::test(flavor = "current_thread")]
async fn a_lone_endpoint_back_with_another_key_never_serves_the_volume_again() {
    let clock = Arc::new(ManualClock::new());
    let runs = Arc::new(AtomicUsize::new(0));
    let only = Backend::new();
    let set = set_of(&[("only", &only)], &runs, &clock).await;
    let mut unit = SERVING;
    encrypt(&set, &mut unit).await.unwrap();

    only.go_down();
    open_circuits(&set, &["only"], &mut unit).await;
    only.come_back(fake().with_key(OTHER_KEY));
    let before = only.served().len();
    clock.advance(OPEN);

    let mut last = None;
    for _ in 0..8 {
        last = encrypt(&set, &mut unit).await.err();
        settle().await;
    }
    assert_eq!(
        &only.served()[before..],
        &[] as &[u64],
        "the endpoint served the volume before it proved its key"
    );
    assert!(runs.load(Ordering::SeqCst) >= 1, "never validated again");
    assert!(status(&set, "only").rejected, "{:?}", status(&set, "only"));
    let last = last.expect("requests must fail");
    assert_eq!(last.class(), ErrorClass::ProviderFatal, "{last}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_lone_endpoint_back_with_its_key_serves_again_after_its_canary() {
    let clock = Arc::new(ManualClock::new());
    let runs = Arc::new(AtomicUsize::new(0));
    let only = Backend::new();
    let set = set_of(&[("only", &only)], &runs, &clock).await;
    let mut unit = SERVING;
    encrypt(&set, &mut unit).await.unwrap();
    assert_eq!(runs.load(Ordering::SeqCst), 0);

    only.go_down();
    open_circuits(&set, &["only"], &mut unit).await;
    assert!(
        !status(&set, "only").validated,
        "{:?}",
        status(&set, "only")
    );
    only.come_back(fake());
    clock.advance(OPEN);

    let mut served = false;
    for _ in 0..8 {
        if encrypt(&set, &mut unit).await.is_ok() {
            served = true;
            break;
        }
        settle().await;
    }
    assert!(served, "{:?}", set.endpoint_status());
    assert_eq!(runs.load(Ordering::SeqCst), 1);
    let back = status(&set, "only");
    assert!(back.validated && !back.rejected, "{back:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn an_endpoint_back_with_another_key_is_excluded_while_its_peer_serves() {
    let clock = Arc::new(ManualClock::new());
    let runs = Arc::new(AtomicUsize::new(0));
    let first = Backend::new();
    let peer = Backend::new();
    let set = set_of(&[("first", &first), ("peer", &peer)], &runs, &clock).await;
    let mut unit = SERVING;

    first.go_down();
    open_circuits(&set, &["first"], &mut unit).await;
    first.come_back(fake().with_key(OTHER_KEY));
    let before = first.served().len();
    clock.advance(OPEN);

    for _ in 0..8 {
        // The peer serves every request meanwhile.
        encrypt(&set, &mut unit).await.unwrap();
        settle().await;
    }
    assert_eq!(&first.served()[before..], &[] as &[u64]);
    assert_eq!(runs.load(Ordering::SeqCst), 1);
    assert!(
        status(&set, "first").rejected,
        "{:?}",
        status(&set, "first")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn endpoints_whose_circuits_all_opened_validate_on_their_own() {
    let clock = Arc::new(ManualClock::new());
    let runs = Arc::new(AtomicUsize::new(0));
    let a = Backend::new();
    let b = Backend::new();
    let set = set_of(&[("a", &a), ("b", &b)], &runs, &clock).await;
    let mut unit = SERVING;

    a.go_down();
    b.go_down();
    open_circuits(&set, &["a", "b"], &mut unit).await;
    a.come_back(fake());
    b.come_back(fake().with_key(OTHER_KEY));
    let before = b.served().len();
    clock.advance(OPEN);

    let mut served = 0;
    for _ in 0..8 {
        served += usize::from(encrypt(&set, &mut unit).await.is_ok());
        settle().await;
    }
    assert!(served > 0, "{:?}", set.endpoint_status());
    assert_eq!(&b.served()[before..], &[] as &[u64]);
    assert!(status(&set, "a").validated, "{:?}", status(&set, "a"));
    assert!(status(&set, "b").rejected, "{:?}", status(&set, "b"));
}
