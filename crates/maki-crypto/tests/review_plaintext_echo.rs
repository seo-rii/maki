//! BUG-105: only the attach self-test looked for a provider that returns its
//! plaintext, and only for an exact echo. An endpoint that passed attach and
//! later echoed (a stub backend added behind a load balancer, a debug mode)
//! had its "ciphertext" accepted and persisted, and an echo with a tag
//! appended (`plaintext ‖ MAC`) or a nonce prepended passed even the
//! self-test. Every encrypt result is now refused when it carries its own
//! plaintext at either end, as a contract violation of that call.
//!
//! The decrypt direction had no such check: on a length-preserving profile
//! without integrity, an endpoint that echoed its request returned the stored
//! ciphertext as a unit-sized "plaintext", which reads served and a partial
//! write re-encrypted. A decrypt result that is its own ciphertext is now
//! refused as a contract violation too.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use maki_crypto::breaker::{BreakerConfig, CircuitState};
use maki_crypto::checked::{validate_decrypt_result, validate_encrypt_result, CheckedProvider};
use maki_crypto::endpoint::{DispatchConfig, EndpointSet};
use maki_crypto::retry::{RetryBudgetConfig, RetryPolicy};
use maki_crypto::selftest::provider_self_test;
use maki_crypto::{
    Capability, CiphertextUnit, CryptoCapabilities, CryptoContext, CryptoError, CryptoProvider,
    PlaintextUnit, SecretBuffer,
};
use maki_test_support::fake_provider::FakeCryptoProvider;
use maki_test_support::ManualClock;

const UNIT: usize = 256;

/// Room for a 16-byte tag or a 12-byte nonce within the declared maximum,
/// so the echoes below break no other part of the contract.
fn fake() -> FakeCryptoProvider {
    FakeCryptoProvider::new(UNIT as u32).with_overhead(32)
}

fn ctx() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0x0105),
        format_version: 1,
        crypto_compatibility_id: "test-profile-v1".to_string(),
    }
}

fn pt(unit: u64) -> PlaintextUnit {
    PlaintextUnit {
        unit_index: unit,
        data: SecretBuffer::from_slice(
            &(0..UNIT)
                .map(|i| (i as u8) ^ unit as u8)
                .collect::<Vec<_>>(),
        ),
    }
}

#[derive(Clone, Copy)]
enum Echo {
    Exact,
    WithTag,
    WithNonce,
    /// nonce ‖ plaintext ‖ tag: an integrity-only (null cipher) profile.
    Framed,
}

fn echo(item: &PlaintextUnit, shape: Echo) -> CiphertextUnit {
    let plain = item.data.expose();
    let data = match shape {
        Echo::Exact => plain.to_vec(),
        Echo::WithTag => [plain, &[0xA5; 16]].concat(),
        Echo::WithNonce => [&[0x5A; 12][..], plain].concat(),
        Echo::Framed => [&[0x5A; 12][..], plain, &[0xA5; 16]].concat(),
    };
    CiphertextUnit {
        unit_index: item.unit_index,
        data,
    }
}

async fn caps() -> CryptoCapabilities {
    fake().capabilities().await.unwrap()
}

#[tokio::test]
async fn an_encrypt_result_carrying_its_plaintext_is_a_contract_violation() {
    let caps = caps().await;
    let items = [pt(1), pt(2)];
    for shape in [Echo::Exact, Echo::WithTag, Echo::WithNonce, Echo::Framed] {
        let mut out: Vec<_> = items
            .iter()
            .map(|item| CiphertextUnit {
                unit_index: item.unit_index,
                data: vec![0x11; UNIT + 16],
            })
            .collect();
        validate_encrypt_result(&items, &out, &caps).expect("unrelated ciphertext is accepted");
        out[1] = echo(&items[1], shape);
        assert!(
            matches!(
                validate_encrypt_result(&items, &out, &caps),
                Err(CryptoError::Contract(_))
            ),
            "an echo of the plaintext was accepted as ciphertext"
        );
    }
}

/// Encrypts correctly until switched into one of the echo shapes; then it
/// "decrypts" by stripping the framing, so it round-trips perfectly. Like
/// any pass-through it can claim neither integrity nor context binding.
struct Switching {
    inner: FakeCryptoProvider,
    echo: AtomicBool,
    shape: Echo,
}

#[async_trait]
impl CryptoProvider for Switching {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        let mut caps = self.inner.capabilities().await?;
        caps.integrity = Capability::Absent;
        caps.context_binding = Capability::Absent;
        Ok(caps)
    }
    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        if self.echo.load(Ordering::SeqCst) {
            return Ok(items.iter().map(|item| echo(item, self.shape)).collect());
        }
        self.inner.encrypt_batch(context, items).await
    }
    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        if !self.echo.load(Ordering::SeqCst) {
            return self.inner.decrypt_batch(context, items).await;
        }
        Ok(items
            .iter()
            .map(|item| {
                let data = &item.data;
                let plain = match self.shape {
                    Echo::Exact => &data[..],
                    Echo::WithTag => &data[..data.len() - 16],
                    Echo::WithNonce => &data[12..],
                    Echo::Framed => &data[12..data.len() - 16],
                };
                PlaintextUnit {
                    unit_index: item.unit_index,
                    data: SecretBuffer::from_slice(plain),
                }
            })
            .collect())
    }
}

#[tokio::test]
async fn a_provider_that_starts_echoing_after_attach_is_refused_per_call() {
    for shape in [Echo::Exact, Echo::WithTag, Echo::WithNonce, Echo::Framed] {
        let provider = Arc::new(Switching {
            inner: fake(),
            echo: AtomicBool::new(false),
            shape,
        });
        let checked = CheckedProvider::new(provider.clone());
        checked.encrypt_batch(&ctx(), &[pt(3)]).await.unwrap();
        provider.echo.store(true, Ordering::SeqCst);
        assert!(matches!(
            checked.encrypt_batch(&ctx(), &[pt(3)]).await,
            Err(CryptoError::Contract(_))
        ));
    }
}

#[tokio::test]
async fn the_self_test_refuses_an_echo_with_a_tag_or_nonce() {
    for shape in [Echo::WithTag, Echo::WithNonce, Echo::Framed] {
        let provider = Switching {
            inner: fake(),
            echo: AtomicBool::new(true),
            shape,
        };
        assert!(
            provider_self_test(&provider, &ctx(), UNIT, "test-profile-v1")
                .await
                .is_err(),
            "a pass-through provider with framing passed the self-test"
        );
    }
}

/// Length-preserving and unauthenticated, like an XTS profile with
/// `max_ciphertext_size` equal to the unit size: encrypts by XOR until
/// switched into echoing its decrypt requests.
struct LengthPreserving {
    echo_decrypt: AtomicBool,
    decrypt_calls: AtomicUsize,
}

impl LengthPreserving {
    fn new(echo_decrypt: bool) -> Arc<Self> {
        Arc::new(Self {
            echo_decrypt: AtomicBool::new(echo_decrypt),
            decrypt_calls: AtomicUsize::new(0),
        })
    }
}

fn xor(data: &[u8]) -> Vec<u8> {
    data.iter().map(|b| b ^ 0xA5).collect()
}

#[async_trait]
impl CryptoProvider for LengthPreserving {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        let mut caps = fake().capabilities().await?;
        caps.max_ciphertext_size = UNIT as u32;
        caps.integrity = Capability::Absent;
        caps.context_binding = Capability::Absent;
        Ok(caps)
    }
    async fn encrypt_batch(
        &self,
        _context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        Ok(items
            .iter()
            .map(|item| CiphertextUnit {
                unit_index: item.unit_index,
                data: xor(item.data.expose()),
            })
            .collect())
    }
    async fn decrypt_batch(
        &self,
        _context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        self.decrypt_calls.fetch_add(1, Ordering::SeqCst);
        let echo = self.echo_decrypt.load(Ordering::SeqCst);
        Ok(items
            .iter()
            .map(|item| PlaintextUnit {
                unit_index: item.unit_index,
                data: if echo {
                    SecretBuffer::from_slice(&item.data)
                } else {
                    SecretBuffer::from_slice(&xor(&item.data))
                },
            })
            .collect())
    }
}

#[tokio::test]
async fn a_decrypt_result_that_is_its_ciphertext_is_a_contract_violation() {
    let caps = caps().await;
    let items: Vec<_> = [pt(1), pt(2)]
        .iter()
        .map(|item| CiphertextUnit {
            unit_index: item.unit_index,
            data: xor(item.data.expose()),
        })
        .collect();
    let mut out = vec![pt(1), pt(2)];
    validate_decrypt_result(&items, &out, &caps).expect("a real decrypt is accepted");
    out[1] = PlaintextUnit {
        unit_index: 2,
        data: SecretBuffer::from_slice(&items[1].data),
    };
    let error = validate_decrypt_result(&items, &out, &caps)
        .expect_err("a decrypt that echoed its ciphertext was accepted");
    assert!(matches!(error, CryptoError::Contract(_)), "{error}");
    assert!(error.to_string().contains("result 1"), "{error}");
}

#[tokio::test]
async fn a_provider_that_starts_echoing_decrypts_after_attach_is_refused_per_call() {
    let provider = LengthPreserving::new(false);
    let checked = CheckedProvider::pinned(provider.clone(), UNIT as u32);
    let cts = checked
        .encrypt_batch(&ctx(), &[pt(3), pt(4)])
        .await
        .unwrap();
    let pts = checked.decrypt_batch(&ctx(), &cts).await.unwrap();
    assert_eq!(pts[0].data.expose(), pt(3).data.expose());
    provider.echo_decrypt.store(true, Ordering::SeqCst);
    let result = checked.decrypt_batch(&ctx(), &cts).await;
    assert!(
        matches!(result, Err(CryptoError::Contract(_))),
        "the stored ciphertext was served as plaintext"
    );
}

/// In an endpoint set the echo is charged to the endpoint that answered, and
/// the read is served by another: an echoed decrypt no longer counts as a
/// success that resets the echoing endpoint's breaker.
#[tokio::test]
async fn an_endpoint_that_echoes_its_decrypts_is_charged_and_failed_over() {
    let echoing = LengthPreserving::new(true);
    let healthy = LengthPreserving::new(false);
    let set = EndpointSet::new(
        vec![
            ("echoing".into(), echoing.clone() as Arc<dyn CryptoProvider>),
            ("healthy".into(), healthy.clone() as Arc<dyn CryptoProvider>),
        ],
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
                failure_threshold: 1,
                open_initial: Duration::from_secs(30),
                open_max: Duration::from_secs(30),
                half_open_max_requests: 1,
                success_threshold: 1,
            },
            global_max_inflight_batches: 2,
            global_max_inflight_bytes: 4096,
            per_endpoint_max_inflight: 1,
            per_endpoint_max_bytes: 4096,
            max_attempts: None,
            max_operation_time: None,
            retry_safe: true,
            validation_interval: Duration::from_secs(30),
        },
        Arc::new(ManualClock::new()),
    );
    let input = [pt(5), pt(6)];
    let cts = healthy.encrypt_batch(&ctx(), &input).await.unwrap();
    for _ in 0..4 {
        let pts = set.decrypt_batch(&ctx(), &cts).await.unwrap();
        for (actual, expected) in pts.iter().zip(&input) {
            assert_eq!(
                actual.data.expose(),
                expected.data.expose(),
                "the stored ciphertext was served as plaintext"
            );
        }
    }
    assert_eq!(echoing.decrypt_calls.load(Ordering::SeqCst), 1);
    assert_eq!(healthy.decrypt_calls.load(Ordering::SeqCst), 4);
    assert_eq!(set.endpoint_states()[0].1, CircuitState::Open);
    assert_eq!(set.endpoint_states()[1].1, CircuitState::Closed);
}
