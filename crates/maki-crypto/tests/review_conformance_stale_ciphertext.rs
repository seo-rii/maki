//! The conformance suite's statelessness probe must decrypt the *earlier*
//! ciphertext of a unit after the unit was encrypted again. Maki reads an
//! older ciphertext of a unit after a newer one exists (the latest-durable
//! overlay version, recovery after a crash lost the newer slot write), so a
//! provider whose re-encryption replaces per-unit state (a server-side nonce
//! or key version) must fail conformance. Decrypting only the newer
//! ciphertext, as the probe once did, passed such a provider.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use maki_crypto::selftest::{provider_conformance, provider_self_test};
use maki_crypto::{
    CiphertextUnit, CryptoCapabilities, CryptoContext, CryptoError, CryptoProvider, PlaintextUnit,
};
use maki_test_support::fake_provider::FakeCryptoProvider;

const UNIT: usize = 256;
const PROFILE: &str = "test-profile-v1";

/// A provider that keeps a key version per unit: every encryption of a unit
/// starts a new version, and only the newest version decrypts correctly.
struct PerUnitVersion {
    inner: FakeCryptoProvider,
    versions: Mutex<HashMap<u64, u8>>,
}

impl PerUnitVersion {
    fn new(integrity: bool) -> Self {
        Self {
            inner: FakeCryptoProvider::new(UNIT as u32).with_integrity_check(integrity),
            versions: Mutex::new(HashMap::new()),
        }
    }
}

/// The first byte of the encrypted body (after the fake's 8-byte header).
const VERSIONED_BYTE: usize = 8;

#[async_trait]
impl CryptoProvider for PerUnitVersion {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        self.inner.capabilities().await
    }

    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        let mut out = self.inner.encrypt_batch(context, items).await?;
        let mut versions = self.versions.lock().unwrap();
        for ct in &mut out {
            let version = versions.entry(ct.unit_index).or_insert(0);
            *version = version.wrapping_add(1).max(1);
            ct.data[VERSIONED_BYTE] ^= *version;
        }
        Ok(out)
    }

    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        let current: Vec<CiphertextUnit> = {
            let versions = self.versions.lock().unwrap();
            items
                .iter()
                .map(|ct| {
                    let mut data = ct.data.clone();
                    data[VERSIONED_BYTE] ^= versions.get(&ct.unit_index).copied().unwrap_or(0);
                    CiphertextUnit {
                        unit_index: ct.unit_index,
                        data,
                    }
                })
                .collect()
        };
        self.inner.decrypt_batch(context, &current).await
    }
}

fn context() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0x5747),
        format_version: 1,
        crypto_compatibility_id: PROFILE.into(),
    }
}

async fn refuses_per_unit_state(integrity: bool) {
    // The attach self-test never encrypts a unit twice, so it passes; the
    // conformance suite is where this provider must be refused.
    provider_self_test(&PerUnitVersion::new(integrity), &context(), UNIT, PROFILE)
        .await
        .expect("the provider round-trips every unit encrypted once");
    let result =
        provider_conformance(&PerUnitVersion::new(integrity), &context(), UNIT, PROFILE).await;
    match result {
        Err(CryptoError::ProviderFatal(message)) => assert!(
            message.contains("earlier ciphertext"),
            "unexpected refusal: {message}"
        ),
        other => panic!(
            "a provider whose re-encryption invalidates the earlier ciphertext passed \
             conformance (integrity {integrity}): {other:?}"
        ),
    }
}

#[tokio::test]
async fn an_earlier_ciphertext_that_fails_integrity_after_reencryption_fails_conformance() {
    refuses_per_unit_state(true).await;
}

#[tokio::test]
async fn an_earlier_ciphertext_that_decrypts_wrongly_after_reencryption_fails_conformance() {
    refuses_per_unit_state(false).await;
}

#[tokio::test]
async fn a_stateless_provider_still_passes_conformance() {
    provider_conformance(
        &FakeCryptoProvider::new(UNIT as u32),
        &context(),
        UNIT,
        PROFILE,
    )
    .await
    .expect("a stateless provider conforms");
}
