//! One function decides what decrypting a volume's key canary proves about
//! a provider: the attach check and the daemon's endpoint validator both
//! read its outcome and only map it to their own errors.

use std::sync::Arc;

use maki_backing::MemBacking;
use maki_core::engine::{check_key_canary, decrypt_key_canary, AttachError, KeyCanaryDecrypt};
use maki_core::volume::{Volume, VolumeOptions};
use maki_crypto::checked::CheckedProvider;
use maki_crypto::{CryptoContext, CryptoError, CryptoProvider, PlaintextUnit, SecretBuffer};
use maki_format::canary::{canary_plaintext, KeyCanary, CANARY_UNIT_INDEX};
use maki_format::{geometry::Geometry, init, superblock::Superblock};
use maki_test_support::fake_provider::FakeCryptoProvider;

const UNIT: usize = 512;

fn context() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0xca_17a7_dec7),
        format_version: 1,
        crypto_compatibility_id: "test-profile-v1".to_string(),
    }
}

fn provider(key: u64, integrity: bool) -> Arc<FakeCryptoProvider> {
    Arc::new(
        FakeCryptoProvider::new(UNIT as u32)
            .with_key(key)
            .with_integrity_check(integrity),
    )
}

fn checked(provider: &Arc<FakeCryptoProvider>) -> CheckedProvider {
    CheckedProvider::pinned(provider.clone() as Arc<dyn CryptoProvider>, UNIT as u32)
}

/// The volume's key canary as a provider holding `key` encrypts it.
async fn canary(key: u64) -> KeyCanary {
    let context = context();
    let ciphertext = provider(key, true)
        .encrypt_batch(
            &context,
            &[PlaintextUnit {
                unit_index: CANARY_UNIT_INDEX,
                data: SecretBuffer::from_vec(canary_plaintext(&context.volume_uuid, UNIT)),
            }],
        )
        .await
        .unwrap()
        .remove(0);
    KeyCanary {
        generation: 0,
        volume_uuid: context.volume_uuid,
        unit_index: CANARY_UNIT_INDEX,
        ciphertext: ciphertext.data,
    }
}

async fn decrypt(provider: &Arc<FakeCryptoProvider>, canary: &KeyCanary) -> KeyCanaryDecrypt {
    decrypt_key_canary(&checked(provider), &context(), UNIT, canary).await
}

#[tokio::test]
async fn attach_refuses_a_context_for_a_different_volume_before_using_the_provider() {
    let context = context();
    let backing = Arc::new(MemBacking::new());
    init::create_volume(
        backing.as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: context.volume_uuid,
            provider_type: "fake".into(),
            crypto_compatibility_id: context.crypto_compatibility_id.clone(),
            key_identity: "k".into(),
            geometry: Geometry::compute(512, UNIT as u32, 512, 520, 4096, 4096).unwrap(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    let volume = Arc::new(Volume::recover(backing, VolumeOptions::default()).unwrap());
    let context = CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(7),
        ..context
    };
    let endpoint = provider(1, true);

    let result = check_key_canary(volume, &checked(&endpoint), &context, true).await;

    assert!(
        matches!(result, Err(AttachError::IdentityMismatch(_))),
        "{result:?}"
    );
    assert_eq!(endpoint.encrypt_calls(), 0);
    assert_eq!(endpoint.decrypt_calls(), 0);
}

#[tokio::test]
async fn the_volume_key_decrypts_the_canary_to_its_plaintext() {
    let outcome = decrypt(&provider(1, true), &canary(1).await).await;
    assert!(matches!(outcome, KeyCanaryDecrypt::Matches), "{outcome:?}");
}

#[tokio::test]
async fn another_key_with_integrity_refuses_to_authenticate_the_canary() {
    let outcome = decrypt(&provider(2, true), &canary(1).await).await;
    assert!(
        matches!(
            outcome,
            KeyCanaryDecrypt::Unauthenticated(CryptoError::Integrity(_))
        ),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn another_key_without_integrity_decrypts_another_plaintext() {
    let outcome = decrypt(&provider(2, false), &canary(1).await).await;
    assert!(
        matches!(outcome, KeyCanaryDecrypt::WrongPlaintext),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn a_canary_of_another_volume_or_unit_is_refused_before_any_decrypt() {
    let mut foreign_volume = canary(1).await;
    foreign_volume.volume_uuid = uuid::Uuid::from_u128(7);
    let mut foreign_unit = canary(1).await;
    foreign_unit.unit_index = 0;
    for record in [foreign_volume, foreign_unit] {
        let endpoint = provider(1, true);
        let outcome = decrypt(&endpoint, &record).await;
        assert!(
            matches!(outcome, KeyCanaryDecrypt::Foreign(_)),
            "{outcome:?}"
        );
        assert_eq!(endpoint.decrypt_calls(), 0);
    }
}

#[tokio::test]
async fn a_transport_failure_is_told_from_a_refusal() {
    let canary = canary(1).await;
    for error in [
        CryptoError::Retryable("reset".into()),
        CryptoError::Throttled("429".into()),
        CryptoError::EndpointFatal("tls".into()),
    ] {
        let endpoint = provider(1, true);
        endpoint.fail_next([error]);
        let outcome = decrypt(&endpoint, &canary).await;
        assert!(
            matches!(outcome, KeyCanaryDecrypt::Failed(_)),
            "{outcome:?}"
        );
    }
    for error in [
        CryptoError::NonRetryableRequest("bad".into()),
        CryptoError::ProviderFatal("gone".into()),
        CryptoError::Contract("count".into()),
    ] {
        let endpoint = provider(1, true);
        endpoint.fail_next([error]);
        let outcome = decrypt(&endpoint, &canary).await;
        assert!(
            matches!(outcome, KeyCanaryDecrypt::Refused(_)),
            "{outcome:?}"
        );
    }
}
