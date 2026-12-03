//! The scheduler's queued ciphertext is counted apart from its queued
//! plaintext: `limits.max_ciphertext_bytes` bounds the decrypt lane alone,
//! and `maki_ciphertext_bytes` reports what that limit bounds.

use std::sync::Arc;
use std::time::Duration;

use maki_crypto::scheduler::{BatchScheduler, SchedulerConfig};
use maki_crypto::{CryptoContext, CryptoProvider, PlaintextUnit, SecretBuffer};
use maki_test_support::fake_provider::FakeCryptoProvider;
use maki_test_support::ManualClock;

const UNIT: u32 = 64;

fn context() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(40),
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
async fn queued_ciphertext_is_counted_apart_from_queued_plaintext() {
    let clock = Arc::new(ManualClock::new());
    let provider = Arc::new(FakeCryptoProvider::new(UNIT));
    let ciphertext = provider
        .encrypt_batch(
            &context(),
            &[PlaintextUnit {
                unit_index: 3,
                data: SecretBuffer::zeroed(UNIT as usize),
            }],
        )
        .await
        .unwrap();
    let ciphertext_bytes = ciphertext[0].data.len() as u64;
    assert_ne!(ciphertext_bytes, u64::from(UNIT));
    // Groups wait for a second request until `max_wait`, so both stay queued.
    let scheduler = Arc::new(BatchScheduler::new(
        provider.clone(),
        SchedulerConfig {
            target_items: 2,
            max_wait: Duration::from_secs(60),
            ..SchedulerConfig::default()
        },
        clock.clone(),
    ));
    let encrypt = {
        let scheduler = scheduler.clone();
        tokio::spawn(async move {
            scheduler
                .encrypt_batch(
                    &context(),
                    &[PlaintextUnit {
                        unit_index: 1,
                        data: SecretBuffer::zeroed(UNIT as usize),
                    }],
                )
                .await
        })
    };
    let decrypt = {
        let scheduler = scheduler.clone();
        tokio::spawn(async move { scheduler.decrypt_batch(&context(), &ciphertext).await })
    };
    settle().await;
    let stats = scheduler.stats();
    assert_eq!(stats.pending(), (2, u64::from(UNIT) + ciphertext_bytes));
    assert_eq!(stats.pending_ciphertext_bytes(), ciphertext_bytes);

    clock.advance(Duration::from_secs(60));
    settle().await;
    encrypt.await.unwrap().unwrap();
    decrypt.await.unwrap().unwrap();
    assert_eq!(stats.pending(), (0, 0));
    assert_eq!(stats.pending_ciphertext_bytes(), 0);
}

#[tokio::test]
async fn a_cancelled_decrypt_releases_its_queued_ciphertext() {
    let clock = Arc::new(ManualClock::new());
    let provider = Arc::new(FakeCryptoProvider::new(UNIT));
    let ciphertext = provider
        .encrypt_batch(
            &context(),
            &[PlaintextUnit {
                unit_index: 5,
                data: SecretBuffer::zeroed(UNIT as usize),
            }],
        )
        .await
        .unwrap();
    let scheduler = Arc::new(BatchScheduler::new(
        provider.clone(),
        SchedulerConfig {
            target_items: 2,
            max_wait: Duration::from_secs(60),
            ..SchedulerConfig::default()
        },
        clock.clone(),
    ));
    let decrypt = {
        let scheduler = scheduler.clone();
        tokio::spawn(async move { scheduler.decrypt_batch(&context(), &ciphertext).await })
    };
    settle().await;
    assert_ne!(scheduler.stats().pending_ciphertext_bytes(), 0);
    decrypt.abort();
    assert!(decrypt.await.unwrap_err().is_cancelled());
    settle().await;
    assert_eq!(scheduler.stats().pending_ciphertext_bytes(), 0);
    assert_eq!(scheduler.stats().pending(), (0, 0));
}
