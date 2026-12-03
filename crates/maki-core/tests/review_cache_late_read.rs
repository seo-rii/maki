//! A read snapshots `(unit, sequence)` under the volume lock, lets it go
//! and decrypts. A write or trim of the unit meanwhile invalidates its
//! cache entry, and the read then cached the dead version's plaintext after
//! the invalidation: an entry no lookup can hit (sequences are not reused),
//! which nothing removed but LRU pressure or a later write of the unit. A
//! trimmed unit is never looked up in the cache again, so its discarded
//! plaintext stayed page-locked past its TTL, possibly until detach.
//!
//! The read must still return the snapshot it took, and a read that no
//! write overtook must still be cached.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use maki_core::engine::{CheckpointPolicy, Engine, EngineCacheConfig, EngineOptions};
use maki_crypto::{
    CiphertextUnit, CryptoCapabilities, CryptoContext, CryptoError, CryptoProvider, PlaintextUnit,
};
use maki_format::{geometry::Geometry, init, superblock::Superblock};
use maki_test_support::{CrashableBacking, FakeCryptoProvider, ManualClock};
use tokio::sync::Notify;

const UNIT: u32 = 1024;

/// Holds the next decryption until released.
struct GatedDecrypt {
    inner: FakeCryptoProvider,
    armed: AtomicBool,
    entered: Notify,
    release: Notify,
}

#[async_trait]
impl CryptoProvider for GatedDecrypt {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        self.inner.capabilities().await
    }
    async fn encrypt_batch(
        &self,
        ctx: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        self.inner.encrypt_batch(ctx, items).await
    }
    async fn decrypt_batch(
        &self,
        ctx: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        if self.armed.swap(false, Ordering::SeqCst) {
            self.entered.notify_one();
            self.release.notified().await;
        }
        self.inner.decrypt_batch(ctx, items).await
    }
}

async fn fixture(verify_on_hit: bool) -> (Arc<GatedDecrypt>, Engine) {
    let backing = Arc::new(CrashableBacking::new().with_tearing(512));
    init::create_volume_with_discard(
        backing.as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: uuid::Uuid::from_u128(0x1a7e),
            provider_type: "fake".into(),
            crypto_compatibility_id: "test-profile-v1".into(),
            key_identity: "k".into(),
            geometry: Geometry::compute(512, UNIT, 512, UNIT + 8, 64 * 1024, 16 * 1024).unwrap(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    let provider = Arc::new(GatedDecrypt {
        inner: FakeCryptoProvider::new(UNIT),
        armed: AtomicBool::new(false),
        entered: Notify::new(),
        release: Notify::new(),
    });
    let engine = Engine::attach(
        backing.process(),
        provider.clone() as Arc<dyn CryptoProvider>,
        EngineOptions {
            checkpoint: CheckpointPolicy {
                journal_high_watermark_bytes: u64::MAX,
                emergency_reserve_bytes: 0,
                low_space_checkpoint_bytes: 0,
                interval: Duration::from_secs(1 << 30),
                ..Default::default()
            },
            cache: Some(EngineCacheConfig {
                max_bytes: 64 * 1024,
                ttl: Duration::from_secs(3600),
                verify_on_hit,
            }),
            clock: Some(Arc::new(ManualClock::new())),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(engine.can_trim());
    (provider, engine)
}

#[derive(Clone, Copy, Debug)]
enum Meanwhile {
    Nothing,
    OverwriteUnit,
    TrimUnit,
    WriteOtherUnit,
}

/// Read unit 0 with its decryption held while `meanwhile` runs; return the
/// cached entries and bytes afterwards.
async fn read_across(meanwhile: Meanwhile, verify_on_hit: bool) -> (usize, u64) {
    let (provider, engine) = fixture(verify_on_hit).await;
    engine.write(0, &[1; UNIT as usize], true).await.unwrap();
    engine.checkpoint().await.unwrap();
    assert_eq!(engine.monitoring_snapshot().cache.unwrap().entries, 0);

    provider.armed.store(true, Ordering::SeqCst);
    let reader = {
        let engine = engine.clone();
        tokio::spawn(async move { engine.read(0, UNIT as usize).await })
    };
    provider.entered.notified().await;
    match meanwhile {
        Meanwhile::Nothing => {}
        Meanwhile::OverwriteUnit => engine.write(0, &[2; UNIT as usize], true).await.unwrap(),
        Meanwhile::TrimUnit => engine.trim(0, UNIT as usize, true).await.unwrap(),
        Meanwhile::WriteOtherUnit => {
            engine
                .write(u64::from(UNIT), &[3; UNIT as usize], true)
                .await
                .unwrap();
        }
    }
    provider.release.notify_one();
    assert_eq!(
        reader.await.unwrap().unwrap(),
        vec![1; UNIT as usize],
        "{meanwhile:?}: the read returns the version it snapshotted"
    );
    let expected = match meanwhile {
        Meanwhile::TrimUnit => vec![0; UNIT as usize],
        Meanwhile::OverwriteUnit => vec![2; UNIT as usize],
        Meanwhile::Nothing | Meanwhile::WriteOtherUnit => vec![1; UNIT as usize],
    };
    let stats = engine.monitoring_snapshot().cache.unwrap();
    // The follow-up read checks the data; it may cache the new version.
    assert_eq!(engine.read(0, UNIT as usize).await.unwrap(), expected);
    (stats.entries, stats.bytes)
}

#[tokio::test]
async fn a_read_overtaken_by_an_overwrite_caches_nothing() {
    for verify_on_hit in [false, true] {
        assert_eq!(
            read_across(Meanwhile::OverwriteUnit, verify_on_hit).await,
            (0, 0),
            "verify_on_hit={verify_on_hit}: the overwritten version's plaintext was cached"
        );
    }
}

#[tokio::test]
async fn a_read_overtaken_by_a_trim_caches_nothing() {
    for verify_on_hit in [false, true] {
        assert_eq!(
            read_across(Meanwhile::TrimUnit, verify_on_hit).await,
            (0, 0),
            "verify_on_hit={verify_on_hit}: the trimmed unit's plaintext was cached"
        );
    }
}

#[tokio::test]
async fn a_read_no_write_of_its_unit_overtook_is_still_cached() {
    for meanwhile in [Meanwhile::Nothing, Meanwhile::WriteOtherUnit] {
        let (entries, bytes) = read_across(meanwhile, false).await;
        assert_eq!(entries, 1, "{meanwhile:?}");
        assert!(bytes >= u64::from(UNIT), "{meanwhile:?}");
    }
}
