//! Phase 10 — engine-level cache behavior, growth, and metrics (SPEC §52).

use std::io;
use std::sync::Arc;

use uuid::Uuid;

use maki_backing::Backing;
use maki_core::engine::{CheckpointPolicy, Engine, EngineCacheConfig, EngineOptions};
use maki_core::volume::VolumeOptions;
use maki_format::geometry::Geometry;
use maki_format::init;
use maki_format::superblock::Superblock;
use maki_test_support::crash_backing::FaultOp;
use maki_test_support::failpoints;
use maki_test_support::fake_provider::FakeCryptoProvider;
use maki_test_support::CrashableBacking;

const UNIT: u32 = 1024;
// Small shards so growth creates many.
const SHARD: u64 = 8 * UNIT as u64;
const DEVICE_SIZE: u64 = 256 * UNIT as u64;

fn superblock() -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: Uuid::from_u128(0xCA),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: Geometry::compute(512, UNIT, 512, UNIT + 8, DEVICE_SIZE, SHARD).unwrap(),
        format_version: 1,
        created_unix: 0,
    }
}

async fn engine_with_cache(
    backing: &Arc<CrashableBacking>,
    provider: Arc<FakeCryptoProvider>,
    cache: Option<EngineCacheConfig>,
) -> Engine {
    if !backing.exists("superblock.a").unwrap() {
        init::create_volume(backing.as_ref(), superblock()).unwrap();
    }
    Engine::attach(
        backing.process(),
        provider,
        EngineOptions {
            volume: VolumeOptions::default(),
            cache,
            checkpoint: CheckpointPolicy {
                emergency_reserve_bytes: 0,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap()
}

fn read_cache() -> Option<EngineCacheConfig> {
    Some(EngineCacheConfig {
        max_bytes: 1 << 20,
        ttl: std::time::Duration::from_secs(30),
        verify_on_hit: false,
    })
}

// ---------- versioned cache behavior ----------

#[tokio::test]
async fn cached_reads_skip_the_provider() {
    let backing = Arc::new(CrashableBacking::new());
    let provider = Arc::new(FakeCryptoProvider::new(UNIT));
    let engine = engine_with_cache(&backing, provider.clone(), read_cache()).await;

    engine
        .write(0, &vec![0x42; UNIT as usize], false)
        .await
        .unwrap();
    let calls_after_write = provider.decrypt_calls();
    let first = engine.read(0, UNIT as usize).await.unwrap();
    let calls_after_first = provider.decrypt_calls();
    assert!(calls_after_first > calls_after_write, "first read decrypts");
    let second = engine.read(0, UNIT as usize).await.unwrap();
    assert_eq!(first, second);
    assert_eq!(
        provider.decrypt_calls(),
        calls_after_first,
        "second read must be served from cache"
    );
    let stats = engine.stats().await;
    assert!(stats.cache_hits >= 1, "cache hit recorded");
}

// ---------- stale-read prevention ----------

#[tokio::test]
async fn overwrite_invalidates_cached_plaintext() {
    let backing = Arc::new(CrashableBacking::new());
    let provider = Arc::new(FakeCryptoProvider::new(UNIT));
    let engine = engine_with_cache(&backing, provider.clone(), read_cache()).await;

    engine
        .write(0, &vec![0xA1; UNIT as usize], false)
        .await
        .unwrap();
    assert_eq!(
        engine.read(0, UNIT as usize).await.unwrap(),
        vec![0xA1; UNIT as usize]
    );
    // Overwrite: any cached plaintext for the old version must be dead.
    engine
        .write(0, &vec![0xB2; UNIT as usize], false)
        .await
        .unwrap();
    assert_eq!(
        engine.read(0, UNIT as usize).await.unwrap(),
        vec![0xB2; UNIT as usize],
        "stale read = 0"
    );
    // Partial overwrite (RMW) too.
    engine.write(0, &vec![0xC3; 512], false).await.unwrap();
    let got = engine.read(0, UNIT as usize).await.unwrap();
    assert_eq!(&got[..512], &vec![0xC3; 512][..]);
    assert_eq!(&got[512..], &vec![0xB2; 512][..]);
}

/// Racing reads and writes on one unit never yield stale or torn plaintext.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_read_write_with_cache_never_stale() {
    let backing = Arc::new(CrashableBacking::new());
    let provider = Arc::new(FakeCryptoProvider::new(UNIT));
    let engine = engine_with_cache(&backing, provider, read_cache()).await;
    let off = 3 * UNIT as u64;
    engine
        .write(off, &vec![0; UNIT as usize], false)
        .await
        .unwrap();

    let writer = {
        let engine = engine.clone();
        tokio::spawn(async move {
            for i in 1..=40u8 {
                engine
                    .write(off, &vec![i; UNIT as usize], false)
                    .await
                    .unwrap();
            }
        })
    };
    let reader = {
        let engine = engine.clone();
        tokio::spawn(async move {
            let mut max_seen = 0u8;
            for _ in 0..200 {
                let got = engine.read(off, UNIT as usize).await.unwrap();
                let first = got[0];
                assert!(got.iter().all(|b| *b == first), "torn read");
                assert!(first >= max_seen, "went backwards: stale cached read");
                max_seen = first;
            }
        })
    };
    writer.await.unwrap();
    reader.await.unwrap();
}

// ---------- cache disabled ----------

#[tokio::test]
async fn cache_off_decrypts_every_read() {
    let backing = Arc::new(CrashableBacking::new());
    let provider = Arc::new(FakeCryptoProvider::new(UNIT));
    let engine = engine_with_cache(&backing, provider.clone(), None).await;
    engine
        .write(0, &vec![0x10; UNIT as usize], false)
        .await
        .unwrap();
    let base = provider.decrypt_calls();
    engine.read(0, UNIT as usize).await.unwrap();
    engine.read(0, UNIT as usize).await.unwrap();
    assert_eq!(provider.decrypt_calls(), base + 2, "no caching in off mode");
    assert_eq!(engine.stats().await.cache_hits, 0);
}

// ---------- runtime resize ----------

#[tokio::test]
async fn cache_resize_at_runtime() {
    let backing = Arc::new(CrashableBacking::new());
    let provider = Arc::new(FakeCryptoProvider::new(UNIT));
    let engine = engine_with_cache(&backing, provider.clone(), read_cache()).await;
    for i in 0..4u64 {
        engine
            .write(i * UNIT as u64, &vec![i as u8; UNIT as usize], false)
            .await
            .unwrap();
        engine.read(i * UNIT as u64, UNIT as usize).await.unwrap();
    }
    assert!(engine.stats().await.cache_bytes > 0);
    engine.configure_cache(Some(0), None); // hot resize to zero = disable
    assert_eq!(engine.stats().await.cache_bytes, 0);
    let base = provider.decrypt_calls();
    engine.read(0, UNIT as usize).await.unwrap();
    assert_eq!(
        provider.decrypt_calls(),
        base + 1,
        "no cache after resize to 0"
    );
    engine.configure_cache(Some(1 << 20), None);
    engine.read(0, UNIT as usize).await.unwrap(); // repopulates
    let base = provider.decrypt_calls();
    engine.read(0, UNIT as usize).await.unwrap();
    assert_eq!(provider.decrypt_calls(), base, "cache active again");
}

// ---------- online growth (SPEC §38, §52) ----------

/// Growth during workload: the virtual device is fixed-size; "growth" is
/// writes reaching previously untouched regions, creating shards on demand
/// while other I/O continues.
// Growing into fresh shards hits the process-global `store.catalog_store`
// failpoint site (shard catalog commit) and this test also checkpoints, so it
// must serialize against `crash_during_shard_creation`, which injects a failure
// there — hence the `test_lock()` guard. It stays on a real multi-thread
// runtime for true parallel growth coverage (FUP-015): the `!Send`
// `parking_lot` guard is held only by the test's own `block_on`'d body, never
// moved into the spawned `Send` worker tasks, so it compiles and correctly
// serializes this test. The guard intentionally spans awaits.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn growth_during_workload_creates_shards_consistently() {
    let _guard = failpoints::test_lock();
    let backing = Arc::new(CrashableBacking::new());
    let provider = Arc::new(FakeCryptoProvider::new(UNIT));
    let engine = engine_with_cache(&backing, provider, None).await;

    // Steady workload in shard 0 while a "grower" walks into fresh shards.
    let steady = {
        let engine = engine.clone();
        tokio::spawn(async move {
            for i in 0..60u8 {
                engine
                    .write(0, &vec![i; UNIT as usize], false)
                    .await
                    .unwrap();
            }
        })
    };
    let grower = {
        let engine = engine.clone();
        tokio::spawn(async move {
            for unit in (8..248u64).step_by(8) {
                engine
                    .write(unit * UNIT as u64, &vec![0x77; UNIT as usize], false)
                    .await
                    .unwrap();
            }
        })
    };
    steady.await.unwrap();
    grower.await.unwrap();
    engine.flush().await.unwrap();
    engine.checkpoint().await.unwrap();

    for unit in (8..248u64).step_by(8) {
        assert_eq!(
            engine
                .read(unit * UNIT as u64, UNIT as usize)
                .await
                .unwrap(),
            vec![0x77; UNIT as usize],
            "unit {unit} lost during growth"
        );
    }
}

/// Crash during growth: physical slot reservation and shard metadata must
/// complete before the journal accepts a write. A failure mid shard creation
/// is retryable and cannot leave a falsely durable journal record.
#[tokio::test]
async fn crash_during_shard_creation_recovers() {
    let backing = Arc::new(CrashableBacking::new());
    let provider = Arc::new(FakeCryptoProvider::new(UNIT));
    let engine = engine_with_cache(&backing, provider, None).await;

    // Durable write in shard 0, checkpointed.
    engine
        .write(0, &vec![0x01; UNIT as usize], true)
        .await
        .unwrap();
    engine.checkpoint().await.unwrap();

    // A fresh shard must be created and physically reserved before the FUA
    // record can enter the journal. Fail its catalog commit and crash.
    let far = 100 * UNIT as u64; // shard 12
    backing.set_fault_hook(Some(Arc::new(|operation| match operation {
        FaultOp::WriteAt { path, .. }
            if *path == maki_format::layout::SHARD_CATALOG_A
                || *path == maki_format::layout::SHARD_CATALOG_B =>
        {
            Some(io::Error::other("crash during growth"))
        }
        _ => None,
    })));
    assert!(
        engine
            .write(far, &vec![0x02; UNIT as usize], true)
            .await
            .is_err(),
        "reservation must fail before the journal append"
    );
    assert_eq!(engine.monitoring_snapshot().stats.appended_sequence, 1);
    backing.set_fault_hook(None);
    drop(engine);
    backing.crash_all_lost();

    let provider = Arc::new(FakeCryptoProvider::new(UNIT));
    let engine = engine_with_cache(&backing, provider, None).await;
    assert_eq!(
        engine.read(0, UNIT as usize).await.unwrap(),
        vec![0x01; UNIT as usize]
    );
    assert_eq!(
        engine.read(far, UNIT as usize).await.unwrap(),
        vec![0; UNIT as usize]
    );
    // The same write can reserve, append, and checkpoint after restart.
    engine
        .write(far, &vec![0x02; UNIT as usize], true)
        .await
        .unwrap();
    engine.checkpoint().await.unwrap();
    drop(engine);
    backing.crash_all_lost();
    let provider = Arc::new(FakeCryptoProvider::new(UNIT));
    let engine = engine_with_cache(&backing, provider, None).await;
    assert_eq!(
        engine.read(far, UNIT as usize).await.unwrap(),
        vec![0x02; UNIT as usize]
    );
}

// ---------- metrics ----------

// This test checkpoints (hitting the process-global `store.catalog_store`
// failpoint site), so it must serialize against `crash_during_shard_creation`,
// which injects a failure there; the guard intentionally spans awaits.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn stats_expose_required_metrics_inputs() {
    let _guard = failpoints::test_lock();
    let backing = Arc::new(CrashableBacking::new());
    let provider = Arc::new(FakeCryptoProvider::new(UNIT));
    let engine = engine_with_cache(&backing, provider, read_cache()).await;
    engine
        .write(0, &vec![1; UNIT as usize], false)
        .await
        .unwrap();
    engine.read(0, UNIT as usize).await.unwrap();
    engine.read(0, UNIT as usize).await.unwrap();
    engine.flush().await.unwrap();
    let stats = engine.stats().await;
    assert!(stats.appended_sequence >= 1);
    assert_eq!(stats.durable_sequence, stats.appended_sequence);
    assert!(stats.overlay_units >= 1);
    assert!(stats.cache_hits >= 1);
    assert!(stats.cache_misses >= 1);
    let ck = engine.checkpoint().await.unwrap();
    assert_eq!(engine.stats().await.checkpoint_sequence, ck);
}

#[tokio::test]
async fn partial_writes_skip_caches_that_cannot_hold_a_unit() {
    async fn measure(cache: Option<EngineCacheConfig>, resize: bool) -> (u64, u64) {
        let backing = Arc::new(CrashableBacking::new());
        let engine =
            engine_with_cache(&backing, Arc::new(FakeCryptoProvider::new(UNIT)), cache).await;
        engine
            .write(0, &vec![1; UNIT as usize], true)
            .await
            .unwrap();
        engine.checkpoint().await.unwrap();
        if resize {
            engine.configure_cache(Some(0), None);
        }
        let before = backing.read_bytes();
        let misses = engine.stats().await.cache_misses;
        engine.write(512, &[7; 512], false).await.unwrap();
        let cost = (
            backing.read_bytes() - before,
            engine.stats().await.cache_misses - misses,
        );
        assert_eq!(engine.read(0, 512).await.unwrap(), [1; 512]);
        assert_eq!(engine.read(512, 512).await.unwrap(), [7; 512]);
        cost
    }

    let baseline = measure(None, false).await;
    for verify_on_hit in [false, true] {
        let mut cfg = read_cache().unwrap();
        cfg.verify_on_hit = verify_on_hit;
        assert_eq!(measure(Some(cfg.clone()), true).await, baseline);
        cfg.max_bytes = u64::from(UNIT) - 1;
        assert_eq!(measure(Some(cfg), false).await, baseline);
    }
}
