//! F07 (third review): `nbd.maximum_io` is a real bound. The engine
//! refuses any read or write above `max_request_bytes`, and admission
//! charges every crypto unit a request touches (a partial write holds and
//! re-encrypts whole units), not the request's byte count.

use std::sync::Arc;

use uuid::Uuid;

use maki_backing::Backing;
use maki_core::engine::{CheckpointPolicy, Engine, EngineLimits, EngineOptions};
use maki_core::volume::VolumeOptions;
use maki_core::CoreError;
use maki_format::geometry::Geometry;
use maki_format::init;
use maki_format::superblock::Superblock;
use maki_test_support::fake_provider::FakeCryptoProvider;
use maki_test_support::CrashableBacking;

const UNIT: u32 = 4096;
const DEVICE_SIZE: u64 = 64 * UNIT as u64;

fn superblock() -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: Uuid::from_u128(0xF07),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: Geometry::compute(512, UNIT, 512, UNIT + 8, DEVICE_SIZE, 16 * UNIT as u64)
            .unwrap(),
        format_version: 1,
        created_unix: 0,
    }
}

async fn engine(max_request_bytes: u64) -> Engine {
    let backing = Arc::new(CrashableBacking::new());
    init::create_volume(backing.as_ref(), superblock()).unwrap();
    Engine::attach(
        backing as Arc<dyn Backing>,
        Arc::new(FakeCryptoProvider::new(UNIT)),
        EngineOptions {
            identity: None,
            volume: VolumeOptions::default(),
            limits: EngineLimits {
                max_request_bytes,
                ..EngineLimits::default()
            },
            cache: None,
            checkpoint: CheckpointPolicy {
                emergency_reserve_bytes: 0,
                ..Default::default()
            },
            clock: None,
        },
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn requests_above_the_configured_maximum_are_refused() {
    let engine = engine(8192).await;
    assert_eq!(engine.max_request_bytes(), 8192);
    engine.write(0, &[1u8; 8192], false).await.unwrap();
    let err = engine.write(0, &[1u8; 16384], false).await.unwrap_err();
    assert!(matches!(err, CoreError::Invalid(_)), "{err}");
    let err = engine.read(0, 16384).await.unwrap_err();
    assert!(matches!(err, CoreError::Invalid(_)), "{err}");
    assert_eq!(engine.read(0, 8192).await.unwrap(), vec![1u8; 8192]);
}

/// The NBD limits are advertised from `max_request_bytes`; a bound that is not
/// a block multiple would turn every split request into an alignment
/// error. Attach refuses it instead (fourth pass).
#[tokio::test]
async fn attach_refuses_a_request_bound_that_is_not_a_block_multiple() {
    for bad in [0u64, 1000, 4095] {
        let backing = Arc::new(CrashableBacking::new());
        init::create_volume(backing.as_ref(), superblock()).unwrap();
        let err = Engine::attach(
            backing as Arc<dyn Backing>,
            Arc::new(FakeCryptoProvider::new(UNIT)),
            EngineOptions {
                identity: None,
                volume: VolumeOptions::default(),
                limits: EngineLimits {
                    max_request_bytes: bad,
                    ..EngineLimits::default()
                },
                cache: None,
                checkpoint: Default::default(),
                clock: None,
            },
        )
        .await
        .err()
        .unwrap_or_else(|| panic!("max_request_bytes {bad} must be refused"));
        assert!(
            matches!(err, maki_core::engine::AttachError::Config(_)),
            "{bad}: {err}"
        );
    }
}

#[tokio::test]
async fn admission_charges_every_touched_unit_in_full() {
    let engine = engine(1 << 20).await;
    let unit = UNIT as u64;
    // A 512-byte partial write reads, modifies and re-encrypts a whole unit.
    assert_eq!(engine.admission_cost(0, 512), unit);
    // Straddling a unit boundary touches two units.
    assert_eq!(engine.admission_cost(unit - 512, 1024), 2 * unit);
    assert_eq!(engine.admission_cost(0, 3 * UNIT as usize), 3 * unit);
    // Unaligned to units: one more unit than the length suggests.
    assert_eq!(engine.admission_cost(512, 2 * UNIT as usize), 3 * unit);
    assert_eq!(engine.admission_cost(0, 0), 0);
    assert_eq!(engine.admission_cost(u64::MAX - 511, 512), unit);
    assert_eq!(engine.admission_cost(u64::MAX - 511, 1024), 2 * unit);
    #[cfg(target_pointer_width = "64")]
    assert_eq!(engine.admission_cost(1, usize::MAX), u64::MAX);
}

#[tokio::test]
async fn advertised_maximum_covers_the_worst_block_aligned_offset() {
    let backing = Arc::new(CrashableBacking::new());
    init::create_volume(backing.as_ref(), superblock()).unwrap();
    let unit = u64::from(UNIT);
    let options = EngineOptions {
        limits: EngineLimits {
            max_request_bytes: unit,
            max_plaintext_bytes: unit + 512,
            ..Default::default()
        },
        checkpoint: CheckpointPolicy {
            emergency_reserve_bytes: 0,
            ..Default::default()
        },
        ..Default::default()
    };
    let engine = Engine::attach(
        backing.process(),
        Arc::new(FakeCryptoProvider::new(UNIT)),
        options,
    )
    .await
    .unwrap();
    assert_eq!(engine.max_request_bytes(), 512);
    let last_block = unit - 512;
    engine.write(last_block, &[7; 512], false).await.unwrap();
    assert_eq!(engine.read(last_block, 512).await.unwrap(), vec![7; 512]);
    // An aligned full-unit request already fits the budget and stays usable.
    assert!(engine.read(0, UNIT as usize).await.is_ok());
}

#[tokio::test]
async fn attach_rejects_a_budget_too_small_for_one_block() {
    let backing = Arc::new(CrashableBacking::new());
    init::create_volume(backing.as_ref(), superblock()).unwrap();
    let options = EngineOptions {
        limits: EngineLimits {
            max_plaintext_bytes: u64::from(UNIT) - 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let result = Engine::attach(
        backing.process(),
        Arc::new(FakeCryptoProvider::new(UNIT)),
        options,
    )
    .await;
    assert!(matches!(
        result,
        Err(maki_core::engine::AttachError::Config(_))
    ));
}

#[tokio::test]
async fn attach_refuses_a_zero_checkpoint_interval() {
    let backing = Arc::new(CrashableBacking::new());
    init::create_volume(backing.as_ref(), superblock()).unwrap();
    let options = EngineOptions {
        checkpoint: CheckpointPolicy {
            interval: std::time::Duration::ZERO,
            ..Default::default()
        },
        ..Default::default()
    };
    let result = Engine::attach(backing, Arc::new(FakeCryptoProvider::new(UNIT)), options).await;
    assert!(
        matches!(result, Err(maki_core::engine::AttachError::Config(reason))
        if reason.contains("checkpoint interval"))
    );
}

/// A trim is journaled in chunks, each admitted on its own. The chunks
/// were sized from `max_request_bytes` alone and charged their units in
/// full, so a plaintext budget smaller than that bound refused every trim
/// longer than the budget, although reads and writes up to the advertised
/// maximum worked.
#[tokio::test]
async fn a_trim_longer_than_the_plaintext_budget_is_admitted_in_chunks_that_fit() {
    let backing = Arc::new(CrashableBacking::new());
    init::create_volume_with_discard(backing.as_ref(), superblock()).unwrap();
    let unit = u64::from(UNIT);
    let engine = Engine::attach(
        backing.process(),
        Arc::new(FakeCryptoProvider::new(UNIT)),
        EngineOptions {
            limits: EngineLimits {
                max_plaintext_bytes: 2 * unit,
                ..Default::default()
            },
            checkpoint: CheckpointPolicy {
                emergency_reserve_bytes: 0,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let len = 5 * UNIT as usize;
    assert!(len as u64 > engine.max_request_bytes());
    for start in 0..5 {
        engine
            .write(start * unit, &[3; UNIT as usize], false)
            .await
            .unwrap();
    }
    engine
        .trim(0, len, true)
        .await
        .expect("a trim must fit its chunks to the plaintext budget");
    for start in 0..5 {
        assert_eq!(
            engine.read(start * unit, UNIT as usize).await.unwrap(),
            vec![0; UNIT as usize]
        );
    }
}
