//! R4-005: the ciphertext overlay (journaled, not yet checkpointed records
//! held in memory) has its own bound, independent of the on-disk journal
//! limit and of the remote-crypto pending-ciphertext budget.
//!
//! `journal_max_bytes` is a disk budget measured in GiB; an instance's RAM
//! budget is not the same number, and `limits.max_ciphertext_bytes` only
//! governs the remote scheduler's queue. Without an overlay bound a slow or
//! failing checkpoint let the overlay grow to the whole journal. With one,
//! a write that would exceed it first syncs and checkpoints inline (like
//! the journal hard limit), the worker checkpoints at half the bound, and
//! a write that cannot be admitted after reclaim fails with ENOSPC instead
//! of growing memory.
//!
//! Every test holds the process-global failpoint lock (one injects a
//! checkpoint fault); the guard is held across awaits of a single-threaded
//! runtime on purpose.
#![allow(clippy::await_holding_lock)]

use std::io;
use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;

use maki_backing::Backing;
use maki_core::engine::{CheckpointPolicy, Engine, EngineLimits, EngineOptions, EngineState};
use maki_core::volume::VolumeOptions;
use maki_crypto::Clock;
use maki_format::geometry::Geometry;
use maki_format::init;
use maki_format::superblock::Superblock;
use maki_test_support::fake_provider::FakeCryptoProvider;
use maki_test_support::{failpoints, CrashableBacking, ManualClock};

const UNIT: u32 = 1024;
const UNITS: u64 = 256;
const SEGMENT: u64 = 64 * 1024;
/// Ciphertext of one unit as the overlay charges it.
const CT: u64 = UNIT as u64 + 8;

fn superblock() -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: Uuid::from_u128(0x0BE4),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: Geometry::compute(
            512,
            UNIT,
            512,
            UNIT + 8,
            UNITS * UNIT as u64,
            32 * UNIT as u64,
        )
        .unwrap(),
        format_version: 1,
        created_unix: 0,
    }
}

/// Journal limits far above anything these tests write, so only the overlay
/// bound can trigger a checkpoint.
fn lenient_journal() -> CheckpointPolicy {
    CheckpointPolicy {
        journal_high_watermark_bytes: u64::MAX,
        journal_max_bytes: 64 << 20,
        max_pending_bytes: 64 << 20,
        emergency_reserve_bytes: 0,
        low_space_checkpoint_bytes: 0,
        interval: Duration::from_secs(3600),
    }
}

async fn engine(
    backing: &Arc<CrashableBacking>,
    limits: EngineLimits,
    clock: Option<Arc<dyn Clock>>,
) -> Engine {
    if !backing.exists("superblock.a").unwrap() {
        init::create_volume(backing.as_ref(), superblock()).unwrap();
    }
    Engine::attach(
        backing.clone() as Arc<dyn Backing>,
        Arc::new(FakeCryptoProvider::new(UNIT)),
        EngineOptions {
            volume: VolumeOptions {
                journal_segment_size: SEGMENT,
            },
            checkpoint: lenient_journal(),
            limits,
            clock,
            ..Default::default()
        },
    )
    .await
    .unwrap()
}

fn off(unit: u64) -> u64 {
    unit * UNIT as u64
}

fn data(stamp: u8) -> Vec<u8> {
    vec![stamp; UNIT as usize]
}

fn manual_clock() -> Arc<dyn Clock> {
    Arc::new(ManualClock::new())
}

#[tokio::test]
async fn overlay_bytes_never_exceed_their_limit_under_sustained_writes() {
    let _guard = failpoints::test_lock();
    let backing = Arc::new(CrashableBacking::new());
    // Room for eight units held twice (latest + durable copy).
    let limit = 16 * CT;
    let engine = engine(
        &backing,
        EngineLimits {
            max_overlay_bytes: limit,
            ..Default::default()
        },
        Some(manual_clock()),
    )
    .await;

    for i in 0..96u64 {
        engine
            .write(off(i % 64), &data(i as u8), false)
            .await
            .unwrap_or_else(|e| panic!("write {i} failed: {e}"));
        let stats = engine.stats().await;
        assert!(
            stats.overlay_bytes <= limit,
            "write {i}: overlay {} exceeds limit {limit}",
            stats.overlay_bytes
        );
    }
    let stats = engine.stats().await;
    assert!(stats.checkpoints_total > 0, "inline reclaim must have run");
    assert_eq!(stats.state, EngineState::Ready);
    for unit in 0..64u64 {
        let expect = (32..96u64).find(|i| i % 64 == unit).unwrap() as u8;
        assert_eq!(
            engine.read(off(unit), UNIT as usize).await.unwrap(),
            data(expect)
        );
    }
}

#[tokio::test]
async fn replacing_one_unit_reuses_its_overlay_budget() {
    let _guard = failpoints::test_lock();
    for (entry_limit, byte_limit) in [(1, 0), (0, 2 * CT)] {
        let backing = Arc::new(CrashableBacking::new());
        let engine = engine(
            &backing,
            EngineLimits {
                max_overlay_entries: entry_limit,
                max_overlay_bytes: byte_limit,
                ..Default::default()
            },
            Some(manual_clock()),
        )
        .await;
        engine.stop_checkpoint_worker().await;
        for stamp in 0..8 {
            engine.write(0, &data(stamp), stamp % 2 == 0).await.unwrap();
        }
        let stats = engine.stats().await;
        assert_eq!(stats.checkpoints_total, 0);
        assert_eq!(stats.overlay_units, 1);
        assert_eq!(stats.overlay_bytes, 2 * CT);
        assert_eq!(engine.read(0, UNIT as usize).await.unwrap(), data(7));

        engine.write(off(1), &data(8), true).await.unwrap();
        let stats = engine.stats().await;
        assert_eq!(stats.checkpoints_total, 1);
        assert_eq!(stats.inline_reclaims_total, 1, "the reclaim is counted");
        assert_eq!(stats.write_refusals_overlay_limit_total, 0);
        assert_eq!(engine.read(0, UNIT as usize).await.unwrap(), data(7));
    }
}

#[tokio::test]
async fn overlay_entry_limit_bounds_the_number_of_units_held() {
    let _guard = failpoints::test_lock();
    let backing = Arc::new(CrashableBacking::new());
    let engine = engine(
        &backing,
        EngineLimits {
            max_overlay_entries: 4,
            ..Default::default()
        },
        Some(manual_clock()),
    )
    .await;
    for i in 0..40u64 {
        engine.write(off(i), &data(i as u8), false).await.unwrap();
        let stats = engine.stats().await;
        assert!(
            stats.overlay_units <= 4,
            "write {i}: {} units in the overlay",
            stats.overlay_units
        );
    }
    assert!(engine.stats().await.checkpoints_total > 0);
    assert_eq!(engine.read(off(39), UNIT as usize).await.unwrap(), data(39));
}

#[tokio::test]
async fn worker_checkpoints_when_the_overlay_crosses_half_its_limit() {
    let _guard = failpoints::test_lock();
    let backing = Arc::new(CrashableBacking::new());
    let limit = 16 * CT;
    let engine = engine(
        &backing,
        EngineLimits {
            max_overlay_bytes: limit,
            ..Default::default()
        },
        Some(manual_clock()),
    )
    .await;
    // Five distinct units, no FUA. Their projected charge (2 * 5 * CT) is
    // above the watermark (limit / 2 = 8 * CT) but below the limit itself,
    // so write admission never reclaims inline: only the worker, woken by
    // the watermark, can sync and checkpoint here — without the interval
    // elapsing (the clock is manual).
    for i in 0..5u64 {
        engine.write(off(i), &data(i as u8), false).await.unwrap();
    }
    let stats = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let s = engine.stats().await;
            if s.checkpoint_sequence >= 4 {
                break s;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the worker did not checkpoint on the overlay watermark");
    assert!(stats.checkpoints_total >= 1);
    assert!(stats.overlay_units <= 1, "{}", stats.overlay_units);
}

#[test]
fn failed_reclaim_at_the_overlay_limit_refuses_the_write_and_degrades() {
    let _guard = failpoints::test_lock();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let backing = Arc::new(CrashableBacking::new());
        let engine = engine(
            &backing,
            EngineLimits {
                max_overlay_bytes: 8 * CT,
                ..Default::default()
            },
            Some(manual_clock()),
        )
        .await;
        let fp = failpoints::set(
            "checkpoint.slot_write",
            failpoints::FailpointAction::IoError(io::ErrorKind::Other, "injected".to_string()),
        );
        let mut failed = None;
        for i in 0..32u64 {
            if let Err(e) = engine.write(off(i), &data(i as u8), false).await {
                failed = Some((i, e));
                break;
            }
            assert!(engine.stats().await.overlay_bytes <= 8 * CT);
        }
        let (at, err) = failed.expect("the overlay limit must refuse when reclaim fails");
        assert!(
            matches!(&err, maki_core::CoreError::Io(e)
                if matches!(e.kind(), io::ErrorKind::Other | io::ErrorKind::StorageFull)),
            "{err}"
        );
        assert!(matches!(engine.state(), EngineState::Degraded { .. }));
        assert!(
            engine.stats().await.overlay_bytes <= 8 * CT,
            "memory kept growing"
        );
        // Acknowledged data stays readable.
        assert_eq!(
            engine.read(off(at - 1), UNIT as usize).await.unwrap(),
            data((at - 1) as u8)
        );
        drop(fp);
        engine.write(off(at), &data(0xEE), false).await.unwrap();
        assert_eq!(engine.state(), EngineState::Ready);
    });
}

#[tokio::test]
async fn a_zero_limit_keeps_the_overlay_unbounded_for_library_callers() {
    let _guard = failpoints::test_lock();
    let backing = Arc::new(CrashableBacking::new());
    let engine = engine(&backing, EngineLimits::default(), Some(manual_clock())).await;
    for i in 0..48u64 {
        engine.write(off(i), &data(i as u8), false).await.unwrap();
    }
    let stats = engine.stats().await;
    assert_eq!(stats.checkpoints_total, 0);
    assert_eq!(stats.overlay_units, 48);
}

/// A write that arrives while another one reclaims inline must not make it
/// fail with ENOSPC, nor fail itself: a checkpoint retires only records up to
/// the horizon it captured, so a non-FUA write that appended while the
/// reclaim ran (the volume lock is released while slot data is written) was
/// still in the overlay when the first writer retried. The minimum
/// `max_overlay_bytes` promises that one maximal request always fits after a
/// reclaim; it held only when no other writer ran concurrently. The arriving
/// write now queues behind the reclaiming one rather than appending into the
/// space its checkpoint frees, so it is spawned here, not awaited inside the
/// reclaim.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_concurrent_volatile_write_during_inline_reclaim_does_not_cause_enospc() {
    concurrent_write_during_inline_reclaim(false).await;
}

/// BUG-089: the same with a FUA (or flushed) concurrent write. Records that
/// are durable but newer than the horizon a running checkpoint captured mean
/// `durable == appended` does not prove that nothing more can be reclaimed;
/// only a checkpoint covering every appended record does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_concurrent_fua_write_during_inline_reclaim_does_not_cause_enospc() {
    concurrent_write_during_inline_reclaim(true).await;
}

async fn concurrent_write_during_inline_reclaim(fua: bool) {
    use std::sync::atomic::{AtomicBool, Ordering};

    let _guard = failpoints::test_lock();
    let backing = Arc::new(CrashableBacking::new());
    // The validated minimum for 8-unit requests: 2 x (8 + 1) units.
    let limit = 18 * CT;
    let engine = engine(
        &backing,
        EngineLimits {
            max_request_bytes: 8 * UNIT as u64,
            max_overlay_bytes: limit,
            ..Default::default()
        },
        Some(manual_clock()),
    )
    .await;
    // Two volatile units: projection 4 CT, so an 8-unit write (16 CT) does
    // not fit and must reclaim inline.
    engine.write(off(0), &data(1), false).await.unwrap();
    engine.write(off(1), &data(2), false).await.unwrap();

    // While that reclaim writes slot data, a second writer arrives with two
    // units (it would fit: 4 + 4 CT), which the reclaim could not retire.
    let injected = Arc::new(AtomicBool::new(false));
    let concurrent = Arc::new(parking_lot::Mutex::new(None));
    let runtime = tokio::runtime::Handle::current();
    let other = engine.clone();
    let once = injected.clone();
    let spawned = concurrent.clone();
    let _hook = failpoints::set(
        "checkpoint.slot_write",
        failpoints::FailpointAction::Callback(Arc::new(move || {
            if !once.swap(true, Ordering::SeqCst) {
                let other = other.clone();
                *spawned.lock() = Some(runtime.spawn(async move {
                    let payload = vec![0xA5; 2 * UNIT as usize];
                    other.write(off(40), &payload, fua).await
                }));
            }
            None
        })),
    );

    let big = vec![0xB6; 8 * UNIT as usize];
    engine
        .write(off(16), &big, false)
        .await
        .expect("one maximal request must be admitted after reclaim");
    assert!(
        injected.load(Ordering::SeqCst),
        "the reclaim ran and the hook fired"
    );
    let concurrent = concurrent.lock().take().expect("the hook spawned a write");
    concurrent
        .await
        .unwrap()
        .expect("the concurrent small write is admitted");
    drop(_hook);

    let stats = engine.stats().await;
    assert!(
        stats.overlay_bytes <= limit,
        "overlay {} over {limit}",
        stats.overlay_bytes
    );
    assert_eq!(engine.read(off(16), big.len()).await.unwrap(), big);
    assert_eq!(
        engine.read(off(40), 2 * UNIT as usize).await.unwrap(),
        vec![0xA5; 2 * UNIT as usize]
    );
    assert_eq!(engine.read(off(0), UNIT as usize).await.unwrap(), data(1));
}

/// A request the overlay bound cannot hold even after its own reclaim is
/// refused, and the refusal is counted by its cause beside the reclaim it
/// took first.
#[tokio::test]
async fn an_unreclaimable_overlay_refusal_is_counted() {
    let _guard = failpoints::test_lock();
    let backing = Arc::new(CrashableBacking::new());
    let engine = engine(
        &backing,
        EngineLimits {
            max_overlay_entries: 1,
            ..Default::default()
        },
        Some(manual_clock()),
    )
    .await;
    engine.stop_checkpoint_worker().await;
    let error = engine
        .write(0, &vec![0x5A; 2 * UNIT as usize], false)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, maki_core::CoreError::Io(e) if e.kind() == io::ErrorKind::StorageFull),
        "{error}"
    );
    assert!(
        error.to_string().contains("overlay at its limit"),
        "{error}"
    );
    let stats = engine.stats().await;
    assert_eq!(stats.write_refusals_overlay_limit_total, 1);
    assert_eq!(stats.write_refusals_journal_limit_total, 0);
    assert_eq!(stats.inline_reclaims_total, 1);
}

/// A write that arrives while another one reclaims inline queues behind it
/// (see `concurrent_write_during_inline_reclaim`); the wait is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_queued_behind_an_inline_reclaim_is_counted() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    let _guard = failpoints::test_lock();
    let backing = Arc::new(CrashableBacking::new());
    let engine = engine(
        &backing,
        EngineLimits {
            max_request_bytes: 8 * UNIT as u64,
            max_overlay_bytes: 18 * CT,
            ..Default::default()
        },
        Some(manual_clock()),
    )
    .await;
    engine.stop_checkpoint_worker().await;
    engine.write(off(0), &data(1), false).await.unwrap();
    engine.write(off(1), &data(2), false).await.unwrap();

    // While the reclaim writes slot data (the volume lock is released), a
    // second writer arrives; the hook holds the reclaim until it has queued.
    let injected = Arc::new(AtomicBool::new(false));
    let concurrent = Arc::new(parking_lot::Mutex::new(None));
    let runtime = tokio::runtime::Handle::current();
    let other = engine.clone();
    let once = injected.clone();
    let spawned = concurrent.clone();
    let _hook = failpoints::set(
        "checkpoint.slot_write",
        failpoints::FailpointAction::Callback(Arc::new(move || {
            if !once.swap(true, Ordering::SeqCst) {
                let writer = other.clone();
                *spawned.lock() = Some(runtime.spawn(async move {
                    writer
                        .write(off(40), &vec![0xA5; 2 * UNIT as usize], false)
                        .await
                }));
                let deadline = Instant::now() + Duration::from_secs(10);
                while other.monitoring_snapshot().stats.reclaim_queue_waits_total == 0 {
                    assert!(Instant::now() < deadline, "the second write never queued");
                    std::thread::yield_now();
                }
            }
            None
        })),
    );

    engine
        .write(off(16), &vec![0xB6; 8 * UNIT as usize], false)
        .await
        .unwrap();
    assert!(injected.load(Ordering::SeqCst), "the reclaim ran");
    let concurrent = concurrent.lock().take().expect("the hook spawned a write");
    concurrent.await.unwrap().unwrap();
    drop(_hook);

    let stats = engine.stats().await;
    assert!(stats.reclaim_queue_waits_total >= 1);
    // The queued write may reclaim in its turn too.
    assert!(stats.inline_reclaims_total >= 1);
    assert_eq!(stats.write_refusals_overlay_limit_total, 0);
}
