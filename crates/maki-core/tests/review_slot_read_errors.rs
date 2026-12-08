//! BUG-128: slot I/O failures are inconclusive, not evidence of corruption.
//! A short read or invalid bytes still reports actual slot damage.
use maki_backing::{Backing, MemBacking};
use maki_core::{
    check::deep_check,
    volume::{Volume, VolumeOptions},
    CoreError,
};
use maki_format::{geometry::Geometry, init, layout, superblock::Superblock};
use maki_test_support::intercept::{FileOp, InterceptBacking};
use std::{
    io,
    sync::{
        atomic::{AtomicI32, AtomicU64, Ordering},
        Arc,
    },
};

type ReadFailure = InterceptBacking<MemBacking>;

/// Fails a read of shard 0 at `offset` with `errno` (0 = no fault) and
/// counts the length queries of shard 0.
#[derive(Default)]
struct ReadFault {
    offset: AtomicU64,
    errno: AtomicI32,
    shard_len_queries: AtomicU64,
}

/// A `MemBacking` behind a hook that injects `ReadFault`; every other
/// method, hole punching included, reaches the `MemBacking`.
fn read_failure() -> (Arc<ReadFailure>, Arc<ReadFault>) {
    let backing = Arc::new(ReadFailure::default());
    let fault = Arc::new(ReadFault::default());
    let hook = fault.clone();
    let shard = layout::shard_data(0);
    backing.set_file_hook(Some(Arc::new(move |op| {
        match *op {
            FileOp::ReadAt { path, offset, .. } if path == shard => {
                let errno = hook.errno.load(Ordering::SeqCst);
                if offset == hook.offset.load(Ordering::SeqCst) && errno != 0 {
                    return Err(io::Error::from_raw_os_error(errno));
                }
            }
            FileOp::Len { path } if path == shard => {
                hook.shard_len_queries.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        Ok(())
    })));
    (backing, fault)
}

fn superblock() -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: uuid::Uuid::from_u128(0xa011),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: Geometry::compute(512, 512, 512, 544, 8192, 4096).unwrap(),
        format_version: 1,
        created_unix: 0,
    }
}

fn fixture(journaled_overwrite: bool) -> (Arc<ReadFailure>, Arc<ReadFault>) {
    let (backing, fault) = read_failure();
    init::create_volume(backing.as_ref(), superblock()).unwrap();
    let mut volume = Volume::recover(
        backing.clone(),
        VolumeOptions {
            journal_segment_size: 4096,
        },
    )
    .unwrap();
    volume.write_ct(0, &[7; 540], true).unwrap();
    volume.checkpoint().unwrap();
    if journaled_overwrite {
        volume.write_ct(0, &[8; 540], true).unwrap();
    }
    drop(volume);
    (backing, fault)
}
fn assert_io<T: std::fmt::Debug>(result: Result<T, CoreError>, errno: i32) {
    match result {
        Err(CoreError::Io(error)) => assert_eq!(error.raw_os_error(), Some(errno)),
        other => panic!("slot read must preserve I/O error {errno}, observed {other:?}"),
    }
}

#[test]
fn slot_read_failures_preserve_errno_and_leave_the_check_inconclusive() {
    // Allocated header, allocated payload, and an unlisted slot's header.
    for (unit, offset) in [(0, 0), (0, 64), (1, 1024)] {
        for errno in [5, 13, 11] {
            let (backing, fault) = fixture(false);
            assert!(deep_check(backing.clone(), 4096).unwrap().ok());
            let volume = Volume::recover(
                backing.clone(),
                VolumeOptions {
                    journal_segment_size: 4096,
                },
            )
            .unwrap();
            fault.offset.store(offset, Ordering::SeqCst);
            fault.errno.store(errno, Ordering::SeqCst);
            assert_io(volume.read_ct(unit), errno);
            drop(volume);
            assert_io(deep_check(backing.clone(), 4096), errno);
            fault.errno.store(0, Ordering::SeqCst);
            let healthy = deep_check(backing, 4096).unwrap();
            assert!(healthy.ok());
            assert!(healthy
                .info
                .iter()
                .any(|line| line == "deep check verdict: clean"));
        }
    }
}

#[test]
fn newer_journal_can_recover_the_unit_after_the_read_fault_clears() {
    let (backing, fault) = fixture(true);
    fault.offset.store(64, Ordering::SeqCst);
    fault.errno.store(5, Ordering::SeqCst);
    assert_io(deep_check(backing.clone(), 4096), 5);
    fault.errno.store(0, Ordering::SeqCst);
    let volume = Volume::recover(
        backing.clone(),
        VolumeOptions {
            journal_segment_size: 4096,
        },
    )
    .unwrap();
    assert_eq!(volume.read_ct(0).unwrap().unwrap().1, vec![8; 540]);
    drop(volume);
    let after = deep_check(backing, 4096).unwrap();
    assert!(after.ok());
    assert!(after
        .info
        .iter()
        .any(|line| line == "deep check verdict: clean"));
}

#[test]
fn short_slots_and_invalid_bytes_remain_corruption() {
    for damage in ["short header", "short payload", "header", "payload"] {
        let (backing, _fault) = fixture(false);
        let file = backing.open(&layout::shard_data(0), false).unwrap();
        match damage {
            "short header" => file.set_len(32).unwrap(),
            "short payload" => file.set_len(64 + 100).unwrap(),
            "header" => file.write_at(0, &[0; 64]).unwrap(),
            "payload" => file.write_at(64, &[0xff]).unwrap(),
            _ => unreachable!(),
        }
        let volume = Volume::recover(
            backing.clone(),
            VolumeOptions {
                journal_segment_size: 4096,
            },
        )
        .unwrap();
        assert!(
            matches!(volume.read_ct(0), Err(CoreError::Corrupt(_))),
            "{damage}"
        );
        drop(volume);
        let report = deep_check(backing, 4096).unwrap();
        assert!(!report.ok(), "{damage}");
        assert!(
            report
                .info
                .iter()
                .any(|line| line == "deep check verdict: unrecoverable"),
            "{damage}"
        );
    }
}

#[test]
fn validated_journal_still_classifies_actual_slot_damage_as_recoverable() {
    let (backing, _fault) = fixture(true);
    backing
        .open(&layout::shard_data(0), false)
        .unwrap()
        .write_at(64, &[0xff])
        .unwrap();
    let report = deep_check(backing.clone(), 4096).unwrap();
    assert!(report.ok());
    assert!(report
        .info
        .iter()
        .any(|line| line == "deep check verdict: recoverable"));
    let volume = Volume::recover(
        backing,
        VolumeOptions {
            journal_segment_size: 4096,
        },
    )
    .unwrap();
    assert_eq!(volume.read_ct(0).unwrap().unwrap().1, vec![8; 540]);
}

#[test]
fn deep_check_reads_a_sparse_shards_length_once_for_all_unlisted_slots() {
    let (backing, fault) = fixture(false);
    let queries = &fault.shard_len_queries;
    queries.store(0, Ordering::Relaxed);
    assert!(maki_format::checker::check_volume(backing.as_ref())
        .unwrap()
        .ok());
    let fast_queries = queries.swap(0, Ordering::Relaxed);
    assert_eq!(
        fast_queries, 1,
        "fast check verifies the published shard size"
    );

    assert!(deep_check(backing.clone(), 4096).unwrap().ok());
    // Deep check includes the fast check, then queries once at store open
    // and once for the entire unlisted-slot scan.
    assert_eq!(queries.load(Ordering::Relaxed), fast_queries + 2);
}

#[test]
fn key_probe_reads_a_sparse_shards_length_once_for_all_unlisted_slots() {
    let (backing, fault) = read_failure();
    init::create_volume_with_discard(backing.as_ref(), superblock()).unwrap();
    let mut volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
    volume.write_ct(0, &[7; 540], true).unwrap();
    volume.checkpoint().unwrap();
    volume.discard_ct(0, true).unwrap();
    volume.checkpoint().unwrap();
    // The hook forwards hole punching, so the checkpoint released the slot.
    let mut slot = [0xA5; 64 + 540];
    backing
        .open(&layout::shard_data(0), false)
        .unwrap()
        .read_at(0, &mut slot)
        .unwrap();
    assert!(slot.iter().all(|&byte| byte == 0), "the slot was punched");

    fault.shard_len_queries.store(0, Ordering::Relaxed);
    assert_eq!(volume.first_ciphertext_unit().unwrap(), None);
    assert_eq!(fault.shard_len_queries.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn engine_read_reuses_sparse_shard_length_within_each_request() {
    use maki_core::engine::{CheckpointPolicy, Engine, EngineOptions};
    use maki_test_support::FakeCryptoProvider;

    let (backing, fault) = read_failure();
    let sb = superblock();
    init::create_volume(backing.as_ref(), sb).unwrap();
    let engine = Engine::attach(
        backing.clone(),
        Arc::new(FakeCryptoProvider::new(512).with_overhead(32)),
        EngineOptions {
            checkpoint: CheckpointPolicy {
                emergency_reserve_bytes: 0,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap();
    engine.stop_checkpoint_worker().await;
    engine.write(0, &[5; 512], true).await.unwrap();
    engine.checkpoint().await.unwrap();

    fault.shard_len_queries.store(0, Ordering::Relaxed);
    for requests in 1..=2 {
        assert_eq!(engine.read(512, 3 * 512).await.unwrap(), vec![0; 3 * 512]);
        assert_eq!(fault.shard_len_queries.load(Ordering::Relaxed), requests);
    }
    fault.offset.store(2 * 1024, Ordering::SeqCst);
    fault.errno.store(5, Ordering::SeqCst);
    assert_io(engine.read(512, 3 * 512).await, 5);
}
