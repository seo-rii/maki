//! BUG-020: a failed positional write may have extended the journal. Its
//! incomplete suffix must not survive a shorter retry or become sealed.

use std::io;
use std::sync::{Arc, Mutex};

use maki_core::volume::{Volume, VolumeOptions};
use maki_format::geometry::Geometry;
use maki_format::journal::SEGMENT_HEADER_SIZE;
use maki_format::superblock::Superblock;
use maki_format::{init, layout};
use maki_test_support::crash_backing::FaultOp;
use maki_test_support::{failpoints, CrashableBacking};
use uuid::Uuid;

#[derive(Default)]
struct Faults {
    partial_write: Option<usize>,
    fail_truncate: bool,
}

struct PartialWriteBacking {
    inner: Arc<CrashableBacking>,
    faults: Arc<Mutex<Faults>>,
}

fn is_segment(path: &str) -> bool {
    path.strip_prefix("journal/")
        .and_then(layout::parse_journal_segment)
        .is_some()
}

/// A `CrashableBacking` whose hooks cut one journal record write short
/// (`partial_write`: the bytes it keeps) or fail a segment's length change.
fn partial_write_backing() -> PartialWriteBacking {
    let inner = Arc::new(CrashableBacking::new());
    let faults = Arc::new(Mutex::new(Faults::default()));
    let partial = faults.clone();
    inner.set_partial_write_hook(Some(Arc::new(move |op| match *op {
        FaultOp::WriteAt { path, offset, len }
            if is_segment(path) && offset >= SEGMENT_HEADER_SIZE as u64 =>
        {
            let keep = partial.lock().unwrap().partial_write.take()?;
            assert!(keep < len, "fault must leave a partial record");
            Some((
                keep,
                io::Error::new(io::ErrorKind::StorageFull, "partial ENOSPC"),
            ))
        }
        _ => None,
    })));
    let truncate = faults.clone();
    inner.set_fault_hook(Some(Arc::new(move |op| match *op {
        FaultOp::SetLen { path, .. }
            if is_segment(path) && truncate.lock().unwrap().fail_truncate =>
        {
            Some(io::Error::other("journal truncate failed"))
        }
        _ => None,
    })));
    PartialWriteBacking { inner, faults }
}

fn options() -> VolumeOptions {
    VolumeOptions {
        journal_segment_size: 2048,
    }
}

fn new_volume(backing: &PartialWriteBacking) -> Volume {
    init::create_volume(
        backing.inner.as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: Uuid::from_u128(0xB020),
            provider_type: "fake".into(),
            crypto_compatibility_id: "test-profile-v1".into(),
            key_identity: "k".into(),
            geometry: Geometry::compute(512, 512, 512, 1024, 512 * 64, 512 * 16).unwrap(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    Volume::recover(backing.inner.clone(), options()).unwrap()
}

#[test]
fn shorter_retry_after_partial_append_does_not_seal_the_failed_suffix() {
    let _guard = failpoints::test_lock();
    let backing = partial_write_backing();
    let mut volume = new_volume(&backing);
    let first = vec![1; 932];
    let short = vec![2; 64];
    let last = vec![3; 1024];
    volume.write_ct(0, &first, true).unwrap();
    backing.faults.lock().unwrap().partial_write = Some(700);
    assert!(volume.write_ct(1, &[9; 1000], false).is_err());
    assert_eq!(volume.write_ct(2, &short, false).unwrap(), 2);
    volume.write_ct(3, &last, true).unwrap(); // rolls the shorter retry's segment
    assert_eq!(volume.journal_segment_count(), 2);
    drop(volume);
    backing.inner.crash_all_lost();

    let volume = Volume::recover(backing.inner, options())
        .expect("a shorter retry must not leave corrupt bytes in the sealed segment");
    assert_eq!(volume.read_ct(0).unwrap().unwrap().1, first);
    assert!(volume.read_ct(1).unwrap().is_none());
    assert_eq!(volume.read_ct(2).unwrap().unwrap().1, short);
    assert_eq!(volume.read_ct(3).unwrap().unwrap().1, last);
}

#[test]
fn flush_and_roll_after_a_partial_append_make_tail_cleanup_durable() {
    for flush_before_roll in [false, true] {
        let _guard = failpoints::test_lock();
        let backing = partial_write_backing();
        let mut volume = new_volume(&backing);
        let first = vec![1; 932];
        let next = vec![2; 1024];
        volume.write_ct(0, &first, true).unwrap();
        let original_segment = volume.journal_active_segment_path().unwrap();
        backing.faults.lock().unwrap().partial_write = Some(700);
        assert!(volume.write_ct(1, &[9; 1000], false).is_err());
        if flush_before_roll {
            volume.flush().unwrap();
        }
        volume.write_ct(2, &next, true).unwrap(); // rolls without retrying the failed record
        drop(volume);
        // The failed syscall's written prefix may reach disk; an unsynced
        // truncation alone cannot protect the now non-final segment.
        backing.inner.crash_keep_torn_prefix(&original_segment, 700);

        let volume = Volume::recover(backing.inner, options()).unwrap_or_else(|error| {
            panic!("failed suffix survived a roll (flush={flush_before_roll}): {error}")
        });
        assert_eq!(volume.read_ct(0).unwrap().unwrap().1, first);
        assert!(volume.read_ct(1).unwrap().is_none());
        assert_eq!(volume.read_ct(2).unwrap().unwrap().1, next);
    }
}

#[test]
fn failed_tail_cleanup_blocks_appends_and_flush_until_retry_succeeds() {
    let _guard = failpoints::test_lock();
    let backing = partial_write_backing();
    let mut volume = new_volume(&backing);
    volume.write_ct(0, &[1; 932], true).unwrap();
    backing.faults.lock().unwrap().partial_write = Some(700);
    assert!(volume.write_ct(1, &[9; 1000], false).is_err());
    assert!(!volume.journal_writeback_uncertain());
    backing.faults.lock().unwrap().fail_truncate = true;
    assert!(volume.write_ct(2, &[2; 64], true).is_err());
    // A barrier that cannot truncate the torn tail fails like a failed
    // sync, and is reported and counted as one.
    assert!(volume.journal_writeback_uncertain());
    assert!(volume.flush().is_err());
    assert!(volume.flush().is_err());
    assert_eq!(volume.journal_appended_sequence(), 1);
    assert!(volume.journal_writeback_uncertain());
    assert_eq!(volume.journal_sync_failures(), 2);

    backing.faults.lock().unwrap().fail_truncate = false;
    volume.flush().unwrap();
    assert!(!volume.journal_writeback_uncertain());
    assert_eq!(volume.journal_sync_failures(), 2);
    assert_eq!(volume.write_ct(2, &[2; 64], true).unwrap(), 2);
    drop(volume);
    backing.inner.crash_all_lost();
    let volume = Volume::recover(backing.inner, options()).unwrap();
    assert!(volume.read_ct(1).unwrap().is_none());
    assert_eq!(volume.read_ct(2).unwrap().unwrap().1, vec![2; 64]);
}
