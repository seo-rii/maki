//! Journal segment names and sequence ranges that no writer or crash
//! produces: a file already under the index the writer is about to create,
//! a covered segment that is already gone when a checkpoint reclaims it,
//! and covered segments whose sequence ranges overlap or start at zero.
//!
//! Each is a state only outside interference (an operator, a tool, a stale
//! or foreign copy under a canonical name) can leave. The writer must not
//! destroy such a file silently, must not wedge on an absence that is the
//! very state its deletion wants, and recovery must not accept a range a
//! writer cannot have written.

use std::sync::Arc;

use uuid::Uuid;

use maki_backing::Backing;
use maki_core::error::CoreError;
use maki_core::recovery::RecoveryError;
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::geometry::Geometry;
use maki_format::journal::{encode_record, JournalRecord, SegmentHeader, SEGMENT_HEADER_SIZE};
use maki_format::superblock::Superblock;
use maki_format::{init, layout};
use maki_test_support::failpoints;
use maki_test_support::CrashableBacking;

const UNIT: u32 = 512;
const CT_LEN: usize = 540;
const SEGMENT: u64 = 4096;
const RECORD: u64 = 32 + CT_LEN as u64;
const RECORDS_PER_SEGMENT: u64 = (SEGMENT - 48) / RECORD; // 7
const DEVICE_UNITS: u64 = 1024;
const VOLUME_UUID: Uuid = Uuid::from_u128(0x5E6_A4E5);

fn geometry() -> Geometry {
    Geometry::compute(512, UNIT, 512, 544, UNIT as u64 * DEVICE_UNITS, 512 * 64).unwrap()
}

fn superblock() -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: VOLUME_UUID,
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: geometry(),
        format_version: 1,
        created_unix: 0,
    }
}

fn options() -> VolumeOptions {
    VolumeOptions {
        journal_segment_size: SEGMENT,
    }
}

fn new_volume(backing: &Arc<CrashableBacking>) -> Volume {
    init::create_volume(backing.as_ref(), superblock()).unwrap();
    Volume::recover(backing.process(), options()).unwrap()
}

fn recover(backing: &Arc<CrashableBacking>) -> Result<Volume, RecoveryError> {
    Volume::recover(backing.process(), options())
}

fn ct(stamp: u8) -> Vec<u8> {
    vec![stamp; CT_LEN]
}

fn expect_corrupt(result: Result<Volume, RecoveryError>) -> String {
    match result.map(|_| ()) {
        Err(RecoveryError::Corrupt(msg)) => msg,
        Err(other) => panic!("expected Corrupt, got {other:?}"),
        Ok(()) => panic!("expected Corrupt, recovery succeeded"),
    }
}

fn read_file(backing: &CrashableBacking, path: &str) -> Vec<u8> {
    let file = backing.open(path, false).unwrap();
    let mut buf = vec![0u8; file.len().unwrap() as usize];
    file.read_at(0, &mut buf).unwrap();
    buf
}

fn replace_file(backing: &CrashableBacking, path: &str, bytes: &[u8]) {
    if backing.exists(path).unwrap() {
        backing.remove(path).unwrap();
    }
    let file = backing.open(path, true).unwrap();
    file.write_at(0, bytes).unwrap();
    file.sync_data().unwrap();
    backing.sync_dir(layout::JOURNAL_DIR).unwrap();
}

fn header(index: u64, base_sequence: u64) -> Vec<u8> {
    SegmentHeader {
        segment_index: index,
        volume_uuid: VOLUME_UUID,
        base_sequence,
    }
    .encode()
}

/// A file already under the index the writer rolls to is never truncated
/// and reused: it may be a segment holding acknowledged records that a
/// numbering fault or a copy put there. The roll refuses, naming the file,
/// and leaves it byte for byte; once it is gone the writer goes on.
#[test]
fn a_roll_refuses_a_file_already_under_the_next_segment_index() {
    let _guard = failpoints::test_lock();
    let backing = Arc::new(CrashableBacking::new());
    let mut vol = new_volume(&backing);
    for i in 0..RECORDS_PER_SEGMENT as u8 {
        vol.write_ct(u64::from(i), &ct(i + 1), false).unwrap();
    }
    vol.flush().unwrap();
    assert_eq!(vol.journal_segment_count(), 1);

    let next = layout::journal_segment(1);
    let stray = b"not created by this writer".repeat(8);
    replace_file(&backing, &next, &stray);

    let error = vol
        .write_ct(100, &ct(100), true)
        .expect_err("a roll onto an existing file must fail");
    let message = match &error {
        CoreError::Corrupt(message) => message.clone(),
        other => panic!("expected Corrupt, got {other:?}"),
    };
    let name = next.rsplit('/').next().unwrap();
    assert!(
        message.contains(name) && message.contains("already exists"),
        "{message}"
    );
    assert_eq!(
        read_file(&backing, &next),
        stray,
        "the existing file changed"
    );

    // With the name free again the same write rolls and succeeds.
    backing.remove(&next).unwrap();
    backing.sync_dir(layout::JOURNAL_DIR).unwrap();
    vol.write_ct(100, &ct(100), true).unwrap();
    assert_eq!(vol.journal_segment_count(), 2);
    drop(vol);
    let vol = recover(&backing).unwrap();
    assert_eq!(vol.read_ct(100).unwrap().unwrap().1, ct(100));
    for i in 0..RECORDS_PER_SEGMENT as u8 {
        assert_eq!(vol.read_ct(u64::from(i)).unwrap().unwrap().1, ct(i + 1));
    }
}

/// A covered segment whose file is already gone is in the state its
/// deletion wants. The checkpoint goes on to the later covered segments
/// and retires the overlay instead of failing at it on every attempt, which
/// left the journal growing until it refused writes.
#[test]
fn a_checkpoint_reclaims_past_a_covered_segment_that_is_already_gone() {
    let _guard = failpoints::test_lock();
    let backing = Arc::new(CrashableBacking::new());
    let mut vol = new_volume(&backing);
    for i in 0..(3 * RECORDS_PER_SEGMENT) as u8 {
        vol.write_ct(u64::from(i) % 4, &ct(i + 1), false).unwrap();
    }
    vol.flush().unwrap();
    assert!(vol.journal_segment_count() >= 3);

    backing.remove(&layout::journal_segment(0)).unwrap();
    backing.sync_dir(layout::JOURNAL_DIR).unwrap();

    vol.checkpoint()
        .unwrap_or_else(|e| panic!("a missing covered segment wedged the checkpoint: {e:?}"));
    assert_eq!(vol.journal_covered_segment_count(), 0);
    assert!(
        vol.journal_segment_count() <= 1,
        "covered segments still on disk: {}",
        vol.journal_segment_count()
    );
    for i in 0..4u64 {
        assert!(vol.read_ct(i).unwrap().is_some());
    }
    drop(vol);
    let vol = recover(&backing).unwrap();
    for i in 0..4u64 {
        assert!(vol.read_ct(i).unwrap().is_some());
    }
}

/// The covered-prefix relaxation is for holes that lost unlinks leave, and
/// deleting files never makes ranges overlap: sequences only grow with the
/// segment index. A covered segment whose range starts at or below its
/// predecessor's last record is a stale or foreign file, and recovery
/// refuses it.
#[test]
fn covered_segments_whose_ranges_overlap_are_refused() {
    let _guard = failpoints::test_lock();
    let backing = Arc::new(CrashableBacking::new());
    let mut vol = new_volume(&backing);
    for i in 0..(2 * RECORDS_PER_SEGMENT + 1) as u8 {
        vol.write_ct(u64::from(i) % 3, &ct(i + 1), false).unwrap();
    }
    vol.flush().unwrap();
    // Keep the covered segments on disk: the checkpoint state advances,
    // then their deletion fails.
    let fp = failpoints::fail_n_times(
        "checkpoint.segment_delete",
        1,
        std::io::ErrorKind::Other,
        "unlink failed",
    );
    assert!(vol.checkpoint().is_err());
    drop(fp);
    assert_eq!(vol.checkpoint_sequence(), 2 * RECORDS_PER_SEGMENT + 1);
    assert_eq!(vol.journal_covered_segment_count(), 2);
    drop(vol);

    // seg-1 becomes a copy of seg-0's records under seg-1's own header
    // index: a CRC-valid segment whose range (1..=7) repeats seg-0's.
    let seg0 = read_file(&backing, &layout::journal_segment(0));
    let mut copy = header(1, 1);
    copy.extend_from_slice(&seg0[SEGMENT_HEADER_SIZE..]);
    replace_file(&backing, &layout::journal_segment(1), &copy);

    let msg = expect_corrupt(recover(&backing));
    assert!(
        msg.contains("seg-0000000000000001") && msg.contains("does not follow"),
        "{msg}"
    );
}

/// Sequences start at 1 (SPEC §23): a segment whose base sequence is 0
/// cannot come from a writer, even though it bridges a checkpoint of 0.
#[test]
fn a_segment_with_base_sequence_zero_is_refused() {
    let _guard = failpoints::test_lock();
    let backing = Arc::new(CrashableBacking::new());
    drop(new_volume(&backing));

    let mut seg = header(0, 0);
    seg.extend_from_slice(
        &encode_record(&JournalRecord {
            sequence: 0,
            unit_index: 0,
            payload: ct(1),
        })
        .unwrap(),
    );
    replace_file(&backing, &layout::journal_segment(0), &seg);

    let msg = expect_corrupt(recover(&backing));
    assert!(
        msg.contains("seg-0000000000000000") && msg.contains("base sequence 0"),
        "{msg}"
    );
}
