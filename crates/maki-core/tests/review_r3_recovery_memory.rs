//! MAKI-025: attach validates with fixed scan scratch, then replays ciphertext
//! through a bounded batch into durable slots before publishing the recovered
//! checkpoint. Segment/allocation metadata and the public all-record scan API
//! have separate memory costs.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;

use maki_backing::{Backing, FileBacking};
use maki_core::recovery::{scan_journal, JournalRepair, RecoveryError};
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::durable_proof::DurableProofStore;
use maki_format::geometry::Geometry;
use maki_format::journal::{
    encode_record, scan_segment_bounded, DurableMark, JournalRecord, ScanOutcome, SegmentHeader,
    SEGMENT_HEADER_SIZE,
};
use maki_format::superblock::Superblock;
use maki_format::{init, layout};
use maki_test_support::crash_backing::FaultOp;
use maki_test_support::CrashableBacking;
use uuid::Uuid;

#[derive(Clone, Copy, Default, Debug)]
struct Allocations {
    live: isize,
    peak: usize,
    largest: usize,
}

thread_local! {
    static ALLOCATIONS: Cell<Option<Allocations>> = const { Cell::new(None) };
}

struct MeasuredAllocator;

fn account(delta: isize, allocated: usize) {
    let _ = ALLOCATIONS.try_with(|cell| {
        if let Some(mut stats) = cell.get() {
            stats.live += delta;
            stats.peak = stats.peak.max(stats.live.max(0) as usize);
            stats.largest = stats.largest.max(allocated);
            cell.set(Some(stats));
        }
    });
}

unsafe impl GlobalAlloc for MeasuredAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            account(layout.size() as isize, layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            account(layout.size() as isize, layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        account(-(layout.size() as isize), 0);
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let ptr = unsafe { System.realloc(ptr, layout, size) };
        if !ptr.is_null() {
            account(size as isize - layout.size() as isize, size);
        }
        ptr
    }
}

#[global_allocator]
static ALLOCATOR: MeasuredAllocator = MeasuredAllocator;

struct Fixture {
    _directory: tempfile::TempDir,
    backing: Arc<dyn Backing>,
    superblock: Superblock,
}

impl Fixture {
    fn new() -> Self {
        Self::with_units(2048)
    }

    fn with_units(units: u64) -> Self {
        Self::with_geometry(Geometry::compute(512, 512, 512, 4096, units * 512, 1 << 16).unwrap())
    }

    fn with_geometry(geometry: Geometry) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let backing: Arc<dyn Backing> = Arc::new(FileBacking::new(directory.path()).unwrap());
        let superblock = Superblock {
            generation: 0,
            volume_uuid: Uuid::from_u128(0x2500),
            provider_type: "fake".into(),
            crypto_compatibility_id: "recovery-memory".into(),
            key_identity: "key".into(),
            geometry,
            format_version: 1,
            created_unix: 0,
        };
        init::create_volume(backing.as_ref(), superblock.clone()).unwrap();
        Self {
            _directory: directory,
            backing,
            superblock,
        }
    }

    fn segment(&self, body: &[u8], durable_body: Option<usize>) {
        let file = self
            .backing
            .open(&layout::journal_segment(0), true)
            .unwrap();
        let header = SegmentHeader {
            segment_index: 0,
            volume_uuid: self.superblock.volume_uuid,
            base_sequence: 1,
        }
        .encode();
        file.set_len(0).unwrap();
        file.write_at(0, &header).unwrap();
        file.write_at(header.len() as u64, body).unwrap();
        if let Some(bytes) = durable_body {
            let mark = DurableMark {
                segment_index: 0,
                durable_size: (SEGMENT_HEADER_SIZE + bytes) as u64,
            };
            self.backing
                .open(layout::JOURNAL_DURABLE_MARK, true)
                .unwrap()
                .write_at(0, &mark.encode())
                .unwrap();
        } else if self.backing.exists(layout::JOURNAL_DURABLE_MARK).unwrap() {
            self.backing.remove(layout::JOURNAL_DURABLE_MARK).unwrap();
        }
    }
}

fn distinct_recovery_allocations(records: u64) -> Allocations {
    let fixture = Fixture::with_units(records);
    fixture.segment(&[], None);
    let file = fixture
        .backing
        .open(&layout::journal_segment(0), false)
        .unwrap();
    let mut position = SEGMENT_HEADER_SIZE as u64;
    for sequence in 1..=records {
        let bytes = encode_record(&JournalRecord {
            sequence,
            unit_index: sequence - 1,
            payload: vec![sequence as u8; 4096],
        })
        .unwrap();
        file.write_at(position, &bytes).unwrap();
        position += bytes.len() as u64;
    }
    file.sync_data().unwrap();
    fixture.backing.sync_dir(layout::JOURNAL_DIR).unwrap();
    let mut proof =
        DurableProofStore::load(fixture.backing.as_ref(), fixture.superblock.volume_uuid).unwrap();
    proof.durable_sequence = records;
    proof.segment_index = 0;
    proof.durable_size = position;
    DurableProofStore::advance(fixture.backing.as_ref(), &mut proof).unwrap();

    ALLOCATIONS.with(|cell| cell.set(Some(Allocations::default())));
    let result = Volume::recover(fixture.backing.clone(), VolumeOptions::default());
    let stats = ALLOCATIONS.with(|cell| cell.replace(None).unwrap());
    let volume = result.unwrap();
    assert_eq!(volume.checkpoint_sequence(), records);
    assert_eq!(volume.journal_durable_sequence(), records);
    assert_eq!(volume.journal_segment_count(), 0);
    assert_eq!(volume.overlay_len(), 0);
    for unit in [0, records / 2, records - 1] {
        let sequence = unit + 1;
        assert_eq!(
            volume.read_ct(unit).unwrap().unwrap(),
            (sequence, vec![sequence as u8; 4096])
        );
    }
    stats
}

#[test]
fn distinct_unit_recovery_checkpoints_with_a_bounded_payload_working_set() {
    let small = distinct_recovery_allocations(128);
    let large = distinct_recovery_allocations(4096);
    eprintln!("distinct recovery allocations: small={small:?}, large={large:?}");
    assert!(
        large.largest <= 128 * 1024,
        "one allocation must remain geometry bounded: small={small:?}, large={large:?}"
    );
    assert!(
        large.peak <= 4 * 1024 * 1024 && large.peak <= small.peak + 2 * 1024 * 1024,
        "distinct replay payloads must be checkpointed in bounded batches: small={small:?}, large={large:?}"
    );
}

#[test]
fn crash_during_batched_replay_restarts_from_the_durable_journal() {
    let backing = Arc::new(CrashableBacking::new());
    let superblock = Superblock {
        generation: 0,
        volume_uuid: Uuid::from_u128(0x2501),
        provider_type: "fake".into(),
        crypto_compatibility_id: "recovery-retry".into(),
        key_identity: "key".into(),
        geometry: Geometry::compute(512, 512, 512, 4096, 1 << 20, 1 << 16).unwrap(),
        format_version: 1,
        created_unix: 0,
    };
    init::create_volume(backing.as_ref(), superblock).unwrap();
    let mut volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
    for sequence in 1..=12 {
        volume
            .write_ct((sequence - 1) % 4, &[sequence as u8; 4096], false)
            .unwrap();
    }
    volume.flush().unwrap();
    drop(volume);

    backing.set_fault_hook(Some(Arc::new(|operation| match operation {
        FaultOp::SyncData { path } if path.ends_with(".dat") => {
            Some(std::io::Error::other("replay shard sync failed"))
        }
        _ => None,
    })));
    assert!(Volume::recover(backing.clone(), VolumeOptions::default()).is_err());
    backing.set_fault_hook(None);
    backing.crash_all_lost();

    let volume = Volume::recover(backing, VolumeOptions::default())
        .expect("durable journal must retry after interrupted bounded replay");
    assert_eq!(volume.checkpoint_sequence(), 12);
    assert_eq!(volume.journal_segment_count(), 0);
    for unit in 0..4 {
        let sequence = 9 + unit;
        assert_eq!(
            volume.read_ct(unit).unwrap().unwrap(),
            (sequence, vec![sequence as u8; 4096])
        );
    }
}

fn covered_scan_allocations(records: u64) -> Allocations {
    let fixture = Fixture::new();
    fixture.segment(&[], None);
    let file = fixture
        .backing
        .open(&layout::journal_segment(0), false)
        .unwrap();
    let mut position = SEGMENT_HEADER_SIZE as u64;
    for sequence in 1..=records {
        let record = encode_record(&JournalRecord {
            sequence,
            unit_index: 0,
            payload: vec![sequence as u8; 4096],
        })
        .unwrap();
        file.write_at(position, &record).unwrap();
        position += record.len() as u64;
    }
    // The fixture and its payload construction are outside measurement. The
    // real-file backing does not accumulate read-event traces or copy a mock
    // file image, and scan_journal only borrows the pre-existing fixture.
    ALLOCATIONS.with(|cell| cell.set(Some(Allocations::default())));
    let result = scan_journal(&fixture.backing, &fixture.superblock, records, position);
    let stats = ALLOCATIONS.with(|cell| cell.replace(None).unwrap());
    let scan = result.unwrap();
    assert!(scan.replay.is_empty());
    assert_eq!(scan.segments[0].record_count, records);
    assert_eq!(scan.durable_sequence, records);
    assert!(scan.repairs.is_empty());
    stats
}

#[test]
fn checkpoint_covered_segments_use_bounded_scan_memory() {
    let small = covered_scan_allocations(256);
    let large = covered_scan_allocations(16_384);
    eprintln!("covered segment scan allocations: small={small:?}, large={large:?}");
    assert!(
        large.largest <= 128 * 1024,
        "a segment must not become one allocation: small={small:?}, large={large:?}"
    );
    assert!(
        large.peak <= 512 * 1024 && large.peak <= small.peak + 64 * 1024,
        "covered records must be discarded during scanning: small={small:?}, large={large:?}"
    );
}

fn overwrite_fixture(records: u64) -> Fixture {
    let fixture = Fixture::new();
    fixture.segment(&[], None);
    let file = fixture
        .backing
        .open(&layout::journal_segment(0), false)
        .unwrap();
    let mut position = SEGMENT_HEADER_SIZE as u64;
    for sequence in 1..=records {
        let bytes = encode_record(&JournalRecord {
            sequence,
            unit_index: (sequence - 1) % 4,
            payload: vec![sequence as u8; 4096],
        })
        .unwrap();
        file.write_at(position, &bytes).unwrap();
        position += bytes.len() as u64;
    }
    file.sync_data().unwrap();
    fixture.backing.sync_dir(layout::JOURNAL_DIR).unwrap();
    let mut proof =
        DurableProofStore::load(fixture.backing.as_ref(), fixture.superblock.volume_uuid).unwrap();
    proof.durable_sequence = records;
    proof.segment_index = 0;
    proof.durable_size = position;
    DurableProofStore::advance(fixture.backing.as_ref(), &mut proof).unwrap();
    fixture
}

fn overwrite_recovery_allocations(records: u64) -> Allocations {
    let fixture = overwrite_fixture(records);
    // Measure the entire attach-level recovery, including bounded replay into
    // slots and checkpoint publication. Fixtures and assertions allocate
    // outside this interval.
    ALLOCATIONS.with(|cell| cell.set(Some(Allocations::default())));
    let result = Volume::recover(fixture.backing.clone(), VolumeOptions::default());
    let stats = ALLOCATIONS.with(|cell| cell.replace(None).unwrap());
    let volume = result.unwrap();
    assert_eq!(volume.checkpoint_sequence(), records);
    assert_eq!(volume.journal_durable_sequence(), records);
    assert_eq!(volume.journal_segment_count(), 0);
    assert_eq!(volume.overlay_len(), 0);
    assert_eq!(volume.overlay_bytes(), 0);
    for unit in 0..4 {
        let latest = records - ((records - 1 - unit) % 4);
        assert_eq!(
            volume.read_ct(unit).unwrap().unwrap(),
            (latest, vec![latest as u8; 4096])
        );
    }
    stats
}

#[test]
fn repeated_overwrites_use_bounded_batches_during_full_recovery() {
    let small = overwrite_recovery_allocations(256);
    let large = overwrite_recovery_allocations(16_384);
    eprintln!("overwrite recovery allocations: small={small:?}, large={large:?}");
    assert!(
        large.largest <= 128 * 1024,
        "recovery must not retain all record descriptors: small={small:?}, large={large:?}"
    );
    assert!(
        large.peak <= 2 * 1024 * 1024 && large.peak <= small.peak + 256 * 1024,
        "replay checkpointing must retain a bounded batch, not history: small={small:?}, large={large:?}"
    );
}

fn deep_check_allocations(records: u64) -> Allocations {
    let fixture = overwrite_fixture(records);
    ALLOCATIONS.with(|cell| cell.set(Some(Allocations::default())));
    let result = maki_core::check::deep_check(fixture.backing.clone(), 256 << 20);
    let stats = ALLOCATIONS.with(|cell| cell.replace(None).unwrap());
    let report = result.unwrap();
    assert!(report.ok(), "{:?}", report.errors);
    assert!(report.info.contains(&format!(
        "journal: 1 segment(s), {records} record(s) newer than the checkpoint, durable sequence {records}"
    )));
    stats
}

#[test]
fn deep_check_does_not_retain_the_replay_payload_history() {
    let small = deep_check_allocations(256);
    let large = deep_check_allocations(16_384);
    eprintln!("deep check allocations: small={small:?}, large={large:?}");
    assert!(
        large.largest <= 128 * 1024
            && large.peak <= 512 * 1024
            && large.peak <= small.peak + 64 * 1024,
        "a read-only report must not retain replay history: small={small:?}, large={large:?}"
    );
}

#[test]
fn deep_check_preserves_checkpoint_counts_tail_repairs_and_read_only_state() {
    use maki_format::ab::AbStore;
    use maki_format::checkpoint::{CheckpointState, CHECKPOINT_STATE_A, CHECKPOINT_STATE_B};

    for checkpoint in [0, 5, 12] {
        let fixture = Fixture::new();
        bind_key_canary(fixture.backing.as_ref(), fixture.superblock.volume_uuid);
        let mut volume =
            Volume::recover(fixture.backing.clone(), VolumeOptions::default()).unwrap();
        // Publish covered writes to their slots through a normal checkpoint.
        // The active segment retains the covered and uncovered records.
        for sequence in 1..=12 {
            assert_eq!(
                volume
                    .write_ct((sequence - 1) % 4, &[sequence as u8; 4096], true)
                    .unwrap(),
                sequence
            );
            if sequence == checkpoint {
                assert_eq!(volume.checkpoint().unwrap(), checkpoint);
            }
        }
        assert_eq!(volume.checkpoint_sequence(), checkpoint);
        assert_eq!(volume.journal_segment_count(), 1);
        let active = volume.journal_active_segment_path().unwrap();
        drop(volume);
        let store = AbStore::new(CHECKPOINT_STATE_A, CHECKPOINT_STATE_B);
        let before = store
            .side_generations::<CheckpointState>(fixture.backing.as_ref())
            .unwrap();
        let file = fixture.backing.open(&active, false).unwrap();
        let valid_end = file.len().unwrap();
        file.write_at(valid_end, &record(13)[..47]).unwrap();
        let report = maki_core::check::deep_check(fixture.backing.clone(), 256 << 20).unwrap();
        assert!(report.ok(), "{:?}", report.errors);
        assert!(report.info.contains(&format!(
            "journal: 1 segment(s), {} record(s) newer than the checkpoint, durable sequence 12",
            12 - checkpoint
        )));
        assert!(report
            .info
            .iter()
            .any(|line| line.contains(&format!("would truncate it to {valid_end} bytes"))));
        assert_eq!(file.len().unwrap(), valid_end + 47);
        assert_eq!(
            store
                .side_generations::<CheckpointState>(fixture.backing.as_ref())
                .unwrap(),
            before
        );
    }
}

#[test]
fn superseded_durable_record_damage_is_still_rejected() {
    let fixture = overwrite_fixture(12);
    let file = fixture
        .backing
        .open(&layout::journal_segment(0), false)
        .unwrap();
    // Sequence 1 has already been overwritten twice. Its bytes still belong
    // to the required durable prefix, even without the optional mark.
    file.write_at((SEGMENT_HEADER_SIZE + 32) as u64, &[0x80])
        .unwrap();
    file.sync_data().unwrap();
    let result = Volume::recover(fixture.backing.clone(), VolumeOptions::default());
    let error = match result {
        Err(RecoveryError::Corrupt(error)) => error,
        Err(error) => panic!("expected durable corruption, got {error}"),
        Ok(_) => panic!("superseded durable damage was accepted"),
    };
    // Scanning stops at the damaged old record, so the required-boundary
    // check refuses the scan before its requested H=12 can be reached.
    assert!(error.contains("required durable record 12"), "{error}");
    let report = maki_core::check::deep_check(fixture.backing.clone(), 256 << 20).unwrap();
    assert!(!report.ok());
    assert!(report
        .errors
        .iter()
        .any(|error| error.contains("required durable record 12")));
}

#[test]
fn public_scan_preserves_all_superseded_records_in_sequence_order() {
    let fixture = overwrite_fixture(12);
    let scan = scan_journal(&fixture.backing, &fixture.superblock, 0, 256 << 20).unwrap();
    assert_eq!(scan.replay.len(), 12);
    for (index, record) in scan.replay.iter().enumerate() {
        let sequence = index as u64 + 1;
        assert_eq!(record.sequence, sequence);
        assert_eq!(record.unit_index, (sequence - 1) % 4);
        assert_eq!(record.payload, vec![sequence as u8; 4096]);
    }
    let recovered = maki_core::recovery::recover(&fixture.backing, 256 << 20).unwrap();
    assert_eq!(recovered.replay, scan.replay);
}

#[test]
fn latest_replay_spans_segments_and_checkpoints_the_latest_versions() {
    let fixture = Fixture::new();
    let options = VolumeOptions {
        journal_segment_size: 4096,
    };
    let mut volume = Volume::recover(fixture.backing.clone(), options.clone()).unwrap();
    for sequence in 1..=24 {
        assert_eq!(
            volume
                .write_ct((sequence - 1) % 4, &[sequence as u8; 512], false)
                .unwrap(),
            sequence
        );
        if sequence == 8 {
            volume.flush().unwrap();
            assert_eq!(volume.checkpoint().unwrap(), 8);
        }
    }
    volume.flush().unwrap();
    assert!(volume.journal_segment_count() > 1);
    drop(volume);

    let report = maki_core::check::deep_check(fixture.backing.clone(), 4096).unwrap();
    assert!(report.ok(), "{:?}", report.errors);
    assert!(report
        .info
        .iter()
        .any(|line| line.contains("16 record(s) newer than the checkpoint, durable sequence 24")));

    let mut volume = Volume::recover(fixture.backing.clone(), options.clone()).unwrap();
    assert_eq!(volume.checkpoint_sequence(), 24);
    assert_eq!(volume.journal_durable_sequence(), 24);
    assert_eq!(volume.journal_segment_count(), 0);
    assert_eq!(volume.overlay_len(), 0);
    for unit in 0..4 {
        assert_eq!(
            volume.read_ct(unit).unwrap().unwrap(),
            (21 + unit, vec![(21 + unit) as u8; 512])
        );
    }
    assert_eq!(volume.checkpoint().unwrap(), 24);
    drop(volume);

    let volume = Volume::recover(fixture.backing.clone(), options).unwrap();
    assert_eq!(volume.checkpoint_sequence(), 24);
    assert_eq!(volume.overlay_len(), 0);
    for unit in 0..4 {
        assert_eq!(
            volume.read_ct(unit).unwrap().unwrap(),
            (21 + unit, vec![(21 + unit) as u8; 512])
        );
    }
}

#[test]
fn a_geometry_oversized_record_is_checked_without_allocating_its_payload() {
    for intact in [false, true] {
        let fixture = Fixture::new();
        let mut body = encode_record(&JournalRecord {
            sequence: 1,
            unit_index: 0,
            payload: vec![5; 1 << 20],
        })
        .unwrap();
        if !intact {
            *body.last_mut().unwrap() ^= 1;
        }
        fixture.segment(&body, None);
        ALLOCATIONS.with(|cell| cell.set(Some(Allocations::default())));
        let result = scan_journal(&fixture.backing, &fixture.superblock, 0, 1 << 20);
        let stats = ALLOCATIONS.with(|cell| cell.replace(None).unwrap());
        if intact {
            assert!(
                matches!(result, Err(RecoveryError::Corrupt(ref error)) if error.contains("maximum ciphertext size"))
            );
        } else {
            // Geometry does not turn an invalid, unsynced payload into a
            // valid record: retain the existing torn-tail classification.
            let scan = result.unwrap();
            assert!(scan.replay.is_empty());
            assert_eq!(scan.segments[0].size, SEGMENT_HEADER_SIZE as u64);
        }
        assert!(stats.largest <= 128 * 1024, "intact={intact}: {stats:?}");
    }
}

fn record(sequence: u64) -> Vec<u8> {
    encode_record(&JournalRecord {
        sequence,
        unit_index: 0,
        payload: vec![sequence as u8; 512],
    })
    .unwrap()
}

#[test]
fn streaming_scan_matches_the_format_scanner_at_tail_and_durability_boundaries() {
    let fixture = Fixture::new();
    let original: Vec<u8> = (1..=3).flat_map(record).collect();
    let record_size = record(1).len();
    let mut cases = vec![original.clone()];
    for end in [
        0,
        1,
        31,
        32,
        record_size - 1,
        record_size + 17,
        original.len() - 1,
    ] {
        cases.push(original[..end].to_vec());
    }
    for offset in [0, 31, 32, record_size, record_size + 39, original.len() - 1] {
        let mut bad = original.clone();
        bad[offset] ^= 0x80;
        cases.push(bad);
    }
    let mut zeros = original.clone();
    zeros.resize(original.len() + 128 * 1024 + 3, 0);
    cases.push(zeros.clone());
    *zeros.last_mut().unwrap() = 1;
    cases.push(zeros);
    cases.push(vec![0; 128 * 1024 + 7]);
    let mut wrong_sequence = record(1);
    wrong_sequence.extend(record(7));
    cases.push(wrong_sequence);
    let mut impossible_length = record(1);
    impossible_length[20..24]
        .copy_from_slice(&(maki_format::journal::MAX_PAYLOAD + 1).to_le_bytes());
    let header_crc = crc32fast::hash(&impossible_length[..28]);
    impossible_length[28..32].copy_from_slice(&header_crc.to_le_bytes());
    cases.push(impossible_length);
    cases.push(
        encode_record(&JournalRecord {
            sequence: 1,
            unit_index: 0,
            payload: Vec::new(),
        })
        .unwrap(),
    );

    for (case, body) in cases.iter().enumerate() {
        for durable in [None, Some(0), Some(body.len() / 2), Some(body.len())] {
            fixture.segment(body, durable);
            let (records, expected) = scan_segment_bounded(body, 1, durable.unwrap_or(0));
            let actual = scan_journal(&fixture.backing, &fixture.superblock, 1, 1 << 20);
            match expected {
                ScanOutcome::Corrupt { at, reason } => {
                    let error = match actual {
                        Err(RecoveryError::Corrupt(error)) => error,
                        _ => panic!(
                            "case={case}, durable={durable:?}: expected corrupt at {at}: {reason}"
                        ),
                    };
                    assert!(
                        error.contains(&reason),
                        "case={case}, durable={durable:?}: {error}"
                    );
                }
                outcome => {
                    let scan = actual.unwrap_or_else(|error| {
                        panic!("case={case}, durable={durable:?}: {error}")
                    });
                    let accepted = records
                        .iter()
                        .map(|record| 32 + record.payload.len())
                        .sum::<usize>();
                    let end = match outcome {
                        ScanOutcome::TornTail { at } => at,
                        ScanOutcome::Clean => accepted,
                        ScanOutcome::Corrupt { .. } => unreachable!(),
                    };
                    assert_eq!(scan.segments[0].size, (SEGMENT_HEADER_SIZE + end) as u64);
                    assert_eq!(scan.segments[0].record_count, records.len() as u64);
                    assert_eq!(
                        scan.replay,
                        records
                            .into_iter()
                            .filter(|record| record.sequence > 1)
                            .collect::<Vec<_>>()
                    );
                    let repairs = if end < body.len() {
                        vec![JournalRepair::Truncate {
                            path: layout::journal_segment(0),
                            len: (SEGMENT_HEADER_SIZE + end) as u64,
                        }]
                    } else {
                        Vec::new()
                    };
                    assert_eq!(scan.repairs, repairs, "case={case}, durable={durable:?}");
                }
            }
            assert_eq!(
                fixture
                    .backing
                    .open(&layout::journal_segment(0), false)
                    .unwrap()
                    .len()
                    .unwrap(),
                (SEGMENT_HEADER_SIZE + body.len()) as u64,
                "the scan must stay read-only"
            );
        }
    }
}

#[test]
fn a_creation_segment_must_be_zero_beyond_the_first_read_chunk() {
    for all_zero in [true, false] {
        let fixture = Fixture::new();
        let mut image = vec![0; 128 * 1024 + 11];
        if !all_zero {
            *image.last_mut().unwrap() = 1;
        }
        fixture
            .backing
            .open(&layout::journal_segment(0), true)
            .unwrap()
            .write_at(0, &image)
            .unwrap();
        let result = scan_journal(&fixture.backing, &fixture.superblock, 0, 1 << 20);
        if all_zero {
            let scan = result.unwrap();
            assert!(scan.segments.is_empty());
            assert_eq!(
                scan.repairs,
                [JournalRepair::Discard {
                    path: layout::journal_segment(0)
                }]
            );
        } else {
            assert!(
                matches!(result, Err(RecoveryError::Corrupt(ref error)) if error.contains("invalid header"))
            );
        }
    }
}

#[test]
fn normalized_prefix_fingerprint_matches_rewrite_chunk_boundaries() {
    for torn in [false, true] {
        let fixture = Fixture::new();
        let mut body: Vec<u8> = (1..=257).flat_map(record).collect();
        if torn {
            body.extend_from_slice(&record(258)[..47]);
        } else {
            body.resize(body.len() + 70_000, 0);
        }
        fixture.segment(&body, None);
        let volume = Volume::recover(
            fixture.backing.clone(),
            VolumeOptions {
                journal_segment_size: 1 << 20,
            },
        )
        .unwrap();
        assert_eq!(volume.checkpoint_sequence(), 257);
        assert_eq!(volume.journal_durable_sequence(), 257);
        assert_eq!(volume.journal_segment_count(), 0);
        assert_eq!(volume.read_ct(0).unwrap().unwrap(), (257, vec![1; 512]));
        assert!(!fixture.backing.exists(&layout::journal_segment(0)).unwrap());
    }
}

// F06: 1 MiB is a batching target; one permitted ciphertext can be larger.
// Oversized records must be applied before the scanner allocates their successor.
#[test]
fn review_f06_large_ciphertexts_do_not_overlap_in_replay_or_slot_encoding() {
    for payload_size in [(1 << 20) - 33, (1 << 20) - 32, 1 << 20, 16 << 20] {
        let fixture = Fixture::with_geometry(
            Geometry::compute(512, 512, 512, payload_size, 1024, 1024).unwrap(),
        );
        let mut volume =
            Volume::recover(fixture.backing.clone(), VolumeOptions::default()).unwrap();
        for unit in 0..2 {
            volume
                .write_ct(unit, &vec![0x71 + unit as u8; payload_size as usize], true)
                .unwrap();
        }
        drop(volume);
        ALLOCATIONS.with(|cell| cell.set(Some(Allocations::default())));
        let recovered = Volume::recover(fixture.backing.clone(), VolumeOptions::default());
        let stats = ALLOCATIONS.with(|cell| cell.replace(None).unwrap());
        let recovered = recovered.unwrap();
        let budget = (1 << 20) + payload_size as usize + (256 << 10);
        assert!(stats.peak <= budget,
            "replay held excess large payloads: size={payload_size}, stats={stats:?}, budget={budget}");
        assert!(
            stats.largest <= (payload_size as usize).max(128 << 10),
            "slot encoding copied a full ciphertext: size={payload_size}, stats={stats:?}"
        );
        assert_eq!(recovered.checkpoint_sequence(), 2);
        for unit in 0..2 {
            assert_eq!(
                recovered.read_ct(unit).unwrap().unwrap(),
                (unit + 1, vec![0x71 + unit as u8; payload_size as usize])
            );
        }
    }
}

/// What an engine's first attach stores before any write: a key canary bound
/// to the volume. Without one, a volume with history but no ciphertext is
/// refused by every attach, and the deep check reports that; this fixture is
/// about the journal, not the canary.
fn bind_key_canary(backing: &dyn Backing, volume_uuid: uuid::Uuid) {
    let ab = maki_format::ab::AbStore::new(layout::KEY_CANARY_A, layout::KEY_CANARY_B);
    let mut canary = maki_format::canary::KeyCanary {
        generation: 0,
        volume_uuid,
        unit_index: maki_format::canary::CANARY_UNIT_INDEX,
        ciphertext: vec![0x5a; 64],
    };
    ab.store(backing, &mut canary).unwrap();
    ab.store(backing, &mut canary).unwrap();
}

#[test]
fn deep_check_retains_one_index_for_uncovered_writes() {
    let records = 32_768;
    let fixture = Fixture::with_units(records);
    let mut body = Vec::new();
    for sequence in 1..=records {
        body.extend(
            encode_record(&JournalRecord {
                sequence,
                unit_index: sequence - 1,
                payload: vec![1],
            })
            .unwrap(),
        );
    }
    fixture.segment(&body, Some(body.len()));
    ALLOCATIONS.with(|cell| cell.set(Some(Allocations::default())));
    let report = maki_core::check::deep_check(fixture.backing, 4096).unwrap();
    let stats = ALLOCATIONS.with(|cell| cell.replace(None).unwrap());
    assert!(report.ok(), "{report:?}");
    // One B-tree node per six or more keys plus fixed scan buffers.
    assert!(stats.peak < 24 * records as usize + 256 * 1024, "{stats:?}");
}
