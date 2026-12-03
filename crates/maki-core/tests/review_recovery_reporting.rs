//! What recovery tells the operator.
//!
//! Recovery removes an unfinished final segment, truncates a torn tail,
//! falls back to the other superblock copy and replays the journal into a
//! new checkpoint. Once it has run, that evidence is gone from the disk, so
//! each repair is logged when it is applied and one line summarizes the
//! recovery. Only names, sequences and byte counts are logged.
//!
//! Its refusals name the evidence that caused them: a segment shorter than
//! the prefix the required durable proof attests is reported as such, not as
//! a short advisory mark, and a core corruption error reaches the operator
//! with one "volume corrupt" label, not two.

use std::io::Write;
use std::sync::{Arc, Mutex};

use maki_backing::Backing;
use maki_core::error::CoreError;
use maki_core::recovery::RecoveryError;
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::journal::{DurableMark, SEGMENT_HEADER_SIZE};
use maki_format::{geometry::Geometry, init, layout, superblock::Superblock};
use maki_test_support::CrashableBacking;

const CT: usize = 1024;
const RECORD: u64 = 32 + CT as u64;

fn options() -> VolumeOptions {
    VolumeOptions {
        journal_segment_size: 4096,
    }
}

fn backing() -> Arc<CrashableBacking> {
    let backing = Arc::new(CrashableBacking::new().with_tearing(512));
    init::create_volume(
        backing.as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: uuid::Uuid::from_u128(0x2026_1203_0003),
            provider_type: "fake".into(),
            crypto_compatibility_id: "test-profile-v1".into(),
            key_identity: "k".into(),
            geometry: Geometry::compute(512, 512, 512, CT as u32, 512 * 64, 512 * 16).unwrap(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    backing
}

fn recover(backing: &Arc<CrashableBacking>) -> Result<Volume, String> {
    Volume::recover(backing.clone() as Arc<dyn Backing>, options()).map_err(|e| e.to_string())
}

fn ct(unit: u64) -> Vec<u8> {
    vec![unit as u8 + 1; CT]
}

/// Attach, acknowledge `count` FUA writes and stop the process. Returns the
/// path of the segment holding them.
fn acknowledged(backing: &Arc<CrashableBacking>, count: u64) -> String {
    let mut volume = recover(backing).unwrap();
    for unit in 0..count {
        volume.write_ct(unit, &ct(unit), true).unwrap();
    }
    let path = volume.journal_active_segment_path().unwrap();
    drop(volume);
    path
}

fn file_len(backing: &Arc<CrashableBacking>, path: &str) -> u64 {
    backing.open(path, false).unwrap().len().unwrap()
}

#[derive(Clone)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Run `run` with an INFO subscriber on this thread; returns its log text.
fn logged<T>(run: impl FnOnce() -> T) -> (T, String) {
    let buffer = Lines(Arc::new(Mutex::new(Vec::new())));
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .with_writer(move || writer.clone())
        .finish();
    let value = tracing::subscriber::with_default(subscriber, run);
    let text = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    (value, text)
}

fn line<'a>(text: &'a str, needle: &str) -> &'a str {
    text.lines()
        .find(|line| line.contains(needle))
        .unwrap_or_else(|| panic!("no log line contains {needle:?}:\n{text}"))
}

#[test]
fn recovery_logs_the_torn_tail_it_truncates() {
    let backing = backing();
    let path = acknowledged(&backing, 2);
    let len = file_len(&backing, &path);
    assert_eq!(len, SEGMENT_HEADER_SIZE as u64 + 2 * RECORD);
    // A record the process began and never acknowledged: a torn tail.
    let file = backing.open(&path, false).unwrap();
    file.write_at(len, &[0xAB; 10]).unwrap();
    file.sync_data().unwrap();
    drop(file);

    let (volume, text) = logged(|| recover(&backing));
    let volume = volume.unwrap();
    assert_eq!(volume.read_ct(1).unwrap().map(|(_, d)| d), Some(ct(1)));
    let name = path.rsplit('/').next().unwrap();
    let truncated = line(&text, "torn tail");
    assert!(truncated.contains("WARN"), "{truncated}");
    assert!(truncated.contains(name), "{truncated}");
    assert!(
        truncated.contains(&format!("old_len={}", len + 10)),
        "{truncated}"
    );
    assert!(truncated.contains(&format!("new_len={len}")), "{truncated}");
}

#[test]
fn recovery_logs_the_unfinished_segment_it_removes() {
    let backing = backing();
    let path = acknowledged(&backing, 2);
    let index = layout::parse_journal_segment(path.rsplit('/').next().unwrap()).unwrap();
    // A successor whose creation never reached its header.
    let unfinished = layout::journal_segment(index + 1);
    drop(backing.open(&unfinished, true).unwrap());
    backing.sync_dir(layout::JOURNAL_DIR).unwrap();

    let (volume, text) = logged(|| recover(&backing));
    volume.unwrap();
    assert!(!backing.exists(&unfinished).unwrap());
    let removed = line(&text, "unfinished");
    assert!(removed.contains("WARN"), "{removed}");
    assert!(
        removed.contains(unfinished.rsplit('/').next().unwrap()),
        "{removed}"
    );
}

#[test]
fn recovery_logs_the_superblock_copy_it_restores() {
    let backing = backing();
    acknowledged(&backing, 1);
    let file = backing.open(layout::SUPERBLOCK_B, false).unwrap();
    file.write_at(0, &[0x5A; 64]).unwrap();
    file.sync_data().unwrap();
    drop(file);

    let (volume, text) = logged(|| recover(&backing));
    volume.unwrap();
    let restored = line(&text, layout::SUPERBLOCK_B);
    assert!(restored.contains("WARN"), "{restored}");
}

#[test]
fn recovery_logs_a_summary_of_what_it_replayed() {
    let backing = backing();
    acknowledged(&backing, 3);

    let (volume, text) = logged(|| recover(&backing));
    let volume = volume.unwrap();
    assert_eq!(volume.checkpoint_sequence(), 3);
    let summary = line(&text, "journal recovery complete");
    assert!(summary.contains("INFO"), "{summary}");
    for field in [
        "checkpoint_before=0",
        "checkpoint_after=3",
        "durable_sequence=3",
        "records_replayed=3",
        "segments_removed=1",
        "repairs=0",
    ] {
        assert!(summary.contains(field), "{field}: {summary}");
    }

    // Nothing left to replay: the summary says so.
    drop(volume);
    let (volume, text) = logged(|| recover(&backing));
    volume.unwrap();
    let summary = line(&text, "journal recovery complete");
    assert!(summary.contains("records_replayed=0"), "{summary}");
    assert!(summary.contains("checkpoint_after=3"), "{summary}");
}

/// The power-loss shape: the advisory mark is gone, only the required proof
/// names the segment, and the segment lost an acknowledged record.
#[test]
fn a_segment_shorter_than_the_proof_names_the_proof() {
    let backing = backing();
    let path = acknowledged(&backing, 2);
    backing.remove(layout::JOURNAL_DURABLE_MARK).unwrap();
    let file = backing.open(&path, false).unwrap();
    file.set_len(SEGMENT_HEADER_SIZE as u64 + RECORD).unwrap();
    file.sync_data().unwrap();
    drop(file);

    let error = recover(&backing).err().expect("recovery must refuse");
    assert!(
        error.contains(&format!(
            "required durable proof covers {} bytes",
            SEGMENT_HEADER_SIZE as u64 + 2 * RECORD
        )),
        "{error}"
    );
    assert!(!error.contains("durable mark"), "{error}");
}

/// Only the advisory mark claims more than the file holds.
#[test]
fn a_segment_shorter_than_the_mark_names_the_mark() {
    let backing = backing();
    let path = acknowledged(&backing, 2);
    let len = file_len(&backing, &path);
    let index = layout::parse_journal_segment(path.rsplit('/').next().unwrap()).unwrap();
    let mark = DurableMark {
        segment_index: index,
        durable_size: len + RECORD,
    };
    let file = backing.open(layout::JOURNAL_DURABLE_MARK, true).unwrap();
    file.write_at(0, &mark.encode()).unwrap();
    file.sync_data().unwrap();
    drop(file);

    let error = recover(&backing).err().expect("recovery must refuse");
    assert!(
        error.contains(&format!("durable mark covers {} bytes", len + RECORD)),
        "{error}"
    );
    assert!(!error.contains("proof"), "{error}");
}

#[test]
fn a_core_corruption_error_is_labelled_once() {
    let error = RecoveryError::from(CoreError::Corrupt("no valid shard catalog".into()));
    assert!(matches!(error, RecoveryError::Corrupt(_)));
    assert_eq!(error.to_string(), "volume corrupt: no valid shard catalog");
}

#[test]
fn a_core_error_that_is_not_corruption_is_not_reported_as_corruption() {
    for error in [
        CoreError::Durability("barrier refused".into()),
        CoreError::Invalid("unit beyond the device".into()),
    ] {
        let text = error.to_string();
        let error = RecoveryError::from(error);
        assert!(!matches!(error, RecoveryError::Corrupt(_)), "{error:?}");
        assert_eq!(error.to_string(), text);
    }
}
