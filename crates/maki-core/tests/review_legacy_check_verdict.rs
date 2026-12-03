//! The deep check's verdict for a volume in the legacy superblock envelope
//! v1.
//!
//! Writable recovery refuses an envelope-v1 volume until it has been
//! migrated (`legacy_writable_recovery_is_refused_before_metadata_changes`
//! in `review_r3_durable_proof.rs`; docs/durable-recovery.md). The deep
//! check read such a volume, found every slot intact and stated
//! `deep check verdict: clean` beside the legacy warning, although `clean`
//! means that ordinary replay is all the next attach does: a script that
//! keys on the verdict line took a volume every attach refuses for a
//! healthy one. Its verdict is now `legacy`, writable or read-only, and an
//! error still makes it `unrecoverable`.
//!
//! The verdict is also carried typed in the report
//! (`CheckReport::deep_verdict`), and the printed line is made from it.

use std::path::Path;
use std::sync::Arc;

use uuid::Uuid;

use maki_backing::{Backing, FileBacking};
use maki_core::check::deep_check;
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::checker::{CheckReport, DeepVerdict};
use maki_format::geometry::Geometry;
use maki_format::superblock::Superblock;
use maki_format::{init, layout};

const SEGMENT: u64 = 4096;

fn superblock() -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: Uuid::from_u128(0x1E6A_C701),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: Geometry::compute(512, 512, 512, 544, 512 * 1024, 512 * 64).unwrap(),
        format_version: 1,
        created_unix: 0,
    }
}

fn writable(root: &Path) -> Arc<dyn Backing> {
    Arc::new(FileBacking::new(root).unwrap())
}

/// A volume holding two checkpointed units and one journal record newer
/// than the checkpoint, detached; with `legacy`, both superblock copies are
/// then rewritten in the v1 envelope, as a volume made by an earlier
/// release has them.
fn volume(root: &Path, legacy: bool) {
    let backing = writable(root);
    init::create_volume(backing.as_ref(), superblock()).unwrap();
    let mut volume = Volume::recover(
        backing.clone(),
        VolumeOptions {
            journal_segment_size: SEGMENT,
        },
    )
    .unwrap();
    volume.write_ct(0, &[0x11; 540], true).unwrap();
    volume.write_ct(1, &[0x22; 540], true).unwrap();
    volume.checkpoint().unwrap();
    volume.write_ct(2, &[0x33; 540], true).unwrap();
    drop(volume);
    if legacy {
        let v1 = init::load_superblock(backing.as_ref()).unwrap().encode();
        for path in [layout::SUPERBLOCK_A, layout::SUPERBLOCK_B] {
            let file = backing.open(path, false).unwrap();
            file.write_at(0, &v1).unwrap();
            file.sync_data().unwrap();
        }
    }
}

fn verdict_line(report: &CheckReport) -> Option<&str> {
    report
        .info
        .iter()
        .find_map(|line| line.strip_prefix("deep check verdict: "))
}

fn assert_verdict(report: &CheckReport, expected: DeepVerdict, word: &str) {
    assert_eq!(report.deep_verdict, Some(expected), "{report:#?}");
    assert_eq!(expected.to_string(), word);
    assert_eq!(verdict_line(report), Some(word), "{report:#?}");
}

#[test]
fn a_legacy_volume_is_not_clean_for_a_writable_check() {
    let dir = tempfile::tempdir().unwrap();
    volume(dir.path(), true);
    // The attach this verdict speaks about refuses the volume.
    assert!(Volume::recover(
        writable(dir.path()),
        VolumeOptions {
            journal_segment_size: SEGMENT
        }
    )
    .is_err());

    let report = deep_check(writable(dir.path()), SEGMENT).unwrap();
    assert!(report.ok(), "{report:#?}");
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.starts_with("legacy v1 volume:")),
        "{report:#?}"
    );
    assert_verdict(&report, DeepVerdict::Legacy, "legacy");
}

#[test]
fn a_legacy_volume_is_not_unproven_for_a_read_only_check() {
    let dir = tempfile::tempdir().unwrap();
    volume(dir.path(), true);
    let report = deep_check(
        Arc::new(FileBacking::read_only(dir.path()).unwrap()),
        SEGMENT,
    )
    .unwrap();
    assert!(report.ok(), "{report:#?}");
    assert_verdict(&report, DeepVerdict::Legacy, "legacy");
}

#[test]
fn an_error_still_makes_a_legacy_volume_unrecoverable() {
    let dir = tempfile::tempdir().unwrap();
    volume(dir.path(), true);
    // Damage the ciphertext of a checkpointed unit that no newer journal
    // record covers.
    let backing = writable(dir.path());
    let geometry = superblock().geometry;
    let (shard, index) = geometry.shard_of_unit(0);
    let file = backing.open(&layout::shard_data(shard), false).unwrap();
    file.write_at(geometry.slot_offset(index) + 64 + 10, &[0xEE; 8])
        .unwrap();
    file.sync_data().unwrap();

    let report = deep_check(backing, SEGMENT).unwrap();
    assert!(!report.ok(), "{report:#?}");
    assert_verdict(&report, DeepVerdict::Unrecoverable, "unrecoverable");
}

#[test]
fn the_typed_verdict_matches_the_line_of_a_current_volume() {
    let dir = tempfile::tempdir().unwrap();
    volume(dir.path(), false);
    let report = deep_check(writable(dir.path()), SEGMENT).unwrap();
    assert_verdict(&report, DeepVerdict::Clean, "clean");
    let report = deep_check(
        Arc::new(FileBacking::read_only(dir.path()).unwrap()),
        SEGMENT,
    )
    .unwrap();
    assert_verdict(&report, DeepVerdict::Unproven, "unproven");
    // The fast check states no verdict.
    let report = maki_format::checker::check_volume(writable(dir.path()).as_ref()).unwrap();
    assert_eq!(report.deep_verdict, None);
    assert_eq!(verdict_line(&report), None);
}
