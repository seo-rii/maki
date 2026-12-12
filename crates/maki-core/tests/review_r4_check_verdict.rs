//! R4-004: `maki check --deep` must distinguish slot damage that recovery
//! will repair from a validated journal record ("recoverable") from damage
//! with no surviving source ("unrecoverable"), and say which of the three
//! states — clean, recoverable, unrecoverable — the volume is in.
//!
//! The checker reads raw slots; recovery replays the journal over them. A
//! checkpointed slot whose newer value is still durable in the journal is
//! therefore an *error* for the raw reader and a *repair* for recovery. The
//! old report called every CRC failure an error and let an operator treat a
//! routinely recoverable volume as a data-loss incident.

use std::sync::Arc;

use uuid::Uuid;

use maki_backing::Backing;
use maki_core::check::deep_check;
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::checker::CheckReport;
use maki_format::geometry::Geometry;
use maki_format::superblock::Superblock;
use maki_format::{init, layout};
use maki_test_support::CrashableBacking;

const UNIT: u32 = 512;
const CT_LEN: usize = 540;
const SEGMENT: u64 = 4096;

fn geometry() -> Geometry {
    Geometry::compute(512, UNIT, 512, 544, 512 * 1024, 512 * 64).unwrap()
}

fn superblock() -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: Uuid::from_u128(0xC4E4),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: geometry(),
        format_version: 1,
        created_unix: 0,
    }
}

fn ct(stamp: u8) -> Vec<u8> {
    vec![stamp; CT_LEN]
}

fn recover(backing: &Arc<CrashableBacking>) -> Volume {
    Volume::recover(
        backing.clone() as Arc<dyn Backing>,
        VolumeOptions {
            journal_segment_size: SEGMENT,
        },
    )
    .unwrap()
}

fn new_volume(backing: &Arc<CrashableBacking>) -> Volume {
    init::create_volume(backing.as_ref(), superblock()).unwrap();
    recover(backing)
}

fn deep(backing: &Arc<CrashableBacking>) -> CheckReport {
    deep_check(backing.clone() as Arc<dyn Backing>, SEGMENT).unwrap()
}

fn damage_slot(backing: &Arc<CrashableBacking>, unit: u64) {
    let g = geometry();
    let (shard, idx) = g.shard_of_unit(unit);
    let f = backing.open(&layout::shard_data(shard), false).unwrap();
    f.write_at(g.slot_offset(idx) + 64 + 10, &[0xEE; 8])
        .unwrap();
    f.sync_data().unwrap();
}

fn joined(lines: &[String]) -> String {
    lines.join("\n")
}

fn verdict(report: &CheckReport) -> String {
    report
        .info
        .iter()
        .find_map(|line| line.strip_prefix("deep check verdict: "))
        .unwrap_or_else(|| panic!("no verdict line in {:?}", report.info))
        .to_string()
}

/// Unit 1 and unit 5 are checkpointed; unit 5 then gets a newer, FUA-durable
/// value that stays in the journal (no further checkpoint).
fn volume_with_journaled_overwrite(backing: &Arc<CrashableBacking>) {
    let mut vol = new_volume(backing);
    vol.write_ct(1, &ct(0x11), true).unwrap();
    vol.write_ct(5, &ct(0xA5), true).unwrap();
    vol.checkpoint().unwrap();
    vol.write_ct(5, &ct(0xB5), true).unwrap();
    drop(vol);
}

#[test]
fn slot_damage_covered_by_a_durable_journal_record_is_recoverable_not_an_error() {
    let backing = Arc::new(CrashableBacking::new());
    volume_with_journaled_overwrite(&backing);
    damage_slot(&backing, 5);

    let report = deep(&backing);
    assert!(
        report.ok(),
        "a slot that recovery rewrites from the journal is not an error:\n{}",
        joined(&report.errors)
    );
    let warnings = joined(&report.warnings);
    assert!(
        warnings.contains("recoverable") && warnings.contains("unit 5"),
        "the damaged unit must be reported as recoverable:\n{warnings}"
    );
    assert_eq!(verdict(&report), "recoverable");
    let info = joined(&report.info);
    assert!(
        info.contains("1 recoverable") && info.contains("0 unrecoverable"),
        "{info}"
    );

    // Recovery indeed repairs it, after which the volume is clean.
    let vol = recover(&backing);
    let (_, data) = vol.read_ct(5).unwrap().expect("unit 5 has data");
    assert_eq!(data, ct(0xB5));
    drop(vol);
    let after = deep(&backing);
    assert!(after.ok(), "{}", joined(&after.errors));
    assert_eq!(verdict(&after), "clean");
    assert!(
        !joined(&after.warnings).contains("recoverable"),
        "{}",
        joined(&after.warnings)
    );
}

#[test]
fn slot_damage_without_a_journal_source_is_unrecoverable() {
    let backing = Arc::new(CrashableBacking::new());
    volume_with_journaled_overwrite(&backing);
    damage_slot(&backing, 1);

    let report = deep(&backing);
    assert!(!report.ok());
    let errors = joined(&report.errors);
    assert!(errors.contains("unit 1"), "{errors}");
    assert_eq!(verdict(&report), "unrecoverable");
    assert!(
        joined(&report.info).contains("1 unrecoverable"),
        "{}",
        joined(&report.info)
    );
}

#[test]
fn mixed_damage_reports_both_classes_and_an_unrecoverable_verdict() {
    let backing = Arc::new(CrashableBacking::new());
    volume_with_journaled_overwrite(&backing);
    damage_slot(&backing, 1);
    damage_slot(&backing, 5);

    let report = deep(&backing);
    assert!(!report.ok());
    assert!(joined(&report.errors).contains("unit 1"));
    assert!(
        !joined(&report.errors).contains("unit 5"),
        "unit 5 is recoverable"
    );
    assert!(joined(&report.warnings).contains("unit 5"));
    assert_eq!(verdict(&report), "unrecoverable");
    let info = joined(&report.info);
    assert!(
        info.contains("1 recoverable") && info.contains("1 unrecoverable"),
        "{info}"
    );
}

#[test]
fn a_healthy_volume_reports_a_clean_verdict() {
    let backing = Arc::new(CrashableBacking::new());
    volume_with_journaled_overwrite(&backing);
    let report = deep(&backing);
    assert!(report.ok());
    assert_eq!(verdict(&report), "clean");
}

/// A slot whose allocation bit is clear but whose header is non-zero and
/// undecodable reads as EIO (S-01 residual: a hole is never partly written),
/// so the deep check must report it too. It used to walk only the units
/// the allocation map lists and called such a volume clean.
#[test]
fn damage_in_an_unlisted_slot_is_reported_like_the_read_path_refuses_it() {
    let backing = Arc::new(CrashableBacking::new());
    {
        let mut vol = new_volume(&backing);
        vol.write_ct(1, &ct(0x11), true).unwrap();
        vol.checkpoint().unwrap(); // shard 0 exists with both map copies valid
        drop(vol);
    }
    let g = geometry();
    let (shard, idx) = g.shard_of_unit(7);
    assert_eq!(
        shard,
        g.shard_of_unit(1).0,
        "same shard as the written unit"
    );
    let f = backing.open(&layout::shard_data(shard), false).unwrap();
    f.write_at(g.slot_offset(idx), &[0xEE; 16]).unwrap();
    f.sync_data().unwrap();

    {
        let vol = recover(&backing);
        assert!(
            vol.read_ct(7).is_err(),
            "the read path refuses a damaged header on a cleared slot"
        );
    }
    let report = deep(&backing);
    assert!(!report.ok(), "the damaged unlisted slot is an error");
    assert!(
        joined(&report.errors).contains("unit 7"),
        "{}",
        joined(&report.errors)
    );
    assert_eq!(verdict(&report), "unrecoverable");
}

/// The deep check lists at most 64 damaged slots of each class and then one
/// line counting the rest, while the info line keeps the exact totals. A
/// truncated shard data file alone yields one invalid slot per unit past the
/// cut, so the overflow line is what the operator of a badly damaged volume
/// reads.
const SLOT_LIST_CAP: usize = 64;

/// Damage `unrecoverable` checkpointed units with no newer journal record and
/// `recoverable` checkpointed units whose newer value is FUA-durable in the
/// journal, then run the deep check.
fn deep_check_with_damage(unrecoverable: u64, recoverable: u64) -> CheckReport {
    let backing = Arc::new(CrashableBacking::new());
    let lost = 0..unrecoverable;
    let replayed = 200..200 + recoverable;
    {
        let mut vol = new_volume(&backing);
        for unit in lost.clone().chain(replayed.clone()) {
            vol.write_ct(unit, &ct(0x11), true).unwrap();
        }
        vol.checkpoint().unwrap();
        for unit in replayed.clone() {
            vol.write_ct(unit, &ct(0x22), true).unwrap();
        }
        drop(vol);
    }
    for unit in lost.chain(replayed) {
        damage_slot(&backing, unit);
    }
    deep(&backing)
}

fn listed(lines: &[String], prefix: &str) -> usize {
    lines.iter().filter(|line| line.starts_with(prefix)).count()
}

/// The exact totals of the info line (the count of probed unlisted slots
/// after them depends on how many shards exist).
fn slot_totals(report: &CheckReport) -> &str {
    let line = report
        .info
        .iter()
        .find(|line| line.starts_with("slots: "))
        .unwrap_or_else(|| panic!("no slot totals in {:?}", report.info));
    line.split(';').next().unwrap()
}

#[test]
fn invalid_slots_beyond_the_listing_cap_are_counted_as_errors() {
    let report = deep_check_with_damage(SLOT_LIST_CAP as u64 + 1, SLOT_LIST_CAP as u64);

    let invalid: Vec<&String> = report
        .errors
        .iter()
        .filter(|line| line.starts_with("slot: "))
        .collect();
    assert_eq!(
        invalid.len(),
        SLOT_LIST_CAP + 1,
        "64 listed slots and one overflow line:\n{}",
        joined(&report.errors)
    );
    assert_eq!(
        invalid.last().unwrap().as_str(),
        "slot: 1 more invalid slot(s) not listed"
    );
    // Exactly at the cap: every recoverable slot is listed, no overflow line.
    assert_eq!(
        listed(&report.warnings, "slot: recoverable: "),
        SLOT_LIST_CAP,
        "{}",
        joined(&report.warnings)
    );
    assert!(
        !joined(&report.warnings).contains("not listed")
            && !joined(&report.errors).contains("more recoverable"),
        "{}\n{}",
        joined(&report.warnings),
        joined(&report.errors)
    );
    assert_eq!(
        slot_totals(&report),
        "slots: 129 allocated, 129 invalid (64 recoverable by journal replay, 65 \
         unrecoverable)"
    );
    assert_eq!(verdict(&report), "unrecoverable");
}

#[test]
fn recoverable_slots_beyond_the_listing_cap_are_counted_as_warnings() {
    let report = deep_check_with_damage(SLOT_LIST_CAP as u64, SLOT_LIST_CAP as u64 + 2);

    let recoverable: Vec<&String> = report
        .warnings
        .iter()
        .filter(|line| line.starts_with("slot: "))
        .collect();
    assert_eq!(
        recoverable.len(),
        SLOT_LIST_CAP + 1,
        "64 listed slots and one overflow line:\n{}",
        joined(&report.warnings)
    );
    assert_eq!(
        listed(&report.warnings, "slot: recoverable: "),
        SLOT_LIST_CAP
    );
    assert_eq!(
        recoverable.last().unwrap().as_str(),
        "slot: 2 more recoverable slot(s) not listed"
    );
    // Exactly at the cap: every invalid slot is listed, no overflow line,
    // and no recoverable slot is reported as an error.
    assert_eq!(
        listed(&report.errors, "slot: "),
        SLOT_LIST_CAP,
        "{}",
        joined(&report.errors)
    );
    assert!(
        !joined(&report.errors).contains("not listed")
            && !joined(&report.errors).contains("recoverable"),
        "{}",
        joined(&report.errors)
    );
    assert_eq!(
        slot_totals(&report),
        "slots: 130 allocated, 130 invalid (66 recoverable by journal replay, 64 \
         unrecoverable)"
    );
    assert_eq!(verdict(&report), "unrecoverable");
}

#[test]
fn truncation_needs_replay_for_every_lost_slot() {
    use maki_format::checker::check_volume;

    for discard in [false, true] {
        for units in [1, 2] {
            let backing = Arc::new(CrashableBacking::new());
            let mut block = superblock();
            let size = units * u64::from(UNIT);
            block.geometry = Geometry::compute(512, UNIT, 512, 544, size, size).unwrap();
            let physical = units * block.geometry.slot_size;
            if discard {
                init::create_volume_with_discard(backing.as_ref(), block).unwrap();
            } else {
                init::create_volume(backing.as_ref(), block).unwrap();
            }
            recover(&backing).write_ct(0, &ct(1), true).unwrap();
            let data = backing.open(&layout::shard_data(0), false).unwrap();
            data.set_len(0).unwrap();
            let fast = check_volume(backing.as_ref()).unwrap();
            assert!(joined(&fast.errors).contains("data file is truncated"));
            let report = deep(&backing);
            assert_eq!(data.len().unwrap(), 0, "checking cannot repair the file");
            if units == 2 {
                assert_eq!(verdict(&report), "unrecoverable");
                assert!(joined(&report.errors).contains("data file is truncated"));
                assert!(slot_totals(&report).contains("1 unrecoverable"));
            } else {
                assert_eq!(verdict(&report), "recoverable", "{report:?}");
                assert!(joined(&report.warnings).contains("data file is truncated"));
                assert_eq!(recover(&backing).read_ct(0).unwrap(), Some((1, ct(1))));
                assert_eq!(data.len().unwrap(), physical);
                assert_eq!(verdict(&deep(&backing)), "clean");
            }
        }
    }
}

#[test]
fn trim_replay_requires_an_existing_shard_or_a_write_that_creates_it() {
    use maki_format::ab::AbStore;
    use maki_format::canary::{key_canary_store, KeyCanary, CANARY_UNIT_INDEX};
    use maki_format::catalog::ShardCatalog;

    // A write following the discard in the same replay batch can create
    // the shard. An oversized record starts a new batch and comes too late.
    for (checkpoint, rewrite, can_replay) in [
        (true, None, false),
        (false, None, true),
        (true, Some(CT_LEN), true),
        (true, Some(1 << 20), false),
    ] {
        let backing = Arc::new(CrashableBacking::new());
        let mut block = superblock();
        block.geometry = Geometry::compute(512, UNIT, 512, 1 << 20, 512, 512).unwrap();
        init::create_volume_with_discard(backing.as_ref(), block.clone()).unwrap();
        key_canary_store(&block.geometry)
            .store(
                backing.as_ref(),
                &mut KeyCanary {
                    generation: 0,
                    volume_uuid: block.volume_uuid,
                    unit_index: CANARY_UNIT_INDEX,
                    ciphertext: ct(7),
                },
            )
            .unwrap();
        let mut volume = recover(&backing);
        volume.write_ct(0, &ct(1), true).unwrap();
        if checkpoint {
            volume.checkpoint().unwrap();
            drop(volume);
            volume = recover(&backing);
            volume.checkpoint().unwrap();
        }
        volume.discard_ct(0, true).unwrap();
        if let Some(len) = rewrite {
            volume.write_ct(0, &vec![3; len], true).unwrap();
        }
        drop(volume);

        // An inconsistent restore brought just the shard directory and catalog
        // back to their pristine state, retaining the checkpoint and journal.
        for name in backing.list(layout::DATA_DIR).unwrap() {
            backing
                .remove(&format!("{}/{name}", layout::DATA_DIR))
                .unwrap();
        }
        AbStore::new(layout::SHARD_CATALOG_A, layout::SHARD_CATALOG_B)
            .store(backing.as_ref(), &mut ShardCatalog::new())
            .unwrap();
        let report = deep(&backing);
        assert!(!backing.exists(&layout::shard_data(0)).unwrap());
        if !can_replay {
            assert_eq!(verdict(&report), "unrecoverable", "{report:?}");
            let missing = "discard unit 0 has no existing shard";
            assert!(joined(&report.errors).contains(missing));
            let error = Volume::recover(backing, VolumeOptions::default())
                .err()
                .unwrap();
            assert!(error.to_string().contains(missing), "{error}");
        } else {
            assert_eq!(verdict(&report), "clean", "{report:?}");
            assert_eq!(
                recover(&backing).read_ct(0).unwrap(),
                rewrite.map(|len| (3, vec![3; len]))
            );
        }
    }
}
