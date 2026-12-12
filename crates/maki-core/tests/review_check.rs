//! Review M-018: the deep offline check must find what the fast check
//! cannot (slot damage, lost checkpoint state, journal corruption, a
//! missing segment) and must not flag what recovery tolerates (a torn
//! tail, a resurrected covered segment).

use std::sync::Arc;

use uuid::Uuid;

use maki_backing::Backing;
use maki_core::check::deep_check;
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::checker::{check_volume, CheckReport};
use maki_format::geometry::Geometry;
use maki_format::superblock::Superblock;
use maki_format::{init, layout};
use maki_test_support::crash_backing::FaultOp;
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
        volume_uuid: Uuid::from_u128(0xC4EC),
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

fn new_volume(backing: &Arc<CrashableBacking>) -> Volume {
    init::create_volume(backing.as_ref(), superblock()).unwrap();
    Volume::recover(
        backing.clone() as Arc<dyn Backing>,
        VolumeOptions {
            journal_segment_size: SEGMENT,
        },
    )
    .unwrap()
}

fn deep(backing: &Arc<CrashableBacking>) -> CheckReport {
    deep_check(backing.clone() as Arc<dyn Backing>, SEGMENT).unwrap()
}

fn fast(backing: &Arc<CrashableBacking>) -> CheckReport {
    check_volume(backing.as_ref()).unwrap()
}

fn errors(report: &CheckReport) -> String {
    report.errors.join("\n")
}

#[test]
fn deep_check_passes_on_a_healthy_volume_with_data_and_journal() {
    let backing = Arc::new(CrashableBacking::new());
    let mut vol = new_volume(&backing);
    for i in 0..12u8 {
        vol.write_ct(i as u64 % 5, &ct(i), false).unwrap();
    }
    vol.flush().unwrap();
    vol.checkpoint().unwrap();
    vol.write_ct(7, &ct(0x77), true).unwrap(); // uncheckpointed, durable
    vol.write_ct(8, &ct(0x88), false).unwrap(); // volatile
    drop(vol);

    let report = deep(&backing);
    assert!(report.ok(), "{}", errors(&report));
    assert!(
        report
            .info
            .iter()
            .any(|i| i.contains("slots: 5 allocated, 0 invalid")),
        "{:?}",
        report.info
    );
    assert!(report.info.iter().any(|i| i.starts_with("journal:")));
    assert!(report
        .info
        .iter()
        .any(|i| i.starts_with("checkpoint sequence:")));
}

#[test]
fn deep_check_finds_slot_damage_the_fast_check_misses() {
    let backing = Arc::new(CrashableBacking::new());
    let mut vol = new_volume(&backing);
    vol.write_ct(5, &ct(7), true).unwrap();
    vol.checkpoint().unwrap();
    drop(vol);

    let g = geometry();
    let (shard, idx) = g.shard_of_unit(5);
    let f = backing.open(&layout::shard_data(shard), false).unwrap();
    f.write_at(g.slot_offset(idx) + 64 + 10, &[0xEE; 8])
        .unwrap();
    f.sync_data().unwrap();

    assert!(fast(&backing).ok(), "fast check cannot see slot payloads");
    let report = deep(&backing);
    assert!(!report.ok());
    assert!(errors(&report).contains("unit 5"), "{}", errors(&report));
}

/// A shard the catalog names but whose data file is gone is corruption, not a
/// pending "not yet created" state: shard creation makes the data file
/// durable before the catalog names it, and `SlotStore::open` opens every
/// cataloged shard's data file (a missing one => EIO/attach refused) whatever
/// its allocation map says. Even with an *empty* allocation map the fast
/// check must report an error, not pass with a warning, so `maki check` never
/// says "passed" for a volume `maki attach` would reject. Regression for
/// BUG-027 (fast-checker / recovery drift).
#[test]
fn fast_check_flags_a_cataloged_shard_with_no_data_file() {
    use maki_format::ab::AbStore;
    use maki_format::allocation::AllocationMap;
    use maki_format::catalog::ShardCatalog;
    let backing = Arc::new(CrashableBacking::new());
    init::create_volume(backing.as_ref(), superblock()).unwrap();

    // Catalog names shard 0 with a valid but *empty* allocation map; its data
    // file was never created (or was deleted). set_count == 0 is the case the
    // old check downgraded to a benign warning.
    let g = geometry();
    let mut catalog = ShardCatalog::new();
    catalog.insert(0);
    AbStore::new(layout::SHARD_CATALOG_A, layout::SHARD_CATALOG_B)
        .store(backing.as_ref(), &mut catalog)
        .unwrap();
    let mut map = AllocationMap::new(g.units_per_shard());
    AbStore::new(layout::shard_alloc_a(0), layout::shard_alloc_b(0))
        .store(backing.as_ref(), &mut map)
        .unwrap();
    assert!(!backing.exists(&layout::shard_data(0)).unwrap());

    let report = fast(&backing);
    assert!(
        !report.ok(),
        "fast check must reject a cataloged shard with no data file; warnings={:?}",
        report.warnings
    );
    assert!(
        errors(&report).contains("data file is missing"),
        "{}",
        errors(&report)
    );

    // Recovery agrees: it refuses to attach such a volume.
    assert!(Volume::recover(
        backing.clone() as Arc<dyn Backing>,
        VolumeOptions {
            journal_segment_size: SEGMENT,
        },
    )
    .is_err());
}

#[test]
fn deep_check_requires_checkpoint_state() {
    let backing = Arc::new(CrashableBacking::new());
    let mut vol = new_volume(&backing);
    vol.write_ct(0, &ct(1), true).unwrap();
    vol.checkpoint().unwrap();
    drop(vol);
    for path in [
        maki_format::checkpoint::CHECKPOINT_STATE_A,
        maki_format::checkpoint::CHECKPOINT_STATE_B,
    ] {
        // Both paths exist, but neither contains a decodable state.
        let file = backing.open(path, false).unwrap();
        file.set_len(0).unwrap();
        file.sync_data().unwrap();
    }

    // Attach refuses such a volume ("no valid checkpoint state copy"), so
    // the fast check fails it too: both files are present, neither decodes.
    let report = fast(&backing);
    assert!(
        errors(&report).contains("no valid checkpoint state copy"),
        "{}",
        errors(&report)
    );
    let report = deep(&backing);
    assert!(
        errors(&report).contains("checkpoint state"),
        "{}",
        errors(&report)
    );
}

#[test]
fn the_fast_check_warns_once_about_one_invalid_checkpoint_state_copy() {
    let backing = Arc::new(CrashableBacking::new());
    let mut vol = new_volume(&backing);
    vol.write_ct(0, &ct(1), true).unwrap();
    vol.checkpoint().unwrap();
    drop(vol);
    // A copy with a damaged magic fails its decoding, a copy of the wrong
    // length is invalid without being read: either leaves one valid copy.
    for damage in [&[0xff][..], &[0u8; 7][..]] {
        let file = backing
            .open(maki_format::checkpoint::CHECKPOINT_STATE_A, false)
            .unwrap();
        if damage.len() > 1 {
            file.set_len(damage.len() as u64).unwrap();
        }
        file.write_at(0, damage).unwrap();
        file.sync_data().unwrap();

        let fallback = |report: &CheckReport| {
            report
                .warnings
                .iter()
                .filter(|line| line.contains("checkpoint state: one copy is invalid"))
                .count()
        };
        let report = fast(&backing);
        assert!(report.ok(), "{}", errors(&report));
        assert_eq!(fallback(&report), 1, "{:?}", report.warnings);
        // The deep check runs the fast check first and does not repeat it.
        let report = deep(&backing);
        assert!(report.ok(), "{}", errors(&report));
        assert_eq!(fallback(&report), 1, "{:?}", report.warnings);
    }
}

#[test]
fn deep_check_reports_journal_corruption_and_missing_segments() {
    let backing = Arc::new(CrashableBacking::new());
    let mut vol = new_volume(&backing);
    for i in 0..24u8 {
        vol.write_ct(i as u64 % 4, &ct(i), false).unwrap();
    }
    vol.flush().unwrap();
    let seg = vol.journal_active_segment_path().unwrap();
    drop(vol);

    // Corrupt a durable record payload in the final segment.
    let f = backing.open(&seg, false).unwrap();
    f.write_at(48 + 32 + 5, &[0xAB; 4]).unwrap();
    f.sync_data().unwrap();
    assert!(fast(&backing).ok());
    let report = deep(&backing);
    assert!(errors(&report).contains("journal:"), "{}", errors(&report));

    // Repair by removing the whole first segment instead: a missing
    // uncheckpointed segment is also reported.
    let backing = Arc::new(CrashableBacking::new());
    let mut vol = new_volume(&backing);
    for i in 0..24u8 {
        vol.write_ct(i as u64 % 4, &ct(i), false).unwrap();
    }
    vol.flush().unwrap();
    drop(vol);
    backing.remove(&layout::journal_segment(0)).unwrap();
    backing.sync_dir(layout::JOURNAL_DIR).unwrap();
    let report = deep(&backing);
    assert!(errors(&report).contains("bridge"), "{}", errors(&report));
}

#[test]
fn deep_check_tolerates_a_torn_tail_and_reports_the_repair() {
    let backing = Arc::new(CrashableBacking::new());
    let mut vol = new_volume(&backing);
    vol.write_ct(0, &ct(1), true).unwrap();
    vol.write_ct(1, &ct(2), false).unwrap();
    let seg = vol.journal_active_segment_path().unwrap();
    drop(vol);
    backing.crash_keep_torn_prefix(&seg, 100);

    let report = deep(&backing);
    assert!(report.ok(), "{}", errors(&report));
    assert!(
        report.info.iter().any(|i| i.contains("torn tail")),
        "{:?}",
        report.info
    );
    // Read-only: the torn bytes are still there for recovery to handle.
    let len = backing.open(&seg, false).unwrap().len().unwrap();
    assert!(len > 48 + 32 + CT_LEN as u64);
    Volume::recover(
        backing.clone() as Arc<dyn Backing>,
        VolumeOptions {
            journal_segment_size: SEGMENT,
        },
    )
    .unwrap();
}

/// The durable mark is advisory and often lost in the crash it describes.
/// Without it, recovery proves the final segment only as far as the durable
/// proof names it, otherwise only its header, and never classifies damage by
/// what follows it (M-007, S-04). The deep check must report that rule, not
/// a heuristic recovery no longer uses.
#[test]
fn deep_check_reports_the_rule_recovery_uses_without_a_durable_mark() {
    let backing = Arc::new(CrashableBacking::new());
    let mut vol = new_volume(&backing);
    vol.write_ct(0, &ct(1), true).unwrap();
    drop(vol);
    backing.remove(layout::JOURNAL_DURABLE_MARK).unwrap();

    let report = deep(&backing);
    assert!(report.ok(), "{}", errors(&report));
    let mark = report
        .info
        .iter()
        .find(|i| i.starts_with("durable mark:"))
        .unwrap_or_else(|| panic!("no durable-mark line in {:?}", report.info));
    assert!(!mark.contains("heuristic"), "{mark}");
    assert!(mark.contains("durable proof"), "{mark}");
    assert!(mark.contains("only its header"), "{mark}");
}

#[test]
fn deep_check_refuses_to_race_an_attached_volume() {
    let backing = Arc::new(CrashableBacking::new());
    let vol = new_volume(&backing);
    let report = deep(&backing);
    assert!(
        errors(&report).contains("lock is held"),
        "{}",
        errors(&report)
    );
    drop(vol);
    assert!(deep(&backing).ok());
}

/// BUG-090: the deep check reads the superblock a second time after the fast
/// check. When only that read fails (a transient I/O error, or a copy that
/// changed in between), the check must not end with an error-free report:
/// "check passed" would then cover a journal and slots nobody examined.
#[test]
fn deep_check_never_passes_when_its_own_superblock_read_fails() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let backing = Arc::new(CrashableBacking::new());
    let mut vol = new_volume(&backing);
    vol.write_ct(5, &ct(7), true).unwrap();
    vol.checkpoint().unwrap();
    drop(vol);

    let superblock_open = |op: &FaultOp<'_>| matches!(op, FaultOp::Open { path, .. } if path.starts_with("superblock."));
    // How many superblock opens the fast check makes on its own.
    let opens = Arc::new(AtomicUsize::new(0));
    let counted = opens.clone();
    backing.set_fault_hook(Some(Arc::new(move |op: &FaultOp<'_>| {
        if superblock_open(op) {
            counted.fetch_add(1, Ordering::SeqCst);
        }
        None
    })));
    assert!(fast(&backing).ok());
    let fast_opens = opens.load(Ordering::SeqCst);
    assert!(fast_opens > 0, "the fast check reads the superblock");

    // Let the deep check's fast phase succeed, then fail every later read.
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = seen.clone();
    backing.set_fault_hook(Some(Arc::new(move |op: &FaultOp<'_>| {
        (superblock_open(op) && counter.fetch_add(1, Ordering::SeqCst) >= fast_opens)
            .then(|| std::io::Error::other("injected superblock read failure"))
    })));
    let result = deep_check(backing.clone() as Arc<dyn Backing>, SEGMENT);
    backing.set_fault_hook(None);
    assert!(
        seen.load(Ordering::SeqCst) > fast_opens,
        "the deep check read the superblock again"
    );
    match result {
        Err(maki_core::CoreError::Io(_)) => {}
        Err(other) => panic!("an I/O failure must surface as I/O: {other}"),
        Ok(report) => panic!(
            "deep check passed without examining the volume: errors {:?}, info {:?}",
            report.errors, report.info
        ),
    }
    assert!(deep(&backing).ok(), "the volume itself is healthy");
}

/// BUG-091: the fast checker names exactly the shard data files recovery
/// adopts. A canonical file missing from the catalog is adopted at attach
/// (S-01), not "ignored by reads"; a non-canonical spelling is not a shard
/// for recovery, so the checker must not report it as one either.
#[test]
fn fast_check_reports_the_shard_files_recovery_adopts() {
    let backing = Arc::new(CrashableBacking::new());
    drop(new_volume(&backing));
    assert!(geometry().num_shards() > 0xb && geometry().num_shards() <= 0x20);
    for name in [
        "shard-0000000b.dat",
        "shard-0000000A.dat",
        "shard-00000020.dat",
    ] {
        backing
            .open(&format!("{}/{name}", layout::DATA_DIR), true)
            .unwrap();
    }

    let report = fast(&backing);
    assert!(report.ok(), "{}", errors(&report));
    let warnings = report.warnings.join("\n");
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("shard-0000000b.dat") && w.contains("adopts")),
        "{warnings}"
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("shard-00000020.dat") && w.contains("beyond")),
        "{warnings}"
    );
    assert!(!warnings.contains("shard-0000000A.dat"), "{warnings}");
}

#[test]
fn journal_scan_rejects_a_different_geometry_before_reading_records() {
    use maki_core::recovery::scan_journal;

    for discard in [false, true] {
        let backing: Arc<dyn Backing> = Arc::new(CrashableBacking::new());
        if discard {
            init::create_volume_with_discard(backing.as_ref(), superblock()).unwrap();
        } else {
            init::create_volume(backing.as_ref(), superblock()).unwrap();
        }
        let mut volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
        volume.write_ct(0, &ct(1), true).unwrap();
        let mut block = volume.superblock().clone();
        drop(volume);
        assert_eq!(
            scan_journal(&backing, &block, 0, SEGMENT)
                .unwrap()
                .replay
                .len(),
            1
        );
        block.geometry.crypto_unit_size = 0;
        assert!(scan_journal(&backing, &block, 0, SEGMENT).is_err());
        block.geometry = Geometry::compute(512, UNIT, 512, 544, 512 * 128, 512 * 64).unwrap();
        assert!(scan_journal(&backing, &block, 0, SEGMENT).is_err());
    }
}
