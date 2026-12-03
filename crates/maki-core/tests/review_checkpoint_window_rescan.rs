//! A covered journal suffix with more distinct units than one evidence window
//! holds (65,536) is checked against the slots in further windows, each a
//! header-only reread of the prefixes the first scan accepted. A stale slot in
//! a later window is refused exactly as one in the first.

use std::sync::Arc;

use maki_core::check::deep_check;
use maki_core::store::SlotStore;
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::{geometry::Geometry, init, superblock::Superblock};
use maki_test_support::{failpoints, CrashableBacking};

const SEGMENT_SIZE: u64 = 16 << 20;
const WINDOW: u64 = 65_536;
const UNITS: u64 = WINDOW + 200;

fn geometry() -> Geometry {
    Geometry::compute(512, 512, 512, 544, 64 << 20, 4 << 20).unwrap()
}

fn options() -> VolumeOptions {
    VolumeOptions {
        journal_segment_size: SEGMENT_SIZE,
    }
}

/// Every unit written once and checkpointed, all records still in the one
/// (active, never deleted) segment. Returns the sequence of `unit`.
fn covered_volume(unit: u64) -> (Arc<CrashableBacking>, u64) {
    let backing = Arc::new(CrashableBacking::new());
    init::create_volume(
        backing.as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: uuid::Uuid::from_u128(0x5ca1_ab1e),
            provider_type: "fake".into(),
            crypto_compatibility_id: "test-profile-v1".into(),
            key_identity: "key".into(),
            geometry: geometry(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    let mut volume = Volume::recover(backing.process(), options()).unwrap();
    let mut sequence = 0;
    for written in 0..UNITS {
        let seq = volume
            // The final write's FUA makes every earlier record durable.
            .write_ct(
                written,
                &(written as u32).to_le_bytes(),
                written + 1 == UNITS,
            )
            .unwrap();
        if written == unit {
            sequence = seq;
        }
    }
    assert_eq!(volume.checkpoint().unwrap(), UNITS);
    assert_eq!(volume.checkpoint_sequence(), UNITS);
    assert_eq!(volume.journal_segment_count(), 1);
    drop(volume);
    (backing, sequence)
}

#[test]
fn every_evidence_window_of_a_large_covered_suffix_is_accepted() {
    let _guard = failpoints::test_lock();
    let (backing, _) = covered_volume(0);
    let report = deep_check(backing.process(), SEGMENT_SIZE).unwrap();
    assert!(report.ok(), "{:?}", report.errors);
    assert!(
        report
            .info
            .contains(&format!("checkpoint sequence: {UNITS}")),
        "{:?}",
        report.info
    );
    let volume = Volume::recover(backing.process(), options()).unwrap();
    assert_eq!(
        volume.read_ct(UNITS - 1).unwrap().map(|(_, ct)| ct),
        Some(((UNITS - 1) as u32).to_le_bytes().to_vec())
    );
}

#[test]
fn a_stale_slot_beyond_the_first_evidence_window_is_refused() {
    let _guard = failpoints::test_lock();
    let unit = WINDOW + 100;
    let (backing, sequence) = covered_volume(unit);
    // Same sequence, other contents: valid slot metadata the covered record
    // does not describe. Only the second window's evidence names this unit.
    let mut store = SlotStore::open(backing.process(), geometry()).unwrap();
    store.write_slot(unit, sequence, &[0xEE; 4]).unwrap();
    store
        .sync_shard_data(geometry().shard_of_unit(unit).0)
        .unwrap();
    drop(store);

    let report = deep_check(backing.process(), SEGMENT_SIZE).unwrap();
    assert!(!report.ok(), "the deep check accepted a stale slot");
    let refused = Volume::recover(backing.process(), options())
        .err()
        .expect("recovery accepted a stale slot");
    assert!(
        refused.to_string().contains(&format!("unit {unit}")),
        "{refused}"
    );
}
