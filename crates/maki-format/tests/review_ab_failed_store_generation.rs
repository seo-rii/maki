//! A failed `AbStore::store` leaves the caller's record as it was. The
//! generation used to stay advanced when the write or sync of the target
//! failed, but not when an earlier step did, so a caller could not tell from
//! an error whether its record carried a generation that is on no disk.
//! Every step now leaves it unchanged; a retry still takes a generation above
//! whatever the sides show, the failed attempt's copy included.

use std::io;
use std::sync::Arc;

use maki_backing::Backing;
use maki_format::ab::{AbRecord, AbStore};
use maki_format::allocation::AllocationMap;
use maki_test_support::crash_backing::FaultOp;
use maki_test_support::CrashableBacking;

#[derive(Clone, Copy, Debug)]
enum Step {
    SetLen,
    Write,
    Sync,
}

fn fail_target(backing: &CrashableBacking, step: Step) {
    backing.set_fault_hook(Some(Arc::new(move |op| {
        let failed = match (step, op) {
            (Step::SetLen, FaultOp::SetLen { path, .. })
            | (Step::Write, FaultOp::WriteAt { path, .. })
            | (Step::Sync, FaultOp::SyncData { path }) => *path == "m.a",
            _ => false,
        };
        failed.then(|| io::Error::other("simulated target failure"))
    })));
}

#[test]
fn a_store_whose_target_fails_leaves_the_record_generation_unchanged() {
    for step in [Step::SetLen, Step::Write, Step::Sync] {
        let backing = CrashableBacking::new();
        let ab = AbStore::new("m.a", "m.b");
        let mut record = AllocationMap::new(16384);
        ab.store(&backing, &mut record).unwrap();
        ab.store(&backing, &mut record).unwrap();
        backing.sync_dir("").unwrap();
        assert_eq!(record.generation(), 2);
        assert_eq!(
            ab.next_target_path::<AllocationMap>(&backing).unwrap(),
            "m.a"
        );

        record.set(9, true);
        fail_target(&backing, step);
        assert!(ab.store(&backing, &mut record).is_err(), "{step:?}");
        assert_eq!(record.generation(), 2, "{step:?}");
        assert!(record.get(9), "{step:?}: the record's contents are kept");

        // The retry ranks above whatever the failed attempt left readable.
        backing.set_fault_hook(None);
        let shown = ab.raw_generations::<AllocationMap>(&backing).unwrap();
        let highest = shown.0.max(shown.1).unwrap();
        ab.store(&backing, &mut record).unwrap();
        assert_eq!(record.generation(), highest + 1, "{step:?}");
        let loaded = ab.load::<AllocationMap>(&backing).unwrap().unwrap();
        assert_eq!(loaded.generation(), record.generation(), "{step:?}");
        assert!(loaded.get(9), "{step:?}");
    }
}

#[test]
fn a_successful_store_advances_the_record_generation() {
    let backing = CrashableBacking::new();
    let ab = AbStore::new("m.a", "m.b");
    let mut record = AllocationMap::new(64);
    record.set_generation(7);
    ab.store(&backing, &mut record).unwrap();
    assert_eq!(record.generation(), 8);
    assert_eq!(
        ab.side_generations::<AllocationMap>(&backing).unwrap(),
        (Some(8), None)
    );
}
