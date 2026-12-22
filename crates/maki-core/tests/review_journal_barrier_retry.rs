//! The one sync that ends a FLUSH's barrier can fail after every step before
//! it succeeded. Then none of them is known to be durable: a retry that
//! trusts one of them acknowledges what may never have reached the disk.

use std::sync::{Arc, Mutex};

use maki_core::volume::{Volume, VolumeOptions};
use maki_format::durable_proof::{DURABLE_PROOF_A, DURABLE_PROOF_B};
use maki_format::{geometry::Geometry, init, layout, superblock::Superblock};
use maki_test_support::crash_backing::FaultOp;
use maki_test_support::{failpoints, CrashableBacking};
use uuid::Uuid;

#[test]
fn a_flush_after_a_failed_barrier_repeats_every_step() {
    let _serial = failpoints::test_lock();
    let backing = Arc::new(CrashableBacking::new());
    init::create_volume(
        backing.as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: Uuid::new_v4(),
            provider_type: "fake".into(),
            crypto_compatibility_id: "test-profile-v1".into(),
            key_identity: "k".into(),
            geometry: Geometry::compute(512, 512, 512, 544, 512 * 1024, 512 * 64).unwrap(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    let options = VolumeOptions {
        journal_segment_size: 4096,
    };
    let mut volume = Volume::recover(backing.clone(), options).unwrap();
    volume.write_ct(0, &[1; 540], true).unwrap();
    volume.write_ct(1, &[2; 540], false).unwrap();

    let other = std::io::ErrorKind::Other;
    let fault = failpoints::fail_n_times("journal.barrier", 1, other, "no commit");
    volume.flush().unwrap_err();
    drop(fault);
    assert_eq!(volume.journal_durable_sequence(), 1);

    let steps = Arc::new(Mutex::new(Vec::new()));
    let observed = steps.clone();
    backing.set_fault_hook(Some(Arc::new(move |op| {
        let step = match op {
            FaultOp::WriteAt { path, len, .. } => format!("write {len} to {path}"),
            FaultOp::SyncData { path } => format!("sync {path}"),
            FaultOp::SyncDir { dir } => format!("sync {dir}"),
            _ => return None,
        };
        observed.lock().unwrap().push(step);
        None
    })));
    volume.flush().unwrap();
    backing.set_fault_hook(None);
    assert_eq!(volume.journal_durable_sequence(), 2);

    let steps = steps.lock().unwrap();
    let segment = steps
        .iter()
        .find_map(|step| step.strip_prefix("sync "))
        .expect("the segment is synced first");
    let name = segment.strip_prefix(layout::JOURNAL_DIR).unwrap();
    assert!(name.starts_with("/seg-"), "{steps:?}");
    assert!(steps[0].starts_with("write"), "{steps:?}");
    assert!(steps[0].ends_with(segment), "{steps:?}");
    // Each side is preserved before the other is replaced, and both names
    // are made durable again, as on a writer's first barrier.
    for proof in [DURABLE_PROOF_A, DURABLE_PROOF_B] {
        let syncs = steps
            .iter()
            .filter(|step| **step == format!("sync {proof}"));
        assert_eq!(syncs.count(), 2, "{steps:?}");
    }
    let names = format!("sync {}", layout::JOURNAL_DIR);
    assert!(steps.contains(&names), "{steps:?}");
}
