use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use maki_backing::{Backing, MemBacking};
use maki_core::error::CoreError;
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::geometry::Geometry;
use maki_format::init::{create_volume, create_volume_with_discard};
use maki_format::layout;
use maki_format::superblock::Superblock;
use maki_test_support::crash_backing::{sweep, FaultOp};
use maki_test_support::failpoints;
use maki_test_support::CrashableBacking;

/// Power-loss fates of the crash tests below: seed 0 loses every volatile
/// operation, the others keep random subsets, torn.
const POWER_LOSS_SEEDS: u64 = 24;

fn superblock(id: u128) -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: uuid::Uuid::from_u128(id),
        provider_type: "fake".into(),
        crypto_compatibility_id: "discard-storage-v1".into(),
        key_identity: "k".into(),
        geometry: Geometry::compute(512, 1024, 512, 1032, 16 * 1024, 8 * 1024).unwrap(),
        format_version: 1,
        created_unix: 0,
    }
}

#[test]
fn v3_discard_is_logical_zero_across_checkpoint_and_recovery() {
    let backing = Arc::new(MemBacking::new());
    create_volume_with_discard(backing.as_ref(), superblock(0xd15ca4d)).unwrap();
    let mut volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
    assert!(volume.supports_discard());

    volume.write_ct(1, &[0x41; 1032], true).unwrap();
    volume.checkpoint().unwrap();
    volume.discard_ct(1, true).unwrap();
    assert!(volume.read_ct(1).unwrap().is_none());
    volume.checkpoint().unwrap();
    drop(volume);

    let recovered = Volume::recover(backing, VolumeOptions::default()).unwrap();
    assert!(recovered.read_ct(1).unwrap().is_none());
}

#[test]
fn ordinary_write_clears_checkpointed_discard_in_both_logical_copies() {
    let backing = Arc::new(MemBacking::new());
    create_volume_with_discard(backing.as_ref(), superblock(0xc1ea4)).unwrap();
    let mut volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
    volume.write_ct(2, &[0x51; 1032], true).unwrap();
    volume.checkpoint().unwrap();
    volume.discard_ct(2, true).unwrap();
    volume.checkpoint().unwrap();
    volume.write_ct(2, &[0x52; 1032], true).unwrap();
    volume.checkpoint().unwrap();
    drop(volume);

    let recovered = Volume::recover(backing, VolumeOptions::default()).unwrap();
    assert_eq!(recovered.read_ct(2).unwrap().unwrap().1, vec![0x52; 1032]);
}

#[test]
fn v2_volume_rejects_discard_without_mutation() {
    let backing = Arc::new(MemBacking::new());
    create_volume(backing.as_ref(), superblock(0x1e6ac7)).unwrap();
    let mut volume = Volume::recover(backing, VolumeOptions::default()).unwrap();
    assert!(!volume.supports_discard());
    assert!(volume.discard_ct(0, true).is_err());
    assert_eq!(volume.journal_appended_sequence(), 0);
}

/// A unit beyond the device reaches the volume only past the engine's range
/// check, so the volume treats it as an inconsistency (`Corrupt`, EIO) for
/// every operation alike: a discard is refused with the same class as a
/// write or a read of that unit, and journals nothing.
#[test]
fn v3_discard_beyond_the_device_is_refused_like_a_write() {
    let backing = Arc::new(MemBacking::new());
    create_volume_with_discard(backing.as_ref(), superblock(0xbe40d)).unwrap();
    let mut volume = Volume::recover(backing, VolumeOptions::default()).unwrap();
    let units = volume.superblock().geometry.num_units();
    for unit in [units, u64::MAX] {
        assert!(matches!(
            volume.write_ct(unit, &[0x41; 1032], true),
            Err(CoreError::Corrupt(_))
        ));
        let discard = volume.discard_ct(unit, true);
        assert!(
            matches!(discard, Err(CoreError::Corrupt(_))),
            "unit {unit}: {discard:?}"
        );
    }
    assert_eq!(volume.journal_appended_sequence(), 0);
}

#[test]
fn v2_empty_ciphertext_keeps_legacy_slot_semantics_across_checkpoint() {
    let backing = Arc::new(MemBacking::new());
    create_volume(backing.as_ref(), superblock(0xe047)).unwrap();
    let mut volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
    volume.write_ct(0, &[], true).unwrap();
    volume.checkpoint().unwrap();
    drop(volume);

    let recovered = Volume::recover(backing, VolumeOptions::default()).unwrap();
    assert_eq!(recovered.read_ct(0).unwrap(), Some((1, Vec::new())));
}

/// On a v3 volume a zero-length record is a discard to every reader, so an
/// empty ciphertext is refused before anything is reserved or journaled:
/// a caller that means a discard uses `discard_ct`, which creates no shard
/// for a unit that is already zero.
#[test]
fn v3_empty_ciphertext_is_refused_without_reserving_storage() {
    let backing = Arc::new(MemBacking::new());
    create_volume_with_discard(backing.as_ref(), superblock(0xe048)).unwrap();
    let mut volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
    assert!(volume.supports_discard());

    let error = volume.write_ct(0, &[], true).unwrap_err();
    assert!(
        matches!(error, maki_core::CoreError::Invalid(_)),
        "{error:?}"
    );
    let error = volume.reserve_writes(&[(0, 0)]).unwrap_err();
    assert!(
        matches!(error, maki_core::CoreError::Invalid(_)),
        "{error:?}"
    );
    assert!(
        volume.is_pristine(),
        "a refused empty write touched storage"
    );
    assert!(!backing.exists(&layout::shard_data(0)).unwrap());
    assert!(!backing.exists(&layout::shard_alloc_a(0)).unwrap());
    drop(volume);

    let recovered = Volume::recover(backing, VolumeOptions::default()).unwrap();
    assert!(recovered.is_pristine());
    assert!(recovered.read_ct(0).unwrap().is_none());
}

/// Slots are punched only after the checkpoint is published (R5-008): a
/// failed punch completes the checkpoint and leaves the release to the
/// reclamation scan, which a later checkpoint runs. The slot's own bytes
/// show both: still there after the failed punch, released by the retry.
/// The discard map answers zeros for the unit either way.
#[test]
fn failed_punch_is_retried_by_reclamation_even_when_bitmap_is_already_set() {
    let _serial = failpoints::test_lock();
    let backing = Arc::new(MemBacking::new());
    create_volume_with_discard(backing.as_ref(), superblock(0xfa11ed)).unwrap();
    let mut volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
    let geometry = volume.superblock().geometry.clone();
    let raw_slot = |unit: u64| {
        let (shard, in_shard) = geometry.shard_of_unit(unit);
        let mut bytes = vec![0; geometry.slot_size as usize];
        backing
            .open(&layout::shard_data(shard), false)
            .unwrap()
            .read_at(geometry.slot_offset(in_shard), &mut bytes)
            .unwrap();
        bytes
    };
    volume.write_ct(3, &[0x63; 1032], true).unwrap();
    volume.checkpoint().unwrap();
    assert!(raw_slot(3).iter().any(|b| *b != 0), "unit 3 has no slot");
    volume.discard_ct(3, true).unwrap();
    let owner = std::thread::current().id();
    let punches = Arc::new(AtomicUsize::new(0));
    let failure = {
        let punches = punches.clone();
        failpoints::set(
            "discard.punch",
            failpoints::FailpointAction::Callback(Arc::new(move || {
                (std::thread::current().id() == owner).then(|| {
                    punches.fetch_add(1, Ordering::SeqCst);
                    std::io::Error::other("punch failed")
                })
            })),
        )
    };
    volume.checkpoint().unwrap();
    assert!(
        punches.load(Ordering::SeqCst) > 0,
        "the checkpoint did not try to punch the discarded slot"
    );
    assert!(
        raw_slot(3).iter().any(|b| *b != 0),
        "the failed punch released the slot"
    );
    assert!(volume.read_ct(3).unwrap().is_none());
    drop(failure);
    volume.checkpoint().unwrap();
    assert!(
        raw_slot(3).iter().all(|b| *b == 0),
        "the next checkpoint did not retry the failed punch"
    );
    assert!(volume.read_ct(3).unwrap().is_none());
}

#[test]
fn discard_map_fallback_cannot_resurrect_a_cleared_marker() {
    let backing = Arc::new(MemBacking::new());
    create_volume_with_discard(backing.as_ref(), superblock(0xfa11ba)).unwrap();
    let mut volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
    volume.write_ct(1, &[0x71; 1032], true).unwrap();
    volume.checkpoint().unwrap();
    volume.discard_ct(1, true).unwrap();
    volume.checkpoint().unwrap();
    volume.write_ct(1, &[0x72; 1032], true).unwrap();
    volume.checkpoint().unwrap();
    drop(volume);

    // Both copies were rewritten with the clear marker, so fallback from
    // either damaged side must still expose the later ordinary slot.
    let side = backing.open(&layout::shard_discard_a(0), false).unwrap();
    side.write_at(0, &[0; 32]).unwrap();
    let recovered = Volume::recover(backing, VolumeOptions::default()).unwrap();
    assert_eq!(recovered.read_ct(1).unwrap().unwrap().1, vec![0x72; 1032]);
}

#[test]
fn crash_after_durable_punch_preserves_logical_zero() {
    for seed in 0..=POWER_LOSS_SEEDS {
        let backing = Arc::new(CrashableBacking::new().with_tearing(512));
        create_volume_with_discard(backing.as_ref(), superblock(0xc4a5a)).unwrap();
        let mut volume = Volume::recover(backing.process(), VolumeOptions::default()).unwrap();
        volume.write_ct(4, &[0x81; 1032], true).unwrap();
        volume.checkpoint().unwrap();
        volume.discard_ct(4, true).unwrap();
        volume.checkpoint().unwrap();
        drop(volume);

        sweep::power_loss(&[&backing], seed);
        let recovered = Volume::recover(backing, VolumeOptions::default())
            .unwrap_or_else(|e| panic!("recovery after power loss {seed} failed: {e:?}"));
        assert!(recovered.read_ct(4).unwrap().is_none());
    }
}

#[test]
fn recovery_replays_discard_then_later_write_in_record_order_without_punching() {
    for seed in 0..=POWER_LOSS_SEEDS {
        let backing = Arc::new(CrashableBacking::new().with_tearing(512));
        create_volume_with_discard(backing.as_ref(), superblock(0x4e91a7)).unwrap();
        let mut volume = Volume::recover(backing.process(), VolumeOptions::default()).unwrap();
        volume.write_ct(5, &[0x91; 1032], true).unwrap();
        volume.checkpoint().unwrap();
        volume.discard_ct(5, true).unwrap();
        volume.write_ct(5, &[0x92; 1032], true).unwrap();
        drop(volume);

        sweep::power_loss(&[&backing], seed);
        let recovered = Volume::recover(backing, VolumeOptions::default())
            .unwrap_or_else(|e| panic!("recovery after power loss {seed} failed: {e:?}"));
        assert_eq!(recovered.read_ct(5).unwrap().unwrap().1, vec![0x92; 1032]);
    }
}

#[test]
fn failed_initial_discard_map_publication_cannot_leave_an_unattachable_data_orphan() {
    for seed in 0..=POWER_LOSS_SEEDS {
        let backing = Arc::new(CrashableBacking::new().with_tearing(512));
        create_volume_with_discard(backing.as_ref(), superblock(0x0a4f4a)).unwrap();
        let mut volume = Volume::recover(backing.process(), VolumeOptions::default()).unwrap();
        backing.set_fault_hook(Some(Arc::new(|operation| match operation {
            FaultOp::Open { path, create: true } if path.ends_with(".discard.a") => {
                Some(std::io::Error::other("discard map creation failed"))
            }
            _ => None,
        })));
        assert!(volume.write_ct(0, &[0xa1; 1032], true).is_err());
        backing.set_fault_hook(None);
        drop(volume);

        sweep::power_loss(&[&backing], seed);
        let recovered = Volume::recover(backing, VolumeOptions::default())
            .unwrap_or_else(|e| panic!("recovery after power loss {seed} failed: {e:?}"));
        assert!(recovered.read_ct(0).unwrap().is_none());
    }
}

#[test]
fn cataloged_v3_shard_without_either_discard_copy_refuses_attach() {
    let backing = Arc::new(MemBacking::new());
    create_volume_with_discard(backing.as_ref(), superblock(0xbad0a4)).unwrap();
    let mut volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
    volume.write_ct(0, &[0xb1; 1032], true).unwrap();
    volume.checkpoint().unwrap();
    drop(volume);

    for path in [layout::shard_discard_a(0), layout::shard_discard_b(0)] {
        let file = backing.open(&path, false).unwrap();
        file.set_len(0).unwrap();
        file.sync_data().unwrap();
    }
    assert!(Volume::recover(backing, VolumeOptions::default()).is_err());
}

#[test]
fn ciphertext_probe_skips_live_overlay_tombstones_across_shards() {
    let backing = Arc::new(MemBacking::new());
    create_volume_with_discard(backing.as_ref(), superblock(0xc1f3)).unwrap();
    let mut volume = Volume::recover(backing, VolumeOptions::default()).unwrap();
    for unit in [0, 1, 8] {
        volume
            .write_ct(unit, &[unit as u8 + 1; 1032], true)
            .unwrap();
    }
    volume.checkpoint().unwrap();
    for unit in [0, 1] {
        volume.discard_ct(unit, false).unwrap();
    }
    let before = volume.checkpoint_sequence();
    assert_eq!(
        volume.first_ciphertext_unit().unwrap(),
        Some((8, vec![9; 1032]))
    );
    assert_eq!(
        volume.checkpoint_sequence(),
        before,
        "probe must not mutate storage"
    );
    volume.discard_ct(8, false).unwrap();
    assert_eq!(volume.first_ciphertext_unit().unwrap(), None);
    volume.write_ct(4, &[0x44; 1032], false).unwrap();
    assert_eq!(
        volume.first_ciphertext_unit().unwrap(),
        Some((4, vec![0x44; 1032]))
    );
}

#[test]
fn ciphertext_probe_keeps_v2_empty_ciphertext_semantics() {
    let backing = Arc::new(MemBacking::new());
    create_volume(backing.as_ref(), superblock(0xc1f2)).unwrap();
    let mut volume = Volume::recover(backing, VolumeOptions::default()).unwrap();
    volume.write_ct(0, &[], true).unwrap();
    volume.checkpoint().unwrap();
    assert_eq!(volume.first_ciphertext_unit().unwrap(), Some((0, vec![])));
}

#[test]
fn fua_discard_of_unwritten_unit_only_returns_a_durable_sequence() {
    let backing = Arc::new(MemBacking::new());
    create_volume_with_discard(backing.as_ref(), superblock(0xc011)).unwrap();
    let mut v = Volume::recover(backing, VolumeOptions::default()).unwrap();
    v.write_ct(1, &[0x42; 1032], false).unwrap();
    let seq = v.discard_ct(2, true).unwrap();
    assert!(seq <= v.journal_durable_sequence());
    assert!(v.read_ct(2).unwrap().is_none());
}
