//! BUG-159: invalid public SlotStore input must leave the store reopenable.

use std::{collections::BTreeMap, sync::Arc};

use maki_backing::{Backing, FileBacking, MemBacking};
use maki_core::error::CoreError;
use maki_core::store::{SlotRead, SlotStore};
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::{ab::AbStore, allocation::AllocationMap};
use maki_format::{geometry::Geometry, init, layout, superblock::Superblock};

fn store(
    filesystem: bool,
    units: u64,
) -> (
    Arc<dyn Backing>,
    Geometry,
    SlotStore,
    Option<tempfile::TempDir>,
) {
    let directory = filesystem.then(|| tempfile::tempdir().unwrap());
    let backing: Arc<dyn Backing> = match &directory {
        Some(directory) => Arc::new(FileBacking::new(directory.path()).unwrap()),
        None => Arc::new(MemBacking::new()),
    };
    let geometry = Geometry::compute(512, 1024, 512, 1032, units * 1024, 4 * 1024).unwrap();
    init::create_volume(
        backing.as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: uuid::Uuid::from_u128(159),
            provider_type: "test".into(),
            crypto_compatibility_id: "test-profile-v1".into(),
            key_identity: "test".into(),
            geometry: geometry.clone(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    let mut store = SlotStore::open(backing.clone(), geometry.clone()).unwrap();
    store.write_slot(0, 1, &[0x51; 32]).unwrap();
    store.mark_allocated(0).unwrap();
    store.sync_shard_data(0).unwrap();
    store.persist_allocations().unwrap();
    (backing, geometry, store, directory)
}

fn reopen_backing(
    backing: Arc<dyn Backing>,
    directory: Option<&tempfile::TempDir>,
) -> Arc<dyn Backing> {
    match directory {
        Some(directory) => {
            drop(backing);
            Arc::new(FileBacking::new(directory.path()).unwrap())
        }
        None => backing,
    }
}

fn assert_original_slot(store: &SlotStore) {
    match store.read_slot(0).unwrap() {
        SlotRead::Ciphertext {
            write_sequence,
            data,
        } => {
            assert_eq!(write_sequence, 1);
            assert_eq!(data, [0x51; 32]);
        }
        SlotRead::Zero => panic!("original committed slot vanished"),
    }
}

fn snapshot(backing: &dyn Backing) -> BTreeMap<String, Vec<u8>> {
    let paths = backing
        .list(layout::DATA_DIR)
        .unwrap()
        .into_iter()
        .map(|name| format!("{}/{name}", layout::DATA_DIR))
        .chain([
            layout::SHARD_CATALOG_A.to_owned(),
            layout::SHARD_CATALOG_B.to_owned(),
        ]);
    paths
        .filter(|path| backing.exists(path).unwrap())
        .map(|path| {
            let file = backing.open(&path, false).unwrap();
            let mut bytes = vec![0; file.len().unwrap() as usize];
            file.read_at(0, &mut bytes).unwrap();
            (path, bytes)
        })
        .collect()
}

fn invalid_unit(write: bool, filesystem: bool) {
    // Six units leaves a partial last shard: checking only the shard index
    // would still accept its unused tail. Eight units crosses the catalog
    // boundary, while u64::MAX exercises a far-out index.
    for units in [6, 8] {
        for invalid_unit in [units, u64::MAX] {
            let (backing, geometry, mut store, directory) = store(filesystem, units);
            let before = snapshot(backing.as_ref());
            let operation = if write {
                store.write_slot(invalid_unit, 2, &[0x52; 32])
            } else {
                store.mark_allocated(invalid_unit)
            };
            assert!(
                matches!(operation, Err(CoreError::Corrupt(_))),
                "unit {invalid_unit} beyond {units} units must be refused: {operation:?}"
            );
            // Also flush any accidental dirty allocation state before
            // comparing the data, maps and both catalog copies byte-for-byte.
            store.persist_allocations().unwrap();
            assert_eq!(snapshot(backing.as_ref()), before);
            assert_eq!(store.allocated_units().collect::<Vec<_>>(), vec![0]);
            assert_original_slot(&store);
            drop(store);
            let reopened =
                SlotStore::open(reopen_backing(backing, directory.as_ref()), geometry).unwrap();
            assert_original_slot(&reopened);
            assert_eq!(reopened.allocated_units().collect::<Vec<_>>(), vec![0]);
        }
    }
}

#[test]
fn out_of_range_slot_write_preserves_reopenable_catalog() {
    invalid_unit(true, false);
}

#[test]
fn out_of_range_allocation_preserves_reopenable_catalog() {
    invalid_unit(false, false);
}

#[test]
fn filesystem_out_of_range_slot_write_preserves_reopenable_catalog() {
    invalid_unit(true, true);
}

#[test]
fn filesystem_out_of_range_allocation_preserves_reopenable_catalog() {
    invalid_unit(false, true);
}

fn last_in_range_unit(filesystem: bool) {
    for units in [6, 8] {
        let (backing, geometry, mut store, directory) = store(filesystem, units);
        let unit = geometry.num_units() - 1;
        let (shard, _) = geometry.shard_of_unit(unit);
        store.write_slot(unit, 2, &[0x52; 32]).unwrap();
        store.mark_allocated(unit).unwrap();
        store.sync_shard_data(shard).unwrap();
        store.persist_allocations().unwrap();
        drop(store);
        let store = SlotStore::open(reopen_backing(backing, directory.as_ref()), geometry).unwrap();
        assert_original_slot(&store);
        match store.read_slot(unit).unwrap() {
            SlotRead::Ciphertext {
                write_sequence,
                data,
            } => {
                assert_eq!(write_sequence, 2);
                assert_eq!(data, [0x52; 32]);
            }
            SlotRead::Zero => panic!("valid last unit vanished"),
        }
    }
}

#[test]
fn last_in_range_unit_still_writes_and_reopens() {
    last_in_range_unit(false);
}

#[test]
fn filesystem_last_in_range_unit_still_writes_and_reopens() {
    last_in_range_unit(true);
}

fn out_of_range_reservation(filesystem: bool) {
    for units in [6, 8] {
        for invalid_unit in [units, u64::MAX] {
            let (backing, geometry, mut store, directory) = store(filesystem, units);
            let before = snapshot(backing.as_ref());
            assert!(matches!(
                store.reserve_slot(invalid_unit),
                Err(CoreError::Corrupt(_))
            ));
            assert_eq!(snapshot(backing.as_ref()), before);
            drop(store);
            assert_original_slot(
                &SlotStore::open(reopen_backing(backing, directory.as_ref()), geometry).unwrap(),
            );
        }
    }
}

#[test]
fn reservation_rejects_out_of_range_units_without_mutation() {
    out_of_range_reservation(false);
}

#[test]
fn filesystem_reservation_rejects_out_of_range_units_without_mutation() {
    out_of_range_reservation(true);
}

#[test]
fn ciphertext_and_sequence_reads_reject_out_of_range_units() {
    for units in [6, 8] {
        let (backing, _, mut store, _dir) = store(false, units);
        // Create the final shard too, so the partial-shard case checks the
        // out-of-device tail of an existing file.
        store.reserve_slot(units - 1).unwrap();
        drop(store);
        let volume = Volume::recover(backing, VolumeOptions::default()).unwrap();
        assert_eq!(volume.read_ct(units - 1).unwrap(), None);
        assert_eq!(volume.current_sequence(units - 1).unwrap(), None);
        for unit in [units, u64::MAX] {
            assert!(matches!(volume.read_ct(unit), Err(CoreError::Corrupt(_))));
            assert!(matches!(
                volume.current_sequence(unit),
                Err(CoreError::Corrupt(_))
            ));
        }
    }
}

#[test]
fn first_allocated_unit_ignores_unused_tail_of_last_shard() {
    let (backing, geometry, mut store, _dir) = store(false, 6);
    store.reserve_slot(5).unwrap();
    drop(store);
    for (shard, bit) in [(0, None), (1, Some(3))] {
        let copies = AbStore::new(layout::shard_alloc_a(shard), layout::shard_alloc_b(shard));
        let mut map = AllocationMap::new(geometry.units_per_shard());
        if let Some(bit) = bit {
            map.set(bit, true);
        }
        copies.store(backing.as_ref(), &mut map).unwrap();
        copies.store(backing.as_ref(), &mut map).unwrap();
    }

    let mut store = SlotStore::open(backing, geometry).unwrap();
    assert_eq!(store.first_allocated_unit(), None);
    assert_eq!(store.allocated_units().next(), None);
    store.mark_allocated(5).unwrap();
    assert_eq!(store.first_allocated_unit(), Some(5));
}

#[test]
fn zero_sequence_cannot_create_or_replace_a_slot() {
    for filesystem in [false, true] {
        let (backing, geometry, mut store, _directory) = store(filesystem, 8);
        let before = snapshot(backing.as_ref());
        for unit in [0, 4] {
            assert!(matches!(
                store.write_slot(unit, 0, &[0x52; 32]),
                Err(CoreError::Corrupt(_))
            ));
        }
        assert_eq!(snapshot(backing.as_ref()), before);
        assert_original_slot(&store);

        // An older low-level writer could have persisted this header.
        let file = backing.open(&layout::shard_data(0), false).unwrap();
        for unit in [0, 1] {
            let header = maki_format::slot::SlotHeader {
                unit_index: unit,
                write_sequence: 0,
                ciphertext_len: 0,
                ciphertext_crc: 0,
                flags: 0,
            };
            assert!(header.try_encode().is_err());
            let mut bytes = maki_format::slot::SlotHeader {
                write_sequence: 1,
                ..header
            }
            .encode();
            bytes[16..24].fill(0);
            let crc = crc32fast::hash(&bytes[..60]);
            bytes[60..].copy_from_slice(&crc.to_le_bytes());
            file.write_at(geometry.slot_offset(unit), &bytes).unwrap();
            assert!(matches!(
                store.slot_sequence(unit),
                Err(CoreError::Corrupt(_))
            ));
            assert!(matches!(store.read_slot(unit), Err(CoreError::Corrupt(_))));
        }
    }
}
