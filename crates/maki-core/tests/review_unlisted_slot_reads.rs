//! A slot that holds a header for its unit while both allocation-map copies
//! decode and neither lists it is served by the read path (slot headers are
//! authoritative, SPEC §22). The open-time audit that repairs the map runs
//! only when a copy is invalid, so such a slot was found again by every read:
//! each logged the same warning, without the shard, and the map was never
//! corrected, so the state outlived restarts. A read now records the unit
//! once (one warning naming the shard), the store reports a pending repair,
//! and the next allocation persist (an idle checkpoint does one) sets the
//! bit from the slot's header and stores the map.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use maki_backing::{Backing, MemBacking};
use maki_core::store::SlotStore;
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::ab::AbStore;
use maki_format::allocation::AllocationMap;
use maki_format::{geometry::Geometry, init, layout, superblock::Superblock};

const CT: usize = 540;

fn geometry() -> Geometry {
    Geometry::compute(512, 512, 512, 544, 512 * 64, 512 * 16).unwrap()
}

fn superblock() -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: uuid::Uuid::from_u128(0x2026_1203_0a11),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: geometry(),
        format_version: 1,
        created_unix: 0,
    }
}

fn options() -> VolumeOptions {
    VolumeOptions {
        journal_segment_size: 4096,
    }
}

#[derive(Clone)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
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

/// Unit 1 checkpointed into shard 0, then both allocation copies replaced
/// by valid empty maps: the slot is listed by neither.
fn unlisted_fixture() -> Arc<MemBacking> {
    let backing = Arc::new(MemBacking::new());
    init::create_volume(backing.as_ref(), superblock()).unwrap();
    let mut volume = Volume::recover(backing.clone(), options()).unwrap();
    volume.write_ct(1, &[7; CT], true).unwrap();
    volume.checkpoint().unwrap();
    drop(volume);
    let alloc = AbStore::new(layout::shard_alloc_a(0), layout::shard_alloc_b(0));
    let mut empty = AllocationMap::new(geometry().units_per_shard());
    for _ in 0..2 {
        alloc.store(backing.as_ref(), &mut empty).unwrap();
    }
    let store = SlotStore::open(backing.clone() as Arc<dyn Backing>, geometry()).unwrap();
    assert_eq!(store.allocated_units().count(), 0, "fixture lists the slot");
    assert_eq!(store.repaired_allocations(), 0, "both copies are valid");
    backing
}

fn served_lines(text: &str) -> usize {
    text.lines()
        .filter(|line| line.contains("allocation map copy does not list"))
        .count()
}

#[test]
fn a_served_unlisted_slot_is_logged_once_and_repaired_by_the_next_persist() {
    let backing = unlisted_fixture();
    let mut store = SlotStore::open(backing.clone() as Arc<dyn Backing>, geometry()).unwrap();
    // Store the loaded pairs and the catalog, which open leaves pending.
    store.persist_allocations().unwrap();
    assert!(!store.has_pending_repairs());

    let (sequences, text) = logged(|| {
        (0..3)
            .map(|_| store.slot_sequence(1).unwrap())
            .collect::<Vec<_>>()
    });
    assert!(sequences.iter().all(Option::is_some), "{sequences:?}");
    assert_eq!(served_lines(&text), 1, "{text}");
    assert!(text.contains("shard=0"), "{text}");
    assert!(
        store.has_pending_repairs(),
        "a served unlisted slot must be repaired by the next persist"
    );

    store.persist_allocations().unwrap();
    assert!(!store.has_pending_repairs());
    assert_eq!(store.allocated_units().collect::<Vec<_>>(), vec![1]);
    drop(store);
    let store = SlotStore::open(backing as Arc<dyn Backing>, geometry()).unwrap();
    assert_eq!(store.allocated_units().collect::<Vec<_>>(), vec![1]);
}

#[test]
fn an_idle_checkpoint_stores_the_map_a_served_unlisted_slot_repaired() {
    let backing = unlisted_fixture();
    // Recovery compares the covered journal record with the slot, which
    // reaches it through the same probe as a read: logged once in all.
    let ((), text) = logged(|| {
        let mut volume = Volume::recover(backing.clone(), options()).unwrap();
        for _ in 0..3 {
            assert_eq!(volume.read_ct(1).unwrap().unwrap().1, vec![7; CT]);
        }
        // Nothing new to apply: an idle checkpoint stores the repair.
        volume.checkpoint().unwrap();
        for _ in 0..3 {
            assert_eq!(volume.read_ct(1).unwrap().unwrap().1, vec![7; CT]);
        }
    });
    assert_eq!(served_lines(&text), 1, "{text}");

    let store = SlotStore::open(backing.clone() as Arc<dyn Backing>, geometry()).unwrap();
    assert_eq!(store.allocated_units().collect::<Vec<_>>(), vec![1]);
    drop(store);

    // Once listed, reads take the allocated path and log nothing.
    let (_, text) = logged(|| {
        let volume = Volume::recover(backing, options()).unwrap();
        volume.read_ct(1).unwrap()
    });
    assert_eq!(served_lines(&text), 0, "{text}");
}

/// The persist lists only what the open-time audit would: a recorded slot
/// that no longer holds a header for its unit when the persist runs (here
/// emptied, header and ciphertext area) is dropped, not marked allocated,
/// and nothing stays pending for it.
#[test]
fn a_recorded_slot_that_no_longer_holds_its_header_is_not_listed() {
    let backing = unlisted_fixture();
    let mut store = SlotStore::open(backing.clone() as Arc<dyn Backing>, geometry()).unwrap();
    store.persist_allocations().unwrap();
    assert!(store.slot_sequence(1).unwrap().is_some());
    assert!(store.has_pending_repairs());

    let data = backing.open(&layout::shard_data(0), false).unwrap();
    let extent = 64 + geometry().max_ciphertext_size as usize;
    data.write_at(geometry().slot_offset(1), &vec![0u8; extent])
        .unwrap();
    drop(data);

    store.persist_allocations().unwrap();
    assert!(!store.has_pending_repairs());
    assert_eq!(store.allocated_units().count(), 0);
    assert_eq!(store.slot_sequence(1).unwrap(), None);
}
