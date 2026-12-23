//! Damage to single pages of a container that holds a volume. A page that
//! does not authenticate is damage as the volume format knows it from a
//! plain directory: a redundant copy gives way to the other one, a slot
//! fails its own unit, and writing the unit again repairs it.

mod common;

use std::sync::Arc;

use common::{image, open, KEYS};
use maki_backing::{Backing, MemBacking};
use maki_container::{ContainerBacking, Layout, CONTAINER, DATA, PAGE};
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::geometry::Geometry;
use maki_format::init;
use maki_format::superblock::Superblock;
use uuid::Uuid;

const UNIT: u32 = 512;
/// The last four are never written.
const UNITS: u64 = 48;
/// Written for the first time just before the last checkpoint.
const LATE: u64 = 10;
/// A slot takes 1 KiB, so a page holds whole slots and parts of others.
const CIPHERTEXT: usize = UNIT as usize + 8;

fn ciphertext(unit: u64, stamp: u8) -> Vec<u8> {
    let mut data = vec![stamp; CIPHERTEXT];
    data[..8].copy_from_slice(&unit.to_le_bytes());
    data
}

fn attach(disk: &Arc<dyn Backing>) -> Result<Volume, String> {
    let container = open(disk).map_err(|error| format!("container: {error}"))?;
    recover(Arc::new(container)).map_err(|error| format!("volume: {error}"))
}

fn recover(backing: Arc<dyn Backing>) -> Result<Volume, String> {
    let options = VolumeOptions {
        journal_segment_size: 1 << 20,
    };
    Volume::recover(backing, options).map_err(|error| error.to_string())
}

fn superblock() -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: Uuid::from_u128(0x7011_bac4),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: Geometry::compute(512, UNIT, 512, UNIT + 8, UNITS * UNIT as u64, 1 << 20)
            .unwrap(),
        format_version: 1,
        created_unix: 0,
    }
}

/// Checkpointed units, discarded ones and one record that recovery replays.
fn work(volume: &mut Volume) {
    for stamp in [1, 2] {
        for unit in (0..UNITS - 4).filter(|unit| *unit != LATE) {
            volume
                .write_ct(unit, &ciphertext(unit, stamp), false)
                .unwrap();
        }
        volume.checkpoint().unwrap();
    }
    volume.discard_ct(1, true).unwrap();
    volume.write_ct(LATE, &ciphertext(LATE, 2), true).unwrap();
    volume.checkpoint().unwrap();
    volume.write_ct(0, &ciphertext(0, 3), true).unwrap();
}

/// The image of a container with a volume after [`work`], nothing of which
/// the container's log repeats, and the pages written since its creation.
fn settled(layout: Layout) -> (Vec<u8>, Vec<usize>) {
    let disk: Arc<dyn Backing> = Arc::new(MemBacking::new());
    ContainerBacking::create(
        &disk,
        &KEYS,
        common::shape(layout, 40),
        common::ID,
        |inner| init::create_volume_with_discard(&*inner, superblock()),
    )
    .unwrap();
    let created = image(&*disk);
    let mut volume = attach(&disk).unwrap();
    work(&mut volume);
    drop(volume);
    let container = open(&disk).unwrap();
    for _ in 0..2 {
        container.open("unrelated", true).unwrap();
        container.sync_dir("").unwrap();
        container.remove("unrelated").unwrap();
        container.sync_dir("").unwrap();
    }
    drop(container);
    let settled = image(&*disk);
    let pages = settled.chunks(PAGE).zip(created.chunks(PAGE)).enumerate();
    let written = pages.filter(|(_, (now, then))| now != then);
    let written = written.map(|(page, _)| page).collect();
    (settled, written)
}

/// What unit `unit` holds after [`work`]; `None` reads as zeros.
fn expected(unit: u64) -> Option<Vec<u8>> {
    match unit {
        0 => Some(ciphertext(0, 3)),
        1 => None,
        _ if unit < UNITS - 4 => Some(ciphertext(unit, 2)),
        _ => None,
    }
}

/// Put `settled` on the disk with every page of `pages` damaged. Whatever an
/// attach repaired or replayed before is taken back.
fn put(disk: &Arc<dyn Backing>, settled: &[u8], pages: &[usize]) {
    let file = disk.open(CONTAINER, true).unwrap();
    file.write_at(0, settled).unwrap();
    for page in pages {
        let at = page * PAGE + 2000;
        file.write_at(at as u64, &[settled[at] ^ 1]).unwrap();
    }
}

/// Which units fail; all others hold what [`work`] left.
fn failing(volume: &Volume, context: &str) -> Vec<u64> {
    let mut failed = Vec::new();
    for unit in 0..UNITS {
        match volume.read_ct(unit) {
            Ok(read) => {
                let read = read.map(|(_, bytes)| bytes);
                assert!(read == expected(unit), "{context}: unit {unit}: {read:?}");
            }
            Err(_) => failed.push(unit),
        }
    }
    failed
}

/// What damage to each page of a container does to the volume in it.
#[derive(Default)]
struct Pages {
    /// The container does not open: its tables, and its last commit.
    tables: Vec<usize>,
    /// The volume does not recover.
    journal: Vec<usize>,
    /// Some units fail.
    slots: Vec<usize>,
    /// Nothing fails: there is another copy, or nothing needs it.
    spared: Vec<usize>,
}

enum Damage {
    Tables,
    Journal,
    Slots,
    Spared,
}

fn classify(settled: &[u8], written: &[usize]) -> Pages {
    // Each thread takes every fourth page, on a disk of its own.
    let part = |first: usize| -> Vec<(usize, Damage)> {
        let disk: Arc<dyn Backing> = Arc::new(MemBacking::new());
        let pages = written.iter().skip(first).step_by(4);
        pages
            .map(|page| (*page, damage(&disk, settled, *page)))
            .collect()
    };
    let mut found = std::thread::scope(|scope| {
        let part = &part;
        let threads: Vec<_> = (0..4).map(|at| scope.spawn(move || part(at))).collect();
        let parts = threads.into_iter().map(|thread| thread.join().unwrap());
        parts.flatten().collect::<Vec<_>>()
    });
    found.sort_by_key(|(page, _)| *page);
    let mut pages = Pages::default();
    for (page, damage) in found {
        match damage {
            Damage::Tables => &mut pages.tables,
            Damage::Journal => &mut pages.journal,
            Damage::Slots => &mut pages.slots,
            Damage::Spared => &mut pages.spared,
        }
        .push(page);
    }
    pages
}

/// Damage one page, and repair whatever that did by writing every unit.
fn damage(disk: &Arc<dyn Backing>, settled: &[u8], page: usize) -> Damage {
    put(disk, settled, &[page]);
    let context = format!("page {page}");
    let mut volume = match attach(disk) {
        Ok(volume) => volume,
        Err(error) if error.starts_with("container:") => return Damage::Tables,
        Err(error) => {
            assert!(error.contains("journal/seg-"), "{context}: {error}");
            return Damage::Journal;
        }
    };
    let failed = failing(&volume, &context);
    // The slots a page holds, in part or whole.
    assert!(failed.len() <= 5, "{context}: units {failed:?}");
    for unit in 0..UNITS {
        volume
            .write_ct(unit, &ciphertext(unit, 9), unit % 16 == 0)
            .unwrap_or_else(|error| panic!("{context}, unit {unit}: {error}"));
    }
    volume
        .checkpoint()
        .unwrap_or_else(|error| panic!("{context}: {error}"));
    drop(volume);
    let volume = attach(disk).unwrap_or_else(|error| panic!("{context}: {error}"));
    for unit in 0..UNITS {
        let (_, bytes) = volume.read_ct(unit).unwrap().unwrap();
        assert_eq!(bytes, ciphertext(unit, 9), "{context}: not repaired");
    }
    if failed.is_empty() {
        Damage::Spared
    } else {
        Damage::Slots
    }
}

fn a_damaged_page_costs_no_more_than_in_a_plain_directory(layout: Layout) {
    let (settled, written) = settled(layout);
    if let Layout::Oblivious { .. } = layout {
        // They are all written, and any of them may hold anything: every
        // sixteenth has to do.
        let some: Vec<usize> = written.into_iter().step_by(16).collect();
        let pages = classify(&settled, &some);
        assert!(pages.tables.len() <= 2, "{:?}", pages.tables);
        return;
    }
    let pages = classify(&settled, &written);
    assert_eq!(pages.slots.len(), 12, "{:?}", pages.slots);
    // Its segment holds every record so far, as the next test needs too.
    let journal = 2 * UNITS as usize * CIPHERTEXT / DATA;
    assert!(pages.journal.len() >= journal, "{:?}", pages.journal);
    let tables = &pages.tables;
    match layout {
        Layout::Fixed => {
            assert!(tables.len() <= 6, "tables and last commit: {tables:?}");
            slots_and_maps(&settled, &pages);
        }
        // Whatever else a batch consists of is made up for.
        _ => assert_eq!(tables.len(), 2, "{tables:?}"),
    }
}

/// Damage to a slot together with the copy of a map that lists it: the
/// older copy does not know the newest slots, and what is left of them must
/// not read as never written, nor once a neighbour was written.
fn slots_and_maps(settled: &[u8], pages: &Pages) {
    let disk: Arc<dyn Backing> = Arc::new(MemBacking::new());
    let log_end = pages.tables.iter().max().unwrap();
    let copies: Vec<usize> = pages
        .spared
        .iter()
        .copied()
        .filter(|page| page > log_end)
        .collect();
    assert!((8..30).contains(&copies.len()), "{copies:?}");
    for copy in copies {
        for slot in &pages.slots {
            let context = format!("pages {copy} and {slot}");
            put(&disk, settled, &[copy, *slot]);
            let mut volume = attach(&disk).unwrap_or_else(|error| panic!("{context}: {error}"));
            let failed = failing(&volume, &context);
            // An older checkpoint has the journal replay the slot.
            let Some(&rewritten) = failed.first() else {
                continue;
            };
            let content = expected(rewritten).unwrap_or(ciphertext(rewritten, 9));
            volume.write_ct(rewritten, &content, true).unwrap();
            volume.checkpoint().unwrap();
            let left = failed.iter().filter(|unit| **unit != rewritten);
            let left: Vec<u64> = left
                .copied()
                .filter(|unit| expected(*unit).is_some())
                .collect();
            let context = format!("{context}, unit {rewritten} written");
            for unit in 0..UNITS {
                match volume.read_ct(unit) {
                    Ok(read) if unit != rewritten => {
                        let read = read.map(|(_, bytes)| bytes);
                        assert!(read == expected(unit), "{context}: unit {unit}: {read:?}");
                        assert!(!left.contains(&unit), "{context}: unit {unit} is back");
                    }
                    Ok(read) => assert_eq!(read.unwrap().1, content, "{context}"),
                    Err(_) => assert!(failed.contains(&unit), "{context}: unit {unit}"),
                }
            }
        }
    }
}

/// The one damage an attach refuses in both: to an acknowledged record,
/// although a checkpoint has consumed it.
#[test]
fn a_plain_directory_refuses_a_damaged_acknowledged_record_too() {
    let disk: Arc<dyn Backing> = Arc::new(MemBacking::new());
    init::create_volume_with_discard(&*disk, superblock()).unwrap();
    let mut volume = recover(disk.clone()).unwrap();
    work(&mut volume);
    drop(volume);
    let segment = disk.open("journal/seg-0000000000000000", false).unwrap();
    let mut byte = [0];
    segment.read_at(5000, &mut byte).unwrap();
    segment.write_at(5000, &[byte[0] ^ 1]).unwrap();
    assert!(recover(disk).is_err());
}

for_each_layout! {
    fn a_damaged_page_costs_no_more_than_in_a_plain_directory;
}
