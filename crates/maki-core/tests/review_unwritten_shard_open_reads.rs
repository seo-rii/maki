//! An interrupted first write into a shard leaves its data file at full
//! size without a catalog entry and with fewer than two valid allocation
//! copies: a kill before the first map store leaves none, a power loss
//! between the two stores leaves one. Open adopts such a shard and scans
//! every slot header below the end of the file for a written byte; finding
//! none proves the shard was never written into. The audit that repairs a
//! map behind its slots (run when a shard has fewer than two valid copies)
//! reads the same headers again and cannot find anything in them, so open
//! must not run it for a shard the scan has just proven empty: one header
//! read per slot, not two, at every attach of such a volume.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use uuid::Uuid;

use maki_backing::{Backing, BackingFile, VolumeLock};
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::ab::AbStore;
use maki_format::allocation::AllocationMap;
use maki_format::canary::{KeyCanary, CANARY_UNIT_INDEX};
use maki_format::geometry::Geometry;
use maki_format::superblock::Superblock;
use maki_format::{init, layout};
use maki_test_support::CrashableBacking;

const UNITS_PER_SHARD: u64 = 16;

fn superblock() -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: Uuid::from_u128(0x5107_0e4d),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: Geometry::compute(
            512,
            1024,
            512,
            1032,
            UNITS_PER_SHARD * 1024,
            UNITS_PER_SHARD * 1024,
        )
        .unwrap(),
        format_version: 1,
        created_unix: 0,
    }
}

/// A volume whose only shard exists as a full-size data file of zeros that
/// the catalog does not list, beside `copies` valid empty allocation copies.
fn volume_with_unwritten_orphan(copies: usize) -> Arc<CrashableBacking> {
    let block = superblock();
    let geometry = block.geometry.clone();
    assert_eq!(geometry.units_per_shard(), UNITS_PER_SHARD);
    assert_eq!(geometry.num_shards(), 1);
    let volume_uuid = block.volume_uuid;
    let backing = Arc::new(CrashableBacking::new());
    init::create_volume(backing.as_ref(), block).unwrap();

    // An engine binds its key canary before it can create a shard.
    let canary_ab = AbStore::new(layout::KEY_CANARY_A, layout::KEY_CANARY_B);
    let mut canary = KeyCanary {
        generation: 0,
        volume_uuid,
        unit_index: CANARY_UNIT_INDEX,
        ciphertext: vec![0x5a; 64],
    };
    canary_ab.store(backing.as_ref(), &mut canary).unwrap();
    canary_ab.store(backing.as_ref(), &mut canary).unwrap();

    let image = AllocationMap::new(UNITS_PER_SHARD).encode();
    for path in [layout::shard_alloc_a(0), layout::shard_alloc_b(0)]
        .into_iter()
        .take(copies)
    {
        let file = backing.open(&path, true).unwrap();
        file.write_at(0, &image).unwrap();
        file.sync_data().unwrap();
    }
    let data = backing.open(&layout::shard_data(0), true).unwrap();
    data.set_len(UNITS_PER_SHARD * geometry.slot_size).unwrap();
    data.sync_data().unwrap();
    backing.sync_dir(layout::DATA_DIR).unwrap();
    backing.sync_dir("").unwrap();
    backing
}

/// A view of a backing that counts the reads of the shard's data file.
struct CountingView {
    inner: Arc<CrashableBacking>,
    reads: Arc<AtomicU64>,
}

struct CountingFile {
    inner: Arc<dyn BackingFile>,
    reads: Option<Arc<AtomicU64>>,
}

impl BackingFile for CountingFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if let Some(reads) = &self.reads {
            reads.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.read_at(offset, buf)
    }
    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.inner.write_at(offset, data)
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }
    fn allocate_range(&self, offset: u64, len: u64) -> io::Result<()> {
        self.inner.allocate_range(offset, len)
    }
    fn punch_hole(&self, offset: u64, len: u64) -> io::Result<()> {
        self.inner.punch_hole(offset, len)
    }
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }
    fn sync_data(&self) -> io::Result<()> {
        self.inner.sync_data()
    }
}

impl Backing for CountingView {
    fn release_writer(&self) -> io::Result<()> {
        self.inner.release_writer()
    }
    fn check_freshness(&self) -> io::Result<()> {
        self.inner.check_freshness()
    }
    fn open(&self, path: &str, create: bool) -> io::Result<Arc<dyn BackingFile>> {
        let counted = path == layout::shard_data(0);
        Ok(Arc::new(CountingFile {
            inner: self.inner.open(path, create)?,
            reads: counted.then(|| self.reads.clone()),
        }))
    }
    fn exists(&self, path: &str) -> io::Result<bool> {
        self.inner.exists(path)
    }
    fn remove(&self, path: &str) -> io::Result<()> {
        self.inner.remove(path)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }
    fn create_dir_all(&self, path: &str) -> io::Result<()> {
        self.inner.create_dir_all(path)
    }
    fn list(&self, dir: &str) -> io::Result<Vec<String>> {
        self.inner.list(dir)
    }
    fn sync_dir(&self, dir: &str) -> io::Result<()> {
        self.inner.sync_dir(dir)
    }
    fn free_bytes(&self) -> io::Result<Option<u64>> {
        self.inner.free_bytes()
    }
    fn try_lock(&self, path: &str) -> io::Result<Box<dyn VolumeLock>> {
        self.inner.try_lock(path)
    }
}

/// Opens the volume and returns it with the reads open made of the shard's
/// data file.
fn open_counting(backing: &Arc<CrashableBacking>) -> (Volume, u64) {
    let reads = Arc::new(AtomicU64::new(0));
    let view = Arc::new(CountingView {
        inner: backing.process(),
        reads: reads.clone(),
    });
    let volume = Volume::recover(view as Arc<dyn Backing>, VolumeOptions::default()).unwrap();
    (volume, reads.load(Ordering::SeqCst))
}

fn assert_one_read_per_slot(copies: usize) {
    let backing = volume_with_unwritten_orphan(copies);
    let (volume, reads) = open_counting(&backing);
    assert_eq!(
        reads, UNITS_PER_SHARD,
        "{copies} valid allocation copies: open reads each slot header of a shard it has \
         just proven never written once, not again in the allocation audit"
    );
    for unit in 0..UNITS_PER_SHARD {
        assert!(
            matches!(volume.read_ct(unit), Ok(None)),
            "{copies} valid allocation copies: unit {unit} of a never-written shard reads as a \
             hole"
        );
    }
}

#[test]
fn an_unwritten_shard_without_allocation_copies_is_scanned_once() {
    assert_one_read_per_slot(0);
}

#[test]
fn an_unwritten_shard_with_one_allocation_copy_is_scanned_once() {
    assert_one_read_per_slot(1);
}
