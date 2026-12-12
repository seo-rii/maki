//! A trim's cost follows what the volume stores, not the range it names.
//!
//! A unit in a shard that has no data file and no overlay record is a known
//! hole: a trim of a mostly empty volume (`mkfs`, `blkdiscard`, `fstrim`)
//! used to classify every such unit one by one, each with a freshness check,
//! a unit lock and a pass through the exclusive volume lock. And a trim
//! whose journal admission had to wait or reclaim read every unit's slot
//! header again on each further pass, although the unit locks it holds keep
//! each unit's class from changing in between. Nor does a trim of holes in
//! a shard that has a data file check freshness once per unit: it checks
//! before it classifies the chunk and, when nothing is left to journal,
//! again before it is answered.
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use maki_backing::{Backing, BackingFile, MemBacking, VolumeLock};
use maki_core::engine::{CheckpointPolicy, Engine, EngineLimits, EngineOptions};
use maki_format::{geometry::Geometry, init, layout, superblock::Superblock};
use maki_test_support::FakeCryptoProvider;

const UNIT: u64 = 1024;
const UNITS_PER_SHARD: u64 = 8;
const SHARDS: u64 = 128;
const SIZE: u64 = UNIT * UNITS_PER_SHARD * SHARDS;

/// Counts freshness checks and slot-header reads of shard 0, and declares
/// a freshness authority, as a rollback-protected backing does.
#[derive(Default)]
struct Counting {
    inner: MemBacking,
    counts: Arc<Counts>,
}

#[derive(Default)]
struct Counts {
    freshness: AtomicU64,
    lengths: AtomicU64,
    /// Reads at the start of each of shard 0's slots, by unit.
    header_reads: [AtomicU64; UNITS_PER_SHARD as usize],
    /// One more than the unit of shard 0 whose slot-header read revokes
    /// the session; 0 for none.
    revoke_at_header: AtomicU64,
    fail_second_once: AtomicBool,
    revoked: AtomicBool,
}

struct CountingFile {
    inner: Arc<dyn BackingFile>,
    counts: Arc<Counts>,
    shard_zero: bool,
}

fn slot_size() -> u64 {
    geometry().slot_size
}

impl BackingFile for CountingFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if self.shard_zero && offset.is_multiple_of(slot_size()) {
            if let Some(reads) = self
                .counts
                .header_reads
                .get((offset / slot_size()) as usize)
            {
                reads.fetch_add(1, Ordering::SeqCst);
                if offset == slot_size()
                    && self.counts.fail_second_once.swap(false, Ordering::SeqCst)
                {
                    return Err(io::Error::other("transient read failure"));
                }
            }
            if self.counts.revoke_at_header.load(Ordering::SeqCst) == offset / slot_size() + 1 {
                self.counts.revoked.store(true, Ordering::SeqCst);
            }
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
        if self.shard_zero {
            self.counts.lengths.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.len()
    }
    fn sync_data(&self) -> io::Result<()> {
        self.inner.sync_data()
    }
}

impl Backing for Counting {
    fn check_freshness(&self) -> io::Result<()> {
        self.counts.freshness.fetch_add(1, Ordering::SeqCst);
        if self.counts.revoked.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "test writer revoked",
            ));
        }
        Ok(())
    }
    fn open(&self, path: &str, create: bool) -> io::Result<Arc<dyn BackingFile>> {
        Ok(Arc::new(CountingFile {
            inner: self.inner.open(path, create)?,
            counts: self.counts.clone(),
            shard_zero: path == layout::shard_data(0),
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
    fn list(&self, path: &str) -> io::Result<Vec<String>> {
        self.inner.list(path)
    }
    fn sync_dir(&self, path: &str) -> io::Result<()> {
        self.inner.sync_dir(path)
    }
    fn try_lock(&self, path: &str) -> io::Result<Box<dyn VolumeLock>> {
        self.inner.try_lock(path)
    }
}

fn geometry() -> Geometry {
    Geometry::compute(512, 1024, 512, 1032, SIZE, UNIT * UNITS_PER_SHARD).unwrap()
}

async fn fixture(limits: EngineLimits) -> (Arc<Counting>, Engine) {
    let backing = Arc::new(Counting::default());
    init::create_volume_with_discard(
        backing.as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: uuid::Uuid::from_u128(0x7e1),
            provider_type: "fake".into(),
            crypto_compatibility_id: "test-profile-v1".into(),
            key_identity: "k".into(),
            geometry: geometry(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    let engine = Engine::attach(
        backing.clone(),
        Arc::new(FakeCryptoProvider::new(1024)),
        EngineOptions {
            checkpoint: CheckpointPolicy {
                journal_high_watermark_bytes: u64::MAX,
                emergency_reserve_bytes: 0,
                low_space_checkpoint_bytes: 0,
                interval: Duration::from_secs(3600),
                ..Default::default()
            },
            limits,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    engine.stop_checkpoint_worker().await;
    (backing, engine)
}

/// One materialized shard among 128: a whole-device trim checks freshness
/// a number of times bounded by that shard, not by the 1024 units it names,
/// discards the one written unit, and still honours FUA when the range ends
/// in shards it skipped.
#[tokio::test]
async fn a_trim_skips_unmaterialized_shards_in_one_step() {
    let (backing, engine) = fixture(EngineLimits {
        max_request_bytes: 4096,
        ..Default::default()
    })
    .await;
    let written = 3 * UNITS_PER_SHARD + 2;
    engine
        .write(written * UNIT, &[0x31; UNIT as usize], true)
        .await
        .unwrap();
    engine.checkpoint().await.unwrap();

    let before = engine.stats().await.appended_sequence;
    backing.counts.freshness.store(0, Ordering::SeqCst);
    engine.trim(0, SIZE as usize, false).await.unwrap();
    let checks = backing.counts.freshness.load(Ordering::SeqCst);
    // The materialized shard alone costs a few checks per chunk; every
    // other shard is skipped under one shared check.
    assert!(
        checks <= 2 * UNITS_PER_SHARD + 4,
        "{checks} freshness checks for a trim of one materialized shard"
    );
    assert_eq!(engine.stats().await.appended_sequence, before + 1);
    assert_eq!(
        engine.read(written * UNIT, UNIT as usize).await.unwrap(),
        vec![0; UNIT as usize]
    );

    // A trim of holes alone is answered by the same single check.
    backing.counts.freshness.store(0, Ordering::SeqCst);
    engine
        .trim(16 * UNITS_PER_SHARD * UNIT, (SIZE / 2) as usize, false)
        .await
        .unwrap();
    assert!(backing.counts.freshness.load(Ordering::SeqCst) <= 2);

    // The last chunk is skipped, yet FUA still syncs the earlier writes.
    engine
        .write(written * UNIT, &[0x32; UNIT as usize], false)
        .await
        .unwrap();
    let before = engine.stats().await;
    assert!(before.durable_sequence < before.appended_sequence);
    engine.trim(0, SIZE as usize, true).await.unwrap();
    let after = engine.stats().await;
    assert_eq!(after.appended_sequence, before.appended_sequence + 1);
    assert_eq!(after.durable_sequence, after.appended_sequence);
    assert_eq!(after.fua_latency.count, before.fua_latency.count + 1);
    assert_eq!(after.flush_latency.count, before.flush_latency.count);
    for offset in (0..SIZE).step_by(4096) {
        assert_eq!(engine.read(offset, 4096).await.unwrap(), vec![0; 4096]);
    }
}

/// A trim whose admission reclaims first classifies its units once: the
/// held unit locks keep a written unit written and a hole a hole across the
/// checkpoint between its passes, so the second pass reads no slot header.
#[tokio::test]
async fn a_trim_that_reclaims_reads_each_slot_header_once() {
    let (backing, engine) = fixture(EngineLimits {
        max_overlay_entries: 4,
        max_request_bytes: 4096,
        ..Default::default()
    })
    .await;
    // Units 0..4 checkpointed into their slots; two journaled units of
    // another shard fill the overlay to its limit.
    engine.write(0, &[0x31; 4096], true).await.unwrap();
    engine.checkpoint().await.unwrap();
    engine
        .write(UNITS_PER_SHARD * UNIT, &[0x41; 2048], true)
        .await
        .unwrap();
    for reads in &backing.counts.header_reads {
        reads.store(0, Ordering::SeqCst);
    }
    let checkpoints = engine.stats().await.checkpoints_total;

    engine.trim(0, 4096, false).await.unwrap();

    assert!(
        engine.stats().await.checkpoints_total > checkpoints,
        "the trim must have reclaimed to be admitted"
    );
    let reads: Vec<u64> = backing
        .counts
        .header_reads
        .iter()
        .map(|reads| reads.load(Ordering::SeqCst))
        .collect();
    assert_eq!(reads, [1, 1, 1, 1, 0, 0, 0, 0]);
    assert_eq!(engine.read(0, 4096).await.unwrap(), vec![0; 4096]);
    assert_eq!(
        engine.read(UNITS_PER_SHARD * UNIT, 2048).await.unwrap(),
        vec![0x41; 2048]
    );
}

/// A shard with a data file whose other units are holes: the 7 units of one
/// trim chunk are probed under a constant number of freshness checks, not
/// one each (a witness round trip on a remote rollback backing).
#[tokio::test]
async fn a_trim_of_holes_in_a_stored_shard_checks_freshness_per_chunk() {
    let (backing, engine) = fixture(EngineLimits {
        max_request_bytes: UNITS_PER_SHARD * UNIT,
        ..Default::default()
    })
    .await;
    let written = UNITS_PER_SHARD - 1;
    engine
        .write(written * UNIT, &[0x31; UNIT as usize], true)
        .await
        .unwrap();
    engine.checkpoint().await.unwrap();

    for attempt in 0..2 {
        backing.counts.lengths.store(0, Ordering::SeqCst);
        let before = engine.stats().await.appended_sequence;
        backing.counts.freshness.store(0, Ordering::SeqCst);
        engine
            .trim(0, (written * UNIT) as usize, false)
            .await
            .unwrap();
        let checks = backing.counts.freshness.load(Ordering::SeqCst);
        assert!(
            checks <= 3,
            "{checks} freshness checks for one chunk of {written} holes"
        );
        // The first pass probes seven holes. The next uses their discard bits.
        assert_eq!(backing.counts.lengths.load(Ordering::SeqCst), 1 - attempt);
        assert_eq!(engine.stats().await.appended_sequence, before);
    }
    assert_eq!(
        engine.read(written * UNIT, UNIT as usize).await.unwrap(),
        vec![0x31; UNIT as usize]
    );
}

/// A session revoked while the trim reads its units' slot headers is not
/// answered as trimmed, although every unit turns out to be a hole and
/// nothing is journaled: the freshness check that follows the probes
/// refuses it.
#[tokio::test]
async fn a_session_revoked_during_the_probes_refuses_a_trim_of_holes() {
    let (backing, engine) = fixture(EngineLimits {
        max_request_bytes: UNITS_PER_SHARD * UNIT,
        ..Default::default()
    })
    .await;
    let written = UNITS_PER_SHARD - 1;
    engine
        .write(written * UNIT, &[0x31; UNIT as usize], true)
        .await
        .unwrap();
    engine.checkpoint().await.unwrap();

    // Revoked at the read of the last hole's header.
    backing
        .counts
        .revoke_at_header
        .store(written, Ordering::SeqCst);
    let error = engine
        .trim(0, (written * UNIT) as usize, false)
        .await
        .expect_err("a revoked session must not acknowledge a trim");
    assert!(error.to_string().contains("test writer revoked"), "{error}");
    assert!(backing.counts.revoked.load(Ordering::SeqCst));
}

#[tokio::test]
async fn public_discard_rechecks_freshness_after_probing_a_hole() {
    use maki_core::volume::{Volume, VolumeOptions};
    for fua in [false, true] {
        let (backing, engine) = fixture(EngineLimits::default()).await;
        engine
            .write(UNIT, &[0x31; UNIT as usize], true)
            .await
            .unwrap();
        engine.checkpoint().await.unwrap();
        drop(engine);
        let mut volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
        backing.counts.revoke_at_header.store(1, Ordering::SeqCst);
        let error = volume
            .discard_ct(0, fua)
            .expect_err("revoked while reading slot 0");
        assert!(error.to_string().contains("test writer revoked"), "{error}");
    }
}

#[tokio::test]
async fn only_an_unreadable_slot_is_reprobed_at_trim_append() {
    for transient in [false, true] {
        let (backing, engine) = fixture(EngineLimits {
            max_request_bytes: 4096,
            ..Default::default()
        })
        .await;
        engine.write(0, &[0x31; 4096], true).await.unwrap();
        engine.checkpoint().await.unwrap();
        for reads in &backing.counts.header_reads {
            reads.store(0, Ordering::SeqCst);
        }
        backing
            .counts
            .fail_second_once
            .store(transient, Ordering::SeqCst);
        engine.trim(0, 4096, true).await.unwrap();
        let reads: Vec<u64> = backing
            .counts
            .header_reads
            .iter()
            .map(|r| r.load(Ordering::SeqCst))
            .collect();
        assert_eq!(engine.read(0, 4096).await.unwrap(), vec![0; 4096]);
        let stats = engine.stats().await;
        assert_eq!(stats.durable_sequence, stats.appended_sequence);
        assert_eq!(
            reads,
            if transient {
                [1, 2, 1, 1, 0, 0, 0, 0]
            } else {
                [1, 1, 1, 1, 0, 0, 0, 0]
            }
        );
    }
}
