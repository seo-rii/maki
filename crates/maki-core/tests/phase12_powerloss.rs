//! Phase 12 — power-loss qualification, simulation tier (SPEC §54).
//!
//! The SPEC's test hierarchy is WSL (development) → QEMU/KVM (hard VM power
//! cut) → bare metal (final qualification). This file is the development
//! tier: the *exact* SPEC §54 scenarios executed against the full engine
//! over `CrashableBacking`: unsynced writes may survive independently or
//! tear, namespace operations retain their dependencies, and unpublished
//! ancestors can hide their descendants. Its documented indivisible-rename
//! assumption is not a universal filesystem power-loss guarantee. The
//! QEMU/bare-metal runbook is in docs/testing.md.
//!
//! The requests each scenario sends are exactly the SPEC's; what the seed
//! varies is the journal underneath them. Two seeds in three run with a
//! segment of a few records, so the scenario's writes and its FLUSH are
//! split by segment rolls, and most seeds run a checkpoint (which the
//! background worker could start at any time) before one of the
//! scenario's requests, so the cut also finds records already applied to
//! their slots and the journal reclaimed. The gates hold their sweep to a
//! floor of both.

use std::sync::Arc;

use rand::rngs::StdRng;
use rand::SeedableRng;
use uuid::Uuid;

use maki_backing::Backing;
use maki_core::engine::{CheckpointPolicy, Engine, EngineOptions};
use maki_core::volume::VolumeOptions;
use maki_format::geometry::Geometry;
use maki_format::journal::{RECORD_HEADER_SIZE, SEGMENT_HEADER_SIZE};
use maki_format::superblock::Superblock;
use maki_format::{init, layout};
use maki_test_support::fake_provider::FakeCryptoProvider;
use maki_test_support::CrashableBacking;

const UNIT: u32 = 512;
const DEVICE_UNITS: u64 = 64;

fn superblock() -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: Uuid::from_u128(0x12),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: Geometry::compute(
            UNIT,
            UNIT,
            512,
            UNIT + 8,
            DEVICE_UNITS * UNIT as u64,
            16 * UNIT as u64,
        )
        .unwrap(),
        format_version: 1,
        created_unix: 0,
    }
}

/// A journal segment that holds `records` records of the fake provider's
/// ciphertext (`UNIT + 8` bytes).
fn segment_bytes(records: u64) -> u64 {
    let record = RECORD_HEADER_SIZE as u64 + UNIT as u64 + 8;
    SEGMENT_HEADER_SIZE as u64 + records * record
}

/// The journal segment a seed runs with: the default one, which these
/// scenarios never fill, or one that rolls every one or two writes.
fn segment_for(seed: u64) -> u64 {
    match seed % 3 {
        0 => VolumeOptions::default().journal_segment_size,
        1 => segment_bytes(1),
        _ => segment_bytes(2),
    }
}

/// Before which of a scenario's `requests` requests (counted from 0) the
/// seed runs a checkpoint, if any. The seeds of each journal segment take
/// every choice in turn.
fn checkpoint_for(seed: u64, requests: usize) -> Option<usize> {
    let step = ((seed / 3) % (requests as u64 + 1)) as usize;
    (step < requests).then_some(step)
}

async fn attach(backing: &Arc<CrashableBacking>, segment: u64) -> Engine {
    if !backing.exists("superblock.a").unwrap() {
        init::create_volume(backing.as_ref(), superblock()).unwrap();
    }
    Engine::attach(
        backing.process(),
        Arc::new(FakeCryptoProvider::new(UNIT)),
        EngineOptions {
            checkpoint: CheckpointPolicy {
                emergency_reserve_bytes: 0,
                ..Default::default()
            },
            volume: VolumeOptions {
                journal_segment_size: segment,
            },
            ..Default::default()
        },
    )
    .await
    .unwrap()
}

/// The highest journal segment index on the backing. One engine numbers the
/// segments it opens consecutively and a checkpoint never deletes the
/// active one, so the difference between two readings counts the segments
/// opened in between.
fn newest_segment(backing: &CrashableBacking) -> Option<u64> {
    backing
        .list(layout::JOURNAL_DIR)
        .unwrap_or_default()
        .iter()
        .filter_map(|name| layout::parse_journal_segment(name))
        .max()
}

/// What a gate's scenarios did to the journal before their cut. A sweep
/// that stops doing either still passes, and proves much less.
#[derive(Clone, Copy, Debug, Default)]
struct Coverage {
    /// Journal segments opened after the scenario's first.
    rolls: u64,
    /// Checkpoints run before one of the scenario's requests that advanced
    /// the checkpoint sequence.
    live_checkpoints: u64,
}

impl Coverage {
    fn add(&mut self, other: Coverage) {
        self.rolls += other.rolls;
        self.live_checkpoints += other.live_checkpoints;
    }

    fn assert_at_least(&self, rolls: u64, live_checkpoints: u64) {
        assert!(
            self.rolls >= rolls && self.live_checkpoints >= live_checkpoints,
            "the sweep no longer moves the journal under its scenarios: {self:?}; \
             expected at least {rolls} rolls and {live_checkpoints} live checkpoints"
        );
    }
}

/// One engine running a scenario: it checkpoints before the request
/// `checkpoint_at` selects and counts what it did to the journal.
struct Scenario {
    engine: Engine,
    backing: Arc<CrashableBacking>,
    checkpoint_at: Option<usize>,
    step: usize,
    first_segment: Option<u64>,
    coverage: Coverage,
}

impl Scenario {
    async fn start(backing: &Arc<CrashableBacking>, seed: u64, requests: usize) -> Self {
        Self {
            engine: attach(backing, segment_for(seed)).await,
            backing: backing.clone(),
            checkpoint_at: checkpoint_for(seed, requests),
            step: 0,
            first_segment: None,
            coverage: Coverage::default(),
        }
    }

    /// Run the checkpoint if this request is the one it goes before.
    async fn before_request(&mut self) {
        if self.checkpoint_at == Some(self.step) {
            let before = self.engine.stats().await.checkpoint_sequence;
            let after = self.engine.checkpoint().await.expect("live checkpoint");
            if after > before {
                self.coverage.live_checkpoints += 1;
            }
        }
        self.step += 1;
    }

    async fn write(&mut self, unit: u64, image: &[u8], fua: bool) {
        self.before_request().await;
        self.engine.write(off(unit), image, fua).await.unwrap();
        if self.first_segment.is_none() {
            self.first_segment = newest_segment(&self.backing);
        }
    }

    async fn flush(&mut self) {
        self.before_request().await;
        self.engine.flush().await.unwrap();
    }

    /// The power cut: the engine is gone and nothing of its process runs on.
    fn cut(self) -> Coverage {
        let mut coverage = self.coverage;
        if let (Some(first), Some(last)) = (self.first_segment, newest_segment(&self.backing)) {
            coverage.rolls += last - first;
        }
        drop(self.engine);
        coverage
    }
}

fn off(unit: u64) -> u64 {
    unit * UNIT as u64
}

fn old_img(unit: u64) -> Vec<u8> {
    vec![0x10 + unit as u8; UNIT as usize]
}

fn new_img(unit: u64) -> Vec<u8> {
    vec![0xA0 + unit as u8; UNIT as usize]
}

/// SPEC §54 critical test:
/// ```text
/// WRITE A · WRITE B · FLUSH success · WRITE C · power cut
/// ⇒ A = new, B = new, C = old or new
/// ```
async fn critical_sequence(seed: u64) -> Coverage {
    let mut rng = StdRng::seed_from_u64(seed.wrapping_mul(97).wrapping_add(11));
    let backing = Arc::new(CrashableBacking::new().with_tearing(512));
    let mut scenario = Scenario::start(&backing, seed, 8).await;

    // Establish "old" content durably for A, B, C.
    for unit in [0u64, 1, 2] {
        scenario.write(unit, &old_img(unit), false).await;
    }
    scenario.flush().await;

    // The critical sequence.
    scenario.write(0, &new_img(0), false).await; // WRITE A
    scenario.write(1, &new_img(1), false).await; // WRITE B
    scenario.flush().await; // FLUSH success
    scenario.write(2, &new_img(2), false).await; // WRITE C
    let coverage = scenario.cut(); // power cut
    backing.crash(&mut rng);

    let engine = attach(&backing, segment_for(seed)).await;
    let a = engine.read(off(0), UNIT as usize).await.unwrap();
    let b = engine.read(off(1), UNIT as usize).await.unwrap();
    let c = engine.read(off(2), UNIT as usize).await.unwrap();
    assert_eq!(
        a,
        new_img(0),
        "seed {seed}: A must be new (FLUSH violation)"
    );
    assert_eq!(
        b,
        new_img(1),
        "seed {seed}: B must be new (FLUSH violation)"
    );
    assert!(
        c == old_img(2) || c == new_img(2),
        "seed {seed}: C must be old or new, never torn or foreign"
    );
    coverage
}

/// SPEC §54 FUA test:
/// ```text
/// WRITE A + FUA success · power cut ⇒ A = new
/// ```
async fn fua_sequence(seed: u64) -> Coverage {
    let mut rng = StdRng::seed_from_u64(seed.wrapping_mul(193).wrapping_add(7));
    let backing = Arc::new(CrashableBacking::new().with_tearing(512));
    let mut scenario = Scenario::start(&backing, seed, 3).await;
    scenario.write(5, &old_img(5), false).await;
    scenario.flush().await;

    scenario.write(5, &new_img(5), true).await; // WRITE A + FUA
    let coverage = scenario.cut(); // power cut
    backing.crash(&mut rng);

    let engine = attach(&backing, segment_for(seed)).await;
    let a = engine.read(off(5), UNIT as usize).await.unwrap();
    assert_eq!(a, new_img(5), "seed {seed}: FUA violation");
    coverage
}

/// The least rolls and live checkpoints each sweep must reach, about half
/// of what the committed seeds reach (measured: 231 rolls and 55 live
/// checkpoints for the critical sequence's smoke test, 33 and 24 for the
/// FUA one's, 1,334 and 400 for the full gate).
const CRITICAL_SMOKE_FLOOR: (u64, u64) = (100, 25);
const FUA_SMOKE_FLOOR: (u64, u64) = (15, 10);
const FULL_FLOOR: (u64, u64) = (600, 180);

#[tokio::test]
async fn spec54_critical_sequence_smoke() {
    let mut coverage = Coverage::default();
    for seed in 0..100u64 {
        coverage.add(critical_sequence(seed).await);
    }
    eprintln!("critical smoke: {coverage:?}");
    coverage.assert_at_least(CRITICAL_SMOKE_FLOOR.0, CRITICAL_SMOKE_FLOOR.1);
}

#[tokio::test]
async fn spec54_fua_sequence_smoke() {
    let mut coverage = Coverage::default();
    for seed in 0..100u64 {
        coverage.add(fua_sequence(seed).await);
    }
    eprintln!("fua smoke: {coverage:?}");
    coverage.assert_at_least(FUA_SMOKE_FLOOR.0, FUA_SMOKE_FLOOR.1);
}

/// Both outcomes for C must actually occur across seeds (the crash model
/// is genuinely nondeterministic, not accidentally always-durable).
#[tokio::test]
async fn spec54_c_exhibits_both_outcomes() {
    let mut saw_old = false;
    let mut saw_new = false;
    for seed in 0..300u64 {
        let mut rng = StdRng::seed_from_u64(seed);
        let backing = Arc::new(CrashableBacking::new().with_tearing(512));
        let engine = attach(&backing, VolumeOptions::default().journal_segment_size).await;
        engine.write(off(2), &old_img(2), false).await.unwrap();
        engine.flush().await.unwrap();
        engine.write(off(2), &new_img(2), false).await.unwrap();
        drop(engine);
        backing.crash(&mut rng);
        let engine = attach(&backing, VolumeOptions::default().journal_segment_size).await;
        let c = engine.read(off(2), UNIT as usize).await.unwrap();
        if c == old_img(2) {
            saw_old = true;
        } else if c == new_img(2) {
            saw_new = true;
        } else {
            panic!("seed {seed}: impossible content for C");
        }
        if saw_old && saw_new {
            return;
        }
    }
    panic!("crash model never produced both outcomes (old={saw_old}, new={saw_new})");
}

/// Release-gate tier of the same scenarios (SPEC §56: QEMU hard power loss
/// 300+; this is the simulation-tier equivalent at 500 each).
#[tokio::test]
#[ignore = "phase gate: 500+ power-loss cycles per scenario"]
async fn phase12_gate_full() {
    let mut coverage = Coverage::default();
    for seed in maki_test_support::seeds::gate(500) {
        coverage.add(critical_sequence(seed).await);
        coverage.add(fua_sequence(seed).await);
    }
    eprintln!("phase12 full: {coverage:?}");
    coverage.assert_at_least(FULL_FLOOR.0, FULL_FLOOR.1);
}
