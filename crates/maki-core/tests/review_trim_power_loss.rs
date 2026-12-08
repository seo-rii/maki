//! TEST-006: the randomized power-loss sweeps never issued TRIM, so the
//! ordering of the discard map, hole punching, tombstone records and
//! checkpoints against crashes was only tested after a full FLUSH. This
//! sweep mixes writes and unit-aligned trims (with and without FUA) on a v3
//! discard volume, flushes and checkpoints at random, loses power (with
//! torn writes) or restarts, and holds every unit to the reference model: a
//! trimmed unit reads as zeros exactly like a write of zeros, durable once a
//! FUA or FLUSH covers it. With sync faults, failed operations may or may
//! not have landed until a newer acknowledged one is durable.

use std::sync::Arc;

use parking_lot::Mutex;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use uuid::Uuid;

use maki_backing::Backing;
use maki_core::engine::{AttachError, CheckpointPolicy, Engine, EngineOptions};
use maki_core::volume::VolumeOptions;
use maki_format::geometry::Geometry;
use maki_format::init;
use maki_format::superblock::Superblock;
use maki_test_support::fake_provider::FakeCryptoProvider;
use maki_test_support::{CrashableBacking, ReferenceBlockModel};

#[path = "support/journal_sweep.rs"]
mod journal_sweep;

use journal_sweep::{
    newest_segment, rolls_expected, segment_for, sync_fault_hook, JournalCoverage,
};

const UNIT: u32 = 512;
const DEVICE_UNITS: u64 = 48;
/// Tiny shards, eight units each: checkpoints and reclamation touch several
/// of them, not only when asked.
const SHARD_BYTES: u64 = 8 * UNIT as u64;

fn superblock() -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: Uuid::from_u128(0x7417),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: Geometry::compute(
            UNIT,
            UNIT,
            512,
            UNIT + 8,
            DEVICE_UNITS * UNIT as u64,
            SHARD_BYTES,
        )
        .unwrap(),
        format_version: 1,
        created_unix: 0,
    }
}

async fn try_attach(backing: &Arc<CrashableBacking>, segment: u64) -> Result<Engine, AttachError> {
    if !backing.exists("superblock.a").unwrap() {
        init::create_volume_with_discard(backing.as_ref(), superblock()).unwrap();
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
            ..EngineOptions::default()
        },
    )
    .await
}

fn off(unit: u64) -> u64 {
    unit * UNIT as u64
}

/// Unit-sized content unique to (unit, stamp), with no zero byte: a written
/// unit never reads like a trimmed one.
fn image(unit: u64, stamp: u32) -> Vec<u8> {
    let mut v = journal_sweep::image(UNIT, unit, stamp);
    for b in &mut v {
        *b |= 1;
    }
    v
}

#[test]
fn each_unit_and_generation_has_a_distinct_image_even_after_setting_the_low_bit() {
    for (left, right) in [((18, 1), (29, 7)), ((31, 19), (31, 67))] {
        for (a, b) in [
            (
                journal_sweep::image(UNIT, left.0, left.1),
                journal_sweep::image(UNIT, right.0, right.1),
            ),
            (image(left.0, left.1), image(right.0, right.1)),
        ] {
            // The backing can tear whole 128-byte chunks independently.
            let (left_sectors, _) = a.as_chunks::<128>();
            let (right_sectors, _) = b.as_chunks::<128>();
            assert!(left_sectors.iter().zip(right_sectors).all(|(a, b)| a != b));
        }
    }
}

fn zeros() -> Vec<u8> {
    vec![0; UNIT as usize]
}

/// What a sweep did, for the tests that hold the sweep itself to something.
struct Ran {
    journal: JournalCoverage,
    /// Every operation with its result, and every injected fault.
    trace: String,
}

/// Returns what the workloads did to the journal.
async fn sweep(seed: u64, cycles: usize, fault_permille: u32) -> JournalCoverage {
    sweep_traced(seed, cycles, fault_permille, true)
        .await
        .journal
}

/// With `worker` the background checkpoint worker reclaims trimmed slots
/// while the workload runs, as it does in the daemon. Its passes and the
/// workload's requests then reach the backing in an order that the two
/// tasks' scheduling decides, so an injected fault does not meet the same
/// operation in every run. Without it the workload is the only source of
/// backing operations.
async fn sweep_traced(seed: u64, cycles: usize, fault_permille: u32, worker: bool) -> Ran {
    let mut rng = StdRng::seed_from_u64(seed.wrapping_mul(0x51_7CC1_B727).wrapping_add(7));
    let backing = Arc::new(CrashableBacking::new().with_tearing(128));
    let mut model = ReferenceBlockModel::new(UNIT as usize, DEVICE_UNITS);
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let mut stamp = 0u32;
    let segment = segment_for(seed, UNIT);
    let mut engine = try_attach(&backing, segment).await.unwrap();
    if !worker {
        engine.stop_checkpoint_worker().await;
    }
    let history = |log: &Arc<Mutex<Vec<String>>>| log.lock().join("\n  ");

    let mut journal = JournalCoverage::default();
    for cycle in 0..cycles {
        if fault_permille > 0 {
            backing.set_fault_hook(Some(sync_fault_hook(
                seed ^ cycle as u64,
                fault_permille,
                log.clone(),
                None,
            )));
        }
        // The session's first segment, read after its first write.
        let mut first_segment = None;
        for _ in 0..rng.random_range(8..40) {
            let count = rng.random_range(1..=4u64);
            let first = rng.random_range(0..DEVICE_UNITS - count + 1);
            let fua = rng.random_bool(0.25);
            match rng.random_range(0..100) {
                0..=39 => {
                    stamp += 1;
                    let data: Vec<u8> = (first..first + count)
                        .flat_map(|u| image(u, stamp))
                        .collect();
                    let result = engine.write(off(first), &data, fua).await;
                    if first_segment.is_none() {
                        first_segment = newest_segment(&backing);
                    }
                    log.lock().push(format!(
                        "write {first}..{} stamp {stamp} fua={fua} -> {:?}",
                        first + count,
                        result.as_ref().map_err(|e| e.to_string())
                    ));
                    for u in first..first + count {
                        match &result {
                            Ok(()) if fua => model.write_fua(u, &image(u, stamp)),
                            Ok(()) => model.write(u, &image(u, stamp)),
                            Err(_) => model.write_failed(u, &image(u, stamp)),
                        }
                    }
                    if let Err(e) = result {
                        assert!(
                            fault_permille > 0,
                            "seed {seed}: write failed without faults: {e}"
                        );
                    }
                }
                40..=69 => {
                    let result = engine
                        .trim(off(first), (count * UNIT as u64) as usize, fua)
                        .await;
                    log.lock().push(format!(
                        "trim {first}..{} fua={fua} -> {:?}",
                        first + count,
                        result.as_ref().map_err(|e| e.to_string())
                    ));
                    for u in first..first + count {
                        match &result {
                            Ok(()) if fua => model.write_fua(u, &zeros()),
                            Ok(()) => model.write(u, &zeros()),
                            Err(_) => model.write_failed(u, &zeros()),
                        }
                    }
                    if let Err(e) = result {
                        assert!(
                            fault_permille > 0,
                            "seed {seed}: trim failed without faults: {e}"
                        );
                    }
                }
                70..=79 => {
                    let result = engine.flush().await;
                    log.lock().push(format!(
                        "flush -> {:?}",
                        result.as_ref().map_err(|e| e.to_string())
                    ));
                    match result {
                        Ok(()) => {
                            model.flush();
                        }
                        Err(e) => assert!(fault_permille > 0, "seed {seed}: flush failed: {e}"),
                    }
                }
                80..=87 => {
                    let result = engine.checkpoint().await;
                    log.lock().push(format!(
                        "checkpoint -> {:?}",
                        result.as_ref().map_err(|e| e.to_string())
                    ));
                    if let Err(e) = result {
                        assert!(
                            fault_permille > 0,
                            "seed {seed}: checkpoint failed without faults: {e}"
                        );
                    }
                }
                _ => {
                    let unit = rng.random_range(0..DEVICE_UNITS);
                    let actual = engine.read(off(unit), UNIT as usize).await.unwrap();
                    // A failed operation newer than the acknowledged value
                    // may show (TEST-005); anything else is foreign data.
                    if let Err(violation) = model.observe_live(unit, &actual) {
                        panic!(
                            "seed {seed} cycle {cycle}: {violation}\n  {}",
                            history(&log)
                        );
                    }
                }
            }
        }

        backing.set_fault_hook(None);
        if let (Some(first), Some(last)) = (first_segment, newest_segment(&backing)) {
            journal.rolls += last - first;
        }
        engine.stop_checkpoint_worker().await;
        let stats = engine.stats().await;
        let tail = stats.appended_sequence - stats.durable_sequence;
        drop(engine);
        let power_loss = rng.random_bool(0.7);
        journal.ended(tail, power_loss);
        let what = if power_loss {
            backing.crash(&mut rng);
            log.lock().push("power loss".into());
            format!("seed {seed} cycle {cycle} (power loss)")
        } else {
            log.lock().push("restart".into());
            format!("seed {seed} cycle {cycle} (restart)")
        };
        engine = match try_attach(&backing, segment).await {
            Ok(engine) => engine,
            Err(e) => panic!(
                "{what}: recovery refused the volume: {e}\n  {}",
                history(&log)
            ),
        };
        if !worker {
            engine.stop_checkpoint_worker().await;
        }
        let stats = engine.stats().await;
        assert!(
            stats.checkpoint_sequence <= stats.durable_sequence,
            "{what}: checkpoint ran ahead of durability"
        );
        // A failed operation stays possible until a newer acknowledged
        // one is durable (TEST-005).
        model.crash();
        for unit in 0..DEVICE_UNITS {
            let actual = match engine.read(off(unit), UNIT as usize).await {
                Ok(actual) => actual,
                Err(e) => panic!("{what}: unit {unit}: read failed: {e}\n  {}", history(&log)),
            };
            if let Err(violation) = model.crash_adopt(unit, &actual) {
                panic!("{what}: {violation}\n  {}", history(&log));
            }
        }
    }
    Ran {
        journal,
        trace: history(&log),
    }
}

/// A seed that fails is only useful if it fails again. With the workload as
/// the only source of backing operations, the same seed must run the same
/// operations with the same results and meet the same injected faults, in
/// this process and in the next: nothing in the engine may order its backing
/// operations by anything but the workload.
#[tokio::test]
async fn a_sync_fault_sweep_without_the_worker_runs_the_same_way_twice_from_one_seed() {
    for seed in 0..12 {
        let first = sweep_traced(1000 + seed, 6, 120, false).await.trace;
        let second = sweep_traced(1000 + seed, 6, 120, false).await.trace;
        if let Some((line, (a, b))) = first
            .lines()
            .zip(second.lines())
            .enumerate()
            .find(|(_, (a, b))| a != b)
        {
            panic!("seed {seed}: two runs differ from line {line}:\n  {a}\n  {b}");
        }
        assert_eq!(first.len(), second.len(), "seed {seed}");
    }
}

#[tokio::test]
async fn writes_and_trims_survive_power_loss_and_restart_cycles() {
    let mut journal = JournalCoverage::default();
    for seed in 0..24 {
        let ran = sweep(seed, 6, 0).await;
        assert!(
            ran.rolls > 0 || !rolls_expected(seed),
            "seed {seed}: the workload never rolled the journal"
        );
        journal += ran;
    }
    // Measured: 472 rolls, 27 power losses and 16 restarts with a long
    // tail, the longest 21 records.
    journal.assert_at_least(350, 20, 10);
}

#[tokio::test]
async fn writes_and_trims_with_sync_failures_never_show_foreign_data() {
    let mut journal = JournalCoverage::default();
    for seed in 0..24 {
        // A failed sync can stop a workload before its first roll, so only
        // the sweep as a whole is held to it.
        journal += sweep(1000 + seed, 6, 120).await;
    }
    // Measured, varying with how the background worker interleaves: 73 to
    // 92 rolls, 32 to 37 power losses and 12 to 15 restarts with a long
    // tail, the longest 41 records.
    journal.assert_at_least(40, 20, 6);
}

#[tokio::test]
#[ignore = "release gate: long randomized trim durability sweep"]
async fn trim_power_loss_gate_full() {
    let mut journal = JournalCoverage::default();
    for seed in maki_test_support::seeds::gate(400) {
        journal += sweep(seed, 10, if seed % 2 == 0 { 0 } else { 120 }).await;
    }
    // Measured: 7253 rolls, 910 power losses and 379 restarts with a long
    // tail, the longest 49 records; the counts vary a little with how the
    // background worker interleaves.
    journal.assert_at_least(5000, 600, 250);
}
