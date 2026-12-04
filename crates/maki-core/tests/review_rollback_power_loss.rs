//! A rollback-protected backing turns every barrier a volume asks for (a
//! journal `fdatasync`, an A/B store, a directory sync, a hole punch) into a
//! commit: the arena is synced, the manifest is written to the inactive
//! slot and synced, and the witness is advanced. The engine's other
//! power-loss tests run on a plain `CrashableBacking`, and the rollback
//! tests that drive a volume run on real directories, so nothing held the
//! ordering of those commits under one volume operation to the durability
//! contract.
//!
//! Here the executable crash model hosts the backing and the witness, each
//! on its own machine, and a volume workload (writes with and without FUA,
//! FLUSH, checkpoints, discards and the checkpoint that reclaims their
//! slots) is ended before each backing operation of either machine, as a
//! process death and as a power loss of both (losing every volatile write,
//! or keeping any subset with torn writes). The pair must then open against
//! its witness, the volume must recover, and every unit must hold what the
//! reference model allows: whatever a FLUSH or FUA acknowledged, never data
//! that was never written. A randomized sweep then runs several power-loss
//! and restart cycles on one small pair, so committed generations and
//! reclaimed arena slots are reused across crashes.
#![cfg(target_os = "linux")]

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use maki_backing::RollbackBacking;
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::geometry::Geometry;
use maki_format::init;
use maki_format::superblock::Superblock;
use maki_test_support::{CrashableBacking, ReferenceBlockModel};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use uuid::Uuid;

const UNIT: u32 = 512;
const UNITS: u64 = 16;
const CIPHERTEXT: usize = UNIT as usize + 8;
const CAPACITY: u64 = 256 * 1024;

fn superblock() -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: Uuid::from_u128(0x7011_bac4),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: Geometry::compute(512, UNIT, 512, UNIT + 8, UNITS * UNIT as u64, 4096).unwrap(),
        format_version: 1,
        created_unix: 0,
    }
}

fn options() -> VolumeOptions {
    VolumeOptions {
        journal_segment_size: 4096,
    }
}

/// Ciphertext unique to (unit, stamp), never all zeros.
fn ciphertext(unit: u64, stamp: u32) -> Vec<u8> {
    (0..CIPHERTEXT)
        .map(|i| ((i as u32 + stamp * 7 + unit as u32 * 13) as u8) | 1)
        .collect()
}

fn zeros() -> Vec<u8> {
    vec![0; CIPHERTEXT]
}

struct Machines {
    root: CrashableBacking,
    witness: CrashableBacking,
}

impl Machines {
    /// A created pair holding a new discard-enabled volume.
    fn new() -> Self {
        let machines = Self {
            root: CrashableBacking::new().with_tearing(512),
            witness: CrashableBacking::new().with_tearing(512),
        };
        let backing = RollbackBacking::create_on(
            machines.root.process(),
            machines.witness.process(),
            CAPACITY,
        )
        .unwrap();
        init::create_volume_with_discard(&backing, superblock()).unwrap();
        machines
    }

    /// The pair as the daemon opens it, in a process of its own, and the
    /// volume recovered on it.
    fn volume(&self) -> Result<Volume, String> {
        let backing = RollbackBacking::open_on(self.root.process(), self.witness.process())
            .map_err(|error| format!("open: {error}"))?;
        Volume::recover(Arc::new(backing), options()).map_err(|error| format!("recover: {error}"))
    }

    /// Count the backing operations of both machines, or fail those whose
    /// index `fails` selects, as ENOSPC: the process stops reaching either
    /// directory.
    fn hook(&self, fails: impl Fn(usize) -> bool + Send + Sync + 'static) -> Arc<AtomicUsize> {
        let count = Arc::new(AtomicUsize::new(0));
        let fails = Arc::new(fails);
        for machine in [&self.root, &self.witness] {
            let (count, fails) = (count.clone(), fails.clone());
            machine.set_fault_hook(Some(Arc::new(move |_| {
                fails(count.fetch_add(1, Ordering::SeqCst))
                    .then(|| io::Error::new(io::ErrorKind::StorageFull, "injected"))
            })));
        }
        count
    }

    fn heal(&self) {
        self.root.set_fault_hook(None);
        self.witness.set_fault_hook(None);
    }

    /// `None` is a restart; `Some(0)` a power loss of both machines that
    /// loses everything volatile, any other seed one that keeps any subset
    /// of it, with torn writes.
    fn end(&self, how: Option<u64>) {
        match how {
            None => {}
            Some(0) => {
                self.root.crash_all_lost();
                self.witness.crash_all_lost();
            }
            Some(seed) => {
                let mut rng = StdRng::seed_from_u64(seed);
                self.root.crash(&mut rng);
                self.witness.crash(&mut rng);
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Step {
    /// Write the unit's ciphertext for the stamp, with FUA or not.
    Write(u64, u32, bool),
    /// Discard the unit, with FUA or not.
    Discard(u64, bool),
    Flush,
    Checkpoint,
}

/// Run `step` on `volume` and record its outcome in `model`. Returns the
/// step's result as text, for a failure's history.
fn run(volume: &mut Volume, model: &mut ReferenceBlockModel, step: Step) -> String {
    let (result, unit, value, fua) = match step {
        Step::Write(unit, stamp, fua) => {
            let data = ciphertext(unit, stamp);
            (volume.write_ct(unit, &data, fua).map(drop), unit, data, fua)
        }
        Step::Discard(unit, fua) => (volume.discard_ct(unit, fua).map(drop), unit, zeros(), fua),
        Step::Flush => {
            let result = volume.flush();
            if result.is_ok() {
                model.flush();
            }
            return format!("{step:?} -> {result:?}");
        }
        Step::Checkpoint => {
            // Not a barrier the model knows: what it made durable a FLUSH
            // would have to as well.
            return format!("{step:?} -> {:?}", volume.checkpoint().map(drop));
        }
    };
    match &result {
        Ok(()) if fua => model.write_fua(unit, &value),
        Ok(()) => model.write(unit, &value),
        Err(_) => model.write_failed(unit, &value),
    }
    format!("{step:?} -> {result:?}")
}

/// After the end of a process or a power loss: the pair opens, the volume
/// recovers with its checkpoint no further than its durable journal, and
/// every unit holds what `model` allows. Returns the recovered volume.
fn verify(machines: &Machines, model: &mut ReferenceBlockModel, context: &str) -> Volume {
    let volume = machines
        .volume()
        .unwrap_or_else(|error| panic!("{context}: {error}"));
    assert!(
        volume.checkpoint_sequence() <= volume.journal_durable_sequence(),
        "{context}: checkpoint ran ahead of durability"
    );
    model.crash();
    for unit in 0..UNITS {
        let actual = match volume.read_ct(unit) {
            Ok(Some((_, bytes))) => bytes,
            Ok(None) => zeros(),
            Err(error) => panic!("{context}: unit {unit}: {error}"),
        };
        if let Err(violation) = model.crash_adopt(unit, &actual) {
            panic!("{context}: {violation}");
        }
    }
    volume
}

/// Writes with and without FUA, FLUSH, checkpoints, discards (one with
/// FUA) and the checkpoints that reclaim their slots, then a write that
/// stays volatile.
const WORKLOAD: &[Step] = &[
    Step::Write(0, 1, true),
    Step::Write(1, 2, false),
    Step::Write(9, 3, false),
    Step::Flush,
    Step::Checkpoint,
    Step::Write(1, 4, false),
    Step::Discard(0, false),
    Step::Discard(9, true),
    Step::Checkpoint,
    Step::Write(3, 5, true),
    Step::Write(0, 6, false),
    Step::Flush,
    Step::Checkpoint,
    Step::Write(10, 7, false),
];

/// How many backing operations the workload performs on both machines.
fn workload_operations() -> usize {
    let machines = Machines::new();
    let mut volume = machines.volume().unwrap();
    let mut model = ReferenceBlockModel::new(CIPHERTEXT, UNITS);
    let count = machines.hook(|_| false);
    for step in WORKLOAD {
        let result = run(&mut volume, &mut model, *step);
        assert!(result.ends_with("Ok(())"), "undisturbed: {result}");
    }
    let operations = count.load(Ordering::SeqCst);
    machines.heal();
    drop(volume);
    verify(&machines, &mut model, "undisturbed");
    operations
}

/// How a run of the workload ends: `None` is a restart, `Some(0)` a power
/// loss that loses everything volatile, any other seed one that keeps any
/// subset of it with torn writes.
fn ending(cut: usize, turn: usize) -> Option<u64> {
    [None, Some(0), Some(cut as u64 + 1)][turn % 3]
}

/// Run the workload cut before operation `cut` of either machine, end it
/// as `how` says, and hold the pair to the model, then to one more FUA
/// write that a power loss must keep.
fn cut_workload(cut: usize, how: Option<u64>) {
    let machines = Machines::new();
    let mut volume = machines.volume().unwrap();
    let mut model = ReferenceBlockModel::new(CIPHERTEXT, UNITS);
    machines.hook(move |index| index >= cut);
    let history: Vec<String> = WORKLOAD
        .iter()
        .map(|step| run(&mut volume, &mut model, *step))
        .collect();
    drop(volume);
    machines.heal();
    machines.end(how);
    let context = format!(
        "cut before operation {cut}, {}:\n  {}",
        match how {
            None => "restart".to_string(),
            Some(seed) => format!("power loss {seed}"),
        },
        history.join("\n  ")
    );
    let mut volume = verify(&machines, &mut model, &context);
    // The recovered volume takes new commits and keeps them.
    let step = Step::Write(2, 8, true);
    let result = run(&mut volume, &mut model, step);
    assert!(result.ends_with("Ok(())"), "{context}\n  then {result}");
    drop(volume);
    machines.end(Some(0));
    verify(
        &machines,
        &mut model,
        &format!("{context}\n  then {result}"),
    );
}

/// The workload's operations, checked: far fewer means it no longer
/// reaches the commits it is meant to cut.
fn checked_operations() -> usize {
    let operations = workload_operations();
    // Measured: 1,894 operations.
    assert!(operations > 1000, "{operations} operations");
    operations
}

/// Every fifth cut, each ended in one of the three ways in turn (five and
/// three are coprime, so every way meets every residue); the release gate
/// below runs every cut in every way.
#[test]
fn a_volume_workload_cut_before_its_backing_operations_keeps_what_it_acknowledged() {
    for cut in (0..=checked_operations()).step_by(5) {
        cut_workload(cut, ending(cut, cut / 5));
    }
}

#[test]
#[ignore = "release gate: every cut of a volume workload on a rollback pair, in every way"]
fn rollback_power_loss_gate_full() {
    for cut in 0..=checked_operations() {
        for turn in 0..3 {
            cut_workload(cut, ending(cut, turn));
        }
    }
}

/// One random workload cycle on `volume`.
fn random_steps(rng: &mut StdRng, stamp: &mut u32) -> Vec<Step> {
    (0..rng.random_range(6..24))
        .map(|_| {
            let unit = rng.random_range(0..UNITS);
            let fua = rng.random_bool(0.25);
            match rng.random_range(0..100) {
                0..=49 => {
                    *stamp += 1;
                    Step::Write(unit, *stamp, fua)
                }
                50..=69 => Step::Discard(unit, fua),
                70..=84 => Step::Flush,
                _ => Step::Checkpoint,
            }
        })
        .collect()
}

#[test]
fn power_loss_and_restart_cycles_on_one_pair_keep_what_was_acknowledged() {
    for seed in 0..16 {
        let mut rng = StdRng::seed_from_u64(seed);
        let machines = Machines::new();
        let mut model = ReferenceBlockModel::new(CIPHERTEXT, UNITS);
        let mut volume = machines.volume().unwrap();
        let mut stamp = 0;
        let mut history = Vec::new();
        for cycle in 0..8 {
            for step in random_steps(&mut rng, &mut stamp) {
                let result = run(&mut volume, &mut model, step);
                assert!(
                    result.ends_with("Ok(())"),
                    "seed {seed} cycle {cycle}: {result}\n  {}",
                    history.join("\n  ")
                );
                history.push(result);
            }
            drop(volume);
            let how = if rng.random_bool(0.7) {
                Some(rng.random_range(0..u64::MAX))
            } else {
                None
            };
            machines.end(how);
            history.push(format!("end {how:?}"));
            volume = verify(
                &machines,
                &mut model,
                &format!("seed {seed} cycle {cycle}:\n  {}", history.join("\n  ")),
            );
        }
    }
}
