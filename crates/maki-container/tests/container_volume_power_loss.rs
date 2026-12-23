//! A volume inside a container keeps the durability contract: the engine's
//! barriers become container commits, and what a FLUSH or FUA acknowledged
//! survives a process death or a power loss before any operation of the
//! disk, as on a plain directory.
//!
//! The counterpart of maki-core's `review_rollback_power_loss.rs`.

mod common;

use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use common::{image, process, KEYS};
use maki_backing::{Backing, MemBacking};
use maki_container::{Beat, ContainerBacking, Cover, Layout, Pace};
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::geometry::Geometry;
use maki_format::init;
use maki_format::superblock::Superblock;
use maki_test_support::crash_backing::{sweep, FaultOp};
use maki_test_support::failpoints::{self, FailpointAction};
use maki_test_support::{CrashableBacking, ReferenceBlockModel};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use uuid::Uuid;

const UNIT: u32 = 512;
const UNITS: u64 = 16;
const CIPHERTEXT: usize = UNIT as usize + 8;

/// A container that holds a new discard-enabled volume, as a file image, and
/// how it is attached.
struct Base {
    image: Vec<u8>,
    cover: Covered,
}

/// What the container does about observers.
#[derive(Clone, Copy, PartialEq)]
enum Covered {
    Nothing,
    /// A steady pace, which makes reads wait in the oblivious layout.
    Paced,
    /// A steady pace, and everything held in memory.
    Resident,
}

/// A machine with a container on its disk.
struct Machine {
    disk: CrashableBacking,
    cover: Covered,
}

impl Base {
    fn machine(&self) -> Machine {
        Machine {
            disk: common::machine(&self.image),
            cover: self.cover,
        }
    }
}

impl Deref for Machine {
    type Target = CrashableBacking;

    fn deref(&self) -> &CrashableBacking {
        &self.disk
    }
}

/// One beat after the other, without a pause.
#[derive(Default)]
struct Always(AtomicBool);

impl Beat for Always {
    fn prepare(&self) -> bool {
        self.due()
    }

    fn due(&self) -> bool {
        !self.0.load(Ordering::Relaxed)
    }

    fn stop(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn base(layout: Layout, cover: Covered) -> Base {
    let disk: Arc<dyn Backing> = Arc::new(MemBacking::new());
    let superblock = Superblock {
        generation: 0,
        volume_uuid: Uuid::from_u128(0x7011_bac4),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: Geometry::compute(512, UNIT, 512, UNIT + 8, UNITS * UNIT as u64, 4096).unwrap(),
        format_version: 1,
        created_unix: 0,
    };
    ContainerBacking::create(
        &disk,
        &common::KEYS,
        common::shape(layout, 24),
        common::ID,
        |inner| init::create_volume_with_discard(&*inner, superblock),
    )
    .unwrap();
    Base {
        image: image(&*disk),
        cover,
    }
}

fn attach(machine: &Machine) -> Result<Volume, String> {
    let cover = Cover {
        resident: machine.cover == Covered::Resident,
        pace: (machine.cover != Covered::Nothing).then(|| Pace {
            batches: 2,
            beat: Arc::<Always>::default(),
            wrote: Arc::new(|| {}),
        }),
    };
    let container = ContainerBacking::open_with(&process(machine), &KEYS, &cover, &|| {})
        .map_err(|error| format!("open: {error}"))?;
    let options = VolumeOptions {
        journal_segment_size: 4096,
    };
    Volume::recover(Arc::new(container), options).map_err(|error| format!("recover: {error}"))
}

/// Ciphertext unique to (unit, stamp), never all zeros.
fn ciphertext(unit: u64, stamp: u32) -> Vec<u8> {
    let mut data = vec![0x5a; CIPHERTEXT];
    data[..8].copy_from_slice(&unit.to_le_bytes());
    data[8..12].copy_from_slice(&stamp.to_le_bytes());
    data
}

fn zeros() -> Vec<u8> {
    vec![0; CIPHERTEXT]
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
        Step::Checkpoint => return format!("{step:?} -> {:?}", volume.checkpoint().map(drop)),
    };
    match &result {
        Ok(()) if fua => model.write_fua(unit, &value),
        Ok(()) => model.write(unit, &value),
        Err(_) => model.write_failed(unit, &value),
    }
    format!("{step:?} -> {result:?}")
}

/// After the end of a process or a power loss: the container attaches, the
/// volume recovers with its checkpoint no further than its durable journal,
/// and every unit holds what `model` allows. Returns the recovered volume.
fn verify(machine: &Machine, model: &mut ReferenceBlockModel, context: &str) -> Volume {
    let volume = attach(machine).unwrap_or_else(|error| panic!("{context}: {error}"));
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

fn end(machine: &Machine, how: Option<u64>) {
    if let Some(seed) = how {
        sweep::power_loss(&[machine], seed);
    }
}

/// How many disk operations the workload performs.
fn operations(base: &Base) -> usize {
    let machine = base.machine();
    let mut volume = attach(&machine).unwrap();
    let mut model = ReferenceBlockModel::new(CIPHERTEXT, UNITS);
    let operations = sweep::count_operations(&[&machine], || {
        for step in WORKLOAD {
            let result = run(&mut volume, &mut model, *step);
            assert!(result.ends_with("Ok(())"), "undisturbed: {result}");
        }
    });
    drop(volume);
    verify(&machine, &mut model, "undisturbed");
    operations
}

/// Run the workload cut before disk operation `cut`, end it as `how` says,
/// and hold the volume to the model, then to one more FUA write that a
/// power loss must keep.
fn cut_workload(base: &Base, cut: usize, how: Option<u64>) {
    let machine = base.machine();
    let mut volume = attach(&machine).unwrap();
    let mut model = ReferenceBlockModel::new(CIPHERTEXT, UNITS);
    sweep::fail_operations(&[&machine], move |index| index >= cut, sweep::no_space);
    let history: Vec<String> = WORKLOAD
        .iter()
        .map(|step| run(&mut volume, &mut model, *step))
        .collect();
    drop(volume);
    sweep::heal(&[&machine]);
    end(&machine, how);
    let context = format!(
        "cut before operation {cut}, {how:?}:\n  {}",
        history.join("\n  ")
    );
    let mut volume = verify(&machine, &mut model, &context);
    let result = run(&mut volume, &mut model, Step::Write(2, 8, true));
    assert!(result.ends_with("Ok(())"), "{context}\n  then {result}");
    drop(volume);
    end(&machine, Some(0));
    verify(&machine, &mut model, &format!("{context}\n  then {result}"));
}

/// One FLUSH or FUA is one commit, whatever the journal and its proof sync
/// on the way. What the volume syncs for the order of its writes only, the
/// space of a slot and a new shard's files, needs none: a container keeps
/// that order by itself.
fn every_barrier_is_one_commit(layout: Layout) {
    let machine = base(layout, Covered::Nothing).machine();
    let syncs = Arc::new(AtomicUsize::new(0));
    let seen = syncs.clone();
    machine.set_fault_hook(Some(Arc::new(move |op| {
        if matches!(op, FaultOp::SyncData { .. }) {
            seen.fetch_add(1, Ordering::Relaxed);
        }
        None
    })));
    // The batches or the log, and then the root.
    let commits = || {
        let syncs = syncs.swap(0, Ordering::Relaxed);
        assert_eq!(syncs % 2, 0, "a half commit");
        syncs / 2
    };
    let mut volume = attach(&machine).unwrap();
    // A commit of more than eight pages takes two steps, which are commits
    // of their own to the disk. Another one comes before it if more than
    // eight pages were read or changed since the last, and one comes after
    // every sixteenth.
    let more = |commits: usize| match layout {
        Layout::Oblivious { .. } => commits + 1,
        _ => 0,
    };
    // What the last writer left is made whole, and the recovery is one
    // commit.
    let attached = syncs.swap(0, Ordering::Relaxed);
    assert!(attached <= 4 + 4 * more(0), "{attached} syncs to attach");
    let mut model = ReferenceBlockModel::new(CIPHERTEXT, UNITS);
    for (step, expected) in [
        (Step::Flush, 0),
        // The first write creates its shard and the journal's segment.
        (Step::Write(0, 1, false), 0),
        (Step::Write(1, 2, false), 0),
        (Step::Write(9, 3, false), 0),
        (Step::Flush, 1),
        (Step::Flush, 0),
        (Step::Write(1, 4, true), 1),
        (Step::Write(12, 5, true), 1),
        (Step::Discard(0, true), 1),
        (Step::Write(2, 6, false), 0),
        // Its slots, and then what names them.
        (Step::Checkpoint, 2),
        (Step::Checkpoint, 0),
    ] {
        let result = run(&mut volume, &mut model, step);
        assert!(result.ends_with("Ok(())"), "{result}");
        let commits = commits();
        let expected = expected..=expected + more(expected);
        assert!(expected.contains(&commits), "{step:?}: {commits}");
    }
    drop(volume);
    end(&machine, Some(0));
    verify(&machine, &mut model, "after every barrier");
}

/// The slots of a checkpoint, up to a full write buffer, are committed
/// before it needs the volume for itself, which nobody can read or write
/// until it is done.
fn a_checkpoint_commits_its_slots_while_the_volume_is_used(layout: Layout) {
    let _serial = failpoints::test_lock();
    let machine = base(layout, Covered::Nothing).machine();
    let mut volume = attach(&machine).unwrap();
    for unit in 0..UNITS {
        volume.write_ct(unit, &ciphertext(unit, 1), true).unwrap();
    }
    // What the disk took: all of it, and what of it when the volume was the
    // checkpoint's.
    let (written, before) = (Arc::new(AtomicUsize::new(0)), Arc::default());
    let seen = written.clone();
    machine.set_fault_hook(Some(Arc::new(move |op| {
        if let FaultOp::SyncData { .. } = op {
            seen.fetch_add(1, Ordering::Relaxed);
        }
        None
    })));
    let (seen, at) = (written.clone(), Arc::<AtomicUsize>::clone(&before));
    let this = std::thread::current().id();
    let _point = failpoints::set(
        "checkpoint.state_store",
        FailpointAction::Callback(Arc::new(move || {
            // Other tests of this file make checkpoints meanwhile.
            if std::thread::current().id() == this {
                at.store(seen.load(Ordering::Relaxed), Ordering::Relaxed);
            }
            None
        })),
    );
    volume.checkpoint().unwrap();
    assert_eq!(before.load(Ordering::Relaxed), 2, "the slots' commit");
    // The pages that the second one changes have a step of their own.
    let second = match layout {
        Layout::Oblivious { .. } => 2..=4,
        _ => 2..=2,
    };
    let after = written.load(Ordering::Relaxed) - 2;
    assert!(second.contains(&after), "{after} syncs");
}

/// An attach and a checkpoint are reported only once their last commit
/// succeeded.
fn an_attach_or_a_checkpoint_whose_commit_fails_says_so(layout: Layout) {
    let machine = base(layout, Covered::Nothing).machine();
    let container = ContainerBacking::open(&process(&machine), &KEYS).unwrap();
    let options = VolumeOptions {
        journal_segment_size: 4096,
    };
    // The syncs from the `first` on fail.
    let fail_from = |first: usize| {
        let syncs = AtomicUsize::new(0);
        machine.set_fault_hook(Some(Arc::new(move |op| {
            let sync = matches!(op, FaultOp::SyncData { .. });
            (sync && syncs.fetch_add(1, Ordering::Relaxed) >= first).then(sweep::no_space)
        })));
    };
    let container: Arc<dyn Backing> = Arc::new(container);
    fail_from(0);
    let refused = Volume::recover(container.clone(), options.clone()).map(drop);
    refused.expect_err("nothing of the recovery is durable");
    machine.set_fault_hook(None);
    let mut volume = Volume::recover(container, options).unwrap();
    let mut model = ReferenceBlockModel::new(CIPHERTEXT, UNITS);
    // Of the slots' commit, and of the one after it.
    for (stamp, first) in [(1, 0), (2, 1), (3, 2), (4, 3)] {
        run(&mut volume, &mut model, Step::Write(3, stamp, true));
        fail_from(first);
        volume.checkpoint().expect_err("a commit failed");
        machine.set_fault_hook(None);
        assert_eq!(volume.checkpoint().unwrap(), u64::from(stamp));
    }
    drop(volume);
    end(&machine, Some(0));
    verify(&machine, &mut model, "after checkpoints that failed");
}

/// One operation of the disk fails, and the volume is used on: what it
/// acknowledges then holds, although no sync but a barrier's last one says
/// whether a commit succeeded.
fn a_volume_used_on_after_a_failed_disk_operation_keeps_what_it_acknowledged(layout: Layout) {
    let base = base(layout, Covered::Nothing);
    let failures = AtomicUsize::new(0);
    let every = match layout {
        // Each of them again and again.
        Layout::Oblivious { .. } => 5,
        _ => 1,
    };
    for failed in (0..operations(&base)).step_by(every) {
        let machine = base.machine();
        let mut volume = attach(&machine).unwrap();
        let mut model = ReferenceBlockModel::new(CIPHERTEXT, UNITS);
        sweep::fail_operations(&[&machine], move |index| index == failed, sweep::no_space);
        let mut history = Vec::new();
        for step in WORKLOAD {
            let result = run(&mut volume, &mut model, *step);
            failures.fetch_add(result.contains("Err") as usize, Ordering::Relaxed);
            history.push(result);
        }
        drop(volume);
        sweep::heal(&[&machine]);
        end(&machine, Some(failed as u64 % 3));
        let context = format!("operation {failed} failed:\n  {}", history.join("\n  "));
        verify(&machine, &mut model, &context);
    }
    assert!(failures.into_inner() > 0, "nothing noticed any failure");
}

/// Every operation in each of three ways, or some of them in one.
fn sweep_cuts(base: Base, all: bool) {
    let count = operations(&base);
    // Measured: 127 writes and syncs, 57 in the write-oblivious layout and
    // 234 in the oblivious one, whose steps write to every depth of its
    // trees. With a pace come those of the beats that nobody waited for.
    assert!(count > 40, "{count} operations");
    let (turns, every) = match all {
        true => (3, 1),
        // The more operations, the longer takes each run of them.
        false => (1, count.div_ceil(if count < 500 { 150 } else { 40 })),
    };
    std::thread::scope(|scope| {
        for thread in 0..4 {
            let base = &base;
            scope.spawn(move || {
                for cut in (thread * every..=count).step_by(4 * every) {
                    for turn in 0..turns {
                        let turn = turn + cut / every;
                        let how = [None, Some(0), Some(cut as u64 + 1)][turn % 3];
                        cut_workload(base, cut, how);
                    }
                }
            });
        }
    });
}

fn a_volume_cut_before_its_disk_operations_keeps_what_it_acknowledged(layout: Layout) {
    sweep_cuts(base(layout, Covered::Nothing), false);
}

fn container_volume_power_loss_gate_full(layout: Layout) {
    sweep_cuts(base(layout, Covered::Nothing), true);
}

fn power_loss_and_restart_cycles_in_one_container_keep_what_was_acknowledged(layout: Layout) {
    all_cycles(base(layout, Covered::Nothing));
}

/// The same where one thread commits at every beat and everything is held in
/// memory, or reads wait for the beat. Which operation a cut meets differs
/// from run to run.
fn paced() -> [Base; 2] {
    let batch_pages = 8;
    [
        base(Layout::WriteOblivious { batch_pages }, Covered::Resident),
        base(Layout::Oblivious { batch_pages }, Covered::Paced),
    ]
}

#[test]
fn a_paced_volume_cut_before_its_disk_operations_keeps_what_it_acknowledged() {
    paced().into_iter().for_each(|base| sweep_cuts(base, false));
}

#[test]
#[ignore = "release gate: every cut of a volume workload in a paced container, in every way"]
fn paced_container_volume_power_loss_gate_full() {
    paced().into_iter().for_each(|base| sweep_cuts(base, true));
}

#[test]
fn power_loss_and_restart_cycles_of_a_paced_volume_keep_what_was_acknowledged() {
    paced().into_iter().for_each(all_cycles);
}

fn all_cycles(base: Base) {
    std::thread::scope(|scope| {
        for thread in 0..4 {
            let base = &base;
            scope.spawn(move || {
                for seed in (thread..12).step_by(4) {
                    cycles(base, seed);
                }
            });
        }
    });
}

fn cycles(base: &Base, seed: u64) {
    let mut rng = StdRng::seed_from_u64(seed);
    let machine = base.machine();
    let mut model = ReferenceBlockModel::new(CIPHERTEXT, UNITS);
    let mut volume = attach(&machine).unwrap();
    let mut history = Vec::new();
    let mut stamp = 0;
    for cycle in 0..6 {
        for _ in 0..rng.random_range(6..24) {
            let unit = rng.random_range(0..UNITS);
            let fua = rng.random_bool(0.25);
            stamp += 1;
            let step = match rng.random_range(0..100) {
                0..=49 => Step::Write(unit, stamp, fua),
                50..=69 => Step::Discard(unit, fua),
                70..=84 => Step::Flush,
                _ => Step::Checkpoint,
            };
            let result = run(&mut volume, &mut model, step);
            assert!(result.ends_with("Ok(())"), "seed {seed}: {result}");
            history.push(result);
        }
        drop(volume);
        let how = rng.random_bool(0.7).then(|| rng.random());
        end(&machine, how);
        history.push(format!("end {how:?}"));
        let context = format!("seed {seed} cycle {cycle}:\n  {}", history.join("\n  "));
        volume = verify(&machine, &mut model, &context);
    }
}

for_each_layout! {
    fn every_barrier_is_one_commit;
    fn a_checkpoint_commits_its_slots_while_the_volume_is_used;
    fn an_attach_or_a_checkpoint_whose_commit_fails_says_so;
    fn a_volume_used_on_after_a_failed_disk_operation_keeps_what_it_acknowledged;
    fn a_volume_cut_before_its_disk_operations_keeps_what_it_acknowledged;
    #[ignore = "release gate: every cut of a volume workload in a container, in every way"]
    fn container_volume_power_loss_gate_full;
    fn power_loss_and_restart_cycles_in_one_container_keep_what_was_acknowledged;
}
