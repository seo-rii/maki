//! The process dies at every backing operation of a scripted write path.
//!
//! The randomized sweeps of `review_r3b_durability.rs` lose power between
//! completed requests, where every barrier a request takes has already
//! succeeded, and their injected sync failures run the error path, which
//! cleans up (a failed shard creation reverts the in-memory catalog, a failed
//! segment creation is removed) where a dead process does not. This test runs
//! one fixed workload through the engine and kills the process before each of
//! its backing operations in turn (that operation and every later one fail),
//! then restarts or loses power, and holds what recovery serves to the
//! reference model. The workload takes the steps whose order the write path
//! depends on:
//!
//! - a FUA write into a new shard (`ensure_shard`: discard maps on v3, the
//!   data file's creation, size and sync, the allocation maps, the data
//!   directory and the catalog; the slot reservation; the FUA barrier);
//! - a four-unit write into another new shard that rolls the three-record
//!   journal segment inside the request, then a FLUSH;
//! - a trim on v3, an overwrite on v2, and a write into a shard that exists;
//! - a checkpoint paused in its slot writes while a foreground FUA write
//!   creates a third shard, then the rest of the checkpoint;
//! - a write into a fourth shard and a FLUSH.
//!
//! A restart is followed by a power loss that loses everything unsynced,
//! which holds recovery to making what it accepted durable (K-01).

// The failpoint lock is held for the whole body of each test, across awaits.
#![allow(clippy::await_holding_lock)]

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use rand::rngs::StdRng;
use rand::SeedableRng;
use uuid::Uuid;

use maki_backing::Backing;
use maki_core::check::deep_check;
use maki_core::engine::{CheckpointPolicy, Engine, EngineOptions};
use maki_core::error::CoreError;
use maki_core::volume::VolumeOptions;
use maki_format::geometry::Geometry;
use maki_format::init;
use maki_format::journal::{RECORD_HEADER_SIZE, SEGMENT_HEADER_SIZE};
use maki_format::superblock::Superblock;
use maki_test_support::fake_provider::FakeCryptoProvider;
use maki_test_support::{failpoints, CrashableBacking, ManualClock, ReferenceBlockModel};

const UNIT: u32 = 512;
/// Four shards of eight units.
const UNITS: u64 = 32;
const SHARD_BYTES: u64 = 8 * UNIT as u64;
/// A segment of three records: the four-unit write rolls inside its request.
const SEGMENT: u64 = SEGMENT_HEADER_SIZE as u64 + 3 * (RECORD_HEADER_SIZE as u64 + UNIT as u64 + 8);

fn superblock() -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: Uuid::from_u128(0xC075),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: Geometry::compute(UNIT, UNIT, 512, UNIT + 8, UNITS * UNIT as u64, SHARD_BYTES)
            .unwrap(),
        format_version: 1,
        created_unix: 0,
    }
}

/// No background checkpoint: the manual clock never reaches the interval
/// and the journal never its watermark or hard limit, so every backing
/// operation is the workload's and the cuts number the same operations in
/// every run.
fn options() -> EngineOptions {
    EngineOptions {
        checkpoint: CheckpointPolicy {
            journal_high_watermark_bytes: u64::MAX,
            journal_max_bytes: u64::MAX,
            emergency_reserve_bytes: 0,
            low_space_checkpoint_bytes: 0,
            interval: Duration::from_secs(3600),
            ..Default::default()
        },
        volume: VolumeOptions {
            journal_segment_size: SEGMENT,
        },
        clock: Some(Arc::new(ManualClock::new())),
        ..Default::default()
    }
}

async fn attach(backing: &Arc<CrashableBacking>) -> Result<Engine, String> {
    Engine::attach(
        backing.process(),
        Arc::new(FakeCryptoProvider::new(UNIT)),
        options(),
    )
    .await
    .map_err(|e| e.to_string())
}

/// A new volume, attached once so that its key canary is bound.
async fn fresh(discard: bool) -> Arc<CrashableBacking> {
    let backing = Arc::new(CrashableBacking::new().with_tearing(128));
    if discard {
        init::create_volume_with_discard(backing.as_ref(), superblock()).unwrap();
    } else {
        init::create_volume(backing.as_ref(), superblock()).unwrap();
    }
    let engine = attach(&backing).await.unwrap();
    engine.stop_checkpoint_worker().await;
    drop(engine);
    backing
}

fn off(unit: u64) -> u64 {
    unit * UNIT as u64
}

/// Content unique to (unit, stamp).
fn image(unit: u64, stamp: u8) -> Vec<u8> {
    let mut data = vec![stamp; UNIT as usize];
    data[..8].copy_from_slice(&unit.to_le_bytes());
    data[8] = stamp;
    data
}

/// The backing operations of a run, and the cut from which they fail.
struct Cut {
    seen: Arc<AtomicUsize>,
    died: Arc<AtomicBool>,
}

impl Cut {
    /// Install the hook on the backing every process view shares: the
    /// process dies before operation `cut` (counted from 0), which fails, as
    /// does every later one.
    fn install(backing: &CrashableBacking, cut: usize) -> Self {
        let seen = Arc::new(AtomicUsize::new(0));
        let died = Arc::new(AtomicBool::new(false));
        let (count, dead) = (seen.clone(), died.clone());
        backing.set_fault_hook(Some(Arc::new(move |_| {
            (count.fetch_add(1, Ordering::SeqCst) >= cut).then(|| {
                dead.store(true, Ordering::SeqCst);
                io::Error::other("process killed")
            })
        })));
        Self { seen, died }
    }

    fn died(&self) -> bool {
        self.died.load(Ordering::SeqCst)
    }
}

/// Holds the first checkpoint slot write until released.
#[derive(Default)]
struct Gate {
    once: AtomicBool,
    entered: tokio::sync::Notify,
    released: Mutex<bool>,
    wake: Condvar,
}

impl Gate {
    fn pause(self: &Arc<Self>) -> failpoints::FailpointGuard {
        let gate = self.clone();
        failpoints::set(
            "checkpoint.slot_write",
            failpoints::FailpointAction::Callback(Arc::new(move || {
                if gate.once.swap(true, Ordering::SeqCst) {
                    return None;
                }
                gate.entered.notify_one();
                let released = gate.released.lock().unwrap();
                let (_released, timeout) = gate
                    .wake
                    .wait_timeout_while(released, Duration::from_secs(10), |r| !*r)
                    .unwrap();
                assert!(!timeout.timed_out(), "the checkpoint was never released");
                None
            })),
        )
    }

    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.wake.notify_all();
    }
}

/// What the workload saw, for the failure report and the model.
struct Run {
    model: ReferenceBlockModel,
    log: Vec<String>,
    /// The checkpoint step was reached and its slot writes paused.
    paused: bool,
}

impl Run {
    /// Record a write's outcome. A write the dead process returned from is
    /// unacknowledged whatever it returned: it may or may not have landed.
    fn wrote(
        &mut self,
        what: &str,
        units: &[(u64, Vec<u8>)],
        fua: bool,
        result: &Result<(), CoreError>,
        died: bool,
    ) {
        self.log.push(format!("{what} -> {result:?}"));
        for (unit, data) in units {
            match result {
                Ok(()) if !died => {
                    if fua {
                        self.model.write_fua(*unit, data);
                    } else {
                        self.model.write(*unit, data);
                    }
                }
                _ => self.model.write_failed(*unit, data),
            }
        }
    }

    fn flushed(&mut self, result: &Result<(), CoreError>, died: bool) {
        self.log.push(format!("flush -> {result:?}"));
        if result.is_ok() && !died {
            self.model.flush();
        }
    }
}

/// Run the scripted workload until the process dies; every step that
/// returns without the process having died must succeed.
async fn workload(engine: &Engine, discard: bool, cut: &Cut) -> Run {
    let mut run = Run {
        model: ReferenceBlockModel::new(UNIT as usize, UNITS),
        log: Vec::new(),
        paused: false,
    };
    macro_rules! step {
        ($result:expr) => {{
            let result = $result;
            if !cut.died() {
                assert!(
                    result.is_ok(),
                    "a step failed with no cut: {result:?}\n{:#?}",
                    run.log
                );
            }
            result
        }};
    }
    macro_rules! write {
        ($first:expr, $count:expr, $stamp:expr, $fua:expr) => {{
            let units: Vec<(u64, Vec<u8>)> = ($first..$first + $count)
                .map(|unit| (unit, image(unit, $stamp)))
                .collect();
            let data: Vec<u8> = units.iter().flat_map(|(_, d)| d.clone()).collect();
            let result = step!(engine.write(off($first), &data, $fua).await);
            let what = format!(
                "write {}..{} stamp {} fua={}",
                $first,
                $first + $count,
                $stamp,
                $fua
            );
            run.wrote(&what, &units, $fua, &result, cut.died());
            if cut.died() {
                return run;
            }
        }};
    }

    // A FUA write into a new shard.
    write!(0u64, 1u64, 1u8, true);
    // A write into another new shard that rolls the journal inside the
    // request, then a FLUSH.
    write!(9u64, 4u64, 2u8, false);
    let result = step!(engine.flush().await);
    run.flushed(&result, cut.died());
    if cut.died() {
        return run;
    }
    if discard {
        let units = [(10u64, vec![0; UNIT as usize])];
        let result = step!(engine.trim(off(10), UNIT as usize, false).await);
        run.wrote("trim 10", &units, false, &result, cut.died());
        if cut.died() {
            return run;
        }
    } else {
        write!(10u64, 1u64, 3u8, false);
    }
    write!(1u64, 1u64, 4u8, false);

    // A checkpoint paused in its slot writes while a FUA write creates a
    // third shard. A cut before the pause ends the checkpoint early.
    let gate = Arc::new(Gate::default());
    let pause = gate.pause();
    let checkpointing = engine.clone();
    let mut checkpoint = tokio::spawn(async move { checkpointing.checkpoint().await });
    let finished = tokio::select! {
        _ = gate.entered.notified() => None,
        result = &mut checkpoint => Some(result.unwrap()),
    };
    let result = match finished {
        Some(result) => result,
        None => {
            run.paused = true;
            let units = [(17u64, image(17, 5))];
            let written = step!(engine.write(off(17), &units[0].1, true).await);
            run.wrote(
                "write 17 fua=true during the checkpoint",
                &units,
                true,
                &written,
                cut.died(),
            );
            gate.release();
            checkpoint.await.unwrap()
        }
    };
    drop(pause);
    run.log.push(format!("checkpoint -> {result:?}"));
    let _ = step!(result);
    if cut.died() {
        return run;
    }

    write!(25u64, 1u64, 6u8, false);
    let result = step!(engine.flush().await);
    run.flushed(&result, cut.died());
    run
}

/// Every unit of a recovered volume against the model, after a deep check.
async fn check(backing: &Arc<CrashableBacking>, model: &mut ReferenceBlockModel, what: &str) {
    let report = deep_check(backing.clone() as Arc<dyn Backing>, SEGMENT).unwrap();
    assert!(
        report.ok(),
        "{what}: the deep check refused the state: {:?}",
        report.errors
    );
    let engine = attach(backing)
        .await
        .unwrap_or_else(|e| panic!("{what}: recovery refused the volume: {e}"));
    let stats = engine.stats().await;
    assert!(
        stats.checkpoint_sequence <= stats.durable_sequence,
        "{what}: checkpoint_sequence {} > durable_sequence {}",
        stats.checkpoint_sequence,
        stats.durable_sequence
    );
    model.crash();
    for unit in 0..UNITS {
        let actual = engine
            .read(off(unit), UNIT as usize)
            .await
            .unwrap_or_else(|e| panic!("{what}: unit {unit}: read failed: {e}"));
        if let Err(violation) = model.crash_adopt(unit, &actual) {
            panic!("{what}: {violation}");
        }
    }
    engine.stop_checkpoint_worker().await;
}

#[derive(Clone, Copy, Debug)]
enum End {
    /// The page cache survives; then every unsynced operation is lost.
    RestartThenPowerLoss,
    /// Every unsynced operation is lost.
    AllLost,
    /// Any subset survives, torn, from this seed.
    Sampled(u64),
}

/// The ends every cut is checked with by default.
const ENDS: [End; 3] = [End::RestartThenPowerLoss, End::AllLost, End::Sampled(1)];

/// The release gate samples more torn power losses at every cut.
const GATE_ENDS: [End; 8] = [
    End::RestartThenPowerLoss,
    End::AllLost,
    End::Sampled(1),
    End::Sampled(2),
    End::Sampled(3),
    End::Sampled(4),
    End::Sampled(5),
    End::Sampled(6),
];

/// Kill at `cut`, end the machine as `end`, and check what recovery serves.
/// Returns how many operations the run reached and whether its checkpoint
/// paused.
async fn cut_once(discard: bool, cut: usize, end: End) -> (usize, bool) {
    let backing = fresh(discard).await;
    let engine = attach(&backing).await.unwrap();
    let hook = Cut::install(&backing, cut);
    let mut run = workload(&engine, discard, &hook).await;
    // Nothing of the dead process may run once the hook is gone.
    engine.stop_checkpoint_worker().await;
    drop(engine);
    let seen = hook.seen.load(Ordering::SeqCst);
    let what = format!(
        "v{} killed before operation {cut} of the write path, {end:?}\n{:#?}",
        if discard { 3 } else { 2 },
        run.log
    );
    match end {
        End::RestartThenPowerLoss => {
            backing.set_fault_hook(None);
            check(&backing, &mut run.model, &format!("{what} (restart)")).await;
            backing.crash_all_lost();
            check(
                &backing,
                &mut run.model,
                &format!("{what} (power loss after the restart)"),
            )
            .await;
        }
        End::AllLost => {
            backing.crash_all_lost();
            backing.set_fault_hook(None);
            check(&backing, &mut run.model, &what).await;
        }
        End::Sampled(seed) => {
            backing.crash(&mut StdRng::seed_from_u64(seed ^ cut as u64));
            backing.set_fault_hook(None);
            check(&backing, &mut run.model, &what).await;
        }
    }
    (seen, run.paused)
}

async fn every_cut(discard: bool, ends: &[End]) {
    // The uncut run: how many operations there are to cut before (measured:
    // 306 on v2, 409 on v3).
    let (total, paused) = cut_once(discard, usize::MAX, End::AllLost).await;
    assert!(
        paused,
        "the checkpoint never paused for the foreground write"
    );
    assert!(
        total > 200,
        "the workload performed only {total} backing operations"
    );
    let mut paused_cuts = 0;
    for cut in 0..=total {
        for &end in ends {
            let (_, paused) = cut_once(discard, cut, end).await;
            paused_cuts += usize::from(paused);
        }
    }
    // The cuts inside the paused checkpoint's foreground write and after it
    // reach the pause; the earlier ones do not.
    assert!(paused_cuts > 0, "no cut reached the paused checkpoint");
}

#[tokio::test]
async fn a_kill_at_any_operation_of_the_v2_write_path_keeps_the_model() {
    let _serial = failpoints::test_lock();
    every_cut(false, &ENDS).await;
}

#[tokio::test]
async fn a_kill_at_any_operation_of_the_v3_write_path_keeps_the_model() {
    let _serial = failpoints::test_lock();
    every_cut(true, &ENDS).await;
}

#[tokio::test]
#[ignore = "release gate: every write-path cut with more sampled power losses"]
async fn write_path_cut_gate_full() {
    let _serial = failpoints::test_lock();
    every_cut(false, &GATE_ENDS).await;
    every_cut(true, &GATE_ENDS).await;
}
