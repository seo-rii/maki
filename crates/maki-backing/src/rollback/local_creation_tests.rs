//! A local creation publishes the witness anchor last. A creation that is
//! cut or fails anywhere before that must leave a backing and a witness
//! directory that running `create` again completes, and one cut after it a
//! volume that opens: never a pair that both refuse. The executable crash
//! model hosts both directories, each on its own machine, and ends the
//! creation after each of their backing operations as a process death, as
//! a power loss of both, and as a single failed operation.
use super::*;
use crate::rollback::review_restore::crash_backing::{sweep, CrashableBacking};

const CAPACITY: u64 = 16 * PAGE;

struct Machines {
    root: CrashableBacking,
    witness: CrashableBacking,
}

fn machines() -> Machines {
    Machines {
        root: CrashableBacking::new().with_tearing(512),
        witness: CrashableBacking::new().with_tearing(512),
    }
}

impl Machines {
    fn both(&self) -> [&CrashableBacking; 2] {
        [&self.root, &self.witness]
    }

    /// Fail the backing operations of either machine whose index `fails`
    /// selects, as ENOSPC.
    fn inject(&self, fails: impl Fn(usize) -> bool + Send + Sync + 'static) {
        sweep::fail_operations(&self.both(), fails, sweep::no_space);
    }

    fn heal(&self) {
        sweep::heal(&self.both());
    }

    /// `volume create`, in its own process.
    fn create(&self) -> io::Result<RollbackBacking> {
        RollbackBacking::create_backing(self.root.process(), self.witness.process(), CAPACITY)
    }

    /// The daemon's start, in its own process.
    fn open(&self) -> io::Result<RollbackBacking> {
        RollbackBacking::open_on(self.root.process(), self.witness.process())
    }

    fn power_loss(&self, seed: u64) {
        sweep::power_loss(&self.both(), seed);
    }
}

/// How many backing operations an undisturbed creation performs.
fn operations() -> usize {
    let machines = machines();
    sweep::count_operations(&machines.both(), || drop(machines.create().unwrap()))
}

/// The witness anchor as `open` reads it, without taking the witness lock.
fn read_anchor_of(machines: &Machines) -> io::Result<crate::witness::Anchor> {
    let file = machines.witness.process().open("anchor", false)?;
    let mut bytes = vec![0; file.len()? as usize];
    file.read_at(0, &mut bytes)?;
    crate::witness::decode_anchor(&bytes)
}

fn commit(backing: &RollbackBacking) {
    let file = backing.open("payload", true).unwrap();
    file.write_at(0, b"kept").unwrap();
    file.sync_data().unwrap();
    backing.sync_dir("").unwrap();
}

/// Exactly one command continues the pair: `open` once the anchor is
/// published, `create` until then. Then the volume must be durable.
fn complete(machines: &Machines, context: &str) {
    // Neither published name ever holds an empty or torn file.
    let process = machines.root.process();
    if let Ok(marker) = process.open(MARKER, false) {
        let mut bytes = vec![0; marker.len().unwrap() as usize];
        marker.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, MAGIC, "{context}: published marker");
    }
    drop(process);
    if let Err(error) = read_anchor_of(machines) {
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "{context}: {error}");
    }
    let lists = || {
        (
            machines.root.process().list("").unwrap(),
            machines.witness.process().list("").unwrap(),
        )
    };
    let volume = match machines.open() {
        Ok(volume) => {
            drop(volume);
            if let Ok(created) = machines.create() {
                drop(created);
                panic!(
                    "{context}: create completed a published volume: {:?}",
                    lists()
                );
            }
            machines.open().unwrap()
        }
        Err(opened) => {
            let created = machines.create().unwrap_or_else(|created| {
                panic!(
                    "{context}: open: {opened}; create: {created}; backing and witness: {:?}",
                    lists()
                )
            });
            drop(created);
            // A creation that reported success is durable as it returned.
            machines.power_loss(0);
            machines.open().unwrap_or_else(|error| {
                panic!("{context}: the creation that succeeded did not survive: {error}")
            })
        }
    };
    commit(&volume);
    drop(volume);
    machines.power_loss(0);
    let reopened = machines
        .open()
        .unwrap_or_else(|error| panic!("{context}: the completed volume did not survive: {error}"));
    let mut bytes = [0; 4];
    reopened
        .open("payload", false)
        .unwrap()
        .read_at(0, &mut bytes)
        .unwrap();
    assert_eq!(&bytes, b"kept", "{context}");
}

#[test]
fn an_undisturbed_creation_is_refused_by_a_second_one() {
    let machines = machines();
    drop(machines.create().unwrap());
    assert!(machines.create().is_err());
    complete(&machines, "undisturbed");
}

#[test]
fn a_creation_killed_at_any_operation_can_be_continued() {
    for cut in 0..=operations() {
        let machines = machines();
        // The process dies before operation `cut`: nothing it does from
        // there on, cleanup included, reaches either directory.
        machines.inject(move |index| index >= cut);
        let _ = machines.create();
        machines.heal();
        complete(&machines, &format!("killed before operation {cut}"));
    }
}

#[test]
fn a_creation_cut_by_a_power_loss_at_any_operation_can_be_continued() {
    for cut in 0..=operations() {
        // Seed 0 loses everything volatile; the others keep any subset of
        // it, with torn writes. A creation has many more operations than
        // the remote marker step, so fewer subsets per cut keep this fast.
        for seed in 0..=2 {
            let machines = machines();
            machines.inject(move |index| index >= cut);
            let _ = machines.create();
            machines.heal();
            machines.power_loss(seed);
            complete(
                &machines,
                &format!("power loss before operation {cut}, seed {seed}"),
            );
        }
    }
}

#[test]
fn a_creation_whose_operation_failed_can_be_run_again() {
    for failed in 0..operations() {
        let machines = machines();
        // One operation fails, as on a full disk, and the command returns.
        machines.inject(move |index| index == failed);
        assert!(machines.create().is_err(), "operation {failed}");
        machines.heal();
        complete(&machines, &format!("operation {failed} failed"));
    }
}

/// A volume that committed anything is never created over, whatever the
/// witness holds: here a witness directory that lost everything.
#[test]
fn control_a_committed_volume_is_never_created_over() {
    let machines = machines();
    let volume = machines.create().unwrap();
    commit(&volume);
    drop(volume);
    let empty = CrashableBacking::new();
    assert!(
        RollbackBacking::create_backing(machines.root.process(), empty.process(), CAPACITY)
            .is_err()
    );
    assert!(empty.process().list("").unwrap().is_empty());
    let reopened = machines.open().unwrap();
    assert!(reopened.open("payload", false).is_ok());
}

/// The initial manifest a creation writes, for `identity` and `capacity`.
fn initial_manifest(identity: [u8; 16], capacity: u64) -> Vec<u8> {
    Manifest {
        format: 1,
        identity,
        generation: 0,
        capacity,
        next_id: 1,
        entries: BTreeMap::new(),
        files: BTreeMap::new(),
    }
    .encode()
    .unwrap()
}

/// Bytes written at an offset.
type Write = (u64, Vec<u8>);

/// A slot record: the manifest's length, then the manifest.
fn slot_record(manifest: &[u8]) -> Vec<u8> {
    [&(manifest.len() as u64).to_le_bytes()[..], manifest].concat()
}

/// A creation that published nothing beside a witness that lost
/// everything, with `writes` then made to its slot 0. Returns whether a
/// creation continues the pair, after checking that a refused one left
/// slot 0 as it found it.
fn creation_over_slot_zero(writes: &[Write]) -> bool {
    let machines = machines();
    drop(machines.create().unwrap());
    let slot = machines.root.process().open(MANIFESTS[0], false).unwrap();
    for (offset, bytes) in writes {
        slot.write_at(*offset, bytes).unwrap();
    }
    slot.sync_data().unwrap();
    let mut before = vec![0; slot.len().unwrap() as usize];
    slot.read_at(0, &mut before).unwrap();
    drop(slot);
    let empty = CrashableBacking::new();
    match RollbackBacking::create_backing(machines.root.process(), empty.process(), CAPACITY) {
        Ok(created) => {
            drop(created);
            true
        }
        Err(error) => {
            assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
            assert!(empty.process().list("").unwrap().is_empty());
            let slot = machines.root.process().open(MANIFESTS[0], false).unwrap();
            let mut after = vec![0; slot.len().unwrap() as usize];
            slot.read_at(0, &mut after).unwrap();
            assert!(after == before, "a refused creation changed slot 0");
            false
        }
    }
}

/// A creation retried after an earlier attempt wrote its own initial
/// manifest continues over it, also when the earlier manifest was longer
/// and its tail is still there behind the new one: each attempt chooses a
/// new identity, whose encoding varies in length.
#[test]
fn a_creation_continues_over_an_earlier_attempts_longer_initial_manifest() {
    let longer = slot_record(&initial_manifest([255; 16], MAX_CAPACITY));
    let shorter = slot_record(&initial_manifest([1; 16], CAPACITY));
    assert!(longer.len() > shorter.len());
    assert!(creation_over_slot_zero(&[(0, longer), (0, shorter)]));
}

/// Slot 0 is continued over only when it holds a manifest a creation
/// writes: its canonical encoding, valid, of generation 0 with nothing in
/// it, and nothing behind it beyond the longest such record.
#[test]
fn a_creation_never_continues_over_a_slot_zero_a_creation_does_not_write() {
    let initial = initial_manifest([3; 16], CAPACITY);
    let json = String::from_utf8(initial.clone()).unwrap();
    let edited = |from: &str, to: &str| {
        assert!(json.contains(from), "{json}");
        slot_record(json.replacen(from, to, 1).as_bytes())
    };
    let cases: Vec<(&str, Vec<Write>)> = vec![
        (
            "a manifest that is not its canonical encoding",
            vec![(0, slot_record(format!(" {json}").as_bytes()))],
        ),
        (
            "a capacity no creation accepts",
            vec![(0, edited("\"capacity\":65536", "\"capacity\":65537"))],
        ),
        (
            "another format",
            vec![(0, edited("\"format\":1", "\"format\":2"))],
        ),
        (
            "a nil identity",
            vec![(0, slot_record(&initial_manifest([0; 16], CAPACITY)))],
        ),
        (
            "a next identity a creation never writes",
            vec![(0, edited("\"next_id\":1", "\"next_id\":9"))],
        ),
        (
            "bytes far beyond the manifest",
            vec![(0, slot_record(&initial)), (PAGE, vec![0xa5; 16])],
        ),
    ];
    let created_over: Vec<&str> = cases
        .into_iter()
        .filter(|(_, writes)| creation_over_slot_zero(writes))
        .map(|(case, _)| case)
        .collect();
    assert!(created_over.is_empty(), "created over {created_over:?}");
    // The control: the initial manifest alone is continued.
    assert!(creation_over_slot_zero(&[(0, slot_record(&initial))]));
}
