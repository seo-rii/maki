//! A barrier of several steps in a container: one commit at its end, and the
//! order of its steps before that ([`Backing::begin_barrier`]).

mod common;

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use common::{image, machine, open, process};
use maki_backing::{Backing, MemBacking, MetadataCipher};
use maki_container::{ContainerBacking, Layout};
use maki_format::sealed::SealedBacking;
use maki_test_support::crash_backing::{sweep, FaultOp};
use maki_test_support::CrashableBacking;
use uuid::Uuid;

/// A machine with an attached container, and a count of the disk's syncs, two
/// to a commit.
fn attached(layout: Layout) -> (CrashableBacking, ContainerBacking, Arc<AtomicUsize>) {
    let disk: Arc<dyn Backing> = Arc::new(MemBacking::new());
    common::create(layout, &disk, 24);
    let machine = machine(&image(&*disk));
    let container = open(&process(&machine)).unwrap();
    let syncs = count_syncs(&machine);
    (machine, container, syncs)
}

fn count_syncs(machine: &CrashableBacking) -> Arc<AtomicUsize> {
    let syncs = Arc::new(AtomicUsize::new(0));
    let seen = syncs.clone();
    machine.set_fault_hook(Some(Arc::new(move |op| {
        if matches!(op, FaultOp::SyncData { .. }) {
            seen.fetch_add(1, Ordering::Relaxed);
        }
        None
    })));
    syncs
}

/// Write `path` anew and sync it and its name, as a step of a barrier does.
fn step(container: &ContainerBacking, path: &str) -> io::Result<()> {
    let file = container.open(path, true)?;
    file.write_at(0, path.as_bytes())?;
    file.sync_data()?;
    file.sync_all()?;
    container.sync_dir("")
}

/// The files there after a power loss that keeps nothing unsynced.
fn after_power_loss(machine: &CrashableBacking, container: ContainerBacking) -> Vec<String> {
    drop(container);
    machine.crash_all_lost();
    let container = open(&process(machine)).unwrap();
    let files = container.list("").unwrap();
    for name in &files {
        let mut bytes = vec![0; name.len()];
        let file = container.open(name, false).unwrap();
        file.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, name.as_bytes());
    }
    files
}

fn a_barrier_is_one_commit_at_its_end(layout: Layout) {
    let (machine, container, syncs) = attached(layout);
    let barrier = container.begin_barrier();
    step(&container, "a").unwrap();
    step(&container, "b").unwrap();
    assert_eq!(syncs.load(Ordering::Relaxed), 0);
    barrier.finish().unwrap();
    assert_eq!(syncs.load(Ordering::Relaxed), 2);
    // Over: a sync means what it says again.
    step(&container, "c").unwrap();
    assert!(syncs.load(Ordering::Relaxed) > 2);
    assert_eq!(after_power_loss(&machine, container), ["a", "b", "c"]);
}

fn a_barrier_nobody_finished_is_the_next_ones(layout: Layout) {
    let (machine, container, syncs) = attached(layout);
    let barrier = container.begin_barrier();
    step(&container, "a").unwrap();
    drop(barrier);
    assert_eq!(syncs.load(Ordering::Relaxed), 0);
    container.begin_barrier().finish().unwrap();
    assert_eq!(syncs.load(Ordering::Relaxed), 2);
    assert_eq!(after_power_loss(&machine, container), ["a"]);

    let (machine, container, _) = attached(layout);
    let barrier = container.begin_barrier();
    step(&container, "a").unwrap();
    drop(barrier);
    assert!(after_power_loss(&machine, container).is_empty());
}

/// What another thread or an inner barrier calls durable is, with whatever
/// the outer one has done so far.
fn a_barrier_puts_off_no_other_ones(layout: Layout) {
    let (machine, container, syncs) = attached(layout);
    let outer = container.begin_barrier();
    step(&container, "a").unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| container.sync_dir("").unwrap());
    });
    assert_eq!(syncs.swap(0, Ordering::Relaxed), 2);
    let inner = container.begin_barrier();
    step(&container, "b").unwrap();
    inner.finish().unwrap();
    assert_eq!(syncs.swap(0, Ordering::Relaxed), 2);
    // The outer one goes on.
    step(&container, "c").unwrap();
    assert_eq!(syncs.load(Ordering::Relaxed), 0);
    drop(outer);
    assert_eq!(after_power_loss(&machine, container), ["a", "b"]);
}

/// A failure shows at the end, and what the barrier had is not forgotten.
fn a_barrier_that_fails_says_so(layout: Layout) {
    let (machine, container, _) = attached(layout);
    let barrier = container.begin_barrier();
    sweep::fail_operations(&[&machine], |_| true, sweep::no_space);
    step(&container, "a").unwrap();
    barrier.finish().unwrap_err();
    sweep::heal(&[&machine]);
    container.begin_barrier().finish().unwrap();
    assert_eq!(after_power_loss(&machine, container), ["a"]);
}

/// Seals nothing: only the barrier is of interest.
struct NoCipher;

impl MetadataCipher for NoCipher {
    fn seal(&self, _: &str, _: u64, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        Ok(plaintext.to_vec())
    }

    fn unseal(&self, _: &str, _: u64, bytes: &[u8]) -> io::Result<Vec<u8>> {
        Ok(bytes.to_vec())
    }
}

/// The view that seals a volume's metadata puts off what the backing below
/// it does.
fn a_sealed_view_begins_the_containers_barrier(layout: Layout) {
    let (_machine, container, syncs) = attached(layout);
    let cipher = Arc::new(NoCipher);
    let container = Arc::new(container);
    let view = SealedBacking::new(container, cipher.clone(), cipher, Uuid::from_u128(1));
    let barrier = view.begin_barrier();
    view.create_dir_all("d").unwrap();
    view.sync_dir("d").unwrap();
    assert_eq!(syncs.load(Ordering::Relaxed), 0);
    barrier.finish().unwrap();
    assert_eq!(syncs.load(Ordering::Relaxed), 2);
}

for_each_layout! {
    fn a_barrier_is_one_commit_at_its_end;
    fn a_barrier_nobody_finished_is_the_next_ones;
    fn a_barrier_puts_off_no_other_ones;
    fn a_barrier_that_fails_says_so;
    fn a_sealed_view_begins_the_containers_barrier;
}
