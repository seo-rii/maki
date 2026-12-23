//! A container after a crash is a snapshot: exactly what it held at one
//! moment, no earlier than the last sync that succeeded.
//!
//! Every operation on the disk is a place where the process dies or a write
//! or sync fails; the machine then restarts or loses power (everything
//! volatile, or any torn part of it).

mod common;

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use common::{create, image, machine, open, process, KEYS};
use maki_backing::{Backing, BackingFile, MemBacking, VolumeLock};
use maki_container::{
    ContainerBacking, CreateError, Layout, CHUNK_BYTES, CONTAINER, DATA, LOCK, PAGE, STAGED,
};
use maki_test_support::crash_backing::{sweep, FaultOp};
use maki_test_support::CrashableBacking;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

/// A container's whole content: names, and each file's bytes.
type Snapshot = Vec<(String, Vec<u8>)>;

const FILES: [&str; 4] = ["a", "b", "dir/c", "dir/d"];

fn snapshot(container: &dyn Backing) -> Result<Snapshot, String> {
    snapshot_trying(container, 1)
}

/// The snapshot of a container whose reads may fail, and succeed when they
/// are tried again: an oblivious one writes to go on reading.
fn snapshot_despite_failures(container: &dyn Backing) -> Result<Snapshot, String> {
    let found = snapshot_trying(container, 1000);
    assert!(
        found.is_ok(),
        "a running container reads its files: {found:?}"
    );
    found
}

/// A snapshot with up to `tries` attempts to read each part of a file.
fn snapshot_trying(container: &dyn Backing, tries: usize) -> Result<Snapshot, String> {
    let mut out = Vec::new();
    for name in FILES {
        if !container.exists(name).map_err(|error| error.to_string())? {
            continue;
        }
        let read = || -> io::Result<Vec<u8>> {
            let file = container.open(name, false)?;
            let mut bytes = vec![0; file.len()? as usize];
            for (part, bytes) in (0..).zip(bytes.chunks_mut(8 * DATA)) {
                let mut read = || file.read_at(part * 8 * DATA as u64, bytes);
                let mut result = read();
                for _ in 1..tries {
                    if result.is_ok() {
                        break;
                    }
                    result = read();
                }
                result?;
            }
            Ok(bytes)
        };
        out.push((
            name.to_owned(),
            read().map_err(|error| format!("{name}: {error}"))?,
        ));
    }
    Ok(out)
}

/// One change of the namespace, or a sync.
fn step(container: &dyn Backing, rng: &mut StdRng) -> io::Result<bool> {
    let name = FILES[rng.random_range(0..FILES.len())];
    let offset = match rng.random_range(0..3) {
        0 => rng.random_range(0..3 * DATA as u64),
        1 => CHUNK_BYTES - rng.random_range(0..2 * DATA as u64),
        _ => rng.random_range(0..2 * CHUNK_BYTES),
    };
    match rng.random_range(0..100) {
        0..=54 => {
            let mut data = vec![0; rng.random_range(1..4 * DATA)];
            rng.fill(&mut data[..]);
            container.open(name, true)?.write_at(offset, &data)?;
        }
        55..=62 => container.open(name, true)?.set_len(offset)?,
        63..=70 => container
            .open(name, true)?
            .punch_hole(offset, 3 * DATA as u64)?,
        71..=74 if container.exists(name)? => container.remove(name)?,
        75..=80 if container.exists(name)? => {
            container.rename(name, FILES[rng.random_range(0..FILES.len())])?;
        }
        _ => {
            container.sync_dir("")?;
            return Ok(true);
        }
    }
    Ok(false)
}

/// The states a crash may leave: each since the last successful sync.
struct History {
    allowed: Vec<Snapshot>,
    /// What the running container holds. To read all of it after every step
    /// would take most of the time.
    mirror: MemBacking,
}

impl History {
    fn new(container: &dyn Backing) -> Self {
        let now = snapshot(container).unwrap();
        Self {
            mirror: mirror(&now),
            allowed: vec![now],
        }
    }

    /// Run one step and take note of its outcome. A failed operation may
    /// have changed a part of its range, which `look` shows. `false`: it
    /// shows nothing any more.
    fn run(
        &mut self,
        container: &dyn Backing,
        rng: &mut StdRng,
        look: impl FnOnce(&dyn Backing) -> Result<Snapshot, String>,
    ) -> bool {
        let mut same = rng.clone();
        match step(container, rng) {
            Ok(synced) => {
                step(&self.mirror, &mut same).unwrap();
                if synced {
                    self.allowed.clear();
                }
                self.allowed.push(snapshot(&self.mirror).unwrap());
            }
            Err(_) => {
                let Ok(now) = look(container) else {
                    return false;
                };
                self.mirror = mirror(&now);
                self.allowed.push(now);
            }
        }
        true
    }
}

/// Files with the content of `snapshot`.
fn mirror(snapshot: &Snapshot) -> MemBacking {
    let mirror = MemBacking::new();
    mirror.create_dir_all("dir").unwrap();
    for (name, bytes) in snapshot {
        let file = mirror.open(name, true).unwrap();
        file.write_at(0, bytes).unwrap();
    }
    mirror
}

/// A container with one directory, as a file image. One that moves its pages
/// has gone through its places before: what follows is written over older
/// batches or steps, whose pages authenticate, and around the end of the
/// file.
fn base(layout: Layout, chunks: u64) -> Vec<u8> {
    let disk: Arc<dyn Backing> = Arc::new(MemBacking::new());
    create(layout, &disk, chunks);
    let container = open(&disk).unwrap();
    container.create_dir_all("dir").unwrap();
    container.sync_dir("").unwrap();
    let commits = match layout {
        Layout::Fixed => 0,
        Layout::WriteOblivious { batch_pages } => {
            2 * (container.shape().total_pages / (1 + 2 * u64::from(batch_pages))) - 30
        }
        Layout::Oblivious { .. } => 150,
    };
    for value in 0..commits {
        let file = container.open("a", true).unwrap();
        file.write_at(0, &[value as u8; 10]).unwrap();
        file.sync_data().unwrap();
    }
    drop(container);
    image(&*disk)
}

fn end(machine: &CrashableBacking, how: Option<u64>) {
    if let Some(seed) = how {
        sweep::power_loss(&[machine], seed);
    }
}

/// Whether a crash may leave `found`. A commit may start for lack of room
/// in the write buffer while a write of several pages is under way, so a
/// state between two noted ones, page by page, is allowed too.
fn allowed(history: &History, found: &Snapshot) -> bool {
    if history.allowed.contains(found) {
        return true;
    }
    history.allowed.windows(2).any(|pair| {
        let [before, after] = pair else {
            unreachable!()
        };
        between(before, found, after)
    })
}

/// Every page of `found` is that of `before` or of `after`.
fn between(before: &Snapshot, found: &Snapshot, after: &Snapshot) -> bool {
    let content = |snapshot: &Snapshot, name: &str| {
        snapshot
            .iter()
            .find(|(held, _)| held == name)
            .map(|(_, bytes)| bytes.clone())
            .unwrap_or_default()
    };
    FILES.iter().all(|name| {
        let [before, found, after] = [before, found, after].map(|side| content(side, name));
        let page = |bytes: &[u8], at: usize| {
            let mut page = bytes.get(at * DATA..).unwrap_or(&[]).to_vec();
            page.truncate(DATA);
            page.resize(DATA, 0);
            page
        };
        (0..found.len().div_ceil(DATA)).all(|at| {
            let page_found = page(&found, at);
            page_found == page(&before, at) || page_found == page(&after, at)
        })
    })
}

fn check(machine: &CrashableBacking, history: &History, context: &str) -> ContainerBacking {
    let container =
        open(&process(machine)).unwrap_or_else(|error| panic!("{context}: attach: {error}"));
    let found = snapshot(&container).unwrap_or_else(|error| panic!("{context}: {error}"));
    assert!(
        allowed(history, &found),
        "{context}: not a state since the last sync ({} allowed)",
        history.allowed.len()
    );
    container
}

const STEPS: usize = 30;

fn workload(container: &dyn Backing, history: &mut History, seed: u64) {
    let mut rng = StdRng::seed_from_u64(seed);
    for _ in 0..STEPS {
        history.run(container, &mut rng, snapshot_despite_failures);
    }
    assert!(snapshot(container).as_ref() == Ok(history.allowed.last().unwrap()));
}

fn operations(base: &[u8], seed: u64) -> usize {
    let machine = machine(base);
    let container = open(&process(&machine)).unwrap();
    let mut history = History::new(&container);
    sweep::count_operations(&[&machine], || workload(&container, &mut history, seed))
}

/// The process dies before operation `cut`; then attach, and once more
/// after a power loss that nothing followed.
fn cut_at(base: &[u8], seed: u64, cut: usize, how: Option<u64>) {
    let machine = machine(base);
    let container = open(&process(&machine)).unwrap();
    let mut history = History::new(&container);
    sweep::die_at(&[&machine], cut);
    // Reads fail too once the process is dead, and end the workload.
    let mut rng = StdRng::seed_from_u64(seed);
    for _ in 0..STEPS {
        if !history.run(&container, &mut rng, snapshot) {
            break;
        }
    }
    drop(container);
    sweep::heal(&[&machine]);
    end(&machine, how);
    let context = format!("seed {seed}, cut {cut}, {how:?}");
    let container = check(&machine, &history, &context);
    // What the attach found is durable from here on.
    history = History::new(&container);
    drop(container);
    end(&machine, Some(0));
    check(&machine, &history, &format!("{context}, second loss"));
}

/// Cut at every fifth operation in one way, or at `every` one in each way.
/// An oblivious container needs some thousand writes and syncs for the same
/// work, since reads make steps as well, so there it is about as many cuts as
/// elsewhere.
fn sweep_cuts(layout: Layout, all: bool) {
    let base = base(layout, 16);
    std::thread::scope(|scope| {
        for seed in 0..4 {
            let base = &base;
            scope.spawn(move || {
                let count = operations(base, seed);
                assert!(count > 15, "seed {seed} reaches {count} disk operations");
                let every = match (layout, all) {
                    (Layout::Oblivious { .. }, true) => count / 200,
                    (Layout::Oblivious { .. }, false) => count / 20,
                    (_, true) => 1,
                    (_, false) => 5,
                };
                for (at, cut) in (0..=count).step_by(every).enumerate() {
                    let turns = if all { 0..4 } else { at % 4..at % 4 + 1 };
                    for turn in turns {
                        let how = [None, Some(0), Some(cut as u64 + 1), Some(cut as u64 + 7777)];
                        cut_at(base, seed, cut, how[turn]);
                    }
                }
            });
        }
    });
}

fn a_process_cut_before_its_disk_operations_leaves_a_snapshot(layout: Layout) {
    sweep_cuts(layout, false);
}

fn container_power_loss_gate_full(layout: Layout) {
    sweep_cuts(layout, true);
}

/// The same with single operations failing while the process goes on, and
/// several crashes in a row on one machine.
fn failed_operations_and_repeated_crashes_leave_a_snapshot(layout: Layout) {
    let base = base(layout, 16);
    let many = match layout {
        Layout::Oblivious { .. } => 4,
        _ => 1,
    };
    std::thread::scope(|scope| {
        for thread in 0..4 {
            let base = &base;
            scope.spawn(move || {
                for seed in (thread..40).step_by(4) {
                    let mut rng = StdRng::seed_from_u64(seed);
                    let machine = machine(base);
                    let mut container = open(&process(&machine)).unwrap();
                    let mut history = History::new(&container);
                    for cycle in 0..4 {
                        // In as many commits, not in as many operations.
                        let rate = rng.random_range(5..60) * many;
                        let salt: u64 = rng.random();
                        // Only writes and syncs fail: a read that fails is
                        // the disk's own error, and says so.
                        let count = std::sync::atomic::AtomicU64::new(salt);
                        machine.set_fault_hook(Some(Arc::new(move |op| match op {
                            FaultOp::WriteAt { .. } | FaultOp::SyncData { .. } => {
                                let turn =
                                    count.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
                                (turn >> 32)
                                    .is_multiple_of(rate)
                                    .then(|| io::Error::other("injected"))
                            }
                            _ => None,
                        })));
                        for _ in 0..STEPS {
                            history.run(&container, &mut rng, snapshot_despite_failures);
                        }
                        let now = snapshot_despite_failures(&container).unwrap();
                        assert!(now == *history.allowed.last().unwrap());
                        drop(container);
                        machine.set_fault_hook(None);
                        let how = [None, Some(0), Some(rng.random_range(1..u64::MAX))]
                            [rng.random_range(0..3)];
                        end(&machine, how);
                        container = check(
                            &machine,
                            &history,
                            &format!("seed {seed} cycle {cycle} {how:?}"),
                        );
                        history = History::new(&container);
                    }
                }
            });
        }
    });
}

/// After a failed sync the kernel may have dropped the pages a commit wrote
/// to their places, and the older page it reads there again authenticates.
/// The container must not take it for the current one.
#[test]
fn a_place_lost_in_a_failed_sync_is_not_read_as_current() {
    let machine = machine(&base(Layout::Fixed, 16));
    let container = open(&process(&machine)).unwrap();
    let file = container.open("a", true).unwrap();
    let commit = |value: u8| {
        file.write_at(0, &[value; DATA]).unwrap();
        file.sync_data().unwrap();
    };
    commit(1);
    // The next commit's first sync makes the places of this one durable.
    container.open("b", true).unwrap();
    file.sync_data().unwrap();
    let older = image(&*process(&machine));
    commit(2);
    // That sync fails, and the disk shows every page as it was before.
    let armed = Arc::new(AtomicBool::new(true));
    let fire = armed.clone();
    machine.set_fault_hook(Some(Arc::new(move |op| {
        (matches!(op, FaultOp::SyncData { .. }) && fire.swap(false, Ordering::SeqCst))
            .then(|| io::Error::other("injected"))
    })));
    container.open("dir/c", true).unwrap();
    assert!(file.sync_data().is_err());
    assert!(!armed.load(Ordering::SeqCst));
    let raw = process(&machine).open(CONTAINER, false).unwrap();
    // All but the root pages, two at either end.
    let kept = 2 * PAGE;
    raw.write_at(kept as u64, &older[kept..older.len() - kept])
        .unwrap();
    let mut bytes = [0; DATA];
    file.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, [2; DATA]);
    // The next commit writes them again before it lets go of them.
    file.sync_data().unwrap();
    file.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, [2; DATA]);
    drop((file, container));
    machine.crash_all_lost();
    let container = open(&process(&machine)).unwrap();
    let file = container.open("a", false).unwrap();
    file.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, [2; DATA]);
    assert!(container.exists("dir/c").unwrap());
}

/// A sync fails and the process is killed. What it wrote is in the page
/// cache, where the next attach finds a new commit, and nowhere else: the
/// attach must write it again before it goes by it, and before the commit
/// that follows writes over what else there is. The oblivious layout finds it
/// by its root alone.
fn a_commit_found_in_the_page_cache_is_made_durable(layout: Layout) {
    let base = base(layout, 16);
    let read = |machine: &CrashableBacking, context: &str| {
        let container = open(&process(machine)).unwrap_or_else(|error| {
            panic!("{context}: {error}");
        });
        let mut bytes = [0; DATA];
        let file = container.open("a", false).unwrap();
        file.read_at(0, &mut bytes).unwrap();
        assert!(bytes.iter().all(|byte| *byte == bytes[0]), "{context}");
        bytes[0]
    };
    // The sync of the commit's pages fails, or that of its root.
    for failing in 0..2 {
        let oblivious = matches!(layout, Layout::Oblivious { .. });
        let there = if oblivious && failing == 0 { 1 } else { 2 };
        let found = || {
            let machine = machine(&base);
            let container = open(&process(&machine)).unwrap();
            let file = container.open("a", true).unwrap();
            file.write_at(0, &[1; DATA]).unwrap();
            file.sync_data().unwrap();
            file.write_at(0, &[2; DATA]).unwrap();
            let count = std::sync::atomic::AtomicUsize::new(0);
            machine.set_fault_hook(Some(Arc::new(move |op| {
                (matches!(op, FaultOp::SyncData { .. })
                    && count.fetch_add(1, Ordering::SeqCst) == failing)
                    .then(|| io::Error::other("injected"))
            })));
            assert!(file.sync_data().is_err());
            machine.set_fault_hook(None);
            drop((file, container));
            let context = format!("sync {failing}");
            assert_eq!(read(&machine, &context), there, "{context}");
            machine
        };
        let machine = found();
        machine.crash_all_lost();
        assert_eq!(read(&machine, "power loss"), there, "sync {failing}");
        for (cut, seed) in (0..10).flat_map(|cut| [0, 1, 2, 3].map(|seed| (cut, seed))) {
            let context = format!("sync {failing}, cut {cut}, seed {seed}");
            let machine = found();
            let container = open(&process(&machine)).unwrap();
            let file = container.open("a", false).unwrap();
            sweep::die_at(&[&machine], cut);
            file.write_at(0, &[3; DATA]).unwrap();
            let last = file.sync_data();
            drop((file, container));
            sweep::heal(&[&machine]);
            sweep::power_loss(&[&machine], seed);
            let found = read(&machine, &context);
            let allowed = found == 3 || last.is_err() && found == there;
            assert!(allowed, "{context}: {found}");
        }
    }
}

/// Nobody knows whether a root whose sync failed is on the disk. It must be
/// before anything that it names is written over, wherever the process dies
/// after that.
fn a_root_of_a_failed_sync_never_outlives_its_commit(layout: Layout) {
    let base = base(layout, 16);
    let most = match layout {
        Layout::Oblivious { .. } => 40,
        _ => 12,
    };
    for cut in 0..most {
        for how in [None, Some(0), Some(cut as u64 + 1), Some(cut as u64 + 99)] {
            let machine = machine(&base);
            let container = open(&process(&machine)).unwrap();
            let file = container.open("a", true).unwrap();
            let commit = |value: u8| {
                file.write_at(0, &[value; DATA]).unwrap();
                file.sync_data()
            };
            commit(1).unwrap();
            let count = std::sync::atomic::AtomicUsize::new(0);
            machine.set_fault_hook(Some(Arc::new(move |op| {
                (matches!(op, FaultOp::SyncData { .. })
                    && count.fetch_add(1, Ordering::SeqCst) == 1)
                    .then(|| io::Error::other("injected"))
            })));
            assert!(commit(2).is_err());
            sweep::die_at(&[&machine], cut);
            let last = commit(3);
            drop((file, container));
            sweep::heal(&[&machine]);
            end(&machine, how);
            let context = format!("cut {cut}, {how:?}");
            let container = open(&process(&machine)).unwrap_or_else(|error| {
                panic!("{context}: {error}");
            });
            let mut bytes = [0; DATA];
            let file = container.open("a", false).unwrap();
            file.read_at(0, &mut bytes).unwrap();
            assert!(bytes.iter().all(|byte| *byte == bytes[0]), "{context}");
            let least = if last.is_ok() { 3 } else { 1 };
            assert!((least..=3).contains(&bytes[0]), "{context}: {}", bytes[0]);
            assert!(
                cut + 1 < most || last.is_ok(),
                "the commit takes more operations"
            );
        }
    }
}

/// Creation cut anywhere leaves either no container, which the next
/// attempt replaces, or a whole one.
fn an_interrupted_creation_never_leaves_a_partial_container(layout: Layout) {
    let machine = CrashableBacking::new().with_tearing(512);
    let disk = process(&machine);
    let count =
        sweep::count_operations(&[&machine], || create_with_content(layout, &disk).unwrap());
    std::thread::scope(|scope| {
        for thread in 0..4 {
            scope.spawn(move || {
                for cut in (thread..=count).step_by(4) {
                    for how in [None, Some(0), Some(cut as u64 + 1)] {
                        cut_creation(layout, cut, how, &format!("cut {cut} of {count}, {how:?}"));
                    }
                }
            });
        }
    });
}

fn create_with_content(
    layout: Layout,
    disk: &Arc<dyn Backing>,
) -> Result<(), CreateError<io::Error>> {
    ContainerBacking::create(disk, &KEYS, common::shape(layout, 1), common::ID, |inner| {
        inner.open("superblock", true)?.write_at(0, &[5; 5000])
    })
}

fn cut_creation(layout: Layout, cut: usize, how: Option<u64>, context: &str) {
    let machine = CrashableBacking::new().with_tearing(512);
    let disk = process(&machine);
    sweep::die_at(&[&machine], cut);
    let finished = create_with_content(layout, &disk).is_ok();
    drop(disk);
    sweep::heal(&[&machine]);
    end(&machine, how);
    let disk = process(&machine);
    if !disk.exists(CONTAINER).unwrap() {
        assert!(!finished, "{context}: a finished container is gone");
        create_with_content(layout, &disk).unwrap_or_else(|error| panic!("{context}: {error:?}"));
    }
    // An attach is durable even if the creation's last step was not.
    let container = open(&disk).unwrap_or_else(|error| panic!("{context}: {error}"));
    let superblock = container.open("superblock", false).unwrap();
    superblock.write_at(5000, &[6]).unwrap();
    superblock.sync_data().unwrap();
    drop((superblock, container, disk));
    machine.crash_all_lost();
    let container = open(&process(&machine)).unwrap();
    let mut bytes = [0; 5001];
    let superblock = container.open("superblock", false).unwrap();
    superblock.read_at(0, &mut bytes).unwrap();
    assert!(bytes[..5000] == [5; 5000] && bytes[5000] == 6, "{context}");
}

/// The disk as a creation sees it, with a second creation waiting for the
/// lock: it must never get it while the first one still removes a file.
struct Contended(MemBacking);

impl Backing for Contended {
    fn open(&self, path: &str, create: bool) -> io::Result<Arc<dyn BackingFile>> {
        self.0.open(path, create)
    }

    fn exists(&self, path: &str) -> io::Result<bool> {
        self.0.exists(path)
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        assert!(self.0.try_lock(LOCK).is_err(), "{path} removed unlocked");
        self.0.remove(path)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.0.rename(from, to)
    }

    fn create_dir_all(&self, path: &str) -> io::Result<()> {
        self.0.create_dir_all(path)
    }

    fn list(&self, dir: &str) -> io::Result<Vec<String>> {
        self.0.list(dir)
    }

    fn sync_dir(&self, dir: &str) -> io::Result<()> {
        self.0.sync_dir(dir)
    }

    fn try_lock(&self, path: &str) -> io::Result<Box<dyn VolumeLock>> {
        self.0.try_lock(path)
    }
}

/// Whoever holds the directory's lock owns the staged file. A creation that
/// fails removes its own before it lets go of the lock, or it could remove
/// the one of the next creation.
fn a_failed_creation_cleans_up_before_another_one_can_start(layout: Layout) {
    let disk: Arc<dyn Backing> = Arc::new(Contended(MemBacking::new()));
    let result =
        ContainerBacking::create(&disk, &KEYS, common::shape(layout, 1), common::ID, |_| {
            Err::<(), _>("no content")
        });
    assert!(matches!(result, Err(CreateError::Content("no content"))));
    assert!(!disk.exists(STAGED).unwrap());
    create_with_content(layout, &disk).unwrap();
}

for_each_layout! {
    fn a_process_cut_before_its_disk_operations_leaves_a_snapshot;
    #[ignore = "release gate: every cut of container workloads, in every way"]
    fn container_power_loss_gate_full;
    fn failed_operations_and_repeated_crashes_leave_a_snapshot;
    fn a_commit_found_in_the_page_cache_is_made_durable;
    fn a_root_of_a_failed_sync_never_outlives_its_commit;
    fn an_interrupted_creation_never_leaves_a_partial_container;
    fn a_failed_creation_cleans_up_before_another_one_can_start;
}
