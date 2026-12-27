//! The store alone: what an observer sees of it, and what is left of it
//! after failures.

use std::alloc::{GlobalAlloc, Layout as Block, System};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use maki_backing::{Backing, ContainerKeys, MemBacking};
use maki_test_support::crash_backing::{sweep, FaultOp};
use maki_test_support::intercept::{FileOp, InterceptBacking};
use maki_test_support::{CrashableBacking, FakeContainerKeys};

use super::*;
use crate::plan::Shape;

/// A disk with one file, and the ciphers of its container.
struct Disk {
    backing: Arc<InterceptBacking<MemBacking>>,
    file: Arc<dyn BackingFile>,
    root_cipher: Arc<dyn PageCipher>,
    cipher: Arc<dyn PageCipher>,
}

const ID: [u8; 16] = [3; 16];

impl Disk {
    fn new() -> Self {
        let backing = Arc::new(InterceptBacking::new(MemBacking::new()));
        let keys = FakeContainerKeys(5);
        Self {
            file: backing.open("container", true).unwrap(),
            root_cipher: keys.root().unwrap(),
            cipher: keys.pages(&ID).unwrap(),
            backing,
        }
    }

    /// One with a container of 4096 pages, about 1500 of them logical.
    fn with_container() -> (Self, Oblivious) {
        let disk = Self::new();
        let layout = Layout::Oblivious { batch_pages: 8 };
        let shape = Shape::divide(layout, 4096, 64, 30).unwrap();
        disk.file.set_len(shape.total_bytes()).unwrap();
        let root = Root {
            id: ID,
            shape,
            commit: 0,
            group: [0; 16],
            group_size: 0,
            written: 0,
        };
        let file = disk.file.clone();
        let store = Oblivious::create(file, disk.root_cipher.clone(), disk.cipher.clone(), root);
        (disk, store.unwrap())
    }

    /// A container whose every place has been written, with as many pages
    /// as it can hold. Page `id` holds [`first`] of it.
    fn used() -> (Self, Vec<u8>) {
        let (disk, store) = Self::with_container();
        let most = store.root().shape.group_pages();
        let logical = store.forest.logical;
        for from in (0..logical).step_by(most as usize) {
            let some = from..logical.min(from + most);
            store
                .commit_now(&pages(some.map(|id| (id, first(id)))))
                .unwrap();
        }
        while store.root().written < 2 * u64::from(store.forest.leaves()) + store.forest.ring() {
            store.commit_now(&pages([])).unwrap();
        }
        store.settle().unwrap();
        let image = disk.image();
        (disk, image)
    }

    /// A new disk that holds `image`.
    fn holding(image: &[u8]) -> Self {
        let disk = Self::new();
        disk.put(0, image);
        disk
    }

    fn open(&self, writable: bool) -> io::Result<Oblivious> {
        let roots = root::load(&*self.file, &*self.root_cipher)?;
        Oblivious::open(
            self.file.clone(),
            self.root_cipher.clone(),
            self.cipher.clone(),
            roots,
            writable,
            &|| {},
        )
    }

    fn image(&self) -> Vec<u8> {
        let mut bytes = vec![0; self.file.len().unwrap() as usize];
        self.file.read_at(0, &mut bytes).unwrap();
        bytes
    }

    fn put(&self, first: u64, pages: &[u8]) {
        self.file.write_at(first * PAGE as u64, pages).unwrap();
    }

    fn flip(&self, page: u64) {
        let mut byte = [0];
        let at = page * PAGE as u64 + 1234;
        self.file.read_at(at, &mut byte).unwrap();
        self.file.write_at(at, &[byte[0] ^ 1]).unwrap();
    }

    /// Damage both copies of the root of `commit`, or repair them.
    fn flip_roots(&self, commit: u64, total: u64) {
        for place in root::places(commit, total) {
            self.flip(place);
        }
    }

    /// A machine that may lose power and holds `image`.
    fn machine(image: &[u8]) -> CrashableBacking {
        let machine = CrashableBacking::new().with_tearing(512);
        let file = machine.open("container", true).unwrap();
        file.write_at(0, image).unwrap();
        file.sync_all().unwrap();
        machine.sync_dir("").unwrap();
        machine
    }

    /// The container of `machine`, for a new process there.
    fn on(machine: &CrashableBacking) -> Self {
        Self {
            file: machine.process().open("container", false).unwrap(),
            ..Self::new()
        }
    }
}

impl Oblivious {
    fn root(&self) -> Root {
        self.state.lock().root
    }

    fn get(&self, id: u64) -> io::Result<u8> {
        let mut value = None;
        self.read(&[Some(id)], &mut |_, data| {
            assert!(data.iter().all(|byte| *byte == data[0]));
            value = Some(data[0]);
        })?;
        Ok(value.expect("a page"))
    }

    /// Read as many paths for nothing.
    fn cover(&self, paths: u64) -> io::Result<()> {
        self.read(&vec![None; paths as usize], &mut |_, _| {})
    }

    /// Where the present copy of a page is; `None` in the stash.
    fn place(&self, id: u64) -> Option<u64> {
        let state = self.state.lock();
        let entry = state.map[id as usize];
        let step = state.root.written;
        for depth in 0..self.forest.levels {
            let (by, run) = self.forest.on_path(entry.leaf, depth, step);
            for position in run.filter(|_| by > 0) {
                let mut frame = vec![0; PAGE];
                self.file
                    .read_at(position * PAGE as u64, &mut frame)
                    .unwrap();
                let live =
                    |copy: u64, version| (copy == id && version == entry.version).then_some(entry);
                let found = self.open_copy(position, by as u64, &mut frame, &live);
                if matches!(found.unwrap(), Found::Copy(_)) {
                    return Some(position);
                }
            }
        }
        assert!(state.in_memory(id).is_some(), "page {id} is nowhere");
        None
    }
}

fn first(id: u64) -> u8 {
    (id % 251) as u8
}

fn pages(content: impl IntoIterator<Item = (u64, u8)>) -> Arc<Pages> {
    let page = |(id, value)| (id, Arc::new(Data([value; DATA])));
    Arc::new(content.into_iter().map(page).collect())
}

/// A commit of up to `most` random pages.
fn random(store: &Oblivious, rng: &mut StdRng, most: u64) -> BTreeMap<u64, u8> {
    let pages = rng.random_range(0..=most);
    (0..pages)
        .map(|_| (rng.random_range(0..store.forest.logical), rng.random()))
        .collect()
}

fn check(store: &Oblivious, model: &BTreeMap<u64, u8>, context: &str) {
    for (id, value) in model {
        let found = store
            .get(*id)
            .unwrap_or_else(|error| panic!("{context}: page {id}: {error}"));
        assert_eq!(found, *value, "{context}: page {id}");
    }
}

/// After 2^31 steps their numbers start over in the versions. A page that
/// was taken up last exactly as long ago must not get the version that it
/// has: its old copies would be present again.
#[test]
fn a_page_never_gets_the_version_that_it_has() {
    let (disk, store) = Disk::with_container();
    let old: Vec<u64> = (0..60).collect();
    store
        .commit_now(&pages(old.iter().map(|id| (*id, first(*id)))))
        .unwrap();
    // As if these pages had been taken up 2^31 steps before the step that
    // comes `ahead` steps from now.
    let age = |ahead, written| {
        let mut moved = Vec::new();
        let next = version(store.root().written + ahead, written);
        for id in &old {
            let Some(place) = store.place(*id) else {
                continue;
            };
            let mut state = store.state.lock();
            let mut frame = vec![0; PAGE];
            let at = place * PAGE as u64;
            store.file.read_at(at, &mut frame).unwrap();
            let (mut label, data) = page::open(&*store.cipher, place, &mut frame).unwrap();
            let data = Data(*data);
            label.origin[8..12].copy_from_slice(&next.to_le_bytes());
            page::seal(&*store.cipher, place, label, &data.0, &mut frame).unwrap();
            disk.put(place, &frame);
            state.map[*id as usize].version = next;
            state.ahead = false;
            moved.push(*id);
        }
        assert!(moved.len() > 16, "{moved:?}");
        moved
    };
    for written in [false, true] {
        let moved = age(1, written);
        let mut content: BTreeMap<u64, u8> = old.iter().map(|id| (*id, first(*id))).collect();
        if written {
            let new = |id: &u64| (*id, 200);
            content.extend(moved.iter().map(new));
            store.commit_now(&pages(moved.iter().map(new))).unwrap();
        } else {
            let read = moved[0];
            assert_eq!(store.get(read).unwrap(), first(read));
            store.make_step(&mut store.state.lock(), || true).unwrap();
            let state = store.state.lock();
            assert_eq!((state.read.len(), state.paths), (1, 1), "it waits");
            drop(state);
            store.make_step(&mut store.state.lock(), || true).unwrap();
            assert_eq!(store.state.lock().paths, 0);
        }
        for _ in 0..3 {
            check(&store, &content, "after the numbers started over");
        }
    }
    // Reads of more of them than a step has room for beside a commit.
    store.make_step(&mut store.state.lock(), || true).unwrap();
    assert_eq!(store.state.lock().paths, 0);
    let moved = age(1, false);
    read_all(&store, moved[..12].iter().copied());
    let commit = pages((100..120).map(|id| (id, 7)));
    store.begin(&mut store.state.lock(), &commit).unwrap();
    let step = store.root().written;
    store.cover(1).unwrap();
    assert_eq!(store.root().written, step + 2, "they wait for the second");
    assert_eq!(store.state.lock().paths, 1);
    while store.state.lock().commits() {
        store.make_step(&mut store.state.lock(), || true).unwrap();
    }
    store.end(&mut store.state.lock(), Ok(())).unwrap();
    assert_eq!(store.get(119).unwrap(), 7);

    let all = store.forest.ring() + u64::from(store.forest.leaves());
    for _ in 0..all {
        store.commit_now(&pages([])).unwrap();
    }
    assert!(disk.open(false).unwrap().state.lock().map == store.state.lock().map);
    // One step is not enough for a detach if a page waits for the next one.
    let read = age(1, false)[0];
    store.get(read).unwrap();
    store.settle().unwrap();
    let state = store.state.lock();
    assert!(state.paths == 0 && state.read.is_empty());
}

/// What the disk is asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Prepare,
    Due,
    /// Runs of places that the disk was told will be read, one after the
    /// other: it may read them side by side, and which come together shows.
    Hints(u64),
    Read(u64, u64),
    /// The path of this leaf was read, from its root on.
    Path(u32),
    Write(u64, u64),
    Sync,
}

#[derive(Clone, Default)]
struct Trace(Arc<Mutex<Vec<Op>>>);

impl Trace {
    fn of(disk: &Disk) -> Self {
        let trace = Self::default();
        let seen = trace.0.clone();
        disk.backing.set_file_hook(Some(Arc::new(move |op| {
            let whole = |offset: u64, len: usize| {
                assert_eq!((offset % PAGE as u64, len % PAGE), (0, 0));
                (offset / PAGE as u64, (len / PAGE) as u64)
            };
            seen.lock().push(match op {
                FileOp::ReadAt { offset, len, .. } => {
                    let (page, pages) = whole(*offset, *len);
                    Op::Read(page, pages)
                }
                FileOp::WriteAt { offset, data, .. } => {
                    let (page, pages) = whole(*offset, data.len());
                    Op::Write(page, pages)
                }
                FileOp::SyncData { .. } => Op::Sync,
                FileOp::WillRead { .. } => Op::Hints(1),
                _ => panic!("another operation"),
            });
            Ok(())
        })));
        trace
    }

    /// Everything since the last call, when `step` was the last step, with
    /// the reads of one path as one.
    fn take(&self, forest: &Forest, step: &mut u64) -> Vec<Op> {
        let ops = std::mem::take(&mut *self.0.lock());
        let levels = forest.levels as usize;
        let mut out = Vec::new();
        let mut rest = &ops[..];
        while let Some(op) = rest.first() {
            let is_path = |leaf: &u32| {
                rest.len() >= levels
                    && (0..forest.levels).zip(rest).all(|(depth, op)| {
                        let (_, run) = forest.on_path(*leaf, depth, *step);
                        *op == Op::Read(run.start, run.end - run.start)
                    })
            };
            let path = match op {
                Op::Read(_, BUCKET) => (0..forest.leaves()).find(is_path),
                _ => None,
            };
            if let Some(leaf) = path {
                out.push(Op::Path(leaf));
                rest = &rest[levels..];
                continue;
            }
            let next = forest.run(0, *step as i64 + 1);
            if *op == Op::Write(next.start, next.end - next.start) {
                *step += 1;
            }
            match (out.last_mut(), op) {
                (Some(Op::Hints(count)), Op::Hints(1)) => *count += 1,
                _ => out.push(*op),
            }
            rest = &rest[1..];
        }
        out
    }
}

/// Pages of a bucket above the leaves, as a pattern.
const BUCKET: u64 = forest::BUCKET;

impl Beat for Trace {
    fn prepare(&self) -> bool {
        self.0.lock().push(Op::Prepare);
        true
    }

    fn due(&self) -> bool {
        self.0.lock().push(Op::Due);
        true
    }

    fn stop(&self) {}
}

/// One turn of a workload: a commit of at most eight pages, and as many
/// pages read as the last number says.
type Work = fn(&Oblivious, u64, u64);

/// How many pages are read in a turn: after more than eight, the step that
/// takes them up has no room for a commit.
fn reads(turn: u64) -> u64 {
    [8, 13, 3, 16][turn as usize % 4]
}

/// Read pages in one call. How many there are in each shows.
fn read_all(store: &Oblivious, ids: impl IntoIterator<Item = u64>) {
    let ids: Vec<Option<u64>> = ids.into_iter().map(Some).collect();
    store.read(&ids, &mut |_, _| {}).unwrap();
}

const WORKS: [Work; 6] = [
    // Nobody asks for anything: dummies alone.
    |store, _, reads| {
        store.commit_now(&pages([])).unwrap();
        store.cover(reads).unwrap();
    },
    // The same page over and over.
    |store, at, reads| {
        store.commit_now(&pages([(700, at as u8)])).unwrap();
        read_all(store, (0..reads).map(|_| 700));
    },
    // In order.
    |store, at, reads| {
        let from = at * 8 % (store.forest.logical - 16);
        store
            .commit_now(&pages((from..from + 8).map(|id| (id, at as u8))))
            .unwrap();
        read_all(store, from..from + reads);
    },
    // At random, and what was just written.
    |store, at, reads| {
        let mut rng = StdRng::seed_from_u64(at);
        let commit = random(store, &mut rng, 8);
        store.commit_now(&pages(commit.clone())).unwrap();
        let other = std::iter::repeat_with(|| rng.random_range(0..1000));
        read_all(store, commit.into_keys().chain(other).take(reads as usize));
    },
    // Two halves of the pages in turn, one of them eight times as often.
    |store, at, reads| {
        let from = if at % 9 == 0 { 800 } else { 0 };
        store
            .commit_now(&pages((0..at % 9).map(|id| (from + id * 90, 1))))
            .unwrap();
        read_all(store, (0..reads).map(|id| from + (at + id * 97) % 700));
    },
    // Some in memory, here or at the caller, some not.
    |store, at, reads| {
        store.commit_now(&pages([(at % 5, 1), (9, 9)])).unwrap();
        let some = [Some(9), None, Some(9), Some(at % 300), None, Some(300)];
        let some: Vec<Option<u64>> = some.into_iter().cycle().take(reads as usize).collect();
        store.read(&some, &mut |_, _| {}).unwrap();
    },
];

/// Run each workload for as many turns from the same container on, whose
/// last step is given with what an observer sees of them.
fn watch(turns: u64) -> (Forest, u64, [Vec<Op>; WORKS.len()]) {
    let (disk, image) = Disk::used();
    let store = disk.open(false).unwrap();
    let (forest, last) = (store.forest, store.root().written);
    let traces = std::thread::scope(|scope| {
        let image = &image;
        let run = |work: Work| {
            scope.spawn(move || {
                let disk = Disk::holding(image);
                let store = disk.open(true).unwrap();
                let trace = Trace::of(&disk);
                let mut step = store.root().written;
                let mut seen = Vec::new();
                for at in 0..turns {
                    work(&store, at, reads(at));
                    seen.extend(trace.take(&store.forest, &mut step));
                }
                seen
            })
        };
        WORKS.map(run).map(|worker| worker.join().unwrap())
    });
    (forest, last, traces)
}

/// The paths that were read after each step.
fn after_each_step(trace: &[Op]) -> Vec<Vec<u32>> {
    let mut steps = Vec::new();
    let mut syncs = 0;
    for op in trace {
        match op {
            Op::Sync => {
                syncs += 1;
                if syncs % 2 == 0 {
                    steps.push(Vec::new());
                }
            }
            Op::Path(leaf) => steps.last_mut().expect("a step before it").push(*leaf),
            _ => {}
        }
    }
    steps
}

/// Everything that is written, read and synced, and in which order, is one
/// and the same for six very different workloads that read and write as
/// many pages, but for the leaves of the paths that are read. The next test
/// is about those.
#[test]
fn only_the_leaves_of_paths_differ_between_workloads() {
    let turns = 100;
    let (forest, _, traces) = watch(turns);
    let shown = |trace: &[Op]| -> Vec<Op> {
        let shown = trace.iter().map(|op| match op {
            Op::Path(_) => Op::Path(0),
            op => *op,
        });
        shown.collect()
    };
    let expected = shown(&traces[0]);
    for (number, trace) in traces.iter().enumerate() {
        assert!(shown(trace) == expected, "workload {number}");
    }
    // Only the paths of one call come together, as many as fit before the
    // next step.
    let levels = u64::from(forest.levels);
    let hints = expected.iter().filter_map(|op| match op {
        Op::Hints(runs) => Some(runs / levels),
        _ => None,
    });
    let turn = |at| match at {
        at if at > 0 && reads(at - 1) > 8 => vec![1, 1, reads(at)],
        at => vec![1, reads(at)],
    };
    assert_eq!(
        hints.collect::<Vec<u64>>(),
        (0..turns).flat_map(turn).collect::<Vec<u64>>()
    );
    let expected: Vec<Op> = expected
        .into_iter()
        .filter(|op| !matches!(op, Op::Hints(_)))
        .collect();
    // What a turn is: a step or two with their roots, and the paths.
    let steps: Vec<u64> = after_each_step(&traces[0])
        .iter()
        .map(|paths| paths.len() as u64)
        .collect();
    let turn = |at| match at {
        0 => vec![reads(0)],
        at if reads(at - 1) > 8 => vec![0, reads(at)],
        at => vec![reads(at)],
    };
    assert_eq!(steps, (0..turns).flat_map(turn).collect::<Vec<u64>>());
    let mut rest = &expected[..];
    for (at, paths) in steps.into_iter().enumerate() {
        let whole = (2 * forest.levels + 3 + 4) as usize + paths as usize;
        let (step, after) = rest.split_at(whole);
        rest = after;
        let (moved, rest) = step.split_at(forest.levels as usize);
        let (written, rest) = rest.split_at(forest.levels as usize + 3);
        assert!(moved.iter().all(|op| matches!(op, Op::Read(..))), "{at}");
        assert!(written.iter().all(|op| matches!(op, Op::Write(..))), "{at}");
        let (root, read) = rest.split_at(4);
        assert!(
            matches!(root, [Op::Sync, Op::Write(_, 1), Op::Write(_, 1), Op::Sync]),
            "{at}: {root:?}"
        );
        assert_eq!(read, vec![Op::Path(0); paths as usize]);
    }
    assert!(rest.is_empty());
}

/// Pearson's statistic of `counts` against `expected` parts of all, as the
/// normal deviate that is as unlikely (Wilson and Hilferty, 1931): with two
/// parts, nine standard deviations above the mean are nothing unusual.
fn excess(counts: &[u64], expected: &[f64]) -> f64 {
    let all: u64 = counts.iter().sum();
    let whole: f64 = expected.iter().sum();
    let parts = counts.iter().zip(expected).map(|(count, part)| {
        let expected = part / whole * all as f64;
        assert!(expected > 5.0, "too few for the test");
        (*count as f64 - expected).powi(2) / expected
    });
    let freedom = counts.len() as f64 - 1.0;
    let variance = 2.0 / (9.0 * freedom);
    ((parts.sum::<f64>() / freedom).cbrt() - (1.0 - variance)) / variance.sqrt()
}

/// Whatever is read, the leaves of the paths are uniform and say nothing of
/// each other, near or far, nor of the paths that the steps before replaced.
/// An implementation that reads a page twice from the same path, does not
/// read what is in memory, or gives a page a leaf that depends on anything
/// fails here.
#[test]
fn the_leaves_of_paths_are_as_random_as_dummies() {
    let turns = 2000;
    let (forest, last, traces) = watch(turns);
    let leaves = forest.leaves();
    // Fewer than one of 10^9 true random sequences is beyond this in one of
    // the comparisons.
    const LIMIT: f64 = 6.5;
    for (number, trace) in traces.iter().enumerate() {
        let steps = after_each_step(trace);
        let read = steps.concat();
        assert_eq!(read.len() as u64, 10 * turns);
        let judge = |what: &str, counts: &[u64], expected: &[f64]| {
            let excess = excess(counts, expected);
            assert!(excess < LIMIT, "workload {number}, {what}: {excess}");
        };
        let mut single = vec![0; leaves as usize];
        for leaf in &read {
            single[*leaf as usize] += 1;
        }
        judge("leaves", &single, &vec![1.0; leaves as usize]);
        // Pairs of leaves some reads apart: the same page is read again
        // after 1, 5, 8, or more.
        for lag in [1, 2, 3, 5, 8, 9, 16, 40, 72, 700, 1500] {
            let mut pairs = vec![0; 64];
            let mut same = [0, 0];
            for (one, other) in read.iter().zip(&read[lag..]) {
                pairs[(one % 8 * 8 + other % 8) as usize] += 1;
                same[usize::from(one == other)] += 1;
            }
            judge(&format!("pairs {lag} apart"), &pairs, &[1.0; 64]);
            let expected = [f64::from(leaves) - 1.0, 1.0];
            judge(&format!("repeated after {lag}"), &same, &expected);
        }
        // How much of its path the last step replaced.
        let mut shared = vec![0; forest.levels as usize];
        for (paths, step) in steps.iter().zip(last + 1..) {
            for leaf in paths {
                shared[forest.reach(*leaf, step).1 as usize] += 1;
            }
        }
        let mut expected = vec![0.0; forest.levels as usize];
        for leaf in 0..leaves {
            expected[forest.reach(leaf, 1).1 as usize] += 1.0;
        }
        judge("paths of steps", &shared, &expected);
    }
}

/// The pages that wait in memory for room in the trees are few, far from
/// what would stop the container, also where every page is used that there
/// is, the same ones over and over, or as many as possible at once.
#[test]
fn the_stash_stays_small() {
    let (disk, image) = Disk::used();
    drop(disk);
    std::thread::scope(|scope| {
        for work in 0..4 {
            let image = &image;
            scope.spawn(move || {
                let disk = Disk::holding(image);
                let store = disk.open(true).unwrap();
                let logical = store.forest.logical;
                let mut most = 0;
                for at in 0..3000 {
                    let from = match work {
                        0 => at * 8,
                        1 => 0,
                        2 => at % 2 * 200,
                        _ => at * 1009,
                    };
                    let ids = (0..8).map(|id| (from + id) % logical);
                    store
                        .commit_now(&pages(ids.clone().map(|id| (id, 1))))
                        .unwrap();
                    read_all(&store, ids.map(|id| (id + 16) % logical));
                    most = most.max(store.state.lock().stash.len());
                }
                // Measured: 3 to 5.
                assert!(most < 20, "workload {work}: {most}");
            });
        }
    });
}

/// A step whose stash has no room for what its buckets do not take fails and
/// changes nothing. No page is left out.
#[test]
fn a_full_stash_fails_the_step() {
    let (disk, _) = Disk::used();
    let store = disk.open(true).unwrap();
    let most = store.forest.stash + store.forest.step_pages();
    let (before, held) = {
        let mut state = store.state.lock();
        let before = state.stash.len();
        let more = (0..most).map(|id| Held {
            id,
            entry: state.map[id as usize],
            data: Arc::new(Data::zeroed()),
        });
        let more: Vec<Held> = more.collect();
        state.stash.extend(more);
        (before, state.stash.len())
    };
    let (root, image) = (store.root(), disk.image());
    let error = store.commit_now(&pages([(1, 1)])).unwrap_err();
    assert!(
        matches!(&error, Failed::Io(error) if error.to_string().contains("stash is full")),
        "{error:?}"
    );
    assert_eq!(store.root(), root);
    assert_eq!(store.state.lock().stash.len(), held);
    assert!(disk.image() == image);
    store.state.lock().stash.truncate(before);
    store.commit_now(&pages([(1, 1)])).unwrap();
    assert_eq!(store.get(1).unwrap(), 1);
}

/// The map that the descriptors tell is the one in memory, after commits of
/// every size and reads, and with any one of the copies damaged.
#[test]
fn the_map_on_disk_is_the_map_in_memory() {
    let (disk, store) = Disk::with_container();
    let mut rng = StdRng::seed_from_u64(1);
    let mut model = BTreeMap::new();
    let most = store.root().shape.group_pages();
    let mut commits = 0;
    while store.root().written < 3 * store.forest.ring() {
        let commit = random(&store, &mut rng, most);
        model.extend(commit.clone());
        store.commit_now(&pages(commit)).unwrap();
        commits += 1;
        for _ in 0..rng.random_range(0..40) {
            let (id, value) = model
                .range(rng.random_range(0..store.forest.logical)..)
                .next()
                .unwrap_or((&0, &0));
            if model.contains_key(id) {
                assert_eq!(store.get(*id).unwrap(), *value);
            }
        }
        let step = store.root().written;
        let context = format!("step {step}");
        let map = store.state.lock().map.clone();
        let same = |context: &str| {
            assert!(
                disk.open(false).unwrap().state.lock().map == map,
                "{context}"
            );
        };
        same(&context);
        let first = step.saturating_sub(store.forest.slices).max(1);
        let damaged = store.forest.descriptors(rng.random_range(first..=step));
        let damaged = damaged[rng.random_range(0..2)];
        disk.flip(damaged);
        same(&format!("{context}, {damaged} damaged"));
        disk.flip(damaged);
    }
    assert!(commits > 5, "{commits}");
    check(&store, &model, "at the end");
    store.settle().unwrap();
    check(&disk.open(true).unwrap(), &model, "reopened");
}

/// The disk fails, then works again: whichever operation it was, nothing of
/// the last state is lost, later commits take effect, and what a restart
/// finds is what was read before it.
#[test]
fn commits_go_on_after_any_failed_operation() {
    let (disk, store) = Disk::with_container();
    let mut rng = StdRng::seed_from_u64(9);
    let mut model = BTreeMap::new();
    let mut failures = 0;
    for round in 0..120u64 {
        let commit = random(&store, &mut rng, 30);
        let left = Mutex::new(rng.random_range(0..80));
        disk.backing.set_file_hook(Some(Arc::new(move |_| {
            let mut left = left.lock();
            *left -= 1;
            match *left {
                -1 => Err(io::Error::other("the disk fails once")),
                _ => Ok(()),
            }
        })));
        let result = store.commit_now(&pages(commit.clone()));
        disk.backing.set_file_hook(None);
        if result.is_err() {
            failures += 1;
            let whole = |(id, value): (&u64, &u8)| store.get(*id).ok() == Some(*value);
            if !commit.is_empty() && commit.iter().all(whole) {
                model.extend(commit.clone());
            }
            check(&store, &model, &format!("round {round}, failed"));
            // As a caller does: the same pages again.
            store.commit_now(&pages(commit.clone())).unwrap();
        }
        model.extend(commit);
        if round % 10 == 0 {
            check(&store, &model, &format!("round {round}"));
            let reopened = disk.open(false).unwrap();
            assert!(reopened.state.lock().map == store.state.lock().map);
        }
    }
    assert!(failures > 45, "{failures}");
}

/// A container that lost power, and what it may hold then.
struct Cut {
    base: Vec<u8>,
    /// Before the commit that is cut, and after it.
    models: [BTreeMap<u64, u8>; 2],
}

const CHANGED: Range<u64> = 100..140;

impl Cut {
    fn new() -> Self {
        let (disk, base) = Disk::used();
        let logical = disk.open(false).unwrap().forest.logical;
        let before: BTreeMap<u64, u8> =
            (0..logical).step_by(13).map(|id| (id, first(id))).collect();
        let mut after = before.clone();
        after.extend(CHANGED.map(|id| (id, 252)));
        let mut before = before;
        before.extend(CHANGED.map(|id| (id, first(id))));
        Self {
            base,
            models: [before, after],
        }
    }

    fn content(&self) -> Arc<Pages> {
        pages(CHANGED.map(|id| (id, 252)))
    }

    /// Commit [`Self::content`] and read a little before and after it.
    fn work(&self, store: &Oblivious, paced: bool) -> Result<(), Failed> {
        if paced {
            let steps = Steps::Paced {
                batches: 2,
                beat: &Trace::default(),
            };
            store.commit(&self.content(), &steps)?;
            store.read_ahead(2)?;
            return Ok(());
        }
        read_all_of(store, 0..9)?;
        store.commit(&self.content(), &Steps::One)?;
        read_all_of(store, 30..50)?;
        Ok(())
    }

    /// Whether the commit is there. All of it is, or nothing.
    fn check(&self, store: &Oblivious, context: &str) -> bool {
        let is_after = store.get(CHANGED.start).unwrap() == 252;
        check(store, &self.models[usize::from(is_after)], context);
        is_after
    }
}

fn read_all_of(store: &Oblivious, ids: Range<u64>) -> io::Result<()> {
    for id in ids {
        store.get(id)?;
    }
    Ok(())
}

/// The machine dies or loses power at any operation of a commit of several
/// steps and of the reads around it: what is there afterwards is the state
/// before the commit or after it, and the latter if it was acknowledged.
/// Neither the loss of the root that was being written nor its damage later
/// is taken for the loss of a commit.
#[test]
fn a_commit_cut_anywhere_is_whole_or_not_there() {
    let cut = Cut::new();
    std::thread::scope(|scope| {
        for (paced, part) in [(false, 0), (false, 1), (true, 0), (true, 1)] {
            let cut = &cut;
            scope.spawn(move || cut_everywhere(cut, paced, part));
        }
    });
}

fn cut_everywhere(cut: &Cut, paced: bool, part: usize) {
    let total = cut.base.len() as u64 / PAGE as u64;
    let whole = Disk::machine(&cut.base);
    let store = Disk::on(&whole).open(true).unwrap();
    let count = sweep::count_operations(&[&whole], || cut.work(&store, paced).unwrap());
    for at in (part..=count).step_by(2) {
        for how in [None, Some(0), Some(at as u64 + 1)] {
            // In turn, for the time it takes.
            if (at / 2 + usize::from(how.is_some())) % 3 == 1 {
                continue;
            }
            let context = format!("paced {paced}, cut {at} of {count}, {how:?}");
            let machine = Disk::machine(&cut.base);
            let store = Disk::on(&machine).open(true).unwrap();
            sweep::die_at(&[&machine], at);
            let done = cut.work(&store, paced).is_ok();
            drop(store);
            sweep::heal(&[&machine]);
            if let Some(seed) = how {
                sweep::power_loss(&[&machine], seed);
            }
            let disk = Disk::on(&machine);
            let roots = root::load(&*disk.file, &*disk.root_cipher).unwrap();
            if roots.before.is_some() {
                disk.flip_roots(roots.current.commit, total);
                let older = disk
                    .open(false)
                    .unwrap_or_else(|error| panic!("{context}, root damaged: {error}"));
                let found = cut.check(&older, &format!("{context}, root damaged"));
                assert!(!done || found, "{context}");
                disk.flip_roots(roots.current.commit, total);
            }

            let store = disk
                .open(true)
                .unwrap_or_else(|error| panic!("{context}: {error}"));
            let found = cut.check(&store, &context);
            assert!(!done || found, "{context}");
            store.commit_now(&pages([(1000, 3)])).unwrap();
            drop(store);
            sweep::power_loss(&[&machine], 0);
            let store = Disk::on(&machine).open(true).unwrap();
            assert_eq!(cut.check(&store, &format!("{context}, later")), found);
            assert_eq!(store.get(1000).unwrap(), 3);
        }
    }
}

/// A machine that lost power loses it again at any operation of the next
/// attach and the first commit after it, with half of every page torn that
/// was not synced. No tear makes the container unusable or takes a commit
/// back that the attach before had found.
#[test]
fn it_survives_one_power_loss_after_the_other() {
    let cut = Cut::new();
    let lose_power = |machine: &CrashableBacking| {
        sweep::heal(&[machine]);
        let image = || Disk::on(machine).image();
        let mut torn = image();
        machine.crash_all_lost();
        let halves = image();
        let halves = halves.chunks(PAGE / 2).skip(1).step_by(2);
        for (torn, old) in torn.chunks_mut(PAGE / 2).skip(1).step_by(2).zip(halves) {
            torn.copy_from_slice(old);
        }
        torn
    };
    let whole = Disk::machine(&cut.base);
    let store = Disk::on(&whole).open(true).unwrap();
    let count = sweep::count_operations(&[&whole], || {
        cut.work(&store, true).unwrap();
    });
    std::thread::scope(|scope| {
        for part in 0..4 {
            let (cut, lose_power) = (&cut, &lose_power);
            scope.spawn(move || {
                for at in (part..count).step_by(4 * 3) {
                    let machine = Disk::machine(&cut.base);
                    let store = Disk::on(&machine).open(true).unwrap();
                    sweep::die_at(&[&machine], at);
                    assert!(cut.work(&store, true).is_err());
                    drop(store);
                    let left = lose_power(&machine);
                    for second in (at % 5..60).step_by(5) {
                        let context = format!("cut {at} and {second}");
                        let machine = Disk::machine(&left);
                        let again = Disk::on(&machine);
                        sweep::die_at(&[&machine], second);
                        let mut found = None;
                        if let Ok(store) = again.open(true) {
                            found = store.get(CHANGED.start).ok();
                            let _ = store.commit_now(&pages([(1000, 3)]));
                        }
                        let machine = Disk::machine(&lose_power(&machine));
                        let store = Disk::on(&machine)
                            .open(true)
                            .unwrap_or_else(|error| panic!("{context}: {error}"));
                        let is_after = cut.check(&store, &context);
                        assert!(found != Some(252) || is_after, "{context}");
                        store.commit_now(&pages([(1002, 4)])).unwrap();
                        cut.check(&Disk::on(&machine).open(true).unwrap(), &context);
                    }
                }
            });
        }
    });
}

/// A page that is damaged costs that page alone, however long the container
/// is used on, until it is written again.
#[test]
fn a_damaged_page_costs_no_other_one() {
    let (disk, _) = Disk::used();
    let store = disk.open(true).unwrap();
    let tables = store.tables;
    let mut lost = Vec::new();
    for id in (tables..store.forest.logical).step_by(97) {
        if let Some(place) = store.place(id) {
            disk.flip(place);
            lost.push(id);
        }
    }
    assert!(lost.len() > 5);
    let check = |context: &str| {
        for id in (tables..store.forest.logical)
            .step_by(5)
            .chain(lost.clone())
        {
            match store.get(id) {
                Ok(value) => assert_eq!(value, first(id), "{context}: page {id}"),
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                    assert!(lost.contains(&id), "{context}: page {id}: {error}");
                }
            }
        }
        for id in &lost {
            assert!(store.get(*id).is_err(), "{context}: page {id}");
        }
    };
    check("at once");
    for _ in 0..2 * store.forest.leaves() {
        store.commit_now(&pages([])).unwrap();
    }
    check("long after");
    let repaired = lost.iter().map(|id| (*id, first(*id)));
    store.commit_now(&pages(repaired)).unwrap();
    for id in lost {
        assert_eq!(store.get(id).unwrap(), first(id));
    }
}

/// An authentic page is accepted only where it was put, by the step that put
/// it there: not in another place, and not as it was before.
#[test]
fn a_page_of_another_place_or_step_is_refused() {
    let (disk, before) = Disk::used();
    let bytes = |image: &[u8], page: u64| image[page as usize * PAGE..][..PAGE].to_vec();
    let store = disk.open(true).unwrap();
    for _ in 0..2 * store.forest.leaves() {
        store.commit_now(&pages([])).unwrap();
    }
    store.settle().unwrap();
    let after = disk.image();
    let store = disk.open(false).unwrap();
    let place = |id: &u64| store.place(*id);
    let mut found = (store.tables..).filter(|id| place(id).is_some());
    let (one, other) = (found.next().unwrap(), found.next().unwrap());
    let (at, elsewhere) = (place(&one).unwrap(), place(&other).unwrap());
    assert_eq!(store.get(one).unwrap(), first(one));
    for (from, page) in [(&after, elsewhere), (&before, at), (&before, elsewhere)] {
        disk.put(at, &bytes(from, page));
        let error = store.get(one).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        assert_eq!(store.get(other).unwrap(), first(other));
    }
    disk.put(at, &bytes(&after, at));
    assert_eq!(store.get(one).unwrap(), first(one));

    // One of this place and step that no writer puts there is not passed
    // over as if it were empty.
    let mut frame = bytes(&after, at);
    let (label, data) = page::open(&*store.cipher, at, &mut frame).unwrap();
    let data = Data(*data);
    for (kind, id) in [
        (Kind::Descriptor, label.id),
        (Kind::Data, store.forest.logical),
    ] {
        let mut frame = vec![0; PAGE];
        let label = Label { kind, id, ..label };
        page::seal(&*store.cipher, at, label, &data.0, &mut frame).unwrap();
        disk.put(at, &frame);
        let error = store.get(one).unwrap_err();
        assert!(error.to_string().contains("another kind"), "{error}");
    }
}

/// The container's own tables are in the caller's memory, so one that is
/// damaged is asked for, not given up: without it no attach would find any
/// file again.
#[test]
fn a_damaged_table_is_asked_for_again() {
    let (disk, _) = Disk::used();
    let store = disk.open(true).unwrap();
    // In the trees, not in the stash.
    let (table, place) = (0..store.tables)
        .find_map(|id| Some((id, store.place(id)?)))
        .unwrap();
    disk.flip(place);
    let mut asked = 0;
    for _ in 0..2 * store.forest.leaves() {
        match store.commit_now(&pages([])) {
            Ok(()) => {}
            Err(Failed::Needs(tables)) => {
                assert!(tables.contains(&table), "{tables:?}");
                // A commit that fails after its first step does not count.
                let content = pages(tables.iter().copied().chain(200..210).map(|id| (id, 8)));
                let syncs = AtomicUsize::new(0);
                disk.backing.set_file_hook(Some(Arc::new(move |op| {
                    let is_sync = matches!(op, FileOp::SyncData { .. });
                    match is_sync && syncs.fetch_add(1, Ordering::Relaxed) == 2 {
                        true => Err(io::Error::other("the third sync fails")),
                        false => Ok(()),
                    }
                })));
                let step = store.root().written;
                assert!(matches!(store.commit_now(&content), Err(Failed::Io(_))));
                disk.backing.set_file_hook(None);
                assert_eq!(store.root().written, step + 1);
                assert!(store.state.lock().pending.is_empty());
                match store.commit_now(&pages([])) {
                    Err(Failed::Needs(again)) => assert_eq!(again, tables),
                    result => panic!("{result:?}"),
                }
                store.commit_now(&content).unwrap();
                asked += 1;
            }
            Err(error) => panic!("{error:?}"),
        }
    }
    assert_eq!(asked, 1);
    assert_eq!(store.get(table).unwrap(), 8);
    store.settle().unwrap();
    assert_eq!(disk.open(true).unwrap().get(table).unwrap(), 8);
}

/// Steps that reads make, and the last one of a detach, lose a damaged table
/// as well, and nobody commits after them. The detach does.
#[test]
fn a_detach_writes_a_table_again_that_a_read_lost() {
    let (disk, _) = Disk::used();
    let store = disk.open(true).unwrap();
    let (table, place) = (0..store.tables)
        .find_map(|id| Some((id, store.place(id)?)))
        .unwrap();
    disk.flip(place);
    while store.state.lock().lost.is_empty() {
        store.cover(1).unwrap();
    }
    for _ in 0..2 {
        match store.settle() {
            Err(Failed::Needs(tables)) => assert_eq!(tables, [table]),
            result => panic!("{result:?}"),
        }
    }
    store.commit_now(&pages([(table, 8)])).unwrap();
    store.settle().unwrap();
    assert_eq!(disk.open(true).unwrap().get(table).unwrap(), 8);
}

/// The same for a whole container, which has its tables in memory: whatever
/// was only read is there again after the detach.
#[test]
fn a_container_that_was_only_read_survives_a_damaged_table() {
    use crate::container::ContainerBacking;
    use crate::plan::Need;
    for released in [true, false] {
        let backing = Arc::new(MemBacking::new());
        let whole: Arc<dyn Backing> = backing.clone();
        let keys = FakeContainerKeys(5);
        let need = Need {
            files: 30,
            chunks: 12,
        };
        let layout = Layout::Oblivious { batch_pages: 8 };
        let shape = Shape::for_need(layout, need, 64 * DATA as u64, None).unwrap();
        ContainerBacking::create(&whole, &keys, shape, ID, |container| {
            let file = container.open("file", true)?;
            file.write_at(0, &[1; 60 * DATA])?;
            file.sync_data()
        })
        .unwrap();
        let container = ContainerBacking::open(&whole, &keys).unwrap();
        let file = container.open("file", false).unwrap();
        let mut page = [0; DATA];
        let mut read = |count: u64| {
            for at in 0..count {
                file.read_at(at * 7 % 60 * DATA as u64, &mut page).unwrap();
                assert_eq!(page, [1; DATA]);
            }
        };
        read(40);
        // What a step of these reads left on the disk.
        let disk = Disk {
            file: backing.open("container", false).unwrap(),
            ..Disk::new()
        };
        let seen = disk.open(false).unwrap();
        let place = (0..seen.tables).find_map(|id| seen.place(id)).unwrap();
        disk.flip(place);
        // Until each place that held anything then was replaced.
        read(16 * u64::from(seen.forest.leaves()) + 16);
        file.sync_data().unwrap();
        let left = released.then(|| {
            container.release_writer().unwrap();
            disk.image()
        });
        drop((file, container));
        if let Some(left) = left {
            assert!(disk.image() == left, "it is changed after its release");
        }
        let container = ContainerBacking::open(&whole, &keys).unwrap();
        let file = container.open("file", false).unwrap();
        file.read_at(0, &mut page).unwrap();
        assert_eq!(page, [1; DATA]);
    }
}

/// A commit has its new content in memory until it is over: what one of its
/// steps has written and the disk has damaged when the next one moves it is
/// written again, not given up in a commit that succeeds.
#[test]
fn what_a_commit_writes_is_not_lost_before_its_end() {
    let (disk, image) = Disk::used();
    for reads in [0, 9] {
        disk.put(0, &image);
        let store = disk.open(true).unwrap();
        // Tables and data.
        let ids: Vec<u64> = (0..store.tables).chain(200..260).collect();
        let content = pages(ids.iter().map(|id| (*id, 252)));
        store.begin(&mut store.state.lock(), &content).unwrap();
        let mut damaged = Vec::new();
        loop {
            store.make_step(&mut store.state.lock(), || true).unwrap();
            let step = store.root().written;
            if !store.state.lock().commits() {
                break;
            }
            // The next step replaces the buckets at the roots of the trees.
            for place in store.forest.run(0, step as i64) {
                let mut frame = vec![0; PAGE];
                let at = place * PAGE as u64;
                store.file.read_at(at, &mut frame).unwrap();
                let page = store.open_page(place, step, &mut frame).unwrap();
                let (label, origin, _) = page.unwrap();
                let entry = store.state.lock().pending.get(&label.id).copied();
                if entry.is_some_and(|entry| entry.version == origin.version) {
                    disk.flip(place);
                    damaged.push(label.id);
                }
            }
            // It may be a read that makes it.
            store.cover(reads).unwrap();
        }
        store.end(&mut store.state.lock(), Ok(())).unwrap();
        assert!(damaged.len() > 2, "{damaged:?}");
        for id in ids {
            assert_eq!(store.get(id).unwrap(), 252, "page {id} of {damaged:?}");
        }
        store.settle().unwrap();
    }
}

/// A page that the disk reads wrongly once, or not at all for a while, is
/// not given up for it.
#[test]
fn a_page_read_wrongly_once_is_not_lost() {
    let (disk, _) = Disk::used();
    let store = disk.open(true).unwrap();
    let wrong = Arc::new(Mutex::new(StdRng::seed_from_u64(4)));
    let last = Arc::new(Mutex::new(0));
    // Now and then a read fails as one of a bad sector does.
    disk.backing.set_file_hook(Some(Arc::new(move |op| {
        if let FileOp::ReadAt { offset, .. } = op {
            let mut last = last.lock();
            if *last != *offset && wrong.lock().random_range(0..40) == 0 {
                *last = *offset;
                return Err(io::Error::from_raw_os_error(5));
            }
        }
        Ok(())
    })));
    for at in 0..2 * u64::from(store.forest.leaves()) {
        let id = at * 31 % store.forest.logical;
        match store.commit_now(&pages([])) {
            Ok(()) | Err(Failed::Io(_)) => {}
            Err(error) => panic!("{error:?}"),
        }
        if let Ok(value) = store.get(id) {
            assert_eq!(value, first(id));
        }
    }
    disk.backing.set_file_hook(None);
    let all = (0..store.forest.logical).map(|id| (id, first(id)));
    check(&store, &all.collect(), "at the end");
}

/// The last pages that were read before a detach are read from other paths
/// after the next attach. After a crash, they are not.
#[test]
fn a_detach_leaves_no_path_to_be_read_again() {
    let (disk, image) = Disk::used();
    let ids = 200..216;
    let paths = |disk: &Disk, store: &Oblivious| {
        let trace = Trace::of(disk);
        read_all(store, ids.clone());
        disk.backing.set_file_hook(None);
        let mut step = store.root().written;
        let mut seen = trace.take(&store.forest, &mut step);
        seen.retain(|op| matches!(op, Op::Path(_)));
        seen
    };
    for settled in [true, false] {
        disk.put(0, &image);
        let store = disk.open(true).unwrap();
        let first = paths(&disk, &store);
        assert_eq!(first.len(), 16);
        let written = store.root().written;
        if settled {
            store.settle().unwrap();
            // Nothing is written or read after that.
            let trace = Trace::of(&disk);
            store.settle().unwrap();
            store.get(1).unwrap_err();
            store.cover(1).unwrap_err();
            store.commit_now(&pages([(1, 1)])).unwrap_err();
            assert_eq!(trace.0.lock()[..], []);
            disk.backing.set_file_hook(None);
        }
        assert_eq!(store.root().written, written + u64::from(settled));
        drop(store);
        let again = paths(&disk, &disk.open(true).unwrap());
        let same = first.iter().zip(&again).filter(|(one, two)| one == two);
        let same = same.count();
        assert!(if settled { same < 4 } else { same == 16 }, "{same}");
    }
}

/// With both copies of the root before the last gone, a step after the last
/// could be missing. What its places hold of earlier steps shows that there
/// was none, and the attach leaves two generations of roots again.
#[test]
fn a_missing_root_is_told_from_a_missing_step() {
    let (disk, image) = Disk::used();
    let total = image.len() as u64 / PAGE as u64;
    let last = disk.open(false).unwrap().root();
    let lose = |commit: u64| disk.flip_roots(commit, total);
    lose(last.commit - 1);
    let store = disk.open(true).unwrap();
    assert_eq!(store.root(), last);
    drop(store);
    let roots = root::load(&*disk.file, &*disk.root_cipher).unwrap();
    assert!(roots.before.is_some());
    // It is the one it was: without the last one, the container is there as
    // it was before, or the last step is found again.
    lose(last.commit);
    let store = disk.open(true).unwrap();
    assert_eq!(store.root(), last);
    drop(store);

    // The last step and its root are damaged: that is not taken for the
    // state before it.
    lose(last.commit);
    let store = Disk::holding(&image).open(false).unwrap();
    for place in store.places(last.written) {
        disk.flip(place.start);
        let error = disk.open(true).err().unwrap();
        assert!(
            error.to_string().contains("was made and is damaged"),
            "{error}"
        );
        disk.flip(place.start);
    }
}

/// What is left of an earlier attempt at a step, in one place, is not taken
/// for a part of the step, neither without its root nor with it.
#[test]
fn two_attempts_at_a_step_are_not_taken_for_one() {
    let (_, image) = Disk::used();
    let total = image.len() as u64 / PAGE as u64;
    let attempts = [(); 2].map(|()| {
        let disk = Disk::holding(&image);
        let store = disk.open(true).unwrap();
        store.commit_now(&pages([])).unwrap();
        (disk, store)
    });
    let [(earlier, _), (disk, store)] = attempts;
    let (last, bytes) = (store.root(), earlier.image());
    let left = |place: u64| &bytes[place as usize * PAGE..][..PAGE];
    let now = disk.image();
    disk.flip_roots(last.commit, total);
    assert_eq!(disk.open(false).unwrap().root(), last, "a whole one is");
    for places in store.places(last.written) {
        let place = places.start;
        disk.put(place, left(place));
        let error = disk.open(false).err().unwrap();
        assert!(error.to_string().contains("is damaged"), "{error}");
        disk.put(place, &now[place as usize * PAGE..][..PAGE]);
    }

    disk.put(0, &now);
    assert_eq!(disk.open(false).unwrap().root(), last);
    for place in store.forest.descriptors(last.written) {
        disk.put(place, left(place));
    }
    let error = disk.open(false).err().unwrap();
    assert!(error.to_string().contains("is another one"), "{error}");
}

/// A step that is found again may be in the page cache only: its sync failed,
/// and the kernel holds its pages for clean ones. A root names it no sooner
/// than all of it was written once more.
#[test]
fn a_step_found_again_is_durable_before_its_root() {
    let (_, image) = Disk::used();
    let content = pages((100..108).map(|id| (id, 252)));
    let left = || {
        let machine = Disk::machine(&image);
        let disk = Disk::on(&machine);
        let store = disk.open(true).unwrap();
        let last = store.root();
        disk.flip_roots(last.commit - 1, last.shape.total_pages);
        disk.file.sync_data().unwrap();
        machine.set_fault_hook(Some(Arc::new(|op| {
            matches!(op, FaultOp::SyncData { .. }).then(|| io::Error::other("no sync"))
        })));
        assert!(store.commit_now(&content).is_err());
        machine.set_fault_hook(None);
        (machine, last.written)
    };
    let (machine, _) = left();
    let count = sweep::count_operations(&[&machine], || {
        Disk::on(&machine).open(true).unwrap();
    });
    // The last operations are the writes and the sync of the root.
    for (cut, seed) in (count - 6..=count).flat_map(|cut| (0..4).map(move |seed| (cut, seed))) {
        let (machine, written) = left();
        sweep::die_at(&[&machine], cut);
        let opened = Disk::on(&machine).open(true);
        assert_eq!(opened.is_ok(), cut == count);
        sweep::heal(&[&machine]);
        sweep::power_loss(&[&machine], seed);
        let context = format!("cut {cut} of {count}, power loss {seed}");
        let store = Disk::on(&machine).open(true);
        let store = store.unwrap_or_else(|error| panic!("{context}: {error}"));
        let is_there = store.root().written == written + 1;
        assert!(is_there || opened.is_err(), "{context}");
        for id in 0..store.forest.logical {
            let expected = match is_there && content.contains_key(&id) {
                true => 252,
                false => first(id),
            };
            assert_eq!(store.get(id).unwrap(), expected, "{context}: page {id}");
        }
    }
}

/// What this thread has allocated and not freed, and the most of it.
struct Counting;

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static MOST: Cell<isize> = const { Cell::new(0) };
}

fn count(change: isize) {
    let live = LIVE.get() + change;
    LIVE.set(live);
    MOST.set(MOST.get().max(live));
}

// SAFETY: every call goes to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, block: Block) -> *mut u8 {
        count(block.size() as isize);
        unsafe { System.alloc(block) }
    }

    unsafe fn alloc_zeroed(&self, block: Block) -> *mut u8 {
        count(block.size() as isize);
        unsafe { System.alloc_zeroed(block) }
    }

    unsafe fn dealloc(&self, address: *mut u8, block: Block) {
        count(-(block.size() as isize));
        unsafe { System.dealloc(address, block) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// A file that takes memory only for the pages that were written. On a disk,
/// not every filesystem leaves out the others of a large one.
#[derive(Default)]
struct Sparse {
    pages: Mutex<BTreeMap<u64, Vec<u8>>>,
    len: AtomicU64,
}

impl BackingFile for Sparse {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        assert!(offset + buf.len() as u64 <= self.len()?);
        let pages = self.pages.lock();
        for (page, buf) in (offset / PAGE as u64..).zip(buf.chunks_mut(PAGE)) {
            match pages.get(&page) {
                Some(bytes) => buf.copy_from_slice(bytes),
                None => buf.fill(0),
            }
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        assert_eq!((offset % PAGE as u64, data.len() % PAGE), (0, 0));
        assert!(offset + data.len() as u64 <= self.len()?);
        let bytes = data.chunks(PAGE).map(<[u8]>::to_vec);
        let pages = (offset / PAGE as u64..).zip(bytes);
        self.pages.lock().extend(pages);
        Ok(())
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        self.len.store(len, Ordering::Relaxed);
        Ok(())
    }

    fn len(&self) -> io::Result<u64> {
        Ok(self.len.load(Ordering::Relaxed))
    }

    fn sync_data(&self) -> io::Result<()> {
        Ok(())
    }

    fn sync_all(&self) -> io::Result<()> {
        Ok(())
    }
}

/// In a large container, the map is nearly all that it holds in memory, and
/// an attach reads it: at no time is it there twice.
#[test]
fn an_attach_needs_no_more_memory_than_the_container() {
    let layout = Layout::Oblivious { batch_pages: 8 };
    // 32 GiB, of which nothing was written.
    let shape = Shape::divide(layout, 8 << 20, 64, 30).unwrap();
    let disk = Disk {
        file: Arc::new(Sparse::default()),
        ..Disk::new()
    };
    disk.file.set_len(shape.total_bytes()).unwrap();
    let root = Root {
        id: ID,
        shape,
        commit: 0,
        group: [0; 16],
        group_size: 0,
        written: 0,
    };
    let (root_cipher, cipher) = (disk.root_cipher.clone(), disk.cipher.clone());
    let store = Oblivious::create(disk.file.clone(), root_cipher, cipher, root).unwrap();
    let ids = [0, 1, shape.logical_pages() - 1];
    store.commit_now(&pages(ids.map(|id| (id, 7)))).unwrap();
    drop(store);

    let before = LIVE.get();
    MOST.set(before);
    let store = disk.open(true).unwrap();
    let most = (MOST.get() - before) as u64;
    let (map, bound) = (8 * shape.logical_pages(), shape.memory_bound(false, 1));
    assert!(2 * map > bound, "the map has {map} of {bound} bytes");
    assert!((map..bound).contains(&most), "{most} of {bound} bytes");
    for id in ids {
        assert_eq!(store.get(id).unwrap(), 7);
    }
}

/// A paced container and somebody who reads from it: whoever `reads` wait
/// for the beats that `commit` makes.
fn while_reading<T: Send>(
    store: &Oblivious,
    ids: &[u64],
    commit: impl FnOnce() -> T,
) -> (T, Vec<io::Result<u8>>) {
    std::thread::scope(|scope| {
        let readers: Vec<_> = ids
            .iter()
            .map(|id| scope.spawn(move || store.get(*id)))
            .collect();
        while store.desk.queue.lock().wanted.len() < ids.len() {
            std::thread::yield_now();
        }
        let done = commit();
        // Whoever is not answered never will be.
        store.end_pace();
        assert!(store.desk.queue.lock().wanted.is_empty());
        let answers = readers.into_iter().map(|reader| reader.join().unwrap());
        let answers = answers.collect();
        *store.desk.queue.lock() = Queue {
            paced: true,
            ..Queue::default()
        };
        (done, answers)
    })
}

/// Every step of a paced container does the same as any other one, at the
/// same time, but for the leaves of the paths that it reads: whether nobody
/// uses the container, it is read, or pages are committed, a few or as many
/// as there can be.
#[test]
fn every_beat_uses_the_disk_alike() {
    let (_, image) = Disk::used();
    for steps in [1, 3] {
        let run = |used: bool| {
            let disk = Disk::holding(&image);
            let store = disk.open(true).unwrap();
            store.begin_pace();
            let most = store.root().shape.group_pages();
            let mut last = store.root().written;
            let begin = last;
            let trace = Trace::of(&disk);
            // As the thread that commits does.
            store.read_ahead(steps).unwrap();
            let commit = |content: &Arc<Pages>, paced: &Steps<'_>| {
                assert!(trace.prepare());
                store.commit(content, paced).unwrap();
                store.read_ahead(steps).unwrap();
            };
            let mut held: BTreeMap<u64, u8> = [700, 701, 3, 1].map(|id| (id, first(id))).into();
            for (value, count) in (2..).zip([1, 0, 30, most, 0, 9]) {
                let paced = Steps::Paced {
                    batches: steps,
                    beat: &trace,
                };
                let beats = count.div_ceil(8).max(1).div_ceil(steps.into());
                if used {
                    let content = pages((0..count).map(|id| (id, value)));
                    let ids = [700, 701, 3, 700, 1];
                    let ((), answers) = while_reading(&store, &ids, || commit(&content, &paced));
                    // From before the commit or after it.
                    for (id, answer) in ids.iter().zip(answers) {
                        let answer = answer.unwrap();
                        let new = *id < count && answer == value;
                        assert!(new || answer == held[id], "page {id}: {answer}");
                    }
                    for (_, held) in held.range_mut(..count) {
                        *held = value;
                    }
                } else {
                    for _ in 0..beats {
                        commit(&pages([]), &paced);
                    }
                }
            }
            let trace = trace.take(&store.forest, &mut last);
            assert_eq!(last, store.root().written);
            (trace, last - begin)
        };
        let (idle, made) = run(false);
        let (used, also_made) = run(true);
        assert_eq!(made, also_made);
        let shown = |trace: &[Op]| -> Vec<Op> {
            let hide = |op: &Op| match op {
                Op::Path(_) => Op::Path(0),
                op => *op,
            };
            trace.iter().map(hide).collect()
        };
        for (at, (idle, used)) in shown(&idle).iter().zip(shown(&used)).enumerate() {
            assert_eq!(*idle, used, "{steps} steps, operation {at}");
        }
        assert_eq!(idle.len(), used.len());
        let count = |of: fn(&Op) -> bool| idle.iter().filter(|op| of(op)).count() as u64;
        assert_eq!(count(|op| matches!(op, Op::Path(_))), 8 * made);
        assert_eq!(count(|op| *op == Op::Due), made / u64::from(steps));
        assert_eq!(count(|op| *op == Op::Prepare), made / u64::from(steps));
    }
}

/// Whoever waits for a commit goes on before the paths of its last step are
/// read: what they need next, as the page that the next small write changes
/// a part of, is among the reads of the same beat.
#[test]
fn a_commit_is_done_before_the_reads_of_its_beat() {
    let (disk, _) = Disk::used();
    let store = disk.open(true).unwrap();
    store.begin_pace();
    let trace = Trace::of(&disk);
    let paced = Steps::Paced {
        batches: 2,
        beat: &trace,
    };
    store.read_ahead(2).unwrap();
    let mut last = store.root().written;
    let paths = |trace: &[Op]| trace.iter().filter(|op| matches!(op, Op::Path(_))).count();
    for round in 0..3 {
        assert!(trace.prepare());
        store.commit(&pages([(5, round)]), &paced).unwrap();
        // Those of the first step of two.
        assert_eq!(paths(&trace.take(&store.forest, &mut last)), 8);
        let (read, answers) = while_reading(&store, &[5, 300, 301], || store.read_ahead(2));
        read.unwrap();
        let answers: Vec<u8> = answers.into_iter().map(Result::unwrap).collect();
        assert_eq!(answers, [round, first(300), first(301)]);
        let seen = trace.take(&store.forest, &mut last);
        assert_eq!(paths(&seen), 8);
        assert!(!seen.contains(&Op::Due) && !seen.contains(&Op::Prepare));
    }
}

/// The paths of a beat are read one after the other, for whoever waits then:
/// somebody who asks for a page once they have the one before, as recovery
/// does, does not wait for a beat each time.
#[test]
fn one_beat_serves_reads_that_follow_each_other() {
    const PAGES: u64 = 3;
    let (disk, _) = Disk::used();
    let store = Arc::new(disk.open(true).unwrap());
    store.begin_pace();
    let beat = Trace::default();
    let paced = Steps::Paced {
        batches: 1,
        beat: &beat,
    };
    store.read_ahead(1).unwrap();
    // A slow disk: it waits with every read for the next request, if that
    // is about to come.
    let received = Arc::new(Mutex::new(0));
    let (reader, seen) = (store.clone(), received.clone());
    disk.backing.set_file_hook(Some(Arc::new(move |op| {
        let comes = || {
            let queue = reader.desk.queue.lock();
            let received = *seen.lock();
            let asks = queue.tickets == received || !queue.answers.is_empty();
            received < PAGES && asks && queue.wanted.is_empty()
        };
        while matches!(op, FileOp::ReadAt { .. }) && comes() {
            std::thread::yield_now();
        }
        Ok(())
    })));
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for id in 300..300 + PAGES {
                assert_eq!(store.get(id).unwrap(), first(id));
                *received.lock() += 1;
            }
        });
        store.commit(&pages([]), &paced).unwrap();
        store.read_ahead(1).unwrap();
        // All had their answers, or some wait for a beat that does not come.
        let waits = !store.desk.queue.lock().wanted.is_empty();
        store.end_pace();
        assert!(!waits);
    });
    disk.backing.set_file_hook(None);
    assert_eq!(*received.lock(), PAGES);
}

#[test]
fn a_failed_step_outweighs_an_earlier_page_error() {
    let (disk, _) = Disk::used();
    let store = disk.open(true).unwrap();
    store.begin_pace();
    std::thread::scope(|scope| {
        let reader = scope.spawn(|| store.read(&[Some(5), Some(300)], &mut |_, _| unreachable!()));
        loop {
            let mut queue = store.desk.queue.lock();
            if queue.wanted.len() == 2 {
                let (ticket, _) = queue.wanted.pop_front().unwrap();
                queue
                    .answers
                    .insert(ticket, Err(ReadFailure::Page(corrupt("old page"))));
                break;
            }
            drop(queue);
            std::thread::yield_now();
        }
        store.refuse(&io::Error::from_raw_os_error(28));
        let error = reader.join().unwrap().unwrap_err();
        assert_eq!(error.raw_os_error(), Some(28));
    });
    let queue = store.desk.queue.lock();
    assert!(queue.answers.is_empty());
    assert!(queue.wanted.is_empty());
}

/// A disk that takes no more steps answers reads with its error, and a
/// container that ends its beats answers all of them.
#[test]
fn nobody_waits_for_a_beat_that_does_not_come() {
    let (disk, _) = Disk::used();
    let store = disk.open(true).unwrap();
    store.begin_pace();
    let beat = Trace::default();
    let paced = Steps::Paced {
        batches: 1,
        beat: &beat,
    };
    for fails in [0, 1] {
        disk.backing.set_file_hook(Some(Arc::new(move |op| {
            let refused = match op {
                FileOp::ReadAt { .. } => fails == 0,
                FileOp::WriteAt { .. } => fails == 1,
                _ => false,
            };
            if refused {
                return Err(io::Error::from_raw_os_error(28));
            }
            Ok(())
        })));
        let ids: Vec<u64> = (300..320).collect();
        let (done, answers) =
            while_reading(&store, &ids, || store.commit(&pages([(5, 5)]), &paced));
        assert!(matches!(done, Err(Failed::Io(_))));
        for answer in answers {
            assert_eq!(answer.unwrap_err().raw_os_error(), Some(28));
        }
        disk.backing.set_file_hook(None);
        let (done, answers) = while_reading(&store, &ids, || {
            store.commit(&pages([(5, 5)]), &paced).unwrap();
            store.read_ahead(1)
        });
        done.unwrap();
        // One beat has room for eight of them.
        let read = answers.iter().filter(|answer| answer.is_ok()).count();
        assert_eq!(read, 8);
        let left = answers.into_iter().filter_map(Result::err);
        assert!(left
            .map(|error| error.to_string())
            .all(|error| error.contains("read no more")));
    }
    // Only the paths after a step cannot be read.
    store.commit(&pages([(5, 5)]), &paced).unwrap();
    disk.backing.set_file_hook(Some(Arc::new(|op| match op {
        FileOp::ReadAt { .. } => Err(io::Error::from_raw_os_error(28)),
        _ => Ok(()),
    })));
    let serve = || store.serve(&mut store.state.lock());
    let ((), answers) = while_reading(&store, &[300, 301, 302], serve);
    disk.backing.set_file_hook(None);
    for answer in answers {
        assert_eq!(answer.unwrap_err().raw_os_error(), Some(28));
    }
    assert_eq!(store.state.lock().map.len() as u64, store.forest.logical);
}

/// Operations of paced commits fail: the commit after it takes effect, and
/// nothing before it is lost. What is tried again waits for its beat, too.
#[test]
fn paced_commits_go_on_after_any_failed_operation() {
    let (disk, _) = Disk::used();
    let store = disk.open(true).unwrap();
    store.begin_pace();
    let mut rng = StdRng::seed_from_u64(19);
    let mut model: BTreeMap<u64, u8> = (0..store.forest.logical)
        .map(|id| (id, first(id)))
        .collect();
    let mut failures = 0;
    let one_step = store.forest.levels + 1 + 2 + 1 + 2 + 1;
    for round in 0..120u64 {
        let commit = random(&store, &mut rng, 30);
        let batches = rng.random_range(1..=3);
        let mut left: i32 = rng.random_range(0..60);
        loop {
            let allowed = Arc::new(Mutex::new(0));
            let writes = allowed.clone();
            let count = Mutex::new(left);
            disk.backing.set_file_hook(Some(Arc::new(move |op| {
                if matches!(op, FileOp::WriteAt { .. } | FileOp::SyncData { .. }) {
                    let mut writes = writes.lock();
                    assert_ne!(*writes, 0, "more than a beat's steps");
                    *writes -= 1;
                }
                let mut left = count.lock();
                *left -= 1;
                match *left {
                    -1 => Err(io::Error::other("the disk fails once")),
                    _ => Ok(()),
                }
            })));
            struct Counted(Arc<Mutex<u32>>, u32);
            impl Beat for Counted {
                fn prepare(&self) -> bool {
                    true
                }
                fn due(&self) -> bool {
                    *self.0.lock() = self.1;
                    true
                }
                fn stop(&self) {}
            }
            // A root that was not published goes before the step.
            let beat = Counted(allowed, batches * one_step + 3);
            let paced = Steps::Paced {
                batches,
                beat: &beat,
            };
            let result = store.commit(&pages(commit.clone()), &paced);
            // What fails here is read again by the next commit.
            let _ = store.read_ahead(batches);
            disk.backing.set_file_hook(None);
            if result.is_ok() {
                break;
            }
            failures += 1;
            left = rng.random_range(0..120);
        }
        model.extend(commit);
        if round % 10 == 0 {
            let reopened = disk.open(false).unwrap();
            assert!(reopened.state.lock().map == store.state.lock().map);
            check(&reopened, &model, &format!("round {round}"));
        }
    }
    assert!(failures > 40, "{failures}");
}

#[test]
fn review_a_stale_copy_does_not_replace_the_previous_root() {
    let (disk, old) = Disk::used();
    let store = disk.open(true).unwrap();
    let previous = store.root();
    store.commit_now(&pages([])).unwrap();
    let root = store.root();
    let total = root.shape.total_pages;
    let page = root::places(root.commit, total)[1];
    disk.put(page, &old[page as usize * PAGE..][..PAGE]);
    disk.flip_roots(root.commit - 1, total);
    drop(store);
    let roots = root::load(&*disk.file, &*disk.root_cipher).unwrap();
    assert_eq!(roots.current, root);
    assert!(roots.before.is_none());
    let reopened = disk.open(true).unwrap();
    assert_eq!(reopened.root(), root);
    drop(reopened);
    let repaired = root::load(&*disk.file, &*disk.root_cipher).unwrap();
    assert_eq!(repaired.before, Some(previous));
}

#[test]
fn review_ended_reads_do_not_accumulate_requests() {
    let (_disk, store) = Disk::with_container();
    store.begin_pace();
    store.end_pace();
    store.read(&[None], &mut |_, _| unreachable!()).unwrap();
    for _ in 0..3 {
        let error = store
            .read(&[None, Some(5)], &mut |_, _| unreachable!())
            .unwrap_err();
        assert!(error.to_string().contains("read no more"));
    }
    let queue = store.desk.queue.lock();
    assert!(queue.wanted.is_empty());
    assert_eq!(queue.tickets, 0);
}
