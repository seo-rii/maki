//! What the oblivious layout adds to the write-oblivious one: how the disk
//! is used says nothing about what is read, either. The store's own tests
//! judge the leaves whose paths are read; these judge everything else, and
//! what a container adds: pages that wait in memory, reads that write, and a
//! pace that makes reads wait.

mod common;

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use common::{attach, image, paced, Hand};
use maki_backing::{Backing, BackingFile, MemBacking};
use maki_container::{ContainerBacking, Cover, Layout, CHUNK_BYTES, CONTAINER, DATA, PAGE};
use maki_test_support::intercept::{FileOp, InterceptBacking};
use parking_lot::Mutex;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const BATCH: u64 = 8;
const LAYOUT: Layout = Layout::Oblivious {
    batch_pages: BATCH as u32,
};
const NAMES: [&str; 3] = ["a", "b", "c"];
const PAGES: u64 = CHUNK_BYTES / DATA as u64;

/// What an observer is told of the disk. A path begins anywhere, so a read
/// is only as many pages here; where it goes is the store's tests' part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    /// The disk may read ahead from here on: which reads come together is
    /// seen, too.
    Hint(u64),
    Read(usize),
    Write(u64, usize),
    Sync,
}

#[derive(Clone)]
struct Watched {
    disk: Arc<dyn Backing>,
    backing: Arc<InterceptBacking<MemBacking>>,
    trace: Arc<Mutex<Vec<Op>>>,
}

impl Watched {
    /// A disk with `image`, watched from now on.
    fn new(image: &[u8]) -> Self {
        let plain = MemBacking::new();
        let file = plain.open(CONTAINER, true).unwrap();
        file.write_at(0, image).unwrap();
        let backing = Arc::new(InterceptBacking::new(plain));
        let watched = Self {
            disk: backing.clone(),
            backing,
            trace: Arc::default(),
        };
        watched.watch(|_| Ok(()));
        watched
    }

    /// Have `fault` decide what becomes of each operation.
    fn watch(&self, fault: impl Fn(Op) -> io::Result<()> + Send + Sync + 'static) {
        let trace = self.trace.clone();
        self.backing.set_file_hook(Some(Arc::new(move |op| {
            let whole = |offset: u64, len: usize| {
                assert_eq!((offset % PAGE as u64, len % PAGE), (0, 0));
                (offset / PAGE as u64, len / PAGE)
            };
            let op = match *op {
                FileOp::WillRead { len, .. } => Op::Hint(len / PAGE as u64),
                FileOp::ReadAt { offset, len, .. } if len >= PAGE => Op::Read(whole(offset, len).1),
                FileOp::WriteAt { offset, data, .. } => {
                    let (page, pages) = whole(offset, data.len());
                    Op::Write(page, pages)
                }
                FileOp::SyncData { .. } => Op::Sync,
                FileOp::SetLen { .. } | FileOp::PunchHole { .. } => {
                    panic!("a container never changes its size or releases space")
                }
                _ => return Ok(()),
            };
            trace.lock().push(op);
            fault(op)
        })));
    }

    fn take(&self) -> Vec<Op> {
        std::mem::take(&mut self.trace.lock())
    }
}

/// A container with three files of a chunk each, full of ones, and room for
/// more, after steps enough to have written every place.
fn filled() -> Vec<u8> {
    let disk: Arc<dyn Backing> = Arc::new(MemBacking::new());
    common::create(LAYOUT, &disk, 12);
    let container = common::open(&disk).unwrap();
    for name in NAMES {
        let file = container.open(name, true).unwrap();
        file.write_at(0, &[1; CHUNK_BYTES as usize]).unwrap();
        file.sync_data().unwrap();
    }
    // Its two chunks are not one after the other.
    let long = container.open("long", true).unwrap();
    long.write_at(0, &[1; CHUNK_BYTES as usize]).unwrap();
    // Only two pages of it exist.
    let file = container.open("holes", true).unwrap();
    file.write_at(CHUNK_BYTES - 2 * DATA as u64, &[1; 2 * DATA])
        .unwrap();
    long.write_at(CHUNK_BYTES, &[1; 9 * DATA]).unwrap();
    let file = container.open("a", false).unwrap();
    for _ in 0..200 {
        file.write_at(0, &[1; 10]).unwrap();
        file.sync_data().unwrap();
    }
    drop((file, container));
    image(&*disk)
}

fn read(container: &dyn Backing, name: &str, page: u64, pages: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; pages * DATA];
    let file = container.open(name, false)?;
    file.read_at(page * DATA as u64, &mut bytes)?;
    Ok(bytes)
}

/// Four pages are read four times, one way or another.
type Reads = fn(&dyn Backing);

const READS: [Reads; 7] = [
    // From the disk, in order.
    |container| {
        for at in 0..4 {
            read(container, "b", 5 + 4 * at, 4).unwrap();
        }
    },
    // In no order.
    |container| {
        for at in 0..4 {
            read(container, "b", at * 37 % (PAGES - 4), 4).unwrap();
        }
    },
    // The same over and over.
    |container| {
        for _ in 0..4 {
            read(container, "c", 9, 4).unwrap();
        }
    },
    // What waits in memory for the next commit.
    |container| {
        for at in 0..4 {
            let found = read(container, "a", 10 + 4 * at, 4).unwrap();
            assert!(found.iter().all(|byte| *byte == 2));
        }
    },
    // Of what waits there, does not exist and is on the disk, some.
    |container| {
        assert_eq!(read(container, "a", 8, 4).unwrap()[2 * DATA], 2);
        assert_eq!(read(container, "a", 2, 4).unwrap()[DATA], 2);
        assert_eq!(read(container, "holes", PAGES - 4, 4).unwrap()[0], 0);
        assert_eq!(read(container, "c", 0, 4).unwrap()[0], 1);
    },
    // What does not exist.
    |container| {
        for at in 0..4 {
            let found = read(container, "holes", 4 * at, 4).unwrap();
            assert!(found.iter().all(|byte| *byte == 0));
        }
    },
    // Over the end of a chunk: the parts are apart.
    |container| {
        for at in [1, 2, 3, 1] {
            read(container, "long", PAGES - at, 4).unwrap();
        }
    },
];

/// Pages that are read use the disk alike, whether they are there, wait in
/// memory or do not exist, and wherever they are: a read that the disk does
/// not see would tell that its pages were written a moment ago, or never.
/// Which paths are read together tells how many pages a read has, and no
/// more.
#[test]
fn a_read_shows_wherever_its_pages_are() {
    let base = filled();
    let traces = READS.map(|reads| {
        let watched = Watched::new(&base);
        let container = common::open(&watched.disk).unwrap();
        let file = container.open("a", false).unwrap();
        // As many paths were read before in each of them.
        file.write_at(10 * DATA as u64, &[2; 16 * DATA]).unwrap();
        file.write_at(3 * DATA as u64, &[2; DATA]).unwrap();
        watched.take();
        for _ in 0..3 {
            reads(&container);
        }
        watched.take()
    });
    let steps = traces[0].iter().filter(|op| **op == Op::Sync).count() / 2;
    // For 48 pages and the few that the attach read, one after each 16.
    assert_eq!(steps, 3);
    for (number, trace) in traces.iter().enumerate() {
        assert!(*trace == traces[0], "reads {number}");
    }
}

/// Twelve pages are changed, one way or another.
type Writes = fn(&dyn Backing);

const WRITES: [Writes; 7] = [
    // Whole pages, at once.
    |container| {
        let file = container.open("b", false).unwrap();
        file.write_at(5 * DATA as u64, &[2; 12 * DATA]).unwrap();
    },
    // A part of each: the rest is read from the disk.
    |container| {
        let file = container.open("b", false).unwrap();
        for page in 0..12 {
            file.write_at(page * 5 * DATA as u64 + 9, &[2; 50]).unwrap();
        }
    },
    // Of each two parts, one after the other.
    |container| {
        let file = container.open("b", false).unwrap();
        for part in 0..24 {
            file.write_at(part * DATA as u64 / 2, &[2; 50]).unwrap();
        }
    },
    // What was read or written before is in memory.
    |container| {
        let file = container.open("a", false).unwrap();
        for page in 0..12 {
            file.write_at(page * DATA as u64 + 7, &[3; 50]).unwrap();
        }
    },
    // What does not exist.
    |container| {
        let file = container.open("holes", false).unwrap();
        for page in 0..12 {
            file.write_at(page * 4 * DATA as u64, &[2; 50]).unwrap();
        }
    },
    // Ranges are discarded that end inside of pages.
    |container| {
        let file = container.open("b", false).unwrap();
        for range in 0..6 {
            file.punch_hole(range * 9 * DATA as u64 + 100, 7 * DATA as u64)
                .unwrap();
        }
    },
    // The same where nothing is.
    |container| {
        let file = container.open("holes", false).unwrap();
        for range in 0..6 {
            file.punch_hole(range * 9 * DATA as u64 + 100, 7 * DATA as u64)
                .unwrap();
        }
        // So that there is something to commit.
        container.open("mark", true).unwrap();
    },
];

/// Pages that are written use the disk alike, whether they are written as a
/// whole or in part, and where the rest of them is: the reads that a small
/// write needs would tell that its page was used a moment ago, or never.
#[test]
fn a_write_shows_wherever_its_pages_are() {
    let base = filled();
    let traces = WRITES.map(|writes| {
        let watched = Watched::new(&base);
        let container = common::open(&watched.disk).unwrap();
        let file = container.open("a", false).unwrap();
        file.write_at(0, &[2; 6 * DATA]).unwrap();
        file.sync_data().unwrap();
        read(&container, "a", 6, 6).unwrap();
        watched.take();
        writes(&container);
        watched.take()
    });
    let paths = |trace: &[Op]| {
        let read = trace.iter().filter(|op| matches!(op, Op::Read(4)));
        read.count()
    };
    assert!(paths(&traces[0]) >= 12, "{:?}", traces[0]);
    for (number, trace) in traces.iter().enumerate() {
        assert!(*trace == traces[0], "writes {number}");
    }
}

/// A page that is changed several times before a commit is read for once,
/// whether it exists or not: a discard inside of a page that does not would
/// tell by every further change that nothing is there.
#[test]
fn a_page_that_is_changed_again_is_read_for_once() {
    let base = filled();
    let at = |page: u64| page * DATA as u64;
    type Changes<'a> = &'a dyn Fn(&dyn BackingFile, u64);
    let works: [Changes; 6] = [
        &|file, page| file.write_at(at(page), &[3; 50]).unwrap(),
        &|file, page| {
            for part in 0..4 {
                file.punch_hole(at(page) + 200 * part, 100).unwrap();
            }
        },
        &|file, page| {
            file.punch_hole(at(page) + 9, 100).unwrap();
            file.write_at(at(page) + 300, &[3; 50]).unwrap();
        },
        &|file, page| {
            file.set_len(at(page) + 9).unwrap();
            file.write_at(at(page) + 9, &[3; 50]).unwrap();
        },
        // Pages that were discarded in between are others.
        &|file, page| {
            for page in [page, page + 1] {
                file.punch_hole(at(page) + 9, 100).unwrap();
            }
            file.punch_hole(at(page), 2 * DATA as u64).unwrap();
            for page in [page, page + 1] {
                file.write_at(at(page) + 9, &[3; 50]).unwrap();
            }
        },
        // So is one that is changed after a commit.
        &|file, page| {
            for _ in 0..2 {
                file.punch_hole(at(page) + 9, 100).unwrap();
                file.write_at(at(0), &[3; DATA]).unwrap();
                file.sync_data().unwrap();
            }
        },
    ];
    let mut one = 0;
    for (number, (work, expected)) in works.iter().zip([1, 1, 1, 1, 4, 4]).enumerate() {
        for name in ["b", "holes"] {
            let watched = Watched::new(&base);
            let container = common::open(&watched.disk).unwrap();
            watched.take();
            work(&*container.open(name, false).unwrap(), 5);
            let trace = watched.take();
            let reads = trace.iter().filter(|op| matches!(op, Op::Read(4))).count();
            if number == 0 {
                one = reads;
            }
            assert_eq!(reads, expected * one, "work {number} with {name}");
        }
    }
}

/// Four pages are changed, a sync, and four pages are read.
type Work = fn(&dyn Backing, u64);

const WORKS: [Work; 5] = [
    // The same bytes over and over.
    |container, _| {
        let file = container.open("a", false).unwrap();
        file.write_at(9, &[7; 3 * DATA]).unwrap();
        file.write_at(100, &[7; 50]).unwrap();
        file.sync_data().unwrap();
        read(container, "a", 0, 4).unwrap();
    },
    // In order.
    |container, at| {
        let page = at * 4 % (PAGES - 4);
        let file = container.open("c", false).unwrap();
        file.write_at(page * DATA as u64, &[at as u8; 4 * DATA])
            .unwrap();
        file.sync_data().unwrap();
        read(container, "b", page, 4).unwrap();
    },
    // At random, large or small.
    |container, at| {
        let mut rng = StdRng::seed_from_u64(at);
        for part in 0..4 {
            let page = part * PAGES / 4 + rng.random_range(0..PAGES / 4);
            let file = container.open(NAMES[rng.random_range(0..3)], false);
            let bytes = vec![rng.random(); rng.random_range(1..=DATA)];
            file.unwrap().write_at(page * DATA as u64, &bytes).unwrap();
        }
        container.sync_dir("").unwrap();
        let name = NAMES[rng.random_range(0..3)];
        read(container, name, rng.random_range(0..PAGES - 4), 4).unwrap();
    },
    // Discards that end inside of pages, and holes read.
    |container, at| {
        let file = container.open("c", false).unwrap();
        for page in [at * 3 % (PAGES / 2 - 9), PAGES / 2 + at % 20] {
            file.punch_hole(page * DATA as u64 + 5, 9 * DATA as u64)
                .unwrap();
        }
        // One that discards nothing any more is a commit, too.
        container.open("mark", true).unwrap();
        container.remove("mark").unwrap();
        file.sync_data().unwrap();
        read(container, "holes", at % 50, 4).unwrap();
    },
    // Files come and go, with data and without.
    |container, at| {
        let file = if at % 2 == 0 {
            container.open("new", true).unwrap()
        } else {
            container.remove("new").unwrap();
            container.open("a", false).unwrap()
        };
        file.write_at(at % 9 * DATA as u64, &[5; 3 * DATA + 1])
            .unwrap();
        container.sync_dir("").unwrap();
        read(container, "a", 3, 4).unwrap();
    },
];

/// Everything that is written, to the page, and everything that is read, but
/// for which path, is the same for five very different workloads that
/// change and read as many pages at a time: once around the disk and more.
#[test]
fn reads_and_writes_of_different_workloads_cannot_be_told_apart() {
    let base = filled();
    let traces = std::thread::scope(|scope| {
        let base = &base;
        let run = |work: Work| {
            scope.spawn(move || {
                let watched = Watched::new(base);
                let container = common::open(&watched.disk).unwrap();
                watched.take();
                for at in 0..200 {
                    work(&container, at);
                }
                watched.take()
            })
        };
        WORKS.map(run).map(|worker| worker.join().unwrap())
    });
    for (number, trace) in traces.iter().enumerate() {
        assert_eq!(trace.len(), traces[0].len(), "workload {number}");
        for (at, (op, first)) in trace.iter().zip(&traces[0]).enumerate() {
            assert_eq!(op, first, "workload {number}, operation {at}");
        }
    }
}

/// Two images of a disk, some work apart, show how many steps there were
/// between them, which pages follow from alone. A reader that never writes
/// makes steps, too, so they do not even tell reads from writes.
#[test]
fn snapshots_show_how_much_the_container_was_used_and_not_how() {
    let base = filled();
    let changed = |work: &dyn Fn(&ContainerBacking)| {
        let watched = Watched::new(&base);
        let container = common::open(&watched.disk).unwrap();
        work(&container);
        drop(container);
        let after = image(&*watched.disk);
        let pages = base.chunks(PAGE).zip(after.chunks(PAGE)).enumerate();
        let pages = pages.filter(|(_, (before, after))| before != after);
        pages.map(|(page, _)| page).collect::<Vec<usize>>()
    };
    // Five steps each. The last one of these reads is a detach's, and the
    // attach read some pages before them.
    let read_only = changed(&|container| {
        for page in 0..70 {
            read(container, "b", page % PAGES, 1).unwrap();
        }
    });
    let write_only = changed(&|container| {
        let file = container.open("a", false).unwrap();
        for value in 0..5 {
            file.write_at(9000, &[value; 9000]).unwrap();
            file.sync_data().unwrap();
        }
    });
    assert_eq!(read_only, write_only);
    // The attach reads, too, and so has a step.
    let unused = changed(&|_| {});
    assert!((1..read_only.len() / 3).contains(&unused.len()));
}

/// What this layout does not hide without a pace, stated so that it is
/// known: how many pages are read and written, and when.
#[test]
fn the_number_of_reads_and_writes_shows() {
    let watched = Watched::new(&filled());
    let container = common::open(&watched.disk).unwrap();
    let file = container.open("a", false).unwrap();
    watched.take();
    let steps = |work: &dyn Fn()| {
        work();
        watched.take().iter().filter(|op| **op == Op::Sync).count() / 2
    };
    // One for each eight pages, and the pages count as read before: up to
    // eight leave room for new ones in the same step.
    for (pages, expected) in [(1, 1), (8, 1), (9, 3), (33, 7)] {
        let written = steps(&|| {
            file.write_at(0, &vec![7; pages * DATA]).unwrap();
            file.sync_data().unwrap();
        });
        assert_eq!(written, expected, "{pages} pages written");
    }
    // A step for each sixteen pages that were read before.
    assert_eq!(steps(&|| drop(read(&container, "b", 0, 64).unwrap())), 3);
}

/// Work until the container is let go. How much it was is counted.
type Endless = fn(&ContainerBacking, &AtomicBool, &AtomicU64);

const ENDLESS: [Endless; 4] = [
    // One small write, synced, again and again.
    |container, over, made| {
        let file = container.open("a", false).unwrap();
        let mut done = 0;
        while !over.load(Ordering::Relaxed) {
            file.write_at(0, &[done as u8; 10]).unwrap();
            if file.sync_data().is_err() {
                break;
            }
            done += 1;
            made.store(done, Ordering::Relaxed);
        }
    },
    // As much as there is room for, without a sync.
    |container, over, made| {
        let mut rng = StdRng::seed_from_u64(1);
        let mut done = 0;
        while !over.load(Ordering::Relaxed) {
            let file = container.open(NAMES[done as usize % 3], false).unwrap();
            let offset = rng.random_range(0..CHUNK_BYTES - 9000);
            if file.write_at(offset, &[rng.random(); 9000]).is_err() {
                break;
            }
            done += 1;
            made.store(done, Ordering::Relaxed);
        }
    },
    // Reads, many at once.
    |container, over, made| {
        std::thread::scope(|scope| {
            for reader in 0..6 {
                scope.spawn(move || {
                    let mut rng = StdRng::seed_from_u64(reader);
                    while !over.load(Ordering::Relaxed) {
                        let page = rng.random_range(0..PAGES - 6);
                        let Ok(bytes) = read(container, NAMES[page as usize % 3], page, 6) else {
                            break;
                        };
                        assert!(bytes.iter().all(|byte| *byte == 1));
                        made.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
        });
    },
    // Reads of one page, between writes that change a part of one.
    |container, over, made| {
        let mut done = 0;
        while !over.load(Ordering::Relaxed) {
            let file = container.open("b", false).unwrap();
            let offset = done * 5000 % (CHUNK_BYTES - 100);
            if file.write_at(offset, &[7; 100]).is_err() || read(container, "a", 7, 1).is_err() {
                break;
            }
            done += 1;
            made.store(done, Ordering::Relaxed);
        }
    },
];

/// Everything that an observer sees after the attach, but for which paths
/// are read: with a pace it is the same, operation by operation, for five
/// workloads of which one is none at all. Neither that somebody reads shows,
/// nor how much.
#[test]
fn nothing_shows_whether_a_paced_container_is_in_use() {
    let base = filled();
    for batches in [1, 3] {
        // So many beats and `more` once a work, if there is one, has made some
        // changes: before that, it looks like a container that nobody uses.
        // Returns how many it were in all.
        let run = |more: u64, work: Option<Endless>| {
            let watched = Watched::new(&base);
            let hand = Arc::new(Hand::default());
            let container = attach(&watched.disk, &paced(&hand, batches, false)).unwrap();
            let (over, made) = (AtomicBool::new(false), AtomicU64::new(0));
            let many = || made.load(Ordering::Relaxed) > 10;
            std::thread::scope(|scope| {
                let worker = scope.spawn(|| work.map(|work| work(&container, &over, &made)));
                // The attach, and what the first beat needs.
                hand.beat(1);
                let attached = watched.take().len();
                let beats =
                    hand.beats_from(|| work.is_none() || many() || worker.is_finished(), more);
                let trace = watched.take();
                assert_eq!(many(), work.is_some(), "it made {made:?} changes");
                over.store(true, Ordering::Relaxed);
                // Whoever still waits gets an answer.
                while !worker.is_finished() {
                    hand.beat(1);
                }
                worker.join().unwrap();
                (attached, beats, trace)
            })
        };
        let runs = std::thread::scope(|scope| {
            let run = |work| scope.spawn(move || run(250, Some(work)));
            ENDLESS.map(run).map(|worker| worker.join().unwrap())
        });
        let most = runs.iter().map(|(_, beats, _)| *beats).max().unwrap();
        // Nobody uses this one.
        let (attached, beats, unused) = run(most, None);
        assert_eq!(beats, most);
        assert_eq!(unused.len() as u64 % most, 0);
        let each = unused.len() as u64 / most;
        let syncs = unused.iter().filter(|op| **op == Op::Sync).count() as u64;
        assert_eq!(syncs, most * 2 * u64::from(batches));
        for (number, (attach, beats, trace)) in runs.iter().enumerate() {
            assert_eq!(*attach, attached, "workload {number}");
            assert_eq!(trace.len() as u64, beats * each, "workload {number}");
            for (at, (op, unused)) in trace.iter().zip(&unused).enumerate() {
                assert_eq!(op, unused, "workload {number}, operation {at}");
            }
        }
    }
}

/// Writers, readers and syncs at the same time, with a beat and without:
/// every read sees the last write, and what was synced is there after the
/// attach that follows.
#[test]
fn a_container_holds_what_was_written() {
    let watched = Watched::new(&filled());
    for round in 0..4u64 {
        let hand = Arc::new(Hand::default());
        let cover = match round % 2 {
            0 => paced(&hand, 2, false),
            _ => Cover::default(),
        };
        let container = attach(&watched.disk, &cover).unwrap();
        let work = |number: u64, name: &str| {
            let mut rng = StdRng::seed_from_u64(round * 3 + number);
            let file = container.open(name, false).unwrap();
            let mut model: BTreeMap<u64, u8> = BTreeMap::new();
            for _ in 0..60 {
                let page = rng.random_range(0..PAGES);
                let value = rng.random();
                file.write_at(page * DATA as u64, &[value; DATA]).unwrap();
                model.insert(page, value);
                if rng.random_bool(0.2) {
                    file.sync_data().unwrap();
                }
                // Some of them: each waits for a beat.
                for (page, value) in model.iter().filter(|(page, _)| *page % 8 == round) {
                    let found = read(&container, name, *page, 1).unwrap();
                    assert_eq!(found, [*value; DATA], "{name}, page {page}");
                }
            }
            file.sync_data().unwrap();
        };
        let all = || {
            std::thread::scope(|scope| {
                for (number, name) in (0..).zip(NAMES) {
                    let work = &work;
                    scope.spawn(move || work(number, name));
                }
            });
            NAMES.map(|name| read(&container, name, 0, PAGES as usize).unwrap())
        };
        let expected = match round % 2 {
            0 => hand.during(all),
            _ => all(),
        };
        drop(container);
        let container = common::open(&watched.disk).unwrap();
        for (name, expected) in NAMES.iter().zip(expected) {
            assert!(read(&container, name, 0, PAGES as usize).unwrap() == expected);
        }
    }
}

/// Reading one allocation map can take longer than the whole startup
/// timeout. There may be no other work and the file stays open throughout.
#[test]
fn a_long_paced_read_reports_progress_before_the_file_is_closed() {
    let watched = Arc::new(InterceptBacking::new(MemBacking::new()));
    let disk: Arc<dyn Backing> = watched.clone();
    common::create(Layout::Oblivious { batch_pages: 16 }, &disk, 8);
    let bytes = vec![9; 128 * DATA];
    {
        let container = common::open(&disk).unwrap();
        let map = container.open("map", true).unwrap();
        map.write_at(0, &bytes).unwrap();
        map.set_len((bytes.len() + DATA) as u64).unwrap();
        map.sync_data().unwrap();
    }
    let hand = Arc::new(Hand::default());
    let reports = Arc::new(AtomicU64::new(0));
    let count = reports.clone();
    let report: Arc<maki_container::AttachProgress<'static>> = Arc::new(move || {
        count.fetch_add(1, Ordering::Relaxed);
    });
    let mut cover = paced(&hand, 1, false);
    cover.pace.as_mut().unwrap().wrote = report.clone();
    let container = attach(&disk, &cover).unwrap();
    let reading: Arc<maki_container::AttachProgress<'static>> = Arc::new(move || report());
    container.report_paced_reads(&reading);
    let map = container.open("map", false).unwrap();
    let mut read = vec![0; bytes.len()];
    // Neither idle beats, a hole, nor a failed read count.
    hand.beat(2);
    hand.during(|| map.read_at(bytes.len() as u64, &mut read[..DATA]))
        .unwrap();
    watched.set_file_hook(Some(Arc::new(|op| match op {
        FileOp::WriteAt { .. } => Err(io::Error::from_raw_os_error(28)),
        _ => Ok(()),
    })));
    let error = hand.during(|| map.read_at(0, &mut read)).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(28));
    watched.set_file_hook(None);
    assert_eq!(reports.load(Ordering::Relaxed), 0);

    hand.during(|| map.read_at(0, &mut read)).unwrap();
    assert!(read == bytes);
    assert_eq!(reports.load(Ordering::Relaxed), 8);
    // A last partial batch counts as well.
    hand.during(|| map.read_at(0, &mut read[..DATA])).unwrap();
    assert_eq!(reports.load(Ordering::Relaxed), 9);

    // When recovery ends, only the commit observer remains.
    drop(reading);
    hand.during(|| map.read_at(0, &mut read[..DATA])).unwrap();
    hand.beat(2);
    assert_eq!(reports.load(Ordering::Relaxed), 9);
    map.write_at(0, &bytes[..DATA]).unwrap();
    hand.during(|| map.sync_data()).unwrap();
    assert_eq!(reports.load(Ordering::Relaxed), 10);
}

/// A disk that takes no more writes fails the reads of a paced container
/// with its error, instead of having them wait for a beat that succeeds, and
/// once it works again, they do.
#[test]
fn reads_of_a_paced_container_fail_with_its_disk() {
    let watched = Watched::new(&filled());
    let hand = Arc::new(Hand::default());
    let container = attach(&watched.disk, &paced(&hand, 1, false)).unwrap();
    let read_both = || {
        hand.during(|| {
            [
                read(&container, "a", 0, 20),
                read(&container, "holes", 0, 1),
            ]
        })
    };
    let file = container.open("b", false).unwrap();
    for value in [9, 10] {
        file.write_at(0, &[value; DATA]).unwrap();
        watched.watch(|op| match op {
            Op::Write(..) => Err(io::Error::from_raw_os_error(28)),
            _ => Ok(()),
        });
        let [stored, absent] = read_both();
        assert_eq!(stored.unwrap_err().raw_os_error(), Some(28));
        // Nothing of it is on the disk.
        absent.unwrap();
        // The write is not lost for it.
        let written = hand.during(|| read(&container, "b", 0, 1));
        assert_eq!(written.unwrap(), [value; DATA]);
        watched.watch(|_| Ok(()));
        for result in read_both() {
            result.unwrap();
        }
    }
    hand.during(|| file.sync_data()).unwrap();
    drop((file, container));
    let container = common::open(&watched.disk).unwrap();
    assert_eq!(read(&container, "b", 0, 1).unwrap(), [10; DATA]);
}

/// A detach, with a pace or not, leaves no path that the next attach would
/// read for the same page again: one more step, and nothing after it.
#[test]
fn a_release_is_the_last_step() {
    let base = filled();
    for pace in [false, true] {
        for release in [false, true] {
            let watched = Watched::new(&base);
            let hand = Arc::new(Hand::default());
            let cover = match pace {
                true => paced(&hand, 1, false),
                false => Cover::default(),
            };
            let container = attach(&watched.disk, &cover).unwrap();
            let some = || drop(read(&container, "a", 0, 5).unwrap());
            match pace {
                true => hand.during(some),
                false => some(),
            }
            watched.take();
            if release {
                let done = || container.release_writer().unwrap();
                match pace {
                    true => hand.during(done),
                    false => done(),
                }
                let trace = watched.take();
                assert_eq!(trace.last(), Some(&Op::Sync));
                container.release_writer().unwrap();
                assert!(container.open("new", true).is_err());
                assert!(container.sync_dir("").is_err());
                assert!(read(&container, "a", 0, 1).is_err());
                assert_eq!(watched.take(), []);
                drop(container);
                assert_eq!(watched.take(), []);
            } else {
                drop(container);
                let trace = watched.take();
                assert_eq!(trace.last(), Some(&Op::Sync));
            }
            let container = common::open(&watched.disk).unwrap();
            read(&container, "a", 0, 5).unwrap();
        }
    }
}

/// It is for a container that is not held in memory.
#[test]
fn a_resident_container_is_refused() {
    let watched = Watched::new(&filled());
    let cover = Cover {
        resident: true,
        pace: None,
    };
    let error = attach(&watched.disk, &cover).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
    common::open(&watched.disk).unwrap();
}

#[test]
fn review_resident_refusal_precedes_allocation() {
    let watched = Watched::new(&filled());
    watched.backing.set_file_hook(Some(Arc::new(|op| match op {
        FileOp::AllocateRange { .. } => Err(io::Error::from_raw_os_error(28)),
        _ => Ok(()),
    })));
    let cover = Cover {
        resident: true,
        pace: None,
    };
    let error = attach(&watched.disk, &cover).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
}

#[test]
fn review_a_paced_read_keeps_the_step_error_when_its_pages_are_discarded() {
    let watched = Watched::new(&filled());
    let hand = Arc::new(Hand::default());
    let container = attach(&watched.disk, &paced(&hand, 1, false)).unwrap();
    let writer = container.open("a", false).unwrap();
    let reports = Arc::new(AtomicU64::new(0));
    let failures = Arc::new(AtomicU64::new(0));
    let progress = reports.clone();
    let count = failures.clone();
    watched.watch(move |op| {
        if matches!(op, Op::Write(..)) && progress.load(Ordering::SeqCst) > 0 {
            count.fetch_add(1, Ordering::SeqCst);
            return Err(io::Error::from_raw_os_error(28));
        }
        Ok(())
    });
    // The reader has submitted the entire request. Discard its pages
    // after one batch, and fail the steps needed for the rest.
    let progress = reports.clone();
    let reading: Arc<maki_container::AttachProgress<'static>> = Arc::new(move || {
        if progress.fetch_add(1, Ordering::SeqCst) == 0 {
            writer.punch_hole(0, CHUNK_BYTES).unwrap();
        }
    });
    container.report_paced_reads(&reading);
    let result = hand.during(|| read(&container, "a", 0, PAGES as usize));
    watched.watch(|_| Ok(()));
    let completed = reports.load(Ordering::SeqCst);
    assert!((1..PAGES / BATCH).contains(&completed));
    assert!(failures.load(Ordering::SeqCst) > 0);
    assert_eq!(
        result.as_ref().err().and_then(io::Error::raw_os_error),
        Some(28),
        "read after {completed} batches: {:?}",
        result.map(|bytes| (bytes.len(), bytes.iter().all(|&byte| byte == 0)))
    );
}

#[test]
fn review_unpaced_release_cannot_accept_uncommittable_changes() {
    let disk: Arc<dyn Backing> = Arc::new(MemBacking::new());
    common::create(LAYOUT, &disk, 8);
    let container = common::open(&disk).unwrap();
    let file = container.open("a", true).unwrap();
    file.write_at(0, &[1; DATA]).unwrap();
    // The release itself must make the pending write durable.
    container.release_writer().unwrap();
    container.release_writer().unwrap();
    assert!(file.write_at(0, &[7; DATA]).is_err());
    assert!(container.open("new", true).is_err());
    assert!(file.sync_data().is_err());
    drop((file, container));

    let reopened = common::open(&disk).unwrap();
    assert_eq!(read(&reopened, "a", 0, 1).unwrap(), [1; DATA]);
    assert!(!reopened.exists("new").unwrap());
}
