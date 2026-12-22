//! What the write-oblivious layout adds to the fixed one: the places that a
//! commit writes say nothing about what it writes. And what it needs for
//! that: a map that survives damage, and pages that move without losing
//! track of which is the current one.

mod common;

use std::collections::BTreeSet;
use std::io;
use std::sync::Arc;

use common::{image, KEYS};
use maki_backing::{Backing, MemBacking};
use maki_container::{ContainerBacking, Layout, Shape, CHUNK_BYTES, CONTAINER, DATA, PAGE};
use maki_test_support::intercept::{FileOp, InterceptBacking};
use parking_lot::Mutex;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const BATCH: u64 = 8;
const LAYOUT: Layout = Layout::WriteOblivious {
    batch_pages: BATCH as u32,
};
const CHUNKS: u64 = 12;

fn shape() -> Shape {
    common::shape(LAYOUT, CHUNKS)
}

/// Batches after which a place is used again.
fn extents() -> u64 {
    (shape().total_pages - 4) / (1 + 2 * BATCH)
}

/// What the disk is told, reads apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Write { page: u64, pages: u64 },
    Sync,
}

struct Watched {
    disk: Arc<dyn Backing>,
    trace: Arc<Mutex<Vec<Op>>>,
    reads: Arc<Mutex<BTreeSet<u64>>>,
    container: ContainerBacking,
}

impl Watched {
    /// A container with some files, attached to a disk that is watched.
    fn new() -> Self {
        Self::with_chunks(CHUNKS)
    }

    fn with_chunks(chunks: u64) -> Self {
        let plain = MemBacking::new();
        let trace: Arc<Mutex<Vec<Op>>> = Arc::default();
        let reads: Arc<Mutex<BTreeSet<u64>>> = Arc::default();
        let watched = InterceptBacking::new(plain);
        let (seen, looked) = (trace.clone(), reads.clone());
        watched.set_file_hook(Some(Arc::new(move |op| {
            let whole = |offset: u64, len: usize| {
                assert_eq!(
                    (offset % PAGE as u64, len % PAGE),
                    (0, 0),
                    "a part of a page"
                );
                (offset / PAGE as u64, (len / PAGE) as u64)
            };
            match *op {
                FileOp::WriteAt { offset, data, .. } => {
                    let (page, pages) = whole(offset, data.len());
                    seen.lock().push(Op::Write { page, pages });
                }
                FileOp::ReadAt { offset, len, .. } if len >= PAGE => {
                    let (page, pages) = whole(offset, len);
                    looked.lock().extend(page..page + pages);
                }
                FileOp::SyncData { .. } => seen.lock().push(Op::Sync),
                FileOp::SetLen { .. } | FileOp::PunchHole { .. } => {
                    panic!("a container never changes its size or releases space")
                }
                _ => {}
            }
            Ok(())
        })));
        let disk: Arc<dyn Backing> = Arc::new(watched);
        common::create(LAYOUT, &disk, chunks);
        let container = common::open(&disk).unwrap();
        for name in ["a", "b", "c"] {
            let file = container.open(name, true).unwrap();
            file.write_at(0, &[1; CHUNK_BYTES as usize]).unwrap();
            file.sync_data().unwrap();
        }
        trace.lock().clear();
        Self {
            disk,
            trace,
            reads,
            container,
        }
    }

    fn take(&self) -> Vec<Op> {
        std::mem::take(&mut self.trace.lock())
    }
}

/// One small commit: whatever it does, it changes at most eight pages.
type Work = fn(&dyn Backing, u64);

const WORKS: [Work; 5] = [
    // The same bytes over and over.
    |container, _| {
        container
            .open("a", false)
            .unwrap()
            .write_at(0, b"same")
            .unwrap()
    },
    // Pages in order.
    |container, at| {
        let offset = at * DATA as u64 % (CHUNK_BYTES - DATA as u64);
        container
            .open("b", false)
            .unwrap()
            .write_at(offset, &[at as u8; DATA])
            .unwrap();
    },
    // Pages at random in all files, more or fewer.
    |container, at| {
        let mut rng = StdRng::seed_from_u64(at);
        for _ in 0..rng.random_range(1..=6) {
            let name = ["a", "b", "c"][rng.random_range(0..3)];
            let page = rng.random_range(0..CHUNK_BYTES / DATA as u64);
            container
                .open(name, false)
                .unwrap()
                .write_at(page * DATA as u64, &[rng.random(); 100])
                .unwrap();
        }
    },
    // Discards.
    |container, at| {
        container
            .open("c", false)
            .unwrap()
            .punch_hole(at * 9000 % CHUNK_BYTES, 9000)
            .unwrap();
        // One that discards nothing any more is a commit, too.
        container.open("mark", true).unwrap();
        container.remove("mark").unwrap();
    },
    // No data at all: files come and go.
    |container, at| {
        if at % 2 == 0 {
            container.open("new", true).unwrap();
        } else {
            container.remove("new").unwrap();
        }
    },
];

/// Watching every write from the first to the last, once around the disk
/// and more: the trace of each of five very different workloads is one and
/// the same, and it is the one that the number of batches alone predicts.
#[test]
fn the_writes_of_different_workloads_cannot_be_told_apart() {
    let commits = 2 * extents() + 5;
    let traces = std::thread::scope(|scope| {
        WORKS
            .map(|work| {
                scope.spawn(move || {
                    let watched = Watched::new();
                    let mut trace = Vec::new();
                    for at in 0..commits {
                        work(&watched.container, at);
                        watched.container.sync_dir("").unwrap();
                        trace.push(watched.take());
                    }
                    trace
                })
            })
            .map(|worker| worker.join().unwrap())
    });
    let Op::Write { page, .. } = traces[0][0][0] else {
        panic!("{:?}", traces[0][0]);
    };
    let first = (page - 2) / (1 + 2 * BATCH);
    let last = shape().total_pages - 1;
    // The first root page of the first commit is either of two.
    let side = match traces[0][0][2] {
        Op::Write { page, .. } => page,
        Op::Sync => panic!("{:?}", traces[0][0]),
    };
    for (number, trace) in traces.iter().enumerate() {
        for (at, ops) in (0..).zip(trace) {
            let page = 2 + (first + at) % extents() * (1 + 2 * BATCH);
            let root = (side + at) % 2;
            let expected = [
                Op::Write {
                    page,
                    pages: 1 + 2 * BATCH,
                },
                Op::Sync,
                Op::Write {
                    page: root,
                    pages: 1,
                },
                Op::Write {
                    page: last - 1 + root,
                    pages: 1,
                },
                Op::Sync,
            ];
            assert_eq!(ops[..], expected, "workload {number}, commit {at}");
        }
    }
}

/// Two images, some commits apart, of each workload: the same pages differ,
/// every page of these batches does, whether it holds new content, moved
/// content or none, and no other.
#[test]
fn snapshots_show_how_much_was_written_and_not_where() {
    let differences = WORKS.map(|work| {
        let watched = Watched::new();
        let before = image(&*watched.disk);
        for at in 0..7 {
            work(&watched.container, at);
            watched.container.sync_dir("").unwrap();
        }
        let after = image(&*watched.disk);
        let pages = before.chunks(PAGE).zip(after.chunks(PAGE)).enumerate();
        pages
            .filter(|(_, (before, after))| before != after)
            .map(|(page, _)| page as u64)
            .collect::<Vec<_>>()
    });
    for pages in &differences {
        assert_eq!(pages, &differences[0]);
        assert_eq!(pages.len() as u64, 4 + 7 * (1 + 2 * BATCH));
    }
}

/// What this layout does not hide, stated so that it is known: the number
/// of batches grows with the number of changed pages, and a read goes where
/// the page is, which is where its last write went.
#[test]
fn the_size_of_a_commit_and_the_places_of_reads_show() {
    let watched = Watched::new();
    let file = watched.container.open("a", false).unwrap();
    let batches = |pages: u64| {
        file.write_at(0, &vec![7; pages as usize * DATA]).unwrap();
        file.sync_data().unwrap();
        let trace = watched.take();
        trace
            .iter()
            .filter(|op| matches!(op, Op::Write { pages, .. } if *pages > 1))
            .count() as u64
    };
    assert_eq!([1, 8, 9, 33].map(batches), [1, 1, 2, 5]);

    file.write_at(20 * DATA as u64, &[8]).unwrap();
    file.sync_data().unwrap();
    let Op::Write { page, .. } = watched.take()[0] else {
        unreachable!()
    };
    watched.reads.lock().clear();
    file.read_at(20 * DATA as u64, &mut [0]).unwrap();
    assert_eq!(*watched.reads.lock(), BTreeSet::from([page + 1]));
}

/// The content of the files, each page of which has one value throughout:
/// what each page of each file holds, or that it fails.
fn values(container: &dyn Backing) -> Vec<Result<u8, String>> {
    let mut values = Vec::new();
    for name in ["a", "b", "c"] {
        let file = container.open(name, false).unwrap();
        for page in 0..CHUNK_BYTES / DATA as u64 {
            let mut bytes = [0; DATA];
            let read = file.read_at(page * DATA as u64, &mut bytes);
            values.push(match read {
                Ok(()) => {
                    assert!(bytes.iter().all(|byte| *byte == bytes[0]));
                    Ok(bytes[0])
                }
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{error}");
                    Err(error.to_string())
                }
            });
        }
    }
    values
}

/// `commits` commits of one to twenty random whole pages.
fn random_commits(container: &dyn Backing, rng: &mut StdRng, commits: u64) {
    for _ in 0..commits {
        for _ in 0..rng.random_range(1..=20) {
            let name = ["a", "b", "c"][rng.random_range(0..3)];
            let page = rng.random_range(0..CHUNK_BYTES / DATA as u64);
            let file = container.open(name, false).unwrap();
            file.write_at(page * DATA as u64, &[rng.random(); DATA])
                .unwrap();
        }
        container.sync_dir("").unwrap();
    }
}

fn disk_with(image: &[u8]) -> Arc<dyn Backing> {
    let disk: Arc<dyn Backing> = Arc::new(MemBacking::new());
    disk.open(CONTAINER, true)
        .unwrap()
        .write_at(0, image)
        .unwrap();
    disk
}

fn put(disk: &Arc<dyn Backing>, page: usize, bytes: &[u8]) {
    disk.open(CONTAINER, false)
        .unwrap()
        .write_at((page * PAGE) as u64, bytes)
        .unwrap();
}

/// Four parts of a long loop at once.
fn in_four<T: Send>(part: impl Fn(usize) -> T + Sync) -> [T; 4] {
    std::thread::scope(|scope| {
        let part = &part;
        [0, 1, 2, 3]
            .map(|worker| scope.spawn(move || part(worker)))
            .map(|worker| worker.join().unwrap())
    })
}

/// Each page of the container damaged in turn, then written over a whole
/// turn of moves: at most one page of one file is lost, no other ever
/// changes, the loss stays until the page is written again, and only the
/// tables refuse the attach.
#[test]
fn one_damaged_page_costs_at_most_one_page_however_often_it_moves() {
    let watched = Watched::new();
    let mut rng = StdRng::seed_from_u64(3);
    random_commits(&watched.container, &mut rng, extents());
    let expected = values(&watched.container);
    let settled = image(&*watched.disk);
    let pages = settled.len() / PAGE;
    let outcomes = in_four(|worker| {
        let mut refused = 0;
        let mut lost = 0;
        let mut disk = disk_with(&settled);
        for page in (worker..pages).step_by(4) {
            let mut damaged = settled[page * PAGE..][..PAGE].to_vec();
            damaged[2000] ^= 1;
            put(&disk, page, &damaged);
            let Ok(container) = common::open(&disk) else {
                refused += 1;
                put(&disk, page, &settled[page * PAGE..][..PAGE]);
                continue;
            };
            let found = values(&container);
            let failed: Vec<usize> = (0..found.len()).filter(|at| found[*at].is_err()).collect();
            assert!(failed.len() <= 1, "page {page}: {failed:?}");
            let wrong = found
                .iter()
                .zip(&expected)
                .any(|(found, expected)| found.is_ok() && found != expected);
            assert!(!wrong, "page {page}");
            lost += failed.len();
            if failed.is_empty() || lost % 8 != 0 {
                drop(container);
                put(&disk, page, &settled[page * PAGE..][..PAGE]);
                continue;
            }
            let failed = failed[0];
            // A turn later the damaged page was moved, too.
            for _ in 0..extents() {
                container.open("d", true).unwrap();
                container.sync_dir("").unwrap();
                container.remove("d").unwrap();
            }
            drop(container);
            let container = common::open(&disk).unwrap();
            let moved = values(&container);
            assert!(moved[failed].as_ref().unwrap_err().contains("given up"));
            let per_file = moved.len() / 3;
            let file = container
                .open(["a", "b", "c"][failed / per_file], false)
                .unwrap();
            file.write_at((failed % per_file * DATA) as u64, &[77; DATA])
                .unwrap();
            container.sync_dir("").unwrap();
            let mut repaired = expected.clone();
            repaired[failed] = Ok(77);
            assert_eq!(values(&container), repaired, "page {page}");
            disk = disk_with(&settled);
        }
        (refused, lost)
    });
    let refused: usize = outcomes.iter().map(|(refused, _)| refused).sum();
    let lost: usize = outcomes.iter().map(|(_, lost)| lost).sum();
    assert_eq!(refused, 2, "the two tables");
    assert_eq!(lost, expected.len());
}

/// The container's own tables are stored once, and one that never changes
/// is only ever moved. Attached, the daemon has it in memory: when its
/// sector goes bad it is written again, and the next attach finds it.
#[cfg(unix)]
#[test]
fn a_table_that_goes_bad_while_attached_is_written_again() {
    let settled = image(&*Watched::new().disk);
    let pages = settled.len() / PAGE;
    let tables: Vec<usize> = in_four(|worker| {
        let disk = disk_with(&settled);
        let refuses = |page: &usize| {
            let mut damaged = settled[page * PAGE..][..PAGE].to_vec();
            damaged[2000] ^= 1;
            put(&disk, *page, &damaged);
            let refused = common::open(&disk).is_err();
            put(&disk, *page, &settled[page * PAGE..][..PAGE]);
            refused
        };
        (worker..pages)
            .step_by(4)
            .filter(refuses)
            .collect::<Vec<_>>()
    })
    .concat();
    assert_eq!(tables.len(), 2, "{tables:?}");
    for table in tables {
        let disk = MemBacking::new();
        let file = disk.open(CONTAINER, true).unwrap();
        file.write_at(0, &settled).unwrap();
        let disk = Arc::new(InterceptBacking::new(disk));
        let attached: Arc<dyn Backing> = disk.clone();
        let container = common::open(&attached).unwrap();
        let expected = values(&container);
        disk.set_file_hook(Some(Arc::new(move |op| match op {
            FileOp::ReadAt { offset, len, .. }
                if (*offset..offset + *len as u64).contains(&((table * PAGE) as u64)) =>
            {
                Err(io::Error::from_raw_os_error(5))
            }
            _ => Ok(()),
        })));
        let file = container.open("a", false).unwrap();
        // Nothing but a file's content changes, so no table does.
        for _ in 0..extents() {
            file.write_at(0, &[1; DATA]).unwrap();
            file.sync_data().unwrap();
        }
        drop((file, container));
        let container = common::open(&attached).unwrap();
        assert_eq!(values(&container), expected, "page {table}");
    }
}

/// A damaged descriptor is made up for by the rest of its batch, and by an
/// earlier repetition of its slice of the map. With one of its new pages
/// damaged as well nobody knows which page that was, so the container is
/// refused, or its older content would pass for the current one.
#[test]
fn a_damaged_descriptor_never_brings_older_content_back() {
    // Its map takes five descriptors.
    let watched = Watched::with_chunks(60);
    let mut rng = StdRng::seed_from_u64(4);
    random_commits(&watched.container, &mut rng, 40);
    let settled = image(&*watched.disk);
    let before = values(&watched.container);
    random_commits(&watched.container, &mut rng, 1);
    let batches: Vec<u64> = watched
        .take()
        .iter()
        .rev()
        .filter_map(|op| match op {
            Op::Write { page, pages } if *pages > 1 => Some(*page),
            _ => None,
        })
        .take_while(|page| {
            let at = *page as usize * PAGE;
            image(&*watched.disk)[at..at + PAGE] != settled[at..at + PAGE]
        })
        .collect();
    let expected = values(&watched.container);
    assert_ne!(expected, before);
    let current = image(&*watched.disk);
    let damaged = |pages: &[u64]| {
        let mut image = current.clone();
        for page in pages {
            image[*page as usize * PAGE + 99] ^= 1;
        }
        common::open(&disk_with(&image))
    };
    // All of the last commit's descriptors at once.
    assert_eq!(values(&damaged(&batches).unwrap()), expected);
    for descriptor in &batches {
        for page in 1..=BATCH {
            let error = damaged(&[*descriptor, descriptor + page]).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(error.to_string().contains("one of its pages"), "{error}");
        }
        for page in BATCH + 1..=2 * BATCH {
            let container = damaged(&[*descriptor, descriptor + page]).unwrap();
            let found = values(&container);
            let wrong = found
                .iter()
                .zip(&expected)
                .filter(|(found, expected)| found != expected);
            assert!(wrong.clone().count() <= 1);
            assert!(wrong.clone().all(|(found, _)| found.is_err()));
        }
    }
}

/// Someone who can write to the disk puts older pages back in their own
/// places, where they authenticate. The container knows which batch every
/// place must hold, so none passes for current: an old page is damage. Only
/// the whole container of an earlier moment, roots included, is accepted.
#[test]
fn an_older_page_put_back_is_never_read() {
    let watched = Watched::new();
    let mut rng = StdRng::seed_from_u64(5);
    random_commits(&watched.container, &mut rng, extents() / 2);
    let older = image(&*watched.disk);
    random_commits(&watched.container, &mut rng, extents());
    let expected = values(&watched.container);
    let current = image(&*watched.disk);
    let pages = current.len() / PAGE;
    let lost = in_four(|worker| {
        let mut lost = 0;
        let disk = disk_with(&current);
        for page in (2 + worker..pages - 2).step_by(4) {
            put(&disk, page, &older[page * PAGE..][..PAGE]);
            if let Ok(container) = common::open(&disk) {
                for (found, expected) in values(&container).iter().zip(&expected) {
                    match found {
                        Ok(_) => assert_eq!(found, expected, "page {page}"),
                        Err(_) => lost += 1,
                    }
                }
            }
            put(&disk, page, &current[page * PAGE..][..PAGE]);
        }
        lost
    });
    assert_eq!(lost.iter().sum::<usize>(), expected.len());
    ContainerBacking::open(&disk_with(&older), &KEYS).unwrap();
}

/// The older page is of the very same part of the same file: written alone
/// again and again, it comes to the same place a turn later.
#[test]
fn an_older_copy_of_the_same_page_in_the_same_place_is_damage() {
    let watched = Watched::new();
    let file = watched.container.open("a", false).unwrap();
    let commit = |value: u8| {
        file.write_at(0, &[value; DATA]).unwrap();
        file.sync_data().unwrap();
        let trace = watched.take();
        let Op::Write { page, .. } = trace[0] else {
            panic!("{trace:?}");
        };
        page
    };
    let place = commit(101);
    let older = image(&*watched.disk);
    for _ in 1..extents() {
        commit(5);
    }
    assert_eq!(commit(102), place);
    let current = image(&*watched.disk);
    let read = |image: &[u8]| {
        let container = common::open(&disk_with(image)).unwrap();
        let mut bytes = [0; DATA];
        let file = container.open("a", false).unwrap();
        file.read_at(0, &mut bytes).map(|()| bytes[0])
    };
    let at = (place as usize + 1) * PAGE;
    assert_eq!((read(&older).unwrap(), read(&current).unwrap()), (101, 102));
    let mut mixed = current;
    mixed[at..at + PAGE].copy_from_slice(&older[at..at + PAGE]);
    let error = read(&mixed).unwrap_err();
    assert!(error.to_string().contains("another page"), "{error}");
}
