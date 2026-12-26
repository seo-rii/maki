//! A container that writes at a beat: what an observer of the disk sees is
//! the same whether nobody uses the container or somebody writes as fast as
//! it takes, and whoever syncs still knows what is durable.

mod common;

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use common::{attach, image, paced, paced_by, Hand};
use maki_backing::{Backing, MemBacking};
use maki_container::{Beat, ContainerBacking, Cover, Layout, CHUNK_BYTES, CONTAINER, DATA, PAGE};
use maki_test_support::intercept::{FileOp, InterceptBacking};
use parking_lot::Mutex;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const BATCH: u64 = 8;
const LAYOUT: Layout = Layout::WriteOblivious {
    batch_pages: BATCH as u32,
};

const NAMES: [&str; 3] = ["a", "b", "c"];

/// A container with three files of a chunk each, full of ones.
fn filled() -> Arc<InterceptBacking<MemBacking>> {
    let watched = Arc::new(InterceptBacking::new(MemBacking::new()));
    let disk: Arc<dyn Backing> = watched.clone();
    common::create(LAYOUT, &disk, 12);
    let container = common::open(&disk).unwrap();
    for name in NAMES {
        let file = container.open(name, true).unwrap();
        file.write_at(0, &[1; CHUNK_BYTES as usize]).unwrap();
        file.sync_data().unwrap();
    }
    watched
}

/// What the disk is asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Read(u64, usize),
    Write(u64, usize),
    Sync,
    Other,
}

fn record(disk: &InterceptBacking<MemBacking>) -> Arc<Mutex<Vec<Op>>> {
    let trace: Arc<Mutex<Vec<Op>>> = Arc::default();
    let seen = trace.clone();
    disk.set_file_hook(Some(Arc::new(move |op| {
        seen.lock().push(match *op {
            FileOp::ReadAt { offset, len, .. } => Op::Read(offset, len),
            FileOp::WriteAt { offset, data, .. } => Op::Write(offset, data.len()),
            FileOp::SyncData { .. } => Op::Sync,
            _ => Op::Other,
        });
        Ok(())
    })));
    trace
}

/// One change after another until the container is let go, which are counted.
type Work = fn(&ContainerBacking, &AtomicBool, &AtomicU64);

const WORKS: [Work; 4] = [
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
    // Reads.
    |container, over, made| {
        let mut rng = StdRng::seed_from_u64(2);
        let mut done = 0;
        while !over.load(Ordering::Relaxed) {
            let file = container.open(NAMES[done as usize % 3], false).unwrap();
            let mut bytes = [0; 9000];
            file.read_at(rng.random_range(0..CHUNK_BYTES - 9000), &mut bytes)
                .unwrap();
            assert!(bytes.iter().all(|byte| *byte == 1));
            done += 1;
            made.store(done, Ordering::Relaxed);
        }
    },
    // Files come and go, and discards.
    |container, over, made| {
        let mut done = 0;
        while !over.load(Ordering::Relaxed) {
            let file = container.open("new", true).unwrap();
            file.write_at(done * 5000 % CHUNK_BYTES, &[7; 5000])
                .unwrap();
            file.punch_hole(0, 20_000).unwrap();
            let kept = done % 3 == 0 && file.sync_data().is_err();
            container.remove("new").unwrap();
            if kept {
                break;
            }
            done += 1;
            made.store(done, Ordering::Relaxed);
        }
    },
];

/// Everything that an observer sees who is told of every read and write from
/// the attach on, once around the disk and more: with a container that is
/// held in memory it is the same, operation by operation, for five
/// workloads of which one is none at all, and what the numbers of batches
/// alone predict. Neither the size of a commit shows, nor a sync, nor a
/// read, nor that the container is not in use.
#[test]
fn nothing_shows_whether_a_paced_container_is_in_use() {
    let base = filled();
    let base: Arc<dyn Backing> = base;
    let base = image(&*base);
    let extents = (base.len() / PAGE - 4) as u64 / (1 + 2 * BATCH);
    for batches in [1, 3] {
        // So many beats and `more` once a work, if there is one, has made some
        // changes: before that, it looks like a container that nobody uses.
        // Returns how many it were in all.
        let run = |more: u64, work: Option<Work>| {
            let plain = MemBacking::new();
            let file = plain.open(CONTAINER, true).unwrap();
            file.write_at(0, &base).unwrap();
            let watched = Arc::new(InterceptBacking::new(plain));
            let trace = record(&watched);
            let disk: Arc<dyn Backing> = watched;
            let hand = Arc::new(Hand::default());
            let container = attach(&disk, &paced(&hand, batches, true)).unwrap();
            let attached = std::mem::take(&mut *trace.lock());
            let (over, made) = (AtomicBool::new(false), AtomicU64::new(0));
            let many = || made.load(Ordering::Relaxed) > 10;
            std::thread::scope(|scope| {
                let worker = scope.spawn(|| work.map(|work| work(&container, &over, &made)));
                let beats =
                    hand.beats_from(|| work.is_none() || many() || worker.is_finished(), more);
                let seen = trace.lock().clone();
                assert_eq!(many(), work.is_some(), "it made {made:?} changes");
                over.store(true, Ordering::Relaxed);
                // Whoever still waits gets an answer.
                while !worker.is_finished() {
                    hand.beat(1);
                }
                worker.join().unwrap();
                (attached, beats, seen)
            })
        };
        let runs = std::thread::scope(|scope| {
            let run = |work| scope.spawn(move || run(extents + 10, Some(work)));
            WORKS.map(run).map(|worker| worker.join().unwrap())
        });
        let most = runs.iter().map(|(_, beats, _)| *beats).max().unwrap();
        // Nobody uses this one.
        let (attached, beats, unused) = run(most, None);
        assert_eq!(beats, most);
        assert!(!unused
            .iter()
            .any(|op| matches!(op, Op::Read(..) | Op::Other)));
        // The writes and the sync of the batches, two roots and theirs.
        let step = batches as usize + 4;
        assert_eq!(unused.len(), most as usize * step, "{batches}");
        for step in unused.chunks(step) {
            let (pages, roots) = step.split_at(batches as usize);
            let extent = (1 + 2 * BATCH) as usize * PAGE;
            assert!(pages
                .iter()
                .all(|op| matches!(op, Op::Write(_, len) if *len == extent)));
            assert!(matches!(
                roots,
                [Op::Sync, Op::Write(_, PAGE), Op::Write(_, PAGE), Op::Sync]
            ));
        }
        for (number, (attach, beats, trace)) in runs.iter().enumerate() {
            assert_eq!(attach.len(), attached.len(), "workload {number}");
            let same = trace[..] == unused[..*beats as usize * step];
            assert!(same, "workload {number}, {batches} batches");
        }
    }
}

/// What the container does, and its thread's calls of the beat.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Event {
    Prepare,
    Due,
    /// So many pages, in however many calls.
    Read(usize),
    Disk(Op),
}

struct Watched {
    hand: Hand,
    events: Arc<Mutex<Vec<Event>>>,
}

impl Beat for Watched {
    fn prepare(&self) -> bool {
        self.events.lock().push(Event::Prepare);
        self.hand.prepare()
    }

    fn due(&self) -> bool {
        let due = self.hand.due();
        self.events.lock().push(Event::Due);
        due
    }

    fn stop(&self) {
        self.hand.stop();
    }
}

/// Without `resident`, the pages that a beat moves are read before the
/// container gets ready for it. A disk that takes long for them takes as
/// long in a container that nobody uses as in one that is in the middle of a
/// large commit, so neither misses a beat that the other one keeps.
#[test]
fn an_unused_container_reads_when_a_used_one_does() {
    let base = filled();
    let base: Arc<dyn Backing> = base;
    let base = image(&*base);
    let run = |used: bool| {
        let plain = MemBacking::new();
        let file = plain.open(CONTAINER, true).unwrap();
        file.write_at(0, &base).unwrap();
        let watched = Arc::new(InterceptBacking::new(plain));
        let events: Arc<Mutex<Vec<Event>>> = Arc::default();
        let seen = events.clone();
        watched.set_file_hook(Some(Arc::new(move |op| {
            let mut events = seen.lock();
            match (op, events.last_mut()) {
                (FileOp::ReadAt { len, .. }, Some(Event::Read(pages))) => *pages += len / PAGE,
                (FileOp::ReadAt { len, .. }, _) => events.push(Event::Read(len / PAGE)),
                (FileOp::WriteAt { offset, data, .. }, _) => {
                    events.push(Event::Disk(Op::Write(*offset, data.len())));
                }
                (FileOp::SyncData { .. }, _) => events.push(Event::Disk(Op::Sync)),
                _ => events.push(Event::Disk(Op::Other)),
            }
            Ok(())
        })));
        let disk: Arc<dyn Backing> = watched;
        let beat = Arc::new(Watched {
            hand: Hand::default(),
            events: events.clone(),
        });
        let container = attach(&disk, &paced_by(beat.clone(), 2, false)).unwrap();
        // Not every batch moves pages that are there.
        let reads = |event: &Event| matches!(event, Event::Read(1..));
        for _ in 0..1000 {
            events.lock().clear();
            beat.hand.beat(1);
            if events.lock().iter().any(reads) {
                break;
            }
        }
        for value in 0..5 {
            if used {
                let file = container.open("a", false).unwrap();
                // Five beats, and less than the write buffer.
                file.write_at(0, &[value; 40 * DATA]).unwrap();
            }
            beat.hand.beat(8);
        }
        let events = events.lock().clone();
        events
    };
    let unused = run(false);
    let reads = unused.iter();
    let reads = reads.filter(|event| matches!(event, Event::Read(_)));
    assert!(reads.count() > 5);
    let used = run(true);
    for (at, (unused, used)) in unused.iter().zip(&used).enumerate() {
        assert_eq!(unused, used, "event {at}");
    }
    assert_eq!(unused.len(), used.len());
}

/// Work is reported, time is not.
#[test]
fn a_commit_with_something_to_write_is_reported() {
    let disk: Arc<dyn Backing> = filled();
    let hand = Arc::new(Hand::default());
    let wrote = Arc::new(AtomicU64::new(0));
    let mut cover = paced(&hand, 1, true);
    let count = wrote.clone();
    cover.pace.as_mut().unwrap().wrote = Arc::new(move || {
        count.fetch_add(1, Ordering::SeqCst);
    });
    let container = attach(&disk, &cover).unwrap();
    hand.beat(5);
    assert_eq!(wrote.load(Ordering::SeqCst), 0);
    let file = container.open("a", false).unwrap();
    for commits in 1..=2 {
        file.write_at(0, &[commits as u8; 20 * DATA]).unwrap();
        hand.beat(10);
        assert_eq!(wrote.load(Ordering::SeqCst), commits);
    }
}

/// What a sync waits for, and what a write does not wait for.
#[test]
fn a_sync_returns_with_the_beat_that_made_it_durable() {
    let disk: Arc<dyn Backing> = filled();
    let hand = Arc::new(Hand::default());
    let container = attach(&disk, &paced(&hand, 1, false)).unwrap();
    hand.beat(2);
    let file = container.open("a", false).unwrap();
    // Three batches, so three beats.
    file.write_at(0, &[2; 20 * DATA]).unwrap();
    let on_disk = || {
        let mut bytes = [0; 20 * DATA];
        let copy: Arc<dyn Backing> = Arc::new(MemBacking::new());
        let file = copy.open(CONTAINER, true).unwrap();
        file.write_at(0, &image(&*disk)).unwrap();
        let file = common::open(&copy).unwrap().open("a", false).unwrap();
        file.read_at(0, &mut bytes).unwrap();
        assert!(bytes.iter().all(|byte| *byte == bytes[0]));
        bytes[0]
    };
    let returned = AtomicU64::new(0);
    std::thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(|| {
                file.sync_data().unwrap();
                assert_eq!(on_disk(), 2);
                returned.fetch_add(1, Ordering::SeqCst);
            });
        }
        for beat in 1..=3 {
            assert_eq!(
                (on_disk(), returned.load(Ordering::SeqCst)),
                (1, 0),
                "{beat}"
            );
            hand.beat(1);
        }
        assert_eq!(on_disk(), 2);
    });
    // Nothing changed since: no beat is needed.
    file.sync_data().unwrap();
    assert_eq!(returned.into_inner(), 3);
}

/// A failed commit is reported to whoever waits for it, to each once, and
/// the container goes on.
#[test]
fn a_failed_commit_is_reported_and_made_up_for() {
    let watched = filled();
    let disk: Arc<dyn Backing> = watched.clone();
    let hand = Arc::new(Hand::default());
    let container = attach(&disk, &paced(&hand, 1, false)).unwrap();
    let failing = Arc::new(AtomicBool::new(true));
    let fails = failing.clone();
    watched.set_file_hook(Some(Arc::new(move |op| match op {
        FileOp::SyncData { .. } if fails.load(Ordering::SeqCst) => {
            Err(io::Error::from_raw_os_error(28))
        }
        _ => Ok(()),
    })));
    // Nobody waits for these.
    hand.beat(3);
    let file = container.open("a", false).unwrap();
    file.write_at(0, &[3; DATA]).unwrap();
    let sync = || {
        std::thread::scope(|scope| {
            let sync = scope.spawn(|| file.sync_data());
            while !sync.is_finished() {
                hand.beat(1);
            }
            sync.join().unwrap()
        })
    };
    for _ in 0..2 {
        assert_eq!(sync().unwrap_err().raw_os_error(), Some(28));
    }
    // So is it to a write that waits for room.
    let error = std::thread::scope(|scope| {
        let write = scope.spawn(|| {
            let file = container.open("b", false).unwrap();
            file.write_at(0, &[4; 100 * DATA])
        });
        while !write.is_finished() {
            hand.beat(1);
        }
        write.join().unwrap().unwrap_err()
    });
    assert_eq!(error.raw_os_error(), Some(28));
    failing.store(false, Ordering::SeqCst);
    sync().unwrap();
    drop((file, container));
    let file = common::open(&disk).unwrap().open("a", false).unwrap();
    let mut bytes = [0; DATA];
    file.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, [3; DATA]);
}

/// A release writes what is left at the beat, and then no more. Without one,
/// the container is let go in the middle of a commit, at once, and the next
/// attach finds the last whole one.
#[test]
fn a_container_ends_with_its_last_beat() {
    let watched = filled();
    let disk: Arc<dyn Backing> = watched.clone();
    let hand = Arc::new(Hand::default());
    let container = attach(&disk, &paced(&hand, 1, false)).unwrap();
    let file = container.open("a", false).unwrap();
    file.write_at(0, &[5; 20 * DATA]).unwrap();
    hand.beat(1);
    assert!(common::open(&disk).is_err(), "attached twice");
    drop((file, container));
    let hand = Arc::new(Hand::default());
    let container = attach(&disk, &paced(&hand, 1, false)).unwrap();
    let file = container.open("a", false).unwrap();
    let mut bytes = [0; 20 * DATA];
    file.read_at(0, &mut bytes).unwrap();
    assert!(bytes == [1; 20 * DATA]);
    file.write_at(0, &[6; 20 * DATA]).unwrap();
    std::thread::scope(|scope| {
        let release = scope.spawn(|| container.release_writer());
        while !release.is_finished() {
            hand.beat(1);
        }
        release.join().unwrap().unwrap();
    });
    let trace = record(&watched);
    assert!(file.write_at(0, &[7; 10]).is_err());
    assert!(file.sync_data().is_err());
    assert!(container.sync_dir("").is_err());
    container.release_writer().unwrap();
    file.read_at(0, &mut bytes).unwrap();
    assert!(bytes == [6; 20 * DATA]);
    drop((file, container));
    assert!(!trace.lock().iter().any(|op| matches!(op, Op::Write(..))));
    let file = common::open(&disk).unwrap().open("a", false).unwrap();
    file.read_at(0, &mut bytes).unwrap();
    assert!(bytes == [6; 20 * DATA]);
}

/// Writers, readers and syncs at the same time as the beat, on a container
/// that is held in memory or not: every read sees the last write, and what
/// was synced is there after the attach that follows.
#[test]
fn a_paced_container_holds_what_was_written() {
    for resident in [false, true] {
        let disk: Arc<dyn Backing> = filled();
        for round in 0..3u64 {
            let hand = Arc::new(Hand::default());
            let container = attach(&disk, &paced(&hand, 2, resident)).unwrap();
            std::thread::scope(|scope| {
                let mut number = 0;
                let workers = NAMES.map(|name| {
                    let container = &container;
                    let seed = round * 3 + number;
                    number += 1;
                    scope.spawn(move || {
                        let mut rng = StdRng::seed_from_u64(seed);
                        let file = container.open(name, false).unwrap();
                        let mut model: BTreeMap<u64, u8> = BTreeMap::new();
                        for _ in 0..60 {
                            let page = rng.random_range(0..CHUNK_BYTES / DATA as u64);
                            let value = rng.random();
                            file.write_at(page * DATA as u64, &[value; DATA]).unwrap();
                            model.insert(page, value);
                            if rng.random_bool(0.2) {
                                file.sync_data().unwrap();
                            }
                            for (page, value) in &model {
                                let mut bytes = [0; DATA];
                                file.read_at(page * DATA as u64, &mut bytes).unwrap();
                                assert_eq!(bytes, [*value; DATA], "{name}, page {page}");
                            }
                        }
                        file.sync_data().unwrap();
                    })
                });
                // One that fails is finished, too.
                while !workers.iter().all(|worker| worker.is_finished()) {
                    hand.beat(1);
                }
            });
            let content = |container: &ContainerBacking| {
                NAMES.map(|name| {
                    let mut bytes = vec![0; CHUNK_BYTES as usize];
                    let file = container.open(name, false).unwrap();
                    file.read_at(0, &mut bytes).unwrap();
                    bytes
                })
            };
            let expected = content(&container);
            drop(container);
            assert!(content(&common::open(&disk).unwrap()) == expected);
        }
    }
}

/// The fixed layout writes what changed, so a pace would promise what it
/// does not keep.
#[test]
fn the_fixed_layout_takes_no_cover() {
    let disk: Arc<dyn Backing> = Arc::new(MemBacking::new());
    common::create(Layout::Fixed, &disk, 1);
    let hand = Arc::new(Hand::default());
    for cover in [
        paced(&hand, 1, false),
        Cover {
            resident: true,
            pace: None,
        },
    ] {
        let error = attach(&disk, &cover).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
    common::open(&disk).unwrap();
}

#[test]
fn review_a_read_handle_does_not_report_a_write() {
    let disk: Arc<dyn Backing> = filled();
    let hand = Arc::new(Hand::default());
    let wrote = Arc::new(AtomicU64::new(0));
    let mut cover = paced(&hand, 1, false);
    let count = wrote.clone();
    cover.pace.as_mut().unwrap().wrote = Arc::new(move || {
        count.fetch_add(1, Ordering::SeqCst);
    });
    let container = attach(&disk, &cover).unwrap();
    hand.beat(2);
    assert_eq!(wrote.load(Ordering::SeqCst), 0);
    drop(container.open("a", false).unwrap());
    hand.beat(2);
    assert_eq!(wrote.load(Ordering::SeqCst), 0);
}

#[test]
fn review_closing_a_named_file_does_not_make_sync_depend_on_an_empty_commit() {
    let watched = filled();
    let disk: Arc<dyn Backing> = watched.clone();
    let hand = Arc::new(Hand::default());
    let container = attach(&disk, &paced(&hand, 1, false)).unwrap();
    hand.beat(1);
    watched.set_file_hook(Some(Arc::new(|op| match op {
        FileOp::SyncData { .. } => Err(io::Error::from_raw_os_error(28)),
        _ => Ok(()),
    })));
    hand.during(|| container.sync_dir("")).unwrap();
    drop(container.open("a", false).unwrap());
    hand.during(|| container.sync_dir("")).unwrap();
}

#[test]
fn only_persisted_changes_count_as_work() {
    let disk: Arc<dyn Backing> = filled();
    let hand = Arc::new(Hand::default());
    let wrote = Arc::new(AtomicU64::new(0));
    let mut cover = paced(&hand, 1, false);
    let count = wrote.clone();
    cover.pace.as_mut().unwrap().wrote = Arc::new(move || {
        count.fetch_add(1, Ordering::SeqCst);
    });
    let container = attach(&disk, &cover).unwrap();
    let expect = |n| {
        hand.beat(3);
        assert_eq!(wrote.load(Ordering::SeqCst), n);
    };
    let file = container.open("a", false).unwrap();
    let other = container.open("a", false).unwrap();
    let free = container.free_bytes().unwrap().unwrap();
    expect(0);

    assert!(container.remove("missing").is_err());
    assert!(container.rename("missing", "a").is_err());
    assert!(container.create_dir_all("a/child").is_err());
    container.rename("a", "a").unwrap();
    file.allocate_range(0, CHUNK_BYTES).unwrap();
    expect(0);

    let too_long = format!("parent/{}", "x".repeat(112));
    assert!(container.create_dir_all(&too_long).is_err());
    assert!(container.exists("parent").unwrap());
    expect(1);
    container.create_dir_all("parent").unwrap();
    expect(1);

    // An overwrite can change only the data. An unlink leaves the
    // reservation intact until the last handle goes away.
    file.write_at(0, &[2; DATA]).unwrap();
    expect(2);
    container.remove("a").unwrap();
    expect(3);
    drop(file);
    expect(3);
    assert_eq!(container.free_bytes().unwrap(), Some(free));
    drop(other);
    expect(4);
    assert_eq!(container.free_bytes().unwrap(), Some(free + CHUNK_BYTES));
    drop(container);
    assert!(common::open(&disk).unwrap().exists("parent").unwrap());
}
