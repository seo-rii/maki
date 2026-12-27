//! What a container asks of its store while a commit is under way.

use std::time::Duration;

use maki_backing::MemBacking;
use maki_test_support::FakeContainerKeys;

use super::*;
use crate::plan::Need;
use crate::store::Sink;

/// A store whose commit takes until somebody reads, and whose reads during a
/// commit take until the container knows that it is over.
struct Slow {
    store: Box<dyn Store>,
    seen: Mutex<Seen>,
    changed: Condvar,
}

#[derive(Default)]
struct Seen {
    commits: bool,
    is_over: bool,
    /// What was asked for since the commit began.
    reads: Vec<Vec<Option<u64>>>,
}

impl Slow {
    fn change(&self, change: impl FnOnce(&mut Seen)) {
        change(&mut self.seen.lock());
        self.changed.notify_all();
    }

    fn wait(&self, until: impl Fn(&Seen) -> bool) {
        let mut seen = self.seen.lock();
        while !until(&seen) {
            let wait = self.changed.wait_for(&mut seen, Duration::from_secs(60));
            assert!(!wait.timed_out(), "nothing happens any more");
        }
    }
}

impl Store for Arc<Slow> {
    fn read(&self, wanted: &[Option<u64>], sink: &mut Sink<'_>) -> io::Result<()> {
        if self.seen.lock().commits {
            self.change(|seen| seen.reads.push(wanted.to_vec()));
            self.wait(|seen| seen.is_over);
        }
        self.store.read(wanted, sink)
    }

    fn commit(&self, pages: &Arc<Pages>, steps: &Steps<'_>) -> Result<(), Failed> {
        self.store.commit(pages, steps)?;
        self.change(|seen| seen.commits = true);
        self.wait(|seen| !seen.reads.is_empty());
        Ok(())
    }
}

/// Holds the place of a store.
struct Nowhere;

impl Store for Nowhere {
    fn read(&self, _: &[Option<u64>], _: &mut Sink<'_>) -> io::Result<()> {
        unreachable!()
    }

    fn commit(&self, _: &Arc<Pages>, _: &Steps<'_>) -> Result<(), Failed> {
        unreachable!()
    }
}

/// A store that calls back in the middle of a read.
struct Between {
    store: Box<dyn Store>,
    in_turn: bool,
    /// How many pages each read had, from the interrupted one on.
    reads: Mutex<Vec<usize>>,
    call: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Store for Arc<Between> {
    fn reads_in_turn(&self) -> bool {
        self.in_turn
    }

    fn read(&self, wanted: &[Option<u64>], sink: &mut Sink<'_>) -> io::Result<()> {
        self.store.read(wanted, sink)?;
        let call = self.call.lock().take();
        if let Some(call) = call {
            call();
            self.reads.lock().clear();
        }
        self.reads.lock().push(wanted.len());
        Ok(())
    }

    fn commit(&self, pages: &Arc<Pages>, steps: &Steps<'_>) -> Result<(), Failed> {
        self.store.commit(pages, steps)
    }
}

/// A container with an empty file, and its store in another one.
fn container<S: Store + 'static>(wrap: impl FnOnce(Box<dyn Store>) -> S) -> ContainerBacking {
    let disk: Arc<dyn Backing> = Arc::new(MemBacking::new());
    let keys = FakeContainerKeys(5);
    let need = Need {
        files: 30,
        chunks: 4,
    };
    let layout = Layout::Oblivious { batch_pages: 8 };
    let shape = Shape::for_need(layout, need, 64 * DATA as u64, None).unwrap();
    ContainerBacking::create(&disk, &keys, shape, [3; 16], |container| {
        container.open("file", true).map(drop)
    })
    .unwrap();
    let mut container = ContainerBacking::open(&disk, &keys).unwrap();
    let attached = Arc::get_mut(&mut container.shared).unwrap();
    let shared = Arc::get_mut(&mut attached.shared).unwrap();
    let store = std::mem::replace(&mut shared.store, Box::new(Nowhere));
    shared.store = Box::new(wrap(store));
    container
}

fn between() -> (ContainerBacking, Arc<Between>) {
    between_with_pace(false)
}

fn between_with_pace(in_turn: bool) -> (ContainerBacking, Arc<Between>) {
    let mut between = None;
    let container = container(|store| {
        let store = Arc::new(Between {
            store,
            in_turn,
            reads: Mutex::default(),
            call: Mutex::default(),
        });
        between.insert(store).clone()
    });
    (container, between.unwrap())
}

/// A read, and a write of a part of a page, starts again if one of its pages
/// changes meanwhile. No other change does that: it would tell that the two
/// are close to each other.
#[test]
fn a_read_starts_again_only_for_its_own_pages() {
    let (container, between) = loop {
        let (container, between) = between();
        let file = container.open("file", false).unwrap();
        file.write_at(0, &[1; 80 * DATA]).unwrap();
        drop(file);
        // Not one of those in which chance has two of the pages share one.
        let is_fit = {
            let mut state = container.shared.shared.state.lock();
            let id = state.fs.open("file", false).unwrap();
            state.fs.are_apart(id, &[3, 4, 5, 60, 70])
        };
        if is_fit {
            break (container, between);
        }
    };
    let file = container.open("file", false).unwrap();
    let at = |page: u64| page * DATA as u64;
    let other = container.open("file", false).unwrap();
    type Change = fn(&dyn BackingFile, u64);
    let changes: [Change; 7] = [
        |file, at| file.punch_hole(at, DATA as u64).unwrap(),
        |file, at| file.write_at(at, &[7; DATA]).unwrap(),
        |file, at| file.write_at(at + 9, &[7; 9]).unwrap(),
        |file, at| file.punch_hole(at + 9, 9).unwrap(),
        // The page is where it was before, with another content.
        |file, at| {
            file.punch_hole(at, DATA as u64).unwrap();
            file.write_at(at, &[7; DATA]).unwrap();
        },
        |file, _| {
            file.punch_hole(0, 80 * DATA as u64).unwrap();
            file.write_at(0, &[7; 80 * DATA]).unwrap();
        },
        |file, _| {
            file.set_len(0).unwrap();
            file.write_at(0, &[7; 80 * DATA]).unwrap();
        },
    ];
    let cases = (0..changes.len()).flat_map(|number| {
        let of_page = [3, 4, 5, 60, 70].map(|changed| (number, changed));
        of_page.into_iter().take(if number < 5 { 5 } else { 1 })
    });
    let ways = [(false, false), (false, true), (true, false), (true, true)];
    for ((number, changed), (is_write, commits)) in
        cases.flat_map(|case| ways.into_iter().map(move |way| (case, way)))
    {
        let case = format!("{number}, page {changed}, write {is_write}, commits {commits}");
        file.write_at(0, &[1; 80 * DATA]).unwrap();
        file.sync_data().unwrap();
        let (other, change) = (other.clone(), changes[number]);
        *between.call.lock() = Some(Box::new(move || {
            change(&*other, at(changed));
            if commits {
                other.sync_data().unwrap();
            }
        }));
        let mut pages = [0; 2 * DATA];
        let is_own = if is_write {
            file.write_at(at(3) + 100, &[2; 50]).unwrap();
            changed == 3
        } else {
            file.read_at(at(3), &mut pages).unwrap();
            changed < 5
        };
        let reads = between.reads.lock().len();
        assert!(reads == 1 || is_own, "{case}: {reads} reads");

        // Nothing that was changed is lost or comes back.
        let mut expected = vec![1; 80 * DATA];
        let start = at(changed) as usize;
        match number {
            0 => expected[start..start + DATA].fill(0),
            1 | 4 => expected[start..start + DATA].fill(7),
            2 => expected[start + 9..start + 18].fill(7),
            3 => expected[start + 9..start + 18].fill(0),
            _ => expected.fill(7),
        }
        if !is_write {
            assert!(pages == expected[at(3) as usize..at(5) as usize], "{case}");
        } else {
            expected[at(3) as usize + 100..][..50].fill(2);
        }
        let mut all = vec![0; 80 * DATA];
        file.read_at(0, &mut all).unwrap();
        assert!(all == expected, "{case}");
    }
}

/// How often a read starts again, and how much it reads then, does not tell
/// whether its pages, or the changed one, are on the disk, in memory or
/// nowhere.
#[test]
fn a_read_that_starts_again_reads_as_much_again() {
    #[derive(Clone, Copy, Debug)]
    enum Is {
        Stored,
        Waiting,
        Nowhere,
    }
    let kinds = [Is::Stored, Is::Waiting, Is::Nowhere];
    for (changed, others) in kinds
        .into_iter()
        .flat_map(|one| kinds.map(|other| (one, other)))
    {
        let (container, between) = between();
        let file = container.open("file", false).unwrap();
        let at = |page: u64| page * DATA as u64;
        file.set_len(at(70)).unwrap();
        let of = |page| if page == 2 { changed } else { others };
        for page in (0..4).filter(|page| matches!(of(*page), Is::Stored)) {
            file.write_at(at(page), &[1; DATA]).unwrap();
        }
        file.sync_data().unwrap();
        for page in (0..4).filter(|page| matches!(of(*page), Is::Waiting)) {
            file.write_at(at(page), &[1; DATA]).unwrap();
        }
        let other = container.open("file", false).unwrap();
        *between.call.lock() = Some(Box::new(move || {
            other.write_at(at(2), &[7; DATA]).unwrap();
        }));
        let mut pages = [0; 4 * DATA];
        file.read_at(0, &mut pages).unwrap();
        let case = format!("changed {changed:?}, others {others:?}");
        assert_eq!(*between.reads.lock(), [4, 4], "{case}");
        for (page, bytes) in pages.chunks(DATA).enumerate() {
            let expected = match others {
                _ if page == 2 => 7,
                Is::Nowhere => 0,
                Is::Stored | Is::Waiting => 1,
            };
            assert!(bytes.iter().all(|byte| *byte == expected), "{case}: {page}");
        }
    }
}

/// A small write to a page that a commit has just taken is one read for the
/// store, like any other, also if the page is on the disk when it is over.
#[test]
fn a_page_of_the_commit_under_way_is_read_for_once() {
    let mut slow = None;
    let container = container(|store| {
        let store = Arc::new(Slow {
            store,
            seen: Mutex::default(),
            changed: Condvar::new(),
        });
        slow.insert(store).clone()
    });
    let slow = slow.unwrap();
    let file = container.open("file", false).unwrap();
    file.write_at(0, &[1; DATA]).unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            slow.wait(|seen| seen.commits);
            file.write_at(9, &[2; 50]).unwrap();
        });
        file.sync_data().unwrap();
        slow.change(|seen| seen.is_over = true);
    });
    assert_eq!(slow.seen.lock().reads, [[None]]);
    let mut page = [0; DATA];
    file.read_at(0, &mut page).unwrap();
    let expected = |at| if (9..59).contains(&at) { 2 } else { 1 };
    assert!(page
        .iter()
        .enumerate()
        .all(|(at, byte)| *byte == expected(at)));
}

#[test]
fn review_waiter_observes_failure_even_if_the_retry_finishes_first() {
    let (container, _) = between();
    let f = container.open("file", false).unwrap();
    f.write_at(0, &[1]).unwrap();
    let shared = &container.shared;
    std::thread::scope(|scope| {
        let (send, recv) = std::sync::mpsc::channel();
        let waiter = scope.spawn(move || {
            shared.wait(|state, changes| {
                let done = state.durable >= changes;
                if !done {
                    send.send(()).unwrap();
                }
                done
            })
        });
        recv.recv_timeout(Duration::from_secs(10)).unwrap();
        {
            // The observed state of a waiter that was scheduled only after the retry.
            let mut state = shared.state.lock();
            let changes = state.fs.revision();
            assert!(state.durable < changes);
            state.finish_attempt(changes, Some(&io::Error::from_raw_os_error(5)));
            shared.attempted.notify_all();
            state.finish_attempt(changes, None);
        }
        shared.attempted.notify_all();
        assert_eq!(waiter.join().unwrap().unwrap_err().raw_os_error(), Some(5));
    });
}

#[test]
fn a_commit_only_reports_to_waiters_for_the_changes_it_had() {
    let (container, _) = between();
    let f = container.open("file", false).unwrap();
    f.write_at(0, &[1]).unwrap();
    let mut state = container.shared.state.lock();
    let first = state.watch();
    let also_first = state.watch();
    assert!(Arc::ptr_eq(&first, &also_first));
    drop(state);
    f.write_at(1, &[2]).unwrap();
    let mut state = container.shared.state.lock();
    let next = state.watch();
    let error = io::Error::from_raw_os_error(5);
    state.finish_attempt(first.changes, Some(&error));
    assert_eq!(also_first.failure.get().unwrap().raw_os_error(), Some(5));
    assert!(next.failure.get().is_none());

    // The retry and a new caller see the later success. A subsequent
    // failure cannot change their result or that of the first caller.
    let retry = state.watch();
    state.finish_attempt(next.changes, None);
    drop(state);
    f.write_at(2, &[3]).unwrap();
    let mut state = container.shared.state.lock();
    let later = state.watch();
    state.finish_attempt(later.changes, Some(&error));
    assert!(next.failure.get().is_none());
    assert!(retry.failure.get().is_none());
    assert!(first.failure.get().is_some());
    assert!(later.failure.get().is_some());
    assert!(state.attempts.is_empty());
}

#[test]
fn review_a_stopped_pacer_cannot_accept_more_writes() {
    let disk: Arc<dyn Backing> = Arc::new(MemBacking::new());
    let keys = FakeContainerKeys(5);
    let shape = Shape::for_need(
        Layout::WriteOblivious { batch_pages: 8 },
        Need {
            files: 30,
            chunks: 4,
        },
        64 * DATA as u64,
        None,
    )
    .unwrap();
    ContainerBacking::create(&disk, &keys, shape, [3; 16], |container| {
        container.open("file", true)?.write_at(0, &[1])
    })
    .unwrap();

    let cover = || Cover {
        resident: false,
        pace: Some(Pace {
            batches: 1,
            beat: Arc::new(crate::Interval::new(Duration::from_secs(3600))),
            wrote: Arc::new(|| {}),
        }),
    };
    let container = ContainerBacking::open_with(&disk, &keys, &cover(), &|| {}).unwrap();
    let file = container.open("file", false).unwrap();
    // The beat can end independently of release_writer. Join the thread
    // before attempting any new changes.
    container.shared.pacer.as_ref().unwrap().stop();
    assert!(file.write_at(0, &[2]).is_err());
    assert!(file.set_len(12).is_err());
    assert!(container.open("new", true).is_err());
    assert!(container.remove("file").is_err());
    assert!(!container.exists("new").unwrap());
    let mut data = [0];
    file.read_at(0, &mut data).unwrap();
    assert_eq!(data, [1]);
    assert_eq!(file.len().unwrap(), 1);
    container.release_writer().unwrap();
    container.release_writer().unwrap();
    drop((file, container));

    // A writer stopped with work outstanding cannot report a clean release.
    let container = ContainerBacking::open_with(&disk, &keys, &cover(), &|| {}).unwrap();
    container
        .open("file", false)
        .unwrap()
        .write_at(0, &[3])
        .unwrap();
    container.shared.pacer.as_ref().unwrap().stop();
    assert!(container.release_writer().is_err());
}

#[test]
fn review_a_partial_write_rechecks_the_writer_after_reading() {
    let (mut container, between) = between();
    let file = container.open("file", false).unwrap();
    file.write_at(0, &[1; DATA]).unwrap();
    file.sync_data().unwrap();
    drop(file);

    // Stop the writer while a partial write is reading the old page.
    let attached = Arc::get_mut(&mut container.shared).unwrap();
    Arc::get_mut(&mut attached.shared).unwrap().paced = true;
    let shared = attached.shared.clone();
    *between.call.lock() = Some(Box::new(move || drop(End(&shared))));
    let file = container.open("file", false).unwrap();
    assert!(file.write_at(0, &[2]).is_err());
    let state = container.shared.state.lock();
    assert!(state.ended);
    assert!(state.dirty.is_empty());
    assert_eq!(state.fs.revision(), state.durable);
}

#[test]
fn review_a_long_read_restarts_after_an_earlier_page_changes() {
    let (container, between) = between();
    let file = container.open("file", false).unwrap();
    let writer = container.open("file", false).unwrap();
    let boundary = (BATCH_PAGES - 1) * DATA;
    file.write_at(0, &[1; DATA]).unwrap();
    file.write_at(boundary as u64, &[1; DATA]).unwrap();
    file.sync_data().unwrap();

    // Start both writes after the first part has been accepted, while
    // reading the second part. The file never holds (1, 7).
    let next = between.clone();
    *between.call.lock() = Some(Box::new(move || {
        *next.call.lock() = Some(Box::new(move || {
            writer.write_at(0, &[7; DATA]).unwrap();
            writer.write_at(boundary as u64, &[7; DATA]).unwrap();
        }));
    }));
    let mut bytes = vec![0; boundary + 1];
    file.read_at(0, &mut bytes).unwrap();
    assert_eq!((bytes[0], bytes[boundary]), (7, 7));
    // Counting from the interrupted batch, both parts are read again.
    assert_eq!(*between.reads.lock(), [1, BATCH_PAGES - 1, 1]);
}

#[test]
fn a_paced_read_can_finish_while_earlier_batches_keep_changing() {
    let (container, between) = between_with_pace(true);
    let file = container.open("file", false).unwrap();
    let writer = file.clone();
    let boundary = (BATCH_PAGES - 1) * DATA;
    file.write_at(boundary as u64, &[1; DATA]).unwrap();
    file.sync_data().unwrap();

    // Change the first page while the last batch is waiting. Restarting
    // from the beginning would let a busy writer postpone the read forever.
    let next = between.clone();
    *between.call.lock() = Some(Box::new(move || {
        *next.call.lock() = Some(Box::new(move || {
            writer.write_at(0, &[7; DATA]).unwrap();
        }));
    }));
    let mut bytes = vec![0; boundary + 1];
    file.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes[boundary], 1);
    assert_eq!(*between.reads.lock(), [1]);
}

#[test]
fn a_long_read_counts_only_changes_in_its_range() {
    let (container, between) = between();
    let file = container.open("file", false).unwrap();
    let at = |page| (page * DATA) as u64;
    let mut bytes = vec![0; (BATCH_PAGES - 1) * DATA + 1];
    file.set_len(at(BATCH_PAGES + 2)).unwrap();
    file.write_at(0, &[1; 2 * DATA]).unwrap();
    file.sync_data().unwrap();
    for (page, retries) in [(0, false), (1, true), (1, false)] {
        let writer = file.clone();
        *between.call.lock() = Some(Box::new(move || {
            writer.punch_hole(at(page), DATA as u64).unwrap();
        }));
        file.read_at(at(1), &mut bytes).unwrap();
        assert_eq!(between.reads.lock().len(), if retries { 4 } else { 2 });
        assert_eq!(bytes[0], u8::from(page == 0));
    }
}

#[test]
fn review_a_creator_can_take_the_lock_after_inspection_misses_it() {
    let dir = tempfile::tempdir().unwrap();
    let reader = maki_backing::FileBacking::read_only(dir.path()).unwrap();
    let writer = maki_backing::FileBacking::new(dir.path()).unwrap();
    assert_eq!(
        shared_lock(&reader, LOCK).err().unwrap().kind(),
        io::ErrorKind::NotFound
    );

    let creator = writer.try_lock(LOCK).unwrap();
    drop(writer.open(STAGED, true).unwrap());
    let busy = read_after_lock_miss(&reader).err().unwrap();
    assert_eq!(busy.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(busy.to_string(), maki_backing::VOLUME_ALREADY_ATTACHED);

    drop(creator);
    let unfinished = read_after_lock_miss(&reader).err().unwrap();
    assert_eq!(unfinished.kind(), io::ErrorKind::NotFound);
    assert!(unfinished.to_string().contains("did not finish"));
}
