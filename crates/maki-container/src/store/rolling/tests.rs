//! The store alone, under commits of every size.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};

use maki_backing::{Backing, ContainerKeys, MemBacking};
use maki_test_support::crash_backing::sweep;
use maki_test_support::intercept::{FileOp, InterceptBacking};
use maki_test_support::{CrashableBacking, FakeContainerKeys};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::*;
use crate::pace::Beat;
use crate::plan::Shape;
use crate::store::{Failed, Steps};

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

    fn create(&self, batch_pages: u32) -> Rolling {
        self.create_with(batch_pages, 4096)
    }

    fn create_with(&self, batch_pages: u32, total_pages: u64) -> Rolling {
        let layout = Layout::WriteOblivious { batch_pages };
        let shape = Shape::divide(layout, total_pages, 64, 30).unwrap();
        self.file.set_len(shape.total_bytes()).unwrap();
        let root = Root {
            id: ID,
            shape,
            commit: 0,
            group: [0; 16],
            group_size: 0,
            written: 0,
        };
        Rolling::create(
            self.file.clone(),
            self.root_cipher.clone(),
            self.cipher.clone(),
            root,
        )
        .unwrap()
    }

    fn open(&self, writable: bool) -> io::Result<Rolling> {
        self.open_with_progress(writable, &|| {})
    }

    /// Open it and hold all of it in memory.
    fn open_resident(&self) -> io::Result<Rolling> {
        self.open_with(true, true, &|| {})
    }

    fn open_with_progress(
        &self,
        writable: bool,
        progress: &AttachProgress<'_>,
    ) -> io::Result<Rolling> {
        self.open_with(writable, false, progress)
    }

    fn open_with(
        &self,
        writable: bool,
        resident: bool,
        progress: &AttachProgress<'_>,
    ) -> io::Result<Rolling> {
        let roots = root::load(&*self.file, &*self.root_cipher)?;
        Rolling::open(
            self.file.clone(),
            self.root_cipher.clone(),
            self.cipher.clone(),
            roots,
            writable,
            resident,
            progress,
        )
    }

    /// Fail each read that touches one of `places` as a bad sector does,
    /// while `active` says so of the operations before it.
    #[cfg(unix)]
    fn bad_sectors(
        &self,
        places: impl Fn(u64) -> bool + Send + Sync + 'static,
        active: impl Fn(&FileOp<'_>) -> bool + Send + Sync + 'static,
    ) {
        self.backing.set_file_hook(Some(Arc::new(move |op| {
            let active = active(op);
            if let FileOp::ReadAt { offset, len, .. } = op {
                let first = offset / PAGE as u64;
                let mut read = first..(offset + *len as u64).div_ceil(PAGE as u64);
                if active && read.any(&places) {
                    return Err(io::Error::from_raw_os_error(5));
                }
            }
            Ok(())
        })));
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
}

impl Rolling {
    fn commit_now(&self, pages: &Arc<Pages>) -> Result<(), Failed> {
        self.commit(pages, &Steps::One)
    }

    fn commit_paced(&self, pages: &Arc<Pages>, batches: u32) -> Result<(), Failed> {
        self.commit_at(pages, batches, &Due(|| true))
    }

    /// Commit as the thread of a paced container does.
    fn commit_at(&self, pages: &Arc<Pages>, batches: u32, beat: &dyn Beat) -> Result<(), Failed> {
        // What fails here fails again in the commit.
        let _ = self.read_ahead(batches);
        if !beat.prepare() {
            return Err(Failed::Stopped);
        }
        self.commit(pages, &Steps::Paced { batches, beat })
    }
}

/// A beat that is always there, and calls this when it is taken.
struct Due<F>(F);

impl<F: Fn() -> bool + Send + Sync> Beat for Due<F> {
    fn prepare(&self) -> bool {
        true
    }

    fn due(&self) -> bool {
        self.0()
    }

    fn stop(&self) {}
}

fn pages(content: impl IntoIterator<Item = (u64, u8)>) -> Arc<Pages> {
    let page = |(id, value)| (id, Arc::new(Data([value; DATA])));
    Arc::new(content.into_iter().map(page).collect())
}

/// A commit of up to `most` random pages.
fn random(store: &Rolling, rng: &mut StdRng, most: u64) -> BTreeMap<u64, u8> {
    let pages = rng.random_range(0..=most);
    (0..pages)
        .map(|_| (rng.random_range(0..store.cycle.logical), rng.random()))
        .collect()
}

fn read(store: &Rolling, id: u64) -> io::Result<u8> {
    let mut value = None;
    store.read_run(id, 1, &mut |_, data| {
        assert!(data.iter().all(|byte| *byte == data[0]));
        value = Some(data[0]);
    })?;
    Ok(value.unwrap())
}

fn check(store: &Rolling, model: &BTreeMap<u64, u8>, context: &str) {
    for (id, value) in model {
        assert_eq!(read(store, *id).unwrap(), *value, "{context}: page {id}");
    }
    let held = store.view.read();
    let held = held.map.iter().filter(|slot| **slot != NOWHERE);
    assert_eq!(held.count(), model.len(), "{context}");
}

/// The map that the descriptors tell is the one in memory, entry by entry,
/// after commits of every size and with any one of the descriptors damaged.
/// An entry that is only nearly right, the page's place of a turn ago, would
/// read correctly until that place is used again.
#[test]
fn the_map_on_disk_is_the_map_in_memory() {
    for batch_pages in [8, 16, 32, 64] {
        let disk = Disk::new();
        let store = disk.create(batch_pages);
        let cycle = store.cycle;
        let mut rng = StdRng::seed_from_u64(batch_pages.into());
        let mut model = BTreeMap::new();
        let most = store.progress.lock().root.shape.group_pages();
        while store.view.read().written < 3 * cycle.extents {
            let commit = random(&store, &mut rng, most);
            model.extend(commit.clone());
            store.commit_now(&pages(commit)).unwrap();
            let written = store.view.read().written;
            let context = format!("batches of {batch_pages}, batch {written}");
            let map = store.view.read().map.clone();
            assert!(
                disk.open(false).unwrap().view.read().map == map,
                "{context}"
            );
            let last = written.saturating_sub(2 * cycle.slices).max(1);
            let damaged = cycle.position(rng.random_range(last..=written));
            disk.flip(damaged);
            assert!(
                disk.open(false).unwrap().view.read().map == map,
                "{context}, descriptor at {damaged} damaged"
            );
            disk.flip(damaged);
        }
        check(&store, &model, "at the end");
        check(&disk.open(true).unwrap(), &model, "reopened");
    }
}

/// An attempt that the crash interrupted is followed by another one at the
/// same places. Where only a part of the second reached the disk, the rest
/// is the first's, and all of it authenticates in its place. Together they
/// are no commit.
#[test]
fn two_attempts_at_a_commit_are_never_mixed() {
    let disk = Disk::new();
    let store = disk.create(8);
    let old = pages((0..20).map(|id| (id, 1)));
    store.commit_now(&old).unwrap();
    let before = disk.image();
    let root = store.progress.lock().root;
    let first = root.written + 1;
    let attempt = |value: u8, size: u64| {
        disk.put(0, &before);
        let store = disk.open(true).unwrap();
        let mut progress = store.progress.lock();
        assert_eq!(progress.root, root);
        let content = pages((0..size).map(|id| (id, value)));
        let commit = store.write(&mut progress, &content, &Steps::One);
        assert_eq!(commit.unwrap().first, first);
        disk.image()
    };
    let (one, two) = (attempt(2, 16), attempt(3, 16));
    let extent = Cycle::extent_pages(8);
    let place = |batch: u64| store.cycle.position(batch);
    let bytes = |image: &[u8], page: u64, count: u64| {
        image[page as usize * PAGE..][..count as usize * PAGE].to_vec()
    };
    let expect = |value: u8, context: &str| {
        let store = disk.open(true).unwrap();
        for id in 0..20 {
            let expected = if id < 16 { value } else { 1 };
            assert_eq!(read(&store, id).unwrap(), expected, "{context}: page {id}");
        }
    };
    expect(3, "the second alone");
    for page in place(first)..place(first) + 2 * extent {
        disk.put(0, &two);
        disk.put(page, &bytes(&one, page, 1));
        expect(1, &format!("page {page} of the first"));
    }
    for batch in [first, first + 1] {
        disk.put(0, &two);
        disk.put(place(batch), &bytes(&one, place(batch), extent));
        expect(1, &format!("batch {batch} of the first"));
    }
    // A longer attempt, all but its first batch.
    let long = attempt(4, 24);
    disk.put(0, &attempt(5, 8));
    let rest = bytes(&long, place(first + 1), 2 * extent);
    disk.put(place(first + 1), &rest);
    let store = disk.open(true).unwrap();
    assert_eq!([0, 8, 19].map(|id| read(&store, id).unwrap()), [5, 1, 1]);
}

/// Damage to the only place that shows whether the root's own commit is
/// there: with both descriptors and labels of another batch the container
/// is refused, not opened at an older map.
#[test]
fn a_root_without_its_batches_is_refused() {
    let disk = Disk::new();
    let store = disk.create(8);
    store.commit_now(&pages([(1, 1)])).unwrap();
    let place = store.cycle.position(1);
    let before = disk.image();
    store.commit_now(&pages([(1, 2)])).unwrap();
    let second = store.cycle.position(2);
    let extent = Cycle::extent_pages(8) as usize * PAGE;
    disk.put(second, &before[second as usize * PAGE..][..extent]);
    assert!(disk.open(true).is_err());
    assert_ne!(place, second);
}

/// The disk fails, then works again: whichever operation of a commit it
/// was, nothing of the last state is lost, later commits take effect, and
/// what a restart finds is what was read before it.
#[test]
fn commits_go_on_after_any_failed_operation() {
    let disk = Disk::new();
    let store = disk.create(8);
    let mut rng = StdRng::seed_from_u64(9);
    let mut model = BTreeMap::new();
    for round in 0..600u64 {
        let commit = random(&store, &mut rng, 30);
        let left = Mutex::new(rng.random_range(0..14));
        disk.backing.set_file_hook(Some(Arc::new(move |op| {
            if matches!(op, FileOp::WriteAt { .. } | FileOp::SyncData { .. }) {
                let mut left = left.lock();
                *left -= 1;
                if *left == -1 {
                    return Err(io::Error::other("the disk fails once"));
                }
            }
            Ok(())
        })));
        let result = store.commit_now(&pages(commit.clone()));
        disk.backing.set_file_hook(None);
        if result.is_err() {
            check(&store, &model, &format!("round {round}, failed"));
            // As a caller does: the same pages again.
            store.commit_now(&pages(commit.clone())).unwrap();
        }
        model.extend(commit);
        if round % 10 == 0 {
            check(&store, &model, &format!("round {round}"));
            let reopened = disk.open(false).unwrap();
            assert!(reopened.view.read().map == store.view.read().map);
        }
    }
    assert!(store.view.read().written > 2 * store.cycle.extents);
}

/// A read that is held up while commits go around the whole disk finds its
/// pages all the same, and never older ones than those committed before it
/// began.
#[test]
fn reads_beside_commits_see_the_current_pages() {
    use std::sync::atomic::{AtomicBool, Ordering};
    const READER: &str = "held-up reader";
    let disk = Disk::new();
    let store = disk.create(8);
    store.commit_now(&pages((0..40).map(|id| (id, 0)))).unwrap();
    let turn = store.cycle.extents;
    // The last committed value, and the condition that it changed.
    let committed = Arc::new((Mutex::new(0u8), parking_lot::Condvar::new()));
    let seen = committed.clone();
    let held_up = Arc::new(AtomicBool::new(false));
    let hold = held_up.clone();
    disk.backing.set_file_hook(Some(Arc::new(move |op| {
        let reader = std::thread::current().name() == Some(READER);
        if reader && matches!(op, FileOp::ReadAt { .. }) && !hold.swap(true, Ordering::SeqCst) {
            let (value, changed) = &*seen;
            let mut value = value.lock();
            // Another turn, and its places hold other batches.
            changed.wait_while(&mut value, |value| *value < 200);
        }
        Ok(())
    })));
    std::thread::scope(|scope| {
        let read = || {
            let mut rounds = 0;
            loop {
                let least = *committed.0.lock();
                let mut seen = [None; 3];
                store
                    .read_run(5, 3, &mut |at, data| seen[at] = Some(data[0]))
                    .unwrap();
                assert!(seen.iter().all(|value| value.unwrap() >= least), "{seen:?}");
                rounds += 1;
                if least == 250 {
                    return rounds;
                }
            }
        };
        let builder = std::thread::Builder::new().name(READER.into());
        let reader = builder.spawn_scoped(scope, read).unwrap();
        // However late the system lets it begin.
        while !held_up.load(Ordering::SeqCst) && !reader.is_finished() {
            std::thread::yield_now();
        }
        for value in 1..=250 {
            store
                .commit_now(&pages((0..40).map(|id| (id, value))))
                .unwrap();
            *committed.0.lock() = value;
            committed.1.notify_all();
        }
        assert!(reader.join().unwrap() > 1);
    });
    assert!(store.view.read().written > 5 * turn);
}

/// A map of many descriptors is read by several threads, and comes out the
/// same: the damaged one is made up for, and a missing one named.
#[test]
fn a_long_map_is_read_in_parts() {
    let disk = Disk::new();
    let store = disk.create_with(8, 200_000);
    assert!(store.cycle.slices as usize > 4 * READERS);
    let mut rng = StdRng::seed_from_u64(11);
    let before = disk.image();
    for _ in 0..store.cycle.slices + 40 {
        let commit = random(&store, &mut rng, 12);
        store.commit_now(&pages(commit)).unwrap();
    }
    let map = || {
        let reports = std::sync::atomic::AtomicUsize::new(0);
        let report = || {
            reports.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        };
        let store = disk.open_with_progress(false, &report);
        assert!(store.is_err() || reports.into_inner() > 0);
        store.map(|store| store.view.into_inner().map)
    };
    let expected = store.view.read().map.clone();
    assert!(map().unwrap() == expected);
    let written = store.view.read().written;
    let position = store.cycle.position(written - 70);
    disk.flip(position);
    assert!(map().unwrap() == expected);
    let extent = Cycle::extent_pages(8) as usize * PAGE;
    disk.put(position, &before[position as usize * PAGE..][..extent]);
    let error = map().err().unwrap().to_string();
    let named = format!("container batch {} ", written - 70);
    assert!(
        error.contains(&named) && error.contains("damaged"),
        "{error}"
    );
}

/// Some pages that hold files. Those before them are the container's own
/// tables.
const FILES: std::ops::Range<u64> = 100..140;

/// Commit nothing until every page was moved and every place written again.
fn go_around(store: &Rolling) {
    for _ in 0..=store.cycle.extents {
        store.commit_now(&pages([])).unwrap();
    }
}

/// A page that is moved is read on its way, and a read can go wrong where
/// the disk holds the right bytes. It is read again, from the disk, before
/// it is given up: its place is written over a turn later.
#[test]
fn a_page_read_wrongly_once_is_moved_all_the_same() {
    let disk = Disk::new();
    let store = disk.create(8);
    store.commit_now(&pages(FILES.map(|id| (id, 7)))).unwrap();
    let place = store.cycle.page(store.view.read().map[105]);
    // The page cache holds the wrong bytes until they are dropped from it.
    disk.flip(place);
    let file = disk.file.clone();
    let dropped = Arc::new(Mutex::new(0));
    let count = dropped.clone();
    disk.backing.set_file_hook(Some(Arc::new(move |op| {
        if let FileOp::DropCached { offset, len, .. } = op {
            let mut count = count.lock();
            if *count == 0 && (*offset..offset + len).contains(&(place * PAGE as u64)) {
                *count = 1;
                drop(count);
                let at = place * PAGE as u64 + 1234;
                let mut byte = [0];
                file.read_at(at, &mut byte)?;
                file.write_at(at, &[byte[0] ^ 1])?;
            }
        }
        Ok(())
    })));
    go_around(&store);
    disk.backing.set_file_hook(None);
    assert_eq!(*dropped.lock(), 1);
    check(&store, &FILES.map(|id| (id, 7)).collect(), "moved");
}

/// The disk fails to read some pages for a while, and takes writes. What it
/// can read again once it has taken the batches is not given up.
#[cfg(unix)]
#[test]
fn a_page_unreadable_for_a_while_is_not_given_up() {
    let disk = Disk::new();
    let store = disk.create(8);
    store.commit_now(&pages(FILES.map(|id| (id, 7)))).unwrap();
    for round in 0..2 * store.cycle.extents {
        let map = store.view.read().map.clone();
        let places: Vec<u64> = map[100..140]
            .iter()
            .map(|slot| store.cycle.page(*slot))
            .collect();
        let synced = std::sync::atomic::AtomicBool::new(false);
        disk.bad_sectors(
            move |page| places.contains(&page),
            move |op| {
                if matches!(op, FileOp::SyncData { .. }) {
                    synced.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                !synced.load(std::sync::atomic::Ordering::Relaxed)
            },
        );
        store.commit_now(&pages([])).unwrap();
        disk.backing.set_file_hook(None);
        let expected = FILES.map(|id| (id, 7)).collect();
        check(&store, &expected, &format!("round {round}"));
    }
}

/// One bad sector costs its own page and stops nothing: neither the commits
/// that move it nor an attach, whatever it holds. Written again, the page
/// is well.
#[cfg(unix)]
#[test]
fn a_bad_sector_costs_its_page_alone() {
    let mut rng = StdRng::seed_from_u64(21);
    let disk = Disk::new();
    let store = disk.create(8);
    let mut model: BTreeMap<u64, u8> = FILES.map(|id| (id, 7)).collect();
    store.commit_now(&pages(model.clone())).unwrap();
    let bad = store.cycle.page(store.view.read().map[105]);
    disk.bad_sectors(move |page| page == bad, |_| true);
    assert_eq!(read(&store, 105).unwrap_err().raw_os_error(), Some(5));
    while read(&store, 105).unwrap_err().raw_os_error() == Some(5) {
        assert!(store.view.read().written < 3 * store.cycle.extents);
        store.commit_now(&pages([])).unwrap();
    }
    // The commit that gave it up is as whole as any other.
    let last = store.progress.lock().root;
    let (commit, first) = (last.commit, last.written + 1 - last.group_size as u64);
    for batch in first..=last.written {
        let found = store.whole_batch(batch).unwrap();
        assert!(matches!(found, Batch::Whole(..)), "batch {batch}");
    }
    let reopened = disk.open(false).unwrap();
    assert_eq!(reopened.progress.lock().root.commit, commit);
    assert!(read(&reopened, 105).is_err());
    go_around(&store);
    let error = read(&store, 105).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    model.remove(&105);
    for (id, value) in &model {
        assert_eq!(read(&store, *id).unwrap(), *value, "page {id}");
    }
    store.commit_now(&pages([(105, 9)])).unwrap();
    model.insert(105, 9);
    // A sector that is written again reads again.
    disk.backing.set_file_hook(None);
    check(&store, &model, "written again");

    // Wherever it is, the container is attached, or refused as damaged when
    // it held what nothing else says.
    for _ in 0..20 {
        let commit = random(&store, &mut rng, 30);
        model.extend(commit.clone());
        store.commit_now(&pages(commit)).unwrap();
    }
    let map = store.view.read().map.clone();
    let total = store.progress.lock().root.shape.total_pages;
    let batch = store.view.read().written;
    let (last, extent) = (store.cycle.position(batch), Cycle::extent_pages(8));
    let next = store.cycle.position(batch + 1);
    for bad in 2..total - 2 {
        disk.bad_sectors(move |page| page == bad, |_| true);
        let opened = disk.open(false);
        let context = format!("bad page {bad}, last batch at {last}, next at {next}");
        let opened = opened.unwrap_or_else(|error| panic!("{context}: {error}"));
        assert!(opened.view.read().map == map, "{context}");
    }
    // Two in one batch: its descriptor and a new page.
    disk.bad_sectors(move |page| page == last || page == last + 1, |_| true);
    assert!(disk.open(false).is_err());
    // The place of the next one does not matter.
    disk.bad_sectors(move |page| (next..next + extent).contains(&page), |_| true);
    assert!(disk.open(false).unwrap().view.read().map == map);
}

/// A disk that takes writes and reads nothing back says nothing about any
/// page: nothing is given up, the commits fail, and once the disk reads
/// again all is as it was.
#[cfg(unix)]
#[test]
fn a_disk_that_reads_nothing_back_takes_no_page_away() {
    let disk = Disk::new();
    let store = disk.create(8);
    let model: BTreeMap<u64, u8> = FILES.map(|id| (id, 7)).collect();
    store.commit_now(&pages(model.clone())).unwrap();
    disk.bad_sectors(|_| true, |_| true);
    let mut failed = 0;
    for _ in 0..3 * store.cycle.extents {
        // One that moves nothing needs to read nothing.
        failed += u64::from(store.commit_now(&pages([])).is_err());
    }
    assert!(failed > store.cycle.extents);
    disk.backing.set_file_hook(None);
    check(&store, &model, "reading again");
    go_around(&store);
    check(&store, &model, "a turn later");
}

/// The process dies when the disk has taken a commit that gives a page up
/// and has not shown yet that the page is lost. The attach after it does
/// not take that commit for a whole one: the page is still in its old place.
#[cfg(unix)]
#[test]
fn a_restart_does_not_give_up_what_the_commit_had_not() {
    use std::sync::atomic::{AtomicU8, Ordering};
    let disk = Disk::new();
    let store = disk.create(8);
    let model: BTreeMap<u64, u8> = FILES.map(|id| (id, 7)).collect();
    store.commit_now(&pages(model.clone())).unwrap();
    let bad = store.cycle.page(store.view.read().map[105]);
    // 0: as ever, 1: it was missed, 2: the commit that missed it is synced
    // and the process is gone.
    let stage = Arc::new(AtomicU8::new(0));
    let seen = stage.clone();
    disk.backing.set_file_hook(Some(Arc::new(move |op| {
        let gone = seen.load(Ordering::Relaxed) == 2;
        match op {
            _ if gone => return Err(io::Error::other("the process is gone")),
            FileOp::ReadAt { offset, len, .. } => {
                let at = bad * PAGE as u64;
                if (*offset..offset + *len as u64).contains(&at) {
                    seen.store(1, Ordering::Relaxed);
                    return Err(io::Error::from_raw_os_error(5));
                }
            }
            FileOp::SyncData { .. } if seen.load(Ordering::Relaxed) == 1 => {
                seen.store(2, Ordering::Relaxed);
            }
            _ => {}
        }
        Ok(())
    })));
    while store.commit_now(&pages([])).is_ok() {
        assert!(store.view.read().written < 3 * store.cycle.extents);
    }
    assert_eq!(stage.load(Ordering::Relaxed), 2);
    disk.backing.set_file_hook(None);
    let store = disk.open(true).unwrap();
    check(&store, &model, "after the restart");
    go_around(&store);
    check(&store, &model, "a turn later");
}

/// The container's own tables are in the caller's memory, so one that
/// cannot be moved is asked for, not given up: without it no attach would
/// find any file again.
#[test]
fn a_damaged_table_is_asked_for_again() {
    let disk = Disk::new();
    let store = disk.create(8);
    let tables = store.progress.lock().root.shape.metadata_pages();
    assert!((1..FILES.start).contains(&tables), "{tables}");
    let table = tables - 1;
    let mut model: BTreeMap<u64, u8> = (0..tables).chain(FILES).map(|id| (id, 7)).collect();
    store.commit_now(&pages(model.clone())).unwrap();
    disk.flip(store.cycle.page(store.view.read().map[table as usize]));
    let mut asked = 0;
    for _ in 0..2 * store.cycle.extents {
        match store.commit_now(&pages([])) {
            Ok(()) => {}
            Err(Failed::Needs(asked_for)) => {
                assert_eq!(asked_for, [table]);
                store.commit_now(&pages([(table, 8)])).unwrap();
                model.insert(table, 8);
                asked += 1;
            }
            Err(error) => panic!("{error:?}"),
        }
    }
    assert_eq!(asked, 1);
    check(&store, &model, "at the end");
    check(&disk.open(true).unwrap(), &model, "reopened");
}

/// With both copies of the root before the last gone, a commit after the
/// last could be missing. The batch of a turn ago, still whole in the next
/// place, shows that there was none.
#[test]
fn an_older_batch_in_the_next_place_shows_that_no_commit_is_missing() {
    let disk = Disk::new();
    let store = disk.create(8);
    let mut model = BTreeMap::new();
    let mut rng = StdRng::seed_from_u64(5);
    let commit = |rng: &mut StdRng, model: &mut BTreeMap<u64, u8>| {
        let commit = random(&store, rng, 30);
        model.extend(commit.clone());
        store.commit_now(&pages(commit)).unwrap();
    };
    let total = store.progress.lock().root.shape.total_pages;
    let lose_the_root_before = || {
        let last = store.progress.lock().root.commit;
        for place in root::places(last - 1, total) {
            disk.flip(place);
        }
    };
    for _ in 0..3 {
        commit(&mut rng, &mut model);
    }
    lose_the_root_before();
    let error = disk.open(true).err().unwrap().to_string();
    assert!(error.contains("was made and is damaged"), "{error}");
    lose_the_root_before();
    while store.view.read().written <= store.cycle.extents {
        commit(&mut rng, &mut model);
    }
    lose_the_root_before();
    check(&disk.open(true).unwrap(), &model, "a turn later");
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Op {
    /// Some pages were read, in however many calls.
    Read(u64),
    Prepare,
    Due,
    Write(u64, u64),
    Sync,
}

/// What a store does with the disk, and when.
#[derive(Clone, Default)]
struct Trace(Arc<Mutex<Vec<Op>>>);

impl Trace {
    fn push(&self, op: Op) {
        let mut trace = self.0.lock();
        match (trace.last_mut(), op) {
            (Some(Op::Read(before)), Op::Read(pages)) => *before += pages,
            _ => trace.push(op),
        }
    }

    fn of(disk: &Disk) -> Self {
        let trace = Self::default();
        let seen = trace.clone();
        disk.backing.set_file_hook(Some(Arc::new(move |op| {
            let count = |len: usize| (len / PAGE) as u64;
            match op {
                FileOp::ReadAt { len, .. } => seen.push(Op::Read(count(*len))),
                FileOp::WriteAt { offset, data, .. } => {
                    seen.push(Op::Write(offset / PAGE as u64, count(data.len())));
                }
                FileOp::SyncData { .. } => seen.push(Op::Sync),
                _ => {}
            }
            Ok(())
        })));
        trace
    }
}

impl Beat for Trace {
    fn prepare(&self) -> bool {
        self.push(Op::Prepare);
        true
    }

    fn due(&self) -> bool {
        self.push(Op::Due);
        true
    }

    fn stop(&self) {}
}

/// Every step of a paced commit does the same as any other step, at the same
/// time: the pages it moves are read before it gets ready, so an idle
/// container, whose commits have one step, has as long for them as a busy
/// one. Nothing is part of the present state before the last step.
#[test]
fn a_paced_commit_writes_in_equal_steps() {
    for (batches, resident) in [(1, false), (3, false), (8, false), (3, true)] {
        let disk = Disk::new();
        let store = disk.create(8);
        // Every page, so that each batch has as many to move.
        let logical = store.cycle.logical;
        let most = store.progress.lock().root.shape.group_pages();
        for first in (0..logical).step_by(most as usize) {
            let some = first..logical.min(first + most);
            store.commit_now(&pages(some.map(|id| (id, 1)))).unwrap();
        }
        let store = disk.open_with(true, resident, &|| {}).unwrap();
        let trace = Trace::of(&disk);
        let start = store.progress.lock().root;
        // One page, none, many, and as many as there can be.
        for (value, count) in (2..).zip([1, 0, 30, most, 0, 9]) {
            let steps = count.div_ceil(8).max(1).div_ceil(batches.into());
            let before = store.progress.lock().root;
            let content = pages((0..count).map(|id| (id, value)));
            store.commit_at(&content, batches, &trace).unwrap();
            let root = store.progress.lock().root;
            assert_eq!(root.commit, before.commit + steps);
            assert_eq!(root.written, before.written + steps * u64::from(batches));
        }
        let last = store.progress.lock().root;
        let mut expected = Vec::new();
        let mut batch = start.written + 1;
        for commit in start.commit + 1..=last.commit {
            if !resident {
                let of = batch..batch + u64::from(batches);
                let moved = of.flat_map(|batch| store.cycle.moved(batch));
                let moved = moved.filter(|id| *id < logical).count();
                expected.push(Op::Read(moved as u64));
            }
            expected.extend([Op::Prepare, Op::Due]);
            for _ in 0..batches {
                expected.push(Op::Write(store.cycle.position(batch), 17));
                batch += 1;
            }
            expected.push(Op::Sync);
            let places = root::places(commit, start.shape.total_pages);
            expected.extend(places.map(|place| Op::Write(place, 1)));
            expected.push(Op::Sync);
        }
        let trace = trace.0.lock();
        for (at, (expected, op)) in expected.iter().zip(&*trace).enumerate() {
            assert_eq!(op, expected, "{batches} batches, operation {at}");
        }
        assert_eq!(trace.len(), expected.len(), "{batches} batches");
    }
}

/// A commit that is told to stop at any of its steps leaves the state before
/// it, for this process and for the next one, and the next commit finds its
/// way.
#[test]
fn a_paced_commit_that_stops_is_not_there() {
    for resident in [false, true] {
        for stop in 0..5 {
            let disk = Disk::new();
            let store = disk.create(8);
            let mut model: BTreeMap<u64, u8> = (0..60).map(|id| (id, 1)).collect();
            store.commit_now(&pages(model.clone())).unwrap();
            let store = disk.open_with(true, resident, &|| {}).unwrap();
            let left = Mutex::new(stop);
            let due = || {
                let mut left = left.lock();
                *left -= 1;
                *left >= 0
            };
            let content = pages((10..50).map(|id| (id, 2)));
            assert!(matches!(
                store.commit_at(&content, 1, &Due(due)),
                Err(Failed::Stopped)
            ));
            check(&store, &model, "stopped");
            check(&disk.open(false).unwrap(), &model, "reopened");
            store.commit_paced(&pages([(3, 9)]), 1).unwrap();
            model.insert(3, 9);
            check(&store, &model, "after another commit");
            go_around(&store);
            check(&store, &model, "a turn later");
            check(&disk.open(true).unwrap(), &model, "a turn later, reopened");
        }
    }
}

/// After the first turn the next place holds an old batch. An interrupted
/// publication still requires a second generation before the next commit.
#[test]
fn review_rolling_repairs_a_missing_generation_after_a_turn() {
    let (disk, _) = used_disk();
    let store = disk.open(true).unwrap();
    let old = disk.image();
    store.commit_now(&pages([(5, 7)])).unwrap();
    let root = store.progress.lock().root;
    let total = root.shape.total_pages;
    let page = root::places(root.commit, total)[1];
    disk.put(page, &old[page as usize * PAGE..][..PAGE]);
    for page in root::places(root.commit - 1, total) {
        disk.flip(page);
    }
    drop(store);
    assert_eq!(read(&disk.open(true).unwrap(), 5).unwrap(), 7);
    let repaired = root::load(&*disk.file, &*disk.root_cipher).unwrap();
    assert_eq!(repaired.before, Some(root));
    assert_eq!(repaired.current.commit, root.commit + 1);
}

/// A disk that commits have been written all over, and its pages.
fn used_disk() -> (Disk, BTreeMap<u64, u8>) {
    let disk = Disk::new();
    let store = disk.create(8);
    let mut content: BTreeMap<u64, u8> = (0..60).map(|id| (id, 1)).collect();
    store.commit_now(&pages(content.clone())).unwrap();
    for value in 0..2 * store.cycle.extents - 20 {
        store.commit_now(&pages([(5, value as u8)])).unwrap();
        content.insert(5, value as u8);
    }
    (disk, content)
}

impl Disk {
    /// A machine that may lose power, with this disk's keys and a container
    /// that holds `image`.
    fn machine(&self, image: &[u8]) -> CrashableBacking {
        let machine = CrashableBacking::new().with_tearing(512);
        let file = machine.open("container", true).unwrap();
        file.write_at(0, image).unwrap();
        file.sync_all().unwrap();
        machine.sync_dir("").unwrap();
        machine
    }

    /// The container of `machine`, for a new process there.
    fn on(&self, machine: &CrashableBacking) -> Disk {
        Disk {
            backing: Arc::new(InterceptBacking::new(MemBacking::new())),
            file: machine.process().open("container", false).unwrap(),
            root_cipher: self.root_cipher.clone(),
            cipher: self.cipher.clone(),
        }
    }
}

/// The machine of a paced commit dies or loses power at any operation: what
/// is there afterwards is the state before the commit or, once its last
/// batch was synced, after it. Neither the loss of the root that was being
/// written nor its damage later is taken for the loss of a commit, as long
/// as that commit had steps to go.
#[test]
fn a_paced_commit_cut_anywhere_is_whole_or_not_there() {
    let (disk, before) = used_disk();
    let base = disk.image();
    let total = base.len() as u64 / PAGE as u64;
    let machine = || disk.machine(&base);
    let on = |machine: &CrashableBacking| disk.on(machine);
    let content = pages((10..50).map(|id| (id, 2)));
    let mut after = before.clone();
    after.extend((10..50).map(|id| (id, 2)));
    std::thread::scope(|scope| {
        for batches in [1, 2, 4] {
            let (machine, on, content) = (&machine, &on, &content);
            let (before, after, root_cipher) = (&before, &after, &disk.root_cipher);
            scope.spawn(move || {
                let whole = machine();
                let store = on(&whole).open(true).unwrap();
                let count = sweep::count_operations(&[&whole], || {
                    store.commit_paced(content, batches).unwrap();
                });
                assert_eq!(
                    count,
                    5usize.div_ceil(batches as usize) * (batches as usize + 4)
                );
                for cut in 0..=count {
                    for how in [None, Some(0), Some(cut as u64 + 1), Some(cut as u64 + 77)] {
                        let context = format!("{batches} batches, cut {cut}, {how:?}");
                        let machine = machine();
                        let store = on(&machine).open(true).unwrap();
                        sweep::die_at(&[&machine], cut);
                        let done = store.commit_paced(content, batches).is_ok();
                        drop(store);
                        sweep::heal(&[&machine]);
                        if let Some(seed) = how {
                            sweep::power_loss(&[&machine], seed);
                        }
                        // The newest root is damaged on top of it.
                        let file = machine.process().open("container", false).unwrap();
                        let roots = root::load(&*file, &**root_cipher).unwrap();
                        for place in root::places(roots.current.commit, total) {
                            let mut page = vec![0; PAGE];
                            file.read_at(place * PAGE as u64, &mut page).unwrap();
                            page[1000] ^= 1;
                            file.write_at(place * PAGE as u64, &page).unwrap();
                        }
                        let older = on(&machine).open(false).unwrap_or_else(|error| {
                            panic!("{context}, root damaged: {error}");
                        });
                        let is_after = read(&older, 10).unwrap() == 2;
                        check(&older, if is_after { after } else { before }, &context);
                        assert!(!done || is_after, "{context}");
                        for place in root::places(roots.current.commit, total) {
                            let mut page = vec![0; PAGE];
                            file.read_at(place * PAGE as u64, &mut page).unwrap();
                            page[1000] ^= 1;
                            file.write_at(place * PAGE as u64, &page).unwrap();
                        }

                        let store = on(&machine)
                            .open(true)
                            .unwrap_or_else(|error| panic!("{context}: {error}"));
                        let is_after = read(&store, 10).unwrap() == 2;
                        assert!(!done || is_after, "{context}");
                        let mut model = if is_after { after } else { before }.clone();
                        check(&store, &model, &context);
                        store.commit_paced(&pages([(20, 3)]), batches).unwrap();
                        model.insert(20, 3);
                        drop(store);
                        sweep::power_loss(&[&machine], 0);
                        let store = on(&machine).open(true).unwrap();
                        check(&store, &model, &format!("{context}, second loss"));
                    }
                }
            });
        }
    });
}

/// A machine that lost power in a paced commit loses it again in the one
/// after the next attach, also with a page that the disk had lost before
/// and that a batch was to move. No tear makes the container unusable:
/// neither the loss of the root of a step that was not the last, nor what
/// is written over an interrupted commit.
#[test]
fn a_paced_container_survives_one_power_loss_after_the_other() {
    let (disk, before) = used_disk();
    let store = disk.open(true).unwrap();
    // A page that the next batch moves and nobody writes.
    let lost = loop {
        let batch = store.view.read().written + 1;
        let mut moved = store.cycle.moved(batch);
        if let Some(id) = moved.find(|id| (50..60).contains(id)) {
            break id;
        }
        store.commit_now(&pages([])).unwrap();
    };
    let place = store.cycle.page(store.view.read().map[lost as usize]);
    drop(store);
    let content = pages((10..50).map(|id| (id, 2)));
    let mut after = before.clone();
    after.extend((10..50).map(|id| (id, 2)));
    let models = [before, after].map(|mut model| {
        model.remove(&lost);
        model
    });
    std::thread::scope(|scope| {
        for (batches, damaged) in [(1, false), (2, false), (1, true), (2, true)] {
            if damaged {
                disk.flip(place);
            }
            let base = disk.image();
            if damaged {
                disk.flip(place);
            }
            let (disk, content, models) = (&disk, &content, &models);
            scope.spawn(move || {
                let check = |store: &Rolling, context: &str| {
                    let model = &models[usize::from(read(store, 10).unwrap() == 2)];
                    for (id, value) in model {
                        assert_eq!(read(store, *id).unwrap(), *value, "{context}: page {id}");
                    }
                    assert_eq!(read(store, lost).is_err(), damaged, "{context}");
                };
                let whole = disk.machine(&base);
                let store = disk.on(&whole).open(true).unwrap();
                let count = sweep::count_operations(&[&whole], || {
                    store.commit_paced(content, batches).unwrap();
                });
                // All that was not synced is torn: half of each page is new.
                let lose_power = |machine: &CrashableBacking| {
                    sweep::heal(&[machine]);
                    let image = || {
                        let mut image = vec![0; base.len()];
                        let file = machine.process().open("container", false).unwrap();
                        file.read_at(0, &mut image).unwrap();
                        image
                    };
                    let mut torn = image();
                    machine.crash_all_lost();
                    let halves = image();
                    let halves = halves.chunks(PAGE / 2).skip(1).step_by(2);
                    for (torn, old) in torn.chunks_mut(PAGE / 2).skip(1).step_by(2).zip(halves) {
                        torn.copy_from_slice(old);
                    }
                    torn
                };
                for cut in 0..count {
                    let machine = disk.machine(&base);
                    let store = disk.on(&machine).open(true).unwrap();
                    sweep::die_at(&[&machine], cut);
                    assert!(store.commit_paced(content, batches).is_err());
                    drop(store);
                    let left = lose_power(&machine);
                    // The attach and the first step after it.
                    for second in 0..12 {
                        let context =
                            format!("{batches} batches, damaged {damaged}, cut {cut} and {second}");
                        let machine = disk.machine(&left);
                        let again = disk.on(&machine);
                        sweep::die_at(&[&machine], second);
                        if let Ok(store) = again.open(true) {
                            let _ = store.commit_paced(&pages([]), batches);
                        }
                        let machine = disk.machine(&lose_power(&machine));
                        let store = disk
                            .on(&machine)
                            .open(true)
                            .unwrap_or_else(|error| panic!("{context}: {error}"));
                        check(&store, &context);
                        for _ in 0..3 {
                            store.commit_paced(&pages([]), batches).unwrap();
                        }
                        check(&disk.on(&machine).open(true).unwrap(), &context);
                    }
                }
            });
        }
    });
}

/// Operations of paced commits fail, their roots included: the commit after
/// it takes effect, and nothing before it is lost. What is tried again waits
/// for its beat, too.
#[test]
fn paced_commits_go_on_after_any_failed_operation() {
    for resident in [false, true] {
        let disk = Disk::new();
        disk.create(8).commit_now(&pages([(1, 1)])).unwrap();
        let store = disk.open_with(true, resident, &|| {}).unwrap();
        let mut rng = StdRng::seed_from_u64(19);
        let mut model = BTreeMap::from([(1, 1)]);
        for round in 0..300u64 {
            let commit = random(&store, &mut rng, 30);
            let batches = rng.random_range(1..=3);
            let mut left: i32 = rng.random_range(0..20);
            loop {
                let count = Mutex::new(left);
                let step = Arc::new(AtomicU32::new(0));
                let since = step.clone();
                disk.backing.set_file_hook(Some(Arc::new(move |op| {
                    if matches!(op, FileOp::WriteAt { .. } | FileOp::SyncData { .. }) {
                        let before = since.fetch_sub(1, Ordering::Relaxed);
                        assert_ne!(before, 0, "more than a step at a beat");
                        let mut left = count.lock();
                        *left -= 1;
                        if *left == -1 {
                            return Err(io::Error::other("the disk fails once"));
                        }
                    }
                    Ok(())
                })));
                let due = || {
                    step.store(batches + 4, Ordering::Relaxed);
                    true
                };
                let result = store.commit_at(&pages(commit.clone()), batches, &Due(due));
                disk.backing.set_file_hook(None);
                if result.is_ok() {
                    break;
                }
                // The next attempt first completes one whose last root
                // nobody knew to be there.
                let whole = |(id, value): (&u64, &u8)| read(&store, *id).ok() == Some(*value);
                if !commit.is_empty() && commit.iter().all(whole) {
                    model.extend(commit.clone());
                }
                check(&store, &model, &format!("round {round}, failed"));
                // The next attempt fails, too, or not.
                left = rng.random_range(0..40);
            }
            model.extend(commit);
            if round % 10 == 0 {
                check(&store, &model, &format!("round {round}"));
                let reopened = disk.open(false).unwrap();
                assert!(reopened.view.read().map == store.view.read().map);
            }
        }
        assert!(store.view.read().written > 2 * store.cycle.extents);
    }
}

/// A container that is held in memory reads as one on the disk does, for as
/// long as it is moved about, and never reads the disk again.
#[test]
fn a_resident_container_is_read_once() {
    let mut rng = StdRng::seed_from_u64(23);
    let disk = Disk::new();
    let store = disk.create(8);
    let mut model = BTreeMap::new();
    for _ in 0..200 {
        let commit = random(&store, &mut rng, 40);
        model.extend(commit.clone());
        store.commit_now(&pages(commit)).unwrap();
    }
    drop(store);
    let store = disk.open_resident().unwrap();
    disk.backing.set_file_hook(Some(Arc::new(|op| match op {
        FileOp::ReadAt { .. } => Err(io::Error::other("read again")),
        _ => Ok(()),
    })));
    check(&store, &model, "attached");
    for round in 0..3 * store.cycle.extents {
        let commit = random(&store, &mut rng, 20);
        model.extend(commit.clone());
        let batches = 1 + round as u32 % 3;
        store.commit_paced(&pages(commit), batches).unwrap();
        if round % 100 == 0 {
            check(&store, &model, &format!("round {round}"));
        }
    }
    let many = store.view.read();
    let many = many.held.as_ref().unwrap().iter().flatten().count();
    assert_eq!(many, model.len());
    disk.backing.set_file_hook(None);
    check(&disk.open(true).unwrap(), &model, "from the disk");
}

/// What an attach reads depends on how many batches there are, not on which
/// commits they belong to or what they hold.
#[test]
fn an_attach_reads_the_same_whatever_the_container_holds() {
    let trace = |resident: bool, seed: u64| {
        let disk = Disk::new();
        let store = disk.create(8);
        let mut rng = StdRng::seed_from_u64(seed);
        let end = 2 * store.cycle.extents + 100;
        loop {
            let left = end - store.view.read().written;
            if left == 0 {
                break;
            }
            let most = [1, 8, 64][seed as usize].min(8 * left);
            let commit = random(&store, &mut rng, most);
            store.commit_now(&pages(commit)).unwrap();
        }
        let reads: Arc<Mutex<Vec<(u64, usize)>>> = Arc::default();
        let seen = reads.clone();
        disk.backing.set_file_hook(Some(Arc::new(move |op| {
            if let FileOp::ReadAt { offset, len, .. } = op {
                seen.lock().push((offset / PAGE as u64, len / PAGE));
            }
            Ok(())
        })));
        let store = disk.open_with(true, resident, &|| {}).unwrap();
        assert_eq!(store.view.read().written, end);
        let mut reads = std::mem::take(&mut *reads.lock());
        // Several threads read descriptors, and the root's side depends on
        // the number of commits.
        reads.retain(|(page, _)| (2..4094).contains(page));
        reads.sort_unstable();
        reads
    };
    for resident in [false, true] {
        let first = trace(resident, 0);
        assert!(first.len() > 10);
        assert_eq!(first, trace(resident, 1));
        assert_eq!(first, trace(resident, 2));
    }
}

/// A sector that was bad when the container was read is read again from the
/// disk whenever its page is, and heals when that is written again.
#[cfg(unix)]
#[test]
fn a_page_that_was_not_there_to_be_held_is_looked_for_on_the_disk() {
    let disk = Disk::new();
    let store = disk.create(8);
    let model: BTreeMap<u64, u8> = FILES.map(|id| (id, 7)).collect();
    store.commit_now(&pages(model.clone())).unwrap();
    let bad = store.cycle.page(store.view.read().map[105]);
    disk.bad_sectors(move |page| page == bad, |_| true);
    let store = disk.open_resident().unwrap();
    assert_eq!(read(&store, 105).unwrap_err().raw_os_error(), Some(5));
    disk.backing.set_file_hook(None);
    check(&store, &model, "the disk reads it now");
    go_around(&store);
    disk.bad_sectors(|_| true, |_| true);
    check(&store, &model, "moved, and in memory");
}
