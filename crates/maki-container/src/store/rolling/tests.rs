//! The store alone, under commits of every size.

use std::collections::BTreeMap;

use maki_backing::{Backing, ContainerKeys, MemBacking};
use maki_test_support::intercept::{FileOp, InterceptBacking};
use maki_test_support::FakeContainerKeys;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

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
        let roots = root::load(&*self.file, &*self.root_cipher)?;
        Rolling::open(
            self.file.clone(),
            self.root_cipher.clone(),
            self.cipher.clone(),
            roots,
            writable,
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
    store.read(id, 1, &mut |_, data| {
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
            store.commit(&pages(commit)).unwrap();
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
    store.commit(&old).unwrap();
    let before = disk.image();
    let root = store.progress.lock().root;
    let first = root.written + 1;
    let attempt = |value: u8, size: u64| {
        disk.put(0, &before);
        let store = disk.open(true).unwrap();
        let commit = store.write(&root, &pages((0..size).map(|id| (id, value))));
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
    store.commit(&pages([(1, 1)])).unwrap();
    let place = store.cycle.position(1);
    let before = disk.image();
    store.commit(&pages([(1, 2)])).unwrap();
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
        let result = store.commit(&pages(commit.clone()));
        disk.backing.set_file_hook(None);
        if result.is_err() {
            check(&store, &model, &format!("round {round}, failed"));
            // As a caller does: the same pages again.
            store.commit(&pages(commit.clone())).unwrap();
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
    store.commit(&pages((0..40).map(|id| (id, 0)))).unwrap();
    let turn = store.cycle.extents;
    // The last committed value, and the condition that it changed.
    let committed = Arc::new((Mutex::new(0u8), parking_lot::Condvar::new()));
    let seen = committed.clone();
    let held_up = AtomicBool::new(false);
    disk.backing.set_file_hook(Some(Arc::new(move |op| {
        let reader = std::thread::current().name() == Some(READER);
        if reader && matches!(op, FileOp::ReadAt { .. }) && !held_up.swap(true, Ordering::SeqCst) {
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
                    .read(5, 3, &mut |at, data| seen[at] = Some(data[0]))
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
        for value in 1..=250 {
            store.commit(&pages((0..40).map(|id| (id, value)))).unwrap();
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
        store.commit(&pages(commit)).unwrap();
    }
    let map = || disk.open(false).map(|store| store.view.into_inner().map);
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
