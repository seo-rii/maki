//! Damaged pages: an error, never other or older data. What is stored
//! twice is found in the other copy.

mod common;

use std::io;
use std::sync::Arc;

use common::{create, image, open, KEYS};
use maki_backing::{Backing, MemBacking};
use maki_container::{ContainerBacking, Layout, CONTAINER, DATA, PAGE};

/// A container that was detached after each of two commits: its images, and
/// the disk with the second.
struct History {
    disk: Arc<dyn Backing>,
    first: Vec<u8>,
    second: Vec<u8>,
}

fn history(layout: Layout) -> History {
    let disk: Arc<dyn Backing> = Arc::new(MemBacking::new());
    create(layout, &disk, 8);
    let container = open(&disk).unwrap();
    let write = |name: &str, value: u8| {
        let file = container.open(name, true).unwrap();
        file.write_at(0, &[value; 3 * DATA]).unwrap();
        file.sync_data().unwrap();
        image(&*disk)
    };
    write("other", 9);
    let first = write("f", 1);
    let second = write("f", 2);
    drop(container);
    History {
        disk,
        first,
        second,
    }
}

impl History {
    fn total(&self) -> usize {
        self.second.len() / PAGE
    }

    fn roots(&self) -> [usize; 4] {
        let total = self.total();
        [0, 1, total - 2, total - 1]
    }

    /// The pages of the second commit: its two root copies, and its part of
    /// the log and its places, or its batches.
    fn changed(&self) -> Vec<usize> {
        (0..self.total())
            .filter(|page| {
                let range = page * PAGE..(page + 1) * PAGE;
                self.first[range.clone()] != self.second[range]
            })
            .collect()
    }

    fn put(&self, image: &[u8]) {
        let file = self.disk.open(CONTAINER, false).unwrap();
        file.write_at(0, image).unwrap();
    }

    /// The second image with `pages` damaged.
    fn damage(&self, pages: &[usize]) {
        let mut image = self.second.clone();
        for page in pages {
            image[page * PAGE + 2000] ^= 1;
        }
        self.put(&image);
    }

    /// Damage both copies of the preceding root. If only one copy of the
    /// current root was published, the other slot still holds n - 2.
    fn lose_previous(&self, stale_copy: bool, extra_damage: &[usize]) -> Vec<u8> {
        let changed = self.changed();
        let older: Vec<_> = self
            .roots()
            .into_iter()
            .filter(|page| !changed.contains(page))
            .collect();
        assert_eq!(older.len(), 2);
        self.damage(&[&older[..], extra_damage].concat());
        let mut damaged = image(&*self.disk);
        if stale_copy {
            let page = self
                .roots()
                .into_iter()
                .rfind(|page| changed.contains(page))
                .unwrap();
            let range = page * PAGE..(page + 1) * PAGE;
            damaged[range.clone()].copy_from_slice(&self.first[range]);
            self.put(&damaged);
        }
        damaged
    }

    /// The value `f` holds throughout.
    fn value(&self, container: &ContainerBacking) -> io::Result<u8> {
        let mut bytes = [0; 3 * DATA];
        container.open("f", false)?.read_at(0, &mut bytes)?;
        assert!(bytes.iter().all(|byte| *byte == bytes[0]), "mixed content");
        Ok(bytes[0])
    }
}

/// A damaged version byte must not hide the other copies, wherever the
/// damaged one lies. A file with only unknown markers is still refused.
fn a_damaged_root_marker_does_not_hide_the_others(layout: Layout) {
    let history = history(layout);
    let mut damaged = history.second.clone();
    for page in history.roots() {
        let start = page * PAGE;
        let version = start + maki_container::MAGIC.len() - 1;
        let mut one = history.second.clone();
        one[version] ^= 1;
        damaged[version] ^= 1;
        history.put(&one);
        let container = open(&history.disk).unwrap();
        assert_eq!(history.value(&container).unwrap(), 2);
        drop(container);
        assert!(image(&*history.disk)[start..].starts_with(maki_container::MAGIC));
    }
    history.put(&damaged);
    let error = open(&history.disk).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{error}");
}

fn any_one_damaged_root_page_is_repaired_from_the_others(layout: Layout) {
    let history = history(layout);
    for page in history.roots() {
        history.damage(&[page]);
        let container = open(&history.disk).unwrap();
        assert_eq!(history.value(&container).unwrap(), 2, "root page {page}");
        drop(container);
        // It is whole again, a copy of the generation before included: with
        // both of those gone, a commit may be missing.
        let repaired = image(&*history.disk);
        let range = page * PAGE..(page + 1) * PAGE;
        let mut damaged = history.second[range.clone()].to_vec();
        damaged[2000] ^= 1;
        assert!(repaired[range] != damaged, "root page {page}");
        for lost in history.roots() {
            let mut image = repaired.clone();
            image[lost * PAGE + 2000] ^= 1;
            history.put(&image);
            let container = open(&history.disk).unwrap();
            assert_eq!(history.value(&container).unwrap(), 2, "then {lost}");
        }
    }
}

/// Lose the older roots, then cut the repair or the first commit after it.
/// Even a torn descriptor must leave the acknowledged value recoverable.
#[test]
fn fixed_rebuilds_a_missing_generation_before_the_next_commit() {
    check_fixed_rebuild(false);
}

/// Only one copy of commit n reached disk. The copy of n - 2 in the
/// other slot must not stand in for the two lost copies of n - 1.
#[test]
fn fixed_rebuilds_a_missing_generation_with_one_stale_root() {
    check_fixed_rebuild(true);
}

fn check_fixed_rebuild(stale_copy: bool) {
    use maki_test_support::crash_backing::sweep;

    let history = history(Layout::Fixed);
    let damaged = history.lose_previous(stale_copy, &[]);
    let view = open_read_only_unlocked(&history.disk).unwrap();
    assert_eq!(history.value(&view).unwrap(), 2);
    drop(view);
    let run = |disk| -> io::Result<()> {
        let container = open(&disk)?;
        let file = container.open("f", false)?;
        file.write_at(0, &[3; 3 * DATA])?;
        file.sync_data()
    };
    let whole = common::machine(&damaged);
    let count = sweep::count_operations(&[&whole], || run(common::process(&whole)).unwrap());
    for cut in 0..=count {
        let machine = common::machine(&damaged);
        // A cut before a sync means it never ran. Keep the writes pending
        // so the model can tear the last one even at a sync boundary.
        machine.set_lenient_sync_failures(true);
        sweep::die_at(&[&machine], cut);
        let synced = run(common::process(&machine)).is_ok();
        sweep::heal(&[&machine]);
        // The last write before each sync reaches only its first sector.
        machine.crash_keep_torn_prefix(CONTAINER, 512);
        let disk = common::process(&machine);
        let container = open(&disk).unwrap_or_else(|error| panic!("cut {cut}: {error}"));
        let found = history.value(&container).unwrap();
        assert!(found == 3 || (!synced && found == 2), "cut {cut}: {found}");
    }
    // Without a cut, the repair and the next commit each published a root.
    let after = image(&whole);
    for page in history.roots() {
        let range = page * PAGE..(page + 1) * PAGE;
        assert!(after[range.clone()] != history.second[range], "root {page}");
    }
}

/// A commit was acknowledged and both copies of its root are damaged. The
/// log or the batches still hold it, so it is not taken back.
fn a_commit_without_its_root_is_found(layout: Layout) {
    let history = history(layout);
    let roots: Vec<usize> = history
        .changed()
        .into_iter()
        .filter(|page| history.roots().contains(page))
        .collect();
    assert_eq!(roots.len(), 2);
    history.damage(&roots);
    let view = {
        // Read-only, it is finished in memory.
        let before = image(&*history.disk);
        let container = open_read_only_unlocked(&history.disk).unwrap();
        assert_eq!(history.value(&container).unwrap(), 2);
        drop(container);
        assert!(image(&*history.disk) == before);
        before
    };
    history.put(&view);
    let container = open(&history.disk).unwrap();
    assert_eq!(history.value(&container).unwrap(), 2);
    drop(container);

    // Damaged there too, it is missed: an attach that went back to the
    // commit before would lose acknowledged writes in silence.
    let rest: Vec<usize> = history
        .changed()
        .into_iter()
        .filter(|page| !history.roots().contains(page))
        .collect();
    let needed = match layout {
        // A descriptor and three frames, and then the three places.
        Layout::Fixed => &rest[..rest.len() - 3],
        Layout::WriteOblivious { .. } | Layout::Oblivious { .. } => &rest[..],
    };
    assert!(needed.len() >= 4, "{rest:?}");
    for page in needed {
        let mut damaged = roots.clone();
        damaged.push(*page);
        history.damage(&damaged);
        let error = open(&history.disk).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    }
    // Nor when nothing of it is left to see.
    history.damage(&[&roots[..], needed].concat());
    let error = open(&history.disk).err().unwrap();
    assert!(
        error.to_string().contains("was made and is damaged"),
        "{error}"
    );
}

/// `MemBacking` has no shared locks; a view of it that has one.
fn open_read_only_unlocked(disk: &Arc<dyn Backing>) -> io::Result<ContainerBacking> {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(CONTAINER), image(&**disk)).unwrap();
    std::fs::write(dir.path().join(maki_container::LOCK), b"").unwrap();
    let view: Arc<dyn Backing> =
        Arc::new(maki_backing::FileBacking::read_only(dir.path()).unwrap());
    ContainerBacking::open_read_only(&view, &KEYS)
}

/// A sector that the disk cannot read costs no more than damaged bytes in
/// it: what is stored twice is found in the other copy, and what nobody
/// needs is not missed.
#[cfg(unix)]
fn a_bad_sector_costs_no_more_than_damage(layout: Layout) {
    use maki_test_support::intercept::{FileOp, InterceptBacking};
    use std::sync::atomic::{AtomicBool, Ordering};
    let history = history(layout);
    let mut refused = 0;
    let (roots, changed) = (history.roots(), history.changed());
    for page in 0..history.total() {
        history.damage(&[page]);
        let damaged = open(&history.disk).map(|container| history.value(&container).is_ok());
        // Most pages behind the log are alike, and there are many. Those that
        // are missed lie anywhere in the oblivious layout.
        let named = roots.contains(&page) || changed.contains(&page);
        if page > 200 && page % 7 != 0 && !named && matches!(damaged, Ok(true)) {
            continue;
        }
        let disk = MemBacking::new();
        let file = disk.open(CONTAINER, true).unwrap();
        file.write_at(0, &history.second).unwrap();
        let disk = InterceptBacking::new(disk);
        // A sector that is written again reads again.
        let bad = AtomicBool::new(true);
        let at = (page * PAGE) as u64;
        disk.set_file_hook(Some(Arc::new(move |op| {
            match op {
                FileOp::ReadAt { offset, len, .. }
                    if (*offset..offset + *len as u64).contains(&at)
                        && bad.load(Ordering::Relaxed) =>
                {
                    return Err(io::Error::from_raw_os_error(5));
                }
                FileOp::WriteAt { offset, data, .. }
                    if (*offset..offset + data.len() as u64).contains(&at) =>
                {
                    bad.store(false, Ordering::Relaxed);
                }
                _ => {}
            }
            Ok(())
        })));
        let disk: Arc<dyn Backing> = Arc::new(disk);
        let bad = open(&disk).map(|container| history.value(&container).is_ok());
        assert_eq!(bad.is_ok(), damaged.is_ok(), "page {page}: {:?}", bad.err());
        refused += u32::from(bad.is_err());
        if let Ok(readable) = bad {
            assert_eq!(readable, damaged.unwrap(), "page {page}");
        }
    }
    // The tables, and what only the last commit's log holds.
    assert!((2..12).contains(&refused), "{refused}");
}

/// Every page that is neither a root nor in the log: damage to it fails
/// what reads it, or the attach if a table was in it, and nothing else.
fn a_damaged_place_fails_its_own_file_alone(layout: Layout) {
    let history = history(layout);
    // One more commit, so that the last one's pages are not repeated from
    // the log at attach.
    let container = open(&history.disk).unwrap();
    for _ in 0..2 {
        container.open("third", true).unwrap();
        container.sync_dir("").unwrap();
        container.remove("third").unwrap();
        container.sync_dir("").unwrap();
    }
    drop(container);
    let settled = image(&*history.disk);
    let mut failed = [0; 3];
    for page in (0..history.total()).filter(|page| !history.roots().contains(page)) {
        let mut image = settled.clone();
        image[page * PAGE + 2000] ^= 1;
        history.put(&image);
        let container = match open(&history.disk) {
            Ok(container) => container,
            Err(error) => {
                assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                failed[0] += 1;
                continue;
            }
        };
        let mut other = [0; 3 * DATA];
        let file = container.open("other", false).unwrap();
        let other = file.read_at(0, &mut other).map(|()| other[0]);
        let value = history.value(&container);
        for (at, (result, expected)) in [(value, 2), (other, 9)].into_iter().enumerate() {
            match result {
                Ok(value) => assert_eq!(value, expected, "page {page}"),
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
                    failed[at + 1] += 1;
                }
            }
        }
    }
    // The tables and the last commit's part of the log; three pages each.
    assert!(failed[0] >= 2, "{failed:?}");
    assert_eq!(failed[1..], [3, 3]);
}

/// An authentic page of another place, or an older one that the log
/// contradicts, is not accepted. The oblivious layout has a test of its own
/// for this, which knows where a page is.
#[test]
fn a_page_moved_to_another_place_is_refused() {
    for batch_pages in [None, Some(8)] {
        moved_page_is_refused(batch_pages);
    }
}

fn moved_page_is_refused(batch_pages: Option<u32>) {
    let layout = match batch_pages {
        None => Layout::Fixed,
        Some(batch_pages) => Layout::WriteOblivious { batch_pages },
    };
    let history = history(layout);
    let places: Vec<usize> = history
        .changed()
        .into_iter()
        .filter(|page| !history.roots().contains(page))
        .collect();
    let (a, b) = match batch_pages {
        // The last three changed pages are the places of `f`, in order.
        None => (places[places.len() - 3], places[places.len() - 2]),
        // They follow the batch's descriptor.
        Some(_) => (places[1], places[2]),
    };
    let container = open(&history.disk).unwrap();
    // A commit of another file settles these places.
    container
        .open("other", false)
        .unwrap()
        .write_at(0, &[8])
        .unwrap();
    container.sync_dir("").unwrap();
    container.sync_dir("").unwrap();
    let mut image = image(&*history.disk);
    let (low, high) = image.split_at_mut(b * PAGE);
    low[a * PAGE..][..PAGE].swap_with_slice(&mut high[..PAGE]);
    history.put(&image);
    let error = history.value(&container).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert!(error.to_string().contains("wrong tag"), "{error}");
}

for_each_layout! {
    fn a_damaged_root_marker_does_not_hide_the_others;
    fn any_one_damaged_root_page_is_repaired_from_the_others;
    fn a_commit_without_its_root_is_found;
    fn a_damaged_place_fails_its_own_file_alone;
    #[cfg(unix)]
    fn a_bad_sector_costs_no_more_than_damage;
}

/// A page committed to the log can still have an unreadable home. Its
/// neighbors must read just as well together with it as separately.
#[test]
fn review_mixed_reads_after_a_failed_home_write() {
    use maki_test_support::intercept::{FileOp, InterceptBacking};
    let history = history(Layout::Fixed);
    let changed: Vec<_> = history
        .changed()
        .into_iter()
        .filter(|page| !history.roots().contains(page))
        .collect();
    // The last three changed pages are the homes of f, in order.
    for (index, &home) in changed[changed.len() - 3..].iter().enumerate() {
        let bad = (home * PAGE) as u64;
        let disk = Arc::new(InterceptBacking::new(MemBacking::new()));
        disk.open(CONTAINER, true)
            .unwrap()
            .write_at(0, &history.second)
            .unwrap();
        let backing: Arc<dyn Backing> = disk.clone();
        let container = open(&backing).unwrap();
        let file = container.open("f", false).unwrap();
        disk.set_file_hook(Some(Arc::new(move |op| {
            let (offset, len) = match op {
                FileOp::WriteAt { offset, data, .. } => (*offset, data.len()),
                FileOp::ReadAt { offset, len, .. } => (*offset, *len),
                _ => return Ok(()),
            };
            if (offset..offset + len as u64).contains(&bad) {
                return Err(io::Error::from_raw_os_error(5));
            }
            Ok(())
        })));
        file.write_at((index * DATA) as u64, &[3; DATA]).unwrap();
        file.sync_data().unwrap();
        let mut separately = [0; 3 * DATA];
        for (i, page) in separately.as_chunks_mut::<DATA>().0.iter_mut().enumerate() {
            file.read_at((i * DATA) as u64, page).unwrap();
            let expected = if i == index { 3 } else { 2 };
            assert!(page.iter().all(|&byte| byte == expected));
        }
        let mut together = [0; 3 * DATA];
        file.read_at(0, &mut together).unwrap();
        assert!(together == separately, "unsettled page {index}");
    }
}

#[test]
fn review_rolling_refuses_an_incomplete_group_with_one_stale_copy() {
    let h = history(Layout::WriteOblivious { batch_pages: 8 });
    check_incomplete_group(h, &[]);
}

#[test]
fn review_fixed_reopen_with_one_stale_copy_and_a_missing_descriptor() {
    let h = history(Layout::Fixed);
    // The descriptor comes before the frames and home pages of the commit.
    let descriptor = h
        .changed()
        .into_iter()
        .find(|page| !h.roots().contains(page))
        .unwrap();
    {
        let volume = open(&h.disk).unwrap();
        let file = volume.open("f", false).unwrap();
        file.write_at(0, &[3; 3 * DATA]).unwrap();
        file.sync_data().unwrap();
    }
    let next = History {
        first: h.second,
        second: image(&*h.disk),
        disk: h.disk,
    };
    check_incomplete_group(next, &[descriptor]);
}

fn check_incomplete_group(history: History, extra_damage: &[usize]) {
    let damaged = history.lose_previous(true, extra_damage);
    // With no preceding root and an incomplete next group a commit may
    // have been lost. Refuse the first open, before it rewrites any root.
    for attempt in [open_read_only_unlocked(&history.disk), open(&history.disk)] {
        let error = attempt.err().expect("an incomplete group must be refused");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(
            error.to_string().contains("was made and is damaged"),
            "{error}"
        );
    }
    assert!(image(&*history.disk) == damaged);
}
