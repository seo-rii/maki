//! What an observer of the disk learns, with the production cipher: from
//! one look at the directory, from two, and from watching the writes. Each
//! test states what a layout hides and, where it does not hide something,
//! asserts that too, so that the documentation's claims
//! (`docs/access-pattern-protection.md`) are the ones that are tested. What
//! the write-oblivious layout adds is in `write_oblivious.rs`.

mod common;

use std::collections::BTreeSet;
use std::io;
use std::sync::Arc;

use common::{BUFFER, ID};
use maki_backing::{Backing, FileBacking};
use maki_container::{ContainerBacking, Layout, Need, Shape, CHUNK_BYTES, CONTAINER, LOCK, PAGE};
use maki_crypto::SecretBuffer;
use maki_crypto_local::container::LocalContainerKeys;
use maki_test_support::intercept::{FileOp, InterceptBacking};
use parking_lot::Mutex;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

fn keys() -> LocalContainerKeys {
    LocalContainerKeys::new(&SecretBuffer::from_vec((1..=32).collect())).unwrap()
}

fn shape(layout: Layout) -> Shape {
    let need = Need {
        files: 30,
        chunks: 20,
    };
    Shape::for_need(layout, need, BUFFER, None).unwrap()
}

struct Disk {
    dir: tempfile::TempDir,
    backing: Arc<dyn Backing>,
}

impl Disk {
    fn new(layout: Layout, content: impl FnOnce(&dyn Backing) -> io::Result<()>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let backing: Arc<dyn Backing> = Arc::new(FileBacking::new(dir.path()).unwrap());
        ContainerBacking::create(&backing, &keys(), shape(layout), ID, |inner| {
            content(&*inner)
        })
        .unwrap();
        Self { dir, backing }
    }

    fn attach(&self) -> ContainerBacking {
        ContainerBacking::open(&self.backing, &keys()).unwrap()
    }

    fn image(&self) -> Vec<u8> {
        std::fs::read(self.dir.path().join(CONTAINER)).unwrap()
    }

    /// Names and sizes, the size on disk included where there is one.
    fn listing(&self) -> Vec<(String, u64, u64)> {
        let mut entries: Vec<_> = std::fs::read_dir(self.dir.path())
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let metadata = entry.metadata().unwrap();
                #[cfg(unix)]
                let on_disk = std::os::unix::fs::MetadataExt::blocks(&metadata) * 512;
                #[cfg(not(unix))]
                let on_disk = 0;
                let name = entry.file_name().into_string().unwrap();
                (name, metadata.len(), on_disk)
            })
            .collect();
        entries.sort();
        entries
    }
}

/// Fill the container with zeros, the plaintext that would stand out most.
fn fill(container: &dyn Backing) -> io::Result<()> {
    container.create_dir_all("data")?;
    for file in 0..5 {
        container
            .open(&format!("data/shard-{file}"), true)?
            .write_at(0, &vec![0; 4 * CHUNK_BYTES as usize])?;
    }
    container.sync_dir("data")
}

/// Pages, in the bytes of one image, that do not look random: the chi-square
/// statistic of a page's byte values is 255 on average for random bytes, with
/// a standard deviation of 22.6.
fn unusual_pages(image: &[u8]) -> Vec<usize> {
    image
        .chunks(PAGE)
        .enumerate()
        .filter(|(_, page)| {
            let mut counts = [0f64; 256];
            for byte in *page {
                counts[usize::from(*byte)] += 1.0;
            }
            let expected = PAGE as f64 / 256.0;
            let chi: f64 = counts
                .iter()
                .map(|count| (count - expected).powi(2) / expected)
                .sum();
            !(120.0..450.0).contains(&chi)
        })
        .map(|(at, _)| at)
        .collect()
}

fn one_snapshot_of_an_empty_and_of_a_full_container_look_the_same(layout: Layout) {
    let empty = Disk::new(layout, |_| Ok(()));
    let full = Disk::new(layout, fill);
    // Data written, then discarded and removed, is a third use.
    let emptied = Disk::new(layout, fill);
    let container = emptied.attach();
    for name in container.list("data").unwrap() {
        let path = format!("data/{name}");
        let file = container.open(&path, false).unwrap();
        file.punch_hole(0, file.len().unwrap()).unwrap();
        container.remove(&path).unwrap();
    }
    container.sync_dir("data").unwrap();
    drop(container);

    let total = shape(layout).total_bytes();
    for disk in [&empty, &full, &emptied] {
        // The same names, the same sizes, and no hole: TRIM releases nothing.
        let listing = disk.listing();
        assert_eq!(listing.len(), 2);
        assert_eq!((listing[0].0.as_str(), listing[0].1), (CONTAINER, total));
        assert_eq!((listing[1].0.as_str(), listing[1].1), (LOCK, 0));
        if cfg!(target_os = "linux") {
            assert!(
                listing[0].2 >= total,
                "{} of {total} allocated",
                listing[0].2
            );
        }
        let image = disk.image();
        assert_eq!(unusual_pages(&image), [0usize; 0]);
        // The marker, in the root pages alone, is all there is in the clear.
        let marked: Vec<usize> = image
            .chunks(PAGE)
            .enumerate()
            .filter(|(_, page)| page.starts_with(maki_container::MAGIC))
            .map(|(at, _)| at)
            .collect();
        let last = image.len() / PAGE - 1;
        assert_eq!(marked, [0, 1, last - 1, last]);
        for words in [&b"shard"[..], b"data/", b"MAKI"] {
            let found = image
                .windows(words.len())
                .filter(|window| *window == words)
                .count();
            // "MAKI" is the marker's own beginning. A random match of four
            // bytes in these few megabytes happens once in a thousand runs.
            let expected = if words == b"MAKI" { 4..=5 } else { 0..=1 };
            assert!(expected.contains(&found), "{found} times {words:?}");
        }
    }
}

/// The size reveals the class and nothing finer.
fn volumes_of_one_size_class_have_containers_of_one_size(layout: Layout) {
    let size = |chunks| {
        let need = Need { files: 30, chunks };
        Shape::for_need(layout, need, BUFFER, None)
            .unwrap()
            .total_bytes()
    };
    let sizes: BTreeSet<u64> = (400..=800).map(size).collect();
    assert!(sizes.len() <= 5, "{sizes:?}");
    for size in sizes {
        assert_eq!(maki_container::size_class(size), size);
    }
}

fn changed_pages(before: &[u8], after: &[u8]) -> Vec<u64> {
    before
        .chunks(PAGE)
        .zip(after.chunks(PAGE))
        .enumerate()
        .filter(|(_, (before, after))| before != after)
        .map(|(at, _)| at as u64)
        .collect()
}

/// Two snapshots: the fixed layout re-encrypts whatever it writes, so
/// equal content is not recognized, but a page keeps its place. An observer
/// of two snapshots sees which places changed. This is the limit of this
/// layout, stated here so that it is known.
#[test]
fn two_snapshots_show_the_places_that_changed_and_not_the_content() {
    let disk = Disk::new(Layout::Fixed, fill);
    let container = disk.attach();
    let written = |file: usize, value: u8| {
        let file = container
            .open(&format!("data/shard-{file}"), false)
            .unwrap();
        file.write_at(0, &[value; 100]).unwrap();
        file.sync_data().unwrap();
        disk.image()
    };
    // The places are behind the roots and the log, whose use alternates.
    let last = shape(Layout::Fixed).total_pages - 2;
    let homes = last - shape(Layout::Fixed).capacity_bytes() / maki_container::DATA as u64 - 64;
    let changed = |before: &[u8], after: &[u8]| -> Vec<u64> {
        changed_pages(before, after)
            .into_iter()
            .filter(|page| (homes..last).contains(page))
            .collect()
    };
    let start = disk.image();
    let first = written(1, 7);
    let second = written(1, 7);
    let third = written(3, 7);
    let place = changed(&start, &first);
    assert_eq!(place.len(), 1);
    assert_eq!(changed(&first, &second), place, "a page keeps its place");
    assert_ne!(changed(&second, &third), place);
    // The same value again, and different bytes.
    let at = place[0] as usize * PAGE;
    assert_ne!(first[at..at + PAGE], second[at..at + PAGE]);
}

/// Watching the writes: every one is made of whole pages, and a commit is
/// the log, the root and the places, in that order, whatever was written.
/// How many pages a commit carries, where they belong, and when it happens
/// are visible in this layout.
#[test]
fn a_write_trace_shows_whole_pages_and_only_their_number_and_places() {
    let disk = Disk::new(Layout::Fixed, fill);
    let watched = Arc::new(InterceptBacking::new(
        FileBacking::new(disk.dir.path()).unwrap(),
    ));
    let trace: Arc<Mutex<Vec<(u64, u64)>>> = Arc::default();
    let seen = trace.clone();
    watched.set_file_hook(Some(Arc::new(move |op| {
        match *op {
            FileOp::WriteAt { offset, data, .. } => {
                seen.lock().push((offset, data.len() as u64));
            }
            FileOp::SetLen { .. } | FileOp::PunchHole { .. } => {
                panic!("a container never changes its size or releases space")
            }
            _ => {}
        }
        Ok(())
    })));
    let watched: Arc<dyn Backing> = watched;
    let container = ContainerBacking::open(&watched, &keys()).unwrap();
    let mut rng = StdRng::seed_from_u64(1);
    let mut shapes = BTreeSet::new();
    for _ in 0..40 {
        let file = container
            .open(&format!("data/shard-{}", rng.random_range(0..5)), false)
            .unwrap();
        trace.lock().clear();
        // Different lengths, content and operations inside one page.
        let offset = 100 * maki_container::DATA as u64 + rng.random_range(0..2000);
        if rng.random_bool(0.3) {
            file.punch_hole(offset, rng.random_range(1..2000)).unwrap();
        } else {
            let len = rng.random_range(1..2000);
            file.write_at(offset, &vec![rng.random(); len]).unwrap();
        }
        file.sync_data().unwrap();
        let writes = trace.lock().clone();
        assert!(writes
            .iter()
            .all(|(offset, len)| offset % PAGE as u64 == 0 && len % PAGE as u64 == 0));
        shapes.insert(writes.iter().map(|(_, len)| *len).collect::<Vec<_>>());
    }
    // One page each: its frame in the log, the descriptor, two roots, and
    // its place.
    assert_eq!(shapes, BTreeSet::from([vec![PAGE as u64; 5]]));
}

for_each_layout! {
    fn one_snapshot_of_an_empty_and_of_a_full_container_look_the_same;
    fn volumes_of_one_size_class_have_containers_of_one_size;
}
