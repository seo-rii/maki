//! What an open container holds in memory, against the bound that `maki
//! volume inspect` prints and an attach checks against `LimitMEMLOCK`.

mod common;

use std::alloc::{GlobalAlloc, Layout as Block, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use common::KEYS;
use maki_backing::{Backing, FileBacking};
use maki_container::{ContainerBacking, Cover, Layout, Need, Shape, DATA};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

/// Counts what is allocated and not freed.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);
/// Allocations of [`LARGE`] bytes and more.
static LARGE_ONES: AtomicUsize = AtomicUsize::new(0);
/// Freeing one of these teaches glibc to keep as much of every thread's
/// memory instead of giving it back.
const LARGE: usize = 1 << 20;

fn grown(size: usize) {
    let live = LIVE.fetch_add(size, Ordering::Relaxed) + size;
    MOST.fetch_max(live, Ordering::Relaxed);
    if size >= LARGE {
        LARGE_ONES.fetch_add(1, Ordering::Relaxed);
    }
}

// SAFETY: every call goes to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, block: Block) -> *mut u8 {
        grown(block.size());
        unsafe { System.alloc(block) }
    }

    unsafe fn alloc_zeroed(&self, block: Block) -> *mut u8 {
        grown(block.size());
        unsafe { System.alloc_zeroed(block) }
    }

    unsafe fn dealloc(&self, address: *mut u8, block: Block) {
        LIVE.fetch_sub(block.size(), Ordering::Relaxed);
        unsafe { System.dealloc(address, block) }
    }

    unsafe fn realloc(&self, address: *mut u8, block: Block, size: usize) -> *mut u8 {
        LIVE.fetch_sub(block.size(), Ordering::Relaxed);
        grown(size);
        unsafe { System.realloc(address, block, size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const MIB: u64 = 1 << 20;

struct Blocks {
    written: Vec<u8>,
    read: [Vec<u8>; 4],
}

/// Write the first `written` bytes of a file, a sync only after more than the
/// write buffer has room for, and read from all over the file with several
/// threads. The bytes written and those read are in `blocks`, which are not
/// the container's.
fn use_all(container: &ContainerBacking, blocks: &mut Blocks, written: u64) {
    let file = container.open("file", true).unwrap();
    let stop = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for (seed, part) in (0..).zip(&mut blocks.read) {
            let (file, stop) = (&file, &stop);
            scope.spawn(move || {
                let mut rng = StdRng::seed_from_u64(seed);
                while stop.load(Ordering::Relaxed) == 0 {
                    let at = rng.random_range(0..written - part.len() as u64);
                    let had = file
                        .len()
                        .unwrap()
                        .saturating_sub(at)
                        .min(part.len() as u64);
                    file.read_at(at, &mut part[..had as usize]).unwrap();
                }
            });
        }
        let data = &blocks.written;
        for at in (0..written).step_by(data.len()) {
            file.write_at(at, data).unwrap();
            if at / MIB % 9 == 8 {
                file.sync_data().unwrap();
            }
        }
        file.sync_data().unwrap();
        stop.store(1, Ordering::Relaxed);
    });
}

/// One test: the allocator counts for the whole process.
#[test]
fn an_open_container_stays_within_its_memory_bound() {
    for (layout, resident) in [
        (Layout::Fixed, false),
        (Layout::WriteOblivious { batch_pages: 8 }, false),
        (Layout::WriteOblivious { batch_pages: 64 }, false),
        (Layout::WriteOblivious { batch_pages: 16 }, true),
        (Layout::Oblivious { batch_pages: 8 }, false),
        (Layout::Oblivious { batch_pages: 64 }, false),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let disk: Arc<dyn Backing> = Arc::new(FileBacking::new(directory.path()).unwrap());
        let len = 24 * MIB;
        let need = Need {
            files: 30,
            chunks: 2 + len / (64 * DATA as u64),
        };
        let shape = Shape::for_need(layout, need, 8 * MIB, None).unwrap();
        ContainerBacking::create(&disk, &KEYS, shape, common::ID, |_| {
            Ok::<_, std::io::Error>(())
        })
        .unwrap();
        let bound = shape.memory_bound(resident, 1);
        // A resident container holds all that is there. In an oblivious one,
        // each page written waits for the reads of the threads.
        let (written, part) = match layout {
            Layout::Oblivious { .. } => (10 * MIB, 8 << 10),
            _ => (len, 64 << 10),
        };
        let mut blocks = Blocks {
            written: vec![7; MIB as usize],
            read: std::array::from_fn(|_| vec![0; part]),
        };
        let before = LIVE.load(Ordering::Relaxed);
        MOST.store(before, Ordering::Relaxed);
        let cover = Cover {
            resident,
            ..Cover::default()
        };
        let container = ContainerBacking::open_with(&disk, &KEYS, &cover, &|| {}).unwrap();
        use_all(&container, &mut blocks, written);
        let large = LARGE_ONES.load(Ordering::Relaxed);
        use_all(&container, &mut blocks, 3 * MIB);
        // Nothing for each commit or read.
        let large = LARGE_ONES.load(Ordering::Relaxed) - large;
        let most = (MOST.load(Ordering::Relaxed) - before) as u64;
        let shown =
            format!("{layout:?}, resident {resident}: {most} of {bound} bytes, {large} large");
        assert!(most <= bound && 2 * most > bound, "{shown}");
        assert!(large < 20, "{shown}");
        drop(container);
    }
}
