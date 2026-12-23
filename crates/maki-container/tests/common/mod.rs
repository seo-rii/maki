//! Containers on the crash model, under a cipher that is fast in debug
//! builds.

#![allow(dead_code)] // each test binary uses a part

use std::io;
use std::sync::Arc;

use maki_backing::Backing;
use maki_container::{Beat, ContainerBacking, Cover, Layout, Need, Pace, Shape, CONTAINER, DATA};
use maki_test_support::{CrashableBacking, FakeContainerKeys};
use parking_lot::{Condvar, Mutex};

pub const KEYS: FakeContainerKeys = FakeContainerKeys(7);
pub const ID: [u8; 16] = [9; 16];
/// The smallest write buffer: 64 pages.
pub const BUFFER: u64 = 64 * DATA as u64;

/// Run each test on every layout.
#[macro_export]
macro_rules! for_each_layout {
    ($($(#[$attribute:meta])* fn $name:ident;)*) => {
        mod fixed {
            $(#[test] $(#[$attribute])* fn $name() {
                super::$name(maki_container::Layout::Fixed);
            })*
        }
        mod write_oblivious {
            $(#[test] $(#[$attribute])* fn $name() {
                super::$name(maki_container::Layout::WriteOblivious { batch_pages: 8 });
            })*
        }
        mod oblivious {
            $(#[test] $(#[$attribute])* fn $name() {
                super::$name(maki_container::Layout::Oblivious { batch_pages: 8 });
            })*
        }
    };
}

pub fn shape(layout: Layout, chunks: u64) -> Shape {
    let need = Need { files: 30, chunks };
    Shape::for_need(layout, need, BUFFER, None).unwrap()
}

/// A finished, empty container.
pub fn create(layout: Layout, disk: &Arc<dyn Backing>, chunks: u64) {
    let shape = shape(layout, chunks);
    ContainerBacking::create(disk, &KEYS, shape, ID, |_| Ok::<_, io::Error>(())).unwrap();
}

pub fn open(disk: &Arc<dyn Backing>) -> io::Result<ContainerBacking> {
    ContainerBacking::open(disk, &KEYS)
}

/// The bytes of the container file.
pub fn image(disk: &dyn Backing) -> Vec<u8> {
    let file = disk.open(CONTAINER, false).unwrap();
    let mut bytes = vec![0; file.len().unwrap() as usize];
    file.read_at(0, &mut bytes).unwrap();
    bytes
}

/// A machine of its own that holds `image` as its container, durably, and
/// tears any unsynced write.
pub fn machine(image: &[u8]) -> CrashableBacking {
    let machine = CrashableBacking::new().with_tearing(512);
    let file = machine.open(CONTAINER, true).unwrap();
    file.write_at(0, image).unwrap();
    file.sync_all().unwrap();
    machine.sync_dir("").unwrap();
    machine
}

/// The machine's disk as a process started now sees it.
pub fn process(machine: &CrashableBacking) -> Arc<dyn Backing> {
    machine.process()
}

/// Beats when the test says so.
#[derive(Default)]
pub struct Hand {
    state: Mutex<HandState>,
    changed: Condvar,
}

#[derive(Default)]
struct HandState {
    given: u64,
    taken: u64,
    /// The container waits for another beat.
    waits: bool,
    stopped: bool,
}

impl Hand {
    /// Let the container write `beats` times, and wait until it has.
    pub fn beat(&self, beats: u64) {
        let mut state = self.state.lock();
        state.given += beats;
        self.changed.notify_all();
        self.changed.wait_while(&mut state, |state| {
            let done = state.waits && state.taken == state.given;
            !(state.stopped || done)
        });
    }

    /// Beats until a thread beside them has `begun`, however late the system
    /// lets it, and then so many more. Returns how many it were in all.
    pub fn beats_from(&self, begun: impl Fn() -> bool, more: u64) -> u64 {
        let mut waited = 0;
        while !begun() {
            self.beat(1);
            waited += 1;
        }
        for _ in 0..more {
            self.beat(1);
        }
        waited + more
    }

    /// Beats for as long as `work` runs.
    pub fn during<T: Send>(&self, work: impl FnOnce() -> T + Send) -> T {
        std::thread::scope(|scope| {
            let work = scope.spawn(work);
            while !work.is_finished() {
                self.beat(1);
            }
            work.join().unwrap()
        })
    }

    fn wait(&self, take: bool) -> bool {
        let mut state = self.state.lock();
        state.waits = state.taken == state.given;
        self.changed.notify_all();
        self.changed.wait_while(&mut state, |state| {
            !state.stopped && state.taken == state.given
        });
        state.waits = false;
        if take && !state.stopped {
            state.taken += 1;
        }
        !state.stopped
    }
}

impl Beat for Hand {
    fn prepare(&self) -> bool {
        self.wait(false)
    }

    fn due(&self) -> bool {
        self.wait(true)
    }

    fn stop(&self) {
        self.state.lock().stopped = true;
        self.changed.notify_all();
    }
}

pub fn paced(hand: &Arc<Hand>, batches: u32, resident: bool) -> Cover {
    paced_by(hand.clone(), batches, resident)
}

pub fn paced_by(beat: Arc<dyn Beat>, batches: u32, resident: bool) -> Cover {
    Cover {
        resident,
        pace: Some(Pace {
            batches,
            beat,
            wrote: Arc::new(|| {}),
        }),
    }
}

pub fn attach(disk: &Arc<dyn Backing>, cover: &Cover) -> io::Result<ContainerBacking> {
    ContainerBacking::open_with(disk, &KEYS, cover, &|| {})
}
