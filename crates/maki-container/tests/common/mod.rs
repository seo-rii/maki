//! Containers on the crash model, under a cipher that is fast in debug
//! builds.

#![allow(dead_code)] // each test binary uses a part

use std::io;
use std::sync::Arc;

use maki_backing::Backing;
use maki_container::{ContainerBacking, Layout, Need, Shape, CONTAINER, DATA};
use maki_test_support::{CrashableBacking, FakeContainerKeys};

pub const KEYS: FakeContainerKeys = FakeContainerKeys(7);
pub const ID: [u8; 16] = [9; 16];
/// The smallest write buffer: 64 pages.
pub const BUFFER: u64 = 64 * DATA as u64;

pub fn shape(chunks: u64) -> Shape {
    let need = Need { files: 30, chunks };
    Shape::for_need(Layout::Fixed, need, BUFFER, None).unwrap()
}

/// A finished, empty container.
pub fn create(disk: &Arc<dyn Backing>, chunks: u64) {
    ContainerBacking::create(disk, &KEYS, shape(chunks), ID, |_| Ok::<_, io::Error>(())).unwrap();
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
