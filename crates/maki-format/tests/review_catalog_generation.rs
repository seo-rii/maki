//! The A/B store probes both shard catalog copies for their generation on
//! every publication. The probe must validate the whole frame, exactly as a
//! full decode does, without building the shard set it would throw away.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use maki_format::{ab::AbRecord, catalog::ShardCatalog, codec::Writer};

thread_local! { static ALLOCATIONS: Cell<Option<usize>> = const { Cell::new(None) }; }
fn account() {
    let _ = ALLOCATIONS.try_with(|count| {
        if let Some(n) = count.get() {
            count.set(Some(n + 1));
        }
    });
}
struct Allocator;
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        account();
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        account();
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        account();
        unsafe { System.realloc(ptr, layout, size) }
    }
}
#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

/// Allocations made by `f` on this thread.
fn allocations<R>(f: impl FnOnce() -> R) -> (R, usize) {
    ALLOCATIONS.with(|count| count.set(Some(0)));
    let result = f();
    let made = ALLOCATIONS.with(|count| count.replace(None)).unwrap();
    (result, made)
}

fn catalog(generation: u64, shards: impl IntoIterator<Item = u64>) -> Vec<u8> {
    let mut catalog = ShardCatalog::new();
    catalog.set_generation(generation);
    for shard in shards {
        catalog.insert(shard);
    }
    catalog.encode()
}

/// A frame with the given header fields and entries, CRC included.
fn raw_frame(magic: &[u8; 8], version: u32, count: u32, entries: &[u64], tail: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(magic).u32(version).u64(9).u32(count);
    for entry in entries {
        w.u64(*entry);
    }
    w.bytes(tail);
    w.finish_with_crc()
}

#[test]
fn the_generation_probe_builds_no_shard_set() {
    let frame = catalog(41, (0..10_000).map(|i| i * 3));
    let (generation, made) = allocations(|| ShardCatalog::decode_generation(&frame));
    assert_eq!(generation.unwrap(), 41);
    assert_eq!(made, 0, "probing a valid catalog's generation allocated");
}

#[test]
fn the_generation_probe_rejects_what_decode_rejects() {
    let valid = catalog(7, [1, 5, 9]);
    assert_eq!(ShardCatalog::decode_generation(&valid).unwrap(), 7);
    assert_eq!(ShardCatalog::decode_generation(&catalog(0, [])).unwrap(), 0);

    let mut flipped = valid.clone();
    flipped[30] ^= 1;
    let invalid = [
        flipped,
        valid[..valid.len() - 1].to_vec(),
        Vec::new(),
        raw_frame(b"MAKICAT0", 1, 1, &[3], &[]),
        raw_frame(b"MAKICAT1", 2, 1, &[3], &[]),
        raw_frame(b"MAKICAT1", 1, (1 << 24) + 1, &[], &[]),
        raw_frame(b"MAKICAT1", 1, 3, &[1, 2], &[]),
        raw_frame(b"MAKICAT1", 1, 2, &[4, 4], &[]),
        raw_frame(b"MAKICAT1", 1, 2, &[5, 4], &[]),
        raw_frame(b"MAKICAT1", 1, 1, &[4], &[0]),
        raw_frame(b"MAKICAT1", 1, 1, &[4, 6], &[]),
    ];
    for (case, frame) in invalid.iter().enumerate() {
        let decoded = ShardCatalog::decode(frame).map(|c| c.generation());
        let probed = ShardCatalog::decode_generation(frame);
        assert!(decoded.is_err(), "case {case}: decode accepted the frame");
        assert_eq!(
            format!("{:?}", probed.unwrap_err()),
            format!("{:?}", decoded.unwrap_err()),
            "case {case}: the probe and decode disagree"
        );
    }
    let accepted = raw_frame(b"MAKICAT1", 1, 2, &[4, 6], &[]);
    assert_eq!(ShardCatalog::decode_generation(&accepted).unwrap(), 9);
    assert_eq!(ShardCatalog::decode(&accepted).unwrap().generation(), 9);
}
