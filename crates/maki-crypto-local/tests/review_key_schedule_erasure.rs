//! The local providers keep their cipher objects (the expanded AES key
//! schedules) in a `SecretBox`. Dropping a provider must leave that block all
//! zeros when it is returned to the allocator. The erasure used to come only
//! from the `aes` crate's optional `zeroize` feature, reached through Cargo's
//! feature unification: dropping that feature, or an `aes-gcm-siv` release
//! built on another `aes` line, would have left the whole schedule in freed
//! heap with every other test passing.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use aes::Aes256;
use aes_gcm_siv::Aes256GcmSiv;
use maki_crypto_local::keysource::MapKeySource;
use maki_crypto_local::{AesGcmSivProvider, AesXtsProvider};
use xts_mode::Xts128;

/// Blocks of one layout freed on this thread while armed.
#[derive(Clone, Copy)]
struct Watch {
    size: usize,
    align: usize,
    freed: usize,
    unerased: usize,
}

const IDLE: Watch = Watch {
    size: 0,
    align: 0,
    freed: 0,
    unerased: 0,
};

thread_local! { static WATCH: Cell<Watch> = const { Cell::new(IDLE) }; }

struct Allocator;
#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

// SAFETY: every call delegates to System with the same layout. A watched
// block is inspected while still live, before it is returned to System, and
// the callback touches only fixed-size thread-local state.
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        let _ = WATCH.try_with(|watch| {
            let mut state = watch.get();
            if state.size != 0 && layout.size() == state.size && layout.align() == state.align {
                let bytes = unsafe { std::slice::from_raw_parts(pointer, layout.size()) };
                state.freed += 1;
                if bytes.iter().any(|byte| *byte != 0) {
                    state.unerased += 1;
                }
                watch.set(state);
            }
        });
        unsafe { System.dealloc(pointer, layout) }
    }
}

/// Drops `value` and counts the blocks of `C`'s layout it frees, and how many
/// of them held a non-zero byte.
fn drop_watching<C, T>(value: T) -> (usize, usize) {
    let layout = Layout::new::<C>();
    WATCH.with(|watch| {
        watch.set(Watch {
            size: layout.size(),
            align: layout.align(),
            ..IDLE
        })
    });
    drop(value);
    let state = WATCH.with(|watch| watch.replace(IDLE));
    (state.freed, state.unerased)
}

fn keys() -> MapKeySource {
    let mut keys = MapKeySource::new();
    keys.insert("gcm", (1..=32u8).collect());
    keys.insert("xts", (1..=64u8).collect());
    keys
}

#[test]
fn dropping_the_gcm_siv_provider_erases_its_key_schedule() {
    let provider = AesGcmSivProvider::new(&keys(), "gcm", 4096, "gcm-v1").unwrap();
    let (freed, unerased) = drop_watching::<Aes256GcmSiv, _>(provider);
    assert_eq!(freed, 1, "the cipher object's block was not freed at drop");
    assert_eq!(unerased, 0, "the key schedule was freed unerased");
}

#[test]
fn dropping_the_xts_provider_erases_both_key_schedules() {
    let provider = AesXtsProvider::new(&keys(), "xts", 4096, "xts-v1").unwrap();
    let (freed, unerased) = drop_watching::<Xts128<Aes256>, _>(provider);
    assert_eq!(freed, 1, "the cipher object's block was not freed at drop");
    assert_eq!(unerased, 0, "the key schedules were freed unerased");
}
