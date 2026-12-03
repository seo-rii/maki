//! A `SecretBox` holds key material, such as a cipher object with an
//! expanded AES key schedule. Its allocation must be all zeros when it is
//! returned to the allocator, whatever the value's own `Drop` does: the
//! local providers' schedules used to be erased only by the `aes` crate's
//! optional `zeroize` feature, which a dependency change can drop without
//! any test failing.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use maki_crypto::SecretBox;

/// The block this thread watches, and what its deallocation found.
#[derive(Clone, Copy)]
struct Watch {
    address: usize,
    freed: bool,
    all_zero: bool,
}

thread_local! {
    static WATCH: Cell<Watch> = const {
        Cell::new(Watch { address: 0, freed: false, all_zero: false })
    };
}

struct Allocator;
#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

// SAFETY: every call delegates to System with the same layout. The watched
// block is inspected while still live, before it is returned to System, and
// the callback touches only fixed-size thread-local state.
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        let _ = WATCH.try_with(|watch| {
            let state = watch.get();
            if state.address != 0 && state.address == pointer as usize {
                let bytes = unsafe { std::slice::from_raw_parts(pointer, layout.size()) };
                watch.set(Watch {
                    address: 0,
                    freed: true,
                    all_zero: bytes.iter().all(|byte| *byte == 0),
                });
            }
        });
        unsafe { System.dealloc(pointer, layout) }
    }
}

/// Drops `boxed` and reports whether its allocation was all zeros when freed.
fn freed_all_zero<T>(boxed: SecretBox<T>) -> bool {
    let address = &*boxed as *const T as usize;
    WATCH.with(|watch| {
        watch.set(Watch {
            address,
            freed: false,
            all_zero: false,
        })
    });
    drop(boxed);
    let state = WATCH.with(|watch| {
        watch.replace(Watch {
            address: 0,
            freed: false,
            all_zero: false,
        })
    });
    assert!(state.freed, "the box's allocation was not freed at drop");
    state.all_zero
}

#[test]
fn a_value_without_an_erasing_drop_is_erased_by_the_box() {
    let boxed = SecretBox::new([0xA5u8; 960]);
    assert_eq!(boxed[959], 0xA5);
    assert!(freed_all_zero(boxed));
}

/// A value whose own `Drop` erases only part of itself.
struct PartlyErased {
    erased: [u8; 32],
    kept: [u64; 64],
}

impl Drop for PartlyErased {
    fn drop(&mut self) {
        self.erased = [0; 32];
    }
}

#[test]
fn a_value_that_erases_part_of_itself_is_erased_whole_by_the_box() {
    let boxed = SecretBox::new(PartlyErased {
        erased: [0x5A; 32],
        kept: [u64::MAX; 64],
    });
    assert_eq!(boxed.erased[0], 0x5A);
    assert_eq!(boxed.kept[63], u64::MAX);
    assert!(freed_all_zero(boxed));
}

#[test]
fn a_locked_box_is_erased_before_it_is_freed() {
    maki_crypto::secret::set_page_locking(true);
    let boxed = SecretBox::new([0x3Cu8; 4096]);
    maki_crypto::secret::set_page_locking(false);
    assert!(freed_all_zero(boxed));
}
