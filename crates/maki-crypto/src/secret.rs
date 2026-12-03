//! `SecretBuffer` — plaintext container with restricted semantics (SPEC §15).
//!
//! Required properties:
//! - minimize Clone support (no `Clone` impl; explicit [`SecretBuffer::duplicate`])
//! - zeroize on Drop
//! - never print contents in Debug
//! - participate in memory budgeting (exact `len` is always known)
//! - optionally pinned in RAM (SPEC §36 `secure-buffers`): when
//!   [`set_page_locking`] is on, every buffer's pages are `mlock`ed for its
//!   lifetime (Unix), so plaintext and keys never reach swap. Locking is
//!   best-effort per buffer because `RLIMIT_MEMLOCK` can be exhausted;
//!   failures are counted ([`page_lock_failures`]), logged as a warning at
//!   the first and each time the count doubles, and reported by the
//!   daemon, and the secure-swap policy is the second line of defence.
//! - [`SecretBox`] gives the same page lock to a non-byte value that is key
//!   material, such as a cipher object holding an expanded key schedule.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(unix)]
use std::{collections::HashMap, sync::OnceLock};

use zeroize::Zeroize;

static LOCK_PAGES: AtomicBool = AtomicBool::new(false);
static LOCK_FAILURES: AtomicU64 = AtomicU64::new(0);
static UNGUARDED_WRAPS: AtomicU64 = AtomicU64::new(0);
static LOCK_ATTEMPTS: AtomicU64 = AtomicU64::new(0);

/// Buffers created by [`SecretBuffer::from_vec`] since process start: secret
/// bytes that already existed in an ordinary, unguarded allocation before
/// they were wrapped. A data path that decrypts or loads keys correctly
/// allocates the guarded buffer *first* and fills it in place, so this
/// counter must not move while it runs (R4-002). Diagnostic; tests compare
/// deltas around an operation.
pub fn unguarded_wraps() -> u64 {
    UNGUARDED_WRAPS.load(Ordering::SeqCst)
}

/// Enable or disable page locking for buffers created from now on.
pub fn set_page_locking(enabled: bool) {
    LOCK_PAGES.store(enabled, Ordering::SeqCst);
}

pub fn page_locking_enabled() -> bool {
    LOCK_PAGES.load(Ordering::SeqCst)
}

/// Buffers that could not be locked while locking was enabled.
pub fn page_lock_failures() -> u64 {
    LOCK_FAILURES.load(Ordering::SeqCst)
}

/// Page locks attempted since process start: one per non-empty buffer or
/// box created while locking was enabled, successful or not. Each attempt
/// is an `mlock` (and, at release, usually a `munlock`) made under one
/// process-wide lock, so a hot path should not move it per unit of data.
/// Diagnostic; tests compare deltas around an operation.
pub fn page_lock_attempts() -> u64 {
    LOCK_ATTEMPTS.load(Ordering::SeqCst)
}

#[cfg(unix)]
struct PageLock {
    start: usize,
    last: usize,
    page_size: usize,
}

#[cfg(unix)]
fn locked_pages() -> &'static parking_lot::Mutex<HashMap<usize, usize>> {
    static REFERENCES: OnceLock<parking_lot::Mutex<HashMap<usize, usize>>> = OnceLock::new();
    REFERENCES.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
}

#[cfg(unix)]
fn lock_pages(address: *const u8, length: usize) -> Option<PageLock> {
    if length == 0 {
        return None;
    }
    // SAFETY: sysconf has no pointer arguments.
    let page_size = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })
        .ok()
        .filter(|size| *size > 0)?;
    let address = address as usize;
    let start = address / page_size * page_size;
    let last = address.checked_add(length - 1)? / page_size * page_size;
    let mut references = locked_pages().lock();
    // mlock/munlock do not stack: serialize them with the ownership counts.
    // SAFETY: every page intersects this buffer's live allocation. The
    // aligned range also works on Unix hosts requiring page alignment.
    if unsafe { libc::mlock(start as *const libc::c_void, last - start + page_size) } != 0 {
        // A failed mlock earns no references, but it can leave pages
        // locked: Linux checks RLIMIT_MEMLOCK before it changes anything,
        // but past that check it locks the range mapping by mapping and
        // keeps what it locked when a later mapping fails (a split refused
        // at vm.max_map_count), and a failure to fault the pages in leaves
        // the whole range locked. Unlock the pages no buffer owns, or they
        // stay charged to the limit with nobody to release them; pages
        // another buffer owns were locked before and stay so. A failed
        // munlock is ignored, as at release.
        unowned_runs(&references, start..=last, page_size, |start, length| {
            // SAFETY: as above; no buffer owns these pages, under the
            // process-wide registry lock.
            unsafe { libc::munlock(start as *const libc::c_void, length) };
        });
        return None;
    }
    for page in (start..=last).step_by(page_size) {
        *references.entry(page).or_default() += 1;
    }
    Some(PageLock {
        start,
        last,
        page_size,
    })
}

/// Call `unlock` with each maximal run of `pages` that no buffer owns in
/// `references`, as (start, length in bytes).
#[cfg(unix)]
fn unowned_runs(
    references: &HashMap<usize, usize>,
    pages: std::ops::RangeInclusive<usize>,
    page_size: usize,
    mut unlock: impl FnMut(usize, usize),
) {
    let last_page = *pages.end();
    let mut run_start = None;
    for page in pages.step_by(page_size) {
        if !references.contains_key(&page) {
            run_start.get_or_insert(page);
        } else if let Some(start) = run_start.take() {
            unlock(start, page - start);
        }
    }
    if let Some(start) = run_start {
        unlock(start, last_page - start + page_size);
    }
}

#[cfg(unix)]
fn release_pages(
    references: &mut HashMap<usize, usize>,
    pages: std::ops::RangeInclusive<usize>,
    page_size: usize,
    unlock: impl FnMut(usize, usize),
) {
    for page in pages.clone().step_by(page_size) {
        let owners = references.get_mut(&page).expect("page lock is registered");
        *owners -= 1;
        if *owners == 0 {
            references.remove(&page);
        }
    }
    unowned_runs(references, pages, page_size, unlock);
}

#[cfg(unix)]
impl Drop for PageLock {
    fn drop(&mut self) {
        release_pages(
            &mut locked_pages().lock(),
            self.start..=self.last,
            self.page_size,
            |start, length| {
                // SAFETY: the allocation remains live and all pages in this range
                // have lost their last owner under the process-wide registry lock.
                unsafe { libc::munlock(start as *const libc::c_void, length) };
            },
        );
    }
}

#[cfg(not(unix))]
struct PageLock;

#[cfg(not(unix))]
fn lock_pages(_address: *const u8, _length: usize) -> Option<PageLock> {
    None
}

/// A byte buffer holding plaintext or key material.
///
/// Deliberately does **not** implement `Clone`; copying secret material must be
/// an explicit, visible act via [`SecretBuffer::duplicate`].
pub struct SecretBuffer {
    data: Vec<u8>,
    page_lock: Option<PageLock>,
}

/// A fixed-capacity secret buffer cannot accept more bytes without moving
/// plaintext through an unguarded allocator growth path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretBufferCapacityError;

impl std::fmt::Display for SecretBufferCapacityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("secret buffer capacity exceeded")
    }
}

impl std::error::Error for SecretBufferCapacityError {}

/// Lock `length` bytes at `address` when page locking is enabled, counting
/// a failure. An empty range has nothing to protect and is not a failure.
fn guard(address: *const u8, length: usize) -> Option<PageLock> {
    if !page_locking_enabled() {
        return None;
    }
    if length != 0 {
        LOCK_ATTEMPTS.fetch_add(1, Ordering::SeqCst);
    }
    let lock = lock_pages(address, length);
    if is_lock_failure(&lock, length) {
        let failures = LOCK_FAILURES.fetch_add(1, Ordering::SeqCst) + 1;
        if lock_failure_is_logged(failures) {
            tracing::warn!(
                failures,
                bytes = length,
                "a secret buffer could not be page-locked and is used unlocked, so plaintext or \
                 key bytes may reach swap; raise RLIMIT_MEMLOCK (LimitMEMLOCK=) or lower the \
                 cache size and plaintext limits (logged at the first failure and each time \
                 the count doubles)"
            );
        }
    }
    lock
}

/// Whether the `count`th page-lock failure is logged: the first, then each
/// time the count doubles, so a growing count keeps reaching the log
/// without a line per buffer.
fn lock_failure_is_logged(count: u64) -> bool {
    count.is_power_of_two()
}

/// An empty range has nothing to protect: not locking it is no failure.
fn is_lock_failure(lock: &Option<PageLock>, length: usize) -> bool {
    lock.is_none() && length != 0
}

impl SecretBuffer {
    fn wrap(data: Vec<u8>) -> Self {
        // Drop erases the complete allocation, including spare capacity,
        // so the page lock must cover that same range.
        let page_lock = guard(data.as_ptr(), data.capacity());
        Self { data, page_lock }
    }

    /// A zero-filled buffer of `len` bytes.
    pub fn zeroed(len: usize) -> Self {
        Self::wrap(vec![0u8; len])
    }

    /// Allocate fixed-capacity guarded storage without initializing its
    /// logical contents. The allocation is page-locked, when enabled, before
    /// callers can write secret bytes into it.
    pub fn with_capacity(capacity: usize) -> Result<Self, std::collections::TryReserveError> {
        let mut data = Vec::new();
        data.try_reserve_exact(capacity)?;
        Ok(Self::wrap(data))
    }

    /// Take ownership of an existing byte vector.
    ///
    /// The bytes were produced outside guarded memory (unlocked, and not
    /// zeroized if a copy was reallocated on the way). Prefer allocating
    /// the buffer first ([`zeroed`](Self::zeroed), [`with_capacity`](Self::with_capacity),
    /// [`from_slice`](Self::from_slice)) and producing the secret in place;
    /// every call here is counted by [`unguarded_wraps`].
    pub fn from_vec(data: Vec<u8>) -> Self {
        UNGUARDED_WRAPS.fetch_add(1, Ordering::SeqCst);
        Self::wrap(data)
    }

    /// Shorten the logical contents to `len` bytes without reallocating.
    /// The bytes beyond `len` stay inside the guarded allocation until the
    /// buffer is dropped (Drop zeroizes the whole capacity). A `len` beyond
    /// the current length is a no-op.
    pub fn truncate(&mut self, len: usize) {
        if len < self.data.len() {
            self.data[len..].zeroize();
            self.data.truncate(len);
        }
    }

    /// Copy from a slice.
    pub fn from_slice(data: &[u8]) -> Self {
        let mut copy = Self::with_capacity(data.len()).expect("secret buffer allocation failed");
        copy.try_extend_from_slice(data)
            .expect("secret buffer capacity was preallocated");
        copy
    }

    pub fn expose(&self) -> &[u8] {
        &self.data
    }

    pub fn expose_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn capacity(&self) -> usize {
        self.data.capacity()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Append without reallocating. On failure the buffer is unchanged.
    pub fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SecretBufferCapacityError> {
        let length = self
            .data
            .len()
            .checked_add(bytes.len())
            .ok_or(SecretBufferCapacityError)?;
        if length > self.data.capacity() {
            return Err(SecretBufferCapacityError);
        }
        self.data.extend_from_slice(bytes);
        Ok(())
    }

    /// Whether this buffer's pages are pinned in RAM.
    pub fn is_page_locked(&self) -> bool {
        self.page_lock.is_some()
    }

    /// Explicit, intentional copy of secret material.
    pub fn duplicate(&self) -> Self {
        Self::from_slice(&self.data)
    }

    /// Consume, returning the inner vector. The caller takes over the
    /// zeroization obligation. This releases the buffer's page-lock
    /// ownership; a peer on the same page may still keep that page pinned.
    pub fn into_vec(mut self) -> Vec<u8> {
        self.page_lock.take();
        std::mem::take(&mut self.data)
    }
}

impl Drop for SecretBuffer {
    fn drop(&mut self) {
        // Keep the page locks through zeroization. The guard remembers the
        // original range even though Vec::zeroize clears its length
        // (C-02 / BUG-006).
        self.data.zeroize();
        self.page_lock.take();
    }
}

impl std::fmt::Debug for SecretBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretBuffer({} bytes, redacted)", self.data.len())
    }
}

/// Constant-time-ish equality (length leak only). For tests and self-checks.
impl PartialEq for SecretBuffer {
    fn eq(&self, other: &Self) -> bool {
        if self.data.len() != other.data.len() {
            return false;
        }
        let mut acc = 0u8;
        for (a, b) in self.data.iter().zip(other.data.iter()) {
            acc |= a ^ b;
        }
        acc == 0
    }
}
impl Eq for SecretBuffer {}

/// Equally sized, page-locked working buffers kept for reuse.
///
/// A [`SecretBuffer`] created while page locking is on pays an `mlock` when
/// it is created and usually a `munlock` when it is dropped, both under one
/// process-wide lock. A buffer that only holds secret bytes for one pass
/// over a unit (a cipher's working area) need not: [`take`](Self::take)
/// hands out a kept buffer when there is one, and the lease puts it back,
/// erased, when it is dropped. Only buffers whose lock succeeded are kept,
/// at most `max_idle` of them, so a pool holds at most `max_idle` buffers
/// locked while idle and unlocks them when it is dropped. A buffer whose
/// lock failed is dropped as usual, so the next one tries again.
pub struct ScratchPool {
    len: usize,
    max_idle: usize,
    idle: parking_lot::Mutex<Vec<SecretBuffer>>,
}

impl ScratchPool {
    /// A pool of `len`-byte buffers that keeps up to one buffer per
    /// available CPU (at most 64): the number that can be in use at once
    /// when every worker thread runs this pool's cipher.
    pub fn new(len: usize) -> Self {
        let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        Self::with_max_idle(len, cpus.min(64))
    }

    /// A pool of `len`-byte buffers that keeps at most `max_idle` of them.
    pub fn with_max_idle(len: usize, max_idle: usize) -> Self {
        Self {
            len,
            max_idle,
            idle: parking_lot::Mutex::new(Vec::new()),
        }
    }

    /// The length of every buffer this pool hands out.
    pub fn buffer_len(&self) -> usize {
        self.len
    }

    /// A zero-filled buffer of [`buffer_len`](Self::buffer_len) bytes: a
    /// kept one when there is one, a new one otherwise.
    pub fn take(&self) -> Scratch<'_> {
        let kept = self.idle.lock().pop();
        Scratch {
            pool: self,
            buffer: Some(kept.unwrap_or_else(|| SecretBuffer::zeroed(self.len))),
        }
    }

    /// Buffers kept for reuse right now.
    pub fn idle(&self) -> usize {
        self.idle.lock().len()
    }
}

impl std::fmt::Debug for ScratchPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScratchPool")
            .field("len", &self.len)
            .field("max_idle", &self.max_idle)
            .field("idle", &self.idle())
            .finish()
    }
}

/// A buffer leased from a [`ScratchPool`]. Its length is fixed; dropping it
/// erases every byte and returns it to the pool when the pool keeps it.
pub struct Scratch<'a> {
    pool: &'a ScratchPool,
    buffer: Option<SecretBuffer>,
}

impl Scratch<'_> {
    pub fn expose(&self) -> &[u8] {
        self.buffer().expose()
    }

    pub fn expose_mut(&mut self) -> &mut [u8] {
        self.buffer
            .as_mut()
            .expect("a lease holds its buffer until it is dropped")
            .expose_mut()
    }

    /// Whether this buffer's pages are pinned in RAM.
    pub fn is_page_locked(&self) -> bool {
        self.buffer().is_page_locked()
    }

    fn buffer(&self) -> &SecretBuffer {
        self.buffer
            .as_ref()
            .expect("a lease holds its buffer until it is dropped")
    }
}

impl Drop for Scratch<'_> {
    fn drop(&mut self) {
        let Some(mut buffer) = self.buffer.take() else {
            return;
        };
        // The length never changes, so the logical contents are the whole
        // allocation `SecretBuffer::zeroed` made.
        buffer.data.as_mut_slice().zeroize();
        if buffer.is_page_locked() {
            let mut idle = self.pool.idle.lock();
            if idle.len() < self.pool.max_idle {
                idle.push(buffer);
                return;
            }
        }
        // Released (and unlocked) outside the pool's lock.
        drop(buffer);
    }
}

impl std::fmt::Debug for Scratch<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Scratch({} bytes, redacted)", self.pool.len)
    }
}

/// A heap value that *is* key material, such as a cipher object holding an
/// expanded AES key schedule.
///
/// The allocation is page-locked, when [`set_page_locking`] is on, before
/// the value is moved into it, and stays locked until the value has been
/// dropped and the allocation erased. The box erases all of the value's
/// bytes itself after the value's own `Drop` has run, so the erasure does not
/// depend on that `Drop` (for key schedules, on the `aes` crate's optional
/// `zeroize` feature); it also erases the staging copy the move leaves
/// behind. Heap blocks the value owns elsewhere are its own `Drop`'s
/// business, and temporaries the value's constructor made before it was
/// handed over are outside its reach. No `Clone`; `Debug` is redacted.
pub struct SecretBox<T> {
    value: std::ptr::NonNull<T>,
    page_lock: Option<PageLock>,
}

// SAFETY: SecretBox uniquely owns its value, exactly like Box<T>.
unsafe impl<T: Send> Send for SecretBox<T> {}
// SAFETY: shared access only hands out &T.
unsafe impl<T: Sync> Sync for SecretBox<T> {}

impl<T> SecretBox<T> {
    pub fn new(value: T) -> Self {
        let mut slot = Box::<T>::new_uninit();
        let page_lock = guard(slot.as_ptr().cast(), std::mem::size_of::<T>());
        let mut staged = std::mem::MaybeUninit::new(value);
        // SAFETY: both pointers are valid, aligned and distinct; the staged
        // value is moved (not dropped) out of the MaybeUninit.
        unsafe { std::ptr::copy_nonoverlapping(staged.as_ptr(), slot.as_mut_ptr(), 1) };
        // Erase the staging copy as a whole MaybeUninit<T>, with a volatile
        // write of zeros. Not through a `&mut [u8]` over its bytes: padding
        // or a union's inactive variant (the `aes` crate's autodetecting
        // cipher is one) leaves some of them uninitialized, and a reference
        // to uninitialized `u8`s is not valid even if it is only written.
        staged.zeroize();
        // SAFETY: the slot was initialized by the copy above.
        let value = Box::into_raw(unsafe { slot.assume_init() });
        Self {
            // SAFETY: Box::into_raw never returns null.
            value: unsafe { std::ptr::NonNull::new_unchecked(value) },
            page_lock,
        }
    }

    /// Whether the value's pages are pinned in RAM.
    pub fn is_page_locked(&self) -> bool {
        self.page_lock.is_some()
    }
}

impl<T> std::ops::Deref for SecretBox<T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: the pointer is valid and initialized until drop.
        unsafe { self.value.as_ref() }
    }
}

impl<T> Drop for SecretBox<T> {
    fn drop(&mut self) {
        // Drop the value and erase its bytes while its pages are still
        // locked, then release the lock, then free the allocation. The
        // erasure covers every byte, padding included, whatever the value's
        // own Drop left behind.
        // SAFETY: the value is initialized and dropped exactly once here;
        // its bytes stay allocated until the Box below frees them, and are
        // written as MaybeUninit<u8>, which any byte pattern satisfies. The
        // allocation came from Box::<T>::new_uninit.
        unsafe {
            std::ptr::drop_in_place(self.value.as_ptr());
            std::slice::from_raw_parts_mut(
                self.value.as_ptr().cast::<std::mem::MaybeUninit<u8>>(),
                std::mem::size_of::<T>(),
            )
            .zeroize();
            self.page_lock.take();
            drop(Box::from_raw(
                self.value.as_ptr().cast::<std::mem::MaybeUninit<T>>(),
            ));
        }
    }
}

impl<T> std::fmt::Debug for SecretBox<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretBox({} bytes, redacted)", std::mem::size_of::<T>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard, OnceLock};

    /// Page locking is a process-global toggle.
    fn serial() -> MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    #[cfg(unix)]
    #[test]
    fn releases_contiguous_ranges_while_preserving_shared_pages() {
        let mut references: HashMap<_, _> = (1..=6).map(|n| (n * 4096, 1)).collect();
        references.insert(4 * 4096, 2);
        let mut ranges = Vec::new();
        release_pages(&mut references, 4096..=6 * 4096, 4096, |start, len| {
            ranges.push((start, len))
        });
        assert_eq!(ranges, [(4096, 3 * 4096), (5 * 4096, 2 * 4096)]);
        assert_eq!(references, HashMap::from([(4 * 4096, 1)]));
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_lock_unlocks_only_the_pages_nobody_owns() {
        let references = HashMap::from([(2 * 4096, 1), (5 * 4096, 3)]);
        let mut ranges = Vec::new();
        unowned_runs(&references, 4096..=6 * 4096, 4096, |start, len| {
            ranges.push((start, len))
        });
        assert_eq!(
            ranges,
            [(4096, 4096), (3 * 4096, 2 * 4096), (6 * 4096, 4096)]
        );
    }

    /// `VmFlags` of the mapping holding `address` includes `lo`
    /// (VM_LOCKED).
    #[cfg(target_os = "linux")]
    fn kernel_page_locked(address: usize) -> bool {
        let maps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut contains_address = false;
        for line in maps.lines() {
            if let Some((start, end)) = line
                .split_whitespace()
                .next()
                .and_then(|s| s.split_once('-'))
                .and_then(|(start, end)| {
                    Some((
                        usize::from_str_radix(start, 16).ok()?,
                        usize::from_str_radix(end, 16).ok()?,
                    ))
                })
            {
                contains_address = (start..end).contains(&address);
            } else if contains_address && line.starts_with("VmFlags:") {
                return line.split_whitespace().any(|flag| flag == "lo");
            }
        }
        false
    }

    /// Linux checks `RLIMIT_MEMLOCK` before an `mlock` changes anything,
    /// but past that check it flags the range mapping by mapping and keeps
    /// what it flagged when a later part fails. A range that ends in an
    /// unmapped page fails with ENOMEM and left the mapped pages before it
    /// locked, charged to the limit with no owner to release them.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_lock_leaves_no_page_locked() {
        // SAFETY: sysconf has no pointer arguments.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        // SAFETY: a fresh anonymous private mapping; its last page is
        // unmapped again, and only the two mapped pages are touched.
        let base = unsafe {
            let base = libc::mmap(
                std::ptr::null_mut(),
                3 * page_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(base, libc::MAP_FAILED);
            assert_eq!(
                libc::munmap(base.cast::<u8>().add(2 * page_size).cast(), page_size),
                0
            );
            base.cast::<u8>()
        };
        let address = base as usize;
        let mapped = lock_pages(base, 2 * page_size);
        assert!(mapped.is_some(), "this Linux regression requires mlock");
        assert!(kernel_page_locked(address));
        drop(mapped);
        assert!(!kernel_page_locked(address));

        assert!(
            lock_pages(base, 3 * page_size).is_none(),
            "a range with an unmapped page cannot be locked"
        );
        assert!(
            !kernel_page_locked(address),
            "a failed lock left a page locked with no owner"
        );
        assert!(!locked_pages().lock().contains_key(&address));
        // SAFETY: the two pages mapped above, unused from here on.
        assert_eq!(unsafe { libc::munmap(base.cast(), 2 * page_size) }, 0);
    }

    #[test]
    fn debug_never_prints_contents() {
        let s = SecretBuffer::from_slice(b"super-secret-key-material");
        let rendered = format!("{s:?}");
        assert!(!rendered.contains("super"));
        assert!(rendered.contains("redacted"));
    }

    #[test]
    fn duplicate_is_explicit_and_equal() {
        let s = SecretBuffer::from_slice(b"abc");
        let d = s.duplicate();
        assert_eq!(s, d);
    }

    #[test]
    fn page_locking_is_opt_in_and_accounted() {
        let _serial = serial();
        assert!(!SecretBuffer::zeroed(64).is_page_locked());
        set_page_locking(true);
        let before = page_lock_failures();
        let buffer = SecretBuffer::zeroed(64);
        // Either the pages are pinned or the failure was counted (e.g. an
        // exhausted RLIMIT_MEMLOCK, or a non-Unix host).
        assert!(buffer.is_page_locked() || page_lock_failures() > before);
        let plain = buffer.into_vec();
        assert_eq!(plain.len(), 64);
        set_page_locking(false);
        assert!(!SecretBuffer::zeroed(64).is_page_locked());
    }

    /// A failed page lock leaves plaintext or key bytes unpinned; it was
    /// only counted, with no log line. The first failure is logged, and
    /// then each time the count doubles, so a growing count keeps showing
    /// in the log without a line per buffer.
    #[test]
    fn lock_failures_are_logged_at_the_first_and_at_each_doubling() {
        let logged: Vec<u64> = (1..=100)
            .filter(|&count| lock_failure_is_logged(count))
            .collect();
        assert_eq!(logged, [1, 2, 4, 8, 16, 32, 64]);
        assert!(!lock_failure_is_logged(0));
    }

    #[test]
    fn spare_capacity_is_part_of_the_protected_allocation() {
        let _serial = serial();
        let mut data = Vec::with_capacity(8192);
        data.push(0x5a);
        set_page_locking(true);
        let buffer = SecretBuffer::from_vec(data);
        assert_eq!(buffer.capacity(), 8192);
        assert!(buffer.is_page_locked() || page_lock_failures() > 0);
        set_page_locking(false);
    }

    #[test]
    fn truncate_keeps_the_allocation_and_erases_the_tail() {
        let mut buffer = SecretBuffer::from_slice(b"plaintext-and-tag");
        let address = buffer.expose().as_ptr();
        let capacity = buffer.capacity();
        buffer.truncate(9);
        assert_eq!(buffer.expose(), b"plaintext");
        assert_eq!(buffer.expose().as_ptr(), address);
        assert_eq!(buffer.capacity(), capacity);
        // The tail is erased eagerly, not only at drop.
        // SAFETY: the bytes are inside the buffer's own capacity, which is
        // still allocated and was initialized by from_slice.
        let tail = unsafe { std::slice::from_raw_parts(address.add(9), capacity - 9) };
        assert!(tail.iter().all(|b| *b == 0), "{tail:?}");
        buffer.truncate(100);
        assert_eq!(buffer.len(), 9);
    }

    #[test]
    fn guarded_constructors_are_not_counted_as_unguarded_wraps() {
        let _serial = serial();
        let before = unguarded_wraps();
        let _a = SecretBuffer::zeroed(32);
        let _b = SecretBuffer::with_capacity(32).unwrap();
        let _c = SecretBuffer::from_slice(b"copied into guarded memory first");
        let _d = _c.duplicate();
        assert_eq!(unguarded_wraps(), before);
        let _e = SecretBuffer::from_vec(vec![1, 2, 3]);
        assert_eq!(unguarded_wraps(), before + 1);
    }

    struct DropCounter<'a>(&'a AtomicU64, [u8; 48]);

    impl Drop for DropCounter<'_> {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn secret_box_drops_its_value_exactly_once() {
        let drops = AtomicU64::new(0);
        let boxed = SecretBox::new(DropCounter(&drops, [7; 48]));
        assert_eq!(boxed.1, [7; 48]);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(boxed);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn secret_box_is_page_locked_when_enabled_and_redacted() {
        let _serial = serial();
        assert!(!SecretBox::new([1u8; 64]).is_page_locked());
        set_page_locking(true);
        let before = page_lock_failures();
        let boxed = SecretBox::new([0x5au8; 512]);
        assert!(boxed.is_page_locked() || page_lock_failures() > before);
        // A zero-sized value has no bytes to protect: neither locked nor
        // counted as a failure. The rule is checked directly: the failure
        // counter is process-global, and other tests allocate buffers
        // concurrently while this one has locking enabled. Where locking is
        // unavailable (Windows) each of those counts, which made a
        // before/after comparison of the counter flaky (TEST-007).
        assert!(!SecretBox::new(()).is_page_locked());
        assert!(!is_lock_failure(&None, 0));
        assert!(is_lock_failure(&None, 1));
        set_page_locking(false);
        assert_eq!(boxed[511], 0x5a);
        let rendered = format!("{boxed:?}");
        assert!(rendered.contains("redacted"), "{rendered}");
        assert!(!rendered.contains("90"), "{rendered}");
    }

    #[test]
    fn a_scratch_pool_reuses_a_locked_buffer_erased_and_without_a_new_lock() {
        let _serial = serial();
        set_page_locking(true);
        let pool = ScratchPool::with_max_idle(100, 2);
        let failures = page_lock_failures();
        let mut first = pool.take();
        assert_eq!(first.expose(), &[0u8; 100]);
        first.expose_mut().fill(0xa5);
        let address = first.expose().as_ptr();
        let locked = first.is_page_locked();
        drop(first);
        if !locked {
            // mlock is unavailable here (Windows, an exhausted limit): an
            // unlocked buffer is never kept, so the next take locks anew.
            assert!(page_lock_failures() > failures);
            assert_eq!(pool.idle(), 0);
            set_page_locking(false);
            return;
        }
        assert_eq!(pool.idle(), 1);
        // SAFETY: the kept buffer is still allocated, owned by the pool.
        let kept = unsafe { std::slice::from_raw_parts(address, 100) };
        assert!(kept.iter().all(|b| *b == 0), "a kept buffer is erased");
        // The same allocation comes back, still locked: nothing was locked
        // anew. (The attempt counter is process-global and other tests here
        // create buffers concurrently; the providers' own suite counts.)
        let second = pool.take();
        assert_eq!(second.expose().as_ptr(), address);
        assert_eq!(second.expose(), &[0u8; 100]);
        assert!(second.is_page_locked());
        assert_eq!(pool.idle(), 0);
        drop(second);
        set_page_locking(false);
    }

    #[test]
    fn a_scratch_pool_keeps_at_most_its_bound_and_never_an_unlocked_buffer() {
        let _serial = serial();
        let pool = ScratchPool::with_max_idle(64, 2);
        drop(pool.take());
        assert_eq!(pool.idle(), 0, "an unlocked buffer is never kept");
        set_page_locking(true);
        let leases: Vec<_> = (0..3).map(|_| pool.take()).collect();
        let locked = leases.iter().all(Scratch::is_page_locked);
        drop(leases);
        set_page_locking(false);
        assert_eq!(pool.idle(), if locked { 2 } else { 0 });
        assert!(format!("{pool:?}").contains("max_idle: 2"));
        assert!(format!("{:?}", pool.take()).contains("redacted"));
    }

    #[test]
    fn fixed_capacity_append_never_reallocates() {
        let mut buffer = SecretBuffer::with_capacity(4).unwrap();
        let address = buffer.expose().as_ptr();
        buffer.try_extend_from_slice(b"test").unwrap();
        assert_eq!(buffer.expose(), b"test");
        assert_eq!(buffer.expose().as_ptr(), address);
        assert!(buffer.try_extend_from_slice(b"!").is_err());
        assert_eq!(buffer.expose(), b"test");
    }
}
