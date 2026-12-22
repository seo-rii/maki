//! `maki-container` — a whole volume in one fixed-size encrypted file.
//!
//! A volume's backing directory shows file names, sizes, sparse extents and
//! which file changed, however well the files themselves are encrypted. A
//! container takes that away: [`ContainerBacking`] is a [`Backing`] whose
//! namespace lives inside a single preallocated file of a coarse size class,
//! every page of which is authenticated ciphertext or random bytes that look
//! the same. The volume format inside is unchanged, and so is every
//! component above the [`Backing`] trait.
//!
//! What an observer still learns depends on the physical [`Layout`] and on
//! what they can observe; `docs/access-pattern-protection.md` states it for
//! each layout and each kind of observer.
//!
//! # Commits
//!
//! Writes wait in memory, bounded by the write buffer. A sync of any file or
//! directory commits everything written so far, in every file, as one atomic
//! snapshot, so after a crash the namespace is exactly as it was at some
//! moment no earlier than the last commit that succeeded. That is stronger
//! than what POSIX gives the volume format, which therefore needs no change.
//! Between [`Backing::begin_barrier`] and the end of the barrier, a sync of
//! the same thread commits nothing: whatever is written after it cannot
//! reach the disk before what it was for.
//! With a [`Pace`], a thread commits at every beat instead, whether there is
//! something to write or not, and a sync waits for it.
//!
//! [`Backing`]: maki_backing::Backing
//! [`Backing::begin_barrier`]: maki_backing::Backing::begin_barrier

// Diagnostics go through `tracing`: the `print!` family panics when the
// write fails (a closed pipe, a full disk). Tests may print.
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

mod container;
mod fs;
mod pace;
mod page;
mod plan;
mod root;
mod store;

pub use container::{
    is_container, stored_shape, ContainerBacking, CreateError, CONTAINER, LOCK, STAGED,
};
pub use pace::{Beat, Cover, Interval, Pace, MOST_BATCHES};
pub use page::{DATA, PAGE};
pub use plan::{chunks_for, size_class, Layout, Need, Shape, CHUNK_BYTES};
pub use root::MAGIC;
pub use store::AttachProgress;
