//! `maki-core` — the crash-consistent ciphertext block core.
//!
//! - [`journal`]: the ordered ciphertext journal writer (SPEC §23–§25).
//! - [`overlay`]: journal records not yet checkpointed, latest and latest
//!   durable version per unit.
//! - [`store`]: shard data files, allocation maps and the shard catalog
//!   (SPEC §22).
//! - [`volume`]: journal + overlay + slot store, and the checkpoint that
//!   moves records into slots (SPEC §23–§27).
//! - [`recovery`]: what runs before a volume is exposed (SPEC §27).
//! - [`engine`]: byte-addressed encrypted block semantics over a volume:
//!   crypto, read-modify-write, per-unit locks, the read cache and admission
//!   control (SPEC §28–§30).
//! - [`check`]: the deep offline check (`maki check --deep`).
//! - [`logging`]: the process-wide `tracing` sink.
//! - [`error`]: the core error taxonomy ([`CoreError`]).
//!
//! Failpoints: with the `failpoints` feature, every persistence boundary
//! calls into `maki_test_support::failpoints` under a stable name (see
//! `docs/architecture.md` for the persistence model).

// Diagnostics go through `tracing`: the `print!` family panics when the
// write fails (a closed pipe, a full disk). Tests may print.
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

pub mod check;
pub mod engine;
pub mod error;
mod fingerprint;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
pub mod journal;
pub mod logging;
pub mod overlay;
mod progress;
pub mod recovery;
pub mod store;
pub mod volume;

pub use error::CoreError;

/// Evaluate a named failpoint (no-op without the `failpoints` feature).
#[inline]
pub(crate) fn fp(name: &str) -> std::io::Result<()> {
    #[cfg(feature = "failpoints")]
    {
        maki_test_support::failpoints::hit(name)
    }
    #[cfg(not(feature = "failpoints"))]
    {
        let _ = name;
        Ok(())
    }
}
