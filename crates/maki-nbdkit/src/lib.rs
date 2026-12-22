//! `maki-nbdkit` — the nbdkit plugin (SPEC §48).
//!
//! Modules:
//! - [`adapter`]: cross-platform blocking facade over the async engine —
//!   the data-path surface the C shim calls (reads, writes, flush, trim,
//!   zero, size, limits); fully tested on any OS. The shim answers the
//!   fixed capability callbacks (`can_write`, `can_flush`, `can_zero`,
//!   `can_fast_zero`, `can_fua`, `is_rotational`) itself and asks the
//!   adapter only for `can_trim`.
//! - [`daemon`]: config-driven assembly (backing + provider + engine).
//! - [`config_file`]: the checked reader every volume-configuration loader
//!   uses (SPEC §8).
//! - [`control`]: the engine-backed control backend (status, metrics,
//!   checkpoint, drain, hot reloads) behind the control socket (SPEC §7).
//! - [`security`]: process hardening from the `[security]` section,
//!   applied before the volume is attached (SPEC §36–§37).
//! - `drain`: the shared admission gate of NBD callbacks and administrative
//!   verbs, and the acknowledged drain that closes it.
//! - `failure_log`: the per-key rate limit of the plugin's and the adapter's
//!   diagnostic lines.
//! - `panic_strategy`: refuses to compile unless panics unwind, which the
//!   panic boundaries rely on.
//! - `panic_report`: the message every panic boundary reports and the count
//!   of panics caught, which `status` and `metrics` report.
//! - `plugin` (Linux only): the `nbdkit_plugin` C ABI shim exporting
//!   `plugin_init`. Its `plugin::startup` (`src/startup.rs`) holds the
//!   one-shot startup latch and systemd readiness notification.

// Diagnostics go through `tracing` and the plugin's `diagnostic!`: the
// `print!` family panics when the write fails (a closed pipe, a full disk),
// and nbdkit's stderr can be either. Tests may print.
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]
// The C shim and the hardening code use `unsafe`: every block says why it
// is sound where it is written (a `SAFETY:` comment), and an `unsafe fn`
// marks each unsafe operation in its body too.
#![deny(clippy::undocumented_unsafe_blocks, unsafe_op_in_unsafe_fn)]

pub mod adapter;
pub mod config_file;
mod container;
pub mod control;
pub mod daemon;
mod drain;
mod failure_log;
// Refuses to compile unless panics unwind; the panic boundaries rely on it.
mod panic_strategy;
// What a panic boundary reports: the message, and the count of caught panics.
mod panic_report;
pub mod security;

#[cfg(target_os = "linux")]
pub mod plugin;

// Socket fixtures of the unit tests bind below a short temporary directory.
#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/support/short_dir.rs"]
mod short_dir;
