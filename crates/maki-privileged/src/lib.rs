//! `maki-privileged` — the privileged one-shot helper (`maki-attach`,
//! SPEC §6). Strictly a storage connection and control-plane component:
//! it plans and executes NBD attach/detach, LVM activation, XFS mount and
//! growth — and by construction has no code path that touches plaintext,
//! ciphertext, keys, or crypto credentials (PRIV-010; see Cargo.toml note).
//!
//! - [`plan`]: pure, auditable step sequences;
//! - [`config`]: the root-owned attach configuration and argument hygiene;
//! - [`probe`]: pure parsers for mountinfo and sysfs device names;
//! - [`verify`]: the secure-mount verifier;
//! - [`provision`]: the record, plan and commands of a new volume's first
//!   provisioning (its Linux executor is `exec::provision`);
//! - `exec` (Linux): command execution, observation, allocation, rollback;
//! - `nbd_kernel` (Linux): the NBD handshake with the volume daemon and the
//!   generic netlink requests that connect and disconnect the kernel device;
//! - [`logging`]: the stderr `tracing` sink the executor reports through.

// Diagnostics go through `tracing`, and the executor writes the device it
// bound without `println!`: the `print!` family panics when the write fails
// (a closed pipe, a full disk). Tests may print.
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

// The helper ships in the same package as the daemon, which is built for
// 64-bit targets only (see maki-backing); refuse a 32-bit target here too.
#[cfg(not(target_pointer_width = "64"))]
compile_error!("Maki supports 64-bit targets only: volume files need a 64-bit off_t");

pub mod config;
pub mod logging;
pub mod plan;
pub mod probe;
pub mod provision;
pub mod verify;

#[cfg(target_os = "linux")]
pub mod exec;

#[cfg(target_os = "linux")]
pub mod nbd_kernel;

#[cfg(target_os = "linux")]
mod state;

#[cfg(target_os = "linux")]
mod detach;

#[cfg(target_os = "linux")]
mod sysfs;

#[cfg(all(test, target_os = "linux"))]
mod test_support;
