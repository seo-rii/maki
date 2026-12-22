//! `maki-crypto-local` — local crypto providers (SPEC §17).
//!
//! - `AesGcmSivProvider`: AES-256-GCM-SIV, authenticated, context-bound via
//!   AAD (volume UUID, crypto unit index, format version, compatibility ID).
//! - `AesXtsProvider`: AES-256-XTS, length-preserving, position-tweaked.
//!   **Provides no authenticated integrity** — corruption is only caught by
//!   the volume layer's slot CRCs, and a forged ciphertext of correct length
//!   decrypts to garbage without error. Use GCM-SIV unless XTS is required.

// Diagnostics go through `tracing`: the `print!` family panics when the
// write fails (a closed pipe, a full disk). Tests may print.
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

pub mod container;
pub mod gcm_siv;
pub mod keysource;
pub mod metadata;
pub mod xts;

pub use gcm_siv::AesGcmSivProvider;
pub use xts::AesXtsProvider;

/// Whether key material holds only zero bytes: the content of a key file of
/// the right length that nothing wrote a key into (`truncate`, `fallocate`,
/// or a template's `0` hex digits, which decode to zero bytes). Zero bytes
/// are not whitespace, so the blank-credential rule of [`keysource`] lets
/// them through; the providers refuse them where the key is interpreted.
/// The fold has no early exit, so the time taken says nothing about where
/// the first non-zero byte is.
pub(crate) fn is_all_zero(key: &[u8]) -> bool {
    key.iter().fold(0u8, |acc, byte| acc | byte) == 0
}
