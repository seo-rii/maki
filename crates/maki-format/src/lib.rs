//! `maki-format` — configuration schema and on-disk format (SPEC §43).
//!
//! Everything here is panic-free on malformed input, and every on-disk
//! record is CRC-protected. The codecs are deterministic; configuration
//! validation reads the host it runs on, and
//! [`config::VolumeConfig::validate_document`] is its deterministic form.
//! Multi-copy metadata uses the A/B generation protocol ([`ab`]). Golden
//! vectors freeze the v1 encodings.

// Diagnostics go through `tracing`: the `print!` family panics when the
// write fails (a closed pipe, a full disk). Tests may print.
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

pub mod ab;
pub mod allocation;
pub mod canary;
pub mod catalog;
pub mod checker;
pub mod checkpoint;
pub mod codec;
pub mod config;
pub mod durable_proof;
pub mod endpoint_limits;
pub mod error;
pub mod geometry;
pub mod init;
pub mod journal;
pub mod sealed;
pub mod slot;
pub mod superblock;

pub use error::FormatError;

/// On-disk layout names within a volume backing root (SPEC §21).
pub mod layout {
    pub const VOLUME_LOCK: &str = "volume.lock";
    pub const SUPERBLOCK_A: &str = "superblock.a";
    pub const SUPERBLOCK_B: &str = "superblock.b";
    /// The first superblock copy of a creation while it is written, before
    /// it is renamed to [`SUPERBLOCK_A`]. Nothing reads it.
    pub const SUPERBLOCK_NEXT: &str = "superblock.next";
    pub const SHARD_CATALOG_A: &str = "shard-catalog.a";
    pub const SHARD_CATALOG_B: &str = "shard-catalog.b";
    /// Provider/key-bound canary (see `canary`), established at first attach.
    pub const KEY_CANARY_A: &str = "canary.a";
    pub const KEY_CANARY_B: &str = "canary.b";
    pub const DATA_DIR: &str = "data";
    pub const JOURNAL_DIR: &str = "journal";
    pub const CHECKPOINT_DIR: &str = "checkpoint";
    /// The journal writer's fdatasync high-water mark (see `journal::DurableMark`).
    pub const JOURNAL_DURABLE_MARK: &str = "journal/durable-mark";
    /// The two copies of the required acknowledgement horizon (see
    /// `durable_proof`).
    pub const DURABLE_PROOF_A: &str = "journal/durable-proof.a";
    pub const DURABLE_PROOF_B: &str = "journal/durable-proof.b";
    /// The two copies of the checkpoint state (see `checkpoint`).
    pub const CHECKPOINT_STATE_A: &str = "checkpoint/state.a";
    pub const CHECKPOINT_STATE_B: &str = "checkpoint/state.b";

    /// Every volume metadata file at the root of the backing except
    /// [`VOLUME_LOCK`]. Volume creation refuses a root that holds any of
    /// them, so a new root-level file must be listed here.
    pub const ROOT_METADATA: [&str; 7] = [
        SUPERBLOCK_A,
        SUPERBLOCK_B,
        SUPERBLOCK_NEXT,
        SHARD_CATALOG_A,
        SHARD_CATALOG_B,
        KEY_CANARY_A,
        KEY_CANARY_B,
    ];

    /// Runtime files may coexist with a plain volume only outside its
    /// reserved names. Even a directory with a container or rollback
    /// marker's name would change how the backing is opened.
    pub(crate) fn reserves_plain_path(relative: &std::path::Path) -> bool {
        use maki_backing::container;

        let mut entries = relative.iter();
        let Some(entry) = entries.next().and_then(|s| s.to_str()) else {
            return false;
        };
        if ROOT_METADATA.contains(&entry)
            || matches!(
                entry,
                VOLUME_LOCK
                    | maki_backing::ROLLBACK_MARKER
                    | container::CONTAINER
                    | container::STAGED
                    | container::LOCK
            )
        {
            return true;
        }
        let Some(child) = entries.next().and_then(|s| s.to_str()) else {
            return matches!(entry, CHECKPOINT_DIR | JOURNAL_DIR | DATA_DIR);
        };
        if [
            CHECKPOINT_STATE_A,
            CHECKPOINT_STATE_B,
            DURABLE_PROOF_A,
            DURABLE_PROOF_B,
            JOURNAL_DURABLE_MARK,
        ]
        .iter()
        .any(|path| relative.starts_with(path))
        {
            return true;
        }
        match entry {
            JOURNAL_DIR => parse_journal_segment(child).is_some(),
            DATA_DIR => child
                .strip_prefix("shard-")
                .and_then(|name| name.split_once('.'))
                .is_some_and(|(hex, suffix)| {
                    matches!(
                        suffix,
                        "dat" | "alloc.a" | "alloc.b" | "discard.a" | "discard.b"
                    ) && parse_index(hex, 8).is_some()
                }),
            _ => false,
        }
    }

    // Layout numbers use lower-case hex, zero-padded only up to the minimum width.
    fn parse_index(hex: &str, width: usize) -> Option<u64> {
        if !(width..=16).contains(&hex.len()) || (hex.len() > width && hex.starts_with('0')) {
            return None;
        }
        hex.bytes().try_fold(0, |value, byte| {
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                _ => return None,
            };
            Some((value << 4) | u64::from(digit))
        })
    }

    pub fn shard_data(shard: u64) -> String {
        format!("{DATA_DIR}/shard-{shard:08x}.dat")
    }

    /// Parse a shard data file name (an entry of [`DATA_DIR`]) back to its
    /// index. Only the exact spelling [`shard_data`] produces is a shard.
    pub fn parse_shard_data(name: &str) -> Option<u64> {
        let hex = name.strip_prefix("shard-")?.strip_suffix(".dat")?;
        parse_index(hex, 8)
    }

    pub fn shard_alloc_a(shard: u64) -> String {
        format!("{DATA_DIR}/shard-{shard:08x}.alloc.a")
    }

    pub fn shard_alloc_b(shard: u64) -> String {
        format!("{DATA_DIR}/shard-{shard:08x}.alloc.b")
    }

    /// Parse an allocation-map copy name (an entry of [`DATA_DIR`]) back to
    /// its shard index. Only the exact spellings [`shard_alloc_a`] and
    /// [`shard_alloc_b`] produce are accepted.
    pub fn parse_shard_alloc(name: &str) -> Option<u64> {
        let rest = name.strip_prefix("shard-")?;
        let hex = rest
            .strip_suffix(".alloc.a")
            .or_else(|| rest.strip_suffix(".alloc.b"))?;
        parse_index(hex, 8)
    }

    pub fn shard_discard_a(shard: u64) -> String {
        format!("{DATA_DIR}/shard-{shard:08x}.discard.a")
    }

    pub fn shard_discard_b(shard: u64) -> String {
        format!("{DATA_DIR}/shard-{shard:08x}.discard.b")
    }

    /// Parse either canonical discard-map copy name in the data directory.
    pub fn parse_shard_discard(name: &str) -> Option<u64> {
        let rest = name.strip_prefix("shard-")?;
        let hex = rest
            .strip_suffix(".discard.a")
            .or_else(|| rest.strip_suffix(".discard.b"))?;
        parse_index(hex, 8)
    }

    pub fn journal_segment(index: u64) -> String {
        format!("{JOURNAL_DIR}/seg-{index:016x}")
    }

    /// Parse a journal segment file name back to its index. Only the exact
    /// spelling [`journal_segment`] produces is a segment: recovery scans a
    /// listed name but replays and reclaims through the canonical path, so a
    /// second spelling (upper-case hex, a sign) must never be accepted.
    pub fn parse_journal_segment(name: &str) -> Option<u64> {
        let hex = name.strip_prefix("seg-")?;
        parse_index(hex, 16)
    }
}
