//! The journal's writeback fingerprint: an ephemeral hash that binds a
//! rewrite to the exact bytes accepted earlier in the same process (F01 /
//! BUG-021). The writer feeds it one encoded record at a time, recovery's
//! scan a segment header, record headers and payload pieces, and the
//! verified rewrite 64 KiB pieces of the file; all three must agree for the
//! same bytes. `Hasher::write` promises no such thing (adjacent writes need
//! not be merged, and `DefaultHasher`'s algorithm is unspecified), so this
//! type hands the hasher the stream in fixed blocks: the calls it makes
//! depend on the bytes alone, never on how they were split.
//!
//! Never written to disk. CRC32 cannot serve here: self-checksummed record
//! headers all share one CRC residue, so it would not bind their contents.

use std::collections::hash_map::DefaultHasher;
use std::hash::Hasher;

/// The size of every piece handed to the hasher but the last.
const BLOCK: usize = 256;

#[derive(Clone)]
pub(crate) struct Fingerprint<H = DefaultHasher> {
    hasher: H,
    pending: [u8; BLOCK],
    pending_len: usize,
}

impl Fingerprint {
    pub(crate) fn new() -> Self {
        Self::with_hasher(DefaultHasher::new())
    }
}

impl<H: Hasher + Clone> Fingerprint<H> {
    fn with_hasher(hasher: H) -> Self {
        Self {
            hasher,
            pending: [0; BLOCK],
            pending_len: 0,
        }
    }

    /// Append `bytes` to the fingerprinted stream.
    pub(crate) fn update(&mut self, mut bytes: &[u8]) {
        if self.pending_len > 0 {
            let take = (BLOCK - self.pending_len).min(bytes.len());
            self.pending[self.pending_len..self.pending_len + take].copy_from_slice(&bytes[..take]);
            self.pending_len += take;
            bytes = &bytes[take..];
            if self.pending_len < BLOCK {
                return;
            }
            self.hasher.write(&self.pending);
            self.pending_len = 0;
        }
        let mut blocks = bytes.chunks_exact(BLOCK);
        for block in &mut blocks {
            self.hasher.write(block);
        }
        let rest = blocks.remainder();
        self.pending[..rest.len()].copy_from_slice(rest);
        self.pending_len = rest.len();
    }

    /// The fingerprint of the stream so far; the stream can continue.
    pub(crate) fn finish(&self) -> u64 {
        let mut hasher = self.hasher.clone();
        hasher.write(&self.pending[..self.pending_len]);
        hasher.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use rand::{Rng, SeedableRng};

    fn stream(len: usize) -> Vec<u8> {
        let mut rng = rand::rngs::StdRng::seed_from_u64(0xf1);
        (0..len).map(|_| rng.random()).collect()
    }

    fn in_pieces(bytes: &[u8], sizes: impl Iterator<Item = usize>) -> u64 {
        let mut fingerprint = Fingerprint::new();
        let mut rest = bytes;
        for size in sizes {
            if rest.is_empty() {
                break;
            }
            let (piece, tail) = rest.split_at(size.min(rest.len()));
            fingerprint.update(piece);
            fingerprint.update(&[]);
            rest = tail;
        }
        assert!(rest.is_empty());
        fingerprint.finish()
    }

    /// The writer's record-sized pieces, the scan's header and 64 KiB
    /// payload pieces and the rewrite's 64 KiB pieces of one stream give
    /// one fingerprint, as do single bytes and arbitrary splits.
    #[test]
    fn the_fingerprint_does_not_depend_on_how_the_bytes_are_split() {
        for len in [0, 1, BLOCK - 1, BLOCK, BLOCK + 1, 3 * 65_536 + 4_133] {
            let bytes = stream(len);
            let whole = in_pieces(&bytes, std::iter::once(usize::MAX));
            // A 64-byte segment header, then 32-byte record headers each
            // followed by a payload of 4,136 bytes.
            let records = std::iter::once(64).chain([32, 4_136].into_iter().cycle());
            let scan = std::iter::once(64).chain([32, 65_536, 65_536, 1_000].into_iter().cycle());
            let mut rng = rand::rngs::StdRng::seed_from_u64(len as u64);
            let random = std::iter::repeat_with(move || rng.random_range(0..700));
            assert_eq!(in_pieces(&bytes, records), whole, "len={len}");
            assert_eq!(in_pieces(&bytes, scan), whole, "len={len}");
            assert_eq!(
                in_pieces(&bytes, std::iter::repeat(65_536)),
                whole,
                "len={len}"
            );
            assert_eq!(in_pieces(&bytes, std::iter::repeat(1)), whole, "len={len}");
            assert_eq!(in_pieces(&bytes, random), whole, "len={len}");
        }
    }

    #[test]
    fn the_fingerprint_binds_every_byte_and_the_length() {
        let bytes = stream(2 * BLOCK + 17);
        let whole = in_pieces(&bytes, std::iter::once(usize::MAX));
        for at in [0, BLOCK - 1, BLOCK, bytes.len() - 1] {
            let mut changed = bytes.clone();
            changed[at] ^= 1;
            assert_ne!(in_pieces(&changed, std::iter::once(usize::MAX)), whole);
        }
        let shorter = &bytes[..bytes.len() - 1];
        assert_ne!(in_pieces(shorter, std::iter::once(usize::MAX)), whole);
        let mut longer = bytes.clone();
        longer.push(0);
        assert_ne!(in_pieces(&longer, std::iter::once(usize::MAX)), whole);
    }

    /// `finish` reads the stream so far without ending it, and a clone
    /// continues independently (the scan extends a candidate per record).
    #[test]
    fn finish_leaves_the_stream_open_and_clones_continue_apart() {
        let bytes = stream(1_000);
        let mut fingerprint = Fingerprint::new();
        fingerprint.update(&bytes[..300]);
        let mut candidate = fingerprint.clone();
        assert_eq!(
            fingerprint.finish(),
            in_pieces(&bytes[..300], std::iter::once(usize::MAX))
        );
        candidate.update(&bytes[300..]);
        assert_eq!(
            candidate.finish(),
            in_pieces(&bytes, std::iter::once(usize::MAX))
        );
        assert_eq!(
            fingerprint.finish(),
            in_pieces(&bytes[..300], std::iter::once(usize::MAX))
        );
    }

    /// A hasher that, unlike std's SipHash today, does not merge adjacent
    /// `write` calls: each call's length is part of the hash.
    #[derive(Clone, Default)]
    struct Unmerged(Vec<u8>);

    impl Hasher for Unmerged {
        fn write(&mut self, bytes: &[u8]) {
            self.0
                .extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            self.0.extend_from_slice(bytes);
        }
        fn finish(&self) -> u64 {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            hasher.write(&self.0);
            hasher.finish()
        }
    }

    /// The agreement holds for a hasher whose value depends on its `write`
    /// boundaries, which the `Hasher` trait allows: the fingerprint makes
    /// the same hasher calls however the bytes were split.
    #[test]
    fn the_fingerprint_does_not_rely_on_the_hasher_merging_writes() {
        let bytes: Vec<u8> = (0..5_000u32).map(|i| (i * 17 % 253) as u8).collect();
        let unmerged = |chunk: usize| {
            let mut fingerprint = Fingerprint::with_hasher(Unmerged::default());
            for piece in bytes.chunks(chunk) {
                fingerprint.update(piece);
            }
            fingerprint.finish()
        };
        let whole = unmerged(bytes.len());
        for chunk in [1, 7, 32, 48, BLOCK - 1, BLOCK, BLOCK + 1, 1_000] {
            assert_eq!(unmerged(chunk), whole, "chunks of {chunk}");
        }
    }
}
