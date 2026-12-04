//! A/B dual-copy metadata protocol (SPEC §43).
//!
//! Records carry a monotonically increasing generation and are CRC-protected.
//! `store` makes the valid side it will preserve durable before overwriting
//! the *stale* side, so a torn write can only destroy the copy being replaced;
//! `load` selects the valid copy with the highest generation. Readable bytes
//! are not proof of durability: a failed sync or a process restart can leave
//! a newer valid copy in the page cache. A torn copy stays invalid: a stale
//! side that does not decode is durably emptied before it is written again,
//! so sectors of two interrupted stores never add up to a valid record.
//!
//! Read classification: a side that is absent, empty, short, or fails its
//! CRC/decode is an *invalid copy* (the other side is authoritative). Any
//! other I/O failure — permissions, EIO, a device error — is reported as an
//! error: it says nothing about the copy's validity, and treating it as
//! "invalid" could silently select an older generation.

use std::sync::Arc;

use maki_backing::{Backing, BackingFile};

use crate::error::FormatError;

/// Open one metadata copy for reading: `None` when it does not exist. Any
/// other failure is a hard error, never an invalid copy (see the module
/// docs).
pub(crate) fn open_copy(
    backing: &dyn Backing,
    path: &str,
) -> Result<Option<Arc<dyn BackingFile>>, FormatError> {
    match backing.open(path, false) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(FormatError::Io(error)),
    }
}

/// Fill `buf` from the start of a metadata copy: `false` when the file
/// ended first (it shrank under us or is shorter than its size claims), a
/// torn copy rather than an I/O fault. Any other failure is a hard error.
pub(crate) fn read_copy_prefix(
    file: &dyn BackingFile,
    buf: &mut [u8],
) -> Result<bool, FormatError> {
    match file.read_at(0, buf) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(FormatError::Io(error)),
    }
}

/// Why a fixed-size metadata copy cannot be decoded.
pub(crate) enum FixedCopyRejection {
    Missing,
    Length(u64),
    Shrunk,
}

/// The strict reader of a fixed-size, single-version-per-length record
/// copy (the superblock, the durable proof), for loaders that must not
/// treat a future format as an invalid copy and overwrite it from an older
/// valid side, as the lenient [`AbStore::load`] would.
///
/// A rejected copy is missing, torn, or of another length. A
/// copy of another length whose 12-byte header carries `magic` and a
/// version `supported` refuses is a future envelope whose checksum location
/// is unknown, and fails with [`FormatError::Unsupported`] naming `what`;
/// its payload is never read, so an untrusted length never sizes an
/// allocation. The caller decodes the bytes, and must also refuse a decode
/// that fails with `Unsupported` rather than fall back to the other copy.
pub(crate) fn read_fixed_copy<const N: usize>(
    backing: &dyn Backing,
    path: &str,
    magic: &[u8; 8],
    supported: impl Fn(u32) -> bool,
    what: &str,
) -> Result<Result<[u8; N], FixedCopyRejection>, FormatError> {
    let Some(file) = open_copy(backing, path)? else {
        return Ok(Err(FixedCopyRejection::Missing));
    };
    let length = file.len()?;
    if length != N as u64 {
        if length >= 12 {
            let mut header = [0; 12];
            if !read_copy_prefix(file.as_ref(), &mut header)? {
                return Ok(Err(FixedCopyRejection::Shrunk));
            }
            let version = u32::from_le_bytes(header[8..12].try_into().unwrap());
            if &header[..8] == magic && !supported(version) {
                return Err(FormatError::Unsupported(format!(
                    "{what} version {version}"
                )));
            }
        }
        return Ok(Err(FixedCopyRejection::Length(length)));
    }
    let mut bytes = [0; N];
    if !read_copy_prefix(file.as_ref(), &mut bytes)? {
        return Ok(Err(FixedCopyRejection::Shrunk));
    }
    Ok(Ok(bytes))
}

/// Last-resort cap on a metadata record file; larger is an invalid copy. Each
/// record type tightens this with `MAX_ENCODED_LEN` so a corrupt or tampered
/// *small* record file (a superblock, a canary) cannot force a large read
/// before it is even decoded (MAKI-026).
const MAX_RECORD_SIZE: u64 = 1 << 30;

/// A record kept as two copies by [`AbStore`].
///
/// Every encoding must start `magic[8] version[4] generation[8]` and end with
/// a CRC-32 of everything before it: the store ranks both copies by that raw
/// generation before it knows whether they decode (a foreign or newer-version
/// copy must not outrank the new one), and recovery's generation-headroom
/// check reads it the same way (`AbStore::raw_generations`). `store` refuses
/// an encoding whose header does not carry the generation it stores.
pub trait AbRecord: Sized {
    /// The largest a valid encoding of this record can be. A copy longer than
    /// this is rejected as invalid *before* it is read into memory, bounding
    /// the allocation a corrupt length can trigger. Variable-length records
    /// keep the generous default; fixed or tightly-bounded ones override it.
    const MAX_ENCODED_LEN: u64 = MAX_RECORD_SIZE;

    fn generation(&self) -> u64;
    fn set_generation(&mut self, generation: u64);
    fn encode(&self) -> Vec<u8>;
    /// Encode a record for persistence, reporting invalid caller-supplied fields.
    fn try_encode(&self) -> Result<Vec<u8>, FormatError> {
        Ok(self.encode())
    }
    fn decode(data: &[u8]) -> Result<Self, FormatError>;
    /// Compare replica contents when a reader requires matching generations to agree.
    fn equivalent_frames(left: &[u8], right: &[u8]) -> bool {
        left == right
    }

    /// Validate the complete record when only its generation is needed.
    fn decode_generation(data: &[u8]) -> Result<u64, FormatError> {
        Self::decode(data).map(|record| record.generation())
    }
}

pub struct AbStore {
    a: String,
    b: String,
    /// A tighter bound than the record type's `MAX_ENCODED_LEN` when the
    /// valid size follows from context (a shard's geometry), applied to every
    /// read and write through this store (R5-025).
    max_len: Option<u64>,
    require_matching_ties: bool,
}

impl AbStore {
    pub fn new(a: impl Into<String>, b: impl Into<String>) -> Self {
        Self {
            a: a.into(),
            b: b.into(),
            max_len: None,
            require_matching_ties: false,
        }
    }

    /// Reject an encoded record longer than `max_len` on reads and writes.
    pub fn with_max_len(mut self, max_len: u64) -> Self {
        self.max_len = Some(max_len);
        self
    }

    /// When loading, refuse two valid frames with the same generation and differing contents.
    /// A v3 discard map determines whether stored data is visible, so a tie
    /// cannot be resolved by choosing a side arbitrarily.
    pub fn require_matching_ties(mut self) -> Self {
        self.require_matching_ties = true;
        self
    }

    fn bound<T: AbRecord>(&self) -> u64 {
        self.max_len
            .map_or(T::MAX_ENCODED_LEN, |max| max.min(T::MAX_ENCODED_LEN))
    }

    fn require_distinct_target(&self) -> Result<(), FormatError> {
        if self.a == self.b {
            return Err(FormatError::Invalid(
                "A/B metadata writes require two distinct paths".into(),
            ));
        }
        Ok(())
    }

    /// A repeated path lets a reader inspect one specific copy.
    fn read_pair<V>(
        &self,
        read: impl Fn(&str) -> Result<Option<V>, FormatError>,
    ) -> Result<(Option<V>, Option<V>), FormatError> {
        let a = read(&self.a)?;
        let b = if self.a == self.b {
            None
        } else {
            read(&self.b)?
        };
        Ok((a, b))
    }

    /// Missing, torn or over-long copies are invalid. Other I/O errors are inconclusive.
    fn read_bytes<T: AbRecord>(
        &self,
        backing: &dyn Backing,
        path: &str,
    ) -> Result<Option<Vec<u8>>, FormatError> {
        let Some(file) = open_copy(backing, path)? else {
            return Ok(None);
        };
        read_copy(file.as_ref(), self.bound::<T>())
    }

    fn read_side<T: AbRecord, V>(
        &self,
        backing: &dyn Backing,
        path: &str,
        decode: impl FnOnce(&[u8]) -> Result<V, FormatError>,
    ) -> Result<Option<V>, FormatError> {
        Ok(self
            .read_bytes::<T>(backing, path)?
            .and_then(|bytes| decode(&bytes).ok()))
    }

    /// Best valid copy, if any. Reports hard I/O errors and, when requested,
    /// conflicting copies of the same generation.
    pub fn load<T: AbRecord>(&self, backing: &dyn Backing) -> Result<Option<T>, FormatError> {
        Ok(self.load_with_copy_count::<T>(backing)?.0)
    }

    /// Select the best record and count its valid copies in the same read.
    pub fn load_with_copy_count<T: AbRecord>(
        &self,
        backing: &dyn Backing,
    ) -> Result<(Option<T>, usize), FormatError> {
        self.load_counting_usable(backing, |_| true)
    }

    /// Select the newest valid record. Count only replicas usable in the
    /// caller's context when deciding whether redundancy needs repair.
    pub fn load_counting_usable<T: AbRecord>(
        &self,
        backing: &dyn Backing,
        usable: impl Fn(&T) -> bool,
    ) -> Result<(Option<T>, usize), FormatError> {
        self.load_with_copy_count_by::<T, _>(
            backing,
            |bytes| {
                let record = T::decode(bytes)?;
                Ok((record.generation(), record))
            },
            usable,
        )
    }

    /// Validate each frame, retaining only the fields the caller needs.
    /// The decoder supplies the generation used for the usual A/B selection.
    /// Count only copies usable for this volume, without changing which side wins.
    pub(crate) fn load_with_copy_count_by<T: AbRecord, V>(
        &self,
        backing: &dyn Backing,
        decode: impl Fn(&[u8]) -> Result<(u64, V), FormatError>,
        usable: impl Fn(&V) -> bool,
    ) -> Result<(Option<V>, usize), FormatError> {
        let (a, b, equivalent) = if self.require_matching_ties {
            let (a, b) = self.read_pair(|path| self.read_bytes::<T>(backing, path))?;
            // Compare while both buffers are available, then consume them one by
            // one. A decoded bitmap never has to keep its own raw frame alive.
            let equivalent = a.as_deref().zip(b.as_deref()).is_none_or(|(left, right)| {
                // Every A/B header carries its generation at bytes 12..20.
                // Differing generations never need a content comparison.
                left.get(12..20) == right.get(12..20) && T::equivalent_frames(left, right)
            });
            let decode_owned = |bytes: Vec<u8>| decode(&bytes).ok();
            (
                a.and_then(decode_owned),
                b.and_then(decode_owned),
                equivalent,
            )
        } else {
            let (a, b) = self.read_pair(|path| self.read_side::<T, _>(backing, path, &decode))?;
            (a, b, true)
        };
        let copies = a
            .iter()
            .chain(&b)
            .filter(|(_, value)| usable(value))
            .count();
        let selected = match (a, b) {
            (Some((ga, a)), Some((gb, b))) => {
                if ga == gb && !equivalent {
                    return Err(FormatError::Invalid(format!(
                        "{} and {} disagree at generation {ga}",
                        self.a, self.b
                    )));
                }
                Some(if ga >= gb { a } else { b })
            }
            (Some((_, record)), None) | (None, Some((_, record))) => Some(record),
            (None, None) => None,
        };
        Ok((selected, copies))
    }

    /// The side a store overwrites. On a generation tie, which no store
    /// produces, it is B: `load` selects A then, and the copy the volume
    /// runs on must be the one preserved, never the one replaced.
    fn target_for(&self, ga: Option<u64>, gb: Option<u64>) -> &str {
        match (ga, gb) {
            (None, _) => &self.a,
            (_, None) => &self.b,
            (Some(ga), Some(gb)) => {
                if ga < gb {
                    &self.a
                } else {
                    &self.b
                }
            }
        }
    }

    /// Generation of each side when it holds a valid record of type `T`
    /// (`None` = absent or invalid); hard I/O errors are reported.
    pub fn side_generations<T: AbRecord>(
        &self,
        backing: &dyn Backing,
    ) -> Result<(Option<u64>, Option<u64>), FormatError> {
        self.read_pair(|path| {
            Ok(self
                .read_side::<T, _>(backing, path, T::decode)?
                .map(|r| r.generation()))
        })
    }

    /// Raw generation of each side as `store` ranks it before choosing the
    /// next one: any CRC-valid record within this store's length bound
    /// counts, whatever its type or version (`None` = absent, empty,
    /// over-long or CRC-invalid). Read-only; hard I/O errors are reported.
    pub fn raw_generations<T: AbRecord>(
        &self,
        backing: &dyn Backing,
    ) -> Result<(Option<u64>, Option<u64>), FormatError> {
        let generation = |path: &str| -> Result<_, FormatError> {
            Ok(self
                .read_bytes::<T>(backing, path)?
                .as_deref()
                .and_then(raw_generation))
        };
        self.read_pair(generation)
    }

    /// The side the *next* store will overwrite: a side that does not hold
    /// a valid record *of type `T`* first (whatever its raw generation says),
    /// otherwise the older one, and B when both have the same generation.
    /// Choosing by raw generation alone would let a CRC-valid but
    /// undecodable side (wrong type, newer version, damaged payload) count
    /// as "newest" and the only loadable copy be overwritten.
    /// This only selects a path; `store` establishes the preserved side's
    /// durability before overwriting the selected target.
    pub fn next_target_path<T: AbRecord>(
        &self,
        backing: &dyn Backing,
    ) -> Result<&str, FormatError> {
        self.require_distinct_target()?;
        let (ga, gb) = self.side_generations::<T>(backing)?;
        Ok(self.target_for(ga, gb))
    }

    /// Encode the record at a generation past both sides (raw generations, so
    /// a foreign or newer-version record never outranks the new one), write
    /// it to the side `next_target_path` names, and fdatasync it; the record
    /// takes that generation only then, and an error at any step leaves it
    /// unchanged (a retry still ranks above the sides). Before touching
    /// that target, rewrite and sync the other typed-valid copy and sync its
    /// parent directory: either may still be volatile after a failed store
    /// or caller dirsync. Rewriting is required because writeback errors can
    /// clear dirty page-cache bits without making those bytes durable.
    /// A target that exists but does not decode is emptied, and the emptying
    /// synced, before the record is written (one more fdatasync, paid only
    /// then): what an earlier cut store left in it must not combine with
    /// what a cut of this one leaves.
    /// Directory durability of the freshly created target remains the
    /// caller's responsibility — see `init::create_volume`.
    pub fn store<T: AbRecord>(
        &self,
        backing: &dyn Backing,
        record: &mut T,
    ) -> Result<(), FormatError> {
        self.store_to(backing, record).map(|_| ())
    }

    /// [`Self::store`], returning the path of the side it wrote.
    pub(crate) fn store_to<T: AbRecord>(
        &self,
        backing: &dyn Backing,
        record: &mut T,
    ) -> Result<&str, FormatError> {
        self.require_distinct_target()?;
        let a = self.read_bytes::<T>(backing, &self.a)?;
        let b = self.read_bytes::<T>(backing, &self.b)?;
        self.store_with_images(backing, record, a.as_deref(), b.as_deref())
    }

    /// Use the exact copies already read under the caller's exclusive volume
    /// lock. Returns the path of the side it wrote.
    pub(crate) fn store_with_images<T: AbRecord>(
        &self,
        backing: &dyn Backing,
        record: &mut T,
        a: Option<&[u8]>,
        b: Option<&[u8]>,
    ) -> Result<&str, FormatError> {
        self.require_distinct_target()?;
        let max_existing = [a, b]
            .into_iter()
            .flatten()
            .filter_map(raw_generation)
            .max()
            .unwrap_or(0);
        let typed_generation = |bytes: &[u8]| T::decode_generation(bytes).ok();
        let ta = a.and_then(typed_generation);
        let tb = b.and_then(typed_generation);
        let target = self.target_for(ta, tb);
        let preserved = if target == self.a {
            tb.and(b).map(|bytes| (self.b.as_str(), bytes))
        } else {
            ta.and(a).map(|bytes| (self.a.as_str(), bytes))
        };

        // Checked increment: a corrupt existing generation near u64::MAX (or a
        // genuinely exhausted sequence) must fail closed, not wrap to 0 — a
        // wrapped generation would silently lose to every existing copy and
        // could never be selected (MAKI-027).
        let next = max_existing
            .max(record.generation())
            .checked_add(1)
            .ok_or_else(|| {
                FormatError::Invalid(
                    "A/B record generation space exhausted (near u64::MAX); refusing to store"
                        .to_string(),
                )
            })?;
        // The record takes `next` only once the target holds it durably:
        // a store that fails at any step leaves the caller's record as it
        // was. The encoded bytes carry `next` already.
        let original_generation = record.generation();
        record.set_generation(next);
        let encoded = record.try_encode();
        record.set_generation(original_generation);
        let bytes = encoded?;
        if bytes.is_empty() || bytes.len() as u64 > self.bound::<T>() {
            return Err(FormatError::Invalid(format!(
                "A/B record length {} is outside the store's 1..={} byte bound",
                bytes.len(),
                self.bound::<T>()
            )));
        }
        // Both sides are ranked by their raw generation before anyone knows
        // whether they decode, here and in recovery's headroom check
        // (`raw_generations`). A record type that encodes its generation
        // anywhere else would round-trip and still be ranked by the wrong
        // field, so its copy is refused before anything is written.
        if raw_generation(&bytes) != Some(next) {
            return Err(FormatError::Invalid(
                "A/B record does not encode its generation in the A/B header \
                 (magic[8] version[4] generation[8], trailing CRC-32)"
                    .to_string(),
            ));
        }

        if let Some((preserved, bytes)) = preserved {
            // A failed sync can leave this newer generation readable but
            // volatile. Retrying (even after restarting the process) must
            // not overwrite the last durable copy until this one is safe.
            // Redirty the exact validated image: after writeback EIO a
            // plain fsync retry may succeed without persisting clean cache
            // pages. Reassert its exact validated length too: a failed sync
            // of an earlier shrink can leave a longer durable file even when
            // the page cache already reports the shorter length (BUG-066).
            // Preserve the validated bytes without re-encoding them.
            // Its dirent may also be new if the caller's dirsync failed.
            let file = backing.open(preserved, false)?;
            file.set_len(bytes.len() as u64)?;
            file.write_at(0, bytes)?;
            file.sync_data()?;
            backing.sync_dir(maki_backing::path::parent(preserved))?;
        }

        // A target that exists but does not decode may hold part of an
        // earlier store that a power loss cut: every sector of its record
        // except some. That store used this same generation (one above the
        // other side's), so its magic, version and generation, and whatever
        // payload did not change since, are byte-identical to this record's.
        // Written in place and cut as well, this store could put exactly the
        // missing sectors on the disk and leave a complete, CRC-valid copy
        // of the *earlier* attempt, which `load` would select although every
        // recovery in between had fallen back from it. Empty such a side and
        // make that durable before anything is written into it: from then on
        // a cut can leave it empty, partly this record, or this record. The
        // length is reasserted even when the file already reads as empty, as
        // a truncation whose sync failed is not known to be on the disk. A
        // side that decodes is never emptied (it is preserved or replaced by
        // a newer generation), and a side that does not exist is created.
        let target_decodes = if target == self.a { ta } else { tb }.is_some();
        let file = if target_decodes {
            backing.open(target, true)?
        } else {
            match backing.open(target, false) {
                Ok(file) => {
                    file.set_len(0)?;
                    file.sync_data()?;
                    file
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => backing.open(target, true)?,
                Err(e) => return Err(FormatError::Io(e)),
            }
        };
        file.set_len(bytes.len() as u64)?;
        file.write_at(0, &bytes)?;
        // A failed sync here leaves the new record visible in the page cache
        // but unpersisted (F01). It is not emptied: the preserve step above
        // already made the copy this write is *not* replacing durable, so a
        // retry can safely target the same (stale) side again — and if this
        // side's bytes did reach the cache, a later store preserves them in
        // turn rather than discarding a potentially newer generation
        // (N-09 is subsumed by the BUG-001 preserve-first rule).
        file.sync_data()?;
        record.set_generation(next);
        Ok(target)
    }
}

/// One copy's bytes from an open file, classified as [`AbStore::load`]
/// classifies them: an empty, over-long (beyond `bound`) or torn copy is
/// `None`; any other read failure is an I/O error.
pub(crate) fn read_copy(
    file: &dyn BackingFile,
    bound: u64,
) -> Result<Option<Vec<u8>>, FormatError> {
    let len = file.len()?;
    // Reject an over-long copy by its size before allocating for it: a
    // valid encoding never exceeds the record type's bound (MAKI-026).
    if len == 0 || len > bound {
        return Ok(None);
    }
    let mut buf = vec![0u8; len as usize];
    if !read_copy_prefix(file, &mut buf)? {
        return Ok(None);
    }
    Ok(Some(buf))
}

/// The generation of any A/B record image, without knowing its type: every
/// A/B record encodes `magic[8] version[4] generation[8] ...` with a trailing
/// CRC. `None` when the CRC or the header does not check out.
fn raw_generation(data: &[u8]) -> Option<u64> {
    let payload = crate::codec::strip_verify_crc(data, "ab record").ok()?;
    let mut r = crate::codec::Reader::new(payload);
    r.take(8).ok()?;
    r.u32().ok()?;
    r.u64().ok()
}
