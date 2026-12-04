//! Volume superblock (fixed 4096-byte image, A/B replicated).
//!
//! The metadata envelope ([`MetadataEnvelope`]) selects the recovery policy:
//! v2 and v3 require the durable proof, v3 adds per-shard discard maps. The
//! cryptographic context's `format_version` is separate and is not changed by
//! the envelope.
//! Writable recovery must use [`load_volume_superblock`] and retain that policy
//! version, then make the copies durable with [`persist_volume_superblock`]
//! before it repairs anything. [`Superblock::encode`] deliberately remains the
//! frozen v1 format, and for that reason only [`VolumeSuperblock`], which
//! keeps the envelope it was loaded with, is an A/B record: a generic store
//! of a bare `Superblock` would rewrite a v2 or v3 volume's copies as v1.
//!
//! Layout: `MAKISB01 | metadata envelope u32 | generation u64 | uuid[16] |`
//! `device_block u32 | crypto_unit u32 | slot_align u32 | max_ct u32 |`
//! `slot_hdr u32 | slot_size u64 | max_virtual u64 | shard_logical u64 |`
//! `crypto format_version u32 | created u64 | flags u64 |`
//! `provider_type str | compat_id str | key_identity str | pad | crc32`.

use uuid::Uuid;

use crate::codec::{strip_verify_crc, Reader, Writer};
use crate::error::FormatError;
use crate::geometry::Geometry;

pub const SUPERBLOCK_SIZE: usize = 4096;
pub const SUPERBLOCK_MAGIC: &[u8; 8] = b"MAKISB01";
/// The stored number of [`MetadataEnvelope::LegacyV1`].
pub const SUPERBLOCK_VERSION: u32 = 1;
/// The stored number of [`MetadataEnvelope::V2`].
pub const SUPERBLOCK_VERSION_V2: u32 = 2;
/// The stored number of [`MetadataEnvelope::V3`].
pub const SUPERBLOCK_VERSION_V3: u32 = 3;

/// The superblock's metadata envelope: the stored number after the magic,
/// which selects the volume's recovery policy. Every envelope this binary
/// supports is a variant, so a decoded superblock cannot carry another, and
/// every policy question is a method here rather than a comparison of the
/// stored number at each caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MetadataEnvelope {
    /// The frozen v1 envelope, from before the durable proof: readable,
    /// and refused by writable recovery until an offline migration.
    LegacyV1,
    /// The durable proof is required.
    V2,
    /// The durable proof is required, and every shard has a discard map.
    V3,
}

impl MetadataEnvelope {
    /// The envelope a stored number names, if this binary supports it.
    pub const fn from_version(version: u32) -> Option<Self> {
        match version {
            SUPERBLOCK_VERSION => Some(Self::LegacyV1),
            SUPERBLOCK_VERSION_V2 => Some(Self::V2),
            SUPERBLOCK_VERSION_V3 => Some(Self::V3),
            _ => None,
        }
    }

    /// The number the superblock stores for this envelope.
    pub const fn version(self) -> u32 {
        match self {
            Self::LegacyV1 => SUPERBLOCK_VERSION,
            Self::V2 => SUPERBLOCK_VERSION_V2,
            Self::V3 => SUPERBLOCK_VERSION_V3,
        }
    }

    /// Whether recovery requires the durable proof (SPEC §12). A legacy v1
    /// volume has none and writable recovery refuses it.
    pub const fn requires_durable_proof(self) -> bool {
        match self {
            Self::LegacyV1 => false,
            Self::V2 | Self::V3 => true,
        }
    }

    /// Whether every shard keeps an A/B discard map beside its allocation
    /// map.
    pub const fn has_discard_maps(self) -> bool {
        match self {
            Self::LegacyV1 | Self::V2 => false,
            Self::V3 => true,
        }
    }
}

/// The stored number, as `maki volume inspect` shows it.
impl std::fmt::Display for MetadataEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.version())
    }
}

/// The only crypto context format version this binary writes and reads.
pub const CRYPTO_FORMAT_VERSION: u32 = 1;
/// Superblock flags this binary understands: none. A later format sets a
/// flag to mark itself incompatible with readers that do not know it.
pub const SUPPORTED_FLAGS: u64 = 0;
/// On-disk length cap for the superblock's string fields; config validation
/// enforces it so `encode` can never be handed an over-long value.
pub const MAX_STR: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Superblock {
    pub generation: u64,
    pub volume_uuid: Uuid,
    pub provider_type: String,
    pub crypto_compatibility_id: String,
    pub key_identity: String,
    pub geometry: Geometry,
    pub format_version: u32,
    pub created_unix: u64,
}

impl Superblock {
    pub fn encode(&self) -> Vec<u8> {
        self.encode_envelope(MetadataEnvelope::LegacyV1)
            .expect("validated superblock strings")
    }

    pub(crate) fn encode_envelope(
        &self,
        envelope: MetadataEnvelope,
    ) -> Result<Vec<u8>, FormatError> {
        let g = &self.geometry;
        let mut w = Writer::new();
        w.bytes(SUPERBLOCK_MAGIC)
            .u32(envelope.version())
            .u64(self.generation)
            .uuid(&self.volume_uuid)
            .u32(g.device_block_size)
            .u32(g.crypto_unit_size)
            .u32(g.slot_alignment)
            .u32(g.max_ciphertext_size)
            .u32(g.slot_header_size)
            .u64(g.slot_size)
            .u64(g.max_virtual_size)
            .u64(g.shard_logical_size)
            .u32(self.format_version)
            .u64(self.created_unix)
            .u64(0); // flags
        w.string(&self.provider_type, MAX_STR)?;
        w.string(&self.crypto_compatibility_id, MAX_STR)?;
        w.string(&self.key_identity, MAX_STR)?;
        w.pad_to(SUPERBLOCK_SIZE - 4);
        let out = w.finish_with_crc();
        debug_assert_eq!(out.len(), SUPERBLOCK_SIZE);
        Ok(out)
    }

    /// The volume model of a copy, whatever supported envelope it uses.
    /// The envelope is dropped: [`VolumeSuperblock::decode`] keeps it.
    pub fn decode(data: &[u8]) -> Result<Self, FormatError> {
        VolumeSuperblock::decode(data).map(|envelope| envelope.superblock)
    }
}

/// The volume model together with the envelope that selects its recovery
/// policy. Loading this does not migrate or mutate a volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeSuperblock {
    pub superblock: Superblock,
    pub metadata_envelope: MetadataEnvelope,
}

impl VolumeSuperblock {
    /// Encode an explicitly selected envelope. Callers must not use this to
    /// convert an existing volume without an offline migration.
    pub fn encode(&self) -> Vec<u8> {
        self.superblock
            .encode_envelope(self.metadata_envelope)
            .expect("validated superblock strings")
    }

    /// Decode a copy together with the envelope it carries.
    pub fn decode(data: &[u8]) -> Result<Self, FormatError> {
        if data.len() < SUPERBLOCK_SIZE {
            return Err(FormatError::Truncated(format!(
                "superblock: {} < {SUPERBLOCK_SIZE}",
                data.len()
            )));
        }
        let data = &data[..SUPERBLOCK_SIZE];
        if &data[0..8] != SUPERBLOCK_MAGIC {
            return Err(FormatError::BadMagic("superblock".to_string()));
        }
        let payload = strip_verify_crc(data, "superblock")?;
        let mut r = Reader::new(payload);
        let _magic = r.take(8)?;
        let version = r.u32()?;
        let Some(metadata_envelope) = MetadataEnvelope::from_version(version) else {
            return Err(FormatError::Unsupported(format!(
                "superblock version {version}"
            )));
        };
        let generation = r.u64()?;
        let volume_uuid = r.uuid()?;
        let device_block_size = r.u32()?;
        let crypto_unit_size = r.u32()?;
        let slot_alignment = r.u32()?;
        let max_ciphertext_size = r.u32()?;
        let slot_header_size = r.u32()?;
        let slot_size = r.u64()?;
        let max_virtual_size = r.u64()?;
        let shard_logical_size = r.u64()?;
        let format_version = r.u32()?;
        let created_unix = r.u64()?;
        let flags = r.u64()?;
        // BUG-109: both fields exist so a later format can mark a volume
        // incompatible; ignoring them would open it with this version's rules.
        if format_version != CRYPTO_FORMAT_VERSION {
            return Err(FormatError::Unsupported(format!(
                "crypto format version {format_version} (this binary supports {CRYPTO_FORMAT_VERSION})"
            )));
        }
        if flags & !SUPPORTED_FLAGS != 0 {
            return Err(FormatError::Unsupported(format!(
                "superblock flags {flags:#x}"
            )));
        }
        let provider_type = r.string(MAX_STR)?;
        let crypto_compatibility_id = r.string(MAX_STR)?;
        let key_identity = r.string(MAX_STR)?;

        let geometry = Geometry::compute(
            device_block_size,
            crypto_unit_size,
            slot_alignment,
            max_ciphertext_size,
            max_virtual_size,
            shard_logical_size,
        )?;
        if geometry.slot_size != slot_size || geometry.slot_header_size != slot_header_size {
            return Err(FormatError::Invalid(format!(
                "stored slot geometry ({slot_header_size}, {slot_size}) does not match computed ({}, {})",
                geometry.slot_header_size, geometry.slot_size
            )));
        }
        Ok(Self {
            superblock: Superblock {
                generation,
                volume_uuid,
                provider_type,
                crypto_compatibility_id,
                key_identity,
                geometry,
                format_version,
                created_unix,
            },
            metadata_envelope,
        })
    }
}

impl crate::ab::AbRecord for VolumeSuperblock {
    const MAX_ENCODED_LEN: u64 = SUPERBLOCK_SIZE as u64;

    fn generation(&self) -> u64 {
        self.superblock.generation
    }

    fn set_generation(&mut self, generation: u64) {
        self.superblock.generation = generation;
    }

    fn encode(&self) -> Vec<u8> {
        VolumeSuperblock::encode(self)
    }

    fn try_encode(&self) -> Result<Vec<u8>, FormatError> {
        let bytes = self.superblock.encode_envelope(self.metadata_envelope)?;
        Self::decode(&bytes)?;
        Ok(bytes)
    }

    fn decode(data: &[u8]) -> Result<Self, FormatError> {
        VolumeSuperblock::decode(data)
    }
}

/// Why a superblock copy was not accepted.
#[derive(Debug)]
enum CopyRejection {
    Missing,
    /// The file's length, which is not [`SUPERBLOCK_SIZE`].
    Length(u64),
    /// The file became shorter while it was read.
    Shrunk,
    BadMagic,
    BadChecksum,
    /// The checksum holds and the decoder refuses what the copy stores (a
    /// geometry or string this release does not accept): not damage, and
    /// a backup holds the same bytes.
    Refused(FormatError),
}

impl std::fmt::Display for CopyRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => write!(f, "missing"),
            Self::Length(length) => write!(f, "{length} bytes, not {SUPERBLOCK_SIZE}"),
            Self::Shrunk => write!(f, "shorter than {SUPERBLOCK_SIZE} bytes when read"),
            Self::BadMagic => write!(f, "bad magic"),
            Self::BadChecksum => write!(f, "bad checksum"),
            Self::Refused(error) => {
                write!(
                    f,
                    "checksum is intact but this release refuses it ({error})"
                )
            }
        }
    }
}

/// A copy and its exact bytes, or why it was not accepted.
type VolumeCopy = Result<(VolumeSuperblock, Vec<u8>), CopyRejection>;

fn read_volume_copy(
    backing: &dyn maki_backing::Backing,
    path: &str,
) -> Result<VolumeCopy, FormatError> {
    use crate::ab::FixedCopyRejection;
    let bytes = match crate::ab::read_fixed_copy::<SUPERBLOCK_SIZE>(
        backing,
        path,
        SUPERBLOCK_MAGIC,
        |version| MetadataEnvelope::from_version(version).is_some(),
        "superblock",
    )? {
        Ok(bytes) => bytes,
        Err(reason) => {
            return Ok(Err(match reason {
                FixedCopyRejection::Missing => CopyRejection::Missing,
                FixedCopyRejection::Length(length) => CopyRejection::Length(length),
                FixedCopyRejection::Shrunk => CopyRejection::Shrunk,
            }))
        }
    };
    match VolumeSuperblock::decode(&bytes) {
        Ok(record) => Ok(Ok((record, bytes.to_vec()))),
        // The decoder checks magic and CRC before checking the envelope. An
        // unknown version with a valid CRC is not permission to select v1.
        Err(error @ FormatError::Unsupported(_)) => Err(error),
        // Classified by what the bytes are, not by the error's kind: the
        // decoder's own checks after the checksum can fail as any kind.
        Err(_) if &bytes[..8] != SUPERBLOCK_MAGIC => Ok(Err(CopyRejection::BadMagic)),
        Err(_) if strip_verify_crc(&bytes, "superblock").is_err() => {
            Ok(Err(CopyRejection::BadChecksum))
        }
        Err(error) => Ok(Err(CopyRejection::Refused(error))),
    }
}

/// Superblock copy A, then B, as `read_volume_copy` returns them.
type VolumeCopies = [VolumeCopy; 2];

const SUPERBLOCK_PATHS: [&str; 2] = [crate::layout::SUPERBLOCK_A, crate::layout::SUPERBLOCK_B];

fn read_volume_copies(backing: &dyn maki_backing::Backing) -> Result<VolumeCopies, FormatError> {
    Ok([
        read_volume_copy(backing, SUPERBLOCK_PATHS[0])?,
        read_volume_copy(backing, SUPERBLOCK_PATHS[1])?,
    ])
}

/// Neither superblock copy was accepted; why, for each.
pub(crate) struct NoValidCopy([CopyRejection; 2]);

impl NoValidCopy {
    /// Whether a copy is intact and refused by this release's decoder, so
    /// that the pair is not (only) damage.
    pub(crate) fn intact_copy_refused(&self) -> bool {
        self.0
            .iter()
            .any(|rejection| matches!(rejection, CopyRejection::Refused(_)))
    }

    fn into_error(self) -> FormatError {
        FormatError::Invalid(format!("no valid superblock ({self})"))
    }
}

impl std::fmt::Display for NoValidCopy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [a, b] = &self.0;
        write!(
            f,
            "{}: {a}; {}: {b}",
            SUPERBLOCK_PATHS[0], SUPERBLOCK_PATHS[1]
        )
    }
}

/// The index (0 = A, 1 = B) of the copy [`load_volume_superblock`] selects,
/// or why neither copy was accepted. The copies are moved out only then.
fn select_volume_copy(
    copies: &mut VolumeCopies,
) -> Result<Result<usize, NoValidCopy>, FormatError> {
    Ok(Ok(match copies {
        [Ok((a, a_bytes)), Ok((b, b_bytes))] => {
            if a.metadata_envelope != b.metadata_envelope {
                return Err(FormatError::Invalid(
                    "mixed superblock metadata versions; refusing an interrupted format change"
                        .into(),
                ));
            }
            if a.superblock.volume_uuid != b.superblock.volume_uuid {
                return Err(FormatError::Invalid(
                    "superblock copies belong to different volumes".into(),
                ));
            }
            if a.superblock.generation == b.superblock.generation && a_bytes != b_bytes {
                return Err(FormatError::Invalid(
                    "conflicting superblocks at the same generation".into(),
                ));
            }
            usize::from(a.superblock.generation < b.superblock.generation)
        }
        [Ok(_), Err(_)] => 0,
        [Err(_), Ok(_)] => 1,
        [Err(a), Err(b)] => {
            let take = |rejection: &mut CopyRejection| {
                std::mem::replace(rejection, CopyRejection::Missing)
            };
            return Ok(Err(NoValidCopy([take(a), take(b)])));
        }
    }))
}

/// Read both copies and select one: the selected envelope and the path of
/// an invalid partner, if any, or why neither copy was accepted. Errors
/// other than that one (unreadable copies, an unsupported envelope, copies
/// that contradict each other) are returned as they are.
pub(crate) fn select_volume_superblock(
    backing: &dyn maki_backing::Backing,
) -> Result<Result<(VolumeSuperblock, Option<&'static str>), NoValidCopy>, FormatError> {
    let mut copies = read_volume_copies(backing)?;
    let selected = match select_volume_copy(&mut copies)? {
        Ok(selected) => selected,
        Err(none) => return Ok(Err(none)),
    };
    let invalid = copies[1 - selected]
        .is_err()
        .then_some(SUPERBLOCK_PATHS[1 - selected]);
    let [a, b] = copies;
    let selected = if selected == 0 { a } else { b };
    let (record, _) = selected.map_err(|_| FormatError::Invalid("no valid superblock".into()))?;
    Ok(Ok((record, invalid)))
}

/// Load A/B superblocks without erasing their recovery-policy version.
///
/// Unlike the generic A/B record loader, this refuses supported-version
/// mixtures, same-generation byte conflicts, and CRC-valid unknown versions.
/// A different-sized image with a recognizable unsupported-version header is
/// also refused; its checksum layout cannot be assumed to match this version.
/// Hard I/O errors propagate; only absent, torn, or malformed copies may be
/// replaced by the other side. When neither copy is accepted the error
/// names why each was rejected. No disk changes are made here: readable bytes
/// are not proof of durability, and writable recovery must follow this with
/// [`persist_volume_superblock`].
pub fn load_volume_superblock(
    backing: &dyn maki_backing::Backing,
) -> Result<VolumeSuperblock, FormatError> {
    Ok(load_volume_superblock_with_fallback(backing)?.0)
}

/// Select the volume superblock and identify an invalid partner, if any.
/// When both copies decode, the selected generation is the maximum on disk.
pub fn load_volume_superblock_with_fallback(
    backing: &dyn maki_backing::Backing,
) -> Result<(VolumeSuperblock, Option<&'static str>), FormatError> {
    select_volume_superblock(backing)?.map_err(NoValidCopy::into_error)
}

/// Make the superblock [`load_volume_superblock`] selects durable in both
/// copies before writable recovery repairs anything or resumes the writer.
///
/// A failed or interrupted creation, or a process restart, can leave a
/// CRC-valid copy that exists only in the page cache, after writeback EIO
/// even with its dirty bits cleared, so a plain fsync would not persist it.
/// Accepting it as is lets FUA/FLUSH succeed on a volume the next power loss
/// removes. Each valid copy is therefore rewritten from its exact validated
/// bytes and synced with the root directory, the selected copy first: the
/// copy recovery uses is durable before the other one is touched, and a
/// rewrite of identical bytes cannot damage a copy that is already durable.
/// A missing or invalid copy (a creation that stopped after A) is completed
/// through the A/B store, which preserves the selected copy before writing
/// the other side one generation above every existing side, as creation does.
/// Valid copies are never re-encoded, so once both exist repeated recoveries
/// leave the files byte-identical.
///
/// `expected` is the envelope the caller validated; if the selection has
/// changed since, nothing is written. Returns the envelope a later
/// [`load_volume_superblock`] selects.
pub fn persist_volume_superblock(
    backing: &dyn maki_backing::Backing,
    expected: &VolumeSuperblock,
) -> Result<VolumeSuperblock, FormatError> {
    let mut copies = read_volume_copies(backing)?;
    let selected = select_volume_copy(&mut copies)?.map_err(NoValidCopy::into_error)?;
    if copies[selected].as_ref().ok().map(|(record, _)| record) != Some(expected) {
        return Err(FormatError::Invalid(
            "superblock changed after it was validated; refusing to persist it".into(),
        ));
    }
    for side in [selected, 1 - selected] {
        if let Ok((_, bytes)) = &copies[side] {
            let file = backing.open(SUPERBLOCK_PATHS[side], false)?;
            file.set_len(bytes.len() as u64)?;
            file.write_at(0, bytes)?;
            file.sync_data()?;
            backing.sync_dir(maki_backing::path::parent(SUPERBLOCK_PATHS[side]))?;
        }
    }
    if copies[1 - selected].is_ok() {
        return Ok(expected.clone());
    }
    let mut completed = expected.clone();
    crate::ab::AbStore::new(SUPERBLOCK_PATHS[0], SUPERBLOCK_PATHS[1])
        .store(backing, &mut completed)?;
    backing.sync_dir(maki_backing::path::parent(SUPERBLOCK_PATHS[1 - selected]))?;
    Ok(completed)
}
