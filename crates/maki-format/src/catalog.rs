//! Shard catalog (SPEC §22): the durable set of shards a commit has
//! published. It is an accelerator, not the authority: the loaded copy can
//! be an older generation that does not list the newest shard, so at open a
//! shard it does not name is adopted from its data file or found by its
//! allocation map (a map that lists a slot without a data file refuses
//! attach). A shard it does not name that has neither a data file nor a map
//! that lists a slot is unwritten and reads as zeros.

use std::collections::BTreeSet;

use crate::ab::AbRecord;
use crate::codec::{strip_verify_crc, Reader, Writer};
use crate::error::FormatError;

pub const CATALOG_MAGIC: &[u8; 8] = b"MAKICAT1";
pub const CATALOG_VERSION: u32 = 1;
pub const MAX_SHARDS: u64 = 1 << 24;
pub(crate) const ENCODED_FIXED_BYTES: u64 = CATALOG_MAGIC.len() as u64 + 4 + 8 + 4 + 4;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShardCatalog {
    generation: u64,
    shards: BTreeSet<u64>,
}

impl ShardCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn contains(&self, shard: u64) -> bool {
        self.shards.contains(&shard)
    }

    pub fn insert(&mut self, shard: u64) -> bool {
        self.shards.insert(shard)
    }

    pub fn remove(&mut self, shard: u64) -> bool {
        self.shards.remove(&shard)
    }

    pub fn shard_indices(&self) -> impl DoubleEndedIterator<Item = u64> + '_ {
        self.shards.iter().copied()
    }

    pub fn len(&self) -> usize {
        self.shards.len()
    }

    pub fn is_empty(&self) -> bool {
        self.shards.is_empty()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(Self::max_encoded_len(self.shards.len() as u64) as usize);
        w.bytes(CATALOG_MAGIC)
            .u32(CATALOG_VERSION)
            .u64(self.generation)
            .u32(self.shards.len() as u32);
        for shard in &self.shards {
            w.u64(*shard);
        }
        w.finish_with_crc()
    }

    /// Largest encoded size of a catalog listing at most `shards` shards.
    pub fn max_encoded_len(shards: u64) -> u64 {
        ENCODED_FIXED_BYTES + shards.min(MAX_SHARDS) * 8
    }

    pub fn decode(data: &[u8]) -> Result<Self, FormatError> {
        let mut shards = BTreeSet::new();
        let generation = Self::decode_frame(data, |shard| {
            shards.insert(shard);
        })?;
        Ok(Self { generation, shards })
    }

    /// Check the entire frame, hand each entry to `entry` in order and
    /// return the generation. Entries are visited as they are checked, so a
    /// caller must discard what it collected when this fails.
    fn decode_frame(data: &[u8], mut entry: impl FnMut(u64)) -> Result<u64, FormatError> {
        let payload = strip_verify_crc(data, "shard catalog")?;
        let mut r = Reader::new(payload);
        let magic = r.take(8)?;
        if magic != CATALOG_MAGIC {
            return Err(FormatError::BadMagic("shard catalog".to_string()));
        }
        let version = r.u32()?;
        if version != CATALOG_VERSION {
            return Err(FormatError::Unsupported(format!(
                "shard catalog version {version}"
            )));
        }
        let generation = r.u64()?;
        let count = r.u32()?;
        if u64::from(count) > MAX_SHARDS {
            return Err(FormatError::Invalid(format!("shard count {count}")));
        }
        let mut prev: Option<u64> = None;
        for _ in 0..count {
            let s = r.u64()?;
            if let Some(p) = prev {
                if s <= p {
                    return Err(FormatError::Invalid(
                        "catalog entries not strictly ascending".to_string(),
                    ));
                }
            }
            prev = Some(s);
            entry(s);
        }
        if r.remaining() != 0 {
            return Err(FormatError::Invalid(
                "trailing bytes after catalog".to_string(),
            ));
        }
        Ok(generation)
    }
}

impl AbRecord for ShardCatalog {
    fn generation(&self) -> u64 {
        self.generation
    }

    fn set_generation(&mut self, generation: u64) {
        self.generation = generation;
    }

    fn encode(&self) -> Vec<u8> {
        ShardCatalog::encode(self)
    }

    fn decode(data: &[u8]) -> Result<Self, FormatError> {
        ShardCatalog::decode(data)
    }

    /// The A/B store probes both copies on every publication; validate the
    /// frame as `decode` does without building the set it would discard.
    fn decode_generation(data: &[u8]) -> Result<u64, FormatError> {
        Self::decode_frame(data, |_| {})
    }
}
