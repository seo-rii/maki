//! `AbStore` ranks the two sides of an A/B record before it knows whether
//! they decode: `store` numbers the new copy one above the larger *raw*
//! generation, and recovery's generation-headroom check reads
//! `raw_generations`. Both read the generation from the common A/B header,
//! `magic[8] version[4] generation[8] ... crc32[4]` (SPEC §43's A/B records),
//! which the `AbRecord` trait cannot express. A record type that encodes
//! its generation anywhere else still round-trips, so the store checks each
//! encoded copy against that header before it writes it.

use maki_backing::{Backing, MemBacking};
use maki_format::ab::{AbRecord, AbStore};
use maki_format::allocation::AllocationMap;
use maki_format::canary::{KeyCanary, CANARY_UNIT_INDEX};
use maki_format::catalog::ShardCatalog;
use maki_format::checkpoint::CheckpointState;
use maki_format::durable_proof::DurableProof;
use maki_format::geometry::Geometry;
use maki_format::superblock::{Superblock, VolumeSuperblock, SUPERBLOCK_VERSION_V3};
use maki_format::FormatError;
use uuid::Uuid;

/// Store `record` three times and check after each store that the raw
/// ranking reads exactly the generations the typed decoder reads.
fn raw_and_typed_generations_agree<T: AbRecord>(what: &str, mut record: T) {
    let backing = MemBacking::new();
    let ab = AbStore::new("r.a", "r.b");
    for _ in 0..3 {
        ab.store(&backing, &mut record).unwrap();
        let typed = ab.side_generations::<T>(&backing).unwrap();
        let raw = ab.raw_generations::<T>(&backing).unwrap();
        assert_eq!(raw, typed, "{what}: raw and typed generations differ");
        assert!(
            typed.0.is_some() || typed.1.is_some(),
            "{what}: nothing stored"
        );
    }
    let typed = ab.side_generations::<T>(&backing).unwrap();
    assert_eq!(typed.0.max(typed.1), Some(record.generation()), "{what}");
}

#[test]
fn every_ab_record_type_encodes_its_generation_where_the_store_ranks_it() {
    let mut map = AllocationMap::new(4096);
    map.set(17, true);
    raw_and_typed_generations_agree("allocation map", map);

    let mut catalog = ShardCatalog::new();
    catalog.insert(3);
    raw_and_typed_generations_agree("shard catalog", catalog);

    let mut state = CheckpointState::default();
    state.checkpoint_sequence = 9;
    raw_and_typed_generations_agree("checkpoint state", state);

    raw_and_typed_generations_agree(
        "durable proof",
        DurableProof {
            generation: 0,
            volume_uuid: Uuid::from_u128(7),
            durable_sequence: 5,
            segment_index: 2,
            durable_size: 4096,
        },
    );

    raw_and_typed_generations_agree(
        "key canary",
        KeyCanary {
            generation: 0,
            volume_uuid: Uuid::from_u128(7),
            unit_index: CANARY_UNIT_INDEX,
            ciphertext: vec![0xAB; 64],
        },
    );

    raw_and_typed_generations_agree(
        "superblock",
        VolumeSuperblock {
            superblock: Superblock {
                generation: 0,
                volume_uuid: Uuid::from_u128(7),
                provider_type: "local-aes-gcm-siv".into(),
                crypto_compatibility_id: "test".into(),
                key_identity: "key".into(),
                geometry: Geometry::compute(512, 4096, 4096, 4124, 1 << 30, 64 << 20).unwrap(),
                format_version: 1,
                created_unix: 1_700_000_000,
            },
            metadata_version: SUPERBLOCK_VERSION_V3,
        },
    );
}

/// A well-formed record (magic, version, CRC) that encodes its generation
/// *after* an extra field, so bytes 12..20 hold that field instead.
#[derive(Debug, Clone, PartialEq)]
struct Misplaced {
    generation: u64,
    other: u64,
}

const MISPLACED_MAGIC: &[u8; 8] = b"MAKITST1";

impl AbRecord for Misplaced {
    const MAX_ENCODED_LEN: u64 = 32;

    fn generation(&self) -> u64 {
        self.generation
    }
    fn set_generation(&mut self, generation: u64) {
        self.generation = generation;
    }
    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(32);
        bytes.extend_from_slice(MISPLACED_MAGIC);
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&self.other.to_le_bytes());
        bytes.extend_from_slice(&self.generation.to_le_bytes());
        let crc = crc32fast::hash(&bytes);
        bytes.extend_from_slice(&crc.to_le_bytes());
        bytes
    }
    fn decode(data: &[u8]) -> Result<Self, FormatError> {
        let (payload, crc) = data
            .split_last_chunk::<4>()
            .ok_or_else(|| FormatError::Invalid("short".into()))?;
        if payload.len() != 28 || crc32fast::hash(payload) != u32::from_le_bytes(*crc) {
            return Err(FormatError::Invalid("bad test record".into()));
        }
        let field = |at: usize| u64::from_le_bytes(payload[at..at + 8].try_into().unwrap());
        Ok(Self {
            other: field(12),
            generation: field(20),
        })
    }
}

#[test]
fn a_record_that_encodes_its_generation_elsewhere_is_refused_before_anything_is_written() {
    let backing = MemBacking::new();
    let ab = AbStore::new("r.a", "r.b");
    let mut record = Misplaced {
        generation: 0,
        other: 1 << 40,
    };
    // It round-trips, so only the store can notice: ranked by bytes 12..20,
    // this record would outrank every later copy of itself.
    assert_eq!(Misplaced::decode(&record.encode()).unwrap(), record.clone());
    let error = ab.store(&backing, &mut record).unwrap_err();
    assert!(
        error.to_string().contains("A/B header"),
        "unexpected error: {error}"
    );
    assert_eq!(record.generation, 0, "a refused store keeps the generation");
    for side in ["r.a", "r.b"] {
        assert!(
            backing.open(side, false).is_err(),
            "{side} was written before the refusal"
        );
    }
}
