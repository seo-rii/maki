//! Every shard a volume has written into keeps its data file open while the
//! volume is attached, and the binaries raise their soft descriptor limit to
//! the hard limit, at most 2^20 (systemd's default hard limit is 2^19).
//! Geometry creation accepted up to 2^24 shards, the catalog's limit, so a
//! configuration with small shards created a volume that accepted writes
//! until its shards used up the descriptor table, then failed every write
//! into a new shard with EMFILE and could not be attached again. Creation
//! now refuses more than `MAX_CREATION_SHARDS` possible shards, while an
//! existing superblock still decodes up to the catalog limit.

use maki_backing::MemBacking;
use maki_format::geometry::{Geometry, MAX_CREATION_SHARDS};
use maki_format::init::create_volume;
use maki_format::superblock::Superblock;
use uuid::Uuid;

/// A geometry of `shards` 512-byte shards of one 512-byte unit each.
fn geometry(shards: u64) -> Geometry {
    Geometry::compute(512, 512, 512, 520, shards * 512, 512).unwrap()
}

fn superblock(geometry: Geometry) -> Superblock {
    Superblock {
        generation: 1,
        volume_uuid: Uuid::from_u128(0x5eed),
        provider_type: "local-aes-xts".into(),
        crypto_compatibility_id: "v1".into(),
        key_identity: "k".into(),
        geometry,
        format_version: 1,
        created_unix: 1_756_684_800,
    }
}

// The creation bound is at most half of systemd's default hard descriptor
// limit (2^19), and below the catalog limit existing volumes decode up to.
const _: () = assert!(MAX_CREATION_SHARDS * 2 <= 1 << 19);
const _: () = assert!(MAX_CREATION_SHARDS < maki_format::catalog::MAX_SHARDS);

#[test]
fn creation_refuses_more_shards_than_can_be_held_open() {
    let at_bound = geometry(MAX_CREATION_SHARDS);
    assert_eq!(at_bound.num_shards(), MAX_CREATION_SHARDS);
    at_bound.check_creatable().unwrap();

    let above = geometry(MAX_CREATION_SHARDS + 1);
    let error = above
        .check_creatable()
        .expect_err("a geometry beyond the creation bound is creatable");
    let text = error.to_string();
    assert!(
        text.contains(&(MAX_CREATION_SHARDS + 1).to_string()),
        "{text}"
    );
    assert!(text.contains(&MAX_CREATION_SHARDS.to_string()), "{text}");
    assert!(text.contains("shard_logical_size"), "{text}");
    // The size the refusal names is creatable.
    assert!(text.contains("at least 1024 bytes"), "{text}");
    Geometry::compute(512, 512, 512, 520, (MAX_CREATION_SHARDS + 1) * 512, 1024)
        .unwrap()
        .check_creatable()
        .unwrap();
}

#[test]
fn an_existing_superblock_beyond_the_creation_bound_still_decodes() {
    let above = superblock(geometry(MAX_CREATION_SHARDS + 1));
    let decoded = Superblock::decode(&above.encode()).unwrap();
    assert_eq!(decoded.geometry.num_shards(), MAX_CREATION_SHARDS + 1);
}

#[test]
fn create_volume_refuses_the_geometry_before_writing_anything() {
    let backing = MemBacking::new();
    let error = create_volume(&backing, superblock(geometry(MAX_CREATION_SHARDS + 1)))
        .expect_err("created a volume with more shards than can be held open");
    assert!(error.to_string().contains("num_shards"), "{error}");
    assert_eq!(
        maki_backing::Backing::list(&backing, "").unwrap(),
        Vec::<String>::new()
    );
}
