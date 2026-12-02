use maki_backing::{Backing, MemBacking};
use maki_format::ab::AbStore;
use maki_format::allocation::AllocationMap;
use maki_format::catalog::ShardCatalog;
use maki_format::checker::check_volume;
use maki_format::durable_proof::{DURABLE_PROOF_A, DURABLE_PROOF_B};
use maki_format::geometry::Geometry;
use maki_format::superblock::{
    load_volume_superblock, Superblock, VolumeSuperblock, SUPERBLOCK_SIZE, SUPERBLOCK_VERSION_V2,
    SUPERBLOCK_VERSION_V3,
};
use maki_format::{init, layout, FormatError};
use uuid::Uuid;

fn sb() -> Superblock {
    Superblock {
        generation: 9,
        volume_uuid: Uuid::from_u128(0x1234),
        provider_type: "remote-http".into(),
        crypto_compatibility_id: "profile-v1".into(),
        key_identity: "key-1".into(),
        geometry: Geometry::compute(4096, 4096, 512, 4384, 64 << 20, 16 << 20).unwrap(),
        format_version: 1,
        created_unix: 1,
    }
}

fn rewrite_version(bytes: &mut [u8], version: u32) {
    bytes[8..12].copy_from_slice(&version.to_le_bytes());
    let crc = crc32fast::hash(&bytes[..SUPERBLOCK_SIZE - 4]);
    bytes[SUPERBLOCK_SIZE - 4..].copy_from_slice(&crc.to_le_bytes());
}

#[test]
fn default_creation_remains_v2_and_discard_creation_is_v3() {
    let old = MemBacking::new();
    let original = sb();
    init::create_volume(&old, original.clone()).unwrap();
    let loaded = load_volume_superblock(&old).unwrap();
    assert_eq!(loaded.metadata_version, SUPERBLOCK_VERSION_V2);
    assert_eq!(loaded.superblock.format_version, original.format_version);

    let new = MemBacking::new();
    init::create_volume_with_discard(&new, original.clone()).unwrap();
    let loaded = load_volume_superblock(&new).unwrap();
    assert_eq!(loaded.metadata_version, SUPERBLOCK_VERSION_V3);
    assert_eq!(loaded.superblock.format_version, original.format_version);
    assert!(new.exists(layout::SUPERBLOCK_A).unwrap());
    assert!(new.exists(layout::SUPERBLOCK_B).unwrap());
}

#[test]
fn v3_envelope_roundtrips_but_unknown_v4_and_mixed_versions_fail_closed() {
    let record = VolumeSuperblock {
        superblock: sb(),
        metadata_version: SUPERBLOCK_VERSION_V3,
    };
    assert_eq!(VolumeSuperblock::decode(&record.encode()).unwrap(), record);

    let backing = MemBacking::new();
    init::create_volume_with_discard(&backing, sb()).unwrap();
    let file = backing.open(layout::SUPERBLOCK_B, false).unwrap();
    let mut bytes = vec![0; SUPERBLOCK_SIZE];
    file.read_at(0, &mut bytes).unwrap();
    rewrite_version(&mut bytes, 4);
    file.write_at(0, &bytes).unwrap();
    assert!(matches!(
        load_volume_superblock(&backing),
        Err(FormatError::Unsupported(_))
    ));

    rewrite_version(&mut bytes, SUPERBLOCK_VERSION_V2);
    file.write_at(0, &bytes).unwrap();
    assert!(matches!(
        load_volume_superblock(&backing),
        Err(FormatError::Invalid(_))
    ));
}

#[test]
fn v3_requires_durable_proof() {
    let backing = MemBacking::new();
    init::create_volume_with_discard(&backing, sb()).unwrap();
    backing.remove(DURABLE_PROOF_A).unwrap();
    backing.remove(DURABLE_PROOF_B).unwrap();
    let report = check_volume(&backing).unwrap();
    assert!(!report.ok());
    assert!(report
        .errors
        .iter()
        .any(|e| e.contains("required durable proof")));
}

fn catalog_shard(backing: &MemBacking, discard_units: u64, both: bool) {
    let mut catalog = ShardCatalog::new();
    catalog.insert(0);
    let cat = AbStore::new(layout::SHARD_CATALOG_A, layout::SHARD_CATALOG_B);
    cat.store(backing, &mut catalog).unwrap();
    let mut alloc = AllocationMap::new(sb().geometry.units_per_shard());
    let alloc_store = AbStore::new(layout::shard_alloc_a(0), layout::shard_alloc_b(0));
    alloc_store.store(backing, &mut alloc).unwrap();
    let geometry = sb().geometry;
    backing
        .open(&layout::shard_data(0), true)
        .unwrap()
        .set_len(geometry.units_per_shard() * geometry.slot_size)
        .unwrap();
    let mut discard = AllocationMap::new(discard_units);
    let discard_store = AbStore::new(layout::shard_discard_a(0), layout::shard_discard_b(0));
    discard_store.store(backing, &mut discard).unwrap();
    if both {
        discard_store.store(backing, &mut discard).unwrap();
    }
}

#[test]
fn checker_validates_v3_discard_maps_and_reports_single_copy_fallback() {
    let missing = MemBacking::new();
    init::create_volume_with_discard(&missing, sb()).unwrap();
    let mut catalog = ShardCatalog::new();
    catalog.insert(0);
    AbStore::new(layout::SHARD_CATALOG_A, layout::SHARD_CATALOG_B)
        .store(&missing, &mut catalog)
        .unwrap();
    let mut alloc = AllocationMap::new(sb().geometry.units_per_shard());
    AbStore::new(layout::shard_alloc_a(0), layout::shard_alloc_b(0))
        .store(&missing, &mut alloc)
        .unwrap();
    missing.open(&layout::shard_data(0), true).unwrap();
    assert!(!check_volume(&missing).unwrap().ok());

    let wrong = MemBacking::new();
    init::create_volume_with_discard(&wrong, sb()).unwrap();
    catalog_shard(&wrong, 1, true);
    assert!(!check_volume(&wrong).unwrap().ok());

    let fallback = MemBacking::new();
    init::create_volume_with_discard(&fallback, sb()).unwrap();
    catalog_shard(&fallback, sb().geometry.units_per_shard(), false);
    let report = check_volume(&fallback).unwrap();
    assert!(report.ok(), "{:?}", report.errors);
    assert!(report
        .warnings
        .iter()
        .any(|w| w.contains("discard map") && w.contains("one valid copy")));

    let valid = MemBacking::new();
    init::create_volume_with_discard(&valid, sb()).unwrap();
    catalog_shard(&valid, sb().geometry.units_per_shard(), true);
    assert!(check_volume(&valid).unwrap().ok());
    assert_ne!(layout::shard_discard_a(0), layout::shard_alloc_a(0));
}

#[test]
fn checker_reports_lost_allocation_redundancy_until_both_copies_validate() {
    let backing = MemBacking::new();
    init::create_volume_with_discard(&backing, sb()).unwrap();
    let units = sb().geometry.units_per_shard();
    catalog_shard(&backing, units, true);
    let store = AbStore::new(layout::shard_alloc_a(0), layout::shard_alloc_b(0));
    let mut map = AllocationMap::new(units);
    let has_warning = || {
        let report = check_volume(&backing).unwrap();
        assert!(report.ok(), "{:?}", report.errors);
        report
            .warnings
            .iter()
            .any(|w| w.contains("allocation map has one valid copy"))
    };

    assert!(has_warning());
    store.store(&backing, &mut map).unwrap();
    assert!(!has_warning());
    backing
        .open(&layout::shard_alloc_a(0), false)
        .unwrap()
        .set_len(0)
        .unwrap();
    assert!(has_warning());
}

#[test]
fn checker_warns_about_a_missing_catalog_mirror_after_the_initial_generation() {
    let backing = MemBacking::new();
    init::create_volume_with_discard(&backing, sb()).unwrap();
    let warning = || {
        check_volume(&backing)
            .unwrap()
            .warnings
            .iter()
            .any(|msg| msg.contains("catalog") && msg.contains("one valid copy"))
    };
    assert!(!warning());
    catalog_shard(&backing, sb().geometry.units_per_shard(), true);
    assert!(!warning());
    backing.remove(layout::SHARD_CATALOG_A).unwrap();
    assert!(warning());
}

#[test]
fn checker_counts_only_geometry_compatible_map_copies() {
    let backing = MemBacking::new();
    init::create_volume_with_discard(&backing, sb()).unwrap();
    let units = sb().geometry.units_per_shard();
    catalog_shard(&backing, units, true);
    for (label, store) in [
        (
            "allocation",
            AbStore::new(layout::shard_alloc_a(0), layout::shard_alloc_b(0)),
        ),
        (
            "discard",
            AbStore::new(layout::shard_discard_a(0), layout::shard_discard_b(0)),
        ),
    ] {
        store
            .store(&backing, &mut AllocationMap::new(units - 1))
            .unwrap();
        let report = check_volume(&backing).unwrap();
        assert!(report
            .errors
            .iter()
            .any(|msg| msg.contains(&format!("{label} map covers"))));
        store
            .store(&backing, &mut AllocationMap::new(units))
            .unwrap();
        let report = check_volume(&backing).unwrap();
        assert!(report.ok(), "{:?}", report.errors);
        assert!(report
            .warnings
            .iter()
            .any(|msg| msg.contains(&format!("{label} map has one valid copy"))));
    }
}

#[test]
fn fast_check_rejects_a_cataloged_shard_cut_short_after_publication() {
    let backing = MemBacking::new();
    init::create_volume_with_discard(&backing, sb()).unwrap();
    catalog_shard(&backing, sb().geometry.units_per_shard(), true);
    let data = backing.open(&layout::shard_data(0), false).unwrap();
    let size = data.len().unwrap();
    for len in [size - 1, 0] {
        data.set_len(len).unwrap();
        let report = check_volume(&backing).unwrap();
        assert!(report
            .errors
            .iter()
            .any(|reason| reason.contains("data file is truncated")));
    }
}
