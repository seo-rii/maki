use maki_backing::{Backing, MemBacking};
use maki_format::{
    ab::AbRecord, catalog::ShardCatalog, checker::check_volume, geometry::Geometry, init, layout,
    superblock::Superblock,
};
use uuid::Uuid;

#[test]
fn an_out_of_range_spare_is_not_a_usable_catalog_copy() {
    let backing = MemBacking::new();
    let geometry = Geometry::compute(512, 1024, 512, 1032, 16 * 1024, 8 * 1024).unwrap();
    let outside = geometry.num_shards();
    init::create_volume(
        &backing,
        Superblock {
            generation: 0,
            volume_uuid: Uuid::from_u128(338),
            provider_type: "fake".into(),
            crypto_compatibility_id: "test-profile-v1".into(),
            key_identity: "k".into(),
            geometry,
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    for (path, generation) in [(layout::SHARD_CATALOG_A, 2), (layout::SHARD_CATALOG_B, 3)] {
        let mut catalog = ShardCatalog::new();
        if generation == 2 {
            catalog.insert(outside);
        }
        catalog.set_generation(generation);
        let file = backing.open(path, true).unwrap();
        let bytes = catalog.encode();
        file.set_len(bytes.len() as u64).unwrap();
        file.write_at(0, &bytes).unwrap();
    }
    let report = check_volume(&backing).unwrap();
    assert!(report.ok());
    assert!(report
        .warnings
        .iter()
        .any(|w| w.contains("shard catalog has one valid copy")));
    backing.remove(layout::SHARD_CATALOG_B).unwrap();
    assert!(!check_volume(&backing).unwrap().ok());
}
