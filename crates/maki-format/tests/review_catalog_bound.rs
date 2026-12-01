use maki_format::catalog::{ShardCatalog, MAX_SHARDS};

#[test]
fn a_loose_catalog_bound_still_covers_the_largest_valid_catalog() {
    let largest = ShardCatalog::max_encoded_len(MAX_SHARDS);
    assert_eq!(largest, ShardCatalog::max_encoded_len(0) + 8 * MAX_SHARDS);
    assert_eq!(ShardCatalog::max_encoded_len(u64::MAX), largest);
}
