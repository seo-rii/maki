use maki_backing::{Backing, MemBacking};
use maki_format::{ab::AbStore, catalog::ShardCatalog, error::FormatError};

#[test]
fn a_repeated_path_reads_one_copy_and_cannot_overwrite_it() {
    let backing = MemBacking::new();
    let store = AbStore::new("catalog", "catalog");
    let mut catalog = ShardCatalog::new();
    assert!(matches!(
        store.store(&backing, &mut catalog),
        Err(FormatError::Invalid(_))
    ));
    assert!(backing.list("").unwrap().is_empty());

    let file = backing.open("catalog", true).unwrap();
    let original = catalog.encode();
    file.write_at(0, &original).unwrap();
    assert_eq!(
        store
            .load_with_copy_count::<ShardCatalog>(&backing)
            .unwrap(),
        (Some(catalog.clone()), 1)
    );
    assert_eq!(
        store.side_generations::<ShardCatalog>(&backing).unwrap(),
        (Some(0), None)
    );
    assert_eq!(
        store.raw_generations::<ShardCatalog>(&backing).unwrap(),
        (Some(0), None)
    );
    assert!(store.next_target_path::<ShardCatalog>(&backing).is_err());
    catalog.insert(3);
    assert!(store.store(&backing, &mut catalog).is_err());
    let mut image = vec![0; file.len().unwrap() as usize];
    file.read_at(0, &mut image).unwrap();
    assert_eq!(image, original);
}
