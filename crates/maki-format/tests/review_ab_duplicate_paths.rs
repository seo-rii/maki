use maki_backing::{Backing, MemBacking};
use maki_format::{ab::AbStore, catalog::ShardCatalog, error::FormatError};

#[test]
fn duplicate_sides_refuse_read_and_write_before_touching_the_backing() {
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
    assert!(matches!(
        store.load_with_copy_count::<ShardCatalog>(&backing),
        Err(FormatError::Invalid(_))
    ));
    catalog.insert(3);
    assert!(store.store(&backing, &mut catalog).is_err());
    let mut image = vec![0; file.len().unwrap() as usize];
    file.read_at(0, &mut image).unwrap();
    assert_eq!(image, original);
}
