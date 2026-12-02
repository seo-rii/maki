use maki_format::{ab::AbRecord, allocation::AllocationMap};

#[test]
fn the_generation_probe_validates_the_full_bitmap() {
    let mut map = AllocationMap::new(1024);
    map.set_generation(17);
    map.set(999, true);
    let mut frame = map.encode();
    assert_eq!(AllocationMap::decode_generation(&frame).unwrap(), 17);
    frame[30] ^= 1;
    assert!(AllocationMap::decode_generation(&frame).is_err());
}
