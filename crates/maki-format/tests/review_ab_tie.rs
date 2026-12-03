//! Two typed-valid A/B sides with the same generation. No store produces
//! them (each store writes one above both raw generations), but outside
//! interference can: a partial restore, or one side copied over another
//! volume's. `load` breaks the tie in favour of side A, and `store` broke
//! it the other way: it overwrote A and rewrote B as the preserved copy, so
//! the record the volume had been running on was replaced, B's divergent
//! content became the durable fallback, and a cut store left recovery to
//! continue from a record that was never selected. On a tie the store now
//! overwrites B and preserves A, the side `load` selects.

use maki_backing::{Backing, MemBacking};
use maki_format::ab::{AbRecord, AbStore};
use maki_format::checkpoint::CheckpointState;

fn image(checkpoint_sequence: u64, generation: u64) -> Vec<u8> {
    let mut state = CheckpointState::default();
    state.checkpoint_sequence = checkpoint_sequence;
    state.set_generation(generation);
    AbRecord::encode(&state)
}

fn put(backing: &dyn Backing, path: &str, bytes: &[u8]) {
    let file = backing.open(path, true).unwrap();
    file.set_len(bytes.len() as u64).unwrap();
    file.write_at(0, bytes).unwrap();
    file.sync_data().unwrap();
}

fn read(backing: &dyn Backing, path: &str) -> Vec<u8> {
    let file = backing.open(path, false).unwrap();
    let mut bytes = vec![0u8; file.len().unwrap() as usize];
    file.read_at(0, &mut bytes).unwrap();
    bytes
}

#[test]
fn a_store_on_a_generation_tie_preserves_the_side_load_selects() {
    let backing = MemBacking::new();
    let ab = AbStore::new("m.a", "m.b");
    let a = image(11, 5);
    let b = image(22, 5);
    put(&backing, "m.a", &a);
    put(&backing, "m.b", &b);

    let selected = ab.load::<CheckpointState>(&backing).unwrap().unwrap();
    assert_eq!(selected.checkpoint_sequence, 11, "load selects side A");
    assert_eq!(
        ab.next_target_path::<CheckpointState>(&backing).unwrap(),
        "m.b",
        "the next store must not overwrite the selected side"
    );

    let mut next = CheckpointState::default();
    next.checkpoint_sequence = 33;
    ab.store(&backing, &mut next).unwrap();
    assert_eq!(read(&backing, "m.a"), a, "the selected copy is preserved");
    assert_eq!(
        ab.side_generations::<CheckpointState>(&backing).unwrap(),
        (Some(5), Some(6))
    );
    let loaded = ab.load::<CheckpointState>(&backing).unwrap().unwrap();
    assert_eq!((loaded.generation(), loaded.checkpoint_sequence), (6, 33));
}

#[test]
fn distinct_generations_still_overwrite_the_older_side() {
    for (ga, gb, target) in [(4, 5, "m.a"), (5, 4, "m.b")] {
        let backing = MemBacking::new();
        put(&backing, "m.a", &image(1, ga));
        put(&backing, "m.b", &image(2, gb));
        let ab = AbStore::new("m.a", "m.b");
        assert_eq!(
            ab.next_target_path::<CheckpointState>(&backing).unwrap(),
            target,
            "A at {ga}, B at {gb}"
        );
    }
}
