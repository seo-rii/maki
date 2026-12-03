//! The key canary was the one variable-size A/B record whose bound was tied
//! neither to the volume's geometry nor enforced when it was written. Every
//! store was built without a length bound, so a CRC-valid copy of up to the
//! type's 16 MiB cap was read and decoded at every attach and check, though
//! the volume's canary holds one unit's ciphertext. `encode` wrote any
//! ciphertext length while `decode` refused one above the cap, so a store
//! could write a copy that never decodes again; and the cap was a literal
//! of its own beside the journal's payload bound, which bounds the
//! geometry's `max_ciphertext_size`.
//!
//! The cap is now the journal's payload bound, a store refuses a canary
//! whose ciphertext exceeds it, and `key_canary_store` bounds both copies by
//! the geometry's `max_ciphertext_size` plus the room the trailing bytes
//! that `key_canary_bytes_after_the_ciphertext_stay_accepted` keeps valid.

use uuid::Uuid;

use maki_backing::{Backing, MemBacking};
use maki_format::ab::AbStore;
use maki_format::canary::{key_canary_store, KeyCanary, CANARY_UNIT_INDEX, MAX_CANARY_CIPHERTEXT};
use maki_format::geometry::Geometry;
use maki_format::journal::MAX_PAYLOAD;
use maki_format::layout;

const UNIT: u32 = 4096;
const MAX_CT: u32 = UNIT + 32;

fn geometry() -> Geometry {
    Geometry::compute(
        512,
        UNIT,
        512,
        MAX_CT,
        64 * u64::from(UNIT),
        16 * u64::from(UNIT),
    )
    .unwrap()
}

fn canary(ciphertext_len: usize) -> KeyCanary {
    KeyCanary {
        generation: 3,
        volume_uuid: Uuid::from_u128(7),
        unit_index: CANARY_UNIT_INDEX,
        ciphertext: vec![0x5a; ciphertext_len],
    }
}

fn put_both(backing: &dyn Backing, bytes: &[u8]) {
    for path in [layout::KEY_CANARY_A, layout::KEY_CANARY_B] {
        let file = backing.open(path, true).unwrap();
        file.set_len(bytes.len() as u64).unwrap();
        file.write_at(0, bytes).unwrap();
        file.sync_data().unwrap();
    }
}

fn recrc(image: &mut [u8]) {
    let n = image.len();
    let crc = crc32fast::hash(&image[..n - 4]);
    image[n - 4..].copy_from_slice(&crc.to_le_bytes());
}

#[test]
fn the_canary_cap_is_the_journal_payload_bound() {
    assert_eq!(MAX_CANARY_CIPHERTEXT, MAX_PAYLOAD);
}

#[test]
fn a_store_refuses_a_canary_that_could_never_decode() {
    let backing = MemBacking::new();
    let ab = AbStore::new(layout::KEY_CANARY_A, layout::KEY_CANARY_B);
    let mut record = canary(MAX_CANARY_CIPHERTEXT as usize + 1);
    assert!(record.try_encode().is_err(), "encoded past the cap");
    let error = ab
        .store(&backing, &mut record)
        .expect_err("stored a canary that never decodes");
    assert!(error.to_string().contains("canary"), "{error}");
    assert!(!backing.exists(layout::KEY_CANARY_A).unwrap());
    assert!(!backing.exists(layout::KEY_CANARY_B).unwrap());

    let record = canary(MAX_CANARY_CIPHERTEXT as usize);
    assert!(record.try_encode().is_ok(), "the cap itself is valid");
}

#[test]
fn the_geometry_bounds_the_canary_store() {
    let geometry = geometry();
    let store = key_canary_store(&geometry);

    // One unit's ciphertext, with bytes after it as an earlier writer might
    // have left: accepted.
    let fitting = canary(MAX_CT as usize);
    let mut image = fitting.encode();
    let n = image.len();
    image.splice(n - 4..n - 4, [9u8; 1000]);
    recrc(&mut image);
    let backing = MemBacking::new();
    put_both(&backing, &image);
    assert_eq!(
        store.load::<KeyCanary>(&backing).unwrap(),
        Some(fitting.clone())
    );

    // A CRC-valid copy far larger than any canary of this volume decodes
    // under the type's cap, but this store does not read it.
    let oversized = canary(MAX_CT as usize + 8192);
    let backing = MemBacking::new();
    put_both(&backing, &oversized.encode());
    assert!(AbStore::new(layout::KEY_CANARY_A, layout::KEY_CANARY_B)
        .load::<KeyCanary>(&backing)
        .unwrap()
        .is_some());
    assert_eq!(store.load::<KeyCanary>(&backing).unwrap(), None);

    // Nor does it write one.
    let backing = MemBacking::new();
    let mut record = oversized;
    assert!(store.store(&backing, &mut record).is_err());
    let mut record = fitting;
    store.store(&backing, &mut record).unwrap();
}
