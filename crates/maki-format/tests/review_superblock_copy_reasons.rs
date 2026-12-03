//! A superblock copy is rejected for one of several reasons: the file is
//! missing, has the wrong length, carries no superblock magic, fails its
//! checksum, or is intact (its checksum holds) and this release's decoder
//! refuses what it stores, such as a geometry it no longer accepts. Every
//! rejection used to be discarded, so a load that found no valid copy said
//! only "no valid superblock", and `volume create` advised restoring the
//! root from a backup also for intact copies, which a restored backup
//! holds unchanged and which this release refuses the same way.

use maki_backing::{Backing, MemBacking};
use maki_format::checker::check_volume;
use maki_format::error::FormatError;
use maki_format::geometry::Geometry;
use maki_format::init::create_volume;
use maki_format::layout;
use maki_format::superblock::{load_volume_superblock, Superblock, SUPERBLOCK_SIZE};

fn superblock() -> Superblock {
    Superblock {
        generation: 1,
        volume_uuid: uuid::Uuid::from_u128(0x5B_C0_9E),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: Geometry::compute(512, 1024, 512, 1032, 16 * 1024, 8 * 1024).unwrap(),
        format_version: 1,
        created_unix: 0,
    }
}

/// A copy whose checksum holds and whose stored slot size is not the one
/// its geometry computes, which the decoder refuses.
fn intact_but_refused() -> Vec<u8> {
    let mut value = superblock();
    value.geometry.slot_size += 512;
    let bytes = value.encode();
    assert!(
        Superblock::decode(&bytes).is_err(),
        "the decoder refuses it"
    );
    bytes
}

fn bad_checksum() -> Vec<u8> {
    let mut bytes = superblock().encode();
    bytes[100] ^= 0x01;
    bytes
}

fn bad_magic() -> Vec<u8> {
    let mut bytes = superblock().encode();
    bytes[0] ^= 0x01;
    bytes
}

fn write(backing: &dyn Backing, path: &str, bytes: &[u8]) {
    let file = backing.open(path, true).unwrap();
    file.write_at(0, bytes).unwrap();
    file.set_len(bytes.len() as u64).unwrap();
    file.sync_data().unwrap();
}

fn root(a: Option<&[u8]>, b: Option<&[u8]>) -> MemBacking {
    let backing = MemBacking::new();
    for (path, bytes) in [(layout::SUPERBLOCK_A, a), (layout::SUPERBLOCK_B, b)] {
        if let Some(bytes) = bytes {
            write(&backing, path, bytes);
        }
    }
    backing
}

/// The bytes of copy A and B (`None`: no file), and why each is rejected.
type Case<'a> = (Option<&'a [u8]>, Option<&'a [u8]>, [&'static str; 2]);

#[test]
fn a_load_without_a_valid_copy_names_why_each_copy_was_rejected() {
    let refused = intact_but_refused();
    let cases: [Case; 5] = [
        (None, Some(&bad_checksum()), ["missing", "bad checksum"]),
        (Some(&[0u8; 100]), None, ["100 bytes, not 4096", "missing"]),
        (
            Some(&bad_magic()),
            Some(&[0u8; SUPERBLOCK_SIZE]),
            ["bad magic", "bad magic"],
        ),
        (
            Some(&refused),
            Some(&bad_checksum()),
            [
                "checksum is intact but this release refuses it",
                "bad checksum",
            ],
        ),
        (
            Some(&refused),
            Some(&refused),
            [
                "checksum is intact but this release refuses it",
                "checksum is intact but this release refuses it",
            ],
        ),
    ];
    for (a, b, [why_a, why_b]) in cases {
        let backing = root(a, b);
        let error = load_volume_superblock(&backing).unwrap_err();
        assert!(matches!(error, FormatError::Invalid(_)), "{error}");
        let text = error.to_string();
        assert!(text.contains("no valid superblock"), "{text}");
        assert!(
            text.contains(&format!("superblock.a: {why_a}"))
                && text.contains(&format!("superblock.b: {why_b}")),
            "{text}"
        );
        if why_a.contains("intact") {
            // The decoder's own reason is kept.
            assert!(text.contains("stored slot geometry"), "{text}");
        }
        // The check reports the same reasons.
        let report = check_volume(&backing).unwrap();
        let errors = report.errors.join("\n");
        assert!(
            errors.contains("no valid superblock")
                && errors.contains(&format!("superblock.a: {why_a}"))
                && errors.contains(&format!("superblock.b: {why_b}")),
            "{errors}"
        );
    }
}

/// Copies this release refuses although their checksum holds are not
/// damage: a backup holds the same bytes. `volume create` says so, names
/// each copy's reason and still never initializes the root again.
#[test]
fn create_refuses_intact_copies_without_blaming_damage() {
    let refused = intact_but_refused();
    let backing = root(Some(&refused), Some(&bad_checksum()));
    let error = create_volume(&backing, superblock()).unwrap_err();
    assert!(matches!(error, FormatError::AlreadyExists(_)), "{error}");
    let text = error.to_string();
    assert!(
        text.contains("superblock.a: checksum is intact but this release refuses it")
            && text.contains("superblock.b: bad checksum")
            && text.contains("not initialized again")
            && !text.contains("backup")
            && !text.contains("earlier release stopped"),
        "{text}"
    );
    let mut left = backing.list("").unwrap();
    left.retain(|entry| entry != layout::VOLUME_LOCK);
    left.sort();
    assert_eq!(left, [layout::SUPERBLOCK_A, layout::SUPERBLOCK_B]);

    // Copies that hold no superblock keep the advice for damage, with
    // each copy's reason.
    let backing = root(Some(&bad_checksum()), None);
    let text = create_volume(&backing, superblock())
        .unwrap_err()
        .to_string();
    assert!(
        text.contains("holds no valid superblock")
            && text.contains("superblock.a: bad checksum")
            && text.contains("superblock.b: missing")
            && text.contains("restore the root from a backup"),
        "{text}"
    );
}
