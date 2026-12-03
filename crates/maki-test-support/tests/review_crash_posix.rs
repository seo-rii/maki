//! TEST-004: `CrashableBacking` must represent its documented namespace
//! durability contract, including intermediate states; durability tests
//! are only as strong as this model. Its indivisible-rename assumption is
//! documented in `crash_backing`, not a universal filesystem guarantee.
//!
//! - A name and an inode are different things. A durable directory entry
//!   whose data was never synced survives a power loss as an empty (or
//!   partial) file; the model deleted it. A file re-created at a removed
//!   name is a new inode and never shows the unlinked inode's bytes.
//! - `rename` over an existing file is the atomic-replace idiom (the witness
//!   anchor and state files use it): the target is always the old or the new
//!   file, never absent, the moved inode keeps the data already synced in it,
//!   and after the directory sync the target is the new file.

use rand::rngs::StdRng;
use rand::SeedableRng;

use maki_backing::Backing;
use maki_test_support::crash_backing::CrashableBacking;

fn write_synced(backing: &CrashableBacking, path: &str, data: &[u8]) {
    let file = backing.open(path, true).unwrap();
    file.set_len(0).unwrap();
    file.write_at(0, data).unwrap();
    file.sync_data().unwrap();
}

fn read(backing: &CrashableBacking, path: &str) -> Vec<u8> {
    let file = backing.open(path, false).unwrap();
    let mut bytes = vec![0; file.len().unwrap() as usize];
    file.read_at(0, &mut bytes).unwrap();
    bytes
}

/// Every outcome of `crash` over many seeds, plus `crash_all_lost`.
fn outcomes(setup: impl Fn() -> CrashableBacking, path: &str) -> Vec<Option<Vec<u8>>> {
    let mut seen = Vec::new();
    for seed in 0..200 {
        let backing = setup();
        backing.crash(&mut StdRng::seed_from_u64(seed));
        seen.push(backing.exists(path).unwrap().then(|| read(&backing, path)));
    }
    let backing = setup();
    backing.crash_all_lost();
    seen.push(backing.exists(path).unwrap().then(|| read(&backing, path)));
    seen
}

#[test]
fn a_durable_entry_without_synced_data_survives_as_a_file() {
    let backing = CrashableBacking::new();
    let file = backing.open("f", true).unwrap();
    backing.sync_dir("").unwrap();
    file.write_at(0, b"never synced").unwrap();
    drop(file);
    backing.crash_all_lost();
    assert!(
        backing.exists("f").unwrap(),
        "a durable directory entry vanished in the crash"
    );
    assert_eq!(read(&backing, "f"), b"");
}

#[test]
fn a_recreated_file_never_shows_the_unlinked_inodes_bytes() {
    let setup = || {
        let backing = CrashableBacking::new();
        write_synced(&backing, "f", b"OLD");
        backing.sync_dir("").unwrap();
        backing.remove("f").unwrap();
        let file = backing.open("f", true).unwrap();
        backing.sync_dir("").unwrap();
        file.write_at(0, b"NEW").unwrap();
        backing
    };
    for outcome in outcomes(setup, "f") {
        let bytes = outcome.expect("a durable directory entry vanished");
        assert!(
            bytes.is_empty() || bytes == b"NEW",
            "the re-created inode showed {:?}",
            String::from_utf8_lossy(&bytes)
        );
    }
}

#[test]
fn unlink_and_recreate_can_keep_either_operation_or_lose_both() {
    let setup = || {
        let backing = CrashableBacking::new();
        write_synced(&backing, "f", b"OLD");
        backing.sync_dir("").unwrap();
        backing.remove("f").unwrap();
        write_synced(&backing, "f", b"NEW");
        backing
    };
    let seen = outcomes(setup, "f");
    // The unlink and subsequent create are separate operations. Keeping
    // only the unlink legitimately leaves the path absent after a crash.
    for bytes in seen.iter().flatten() {
        assert!(bytes == b"OLD" || bytes == b"NEW", "{bytes:?}");
    }
    for expected in [None, Some(b"OLD".to_vec()), Some(b"NEW".to_vec())] {
        assert!(seen.contains(&expected), "missing outcome {expected:?}");
    }
    assert_eq!(
        seen.last().unwrap().as_deref(),
        Some(&b"OLD"[..]),
        "losing every unsynced directory change must restore the old file"
    );
}

#[test]
fn an_atomic_replace_is_the_new_file_after_the_directory_sync() {
    let setup = || {
        let backing = CrashableBacking::new();
        write_synced(&backing, "f", b"OLD");
        backing.sync_dir("").unwrap();
        write_synced(&backing, "f.tmp", b"NEW");
        backing.rename("f.tmp", "f").unwrap();
        backing.sync_dir("").unwrap();
        backing
    };
    for outcome in outcomes(setup, "f") {
        assert_eq!(outcome.as_deref(), Some(&b"NEW"[..]));
    }
    let backing = setup();
    backing.crash_all_lost();
    assert!(!backing.exists("f.tmp").unwrap());
}

#[test]
fn an_unsynced_replace_is_atomic_and_never_leaves_the_target_absent() {
    let setup = || {
        let backing = CrashableBacking::new();
        write_synced(&backing, "f", b"OLD");
        backing.sync_dir("").unwrap();
        write_synced(&backing, "f.tmp", b"NEW");
        backing.sync_dir("").unwrap();
        backing.rename("f.tmp", "f").unwrap();
        backing
    };
    let mut new = 0;
    for seed in 0..200 {
        let backing = setup();
        backing.crash(&mut StdRng::seed_from_u64(seed));
        let target = read(&backing, "f");
        let source = backing.exists("f.tmp").unwrap();
        match target.as_slice() {
            b"NEW" => {
                new += 1;
                assert!(!source, "the rename both happened and did not");
            }
            b"OLD" => assert_eq!(read(&backing, "f.tmp"), b"NEW"),
            other => panic!("the target is neither old nor new: {other:?}"),
        }
    }
    assert!(new > 0, "a crash after a rename never kept it");
    let backing = setup();
    backing.crash_all_lost();
    assert_eq!(read(&backing, "f"), b"OLD");
    assert_eq!(read(&backing, "f.tmp"), b"NEW");
}

/// Sectors are aligned to the device, not to each write: a write that
/// starts inside a sector can persist that sector's part without the next
/// one. Tearing at offsets relative to each write made the first `gran`
/// bytes of every write atomic, so a journal record header straddling a
/// sector boundary was never torn.
#[test]
fn a_torn_write_splits_at_absolute_sector_boundaries() {
    const GRAN: usize = 512;
    let mut split_at_the_boundary = false;
    for seed in 0..400 {
        let backing = CrashableBacking::new().with_tearing(GRAN);
        write_synced(&backing, "f", &[0u8; 2048]);
        backing.sync_dir("").unwrap();
        let file = backing.open("f", true).unwrap();
        file.write_at(500, &[0xAB; 1024]).unwrap();
        drop(file);
        backing.crash(&mut StdRng::seed_from_u64(seed));
        let bytes = read(&backing, "f");
        assert_eq!(bytes.len(), 2048);
        // Every surviving piece is whole between absolute boundaries.
        for range in [500..512, 512..1024, 1024..1524] {
            let piece = &bytes[range.clone()];
            assert!(
                piece.iter().all(|b| *b == 0) || piece.iter().all(|b| *b == 0xAB),
                "seed {seed}: sector {range:?} was split"
            );
        }
        split_at_the_boundary |=
            bytes[500..512].iter().all(|b| *b == 0xAB) && bytes[512..1024].iter().all(|b| *b == 0);
    }
    assert!(
        split_at_the_boundary,
        "the head of the first sector never persisted without the next sector"
    );
}

/// Sectors of an unsynced write reach the disk in any order, so a power loss
/// can leave any subset of them, not only a prefix or all but one: a store
/// whose middle or last sector alone survived is what two cut stores of one
/// record can add up to. A write that grows the file either stops at a
/// sector boundary with every sector before it kept (the size followed the
/// data) or covers its whole length, missing sectors holding zeros.
#[test]
fn a_torn_write_can_keep_any_subset_of_its_sectors() {
    const GRAN: usize = 512;
    const SECTORS: usize = 3;
    let end = GRAN * (1 + SECTORS);
    let mut reached = [false; 1 << SECTORS];
    for seed in 0..4000 {
        let backing = CrashableBacking::new().with_tearing(GRAN);
        write_synced(&backing, "f", &[0u8; GRAN]);
        backing.sync_dir("").unwrap();
        let file = backing.open("f", true).unwrap();
        file.write_at(GRAN as u64, &[0xAB; GRAN * SECTORS]).unwrap();
        drop(file);
        backing.crash(&mut StdRng::seed_from_u64(seed));
        let bytes = read(&backing, "f");
        assert_eq!(bytes.len() % GRAN, 0, "seed {seed}: length off a sector");
        assert!(bytes.len() >= GRAN && bytes.len() <= end, "seed {seed}");
        assert!(bytes[..GRAN].iter().all(|b| *b == 0), "seed {seed}");
        let mut kept = 0;
        for sector in 0..(bytes.len() / GRAN - 1) {
            let piece = &bytes[GRAN * (1 + sector)..GRAN * (2 + sector)];
            if piece.iter().all(|b| *b == 0xAB) {
                kept |= 1 << sector;
            } else {
                assert!(
                    piece.iter().all(|b| *b == 0),
                    "seed {seed}: sector {sector} was split"
                );
            }
        }
        if bytes.len() < end {
            assert_eq!(
                kept,
                (1 << (bytes.len() / GRAN - 1)) - 1,
                "seed {seed}: a short file is a prefix of the write"
            );
        } else {
            reached[kept] = true;
        }
    }
    for (kept, seen) in reached.iter().enumerate() {
        assert!(
            seen,
            "no crash left exactly the sectors {kept:#05b} of a full-length write"
        );
    }
}

#[test]
fn directory_rename_reports_unsupported_and_preserves_the_subtree() {
    for backing in [
        &maki_backing::MemBacking::new() as &dyn Backing,
        &CrashableBacking::new(),
    ] {
        backing.create_dir_all("old/sub").unwrap();
        backing.open("old/sub/record", true).unwrap();
        assert_eq!(
            backing.rename("old", "new").unwrap_err().kind(),
            std::io::ErrorKind::Unsupported
        );
        assert!(backing.exists("old/sub/record").unwrap());
        assert!(!backing.exists("new").unwrap());
        assert_eq!(
            backing.rename("absent", "new").unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        backing.rename("old/sub/record", "moved").unwrap();
        assert!(backing.exists("moved").unwrap());
    }
}
