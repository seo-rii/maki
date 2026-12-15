#![cfg(target_os = "linux")]

#[path = "support/other_filesystem.rs"]
mod other_filesystem;

use maki_backing::{Backing, RollbackBacking};
use std::io;

/// The backing root and a witness on another filesystem, or `None` when
/// there is none and the test is skipped.
fn dirs() -> Option<(tempfile::TempDir, tempfile::TempDir)> {
    let root = tempfile::tempdir().unwrap();
    let witness = other_filesystem::tempdir(root.path())?;
    Some((root, witness))
}

/// `result` failed with an error of `kind` whose text contains `cause`.
fn refused<T>(result: io::Result<T>, kind: io::ErrorKind, cause: &str) {
    match result {
        Ok(_) => panic!("opened; expected {kind:?} ({cause})"),
        Err(error) => {
            assert_eq!(error.kind(), kind, "{error}");
            assert!(error.to_string().contains(cause), "{error}");
        }
    }
}

#[test]
fn partial_overwrite_preserves_mapped_edges_and_zeroes_sparse_edges() {
    const PAGE: usize = 4096;
    let Some((root, witness)) = dirs() else {
        return;
    };
    let backing = RollbackBacking::create(root.path(), witness.path(), 8 * PAGE as u64).unwrap();
    let file = backing.open("data", true).unwrap();
    file.write_at(0, &[0x41; 2 * PAGE]).unwrap();
    file.set_len(3 * PAGE as u64).unwrap();
    file.sync_data().unwrap();
    file.write_at(1, &[0x42; 2 * PAGE]).unwrap();
    let mut bytes = vec![0; 3 * PAGE];
    file.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes[0], 0x41);
    assert!(bytes[1..=2 * PAGE].iter().all(|b| *b == 0x42));
    assert!(bytes[2 * PAGE + 1..].iter().all(|b| *b == 0));
}

#[test]
fn only_explicitly_synced_data_and_names_survive() {
    let Some((root, witness)) = dirs() else {
        return;
    };
    let b = RollbackBacking::create(root.path(), witness.path(), 64 * 4096).unwrap();
    let a = b.open("a", true).unwrap();
    a.write_at(0, b"old").unwrap();
    a.sync_data().unwrap();
    b.sync_dir("").unwrap();
    a.write_at(0, b"new").unwrap();
    let c = b.open("c", true).unwrap();
    c.write_at(0, b"other").unwrap();
    c.sync_data().unwrap();
    // Syncing c must neither commit a's bytes nor c's directory binding.
    drop((a, c, b));
    let b = RollbackBacking::open(root.path(), witness.path()).unwrap();
    let mut bytes = [0; 3];
    b.open("a", false).unwrap().read_at(0, &mut bytes).unwrap();
    assert_eq!(&bytes, b"old");
    assert!(!b.exists("c").unwrap());
}

#[test]
fn directory_sync_does_not_promote_unsynced_file_bytes() {
    let Some((root, witness)) = dirs() else {
        return;
    };
    let b = RollbackBacking::create(root.path(), witness.path(), 64 * 4096).unwrap();
    b.open("a", true).unwrap().write_at(0, b"pending").unwrap();
    b.sync_dir("").unwrap();
    drop(b);
    let b = RollbackBacking::open(root.path(), witness.path()).unwrap();
    // Physical reservation may persist EOF, but cannot publish pending bytes.
    let file = b.open("a", false).unwrap();
    assert_eq!(file.len().unwrap(), 7);
    let mut bytes = [0xff; 7];
    file.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, [0; 7]);
}

#[test]
fn old_whole_backing_cannot_replace_witnessed_generation() {
    let Some((root, witness)) = dirs() else {
        return;
    };
    let saved = tempfile::tempdir().unwrap();
    let b = RollbackBacking::create(root.path(), witness.path(), 64 * 4096).unwrap();
    let f = b.open("a", true).unwrap();
    f.write_at(0, b"old").unwrap();
    f.sync_data().unwrap();
    b.sync_dir("").unwrap();
    for entry in std::fs::read_dir(root.path()).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), saved.path().join(entry.file_name())).unwrap();
    }
    f.write_at(0, b"new").unwrap();
    f.sync_data().unwrap();
    drop((f, b));
    for entry in std::fs::read_dir(saved.path()).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), root.path().join(entry.file_name())).unwrap();
    }
    // Refused by the witness comparison, not by anything the copy broke.
    refused(
        RollbackBacking::open(root.path(), witness.path()),
        io::ErrorKind::InvalidData,
        "no exact witnessed manifest",
    );
}

#[test]
fn namespace_changes_do_not_redirect_existing_handles() {
    let Some((root, witness)) = dirs() else {
        return;
    };
    let b = RollbackBacking::create(root.path(), witness.path(), 64 * 4096).unwrap();
    let old = b.open("a", true).unwrap();
    old.write_at(0, b"old").unwrap();
    old.sync_data().unwrap();
    b.sync_dir("").unwrap();
    b.rename("a", "b").unwrap();
    let new = b.open("a", true).unwrap();
    new.write_at(0, b"new").unwrap();
    new.sync_data().unwrap();
    b.remove("b").unwrap();
    old.write_at(0, b"xyz").unwrap();
    old.sync_data().unwrap();
    b.sync_dir("").unwrap();
    let mut bytes = [0; 3];
    new.read_at(0, &mut bytes).unwrap();
    assert_eq!(&bytes, b"new");
    assert!(!b.exists("b").unwrap());
    drop((old, new, b));
    let b = RollbackBacking::open(root.path(), witness.path()).unwrap();
    assert_eq!(b.list("").unwrap(), vec!["a"]);
}

#[test]
fn reservations_survive_restart_and_rewrites_need_no_more_capacity() {
    let Some((root, witness)) = dirs() else {
        return;
    };
    let b = RollbackBacking::create(root.path(), witness.path(), 2 * 4096).unwrap();
    let f = b.open("a", true).unwrap();
    b.sync_dir("").unwrap();
    f.allocate_range(0, 8192).unwrap();
    assert_eq!(b.free_bytes().unwrap(), Some(0));
    assert!(f.allocate_range(8192, 1).is_err());
    drop((f, b));
    let b = RollbackBacking::open(root.path(), witness.path()).unwrap();
    assert_eq!(b.free_bytes().unwrap(), Some(0));
    let f = b.open("a", false).unwrap();
    for value in 1..5 {
        f.write_at(0, &[value; 8192]).unwrap();
        f.sync_data().unwrap();
    }
    f.punch_hole(0, 8192).unwrap();
    f.sync_data().unwrap();
    assert_eq!(b.free_bytes().unwrap(), Some(8192));
}

#[test]
fn corrupt_committed_data_and_conflicting_writers_are_refused() {
    use std::os::unix::fs::FileExt;
    let Some((root, witness)) = dirs() else {
        return;
    };
    let b = RollbackBacking::create(root.path(), witness.path(), 64 * 4096).unwrap();
    // The volume lock is held.
    refused(
        RollbackBacking::open(root.path(), witness.path()),
        io::ErrorKind::WouldBlock,
        "",
    );
    let f = b.open("a", true).unwrap();
    f.write_at(0, &[0x42; 4096]).unwrap();
    f.sync_data().unwrap();
    b.sync_dir("").unwrap();
    let arena = std::fs::OpenOptions::new()
        .write(true)
        .open(root.path().join("rollback.arena"))
        .unwrap();
    // Overwrite every arena page so the test does not depend on placement.
    for page in 0..128 {
        arena.write_all_at(&[0x24; 4096], page * 4096).unwrap();
    }
    assert!(f.read_at(0, &mut [0; 4096]).is_err());
    drop((f, b));
    refused(
        RollbackBacking::open(root.path(), witness.path()),
        io::ErrorKind::InvalidData,
        "rollback arena page authentication failed",
    );
}

#[test]
fn witness_must_be_independent_and_existing_authority_is_never_reenrolled() {
    let root = tempfile::tempdir().unwrap();
    let same_fs = tempfile::tempdir().unwrap();
    assert_eq!(
        RollbackBacking::create(root.path(), same_fs.path(), 4096)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    let Some(witness) = other_filesystem::tempdir(root.path()) else {
        return;
    };
    let b = RollbackBacking::create(root.path(), witness.path(), 4096).unwrap();
    drop(b);
    assert!(RollbackBacking::create(root.path(), witness.path(), 4096).is_err());
    let absent = witness.path().join("absent");
    assert!(RollbackBacking::open(root.path(), &absent).is_err());
    assert!(!absent.exists());
}

#[test]
fn full_page_punch_releases_a_short_final_page_only_after_sync() {
    let Some((root, witness)) = dirs() else {
        return;
    };
    let backing = RollbackBacking::create(root.path(), witness.path(), 4096).unwrap();
    let file = backing.open("short", true).unwrap();
    file.write_at(0, b"x").unwrap();
    file.sync_data().unwrap();
    file.read_at(u64::MAX, &mut []).unwrap();
    assert_eq!(
        file.read_at(1, &mut [0]).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );

    // A partial punch preserves its reservation even if all visible bytes are zero.
    file.punch_hole(0, 1).unwrap();
    file.sync_data().unwrap();
    assert_eq!(backing.free_bytes().unwrap(), Some(0));
    file.punch_hole(0, 4096).unwrap();
    assert_eq!(backing.free_bytes().unwrap(), Some(0));
    file.sync_data().unwrap();
    assert_eq!(file.len().unwrap(), 1);
    let mut byte = [1];
    file.read_at(0, &mut byte).unwrap();
    assert_eq!(byte, [0]);
    assert_eq!(backing.free_bytes().unwrap(), Some(4096));
    backing
        .open("next", true)
        .unwrap()
        .allocate_range(0, 1)
        .unwrap();
}

#[test]
fn sparse_punch_visits_reservations_including_unwritten_pages() {
    let Some((root, witness)) = dirs() else {
        return;
    };
    let backing = RollbackBacking::create(root.path(), witness.path(), 3 * 4096).unwrap();
    let file = backing.open("sparse", true).unwrap();
    let far = 1 << 30;
    file.write_at(0, &[5, 6]).unwrap();
    file.allocate_range(far / 2, 4096).unwrap();
    file.write_at(far, &[7, 8]).unwrap();
    file.sync_data().unwrap();
    file.punch_hole(1, far).unwrap();
    file.sync_data().unwrap();
    let mut bytes = [0; 2];
    file.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, [5, 0]);
    file.read_at(far, &mut bytes).unwrap();
    assert_eq!(bytes, [0, 8]);
    assert_eq!(backing.free_bytes().unwrap(), Some(4096));
}

#[test]
fn locking_requires_and_creates_a_file_in_the_rollback_namespace() {
    let Some((root, witness)) = dirs() else {
        return;
    };
    let backing = RollbackBacking::create(root.path(), witness.path(), 4096).unwrap();
    assert_eq!(
        backing.try_lock("sub/lock").err().unwrap().kind(),
        io::ErrorKind::NotFound
    );
    backing.create_dir_all("sub").unwrap();
    assert_eq!(
        backing.try_lock("sub").err().unwrap().kind(),
        io::ErrorKind::IsADirectory
    );
    let lock = backing.try_lock("sub/lock").unwrap();
    assert_eq!(backing.list("sub").unwrap(), ["lock"]);
    assert_eq!(backing.open("sub/lock", false).unwrap().len().unwrap(), 0);
    let conflict = backing.try_lock("sub/lock").err().unwrap();
    assert_eq!(conflict.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(conflict.to_string(), "sub/lock is held by another process");
    let volume_conflict = maki_backing::try_lock_volume(&backing, "sub/lock")
        .err()
        .unwrap();
    assert_eq!(
        volume_conflict.to_string(),
        maki_backing::VOLUME_ALREADY_ATTACHED
    );
    drop(lock);
    backing.try_lock("sub/lock").unwrap();
}

#[test]
fn namespace_lookups_distinguish_files_from_missing_ancestors() {
    let Some((root, witness)) = dirs() else {
        return;
    };
    let backing = RollbackBacking::create(root.path(), witness.path(), 4096).unwrap();
    assert_eq!(
        backing.create_dir_all("").unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    backing.create_dir_all("dir").unwrap();
    backing.open("dir/file", true).unwrap();
    assert_eq!(
        backing.list("dir/file").unwrap_err().kind(),
        io::ErrorKind::NotADirectory
    );
    for path in ["dir/file/child", "dir/file/missing/child"] {
        for error in [
            backing.exists(path).unwrap_err(),
            backing.list(path).unwrap_err(),
            backing.open(path, false).err().unwrap(),
            backing.open(path, true).err().unwrap(),
            backing.remove(path).unwrap_err(),
            backing.rename(path, "dir/target").unwrap_err(),
            backing.create_dir_all(path).unwrap_err(),
        ] {
            assert_eq!(error.kind(), io::ErrorKind::NotADirectory, "{path}");
        }
    }
    assert!(!backing.exists("dir/missing/child").unwrap());
    assert_eq!(
        backing.list("dir/missing/child").unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert!(backing.exists("dir/file").unwrap());
}
