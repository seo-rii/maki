//! What a held lock file is called.
//!
//! `Backing::try_lock` takes every exclusive lock file, not only a volume's:
//! the witness server's `remote.lock`, a local witness's `witness.lock`, a
//! remote root's operation and enrollment locks, `snapshot.lock`. Each
//! backing answered a held one with the fixed text `VOLUME_ALREADY_ATTACHED`,
//! so a second `maki-witness serve` on a state directory, or a `maki volume
//! gc` beside a takeover, told the operator that a volume was attached. The
//! backing now names the lock file, the callers word their own locks, and a
//! volume's own lock (`volume.lock`, a protected root's `rollback.lock`)
//! keeps the text SPEC §21 prescribes.

#[cfg(target_os = "linux")]
#[path = "support/other_filesystem.rs"]
mod other_filesystem;
#[path = "support/private_dir.rs"]
mod private_dir;

use std::io;

use maki_backing::{Backing, FileBacking, MemBacking};

fn held(result: io::Result<impl Sized>) -> String {
    match result {
        Ok(_) => panic!("the second holder must be refused"),
        Err(error) => {
            assert_eq!(error.kind(), io::ErrorKind::WouldBlock, "{error}");
            error.to_string()
        }
    }
}

#[test]
fn a_backing_names_the_held_lock_file_and_no_volume() {
    let dir = tempfile::tempdir().unwrap();
    let file = FileBacking::new(dir.path()).unwrap();
    let mem = MemBacking::new();
    let backings: [(&str, &dyn Backing); 2] = [("FileBacking", &file), ("MemBacking", &mem)];
    for (name, backing) in backings {
        let _first = backing.try_lock("snapshot.lock").unwrap();
        let text = held(backing.try_lock("snapshot.lock"));
        assert!(text.contains("snapshot.lock"), "{name}: {text}");
        assert!(!text.contains("VOLUME_ALREADY_ATTACHED"), "{name}: {text}");
    }
}

#[test]
fn a_second_witness_server_names_the_state_directory_lock() {
    use maki_backing::remote_witness::StateStore;
    let dir = private_dir::tempdir().unwrap();
    let _first = StateStore::create(dir.path(), [7; 16]).unwrap();
    for text in [
        held(StateStore::open(dir.path())),
        held(StateStore::create(dir.path(), [7; 16])),
    ] {
        assert!(text.contains("remote.lock"), "{text}");
        assert!(text.contains("witness"), "{text}");
        assert!(!text.contains("VOLUME_ALREADY_ATTACHED"), "{text}");
    }
}

#[test]
fn a_held_local_witness_names_its_lock() {
    use maki_backing::witness::FileWitness;
    let dir = tempfile::tempdir().unwrap();
    let _first = FileWitness::create(dir.path(), [7; 16], [1; 32]).unwrap();
    let text = held(FileWitness::open(dir.path()));
    assert!(text.contains("witness.lock"), "{text}");
    assert!(!text.contains("VOLUME_ALREADY_ATTACHED"), "{text}");
}

#[cfg(target_os = "linux")]
#[test]
fn a_running_remote_operation_names_the_operation_lock() {
    use maki_backing::remote_gc::OperationGuard;
    let dir = tempfile::tempdir().unwrap();
    let disk = FileBacking::new(dir.path()).unwrap();
    let second = FileBacking::new(dir.path()).unwrap();
    let _guard = OperationGuard::acquire(&disk).unwrap();
    let text = held(OperationGuard::acquire(&second));
    assert!(text.contains("remote.operation.lock"), "{text}");
    assert!(!text.contains("VOLUME_ALREADY_ATTACHED"), "{text}");
}

#[cfg(target_os = "linux")]
#[test]
fn a_second_attach_of_a_protected_volume_keeps_the_prescribed_text() {
    use maki_backing::RollbackBacking;
    let root = tempfile::tempdir().unwrap();
    let Some(witness) = other_filesystem::tempdir(root.path()) else {
        return;
    };
    let first = RollbackBacking::create(root.path(), witness.path(), 16 * 4096).unwrap();
    assert_eq!(
        held(RollbackBacking::open(root.path(), witness.path())),
        "VOLUME_ALREADY_ATTACHED"
    );
    drop(first);
    let _open = RollbackBacking::open(root.path(), witness.path()).unwrap();
    assert_eq!(
        held(RollbackBacking::open(root.path(), witness.path())),
        "VOLUME_ALREADY_ATTACHED"
    );
}

#[test]
fn the_volume_lock_helper_keeps_the_prescribed_text() {
    let backing = MemBacking::new();
    let _first = maki_backing::try_lock_volume(&backing, "volume.lock").unwrap();
    assert_eq!(
        held(maki_backing::try_lock_volume(&backing, "volume.lock")),
        "VOLUME_ALREADY_ATTACHED"
    );
}
