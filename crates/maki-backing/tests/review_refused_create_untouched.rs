//! A `volume create` that refuses its directories leaves them as it found
//! them. A backing root or witness directory that holds something else (a
//! plain volume's backing, another application's data) is refused before
//! any lock file is created in it, and a witness on the backing's
//! filesystem is refused before either directory is created.
#![cfg(target_os = "linux")]

#[path = "support/other_filesystem.rs"]
mod other_filesystem;

use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

use maki_backing::remote_witness::{CanonicalState, Record, Request, Role, Rpc};
use maki_backing::RollbackBacking;

const CAPACITY: u64 = 16 * 4096;

fn entries(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn a_local_create_refuses_an_occupied_backing_root_without_locking_it() {
    let root = tempfile::tempdir().unwrap();
    let Some(witness) = other_filesystem::tempdir(root.path()) else {
        return;
    };
    std::fs::write(root.path().join("data"), b"someone else's").unwrap();
    let error = RollbackBacking::create(root.path(), witness.path(), CAPACITY)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
    assert_eq!(entries(root.path()), ["data"]);
    assert!(entries(witness.path()).is_empty());
}

#[test]
fn a_local_create_refuses_an_occupied_witness_without_locking_the_root() {
    let root = tempfile::tempdir().unwrap();
    let Some(witness) = other_filesystem::tempdir(root.path()) else {
        return;
    };
    std::fs::write(witness.path().join("data"), b"someone else's").unwrap();
    let error = RollbackBacking::create(root.path(), witness.path(), CAPACITY)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
    assert!(entries(root.path()).is_empty());
    assert_eq!(entries(witness.path()), ["data"]);
}

#[test]
fn a_local_create_refuses_a_witness_on_the_backing_filesystem_before_creating_either() {
    let parent = tempfile::tempdir().unwrap();
    for (root, witness) in [
        ("root", "witness"),
        ("root", "root/witness"),
        ("witness/root", "witness"),
        ("new/root", "new/witness"),
    ] {
        let (root, witness) = (parent.path().join(root), parent.path().join(witness));
        let error = RollbackBacking::create(&root, &witness, CAPACITY)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        assert_eq!(
            error.to_string(),
            "rollback witness must be outside the backing tree on a different filesystem"
        );
        assert!(
            entries(parent.path()).is_empty(),
            "{} and {}",
            root.display(),
            witness.display()
        );
    }
}

struct Authority(Mutex<CanonicalState>);

impl Rpc for Authority {
    fn call(&self, request: &Request) -> io::Result<Record> {
        let mut state = self.0.lock().unwrap();
        let next = state.apply(Role::Writer, request)?;
        *state = next;
        Ok(state.record().clone())
    }
}

#[test]
fn a_remote_create_refuses_an_occupied_backing_root_without_locking_it() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("data"), b"someone else's").unwrap();
    let authority = Arc::new(Authority(Mutex::new(
        CanonicalState::initial([0x5a; 16]).unwrap(),
    )));
    let error = RollbackBacking::create_remote(root.path(), authority, CAPACITY)
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "remote enrollment requires an empty backing"
    );
    assert_eq!(entries(root.path()), ["data"]);
}
