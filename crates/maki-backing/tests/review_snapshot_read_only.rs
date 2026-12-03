//! A snapshot of a detached remote-protected volume only reads it. It was
//! taken through a writable open: a claim at the authority, a new writer
//! namespace in the live backing root holding a full copy of the volume
//! (free space for a whole extra arena), its activation and release (a
//! higher fence, which an approved fence had to be inspected again for),
//! and every failure of a fork (an interruption between claim and
//! activation left the authority claimed until an administrator took it
//! over). It is now copied from the read-only view `check` and `volume
//! inspect` use: the authority's current generation, authenticated where
//! it is, under the root's operation lock and the namespace's lifetime lock
//! held shared, and the authority asked again before the descriptor is
//! returned. The authority and the live root are left as they were.
#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

use maki_backing::remote_witness::{
    Action, Phase, Record, Request, Role, Rpc, SessionAuthorization, StateStore,
};
use maki_backing::{Backing, MemBacking, ReadOnlyRollbackBacking, RollbackBacking};

struct Admin(Mutex<StateStore>);

impl Rpc for Admin {
    fn call(&self, request: &Request) -> io::Result<Record> {
        self.0.lock().unwrap().handle(Role::Admin, request)
    }
}

fn inspect(rpc: &dyn Rpc) -> Record {
    rpc.call(&Request {
        authorization: None,
        operation_id: *uuid::Uuid::new_v4().as_bytes(),
        expected: None,
        action: Action::Inspect,
    })
    .unwrap()
}

fn write(backing: &RollbackBacking, data: &[u8]) {
    let file = backing.open("payload", true).unwrap();
    file.write_at(0, data).unwrap();
    file.sync_data().unwrap();
    backing.sync_dir("").unwrap();
}

fn read(backing: &dyn Backing) -> Vec<u8> {
    let file = backing.open("payload", false).unwrap();
    let mut bytes = vec![0; file.len().unwrap() as usize];
    file.read_at(0, &mut bytes).unwrap();
    bytes
}

/// Every path below `root`, with the length of each file.
fn tree(root: &Path) -> BTreeSet<(String, u64)> {
    let mut found = BTreeSet::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let entry = entry.unwrap();
            let metadata = entry.metadata().unwrap();
            let name = entry
                .path()
                .strip_prefix(root)
                .unwrap()
                .display()
                .to_string();
            if metadata.is_dir() {
                pending.push(entry.path());
                found.insert((name, 0));
            } else {
                found.insert((name, metadata.len()));
            }
        }
    }
    found
}

/// A detached volume that holds `payload`.
struct Volume {
    root: tempfile::TempDir,
    rpc: Arc<Admin>,
}

impl Volume {
    fn new(payload: &[u8]) -> Self {
        let root = tempfile::tempdir().unwrap();
        let rpc = Arc::new(Admin(Mutex::new(
            StateStore::create_backing(Arc::new(MemBacking::new()), [0x5A; 16]).unwrap(),
        )));
        let backing = RollbackBacking::create_remote(root.path(), rpc.clone(), 4096).unwrap();
        write(&backing, payload);
        drop(backing);
        Self { root, rpc }
    }

    fn view(&self) -> io::Result<ReadOnlyRollbackBacking> {
        ReadOnlyRollbackBacking::open_remote(self.root.path(), self.rpc.clone())
    }
}

#[test]
fn a_snapshot_changes_neither_the_authority_nor_the_live_root() {
    let volume = Volume::new(b"snapshot");
    let record = inspect(volume.rpc.as_ref());
    let live = tree(volume.root.path());
    let destination = tempfile::tempdir().unwrap();
    let target = destination.path().join("snapshot-001");

    let view = volume.view().unwrap();
    let descriptor = view.snapshot_remote(&target).unwrap();
    drop(view);

    // The descriptor is the authority's current generation, which a claim
    // and release would have kept too; the fence did not move.
    assert_eq!(Some(&descriptor), record.current.as_ref());
    assert_eq!(inspect(volume.rpc.as_ref()), record);
    // No namespace was forked in the live root, and nothing in it changed.
    assert_eq!(tree(volume.root.path()), live);
    // The snapshot holds the generation, in the namespace its descriptor
    // names, and a restore reads it back.
    assert!(target
        .join(&descriptor.namespace)
        .join("rollback.manifest.0")
        .is_file());
    let mut newer = RollbackBacking::open_remote(volume.root.path(), volume.rpc.clone()).unwrap();
    write(&newer, b"latest!!");
    drop(newer);
    let before = inspect(volume.rpc.as_ref());
    newer = RollbackBacking::restore_remote(
        volume.root.path(),
        &target,
        &descriptor,
        volume.rpc.clone(),
        &before,
    )
    .unwrap();
    assert_eq!(read(&newer), b"snapshot");
}

/// A snapshot refuses a volume its writer holds, as the claim it sent did:
/// on this host the view cannot take the writer's lock, and an authority
/// that is claimed (a writer elsewhere, or one that stopped without
/// releasing it) is refused before the destination is created.
#[test]
fn a_snapshot_refuses_a_claimed_authority_and_creates_nothing() {
    let volume = Volume::new(b"snapshot");
    let destination = tempfile::tempdir().unwrap();
    let target = destination.path().join("snapshot-001");

    let writer = RollbackBacking::open_remote(volume.root.path(), volume.rpc.clone()).unwrap();
    assert!(volume.view().is_err(), "a live writer's volume was opened");
    drop(writer);

    let view = volume.view().unwrap();
    let released = inspect(volume.rpc.as_ref());
    let claimed = volume
        .rpc
        .call(&Request {
            authorization: Some(SessionAuthorization::generate().unwrap()),
            operation_id: *uuid::Uuid::new_v4().as_bytes(),
            expected: Some(released),
            action: Action::Claim,
        })
        .unwrap();
    assert_eq!(claimed.phase, Phase::Claimed);
    // The view's own record is released: the authority is asked first.
    let error = view.snapshot_remote(&target).unwrap_err();
    assert!(error.to_string().contains("changed"), "{error}");
    assert!(
        !target.exists(),
        "a refused snapshot created its destination"
    );
    assert_eq!(inspect(volume.rpc.as_ref()), claimed);

    // A view opened while the authority is claimed refuses it too.
    let view = volume.view().unwrap();
    let error = view.snapshot_remote(&target).unwrap_err();
    assert!(error.to_string().contains("not released"), "{error}");
    assert!(
        !target.exists(),
        "a refused snapshot created its destination"
    );
    assert_eq!(inspect(volume.rpc.as_ref()), claimed);
}

/// An authority that claims a writer on its `at`-th inspection, before it
/// answers it.
struct Racing {
    inner: Arc<Admin>,
    inspections: Mutex<u32>,
    at: u32,
}

impl Rpc for Racing {
    fn call(&self, request: &Request) -> io::Result<Record> {
        if matches!(request.action, Action::Inspect) {
            let mut seen = self.inspections.lock().unwrap();
            *seen += 1;
            if *seen == self.at {
                let current = inspect(self.inner.as_ref());
                self.inner.call(&Request {
                    authorization: Some(SessionAuthorization::generate().unwrap()),
                    operation_id: *uuid::Uuid::new_v4().as_bytes(),
                    expected: Some(current),
                    action: Action::Claim,
                })?;
            }
        }
        self.inner.call(request)
    }
}

/// The authority is asked again once the copy is durable: a record that
/// changed while the snapshot was copied is not reported as its source.
#[test]
fn a_snapshot_whose_authority_changed_meanwhile_is_refused() {
    let volume = Volume::new(b"snapshot");
    let destination = tempfile::tempdir().unwrap();
    let target = destination.path().join("snapshot-001");
    // The open inspects twice and the snapshot once before it copies: the
    // fourth inspection is the one after the copy.
    let racing = Arc::new(Racing {
        inner: volume.rpc.clone(),
        inspections: Mutex::new(0),
        at: 4,
    });
    let view = ReadOnlyRollbackBacking::open_remote(volume.root.path(), racing.clone()).unwrap();
    let error = view.snapshot_remote(&target).unwrap_err();
    assert!(error.to_string().contains("changed"), "{error}");
    assert_eq!(*racing.inspections.lock().unwrap(), 4);
    assert!(!target.join("snapshot.json").exists());
}
