//! A remote rollback-protected backing root that is missing, is not a
//! directory, cannot be opened, or holds no format marker (an empty mount
//! point after a reboot) must be refused with the directory, its path, the
//! setting that names it and what to check, as a local root is
//! (`review_rollback_configured_dirs.rs`). Every remote open refused a root
//! it could not open with "rollback namespace entry not found", the error
//! for a name inside a namespace, whatever the system had said, and one
//! without its marker with the bare "No such file or directory". That is
//! the daemon's remote attach, `maki volume gc`, `takeover`, `restore` and
//! `resume-enrollment`, and the read-only view of `check` and `inspect`. A
//! restore's snapshot directory is a command argument, not `backing.root`,
//! and is named as what it is. Opening never creates the root.
#![cfg(target_os = "linux")]

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use maki_backing::remote_witness::{Action, Descriptor, Record, Request, Role, Rpc, StateStore};
use maki_backing::{MemBacking, ReadOnlyRollbackBacking, RollbackBacking};

const ROOT_KEY: &str = "backing.root";

struct Admin(Mutex<StateStore>);

impl Rpc for Admin {
    fn call(&self, request: &Request) -> io::Result<Record> {
        self.0.lock().unwrap().handle(Role::Admin, request)
    }
}

fn authority() -> Arc<Admin> {
    Arc::new(Admin(Mutex::new(
        StateStore::create_backing(Arc::new(MemBacking::new()), [0x5A; 16]).unwrap(),
    )))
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

/// What each remote open of an existing volume answers for `root`, by name.
fn refusals(root: &Path) -> Vec<(&'static str, io::Error)> {
    let mut refused = Vec::new();
    // A never-enrolled authority, which enrollment recovery asks for.
    let fresh = authority();
    let unenrolled = inspect(fresh.as_ref());
    refused.push((
        "recover_enrollment_remote",
        RollbackBacking::recover_enrollment_remote(root, fresh, 4096, &unenrolled)
            .err()
            .expect("recover_enrollment_remote must refuse"),
    ));
    // An enrolled one for the others: the root is refused before the
    // authority is asked anything that changes it.
    let enrolled = authority();
    let elsewhere = tempfile::tempdir().unwrap();
    drop(RollbackBacking::create_remote(elsewhere.path(), enrolled.clone(), 4096).unwrap());
    let record = inspect(enrolled.as_ref());
    refused.push((
        "open_remote",
        RollbackBacking::open_remote(root, enrolled.clone())
            .err()
            .expect("open_remote must refuse"),
    ));
    refused.push((
        "takeover_remote",
        RollbackBacking::takeover_remote(root, enrolled.clone(), &record)
            .err()
            .expect("takeover_remote must refuse"),
    ));
    refused.push((
        "collect_remote",
        RollbackBacking::collect_remote(root, enrolled.as_ref())
            .expect_err("collect_remote must refuse"),
    ));
    refused.push((
        "ReadOnlyRollbackBacking::open_remote",
        ReadOnlyRollbackBacking::open_remote(root, enrolled.clone())
            .err()
            .expect("the read-only open must refuse"),
    ));
    assert_eq!(
        inspect(enrolled.as_ref()),
        record,
        "a refusal changed the authority"
    );
    refused
}

fn assert_names(
    what: &str,
    error: &io::Error,
    path: &Path,
    directory: &str,
    kind: io::ErrorKind,
    check: &str,
) {
    let message = error.to_string();
    assert_eq!(error.kind(), kind, "{what}: {message}");
    assert!(
        message.contains(&path.display().to_string()),
        "{what}: {message}"
    );
    assert!(message.contains(directory), "{what}: {message}");
    assert!(message.contains(check), "{what}: {message}");
}

#[test]
fn a_missing_backing_root_is_named_with_its_setting_and_not_created() {
    let parent = tempfile::tempdir().unwrap();
    let root = parent.path().join("not-mounted");
    for (what, error) in refusals(&root) {
        assert_names(
            what,
            &error,
            &root,
            &format!("backing root {} (`{ROOT_KEY}`)", root.display()),
            io::ErrorKind::NotFound,
            "does not exist: check the configured path for a typo and that the filesystem \
             that holds it is mounted",
        );
        assert!(!root.exists(), "{what} created the backing root");
    }
}

#[test]
fn a_backing_root_that_is_a_file_is_named_with_its_setting() {
    let parent = tempfile::tempdir().unwrap();
    let root = parent.path().join("volume");
    std::fs::write(&root, b"").unwrap();
    for (what, error) in refusals(&root) {
        assert_names(
            what,
            &error,
            &root,
            &format!("`{ROOT_KEY}`"),
            io::ErrorKind::NotADirectory,
            "is not a directory",
        );
    }
}

/// An empty mount point: the directory exists and holds nothing. Enrollment
/// recovery, under an authority that was never activated, says that a
/// creation stopped there (AUD-172), and is left out.
#[test]
fn a_backing_root_without_its_format_marker_says_what_it_may_be() {
    let root = tempfile::tempdir().unwrap();
    for (what, error) in refusals(root.path()) {
        if what == "recover_enrollment_remote" {
            continue;
        }
        assert_names(
            what,
            &error,
            root.path(),
            &format!("`{ROOT_KEY}`"),
            io::ErrorKind::NotFound,
            "holds no remote rollback format marker (rollback.format)",
        );
        assert!(error.to_string().contains("mounted"), "{what}: {error}");
        assert_eq!(
            std::fs::read_dir(root.path()).unwrap().count(),
            0,
            "{what} wrote into the root"
        );
    }
}

/// Restores a directory's mode before it is removed.
struct Mode<'a>(&'a Path);

impl Drop for Mode<'_> {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o700));
    }
}

/// Root may search a mode-000 directory (CAP_DAC_OVERRIDE): only another
/// user is refused one.
fn refused_a_closed_directory() -> bool {
    let probe = tempfile::tempdir().unwrap();
    let closed = probe.path().join("closed");
    std::fs::create_dir(&closed).unwrap();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    let _mode = Mode(&closed);
    std::fs::read_dir(&closed).is_err()
}

#[test]
fn a_backing_root_this_user_may_not_reach_is_not_reported_missing() {
    if !refused_a_closed_directory() {
        eprintln!("needs a user that a mode-000 directory refuses (not root); skipping");
        return;
    }
    let parent = tempfile::tempdir().unwrap();
    let closed = parent.path().join("closed");
    let root = closed.join("volume");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    let _mode = Mode(&closed);
    for (what, error) in refusals(&root) {
        assert_names(
            what,
            &error,
            &root,
            &format!("`{ROOT_KEY}`"),
            io::ErrorKind::PermissionDenied,
            "check the owner and mode",
        );
    }
}

/// A volume enrolled at its authority, and a snapshot of it.
struct Volume {
    root: tempfile::TempDir,
    rpc: Arc<Admin>,
    source: Descriptor,
}

impl Volume {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let rpc = authority();
        let backing = RollbackBacking::create_remote(root.path(), rpc.clone(), 4096).unwrap();
        let snapshot = tempfile::tempdir().unwrap();
        let source = backing.snapshot_remote(snapshot.path()).unwrap();
        drop(backing);
        Self { root, rpc, source }
    }

    fn restore_from(&self, directory: &Path) -> io::Error {
        let before = inspect(self.rpc.as_ref());
        let error = RollbackBacking::restore_remote(
            self.root.path(),
            directory,
            &self.source,
            self.rpc.clone(),
            &before,
        )
        .err()
        .expect("the restore must refuse");
        assert_eq!(
            inspect(self.rpc.as_ref()),
            before,
            "a refused restore changed the authority"
        );
        error
    }
}

/// A restore names its snapshot directory as the snapshot directory, not
/// as `backing.root`, which is the other directory it opens.
#[test]
fn a_restore_names_a_snapshot_directory_it_cannot_use() {
    let volume = Volume::new();
    let parent = tempfile::tempdir().unwrap();
    let missing = parent.path().join("snapshot-001");
    let error = volume.restore_from(&missing);
    assert_names(
        "missing",
        &error,
        &missing,
        "the snapshot directory",
        io::ErrorKind::NotFound,
        "does not exist: check the path for a typo",
    );
    assert!(!error.to_string().contains(ROOT_KEY), "{error}");
    assert!(
        !missing.exists(),
        "the restore created the snapshot directory"
    );

    let empty = tempfile::tempdir().unwrap();
    let error = volume.restore_from(empty.path());
    assert_names(
        "empty",
        &error,
        empty.path(),
        "the snapshot directory",
        io::ErrorKind::NotFound,
        "holds no remote rollback format marker (rollback.format)",
    );
    assert!(!error.to_string().contains(ROOT_KEY), "{error}");
}

/// Control: the volume and its snapshot still open and restore.
#[test]
fn control_an_existing_root_and_snapshot_still_open() {
    let volume = Volume::new();
    drop(RollbackBacking::open_remote(volume.root.path(), volume.rpc.clone()).unwrap());
    drop(ReadOnlyRollbackBacking::open_remote(volume.root.path(), volume.rpc.clone()).unwrap());
    RollbackBacking::collect_remote(volume.root.path(), volume.rpc.as_ref()).unwrap();
}
