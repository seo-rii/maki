//! A file opened through a [`FileBacking::read_only`] view refuses every
//! change, as [`Backing::is_read_only`] promises and as the read-only
//! rollback view's files do.
//!
//! The view refused namespace changes, but its files carried no read-only
//! state: a sync flushed whatever another writer had left dirty and
//! succeeded, and `set_owner` could change ownership through a read-only
//! descriptor. A write, a truncation, an allocation and a hole
//! punch failed with whatever the kernel answered for a read-only
//! descriptor (EBADF, EINVAL), not `ReadOnlyFilesystem`.
#![cfg(unix)]

use std::io;

use maki_backing::{Backing, FileBacking};

#[test]
fn every_change_through_a_read_only_file_is_refused_as_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let backing = FileBacking::new(dir.path()).unwrap();
    let written = backing.open("data", true).unwrap();
    written.write_at(0, b"original").unwrap();
    written.sync_data().unwrap();
    let owner = written.owner().unwrap().unwrap();

    let view = FileBacking::read_only(dir.path()).unwrap();
    assert!(view.is_read_only());
    let file = view.open("data", false).unwrap();
    let refused = |what: &str, result: io::Result<()>| match result {
        Ok(()) => panic!("{what} through a read-only view succeeded"),
        Err(error) => assert_eq!(
            error.kind(),
            io::ErrorKind::ReadOnlyFilesystem,
            "{what}: {error}"
        ),
    };
    refused("write_at", file.write_at(0, b"changed"));
    refused("set_len", file.set_len(2));
    refused("allocate_range", file.allocate_range(0, 4096));
    refused("punch_hole", file.punch_hole(0, 4));
    refused("sync_data", file.sync_data());
    refused("sync_all", file.sync_all());
    refused("set_owner", file.set_owner(owner));

    // Reads still work, and nothing changed.
    let mut bytes = [0; 8];
    file.read_at(0, &mut bytes).unwrap();
    assert_eq!(&bytes, b"original");
    assert_eq!(file.len().unwrap(), 8);
    assert_eq!(file.owner().unwrap(), Some(owner));
    assert_eq!(std::fs::read(dir.path().join("data")).unwrap(), b"original");

    // A writable view's file still does all of these.
    written.set_owner(owner).unwrap();
    written.allocate_range(0, 16).unwrap();
    written.sync_all().unwrap();
}

#[test]
#[cfg(target_os = "linux")]
fn review_read_only_open_reports_a_directory_like_a_writable_open() {
    let directory = tempfile::tempdir().unwrap();
    let writable = FileBacking::new(directory.path()).unwrap();
    writable.create_dir_all("dir").unwrap();
    let read = FileBacking::read_only(directory.path()).unwrap();
    let kind = io::ErrorKind::IsADirectory;
    assert_eq!(writable.open("dir", false).err().unwrap().kind(), kind);
    let open = read.open("dir", false).err().unwrap().kind();
    let lock = read.try_lock_shared_existing("dir").err().unwrap().kind();
    assert_eq!((open, lock), (kind, kind));
}
