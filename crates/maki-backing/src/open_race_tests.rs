//! An entry removed, or replaced by a rename, between the `openat` that
//! opens it and the `fstat` that inspects it leaves the opened inode with
//! no name. That is no second link: the name is gone or names another file,
//! so the open looks again once. A name that is gone by then is missing; an
//! inode that has lost its name again fails the open with an error that
//! says neither, since the name may be gone or name yet another file.

use super::*;
use std::fs;
use std::io::Read;

/// Run `race` after every open of the calling thread's test, before the
/// inspection of what it opened.
fn between_open_and_inspection(race: impl FnMut() + 'static) {
    AFTER_OPEN.with(|hook| *hook.borrow_mut() = Some(Box::new(race)));
}

fn contents(mut file: File) -> Vec<u8> {
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    bytes
}

#[test]
fn an_entry_removed_after_its_open_is_missing_not_a_second_link() {
    let temp = tempfile::tempdir().unwrap();
    let directory = Directory::existing(temp.path()).unwrap();
    fs::write(temp.path().join("state"), b"old").unwrap();
    let path = temp.path().join("state");
    let mut removed = false;
    between_open_and_inspection(move || {
        if !removed {
            fs::remove_file(&path).unwrap();
            removed = true;
        }
    });
    let error = directory.open_file("state", false, true).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
}

#[test]
fn an_entry_replaced_after_its_open_is_opened_again() {
    let temp = tempfile::tempdir().unwrap();
    let directory = Directory::existing(temp.path()).unwrap();
    fs::write(temp.path().join("state"), b"old").unwrap();
    let (staged, path) = (temp.path().join("state.next"), temp.path().join("state"));
    let mut replaced = false;
    between_open_and_inspection(move || {
        if !replaced {
            fs::write(&staged, b"new").unwrap();
            fs::rename(&staged, &path).unwrap();
            replaced = true;
        }
    });
    let file = directory.open_file("state", false, true).unwrap();
    assert_eq!(contents(file), b"new");
}

#[test]
fn a_created_entry_removed_after_its_open_is_created_again() {
    let temp = tempfile::tempdir().unwrap();
    let directory = Directory::existing(temp.path()).unwrap();
    let path = temp.path().join("lock");
    let mut removed = false;
    between_open_and_inspection(move || {
        if !removed {
            fs::remove_file(&path).unwrap();
            removed = true;
        }
    });
    let file = directory.open_file("lock", true, true).unwrap();
    assert_eq!(file.metadata().unwrap().nlink(), 1);
    assert!(temp.path().join("lock").is_file());
}

#[test]
fn an_entry_replaced_after_every_open_is_neither_missing_nor_a_second_link() {
    let temp = tempfile::tempdir().unwrap();
    let directory = Directory::existing(temp.path()).unwrap();
    fs::write(temp.path().join("state"), b"old").unwrap();
    let (staged, path) = (temp.path().join("state.next"), temp.path().join("state"));
    between_open_and_inspection(move || {
        fs::write(&staged, b"new").unwrap();
        fs::rename(&staged, &path).unwrap();
    });
    let error = directory.open_file("state", false, true).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other, "{error}");
    assert!(temp.path().join("state").is_file());
}

#[test]
fn a_second_link_is_still_refused() {
    let temp = tempfile::tempdir().unwrap();
    let directory = Directory::existing(temp.path()).unwrap();
    fs::write(temp.path().join("state"), b"old").unwrap();
    fs::hard_link(temp.path().join("state"), temp.path().join("alias")).unwrap();
    let error = directory.open_file("state", false, true).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
}
