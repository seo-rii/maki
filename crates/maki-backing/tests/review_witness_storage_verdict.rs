//! The kind of a `StateStore::handle` error is the authority's verdict: a
//! remote session stops for good on `WouldBlock` (conflict),
//! `PermissionDenied` (denial), `InvalidInput`/`InvalidData` (rejection)
//! and `NotFound`, and the witness server answers the first four as final
//! refusals. The state directory's own I/O reports the same kinds for
//! reasons that prove nothing about the record: EACCES/EPERM (an SELinux
//! denial, a file re-owned by configuration management) are
//! `PermissionDenied`, and `FileBacking` refuses a state file with a second
//! hard link (a backup's `cp -al`) or one that is not a regular file as
//! `InvalidInput`. Such a failure passed through unchanged, so a session
//! stopped on an authority that never changed and denied nothing, although
//! the store served the next request normally. It must fail its request
//! with a kind no caller takes as final.

#[path = "support/private_dir.rs"]
mod private_dir;

use std::io;
use std::sync::{Arc, Mutex};

use maki_backing::remote_witness::{
    Action, Phase, Record, Request, Role, SessionAuthorization, StateStore,
};
use maki_backing::{Backing, BackingFile, FileBacking, VolumeLock};
use private_dir::tempdir;

const ID: [u8; 16] = [1; 16];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Point {
    StateOpen,
    StateRead,
    TempOpen,
    TempWrite,
    TempSync,
    Rename,
    DirectorySync,
}

/// Points before the rename: the published state is unchanged and the store
/// serves the next request.
const BEFORE_RENAME: [Point; 5] = [
    Point::StateOpen,
    Point::StateRead,
    Point::TempOpen,
    Point::TempWrite,
    Point::TempSync,
];

type Slot = Arc<Mutex<Option<(Point, io::ErrorKind)>>>;

fn fail(slot: &Slot, point: Point) -> io::Result<()> {
    let mut slot = slot.lock().unwrap();
    match *slot {
        Some((at, kind)) if at == point => {
            *slot = None;
            Err(io::Error::new(kind, "injected state directory failure"))
        }
        _ => Ok(()),
    }
}

struct Faulty {
    inner: FileBacking,
    slot: Slot,
}

struct FaultyFile {
    inner: Arc<dyn BackingFile>,
    slot: Slot,
    state: bool,
    temporary: bool,
}

impl BackingFile for FaultyFile {
    fn read_at(&self, offset: u64, bytes: &mut [u8]) -> io::Result<()> {
        if self.state {
            fail(&self.slot, Point::StateRead)?;
        }
        self.inner.read_at(offset, bytes)
    }
    fn write_at(&self, offset: u64, bytes: &[u8]) -> io::Result<()> {
        if self.temporary {
            fail(&self.slot, Point::TempWrite)?;
        }
        self.inner.write_at(offset, bytes)
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }
    fn sync_data(&self) -> io::Result<()> {
        if self.temporary {
            fail(&self.slot, Point::TempSync)?;
        }
        self.inner.sync_data()
    }
}

impl Backing for Faulty {
    fn open(&self, path: &str, create: bool) -> io::Result<Arc<dyn BackingFile>> {
        if path == "remote.state" && !create {
            fail(&self.slot, Point::StateOpen)?;
        }
        if path == "remote.next" {
            fail(&self.slot, Point::TempOpen)?;
        }
        Ok(Arc::new(FaultyFile {
            inner: self.inner.open(path, create)?,
            slot: self.slot.clone(),
            state: path == "remote.state",
            temporary: path == "remote.next",
        }))
    }
    fn exists(&self, path: &str) -> io::Result<bool> {
        self.inner.exists(path)
    }
    fn remove(&self, path: &str) -> io::Result<()> {
        self.inner.remove(path)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        fail(&self.slot, Point::Rename)?;
        self.inner.rename(from, to)
    }
    fn create_dir_all(&self, path: &str) -> io::Result<()> {
        self.inner.create_dir_all(path)
    }
    fn list(&self, path: &str) -> io::Result<Vec<String>> {
        self.inner.list(path)
    }
    fn sync_dir(&self, path: &str) -> io::Result<()> {
        fail(&self.slot, Point::DirectorySync)?;
        self.inner.sync_dir(path)
    }
    fn try_lock(&self, path: &str) -> io::Result<Box<dyn VolumeLock>> {
        self.inner.try_lock(path)
    }
}

/// The kinds a remote session stops on (`stops_remote_session`).
fn final_answer(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::PermissionDenied
            | io::ErrorKind::InvalidData
            | io::ErrorKind::InvalidInput
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::NotFound
    )
}

fn inspection() -> Request {
    Request {
        authorization: None,
        operation_id: [0; 16],
        expected: None,
        action: Action::Inspect,
    }
}

/// The writer's claim of `current`. Deterministic keys are confined to
/// test fixtures; production keys are random.
fn claim(current: &Record, n: u8) -> Request {
    Request {
        authorization: Some(SessionAuthorization::from_bytes([n; 32])),
        operation_id: [n; 16],
        expected: Some(current.clone()),
        action: Action::Claim,
    }
}

fn store(dir: &std::path::Path) -> (Slot, StateStore, Record) {
    drop(StateStore::create(dir, ID).unwrap());
    let slot: Slot = Arc::new(Mutex::new(None));
    let mut store = StateStore::open_backing(Arc::new(Faulty {
        inner: FileBacking::new(dir).unwrap(),
        slot: slot.clone(),
    }))
    .unwrap();
    let before = store.handle(Role::Writer, &inspection()).unwrap();
    (slot, store, before)
}

const STORAGE_KINDS: [io::ErrorKind; 3] = [
    io::ErrorKind::PermissionDenied,
    io::ErrorKind::InvalidInput,
    io::ErrorKind::WouldBlock,
];

#[test]
fn a_state_directory_failure_is_never_answered_as_a_verdict() {
    for kind in STORAGE_KINDS {
        for point in BEFORE_RENAME {
            let dir = tempdir().unwrap();
            let (slot, mut store, before) = store(dir.path());
            let request = claim(&before, 1);
            *slot.lock().unwrap() = Some((point, kind));
            let error = store.handle(Role::Writer, &request).unwrap_err();
            assert!(
                !final_answer(error.kind()),
                "{point:?} {kind:?}: answered {:?} ({error})",
                error.kind()
            );
            assert_eq!(slot.lock().unwrap().take(), None, "{point:?} {kind:?}");
            // Nothing changed: the store serves the next request and applies
            // the exact retry once.
            assert_eq!(
                store.handle(Role::Writer, &inspection()).unwrap(),
                before,
                "{point:?} {kind:?}"
            );
            let claimed = store.handle(Role::Writer, &request).unwrap();
            assert_eq!(claimed.phase, Phase::Claimed, "{point:?} {kind:?}");
            assert_eq!(claimed.fence, 1, "{point:?} {kind:?}");
        }
        // After an attempted rename the outcome is unknown: the request is
        // answered so, and the handle stays refused until a reopen.
        for point in [Point::Rename, Point::DirectorySync] {
            let dir = tempdir().unwrap();
            let (slot, mut store, before) = store(dir.path());
            *slot.lock().unwrap() = Some((point, kind));
            let error = store.handle(Role::Writer, &claim(&before, 1)).unwrap_err();
            assert!(
                !final_answer(error.kind()),
                "{point:?} {kind:?}: answered {:?} ({error})",
                error.kind()
            );
            assert!(store.handle(Role::Writer, &inspection()).is_err());
        }
    }
}

/// The real refusal: a backup that hard-links the state directory while the
/// authority serves it.
#[cfg(unix)]
#[test]
fn a_second_hard_link_to_the_state_fails_only_its_request() {
    let dir = tempdir().unwrap();
    let mut store = StateStore::create(dir.path(), ID).unwrap();
    let before = store.handle(Role::Writer, &inspection()).unwrap();
    let backup = tempdir().unwrap();
    let link = backup.path().join("remote.state");
    std::fs::hard_link(dir.path().join("remote.state"), &link).unwrap();
    let error = store.handle(Role::Writer, &inspection()).unwrap_err();
    assert!(
        !final_answer(error.kind()),
        "answered {:?} ({error})",
        error.kind()
    );
    std::fs::remove_file(&link).unwrap();
    assert_eq!(store.handle(Role::Writer, &inspection()).unwrap(), before);
    assert_eq!(
        store
            .handle(Role::Writer, &claim(&before, 1))
            .unwrap()
            .fence,
        1
    );
}
