//! A manifest commit is proved fresh by the operation's own witness check,
//! made under the same state lock just before, and by the advance that ends
//! the commit (a compare-and-swap on the remote record). It does not ask the
//! remote witness again in between: each FLUSH paid one more Inspect round
//! trip under the lock that serializes the volume.
#![cfg(target_os = "linux")]

#[path = "support/private_dir.rs"]
mod private_dir;

use maki_backing::remote_witness::{Action, Record, Request, Role, Rpc, StateStore};
use maki_backing::{Backing, RollbackBacking};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};

struct CountingRpc {
    store: Arc<Mutex<StateStore>>,
    role: Role,
    inspects: AtomicUsize,
    advances: AtomicUsize,
    /// Hold the reply of the next Inspect until the test resumes it.
    pause_next_inspect: Mutex<Option<(Arc<Barrier>, Arc<Barrier>)>>,
    pause_armed: AtomicBool,
}
impl Rpc for CountingRpc {
    fn call(&self, request: &Request) -> io::Result<Record> {
        let record = self.store.lock().unwrap().handle(self.role, request)?;
        match request.action {
            Action::Inspect => {
                self.inspects.fetch_add(1, Ordering::SeqCst);
                if self.pause_armed.swap(false, Ordering::SeqCst) {
                    let (entered, resume) = self.pause_next_inspect.lock().unwrap().take().unwrap();
                    entered.wait();
                    resume.wait();
                }
            }
            Action::Advance { .. } => {
                self.advances.fetch_add(1, Ordering::SeqCst);
            }
            _ => (),
        }
        Ok(record)
    }
}
impl CountingRpc {
    fn reset(&self) {
        self.inspects.store(0, Ordering::SeqCst);
        self.advances.store(0, Ordering::SeqCst);
    }
    fn counts(&self) -> (usize, usize) {
        (
            self.inspects.load(Ordering::SeqCst),
            self.advances.load(Ordering::SeqCst),
        )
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

struct Fixture {
    root: tempfile::TempDir,
    _witness: tempfile::TempDir,
    writer: Arc<CountingRpc>,
    admin: Arc<CountingRpc>,
}
impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let witness = private_dir::tempdir().unwrap();
        let store = Arc::new(Mutex::new(
            StateStore::create(witness.path(), [3; 16]).unwrap(),
        ));
        let rpc = |role| {
            Arc::new(CountingRpc {
                store: store.clone(),
                role,
                inspects: AtomicUsize::new(0),
                advances: AtomicUsize::new(0),
                pause_next_inspect: Mutex::new(None),
                pause_armed: AtomicBool::new(false),
            })
        };
        Self {
            root,
            _witness: witness,
            writer: rpc(Role::Writer),
            admin: rpc(Role::Admin),
        }
    }
    fn create(&self) -> RollbackBacking {
        RollbackBacking::create_remote(self.root.path(), self.writer.clone(), 32 * 4096).unwrap()
    }
}

#[test]
fn a_committing_flush_asks_the_remote_witness_once_before_its_advance() {
    let f = Fixture::new();
    let backing = f.create();
    let file = backing.open("payload", true).unwrap();
    file.write_at(0, b"first").unwrap();

    f.writer.reset();
    file.sync_data().unwrap();
    assert_eq!(
        f.writer.counts(),
        (1, 1),
        "a committing sync_data: one Inspect by the operation, one Advance"
    );

    f.writer.reset();
    backing.sync_dir("").unwrap();
    assert_eq!(
        f.writer.counts(),
        (1, 1),
        "a committing sync_dir: one Inspect by the operation, one Advance"
    );

    f.writer.reset();
    file.write_at(4096, b"grows the reservation").unwrap();
    assert_eq!(
        f.writer.counts(),
        (1, 1),
        "a write that reserves a new page: one Inspect, one Advance"
    );

    f.writer.reset();
    file.sync_data().unwrap();
    assert_eq!(f.writer.counts(), (1, 1));

    // A flush with nothing to commit asks once and advances nothing.
    f.writer.reset();
    file.sync_data().unwrap();
    assert_eq!(f.writer.counts(), (1, 0));
}

#[test]
fn a_takeover_after_the_flush_check_still_fails_the_commit_and_stops_the_session() {
    let f = Fixture::new();
    let old = f.create();
    let file = old.open("payload", true).unwrap();
    file.write_at(0, b"committed").unwrap();
    file.sync_data().unwrap();
    old.sync_dir("").unwrap();
    file.write_at(0, b"stale!!!!").unwrap();

    let entered = Arc::new(Barrier::new(2));
    let resume = Arc::new(Barrier::new(2));
    *f.writer.pause_next_inspect.lock().unwrap() = Some((entered.clone(), resume.clone()));
    f.writer.pause_armed.store(true, Ordering::SeqCst);
    let worker = std::thread::spawn(move || {
        // Its freshness check passes; the takeover lands before the commit.
        let result = file.sync_data();
        (file, result)
    });
    entered.wait();
    let expected = inspect(f.admin.as_ref());
    let new = RollbackBacking::takeover_remote(f.root.path(), f.admin.clone(), &expected).unwrap();
    resume.wait();
    let (old_file, result) = worker.join().unwrap();

    result.expect_err("a revoked session must not acknowledge a flush");
    assert!(
        old.session_stopped().is_some(),
        "a refused advance stops the session for good"
    );
    assert!(old.check_freshness().is_err());
    assert!(old_file.read_at(0, &mut [0; 9]).is_err());

    let file = new.open("payload", false).unwrap();
    let mut bytes = [0; 9];
    file.read_at(0, &mut bytes).unwrap();
    assert_eq!(&bytes, b"committed");
}
