#[path = "support/private_dir.rs"]
mod private_dir;

use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

use maki_backing::remote_witness::{
    namespace, Action, Descriptor, Phase, Record, Request, Role, StateStore,
};
use maki_backing::witness::Anchor;
use maki_backing::{Backing, BackingFile, FileBacking, VolumeLock};
use private_dir::tempdir;

const ID: [u8; 16] = [1; 16];
fn op(n: u8, current: &Record, action: Action) -> Request {
    Request {
        authorization: test_authorization([n; 16], Some(current), &action),
        operation_id: [n; 16],
        expected: Some(current.clone()),
        action,
    }
}
fn inspect(store: &mut StateStore) -> Record {
    store
        .handle(
            Role::Writer,
            &Request {
                authorization: None,
                operation_id: [0; 16],
                expected: None,
                action: Action::Inspect,
            },
        )
        .unwrap()
}
fn claim(store: &mut StateStore, n: u8) -> Record {
    let old = inspect(store);
    store
        .handle(Role::Writer, &op(n, &old, Action::Claim))
        .unwrap()
}
fn activate(store: &mut StateStore, n: u8, claimed: &Record) -> Record {
    let old = claimed.current.as_ref();
    let descriptor = Descriptor {
        anchor: old.map(|d| d.anchor.clone()).unwrap_or(Anchor {
            identity: ID,
            generation: 0,
            root: [3; 32],
        }),
        epoch: old.map(|d| d.epoch).unwrap_or(0),
        namespace: namespace(claimed.fence, claimed.session),
    };
    store
        .handle(
            Role::Writer,
            &op(n, claimed, Action::Activate { descriptor }),
        )
        .unwrap()
}
fn active(store: &mut StateStore) -> Record {
    let claimed = claim(store, 1);
    activate(store, 2, &claimed)
}

// Deterministic keys are confined to these protocol fixtures. Production keys
// are random and cannot be derived from the public operation/session ids.
fn test_authorization(
    id: [u8; 16],
    expected: Option<&maki_backing::remote_witness::Record>,
    action: &Action,
) -> Option<maki_backing::remote_witness::SessionAuthorization> {
    if *action == Action::Inspect {
        return None;
    }
    let session = if matches!(
        action,
        Action::Claim | Action::Takeover | Action::RecoverEnrollment | Action::ClaimRestore { .. }
    ) {
        id
    } else {
        expected.map_or(id, |record| record.session)
    };
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(&session);
    bytes[16..].copy_from_slice(&session);
    Some(maki_backing::remote_witness::SessionAuthorization::from_bytes(bytes))
}

#[test]
fn explicit_enrollment_and_missing_state_fail_closed() {
    let dir = tempdir().unwrap();
    assert!(StateStore::open(dir.path()).is_err());
    let mut store = StateStore::create(dir.path(), ID).unwrap();
    let current = inspect(&mut store);
    assert_eq!(current.identity, ID);
    assert_eq!(current.phase, Phase::Released);
    assert!(current.current.is_none());
    drop(store);
    assert!(StateStore::create(dir.path(), ID).is_err());
    assert!(StateStore::create(&dir.path().join("nil"), [0; 16]).is_err());
    assert_eq!(inspect(&mut StateStore::open(dir.path()).unwrap()), current);
}

#[test]
fn claim_activate_advance_release_reopen_preserves_freshness() {
    let dir = tempdir().unwrap();
    let mut store = StateStore::create(dir.path(), ID).unwrap();
    let current = active(&mut store);
    assert_eq!(current.fence, 1);
    let advance = op(
        3,
        &current,
        Action::Advance {
            anchor: Anchor {
                identity: ID,
                generation: 1,
                root: [4; 32],
            },
        },
    );
    let newer = store.handle(Role::Writer, &advance).unwrap();
    let released = store
        .handle(Role::Writer, &op(4, &newer, Action::Release))
        .unwrap();
    drop(store);
    let mut store = StateStore::open(dir.path()).unwrap();
    assert_eq!(inspect(&mut store), released);
    let claimed = claim(&mut store, 5);
    assert_eq!(claimed.fence, 2);
    let reopened = activate(&mut store, 6, &claimed);
    assert_ne!(
        reopened.current.as_ref().unwrap().namespace,
        current.current.as_ref().unwrap().namespace
    );
    assert_eq!(
        reopened.current.unwrap().anchor,
        newer.current.unwrap().anchor
    );
}

#[test]
fn active_writer_blocks_normal_claim_and_all_stale_mutations() {
    let dir = tempdir().unwrap();
    let mut store = StateStore::create(dir.path(), ID).unwrap();
    let old = active(&mut store);
    assert!(store
        .handle(Role::Writer, &op(3, &old, Action::Claim))
        .is_err());
    assert!(store
        .handle(Role::Writer, &op(3, &old, Action::Takeover))
        .is_err());
    let claimed = store
        .handle(Role::Admin, &op(3, &old, Action::Takeover))
        .unwrap();
    let new = activate(&mut store, 4, &claimed);
    for action in [
        Action::Release,
        Action::Advance {
            anchor: Anchor {
                identity: ID,
                generation: 1,
                root: [5; 32],
            },
        },
        Action::Takeover,
    ] {
        assert!(store.handle(Role::Admin, &op(5, &old, action)).is_err());
        assert_eq!(inspect(&mut store), new);
    }
}

#[test]
fn lost_response_exact_retry_survives_restart_but_operation_id_reuse_fails() {
    let dir = tempdir().unwrap();
    let mut store = StateStore::create(dir.path(), ID).unwrap();
    let prior = inspect(&mut store);
    let request = op(1, &prior, Action::Claim);
    let result = store.handle(Role::Writer, &request).unwrap();
    assert_eq!(store.handle(Role::Writer, &request).unwrap(), result);
    drop(store);
    let mut store = StateStore::open(dir.path()).unwrap();
    assert_eq!(store.handle(Role::Writer, &request).unwrap(), result);
    let changed = op(1, &result, Action::Release);
    assert!(store.handle(Role::Writer, &changed).is_err());
    assert_eq!(inspect(&mut store), result);
}

#[test]
fn restore_requires_admin_and_advances_epoch_and_current_generation() {
    let dir = tempdir().unwrap();
    let mut store = StateStore::create(dir.path(), ID).unwrap();
    let first = active(&mut store);
    let source = first.current.clone().unwrap();
    let current = store
        .handle(
            Role::Writer,
            &op(
                3,
                &first,
                Action::Advance {
                    anchor: Anchor {
                        identity: ID,
                        generation: 1,
                        root: [4; 32],
                    },
                },
            ),
        )
        .unwrap();
    let request = op(
        4,
        &current,
        Action::ClaimRestore {
            source: source.clone(),
        },
    );
    assert!(store.handle(Role::Writer, &request).is_err());
    let claimed = store.handle(Role::Admin, &request).unwrap();
    assert_eq!(claimed.restore_source, Some(source));
    assert_eq!(claimed.current, current.current);
    let descriptor = Descriptor {
        anchor: Anchor {
            identity: ID,
            generation: 2,
            root: [7; 32],
        },
        epoch: 1,
        namespace: namespace(claimed.fence, claimed.session),
    };
    let request = op(5, &claimed, Action::Activate { descriptor });
    assert!(store.handle(Role::Writer, &request).is_err());
    let restored = store.handle(Role::Admin, &request).unwrap();
    assert_eq!(restored.current.as_ref().unwrap().epoch, 1);
    assert_eq!(restored.current.as_ref().unwrap().anchor.generation, 2);
    // Role checks precede successful-operation replay too.
    assert!(store.handle(Role::Writer, &request).is_err());
    assert!(store
        .handle(Role::Admin, &op(6, &current, Action::Release))
        .is_err());
    assert_eq!(inspect(&mut store), restored);
}

#[test]
fn restore_wrong_identity_future_source_and_unclaimed_activation_rejected() {
    let dir = tempdir().unwrap();
    let mut store = StateStore::create(dir.path(), ID).unwrap();
    let first = active(&mut store);
    // Generation 1 over epoch 0, so that a source with a later epoch can be
    // a valid descriptor (its epoch at most its generation) and reaches the
    // restore rule.
    let current = store
        .handle(
            Role::Writer,
            &op(
                3,
                &first,
                Action::Advance {
                    anchor: Anchor {
                        identity: ID,
                        generation: 1,
                        root: [4; 32],
                    },
                },
            ),
        )
        .unwrap();
    for field in 0..4 {
        let mut source = current.current.clone().unwrap();
        match field {
            0 => source.anchor.identity = [8; 16],
            1 => source.anchor.generation += 1,
            2 => source.epoch += 1,
            // A namespace of a fence the authority has not handed out yet.
            _ => source.namespace = namespace(current.fence + 1, [9; 16]),
        }
        refused(
            store.handle(
                Role::Admin,
                &op(4, &current, Action::ClaimRestore { source }),
            ),
            "restore source is not an earlier descriptor of this volume",
        );
        assert_eq!(inspect(&mut store), current);
    }
    refused(
        store.handle(
            Role::Admin,
            &op(
                5,
                &current,
                Action::Activate {
                    descriptor: current.current.clone().unwrap(),
                },
            ),
        ),
        "activation requires an outstanding claim",
    );
    assert_eq!(inspect(&mut store), current);
}

/// `result` is the refusal of a request the authority's monotonicity rules
/// forbid: an invalid-input error with `message`, never a comparison,
/// authorization or role failure that would also refuse it.
fn refused(result: io::Result<Record>, message: &str) {
    match result {
        Ok(record) => panic!("accepted: {record:?}"),
        Err(error) => {
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
            assert_eq!(error.to_string(), message);
        }
    }
}

/// An advance against the current record, with the session's authorization,
/// that names anything but this volume's next generation is refused, and
/// the authority still names the root it named before.
#[test]
fn advance_requires_this_volume_and_exactly_the_next_generation() {
    let dir = tempdir().unwrap();
    let mut store = StateStore::create(dir.path(), ID).unwrap();
    let first = active(&mut store);
    let anchor = |identity, generation, root| Anchor {
        identity,
        generation,
        root: [root; 32],
    };
    let current = store
        .handle(
            Role::Writer,
            &op(
                3,
                &first,
                Action::Advance {
                    anchor: anchor(ID, 1, 4),
                },
            ),
        )
        .unwrap();
    for (n, anchor) in [
        // The current generation again, under another root.
        (4, anchor(ID, 1, 5)),
        // An earlier one.
        (5, anchor(ID, 0, 3)),
        // A skipped one.
        (6, anchor(ID, 3, 6)),
        // The right generation of another volume.
        (7, anchor([8; 16], 2, 7)),
    ] {
        refused(
            store.handle(Role::Writer, &op(n, &current, Action::Advance { anchor })),
            "advance must increment current volume generation exactly once",
        );
        assert_eq!(inspect(&mut store), current);
    }
    // The same request with the next generation is accepted: the refusals
    // above were the generation rule's, not the session's or the record's.
    let next = store
        .handle(
            Role::Writer,
            &op(
                8,
                &current,
                Action::Advance {
                    anchor: anchor(ID, 2, 8),
                },
            ),
        )
        .unwrap();
    assert_eq!(next.current.unwrap().anchor, anchor(ID, 2, 8));
}

/// A restore activation must advance both the generation and the epoch by
/// exactly one; any other counters are refused and the claim stays.
#[test]
fn restore_activation_requires_exactly_the_next_generation_and_epoch() {
    let dir = tempdir().unwrap();
    let mut store = StateStore::create(dir.path(), ID).unwrap();
    let first = active(&mut store);
    let source = first.current.clone().unwrap();
    let current = store
        .handle(
            Role::Writer,
            &op(
                3,
                &first,
                Action::Advance {
                    anchor: Anchor {
                        identity: ID,
                        generation: 1,
                        root: [4; 32],
                    },
                },
            ),
        )
        .unwrap();
    let claimed = store
        .handle(
            Role::Admin,
            &op(4, &current, Action::ClaimRestore { source }),
        )
        .unwrap();
    assert_eq!(claimed.phase, Phase::RestoreClaimed);
    let descriptor = |generation, epoch| Descriptor {
        anchor: Anchor {
            identity: ID,
            generation,
            root: [7; 32],
        },
        epoch,
        namespace: namespace(claimed.fence, claimed.session),
    };
    // Current generation 1 and epoch 0: the successor is (2, 1).
    for (n, (generation, epoch)) in [(5, (3, 1)), (6, (1, 1)), (7, (2, 0)), (8, (2, 2))] {
        refused(
            store.handle(
                Role::Admin,
                &op(
                    n,
                    &claimed,
                    Action::Activate {
                        descriptor: descriptor(generation, epoch),
                    },
                ),
            ),
            "restore must advance current generation and epoch exactly once",
        );
        assert_eq!(inspect(&mut store), claimed);
    }
    let restored = store
        .handle(
            Role::Admin,
            &op(
                9,
                &claimed,
                Action::Activate {
                    descriptor: descriptor(2, 1),
                },
            ),
        )
        .unwrap();
    assert_eq!(restored.current, Some(descriptor(2, 1)));
}

#[test]
fn activation_cannot_reuse_namespace_or_change_anchor_on_normal_claim() {
    let dir = tempdir().unwrap();
    let mut store = StateStore::create(dir.path(), ID).unwrap();
    let initial = active(&mut store);
    let claimed = store
        .handle(Role::Admin, &op(3, &initial, Action::Takeover))
        .unwrap();
    for field in 0..5 {
        let mut descriptor = initial.current.clone().unwrap();
        descriptor.namespace = namespace(claimed.fence, claimed.session);
        match field {
            0 => descriptor.namespace = initial.current.as_ref().unwrap().namespace.clone(),
            1 => descriptor.anchor.root = [9; 32],
            2 => descriptor.anchor.generation += 1,
            3 => descriptor.epoch += 1,
            _ => descriptor.anchor.identity = [9; 16],
        }
        assert!(store
            .handle(
                Role::Writer,
                &op(4, &claimed, Action::Activate { descriptor })
            )
            .is_err());
        assert_eq!(inspect(&mut store), claimed);
    }
}

#[test]
fn mutation_requires_nonzero_id_and_exact_full_expected_record() {
    let dir = tempdir().unwrap();
    let mut store = StateStore::create(dir.path(), ID).unwrap();
    let current = inspect(&mut store);
    for request in [
        Request {
            authorization: None,
            operation_id: [1; 16],
            expected: None,
            action: Action::Claim,
        },
        op(0, &current, Action::Claim),
    ] {
        assert!(store.handle(Role::Writer, &request).is_err());
    }
    let mut request = op(1, &current, Action::Claim);
    request.expected.as_mut().unwrap().last_operation = [2; 16];
    assert!(store.handle(Role::Writer, &request).is_err());
    assert_eq!(inspect(&mut store), current);
}

#[test]
fn corrupt_truncated_and_noncanonical_store_are_rejected() {
    for damage in 0..3 {
        let dir = tempdir().unwrap();
        drop(StateStore::create(dir.path(), ID).unwrap());
        let path = dir.path().join("remote.state");
        let mut bytes = std::fs::read(&path).unwrap();
        match damage {
            0 => bytes[0] ^= 1,
            1 => {
                bytes.pop();
            }
            _ => bytes.extend_from_slice(b" "),
        }
        std::fs::write(path, bytes).unwrap();
        assert!(StateStore::open(dir.path()).is_err());
    }
}

#[test]
fn external_state_change_permanently_poisons_open_handle() {
    let dir = tempdir().unwrap();
    let mut store = StateStore::create(dir.path(), ID).unwrap();
    let path = dir.path().join("remote.state");
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"corrupt").unwrap();
    let request = Request {
        authorization: None,
        operation_id: [0; 16],
        expected: None,
        action: Action::Inspect,
    };
    assert!(store.handle(Role::Writer, &request).is_err());
    std::fs::write(path, bytes).unwrap();
    assert!(store.handle(Role::Writer, &request).is_err());
}

/// Every request compares the published file with the state the handle
/// published. A complete, checksummed earlier state put back under the lock
/// (a restored backup of the directory) is an external change: it poisons
/// the handle for good, also once the newer bytes are back.
#[test]
fn an_earlier_valid_state_put_back_while_locked_poisons_permanently() {
    let dir = tempdir().unwrap();
    let mut store = StateStore::create(dir.path(), ID).unwrap();
    let path = dir.path().join("remote.state");
    let earlier = std::fs::read(&path).unwrap();
    let claimed = claim(&mut store, 1);
    let newer = std::fs::read(&path).unwrap();
    assert_ne!(earlier, newer);
    std::fs::write(&path, &earlier).unwrap();
    let error = store
        .handle(Role::Writer, &op(2, &claimed, Action::Release))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(store.is_poisoned());
    std::fs::write(&path, &newer).unwrap();
    assert!(store
        .handle(Role::Writer, &op(2, &claimed, Action::Release))
        .is_err());
}

/// The same record under another, correctly checksummed encoding is not the
/// published state either: the authority writes only canonical bytes, so
/// anything else in the file was put there by someone else.
#[test]
fn the_same_record_reencoded_while_locked_poisons_permanently() {
    use sha2::{Digest, Sha256};
    let dir = tempdir().unwrap();
    let mut store = StateStore::create(dir.path(), ID).unwrap();
    let before = inspect(&mut store);
    let path = dir.path().join("remote.state");
    let bytes = std::fs::read(&path).unwrap();
    let body = &bytes[12..bytes.len() - 32];
    let value: serde_json::Value = serde_json::from_slice(body).unwrap();
    let pretty = serde_json::to_vec_pretty(&value).unwrap();
    assert_ne!(pretty, body);
    let mut rewritten = bytes[..8].to_vec();
    rewritten.extend_from_slice(&(pretty.len() as u32).to_le_bytes());
    rewritten.extend_from_slice(&pretty);
    let checksum = Sha256::new()
        .chain_update(b"maki-remote-witness-state-v2\0")
        .chain_update(&rewritten)
        .finalize();
    rewritten.extend_from_slice(&checksum);
    std::fs::write(&path, &rewritten).unwrap();
    let error = store
        .handle(Role::Writer, &op(1, &before, Action::Claim))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(store.is_poisoned());
    std::fs::write(&path, &bytes).unwrap();
    assert!(store
        .handle(Role::Writer, &op(1, &before, Action::Claim))
        .is_err());
}

#[test]
fn independent_service_processes_cannot_share_one_authority_lock() {
    let dir = tempdir().unwrap();
    let store = StateStore::create(dir.path(), ID).unwrap();
    assert_eq!(
        StateStore::open(dir.path()).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(store);
    assert!(StateStore::open(dir.path()).is_ok());
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    /// Opening the published state for reading fails (EMFILE, ENOMEM).
    StateOpen,
    /// Reading the published state fails (a transient EIO).
    StateRead,
    /// Opening `remote.next` fails (EMFILE from a connection flood).
    TempOpen,
    /// Writing `remote.next` fails after half of the bytes reached it.
    TempWrite,
    TempSync,
    Rename,
    DirectorySync,
}
struct FaultBacking {
    inner: FileBacking,
    fault: Arc<Mutex<Option<Fault>>>,
}
struct FaultFile {
    inner: Arc<dyn BackingFile>,
    fault: Arc<Mutex<Option<Fault>>>,
    temporary: bool,
    state: bool,
}
fn fail(fault: &Mutex<Option<Fault>>, point: Fault) -> io::Result<()> {
    let mut slot = fault.lock().unwrap();
    if *slot == Some(point) {
        *slot = None;
        Err(io::Error::other("injected witness persistence failure"))
    } else {
        Ok(())
    }
}
impl BackingFile for FaultFile {
    fn read_at(&self, o: u64, b: &mut [u8]) -> io::Result<()> {
        if self.state {
            fail(&self.fault, Fault::StateRead)?;
        }
        self.inner.read_at(o, b)
    }
    fn write_at(&self, o: u64, b: &[u8]) -> io::Result<()> {
        if self.temporary {
            if let Err(error) = fail(&self.fault, Fault::TempWrite) {
                // A failed write can still leave a prefix in the file.
                self.inner.write_at(o, &b[..b.len() / 2])?;
                return Err(error);
            }
        }
        self.inner.write_at(o, b)
    }
    fn set_len(&self, n: u64) -> io::Result<()> {
        self.inner.set_len(n)
    }
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }
    fn sync_data(&self) -> io::Result<()> {
        if self.temporary {
            fail(&self.fault, Fault::TempSync)?;
        }
        self.inner.sync_data()
    }
}
impl Backing for FaultBacking {
    fn open(&self, p: &str, c: bool) -> io::Result<Arc<dyn BackingFile>> {
        if p == "remote.state" && !c {
            fail(&self.fault, Fault::StateOpen)?;
        }
        if p == "remote.next" {
            fail(&self.fault, Fault::TempOpen)?;
        }
        Ok(Arc::new(FaultFile {
            inner: self.inner.open(p, c)?,
            fault: self.fault.clone(),
            temporary: p == "remote.next",
            state: p == "remote.state",
        }))
    }
    fn exists(&self, p: &str) -> io::Result<bool> {
        self.inner.exists(p)
    }
    fn remove(&self, p: &str) -> io::Result<()> {
        self.inner.remove(p)
    }
    fn rename(&self, a: &str, b: &str) -> io::Result<()> {
        fail(&self.fault, Fault::Rename)?;
        self.inner.rename(a, b)
    }
    fn create_dir_all(&self, p: &str) -> io::Result<()> {
        self.inner.create_dir_all(p)
    }
    fn list(&self, p: &str) -> io::Result<Vec<String>> {
        self.inner.list(p)
    }
    fn sync_dir(&self, p: &str) -> io::Result<()> {
        fail(&self.fault, Fault::DirectorySync)?;
        self.inner.sync_dir(p)
    }
    fn try_lock(&self, p: &str) -> io::Result<Box<dyn VolumeLock>> {
        self.inner.try_lock(p)
    }
}

/// The pre-rename steps of a publication: each leaves `remote.state` as it
/// was published.
const BEFORE_RENAME: [Fault; 3] = [Fault::TempOpen, Fault::TempWrite, Fault::TempSync];

/// Open an enrolled authority through `FaultBacking`, returning its
/// published state's bytes and record.
fn faulty_store(dir: &Path) -> (Arc<FaultBacking>, StateStore, Vec<u8>, Record) {
    drop(StateStore::create(dir, ID).unwrap());
    let backing = Arc::new(FaultBacking {
        inner: FileBacking::new(dir).unwrap(),
        fault: Arc::new(Mutex::new(None)),
    });
    let mut store = StateStore::open_backing(backing.clone()).unwrap();
    let before = inspect(&mut store);
    let published = std::fs::read(dir.join("remote.state")).unwrap();
    (backing, store, published, before)
}

/// Once the rename of `remote.next` over `remote.state` has been attempted,
/// the published state may be either one: a failed rename can still have
/// happened, and after a failed directory sync the new name is visible but
/// may not survive a power loss. The handle refuses every request until a
/// reopen re-publishes whichever state it reads. A failure before the
/// rename leaves the published state unchanged and refuses only its request
/// (`a_publication_failure_before_the_rename_refuses_only_that_request`).
#[test]
fn an_uncertain_publication_poisons_and_reopen_resolves_exact_old_or_new() {
    for point in [Fault::Rename, Fault::DirectorySync] {
        let dir = tempdir().unwrap();
        let (backing, mut store, _, before) = faulty_store(dir.path());
        let request = op(1, &before, Action::Claim);
        *backing.fault.lock().unwrap() = Some(point);
        assert!(store.handle(Role::Writer, &request).is_err(), "{point:?}");
        for _ in 0..2 {
            assert!(store
                .handle(
                    Role::Writer,
                    &Request {
                        authorization: None,
                        operation_id: [0; 16],
                        expected: None,
                        action: Action::Inspect
                    }
                )
                .is_err());
        }
        drop(store);
        let mut reopened = StateStore::open(dir.path()).unwrap();
        let observed = inspect(&mut reopened);
        assert!(
            observed == before
                || (observed.phase == Phase::Claimed && observed.last_operation == [1; 16])
        );
        let resolved = reopened.handle(Role::Writer, &request).unwrap();
        assert_eq!(resolved.phase, Phase::Claimed);
        assert_eq!(resolved.fence, 1);
    }
}

/// A publication that fails before the rename (opening, writing or syncing
/// `remote.next`) leaves `remote.state` byte for byte as published, and the
/// next publication truncates and rewrites `remote.next` through a new
/// descriptor. Poisoning on such a failure (EMFILE from a connection flood,
/// a transient ENOSPC or EIO) made every later request, Inspect included,
/// answer "reopen required" until the witness was restarted, so every
/// volume using it refused all I/O long after the cause was gone. Only that
/// request fails; its exact retry applies once and is durable.
#[test]
fn a_publication_failure_before_the_rename_refuses_only_that_request() {
    for point in BEFORE_RENAME {
        let dir = tempdir().unwrap();
        let (backing, mut store, published, before) = faulty_store(dir.path());
        let request = op(1, &before, Action::Claim);
        *backing.fault.lock().unwrap() = Some(point);
        assert!(store.handle(Role::Writer, &request).is_err(), "{point:?}");
        assert_eq!(
            std::fs::read(dir.path().join("remote.state")).unwrap(),
            published,
            "{point:?}: the failure preceded the rename"
        );
        assert_eq!(inspect(&mut store), before, "{point:?}");
        let claimed = store.handle(Role::Writer, &request).unwrap();
        assert_eq!(claimed.phase, Phase::Claimed, "{point:?}");
        assert_eq!(claimed.fence, 1, "{point:?}");
        assert_eq!(store.handle(Role::Writer, &request).unwrap(), claimed);
        drop(store);
        let mut reopened = StateStore::open(dir.path()).unwrap();
        assert_eq!(inspect(&mut reopened), claimed, "{point:?}");
    }
}

/// Whatever such a failure left in `remote.next`, even the complete next
/// state whose sync failed, is never taken for state: a reopen serves the
/// published `remote.state`, and the request then applies afresh.
#[test]
fn a_reopen_after_a_failure_before_the_rename_serves_the_published_state() {
    for point in BEFORE_RENAME {
        let dir = tempdir().unwrap();
        let (backing, mut store, published, before) = faulty_store(dir.path());
        let request = op(1, &before, Action::Claim);
        *backing.fault.lock().unwrap() = Some(point);
        assert!(store.handle(Role::Writer, &request).is_err(), "{point:?}");
        drop(store);
        let mut reopened = StateStore::open(dir.path()).unwrap();
        assert_eq!(inspect(&mut reopened), before, "{point:?}");
        assert_eq!(
            std::fs::read(dir.path().join("remote.state")).unwrap(),
            published,
            "{point:?}"
        );
        assert_eq!(
            reopened.handle(Role::Writer, &request).unwrap().fence,
            1,
            "{point:?}"
        );
    }
}

#[test]
fn reopen_must_republish_before_serving_any_response() {
    for point in [
        Fault::TempOpen,
        Fault::TempWrite,
        Fault::TempSync,
        Fault::Rename,
        Fault::DirectorySync,
    ] {
        let dir = tempdir().unwrap();
        drop(StateStore::create(dir.path(), ID).unwrap());
        let backing = Arc::new(FaultBacking {
            inner: FileBacking::new(dir.path()).unwrap(),
            fault: Arc::new(Mutex::new(Some(point))),
        });
        assert!(StateStore::open_backing(backing).is_err(), "{point:?}");
    }
}

#[test]
fn concurrent_full_record_claims_have_exactly_one_winner() {
    let dir = tempdir().unwrap();
    let mut store = StateStore::create(dir.path(), ID).unwrap();
    let current = inspect(&mut store);
    let store = Arc::new(Mutex::new(store));
    let barrier = Arc::new(std::sync::Barrier::new(16));
    let joins: Vec<_> = (1..=16)
        .map(|n| {
            let store = store.clone();
            let barrier = barrier.clone();
            let current = current.clone();
            std::thread::spawn(move || {
                barrier.wait();
                store
                    .lock()
                    .unwrap()
                    .handle(Role::Writer, &op(n, &current, Action::Claim))
            })
        })
        .collect();
    let outcomes: Vec<_> = joins.into_iter().map(|j| j.join().unwrap()).collect();
    assert_eq!(outcomes.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(inspect(&mut store.lock().unwrap()).fence, 1);
}

#[test]
fn child_process_lock_probe() {
    let Some(path) = std::env::var_os("MAKI_REMOTE_WITNESS_TEST_LOCK_PATH") else {
        return;
    };
    assert_eq!(
        StateStore::open(std::path::Path::new(&path))
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn stable_file_lock_excludes_a_separate_process() {
    let dir = tempdir().unwrap();
    let _store = StateStore::create(dir.path(), ID).unwrap();
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_process_lock_probe"])
        .env("MAKI_REMOTE_WITNESS_TEST_LOCK_PATH", dir.path())
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "{}",
        String::from_utf8_lossy(&child.stderr)
    );
}

#[test]
fn deterministic_sequence_preserves_monotone_fences_generations_and_stale_rejection() {
    let dir = tempdir().unwrap();
    let mut store = StateStore::create(dir.path(), ID).unwrap();
    let mut current = active(&mut store);
    let mut generation = 0;
    let mut fence = 1;
    let mut epoch = 0;
    let mut history = vec![current.clone()];
    let mut seed = 0x7654_3210_fedc_ba98u64;
    for index in 3u64..303 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let mut id = [0; 16];
        id[..8].copy_from_slice(&index.to_le_bytes());
        id[8..].copy_from_slice(&seed.to_le_bytes());
        let action = if current.phase == Phase::Active {
            match seed % 4 {
                0 => Action::Release,
                1 => Action::Takeover,
                2 => Action::ClaimRestore {
                    source: history[(seed as usize) % history.len()]
                        .current
                        .clone()
                        .unwrap(),
                },
                _ => Action::Advance {
                    anchor: Anchor {
                        identity: ID,
                        generation: generation + 1,
                        root: [(seed & 255) as u8; 32],
                    },
                },
            }
        } else if current.phase == Phase::Released {
            Action::Claim
        } else {
            let mut descriptor = current.current.clone().unwrap();
            descriptor.namespace = namespace(current.fence, current.session);
            if current.phase == Phase::RestoreClaimed {
                descriptor.epoch += 1;
                descriptor.anchor.generation += 1;
                descriptor.anchor.root = [index as u8; 32];
            }
            Action::Activate { descriptor }
        };
        match &action {
            Action::Claim | Action::Takeover | Action::ClaimRestore { .. } => fence += 1,
            Action::Advance { .. } => generation += 1,
            Action::Activate { .. } if current.phase == Phase::RestoreClaimed => {
                generation += 1;
                epoch += 1;
            }
            _ => {}
        }
        let request = Request {
            authorization: test_authorization(id, Some(&current), &action),
            operation_id: id,
            expected: Some(current.clone()),
            action,
        };
        current = store.handle(Role::Admin, &request).unwrap();
        assert_eq!(store.handle(Role::Admin, &request).unwrap(), current);
        assert_eq!(current.fence, fence);
        assert_eq!(
            current.current.as_ref().unwrap().anchor.generation,
            generation
        );
        assert_eq!(current.current.as_ref().unwrap().epoch, epoch);
        if current.phase == Phase::Active {
            history.push(current.clone());
        }
        let stale = &history[0];
        assert!(store
            .handle(Role::Admin, &op(255, stale, Action::Release))
            .is_err());
        if index % 31 == 0 {
            drop(store);
            store = StateStore::open(dir.path()).unwrap();
            assert_eq!(inspect(&mut store), current);
        }
    }
}

/// A read of the published state that fails without proving the file
/// changed (EMFILE from a connection flood, a transient EIO) poisoned the
/// open authority for good: every later request answered "reopen required"
/// until the witness was restarted, so every volume using it refused all I/O
/// long after the cause was gone. Nothing was written and the in-memory state
/// is still the durably published one, and every request re-reads and
/// compares, so only that request fails. Proof of an external change
/// (different or undecodable bytes) still poisons permanently.
#[test]
fn a_transient_state_read_failure_refuses_only_that_request() {
    for point in [Fault::StateOpen, Fault::StateRead] {
        let dir = tempdir().unwrap();
        drop(StateStore::create(dir.path(), ID).unwrap());
        let backing = Arc::new(FaultBacking {
            inner: FileBacking::new(dir.path()).unwrap(),
            fault: Arc::new(Mutex::new(None)),
        });
        let mut store = StateStore::open_backing(backing.clone()).unwrap();
        let before = inspect(&mut store);
        *backing.fault.lock().unwrap() = Some(point);
        assert!(
            store
                .handle(Role::Writer, &op(1, &before, Action::Claim))
                .is_err(),
            "{point:?}: the failed read must refuse its request"
        );
        assert_eq!(inspect(&mut store), before, "{point:?}");
        assert_eq!(claim(&mut store, 2).fence, 1, "{point:?}");
    }
}

/// A published state that disappears while the authority holds its lock is
/// proof of an external change: the handle stays poisoned even after the
/// exact bytes come back.
#[test]
fn a_state_file_removed_while_locked_poisons_permanently() {
    let dir = tempdir().unwrap();
    let mut store = StateStore::create(dir.path(), ID).unwrap();
    let before = inspect(&mut store);
    let path = dir.path().join("remote.state");
    let bytes = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(store
        .handle(Role::Writer, &op(1, &before, Action::Claim))
        .is_err());
    std::fs::write(&path, bytes).unwrap();
    assert!(store
        .handle(Role::Writer, &op(1, &before, Action::Claim))
        .is_err());
}
