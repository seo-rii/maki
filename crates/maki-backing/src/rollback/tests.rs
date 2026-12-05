//! Tests of the local rollback backing: barriers and commits, the fixed
//! manifest and marker encodings, reopening, reservations and reclamation.

use super::*;

#[test]
fn punching_an_already_zero_part_of_a_mapped_page_is_idle() {
    let root = tempfile::tempdir().unwrap();
    let Some(witness) = crate::other_filesystem::tempdir(root.path()) else {
        return;
    };
    let backing = RollbackBacking::create(root.path(), witness.path(), 4 * PAGE).unwrap();
    let file = backing.open("file", true).unwrap();
    file.write_at(0, &[1, 0, 2]).unwrap();
    file.sync_data().unwrap();
    backing.sync_dir("").unwrap();
    let generation = backing.state.lock().committed.generation;
    file.punch_hole(1, 1).unwrap();
    file.sync_data().unwrap();
    assert_eq!(backing.state.lock().committed.generation, generation);
    file.punch_hole(0, 1).unwrap();
    file.sync_data().unwrap();
    assert_eq!(backing.state.lock().committed.generation, generation + 1);
    let mut bytes = [0; 3];
    file.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, [0, 0, 2]);
}

#[test]
fn clean_file_and_directory_barriers_leave_the_witness_generation_unchanged() {
    let root = tempfile::tempdir().unwrap();
    let Some(witness) = crate::other_filesystem::tempdir(root.path()) else {
        return;
    };
    let backing = RollbackBacking::create(root.path(), witness.path(), 4 * PAGE).unwrap();
    backing.create_dir_all("data/sub").unwrap();
    let file = backing.open("data/file", true).unwrap();
    file.write_at(0, b"first").unwrap();
    file.sync_data().unwrap();
    backing.sync_dir("data").unwrap();
    let generation = || backing.state.lock().committed.generation;
    let clean = generation();
    for _ in 0..3 {
        file.sync_data().unwrap();
        backing.sync_dir("data").unwrap();
    }
    assert_eq!(generation(), clean);
    file.write_at(0, b"other").unwrap();
    backing.sync_dir("data").unwrap();
    assert_eq!(generation(), clean);
    file.sync_data().unwrap();
    assert_eq!(generation(), clean + 1);
    backing.open("data/sub/pending", true).unwrap();
    backing.sync_dir("data").unwrap();
    assert_eq!(generation(), clean + 1);
    backing.sync_dir("data/sub").unwrap();
    assert_eq!(generation(), clean + 2);
    drop((file, backing));
    let reopened = RollbackBacking::open(root.path(), witness.path()).unwrap();
    let mut bytes = [0; 5];
    reopened
        .open("data/file", false)
        .unwrap()
        .read_at(0, &mut bytes)
        .unwrap();
    assert_eq!(&bytes, b"other");
    assert!(reopened.exists("data/sub/pending").unwrap());
}

#[test]
fn listing_only_returns_direct_children_of_the_exact_directory() {
    let root = tempfile::tempdir().unwrap();
    let Some(witness) = crate::other_filesystem::tempdir(root.path()) else {
        return;
    };
    let backing = RollbackBacking::create(root.path(), witness.path(), PAGE).unwrap();
    backing.create_dir_all("data/nested").unwrap();
    backing.create_dir_all("database").unwrap();
    backing.open("data/a", true).unwrap();
    backing.open("data/nested/hidden", true).unwrap();
    backing.open("database/other", true).unwrap();
    assert_eq!(backing.list("").unwrap(), ["data", "database"]);
    assert_eq!(backing.list("data").unwrap(), ["a", "nested"]);
    assert_eq!(backing.list("data/nested").unwrap(), ["hidden"]);
}

#[test]
fn retaining_or_extending_file_length_keeps_the_arena_slot_index() {
    let root = tempfile::tempdir().unwrap();
    let Some(witness) = crate::other_filesystem::tempdir(root.path()) else {
        return;
    };
    let backing = RollbackBacking::create(root.path(), witness.path(), 2 * PAGE).unwrap();
    let file = backing.open("pages", true).unwrap();
    file.write_at(0, b"x").unwrap();
    assert!(backing.state.lock().used_slots.is_some());
    file.set_len(file.len().unwrap()).unwrap();
    assert!(backing.state.lock().used_slots.is_some());
    file.set_len(PAGE + 1).unwrap();
    assert!(backing.state.lock().used_slots.is_some());
    let mut bytes = [1; 2];
    file.read_at(PAGE - 1, &mut bytes).unwrap();
    assert_eq!(bytes, [0, 0]);
}

#[test]
fn manifest_and_page_domains_have_fixed_vectors() {
    let manifest = Manifest {
        format: 1,
        identity: [1; 16],
        generation: 7,
        capacity: PAGE,
        next_id: 1,
        entries: BTreeMap::new(),
        files: BTreeMap::new(),
    };
    let hex = |bytes: [u8; 32]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    assert_eq!(
        hex(digest(
            b"maki.rollback.manifest.v1\0",
            &manifest.encode().unwrap()
        )),
        "0895d1def328371d11fb3cdbe0bfde8e4853517d622f272e09bab017428b693c"
    );
    assert_eq!(
        hex(page_digest(&[1; 16], &[2; PAGE as usize])),
        "bf806cddecb545f41adc7c32ba229eb192de25714124390624b5e6ba84505254"
    );
}

/// A manifest with a directory, files, mapped pages and reservations.
/// The empty manifest above holds none of the nested records, and a
/// manifest re-encoded differently from its stored bytes is refused.
#[test]
fn populated_manifest_has_a_fixed_vector() {
    let manifest = Manifest {
        format: 1,
        identity: std::array::from_fn(|i| 17 + i as u8),
        generation: 7,
        capacity: 4 * PAGE,
        next_id: 4,
        entries: BTreeMap::from([
            ("volume.lock".to_string(), Entry::File(3)),
            ("data/shard-00000000.dat".to_string(), Entry::File(1)),
            ("data".to_string(), Entry::Directory),
        ]),
        files: BTreeMap::from([
            (3, Node::default()),
            (
                1,
                Node {
                    len: 2 * PAGE + 5,
                    pages: BTreeMap::from([
                        (
                            2,
                            PageRef {
                                slot: 1,
                                hash: std::array::from_fn(|i| 192 + i as u8),
                            },
                        ),
                        (
                            0,
                            PageRef {
                                slot: 5,
                                hash: std::array::from_fn(|i| 160 + i as u8),
                            },
                        ),
                    ]),
                    reserved: BTreeSet::from([2, 0, 1]),
                },
            ),
        ]),
    };
    manifest.validate().unwrap();
    let expected = concat!(
        r#"{"format":1,"identity":[17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32],"#,
        r#""generation":7,"capacity":16384,"next_id":4,"#,
        r#""entries":{"data":"Directory","data/shard-00000000.dat":{"File":1},"#,
        r#""volume.lock":{"File":3}},"#,
        r#""files":{"1":{"len":8197,"pages":{"#,
        r#""0":{"slot":5,"hash":[160,161,162,163,164,165,166,167,168,169,170,171,172,173,174,"#,
        r#"175,176,177,178,179,180,181,182,183,184,185,186,187,188,189,190,191]},"#,
        r#""2":{"slot":1,"hash":[192,193,194,195,196,197,198,199,200,201,202,203,204,205,206,"#,
        r#"207,208,209,210,211,212,213,214,215,216,217,218,219,220,221,222,223]}},"#,
        r#""reserved":[0,1,2]},"#,
        r#""3":{"len":0,"pages":{},"reserved":[]}}}"#,
    );
    let bytes = manifest.encode().unwrap();
    assert_eq!(std::str::from_utf8(&bytes).unwrap(), expected);
    let root: String = digest(b"maki.rollback.manifest.v1\0", &bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        root,
        "022e67a7dccc1684d502bf346987caf4f37c435bb4aa726126b8c0b91cb796da"
    );
    let decoded: Manifest = serde_json::from_str(expected).unwrap();
    decoded.validate().unwrap();
    assert_eq!(decoded.encode().unwrap(), bytes);
}

/// The local format marker, and a manifest slot as enrollment writes it:
/// the manifest's length as a little-endian u64, then the manifest.
#[test]
fn local_marker_and_manifest_slot_have_fixed_encodings() {
    let root = tempfile::tempdir().unwrap();
    let Some(witness) = crate::other_filesystem::tempdir(root.path()) else {
        return;
    };
    let backing = RollbackBacking::create(root.path(), witness.path(), 2 * PAGE).unwrap();
    let identity = backing.state.lock().committed.identity;
    assert_eq!(
        std::fs::read(root.path().join("rollback.format")).unwrap(),
        b"MAKI-WITNESS-COW-V1\n"
    );
    let identity: Vec<String> = identity.iter().map(u8::to_string).collect();
    let expected = format!(
        concat!(
            r#"{{"format":1,"identity":[{}],"generation":0,"capacity":8192,"#,
            r#""next_id":1,"entries":{{}},"files":{{}}}}"#
        ),
        identity.join(",")
    );
    let slot = std::fs::read(root.path().join("rollback.manifest.0")).unwrap();
    assert_eq!(slot[..8], (expected.len() as u64).to_le_bytes());
    assert_eq!(
        std::str::from_utf8(&slot[8..8 + expected.len()]).unwrap(),
        expected
    );
}

struct FailingSync(Arc<dyn BackingFile>);
impl BackingFile for FailingSync {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.0.read_at(offset, buf)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.0.write_at(offset, buf)
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        self.0.set_len(len)
    }
    fn len(&self) -> io::Result<u64> {
        self.0.len()
    }
    fn sync_data(&self) -> io::Result<()> {
        Err(io::Error::other("injected arena sync failure"))
    }
}

#[test]
fn reopen_reestablishes_physical_reservations_after_sparse_restore() {
    use std::os::unix::fs::MetadataExt;

    let root = tempfile::tempdir().unwrap();
    let Some(witness) = crate::other_filesystem::tempdir(root.path()) else {
        return;
    };
    let capacity = 64 * PAGE;
    let backing = RollbackBacking::create(root.path(), witness.path(), capacity).unwrap();
    let file = backing.open("evidence", true).unwrap();
    file.write_at(0, &[0x42; PAGE as usize]).unwrap();
    file.sync_data().unwrap();
    backing.sync_dir("").unwrap();
    let committed_slots = backing.state.lock().committed_slots.clone();
    let anchor = std::fs::read(witness.path().join("anchor")).unwrap();
    drop((file, backing));

    // A sparse copy preserves every byte but loses preallocated extents.
    let disk = FileBacking::new(root.path()).unwrap();
    let arena = disk.open(ARENA, false).unwrap();
    for slot in 0..capacity * 2 / PAGE {
        if !committed_slots.contains(&slot) {
            arena.punch_hole(slot * PAGE, PAGE).unwrap();
        }
    }
    arena.sync_data().unwrap();
    for name in MANIFESTS {
        let file = disk.open(name, false).unwrap();
        let mut header = [0; 8];
        file.read_at(0, &mut header).unwrap();
        let tail = (8 + u64::from_le_bytes(header)).div_ceil(PAGE) * PAGE;
        file.punch_hole(tail, file.len().unwrap() - tail).unwrap();
        file.sync_data().unwrap();
    }
    for name in [ARENA, MANIFESTS[0], MANIFESTS[1]] {
        let metadata = std::fs::metadata(root.path().join(name)).unwrap();
        assert!(
            metadata.blocks() * 512 < metadata.len(),
            "{name} was not sparse"
        );
    }

    let recovered = RollbackBacking::open(root.path(), witness.path()).unwrap();
    for name in [ARENA, MANIFESTS[0], MANIFESTS[1]] {
        let metadata = std::fs::metadata(root.path().join(name)).unwrap();
        assert!(
            metadata.blocks() * 512 >= metadata.len(),
            "{name} remains sparse"
        );
    }
    let mut bytes = [0; PAGE as usize];
    recovered
        .open("evidence", false)
        .unwrap()
        .read_at(0, &mut bytes)
        .unwrap();
    assert_eq!(bytes, [0x42; PAGE as usize]);
    assert_eq!(
        std::fs::read(witness.path().join("anchor")).unwrap(),
        anchor
    );
}

#[test]
fn reopen_restores_only_the_inactive_manifest_slot() {
    use std::os::unix::fs::MetadataExt;

    for damage in ["missing", "short", "long", "directory"] {
        let root = tempfile::tempdir().unwrap();
        let Some(witness) = crate::other_filesystem::tempdir(root.path()) else {
            return;
        };
        let backing = RollbackBacking::create(root.path(), witness.path(), PAGE).unwrap();
        let slot = backing.state.lock().manifest_slot;
        let selected = root.path().join(MANIFESTS[slot]);
        let inactive = root.path().join(MANIFESTS[1 - slot]);
        let evidence = std::fs::read(&selected).unwrap();
        let anchor = std::fs::read(witness.path().join("anchor")).unwrap();
        drop(backing);
        match damage {
            "missing" => std::fs::remove_file(&inactive).unwrap(),
            "directory" => {
                std::fs::remove_file(&inactive).unwrap();
                std::fs::create_dir(&inactive).unwrap();
                // The selected evidence remains usable, but readiness
                // requires a second reserved slot for the next commit.
                assert!(RollbackBacking::open(root.path(), witness.path()).is_err());
                std::fs::remove_dir(&inactive).unwrap();
            }
            _ => std::fs::OpenOptions::new()
                .write(true)
                .open(&inactive)
                .unwrap()
                .set_len(if damage == "short" {
                    0
                } else {
                    manifest_bound(PAGE) * 2
                })
                .unwrap(),
        }
        let recovered = RollbackBacking::open(root.path(), witness.path()).unwrap();
        let metadata = std::fs::metadata(&inactive).unwrap();
        assert_eq!(metadata.len(), manifest_bound(PAGE), "{damage}");
        assert!(metadata.blocks() * 512 >= metadata.len(), "{damage}");
        assert_eq!(std::fs::read(&selected).unwrap(), evidence, "{damage}");
        assert_eq!(
            std::fs::read(witness.path().join("anchor")).unwrap(),
            anchor,
            "{damage}"
        );
        drop(recovered);
        // A missing selected slot must never be manufactured from scratch.
        std::fs::remove_file(&selected).unwrap();
        assert!(RollbackBacking::open(root.path(), witness.path()).is_err());
        assert!(!selected.exists());
    }
}

#[test]
fn reopen_authenticates_selected_evidence_before_repairing_storage() {
    for damage in ["short_manifest", "long_manifest", "page"] {
        let root = tempfile::tempdir().unwrap();
        let Some(witness) = crate::other_filesystem::tempdir(root.path()) else {
            return;
        };
        let backing = RollbackBacking::create(root.path(), witness.path(), PAGE).unwrap();
        let file = backing.open("evidence", true).unwrap();
        file.write_at(0, b"evidence").unwrap();
        file.sync_data().unwrap();
        backing.sync_dir("").unwrap();
        let slot = backing.state.lock().manifest_slot;
        let selected = root.path().join(MANIFESTS[slot]);
        let inactive = root.path().join(MANIFESTS[1 - slot]);
        drop((file, backing));
        std::fs::remove_file(&inactive).unwrap();
        if damage == "page" {
            FileBacking::new(root.path())
                .unwrap()
                .open(ARENA, false)
                .unwrap()
                .punch_hole(0, PAGE * 2)
                .unwrap();
        } else {
            let len = manifest_bound(PAGE) + if damage == "long_manifest" { PAGE } else { 0 };
            std::fs::OpenOptions::new()
                .write(true)
                .open(&selected)
                .unwrap()
                .set_len(if damage == "short_manifest" {
                    len - PAGE
                } else {
                    len
                })
                .unwrap();
        }
        let original_len = std::fs::metadata(&selected).unwrap().len();
        assert!(
            RollbackBacking::open(root.path(), witness.path()).is_err(),
            "{damage}"
        );
        assert!(
            !inactive.exists(),
            "{damage} repaired storage before authentication"
        );
        assert_eq!(std::fs::metadata(&selected).unwrap().len(), original_len);
    }
}

struct ReservationFaultBacking {
    disk: FileBacking,
    path: &'static str,
    operation: &'static str,
}

struct ReservationFaultFile {
    file: Arc<dyn BackingFile>,
    operation: &'static str,
}

impl BackingFile for ReservationFaultFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.file.read_at(offset, buf)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.file.write_at(offset, buf)
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        self.file.set_len(len)
    }
    fn len(&self) -> io::Result<u64> {
        self.file.len()
    }
    fn allocate_range(&self, offset: u64, len: u64) -> io::Result<()> {
        if self.operation == "allocate" {
            return Err(no_space());
        }
        self.file.allocate_range(offset, len)
    }
    fn sync_data(&self) -> io::Result<()> {
        if self.operation == "sync" {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        self.file.sync_data()
    }
    fn sync_all(&self) -> io::Result<()> {
        if matches!(self.operation, "sync" | "full-sync") {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        self.file.sync_all()
    }
}

impl Backing for ReservationFaultBacking {
    fn open(&self, name: &str, create: bool) -> io::Result<Arc<dyn BackingFile>> {
        let file = self.disk.open(name, create)?;
        if name == self.path {
            Ok(Arc::new(ReservationFaultFile {
                file,
                operation: self.operation,
            }))
        } else {
            Ok(file)
        }
    }
    fn exists(&self, name: &str) -> io::Result<bool> {
        self.disk.exists(name)
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        self.disk.remove(name)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.disk.rename(from, to)
    }
    fn create_dir_all(&self, name: &str) -> io::Result<()> {
        self.disk.create_dir_all(name)
    }
    fn list(&self, dir: &str) -> io::Result<Vec<String>> {
        self.disk.list(dir)
    }
    fn try_lock(&self, name: &str) -> io::Result<Box<dyn VolumeLock>> {
        self.disk.try_lock(name)
    }
    fn sync_dir(&self, dir: &str) -> io::Result<()> {
        if self.path.is_empty() {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        self.disk.sync_dir(dir)
    }
}

#[test]
fn storage_reservation_propagates_allocation_and_sync_failures() {
    for path in [ARENA, MANIFESTS[0], MANIFESTS[1], ""] {
        for operation in ["allocate", "sync"] {
            let root = tempfile::tempdir().unwrap();
            let disk = ReservationFaultBacking {
                disk: FileBacking::new(root.path()).unwrap(),
                path,
                operation,
            };
            let arena = disk.open(ARENA, true).unwrap();
            let error = reserve_storage(&disk, arena.as_ref(), PAGE).unwrap_err();
            assert_eq!(
                error.raw_os_error(),
                Some(if operation == "allocate" && !path.is_empty() {
                    libc::ENOSPC
                } else {
                    libc::EIO
                }),
                "{path} {operation}"
            );
            // Retrying with storage healthy completes the whole footprint.
            let arena = disk.disk.open(ARENA, false).unwrap();
            reserve_storage(&disk.disk, arena.as_ref(), PAGE).unwrap();
            assert_eq!(arena.len().unwrap(), 2 * PAGE);
            for name in MANIFESTS {
                assert_eq!(
                    disk.disk.open(name, false).unwrap().len().unwrap(),
                    manifest_bound(PAGE)
                );
            }
        }
    }
}

#[test]
fn review_f09_physical_rollback_reservations_require_full_file_barriers() {
    for path in [ARENA, MANIFESTS[0], MANIFESTS[1]] {
        let root = tempfile::tempdir().unwrap();
        let disk = ReservationFaultBacking {
            disk: FileBacking::new(root.path()).unwrap(),
            path,
            operation: "full-sync",
        };
        let healthy_arena = disk.disk.open(ARENA, true).unwrap();
        // Establish a durable EOF first: retrying allocation within that
        // length must still require the distinct metadata barrier.
        reserve_storage(&disk.disk, healthy_arena.as_ref(), PAGE).unwrap();
        let arena = disk.open(ARENA, false).unwrap();
        let error = reserve_storage(&disk, arena.as_ref(), PAGE)
            .expect_err("fdatasync cannot substitute for the allocation fsync");
        assert_eq!(error.raw_os_error(), Some(libc::EIO), "{path}");
    }
}

#[test]
fn creation_reclaims_closed_identities_at_the_limit() {
    let root = tempfile::tempdir().unwrap();
    let Some(witness) = crate::other_filesystem::tempdir(root.path()) else {
        return;
    };
    let backing = RollbackBacking::create(root.path(), witness.path(), PAGE).unwrap();
    for _ in 0..MAX_ENTRIES {
        let file = backing.open("temporary", true).unwrap();
        backing.remove("temporary").unwrap();
        drop(file);
    }
    assert!(backing.list("").unwrap().is_empty());
    let replacement = backing.open("replacement", true).unwrap();
    replacement.write_at(0, b"new").unwrap();
    replacement.sync_data().unwrap();
    // Reclamation must not publish this newly created name.
    drop((replacement, backing));
    let backing = RollbackBacking::open(root.path(), witness.path()).unwrap();
    assert!(backing.list("").unwrap().is_empty());
}

#[test]
fn creation_preserves_live_handles_and_pending_unlinks_at_the_limit() {
    let root = tempfile::tempdir().unwrap();
    let Some(witness) = crate::other_filesystem::tempdir(root.path()) else {
        return;
    };
    let backing = RollbackBacking::create(root.path(), witness.path(), PAGE).unwrap();
    let durable = backing.open("durable", true).unwrap();
    durable.write_at(0, b"old").unwrap();
    durable.sync_data().unwrap();
    backing.sync_dir("").unwrap();
    backing.remove("durable").unwrap();
    drop(durable);
    let mut handles = Vec::new();
    for _ in 1..MAX_ENTRIES {
        handles.push(backing.open("temporary", true).unwrap());
        backing.remove("temporary").unwrap();
    }
    assert_eq!(
        backing
            .open("replacement", true)
            .err()
            .unwrap()
            .raw_os_error(),
        Some(libc::ENOSPC)
    );
    // One final close makes exactly one identity reusable.
    handles.pop();
    let replacement = backing.open("replacement", true).unwrap();
    for handle in &handles {
        assert_eq!(handle.len().unwrap(), 0);
    }
    assert_eq!(backing.state.lock().files.len(), MAX_ENTRIES);
    drop((replacement, handles, backing));
    let backing = RollbackBacking::open(root.path(), witness.path()).unwrap();
    let mut bytes = [0; 3];
    backing
        .open("durable", false)
        .unwrap()
        .read_at(0, &mut bytes)
        .unwrap();
    assert_eq!(&bytes, b"old");
    assert!(!backing.exists("replacement").unwrap());
}

#[test]
fn persistence_failures_preserve_previous_root_and_stop_all_handles() {
    for boundary in ["arena", "manifest", "witness"] {
        let root = tempfile::tempdir().unwrap();
        let Some(witness) = crate::other_filesystem::tempdir(root.path()) else {
            return;
        };
        let backing = RollbackBacking::create(root.path(), witness.path(), 64 * PAGE).unwrap();
        let file = backing.open("a", true).unwrap();
        file.write_at(0, b"old").unwrap();
        file.sync_data().unwrap();
        backing.sync_dir("").unwrap();
        file.write_at(0, b"new").unwrap();
        let blocker = match boundary {
            "arena" => {
                let mut state = backing.state.lock();
                state.arena = Arc::new(FailingSync(state.arena.clone()));
                None
            }
            "manifest" => {
                let state = backing.state.lock();
                let path = root.path().join(MANIFESTS[1 - state.manifest_slot]);
                std::fs::remove_file(&path).unwrap();
                std::fs::create_dir(&path).unwrap();
                Some(path)
            }
            "witness" => {
                let path = witness.path().join("anchor.next");
                std::fs::create_dir(&path).unwrap();
                Some(path)
            }
            _ => unreachable!(),
        };
        assert!(file.sync_data().is_err(), "{boundary}");
        assert!(file.read_at(0, &mut [0; 3]).is_err(), "{boundary}");
        assert!(backing.check_freshness().is_err(), "{boundary}");
        assert!(file.write_at(0, b"bad").is_err(), "{boundary}");
        let stopped = backing.session_stopped().expect(boundary);
        assert!(
            stopped.starts_with("rollback session stopped: manifest commit failed: "),
            "{boundary}: {stopped}"
        );
        drop((file, backing));
        if let Some(path) = blocker {
            std::fs::remove_dir(path).unwrap();
        }
        let recovered = RollbackBacking::open(root.path(), witness.path()).unwrap();
        let mut bytes = [0; 3];
        recovered
            .open("a", false)
            .unwrap()
            .read_at(0, &mut bytes)
            .unwrap();
        assert_eq!(&bytes, b"old", "{boundary}");
    }
}

#[test]
fn reclamation_failures_preserve_witnessed_pages_until_retry() {
    for trigger in ["free_bytes", "reservation", "creation"] {
        for boundary in ["arena", "manifest", "witness"] {
            let root = tempfile::tempdir().unwrap();
            let Some(witness) = crate::other_filesystem::tempdir(root.path()) else {
                return;
            };
            let backing = RollbackBacking::create(root.path(), witness.path(), PAGE).unwrap();
            let old = backing.open("old", true).unwrap();
            old.write_at(0, &[0x44; PAGE as usize]).unwrap();
            old.sync_data().unwrap();
            backing.sync_dir("").unwrap();
            backing.remove("old").unwrap();
            backing.sync_dir("").unwrap();
            drop(old);

            if trigger == "creation" {
                for _ in 1..MAX_ENTRIES {
                    let file = backing.open("temporary", true).unwrap();
                    backing.remove("temporary").unwrap();
                    drop(file);
                }
            }

            let (old_id, committed, coordinates) = {
                let state = backing.state.lock();
                let old_id = *state.committed.files.keys().next().unwrap();
                (
                    old_id,
                    state.committed.encode().unwrap(),
                    state.coordinates(),
                )
            };
            let mut original_arena = None;
            let mut blocker = None;
            let mut saved_manifest = None;
            match boundary {
                "arena" => {
                    let mut state = backing.state.lock();
                    let arena = state.arena.clone();
                    state.arena = Arc::new(FailingSync(arena.clone()));
                    original_arena = Some(arena);
                }
                "manifest" => {
                    let state = backing.state.lock();
                    let path = root.path().join(MANIFESTS[1 - state.manifest_slot]);
                    drop(state);
                    let saved = root.path().join("rollback.manifest.saved");
                    std::fs::rename(&path, &saved).unwrap();
                    std::fs::create_dir(&path).unwrap();
                    blocker = Some(path);
                    saved_manifest = Some(saved);
                }
                "witness" => {
                    let path = witness.path().join("anchor.next");
                    std::fs::create_dir(&path).unwrap();
                    blocker = Some(path);
                }
                _ => unreachable!(),
            }

            let replacement =
                (trigger == "reservation").then(|| backing.open("replacement", true).unwrap());
            let result = match &replacement {
                Some(file) => file.allocate_range(0, PAGE),
                None if trigger == "creation" => backing.open("replacement", true).map(|_| ()),
                None => backing.free_bytes().map(|_| ()),
            };
            assert!(
                result.is_err(),
                "{trigger} unexpectedly survived {boundary}"
            );
            assert!(
                backing.check_freshness().is_err(),
                "{trigger} did not poison the session at {boundary}"
            );
            let stopped = backing.session_stopped();
            assert!(
                stopped.as_deref().is_some_and(|reason| reason
                    .starts_with("rollback session stopped: manifest commit failed: ")),
                "{trigger} {boundary}: {stopped:?}"
            );
            {
                let state = backing.state.lock();
                assert!(state.poisoned, "{trigger} {boundary}");
                assert_eq!(
                    state.committed.encode().unwrap(),
                    committed,
                    "{trigger} {boundary}"
                );
                assert_eq!(state.coordinates(), coordinates, "{trigger} {boundary}");
                assert!(state.files.contains_key(&old_id), "{trigger} {boundary}");
            }

            if let Some(arena) = original_arena {
                backing.state.lock().arena = arena;
            }
            if let Some(path) = blocker {
                std::fs::remove_dir(&path).unwrap();
                if let Some(saved) = saved_manifest {
                    std::fs::rename(saved, path).unwrap();
                }
            }
            drop((replacement, backing));

            let reopened = RollbackBacking::open(root.path(), witness.path()).unwrap();
            assert_eq!(
                reopened.state.lock().committed.encode().unwrap(),
                committed,
                "{trigger} {boundary} reopened a different root"
            );
            assert_eq!(reopened.session_stopped(), None, "{trigger} {boundary}");
            assert_eq!(reopened.free_bytes().unwrap(), Some(PAGE));
            let replacement = reopened.open("replacement", true).unwrap();
            replacement.write_at(0, &[0x55; PAGE as usize]).unwrap();
            replacement.sync_data().unwrap();
            reopened.sync_dir("").unwrap();
            drop((replacement, reopened));

            let reopened = RollbackBacking::open(root.path(), witness.path()).unwrap();
            let replacement = reopened.open("replacement", false).unwrap();
            let mut bytes = vec![0; PAGE as usize];
            replacement.read_at(0, &mut bytes).unwrap();
            assert_eq!(bytes, vec![0x55; PAGE as usize], "{trigger} {boundary}");
        }
    }
}

#[test]
fn uncommitted_overwrites_and_truncation_cannot_destroy_previous_pages() {
    let root = tempfile::tempdir().unwrap();
    let Some(witness) = crate::other_filesystem::tempdir(root.path()) else {
        return;
    };
    let backing = RollbackBacking::create(root.path(), witness.path(), 2 * PAGE).unwrap();
    let file = backing.open("a", true).unwrap();
    file.write_at(0, &[0x42; 8192]).unwrap();
    file.sync_data().unwrap();
    backing.sync_dir("").unwrap();
    for _ in 0..8 {
        file.write_at(0, &[0x24; 8192]).unwrap();
        file.set_len(1024).unwrap();
        file.set_len(8192).unwrap();
        let mut tail = [0xff; 7168];
        file.read_at(1024, &mut tail).unwrap();
        assert_eq!(tail, [0; 7168]);
    }
    drop((file, backing));
    let recovered = RollbackBacking::open(root.path(), witness.path()).unwrap();
    let mut bytes = [0; 8192];
    recovered
        .open("a", false)
        .unwrap()
        .read_at(0, &mut bytes)
        .unwrap();
    assert_eq!(bytes, [0x42; 8192]);
}
