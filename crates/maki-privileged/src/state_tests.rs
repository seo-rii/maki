use super::*;

/// Fixture directories are named by pid + wall clock; the clock can repeat
/// within one process (coarse ticks), so a per-process sequence keeps them
/// unique.
static FIXTURE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::time::Duration;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "maki-trusted-state-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
                | (u128::from(FIXTURE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
                    << 96)
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }

    fn state(&self) -> io::Result<TrustedState> {
        TrustedState::open_beneath(
            File::open(&self.0)?,
            Path::new("state"),
            self.0.metadata()?.uid(),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn record() -> BoundDeviceRecord {
    BoundDeviceRecord {
        version: 1,
        volume: "pg".into(),
        attachment: crate::plan::AttachmentIdentity {
            volume_uuid: "0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c".into(),
            nbd_socket: "/run/maki/pg/nbd.sock".into(),
            mountpoint: "/srv/pg".into(),
            vg_name: "vg_maki_pg".into(),
            lv_name: "data".into(),
            lvm_identity: None,
        },
        device: "/dev/nbd3".into(),
        connection_id: "maki-11111111-2222-4333-8444-555555555555".into(),
        recovery: None,
        recovery_intent: None,
    }
}

#[test]
fn records_round_trip_atomically_with_private_regular_files() {
    let fixture = Fixture::new();
    let state = fixture.state().unwrap();
    let lock = state.lock().unwrap();
    assert_eq!(
        lock.0.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(state.read("pg").unwrap().is_none());
    let mut entry = record();
    state.write(&entry).unwrap();
    assert_eq!(state.read("pg").unwrap(), Some(entry.clone()));
    let meta = fixture.0.join("state/pg.nbd").metadata().unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    entry.device = "/dev/nbd4".into();
    state.write(&entry).unwrap();
    assert_eq!(state.read("pg").unwrap(), Some(entry));
    state.remove("pg").unwrap();
    assert!(state.read("pg").unwrap().is_none());
}

#[test]
fn encoded_record_bound_is_shared_by_reads_and_writes_without_losing_prior_state() {
    let fixture = Fixture::new();
    let state = fixture.state().unwrap();
    let mut entry = record();
    // JSON escaping counts toward the encoded bound, not just the input's
    // string length. This remains a canonical absolute path.
    entry.attachment.nbd_socket = format!("/{}", "\"".repeat(4096));
    let initial_size = serde_json::to_vec(&entry).unwrap().len();
    assert!(initial_size > 4096);
    entry
        .attachment
        .nbd_socket
        .push_str(&"x".repeat(RECORD_MAX_BYTES as usize - initial_size));
    assert_eq!(
        serde_json::to_vec(&entry).unwrap().len(),
        RECORD_MAX_BYTES as usize
    );
    state.write(&entry).unwrap();
    assert_eq!(state.read("pg").unwrap(), Some(entry.clone()));

    let before = std::fs::read(fixture.0.join("state/pg.nbd")).unwrap();
    entry.attachment.nbd_socket.push('x');
    assert!(state.write(&entry).is_err());
    assert_eq!(
        std::fs::read(fixture.0.join("state/pg.nbd")).unwrap(),
        before
    );
    assert_eq!(
        std::fs::read_dir(fixture.0.join("state")).unwrap().count(),
        1
    );
    entry.attachment.nbd_socket.pop();
    assert_eq!(state.read("pg").unwrap(), Some(entry));
}

#[test]
fn untrusted_directory_owner_and_writable_ancestors_are_rejected() {
    let fixture = Fixture::new();
    let uid = fixture.0.metadata().unwrap().uid();
    assert!(TrustedState::open_beneath(
        File::open(&fixture.0).unwrap(),
        Path::new("state"),
        uid.wrapping_add(1),
    )
    .is_err());
    std::fs::set_permissions(&fixture.0, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(fixture.state().is_err());
    std::fs::set_permissions(&fixture.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::create_dir(fixture.0.join("state")).unwrap();
    std::fs::set_permissions(
        fixture.0.join("state"),
        std::fs::Permissions::from_mode(0o707),
    )
    .unwrap();
    assert!(fixture.state().is_err());
}

#[test]
fn symlink_directories_locks_and_records_are_not_followed() {
    let fixture = Fixture::new();
    let target = fixture.0.join("target");
    std::fs::create_dir(&target).unwrap();
    symlink(&target, fixture.0.join("state")).unwrap();
    assert!(fixture.state().is_err());
    std::fs::remove_file(fixture.0.join("state")).unwrap();
    let state = fixture.state().unwrap();
    std::fs::write(target.join("fixture"), "unchanged").unwrap();
    for name in ["attach.lock", "pg.nbd"] {
        symlink(target.join("fixture"), fixture.0.join("state").join(name)).unwrap();
    }
    assert!(state.lock().is_err());
    assert!(state.read("pg").is_err());
    assert_eq!(
        std::fs::read_to_string(target.join("fixture")).unwrap(),
        "unchanged"
    );
}

#[test]
fn malformed_legacy_oversized_and_shared_records_fail_closed() {
    let fixture = Fixture::new();
    let state = fixture.state().unwrap();
    state.write(&record()).unwrap();
    let path = fixture.0.join("state/pg.nbd");
    for text in [
        "/dev/nbd3\n".to_string(),
        "x".repeat(RECORD_MAX_BYTES as usize + 1),
    ] {
        std::fs::write(&path, text).unwrap();
        assert!(state.read("pg").is_err());
    }
    std::fs::write(&path, serde_json::to_vec(&record()).unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
    assert!(state.read("pg").is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::hard_link(&path, fixture.0.join("linked")).unwrap();
    assert!(state.read("pg").is_err());
}

#[test]
fn record_names_cannot_escape_the_open_directory() {
    let fixture = Fixture::new();
    let state = fixture.state().unwrap();
    for name in ["../pg", "/pg", "pg/other", ".", ".."] {
        assert!(state.read(name).is_err(), "{name}");
        assert!(state.remove(name).is_err(), "{name}");
        let mut entry = record();
        entry.volume = name.into();
        assert!(state.write(&entry).is_err(), "{name}");
    }
}

#[test]
fn verification_never_creates_a_missing_state_directory_or_lock() {
    let fixture = Fixture::new();
    let owner = fixture.0.metadata().unwrap().uid();
    assert!(TrustedState::open_existing_beneath(
        File::open(&fixture.0).unwrap(),
        Path::new("missing"),
        owner,
    )
    .is_err());
    assert!(!fixture.0.join("missing").exists());
    let state = fixture.state().unwrap();
    assert!(state.lock_existing().is_err());
    assert!(!fixture.0.join("state/attach.lock").exists());
    drop(state.lock().unwrap());
    assert!(state.lock_existing().is_ok());
}

/// The operating system's error alone does not say which of the helper's
/// files is missing: a workload gate that ran before any attach since boot
/// printed "No such file or directory (os error 2)" and nothing else. The
/// state directory and the lock are named by their paths, as they are below
/// the root they were opened from, and the error keeps its kind.
#[test]
fn a_missing_state_directory_or_lock_is_named() {
    let fixture = Fixture::new();
    let owner = fixture.0.metadata().unwrap().uid();
    let missing = io::Error::from_raw_os_error(libc::ENOENT);
    let open = || {
        TrustedState::open_existing_beneath(
            File::open(&fixture.0).unwrap(),
            Path::new("run/maki-attach"),
            owner,
        )
    };
    let error = open().err().expect("opened a directory that is not there");
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert_eq!(
        error.to_string(),
        format!("attach state directory /run/maki-attach: {missing}")
    );

    for directory in ["run", "run/maki-attach"] {
        let directory = fixture.0.join(directory);
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let state = open().unwrap();
    let error = state
        .lock_existing()
        .err()
        .expect("locked a file that is not there");
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert_eq!(
        error.to_string(),
        format!("attach lock /run/maki-attach/attach.lock: {missing}")
    );
}

/// A refusal is named too. A caller that is not the user the state belongs
/// to is also told whom to run as: for the helper that user is root, and
/// "Permission denied" alone left an operator without `sudo` guessing.
#[test]
fn a_refused_state_directory_or_lock_is_named() {
    let fixture = Fixture::new();
    let owner = fixture.0.metadata().unwrap().uid();
    let other = owner.wrapping_add(1);
    let error =
        TrustedState::open_beneath(File::open(&fixture.0).unwrap(), Path::new("state"), other)
            .err()
            .expect("opened another user's state");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    let text = error.to_string();
    assert!(
        text.starts_with("attach state directory /state: "),
        "{text}"
    );
    assert!(
        text.ends_with(&format!("; run this command as uid {other}")),
        "{text}"
    );

    // The owner is refused for what is wrong, and told nothing more.
    let state = fixture.state().unwrap();
    std::fs::write(fixture.0.join("state/attach.lock"), b"").unwrap();
    std::fs::set_permissions(
        fixture.0.join("state/attach.lock"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    for error in [state.lock().err(), state.lock_existing().err()] {
        let error = error.expect("locked a file that others can read");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        let text = error.to_string();
        assert!(
            text.starts_with("attach lock /state/attach.lock: "),
            "{text}"
        );
        assert!(!text.contains("run this command"), "{text}");
    }
}

/// A directory on the way that is refused is named, with its owner and
/// mode: "attach state ancestor must be a root-owned directory" said
/// neither which of `/`, `/run`, `/etc` or `/etc/maki` it was nor what was
/// wrong with it, and the configuration file's walk borrowed the state
/// directory's wording.
#[test]
fn a_refused_directory_on_the_way_is_named_with_its_owner_and_mode() {
    let fixture = Fixture::new();
    let owner = fixture.0.metadata().unwrap().uid();
    let mode = |path: &Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
    };
    // The rule names root as root, as the helper's own state has it.
    let required = match owner {
        0 => "root".to_string(),
        owner => format!("uid {owner}"),
    };
    let rule =
        format!("must be a directory owned by {required} without group or other write access");

    std::fs::create_dir(fixture.0.join("state")).unwrap();
    mode(&fixture.0.join("state"), 0o707);
    let text = fixture
        .state()
        .err()
        .expect("opened a writable directory")
        .to_string();
    assert!(
        text.starts_with(&format!(
            "attach state directory /state: /state {rule}; it is owned by uid {owner} with mode 0707"
        )),
        "{text}"
    );
    mode(&fixture.0, 0o770);
    let text = fixture
        .state()
        .err()
        .expect("opened below a writable directory")
        .to_string();
    assert!(
        text.contains(&format!(
            ": / {rule}; it is owned by uid {owner} with mode 0770"
        )),
        "{text}"
    );
    mode(&fixture.0, 0o700);

    let other = owner.wrapping_add(1);
    let text =
        TrustedState::open_beneath(File::open(&fixture.0).unwrap(), Path::new("state"), other)
            .err()
            .expect("opened another user's directory")
            .to_string();
    assert!(
        text.contains(&format!(
            "/ must be a directory owned by uid {other} without group or other write access; it \
             is owned by uid {owner} with mode 0700"
        )),
        "{text}"
    );

    std::fs::create_dir_all(fixture.0.join("etc/maki")).unwrap();
    mode(&fixture.0.join("etc"), 0o755);
    mode(&fixture.0.join("etc/maki"), 0o775);
    std::fs::write(fixture.0.join("etc/maki/pg.toml"), "").unwrap();
    mode(&fixture.0.join("etc/maki/pg.toml"), 0o600);
    let load = |relative: &str| {
        read_config_beneath(File::open(&fixture.0).unwrap(), Path::new(relative), owner)
            .expect_err("read a configuration below a writable directory")
            .to_string()
    };
    let text = load("etc/maki/pg.toml");
    assert_eq!(
        text,
        format!("/etc/maki {rule}; it is owned by uid {owner} with mode 0775")
    );
    assert!(!text.contains("attach state"), "{text}");
    mode(&fixture.0.join("etc/maki"), 0o755);
    let text = load("etc/../etc/maki/pg.toml");
    assert_eq!(
        text,
        "/etc/.. is not allowed: the path must not contain `..`"
    );
}

#[test]
fn verify_config_loading_pins_trusted_descriptors_and_bounds_content() {
    let fixture = Fixture::new();
    let owner = fixture.0.metadata().unwrap().uid();
    let config = fixture.0.join("volume.toml");
    std::fs::write(&config, "volume_uuid = 'test'\n").unwrap();
    // The umask must not decide whether the file is group-writable.
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644)).unwrap();
    let load = || {
        read_config_beneath(
            File::open(&fixture.0).unwrap(),
            Path::new("volume.toml"),
            owner,
        )
    };
    assert_eq!(load().unwrap(), "volume_uuid = 'test'\n");
    assert!(read_config_beneath(
        File::open(&fixture.0).unwrap(),
        Path::new("volume.toml"),
        owner.wrapping_add(1)
    )
    .is_err());
    let linked = fixture.0.join("linked");
    std::fs::hard_link(&config, &linked).unwrap();
    assert!(load().is_err());
    std::fs::remove_file(linked).unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(load().is_err());
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&config, vec![b'x'; CONFIG_MAX_BYTES as usize + 1]).unwrap();
    assert!(load().is_err());
    std::fs::remove_file(&config).unwrap();
    symlink("missing", &config).unwrap();
    assert!(load().is_err());
    assert!(!fixture.0.join("missing").exists());
}

/// A child forked from this process that waits before its `exec` until it is
/// dropped. Until then it holds a copy of every descriptor this process had
/// when it forked, as each command the helper runs does between its fork and
/// its `exec`.
struct PausedChild {
    resume: std::io::PipeWriter,
    spawner: Option<std::thread::JoinHandle<io::Result<std::process::ExitStatus>>>,
}

impl PausedChild {
    fn fork() -> Self {
        use std::os::unix::process::CommandExt;
        let (mut forked, forked_writer) = std::io::pipe().unwrap();
        let (resume_reader, resume) = std::io::pipe().unwrap();
        let parent_end = resume.as_raw_fd();
        // The child runs this test binary again, asking for a test no test is
        // named: it exits at once and successfully, on any host.
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "paused child: no test has this name"])
            .stdout(std::process::Stdio::null());
        // SAFETY: the hook runs in the forked child before `exec` and only
        // closes, writes and reads pipe descriptors; it allocates nothing.
        unsafe {
            command.pre_exec(move || {
                // Without the parent's write end, a parent that dies without
                // resuming the child ends its wait instead of hanging it.
                drop(std::os::fd::OwnedFd::from_raw_fd(parent_end));
                (&forked_writer).write_all(&[1])?;
                (&resume_reader).read_exact(&mut [0])?;
                Ok(())
            });
        }
        // `spawn` returns only once the child has exec'd.
        let spawner = std::thread::spawn(move || command.spawn()?.wait());
        forked.read_exact(&mut [0]).expect("the child forked");
        Self {
            resume,
            spawner: Some(spawner),
        }
    }
}

impl Drop for PausedChild {
    fn drop(&mut self) {
        let _ = self.resume.write_all(&[1]);
        let status = self.spawner.take().unwrap().join();
        if !std::thread::panicking() {
            assert!(status.unwrap().unwrap().success());
        }
    }
}

/// The failed-start hook must not queue behind another volume's helper for
/// as long as that one runs: its lock attempt ends at its deadline, and
/// succeeds once the lock is free. A wait that gave up holds nothing.
#[test]
fn a_bounded_lock_attempt_gives_up_at_its_deadline() {
    let fixture = Fixture::new();
    let state = fixture.state().unwrap();
    drop(
        state
            .lock_until(Instant::now())
            .expect("a free lock is taken at once"),
    );
    let held = state.lock().unwrap();
    let started = Instant::now();
    let error = state
        .lock_until(started + Duration::from_millis(150))
        .err()
        .expect("the lock is held");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    // The holder never lets go here, so an attempt that queued behind it
    // would not return at all: a bound far above the deadline tells the two
    // apart however loaded the host is.
    assert!(started.elapsed() >= Duration::from_millis(150));
    assert!(started.elapsed() < Duration::from_secs(10));
    let started = Instant::now();
    assert!(state.lock_until(started).is_err());
    assert!(started.elapsed() < Duration::from_secs(10));
    // The abandoned request is granted the lock now, and must let it go.
    drop(held);
    until(|| state.lock_waiters() == 0);
    let lock = state
        .lock_until(Instant::now() + Duration::from_secs(5))
        .expect("an abandoned lock request kept the lock it was granted");
    assert!(
        state.lock_until(Instant::now()).is_err(),
        "a bounded attempt took a lock that is held"
    );
    drop(lock);
}

/// Wait until the kernel reports the expected queue state.
fn until(condition: impl Fn() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "timed out waiting for the kernel lock queue"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Helpers wait for the attach lock in a queue that the kernel serves in
/// order. The failed-start hook's bounded wait must keep its place in it: a
/// wait that only retried a non-blocking attempt got the lock only once
/// nobody was queued, so every helper that queued meanwhile overtook it,
/// and on a host attaching several volumes the hook ran out of time.
#[test]
fn a_bounded_lock_wait_is_served_before_helpers_that_queue_after_it() {
    let fixture = Fixture::new();
    let state = fixture.state().unwrap();
    let held = state.lock().unwrap();
    let order = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        // On a failed queue observation, unlock before the scope joins its waiters.
        let held = held;
        scope.spawn(|| {
            let lock = state.lock_until(Instant::now() + Duration::from_secs(60));
            order.lock().unwrap().push(("bounded", lock.is_ok()));
        });
        until(|| state.lock_waiters() >= 1);
        scope.spawn(|| {
            let _lock = state.lock().unwrap();
            order.lock().unwrap().push(("later", true));
        });
        until(|| state.lock_waiters() >= 2);
        drop(held);
    });
    assert_eq!(
        order.into_inner().unwrap(),
        [("bounded", true), ("later", true)]
    );
}

#[test]
fn a_bounded_lock_does_not_retry_a_replaced_inode_after_its_deadline() {
    let fixture = Fixture::new();
    let state = fixture.state().unwrap();
    let path = fixture.0.join("state/attach.lock");
    let deadline = Instant::now();
    let mut attempts = 0;
    let result = state.take_named(Some(deadline), || {
        attempts += 1;
        let lock = state.lock_once_until(deadline)?;
        if attempts == 1 {
            // Remove the uncontended file after its lock is granted and
            // before the pathname check, without depending on scheduling.
            std::fs::remove_file(&path)?;
        }
        Ok(lock)
    });
    assert_eq!(result.err().unwrap().kind(), io::ErrorKind::TimedOut);
    assert_eq!(attempts, 1);
    assert!(!path.exists());
}

/// The three ways a helper takes the attach lock.
#[derive(Clone, Copy, Debug)]
enum Taking {
    Lock,
    Until,
    Existing,
}

impl Taking {
    const ALL: [Taking; 3] = [Taking::Lock, Taking::Until, Taking::Existing];

    fn take(self, state: &TrustedState) -> io::Result<StateLock> {
        match self {
            Taking::Lock => state.lock(),
            Taking::Until => state.lock_until(Instant::now() + Duration::from_secs(60)),
            Taking::Existing => state.lock_existing(),
        }
    }
}

/// A helper queued on `attach.lock` while root removes the file (an
/// `rm /run/maki-attach/*` meant for a record) is granted the lock on the
/// removed inode once its holder lets go, while a later helper creates the
/// name again and locks the new file at once. Taken as it was granted, the
/// two ran side by side; the queued one must take the lock again on the
/// file the name now refers to, and wait for its holder.
#[test]
fn a_lock_granted_on_a_removed_attach_lock_is_taken_again_on_its_replacement() {
    for taking in Taking::ALL {
        let fixture = Fixture::new();
        let state = fixture.state().unwrap();
        let path = fixture.0.join("state/attach.lock");
        let held = state.lock().unwrap();
        std::thread::scope(|scope| {
            let held = held;
            let waiter = scope.spawn(|| taking.take(&state));
            until(|| state.lock_waiters() >= 1);
            std::fs::remove_file(&path).unwrap();
            let replacement = state.lock().unwrap();
            drop(held);
            // The waiter now queues behind the replacement's holder.
            until(|| waiter.is_finished() || state.lock_waiters() >= 1);
            assert!(!waiter.is_finished(), "{taking:?}: ran beside the holder");
            drop(replacement);
            let lock = waiter.join().unwrap().unwrap();
            assert_eq!(
                lock.0.metadata().unwrap().ino(),
                std::fs::metadata(&path).unwrap().ino(),
                "{taking:?}: holds a file the name no longer refers to"
            );
            assert!(
                File::open(&path).unwrap().try_lock().is_err(),
                "{taking:?}: the lock on the name is free"
            );
        });
    }
}

/// With no replacement, a waiter that may create the lock file creates it
/// and takes it; verification, which never creates it, fails as if it had
/// been missing from the start. A second name given to the file meanwhile
/// is refused as it would have been at the open.
#[test]
fn a_lock_granted_on_a_removed_or_linked_attach_lock_is_not_kept() {
    for taking in Taking::ALL {
        for linked in [false, true] {
            let fixture = Fixture::new();
            let state = fixture.state().unwrap();
            let path = fixture.0.join("state/attach.lock");
            let held = state.lock().unwrap();
            let taken = std::thread::scope(|scope| {
                let held = held;
                let waiter = scope.spawn(|| taking.take(&state));
                until(|| state.lock_waiters() >= 1);
                if linked {
                    std::fs::hard_link(&path, fixture.0.join("state/other")).unwrap();
                } else {
                    std::fs::remove_file(&path).unwrap();
                }
                drop(held);
                waiter.join().unwrap()
            });
            match (taking, linked, taken) {
                (_, true, Err(error)) => {
                    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}")
                }
                (Taking::Existing, false, Err(error)) => {
                    assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}")
                }
                (Taking::Lock | Taking::Until, false, Ok(lock)) => assert_eq!(
                    Some(lock.0.metadata().unwrap().ino()),
                    std::fs::metadata(&path).ok().map(|name| name.ino()),
                    "{taking:?}: holds a removed file"
                ),
                (taking, linked, taken) => panic!(
                    "{taking:?}, linked={linked}: {:?}",
                    taken.map(|lock| lock.0.metadata().unwrap().nlink())
                ),
            }
        }
    }
}

/// The attach lock is a `flock` on `attach.lock`, which belongs to the open
/// file description. A command forked meanwhile shares that description until
/// its `exec`; when releasing only closed the helper's descriptor, the next
/// attach, detach, grow or verification waited for that child.
#[test]
fn a_released_attach_lock_is_free_while_a_forked_child_holds_its_descriptor() {
    let fixture = Fixture::new();
    let state = fixture.state().unwrap();
    drop(state.lock().unwrap());
    for existing in [false, true] {
        let lock = if existing {
            state.lock_existing()
        } else {
            state.lock()
        }
        .unwrap();
        let child = PausedChild::fork();
        drop(lock);
        // `lock` blocks; probe without waiting for the child.
        let probe = File::open(fixture.0.join("state/attach.lock")).unwrap();
        assert!(
            probe.try_lock().is_ok(),
            "existing={existing}: a released attach lock stayed held for a forked child"
        );
        drop((probe, child));
    }
}

/// Allocation asks which devices other volumes' records name. The lock, a
/// temporary record of a killed write and the asking volume's own record are
/// not such records.
#[test]
fn recorded_devices_of_other_volumes_are_listed_by_device() {
    let fixture = Fixture::new();
    let state = fixture.state().unwrap();
    let _lock = state.lock().unwrap();
    assert!(state.devices_of_other_volumes("db").unwrap().is_empty());
    let mut entry = record();
    state.write(&entry).unwrap();
    entry.volume = "minio".into();
    entry.device = "/dev/nbd7".into();
    state.write(&entry).unwrap();
    std::fs::write(
        fixture
            .0
            .join("state/.pg.4242.maki-11111111-2222-4333-8444-555555555555.tmp"),
        b"{\"version\":1,\"vol",
    )
    .unwrap();

    let devices = |volume: &str| {
        state
            .devices_of_other_volumes(volume)
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>()
    };
    assert_eq!(
        devices("db"),
        [
            ("/dev/nbd3".to_string(), "pg".to_string()),
            ("/dev/nbd7".to_string(), "minio".to_string()),
        ]
    );
    assert_eq!(
        devices("pg"),
        [("/dev/nbd7".to_string(), "minio".to_string())]
    );
    // The listing follows the held descriptor, not the directory's path.
    std::fs::rename(fixture.0.join("state"), fixture.0.join("moved")).unwrap();
    assert_eq!(
        devices("minio"),
        [("/dev/nbd3".to_string(), "pg".to_string())]
    );
}

/// A `<volume>.nbd` entry that is not a readable trusted record could name
/// any device: the listing fails and names it instead of leaving it out.
#[test]
fn an_unreadable_record_fails_the_listing_and_is_named() {
    for (name, content, mode) in [
        ("pg.nbd", b"/dev/nbd3\n".to_vec(), 0o600),
        ("pg.nbd", serde_json::to_vec(&record()).unwrap(), 0o640),
        ("minio.nbd", serde_json::to_vec(&record()).unwrap(), 0o600),
        ("pg vol.nbd", serde_json::to_vec(&record()).unwrap(), 0o600),
        (".nbd", Vec::new(), 0o600),
    ] {
        let fixture = Fixture::new();
        let state = fixture.state().unwrap();
        let path = fixture.0.join("state").join(name);
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let error = state.devices_of_other_volumes("db").unwrap_err();
        assert!(
            error.to_string().contains(&format!("/{name}\"")),
            "{name:?}: {error}"
        );
    }
    // A symlink and a directory under a record's name are refused too.
    for obstruct in ["symlink", "directory"] {
        let fixture = Fixture::new();
        let state = fixture.state().unwrap();
        state.write(&record()).unwrap();
        let path = fixture.0.join("state/minio.nbd");
        if obstruct == "symlink" {
            symlink("pg.nbd", &path).unwrap();
        } else {
            std::fs::create_dir(&path).unwrap();
        }
        assert!(
            state.devices_of_other_volumes("db").is_err(),
            "accepted a {obstruct} as a record"
        );
    }
}
