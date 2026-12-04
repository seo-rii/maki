use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;

use super::*;

/// A child forked from this process that waits before its `exec` until it is
/// dropped. Until then it holds a copy of every descriptor this process had
/// when it forked, as any child of `Command::spawn` does between its fork and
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

/// The socket directory lock is a `flock`, which belongs to the open file
/// description. A child forked meanwhile shares that description until its
/// `exec`; when releasing only closed the descriptor, the next bind or
/// listener drop in the directory waited for that child.
#[test]
fn a_released_socket_directory_lock_is_free_while_a_forked_child_holds_its_descriptor() {
    let dir = tempfile::tempdir().unwrap();
    let lock = lock_socket_directory(
        &dir.path().join("control.sock"),
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap();
    let child = PausedChild::fork();
    drop(lock);
    // The directory lock blocks; probe without waiting for the child.
    let probe = std::fs::File::open(dir.path()).unwrap();
    assert!(
        probe.try_lock().is_ok(),
        "a released socket directory lock stayed held for a forked child"
    );
    drop((probe, child));
}

/// Another open file description of the directory, holding its `flock` the
/// way an unrelated process that can read the directory may.
fn hold_directory(dir: &Path) -> std::fs::File {
    let holder = std::fs::File::open(dir).unwrap();
    holder.lock().unwrap();
    holder
}

/// Runs `step` on a thread of its own, inside this test's runtime, and fails
/// the test if it has not returned within 10 s. The tests below hold the lock
/// and never let go, so an unbounded wait would otherwise hang the suite
/// instead of failing it.
fn returns_within_10s<T: Send + 'static>(step: impl FnOnce() -> T + Send + 'static) -> T {
    let runtime = tokio::runtime::Handle::current();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _runtime = runtime.enter();
        let _ = sender.send(step());
    });
    receiver
        .recv_timeout(Duration::from_secs(10))
        .expect("waited for the socket directory lock past its deadline")
}

/// Anyone who can open the socket's directory can hold its `flock`. A bind
/// that waited for it without a bound stalled attach with no message until
/// systemd's start timeout; it gives up at its deadline, names the directory,
/// leaves nothing behind, and no pending request keeps the lock.
#[tokio::test]
async fn a_bind_gives_up_on_a_socket_directory_lock_held_by_another_process() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("control.sock");
    let holder = hold_directory(dir.path());
    let started = Instant::now();
    let error = returns_within_10s({
        let socket = socket.clone();
        move || bind_control_socket_within(&socket, None, Duration::from_millis(150))
    })
    .expect_err("the directory lock is held");
    assert!(started.elapsed() >= Duration::from_millis(150));
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(
        error
            .to_string()
            .contains(&dir.path().display().to_string()),
        "the refusal does not name the directory: {error}"
    );
    let left: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
    assert!(left.is_empty(), "a refused bind left {left:?}");
    // After timeout no queued request may keep the lock.
    drop(holder);
    let listener = bind_control_socket_within(&socket, None, Duration::from_secs(5))
        .expect("a timed-out request kept the directory lock");
    assert!(std::fs::symlink_metadata(&socket)
        .unwrap()
        .file_type()
        .is_socket());
    drop(listener);
    assert!(!socket.exists());
}

/// The listener is dropped inside the task a clean detach joins before it
/// releases the volume: an unbounded wait for the directory lock there held
/// the volume lock until systemd killed the unit. The drop gives up instead
/// and leaves the socket, which the next bind reclaims as a dead one.
#[tokio::test]
async fn a_listener_drop_gives_up_on_a_socket_directory_lock_held_by_another_process() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("control.sock");
    let listener = bind_control_socket_within(&socket, None, Duration::from_millis(150)).unwrap();
    let holder = hold_directory(dir.path());
    returns_within_10s(move || drop(listener));
    assert!(
        std::fs::symlink_metadata(&socket)
            .unwrap()
            .file_type()
            .is_socket(),
        "a drop that did not hold the directory lock removed the address"
    );
    drop(holder);
    let successor = bind_control_socket(&socket, None).expect("the dead socket is reclaimed");
    drop(successor);
    assert!(!socket.exists());
}
