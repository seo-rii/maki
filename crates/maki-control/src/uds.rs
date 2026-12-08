//! Unix-domain-socket listener with SPEC §7 ownership/mode
//! (`owner maki, group maki-admin, mode 0660`). Unix only.
//!
//! Binding is separated from serving so the daemon can fail attach when
//! the socket cannot be created (review M-005: a daemon without its control
//! socket is not operable) and so ownership is applied *before* any client
//! can connect (review M-017: the group named in `control.group` is applied
//! with `chown`, which the unprivileged daemon may do for any group it is a
//! member of — `packaging/sysusers.d` adds `maki` to `maki-admin`).

use std::future::Future;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use tokio::net::UnixListener;
use tokio::sync::Semaphore;

use crate::server::{serve_connection, ControlBackend, ControlLimits, SerializedBackend};

/// A bound control socket: accepts connections until dropped, and removes
/// its own socket inode when dropped.
pub struct ControlListener {
    listener: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
    /// How long the drop waits for the socket directory lock.
    lock_timeout: Duration,
    /// Whether the socket was renamed to its public address. Until then it
    /// sits in a private staging directory that the bind removes.
    published: bool,
}

impl ControlListener {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Called under the directory lock so another publisher cannot replace
    /// the inode between the identity check and unlink.
    fn remove_owned_socket(&self, unlink: impl FnOnce(&Path) -> io::Result<()>) -> io::Result<()> {
        let metadata = std::fs::symlink_metadata(&self.path)?;
        if metadata.file_type().is_socket() && (metadata.dev(), metadata.ino()) == self.identity {
            unlink(&self.path)?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for ControlListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlListener")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Drop for ControlListener {
    fn drop(&mut self) {
        if !self.published {
            return;
        }
        // BUG-055: an address can have been unlinked and reused while this
        // listener was alive. Serialize with publication, and only remove
        // the filesystem inode this listener originally published. The
        // wait is bounded: a clean detach joins the task that drops this
        // listener before it releases the volume, and anyone who can open
        // the directory can hold its lock. A drop that gives up leaves its
        // socket, which the next bind reclaims as a dead one.
        let cleanup = lock_socket_directory(&self.path, Instant::now() + self.lock_timeout)
            .and_then(|_directory| self.remove_owned_socket(|path| std::fs::remove_file(path)));
        if let Err(error) = cleanup {
            if error.kind() != io::ErrorKind::NotFound {
                tracing::warn!(
                    "control socket {} left in place: {error}",
                    self.path.display()
                );
            }
        }
    }
}

/// A held socket directory lock. A `flock` lock belongs to the open file
/// description, which a child forked by any thread shares until its `exec`
/// closes its copy, so closing the descriptor alone would leave the directory
/// locked for that child. Dropping unlocks first.
struct DirectoryLock(std::fs::File);

impl Drop for DirectoryLock {
    fn drop(&mut self) {
        // Releasing a held lock does not fail on a valid descriptor; the
        // close that follows still releases it where no child shares it.
        let _ = self.0.unlock();
    }
}

/// How long a bind or a listener drop waits for the socket directory lock.
/// Its holders only check an address and rename a socket, so a wait this
/// long means a process outside Maki holds it.
const SOCKET_DIRECTORY_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// A directory lock serializes socket publication and ownership checks
/// across processes without leaving another persistent filesystem entry.
///
/// Any process that can open the directory can hold its `flock`, so the
/// wait ends at `deadline` with `TimedOut`. Nonblocking retries keep the
/// wait bounded without leaving a worker or an open directory after timeout.
fn lock_socket_directory(path: &Path, deadline: Instant) -> io::Result<DirectoryLock> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let directory = std::fs::File::open(parent)?;
    loop {
        match directory.try_lock() {
            Ok(()) => return Ok(DirectoryLock(directory)),
            Err(std::fs::TryLockError::Error(error))
                if error.kind() != io::ErrorKind::Interrupted =>
            {
                return Err(error);
            }
            Err(_) => {}
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "control socket directory {} is locked by another process",
                    parent.display()
                ),
            ));
        }
        std::thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

/// A full listener backlog must not make attach block while holding the
/// directory lock. Only connection refusal proves an existing socket stale.
fn socket_is_live(path: &Path) -> io::Result<bool> {
    // A single poll starts Tokio's nonblocking connect. Pending, including
    // an unfinished connection, cannot prove this address safe to replace.
    // Dropping the future closes the probe; no asynchronous wait or stale
    // reactor registration remains while the directory lock is held.
    let mut connect = std::pin::pin!(tokio::net::UnixStream::connect(path));
    let mut context = Context::from_waker(Waker::noop());
    match connect.as_mut().poll(&mut context) {
        Poll::Ready(Ok(_)) | Poll::Pending => Ok(true),
        Poll::Ready(Err(error)) => match error.raw_os_error() {
            Some(libc::ECONNREFUSED | libc::ENOENT) => Ok(false),
            Some(libc::EAGAIN | libc::EINPROGRESS | libc::EALREADY) => Ok(true),
            _ => Err(error),
        },
    }
}

/// Resolve a group name to its gid.
pub fn resolve_gid(name: &str) -> io::Result<u32> {
    resolve_gid_with_capacity(name, 16 * 1024)
}

/// Largest group record buffer [`resolve_gid`] grows to.
const MAX_GROUP_BUFFER: usize = 16 << 20;

/// [`resolve_gid`] starting from an `initial` record buffer. `getgrnam_r`
/// reports `ERANGE` when the record (a directory group's member list can
/// be large) does not fit; the buffer is doubled and the lookup retried, up
/// to `MAX_GROUP_BUFFER` (16 MiB).
pub fn resolve_gid_with_capacity(name: &str, initial: usize) -> io::Result<u32> {
    resolve_gid_within(name, initial, MAX_GROUP_BUFFER)
}

/// [`resolve_gid_with_capacity`] growing the buffer to at most `max` bytes.
fn resolve_gid_within(name: &str, initial: usize, max: usize) -> io::Result<u32> {
    let cname = std::ffi::CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "group name contains NUL"))?;
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; initial.clamp(1, max.max(1))];
    let mut result: *mut libc::group = std::ptr::null_mut();
    loop {
        // SAFETY: all pointers reference live, correctly sized buffers for
        // the duration of the call; getgrnam_r writes only within them.
        let rc = unsafe {
            libc::getgrnam_r(
                cname.as_ptr(),
                &mut grp,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < max {
            buf = vec![0u8; (buf.len() * 2).min(max)];
            continue;
        }
        if rc != 0 {
            return Err(group_lookup_error(name, rc, buf.len()));
        }
        break;
    }
    if result.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("group {name:?} not found"),
        ));
    }
    Ok(grp.gr_gid)
}

/// The error of a `getgrnam_r` lookup of `name` that returned `rc` (not 0)
/// with a `capacity`-byte record buffer. It names the group: the caller
/// adds the socket's path, and a bare errno from an NSS service that is
/// down reads as a fault of the socket directory instead of
/// `control.group`.
fn group_lookup_error(name: &str, rc: i32, capacity: usize) -> io::Error {
    let error = io::Error::from_raw_os_error(rc);
    let message = if rc == libc::ERANGE {
        format!("looking up group {name:?}: its record does not fit in {capacity} bytes ({error})")
    } else {
        format!("looking up group {name:?}: {error}")
    };
    io::Error::new(error.kind(), message)
}

/// Bind the control socket (replacing a dead socket, refusing a live socket
/// and any other kind of file), apply `group` if given, and restrict the mode
/// to 0660 before publishing its path. Must be called inside a tokio runtime.
///
/// Publication and the listener's drop wait at most 5 s for the socket
/// directory's lock; a bind that gives up fails with `TimedOut` naming the
/// directory.
pub fn bind_control_socket(path: &Path, group: Option<&str>) -> io::Result<ControlListener> {
    bind_control_socket_within(path, group, SOCKET_DIRECTORY_LOCK_TIMEOUT)
}

/// [`bind_control_socket`] waiting at most `lock_timeout` for the socket
/// directory lock, at publication and at the listener's drop.
fn bind_control_socket_within(
    path: &Path,
    group: Option<&str>,
    lock_timeout: Duration,
) -> io::Result<ControlListener> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "control socket directory {} does not exist",
                parent.display()
            ),
        ));
    }
    // Validate the public address even when the private bind uses a shorter
    // path: clients still need to connect through the requested address.
    std::os::unix::net::SocketAddr::from_pathname(path)?;
    let gid = group.map(resolve_gid).transpose()?;

    // BUG-014: umask is shared by every thread (and inherited by children).
    // A temporary override could strip directory traversal from unrelated
    // file creation. Hide the socket in a private directory instead, then
    // publish it atomically only after its group and permissions are ready.
    let staging = tempfile::Builder::new()
        .prefix(".maki-control-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    // Creation honors the inherited umask; restore owner traversal without
    // ever allowing another user to enter the private directory.
    std::fs::set_permissions(staging.path(), std::fs::Permissions::from_mode(0o700))?;
    let staged_path = staging.path().join("socket");
    let listener = UnixListener::bind(&staged_path);
    #[cfg(target_os = "linux")]
    let listener = listener.or_else(|error| {
        use std::os::fd::AsRawFd;

        if std::os::unix::net::SocketAddr::from_pathname(&staged_path).is_ok() {
            return Err(error);
        }
        // Staging must not reduce Linux's valid public socket path length.
        // An open directory supplies a short address for the same inode;
        // the ordinary path above keeps short binds independent of procfs.
        let directory = std::fs::File::open(staging.path())?;
        UnixListener::bind(format!("/proc/self/fd/{}/socket", directory.as_raw_fd()))
    });
    let listener = listener?;
    let metadata = std::fs::symlink_metadata(&staged_path)?;
    let mut bound = ControlListener {
        listener,
        path: staged_path.clone(),
        identity: (metadata.dev(), metadata.ino()),
        lock_timeout,
        published: false,
    };
    if let Some(gid) = gid {
        std::os::unix::fs::chown(&staged_path, None, Some(gid)).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("chgrp {group:?} on {}: {e}", path.display()),
            )
        })?;
    }
    std::fs::set_permissions(&staged_path, std::fs::Permissions::from_mode(0o660))?;
    // Both binders and dropping predecessors take this lock, so checking
    // an existing address and publishing the prepared socket is one step.
    let _directory = lock_socket_directory(path, Instant::now() + lock_timeout)?;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() && socket_is_live(path)? => {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "control socket {} already has a live listener",
                    path.display()
                ),
            ));
        }
        // BUG-099: only a dead socket is ours to reclaim. The address is
        // configurable, and renaming over a regular file, a symlink or a
        // device destroyed whatever a mistyped path named (`superblock.a`).
        Ok(metadata) if !metadata.file_type().is_socket() => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "control socket path {} exists and is not a socket; refusing to replace it",
                    path.display()
                ),
            ));
        }
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    std::fs::rename(&staged_path, path)?;
    bound.path = path.to_path_buf();
    bound.published = true;
    Ok(bound)
}

use crate::protocol::ProtocolError;

/// Serve connections on a bound socket until the future is dropped, with
/// the default [`ControlLimits`].
///
/// Stopping by dropping the future aborts live sessions without awaiting
/// them, so an `Engine` a session holds may outlive the stop. The daemon
/// uses [`serve_with_shutdown`], which drains them (BUG-015); this and
/// [`serve_with_limits`] remain for callers, tests among them, that need no
/// such guarantee.
pub async fn serve(listener: ControlListener, backend: Arc<dyn ControlBackend>) -> io::Result<()> {
    serve_with_limits(listener, backend, ControlLimits::default()).await
}

/// Serve connections on a bound socket until the future is dropped. See
/// [`serve`] for what stopping this way leaves; the daemon uses
/// [`serve_with_shutdown`].
pub async fn serve_with_limits(
    listener: ControlListener,
    backend: Arc<dyn ControlBackend>,
    limits: ControlLimits,
) -> io::Result<()> {
    // No external shutdown signal: hold a sender for the whole call so the
    // receiver never fires. The loop then ends only when this future is
    // dropped (its task aborted), which drops the session `JoinSet` and
    // aborts every live session — the historical behaviour for callers that
    // stop the server by aborting its task.
    let (_tx, rx) = tokio::sync::watch::channel(false);
    serve_with_shutdown(listener, backend, limits, rx).await
}

/// Serve connections until `shutdown` fires (its value changes or its
/// sender drops), then stop accepting and drain every live session.
///
/// An `accept` error is never fatal: EMFILE/ENFILE/ENOBUFS during a client
/// burst or a transiently short descriptor table used to end this loop,
/// unlink the socket, and leave the daemon without a control plane for the
/// rest of its life (O-04). Pause and keep accepting: the pause grows from
/// 100 ms to 1 s while the failures continue, and they are logged at the
/// first one and then at most once a minute (`AcceptFailures`). A
/// shutdown ends the pause.
///
/// At most `limits.max_sessions` sessions are served at once: the session
/// slot is taken *before* `accept`, so excess clients wait in the kernel
/// backlog instead of each getting a task and a descriptor (F10). Mutating
/// verbs are serialized through [`SerializedBackend`].
///
/// Sessions run in a [`JoinSet`](tokio::task::JoinSet); on shutdown the set
/// is aborted *and awaited*, so every `Engine` reference a session held is
/// dropped before this returns. A clean detach relies on that to release
/// the volume lock (BUG-015): a session still holding the engine would keep
/// the lock even after `shutdown` reported success.
pub async fn serve_with_shutdown(
    listener: ControlListener,
    backend: Arc<dyn ControlBackend>,
    limits: ControlLimits,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    let backend: Arc<dyn ControlBackend> = Arc::new(SerializedBackend::new(backend));
    if !(1..=Semaphore::MAX_PERMITS).contains(&limits.max_sessions) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "max_sessions must be between 1 and {}",
                Semaphore::MAX_PERMITS
            ),
        ));
    }
    let sessions = Arc::new(Semaphore::new(limits.max_sessions));
    let mut tasks = tokio::task::JoinSet::new();
    let mut failures = AcceptFailures::default();
    loop {
        // Race the shutdown signal against the slot wait: when every session
        // slot is held by a live session, `acquire_owned` would otherwise
        // park here and never observe shutdown, so the drain below would
        // never run and a clean detach could hang (a control session that
        // keeps its connection open holds its slot indefinitely).
        let slot = tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            slot = sessions.clone().acquire_owned() => {
                slot.expect("session semaphore is never closed")
            }
        };
        let stream = tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            accepted = listener.listener.accept() => match accepted {
                Ok((stream, _addr)) => stream,
                Err(e) => {
                    drop(slot);
                    let (logged, pause) = failures.failed(tokio::time::Instant::now());
                    match logged {
                        Some(_) if failures.streak == 1 => {
                            tracing::warn!("control socket accept failed (retrying): {e}")
                        }
                        Some(suppressed) => tracing::warn!(
                            "control socket accept still failing after {} attempts \
                             ({suppressed} not logged since the last line; retrying \
                             every {} ms): {e}",
                            failures.streak,
                            pause.as_millis()
                        ),
                        None => {}
                    }
                    tokio::select! {
                        biased;
                        _ = shutdown.changed() => break,
                        _ = tokio::time::sleep(pause) => continue,
                    }
                }
            },
        };
        if let Some(failed) = failures.recovered() {
            tracing::info!("control socket accepts again after {failed} failed attempts");
        }
        let backend = backend.clone();
        tasks.spawn(async move {
            let _slot = slot;
            match serve_connection(stream, backend, limits).await {
                Ok(()) => {}
                Err(ProtocolError::IdleTimeout) => {
                    tracing::debug!("control session closed: idle timeout")
                }
                Err(e) => tracing::warn!("control session ended with error: {e}"),
            }
        });
        // Reap finished sessions so the set stays bounded over a long life.
        while tasks.try_join_next().is_some() {}
    }
    tasks.shutdown().await;
    Ok(())
}

/// First pause after a failed `accept`; each further failure in a row
/// doubles it, up to [`ACCEPT_PAUSE_MAX`].
const ACCEPT_PAUSE_FIRST: Duration = Duration::from_millis(100);
/// Longest pause between `accept` attempts while they keep failing.
const ACCEPT_PAUSE_MAX: Duration = Duration::from_secs(1);
/// After the first line of a run of failures, at most one line per interval.
const ACCEPT_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// How the accept loop paces and reports a run of failed `accept` calls.
///
/// A process at its descriptor limit (EMFILE) or a host at its file table
/// limit (ENFILE) fails every `accept` while a client waits in the backlog.
/// Retrying every 100 ms and logging each failure wrote ten identical lines
/// a second for as long as that lasted. The pause now doubles up to 1 s, the
/// first failure is logged at once and later ones at most once a minute with
/// the count left out, and the first connection accepted afterwards is
/// reported once.
#[derive(Debug, Default)]
struct AcceptFailures {
    /// Failed calls since the last accepted connection.
    streak: u64,
    /// When the run's last line was logged.
    logged_at: Option<tokio::time::Instant>,
    /// Failures since that line that were not logged.
    suppressed: u64,
}

impl AcceptFailures {
    /// Count a failed call at `now`: `Some(suppressed)` when it is to be
    /// logged, and the pause before the next attempt.
    fn failed(&mut self, now: tokio::time::Instant) -> (Option<u64>, Duration) {
        self.streak += 1;
        let doublings = u32::try_from(self.streak - 1).unwrap_or(u32::MAX).min(16);
        let pause = ACCEPT_PAUSE_FIRST
            .saturating_mul(1 << doublings)
            .min(ACCEPT_PAUSE_MAX);
        let due = self
            .logged_at
            .is_none_or(|logged| now.saturating_duration_since(logged) >= ACCEPT_LOG_INTERVAL);
        if due {
            self.logged_at = Some(now);
            (Some(std::mem::take(&mut self.suppressed)), pause)
        } else {
            self.suppressed += 1;
            (None, pause)
        }
    }

    /// An accepted connection ends the run: its length, if there was one.
    fn recovered(&mut self) -> Option<u64> {
        let streak = std::mem::take(&mut self.streak);
        self.logged_at = None;
        self.suppressed = 0;
        (streak > 0).then_some(streak)
    }
}

#[cfg(test)]
#[path = "uds_lock_tests.rs"]
mod uds_lock_tests;

#[cfg(test)]
#[path = "uds_failure_tests.rs"]
mod uds_failure_tests;
