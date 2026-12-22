//! One-shot initialization, and what systemd is told of it and of a long
//! stop. This is called after nbdkit forks; no runtime or thread exists in
//! the parent.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

#[derive(Default)]
pub(super) struct Startup {
    result: OnceLock<Result<(), String>>,
}

impl Startup {
    pub(super) const fn new() -> Self {
        Self {
            result: OnceLock::new(),
        }
    }

    /// Failures and panics are sticky too. A later open/callback must never
    /// retry recovery, create a second adapter, or repeat a notification.
    pub(super) fn run(&self, initialize: impl FnOnce() -> Result<(), String>) -> i32 {
        catch_unwind(AssertUnwindSafe(|| {
            let result = self.result.get_or_init(|| {
                catch_unwind(AssertUnwindSafe(initialize)).unwrap_or_else(|payload| {
                    Err(format!(
                        "panic during startup: {}",
                        crate::panic_report::caught(payload)
                    ))
                })
            });
            match result {
                Ok(()) => 0,
                Err(error) => {
                    diagnostic!("maki-nbdkit: startup failed: {error}");
                    -1
                }
            }
        }))
        .unwrap_or(-1)
    }

    pub(super) fn ready(&self) -> bool {
        matches!(self.result.get(), Some(Ok(())))
    }

    /// How startup ended, or `None` while it has not run.
    pub(super) fn outcome(&self) -> Option<&Result<(), String>> {
        self.result.get()
    }
}

// The packaged initial timeout is 180s. Refresh that finite window at most
// once per 30s, and only when the recovery worker completes more work or a
// request of the attach's endpoint probes ends. A blocked operation or a dead
// worker has no heartbeat thread, and a provider outage extends the window
// only while the probes, which make a bounded number of requests that each
// end within the transport's timeout, run.
const PROGRESS_INTERVAL: Duration = Duration::from_secs(30);
const PROGRESS_NOTIFICATION: &[u8] =
    b"EXTEND_TIMEOUT_USEC=180000000\nSTATUS=Recovering volume data";
const PROBING_NOTIFICATION: &[u8] =
    b"EXTEND_TIMEOUT_USEC=180000000\nSTATUS=Probing crypto endpoints";
// A container that is written at a steady pace takes its time for what a
// stop still has to write, a commit at a time.
const STOPPING_NOTIFICATION: &[u8] = b"EXTEND_TIMEOUT_USEC=180000000\nSTATUS=Writing volume data";

/// What reported work extends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The start: a failed extension prevents readiness.
    Starting,
    /// Nothing: work is what the volume is there for.
    Ready,
    /// The stop: without the extension it ends early, and the next start
    /// recovers what was not written.
    Stopping,
}

struct Extensions {
    phase: Phase,
    /// The time of the last one sent.
    last: Duration,
    /// The failure of the one that failed: its error kind and what it met,
    /// when.
    failure: Option<(io::ErrorKind, String)>,
}

pub(super) struct WorkNotifier {
    destination: Option<OsString>,
    started: Instant,
    state: Mutex<Extensions>,
}

impl WorkNotifier {
    pub(super) fn new(destination: Option<OsString>) -> Self {
        Self {
            destination,
            started: Instant::now(),
            state: Mutex::new(Extensions {
                phase: Phase::Starting,
                last: Duration::ZERO,
                failure: None,
            }),
        }
    }

    /// Recovery completed some work, or the container of the volume a
    /// commit.
    pub(super) fn progress(&self) {
        self.progress_at(self.started.elapsed());
    }

    /// A request of the attach's endpoint probes ended
    /// (`daemon::ProbeProgress`).
    pub(super) fn probing(&self) {
        self.probing_at(self.started.elapsed());
    }

    fn progress_at(&self, elapsed: Duration) {
        let phase = self.state.lock().phase;
        match phase {
            Phase::Starting => self.extend_at(elapsed, PROGRESS_NOTIFICATION),
            Phase::Ready => {}
            Phase::Stopping => self.extend_at(elapsed, STOPPING_NOTIFICATION),
        }
    }

    /// The daemon begins to stop. Work reported from now on extends that.
    pub(super) fn stopping(&self) {
        self.stopping_at(self.started.elapsed());
    }

    fn stopping_at(&self, elapsed: Duration) {
        {
            let mut state = self.state.lock();
            state.phase = Phase::Stopping;
            state.failure = None;
            // The requests that the stop waited for until now took a part of
            // its time.
            state.last = elapsed.saturating_sub(PROGRESS_INTERVAL);
        }
        self.extend_at(elapsed, STOPPING_NOTIFICATION);
    }

    fn probing_at(&self, elapsed: Duration) {
        self.extend_at(elapsed, PROBING_NOTIFICATION);
    }

    fn extend_at(&self, elapsed: Duration, message: &[u8]) {
        if self.destination.is_none() {
            return;
        }
        let mut state = self.state.lock();
        if state.failure.is_some() || elapsed.saturating_sub(state.last) < PROGRESS_INTERVAL {
            return;
        }
        match notify(self.destination.as_deref(), message) {
            Ok(()) => state.last = elapsed,
            Err(error) => {
                let (failure, consequence) = match state.phase {
                    Phase::Stopping => (
                        format!("stop progress notification failed: {error}"),
                        "systemd may end the stop before everything is checkpointed",
                    ),
                    Phase::Starting | Phase::Ready => (
                        format!(
                            "startup progress notification failed {}s into startup: {error}",
                            elapsed.as_secs()
                        ),
                        "readiness will be refused",
                    ),
                };
                state.failure = Some((error.kind(), failure.clone()));
                drop(state);
                // Logged when it happens, outside the lock: readiness
                // reports it only after the rest of the attach has run.
                diagnostic!("maki-nbdkit: {failure}; {consequence}");
            }
        }
    }

    pub(super) fn ready(&self) -> io::Result<()> {
        let mut state = self.state.lock();
        if let Some((kind, failure)) = &state.failure {
            return Err(io::Error::new(*kind, failure.clone()));
        }
        notify_ready(self.destination.as_deref())?;
        state.phase = Phase::Ready;
        Ok(())
    }
}

/// Absence permits manual/rootless operation. A configured destination is a
/// startup contract: malformed addresses, permission errors, missing receivers
/// and full queues are failures rather than an apparent successful start.
pub(super) fn notify_ready(destination: Option<&OsStr>) -> io::Result<()> {
    // STATUS persists in systemd after readiness, so replace recovery status
    // in the same datagram that announces successful initialization.
    notify(destination, b"READY=1\nSTATUS=Ready")
}

fn notify(destination: Option<&OsStr>, message: &[u8]) -> io::Result<()> {
    let Some(destination) = destination else {
        return Ok(());
    };
    let bytes = destination.as_bytes();
    if bytes.len() < 2 || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid NOTIFY_SOCKET address",
        ));
    }
    let address = match bytes[0] {
        // The standard constructors enforce each representation's own limit:
        // pathname needs a trailing NUL; abstract uses the leading NUL and
        // allows 107 name bytes (108 bytes including the environment's '@').
        b'/' => SocketAddr::from_pathname(destination)?,
        b'@' => SocketAddr::from_abstract_name(&bytes[1..])?,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NOTIFY_SOCKET must be absolute or abstract",
            ))
        }
    };
    let socket = UnixDatagram::unbound()?;
    // A stuck/overfull notification receiver must not hang startup forever.
    socket.set_nonblocking(true)?;
    let count = socket.send_to_addr(message, &address)?;
    if count != message.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "incomplete startup notification",
        ));
    }
    Ok(())
}

/// What one listening descriptor of this process listens on.
#[derive(Debug, PartialEq, Eq)]
enum Listener {
    /// A Unix socket with a filesystem name, which only the permissions of
    /// its directories open (SPEC §8: the NBD socket's restrictive ancestor).
    Pathname(String),
    /// Anything else, described for the refusal: a TCP or vsock listener
    /// reaches every host that reaches the address, and an abstract Unix
    /// socket every process of the network namespace, whatever the
    /// permissions of a directory.
    Other(String),
}

/// nbdkit binds its listener before after_fork. Inspect owned listening FDs,
/// rather than treating a pathname's existence as evidence of this listener.
/// See https://github.com/libguestfs/nbdkit/blob/master/server/main.c
///
/// Every listener must be a Unix pathname socket: nbdkit started without
/// `-U` listens on TCP (port 10809 on every interface by default), and one
/// started by socket activation serves each descriptor it was handed, so a
/// TCP listener beside the configured pathname listener is served too.
pub(super) fn effective_nbd_socket(configured: Option<&str>) -> io::Result<Option<String>> {
    let mut listeners = Vec::new();
    for entry in std::fs::read_dir("/proc/self/fd")? {
        let entry = entry?;
        let Some(fd) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        if let Some(listener) = listener(fd)? {
            listeners.push((fd, listener));
        }
    }
    select_nbd_socket(configured, listeners)
}

/// The pathname of the one listener, refusing any listener that is not a
/// Unix pathname socket and, when `nbd.socket` is set, any other pathname.
fn select_nbd_socket(
    configured: Option<&str>,
    listeners: Vec<(i32, Listener)>,
) -> io::Result<Option<String>> {
    use std::path::Path;

    let mut pathnames = Vec::new();
    for (fd, listener) in listeners {
        match listener {
            Listener::Pathname(path) => pathnames.push(path),
            Listener::Other(address) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "nbdkit listens on {address} (descriptor {fd}), which is not a Unix \
                         pathname socket and would serve the volume's plaintext beyond the \
                         socket directory's permissions; start nbdkit with -U <path> only \
                         (no -p, -i or --vsock, and no other socket-activated listener)"
                    ),
                ))
            }
        }
    }
    let actual = if pathnames.len() == 1 {
        pathnames.pop()
    } else {
        None
    };
    if let Some(configured) = configured {
        if actual
            .as_deref()
            .is_none_or(|actual| Path::new(actual) != Path::new(configured))
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput,
                format!("nbd.socket {configured:?} does not match the unique native pathname listener {actual:?}; set nbdkit -U and nbd.socket to the same path")));
        }
    }
    Ok(actual)
}

/// What `fd` listens on, or `None` when it is not a listening socket.
fn listener(fd: i32) -> io::Result<Option<Listener>> {
    use std::mem::{size_of, zeroed};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    let mut accepting: libc::c_int = 0;
    let mut option_len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: both output pointers refer to initialized, correctly sized
    // storage. ENOTSOCK/EBADF also covers the iterator's own closed FD.
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            (&mut accepting as *mut libc::c_int).cast(),
            &mut option_len,
        )
    } != 0
        || accepting != 1
    {
        return Ok(None);
    }
    // SAFETY: sockaddr_storage is plain integers and bytes, for which all
    // zeroes is a valid value.
    let mut storage: libc::sockaddr_storage = unsafe { zeroed() };
    let mut address_len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: both output pointers refer to initialized storage of the
    // length passed, and a sockaddr_storage is large enough for every
    // address family; the family and the returned length are inspected
    // before the address itself.
    if unsafe {
        libc::getsockname(
            fd,
            (&mut storage as *mut libc::sockaddr_storage).cast(),
            &mut address_len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let address_len = (address_len as usize).min(size_of::<libc::sockaddr_storage>());
    let listener = match libc::c_int::from(storage.ss_family) {
        libc::AF_UNIX => {
            // SAFETY: the family says the storage holds a sockaddr_un, which
            // fits in a sockaddr_storage.
            let address = unsafe {
                &*(&storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_un>()
            };
            let path_len = address_len
                .saturating_sub(std::mem::offset_of!(libc::sockaddr_un, sun_path))
                .min(address.sun_path.len());
            let path = &address.sun_path[..path_len];
            let bytes: Vec<u8> = path
                .iter()
                .map(|byte| *byte as u8)
                .take_while(|byte| *byte != 0)
                .collect();
            if bytes.is_empty() {
                // Abstract (a leading NUL) or unnamed: no directory guards it.
                Listener::Other(if path.is_empty() {
                    "an unnamed Unix socket".into()
                } else {
                    "an abstract Unix socket".into()
                })
            } else {
                Listener::Pathname(String::from_utf8(bytes).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "native NBD listener is not a UTF-8 pathname",
                    )
                })?)
            }
        }
        libc::AF_INET => {
            // SAFETY: the family says the storage holds a sockaddr_in.
            let address = unsafe {
                &*(&storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>()
            };
            let address = SocketAddrV4::new(
                Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)),
                u16::from_be(address.sin_port),
            );
            Listener::Other(format!("TCP address {address}"))
        }
        libc::AF_INET6 => {
            // SAFETY: the family says the storage holds a sockaddr_in6.
            let address = unsafe {
                &*(&storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            let address = SocketAddrV6::new(
                Ipv6Addr::from(address.sin6_addr.s6_addr),
                u16::from_be(address.sin6_port),
                address.sin6_flowinfo,
                address.sin6_scope_id,
            );
            Listener::Other(format!("TCP address {address}"))
        }
        libc::AF_VSOCK => Listener::Other("a vsock address".into()),
        family => Listener::Other(format!("a socket of address family {family}")),
    };
    Ok(Some(listener))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn recovery_notifications_require_progress_and_are_rate_limited() {
        let dir = crate::short_dir::tempdir().unwrap();
        let path = dir.path().join("progress.sock");
        let receiver = UnixDatagram::bind(&path).unwrap();
        receiver.set_nonblocking(true).unwrap();
        let notifier = WorkNotifier::new(Some(path.into_os_string()));
        let mut message = [0; 128];
        // Creating the observer does not start a timer or send a heartbeat.
        assert_eq!(
            receiver.recv(&mut message).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        notifier.progress_at(Duration::from_secs(29));
        assert_eq!(
            receiver.recv(&mut message).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        for elapsed in [30, 60, 240] {
            notifier.progress_at(Duration::from_secs(elapsed));
            let len = receiver.recv(&mut message).unwrap();
            assert_eq!(&message[..len], PROGRESS_NOTIFICATION);
            notifier.progress_at(Duration::from_secs(elapsed + 1));
            assert_eq!(
                receiver.recv(&mut message).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        // Once work stops, there is no background sender to renew the lease.
        assert_eq!(
            receiver.recv(&mut message).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    /// The endpoint probes at attach extend the same window, at the same
    /// rate shared with recovery, and say that they are probing.
    #[test]
    fn probe_progress_extends_the_window_under_its_own_status() {
        let dir = crate::short_dir::tempdir().unwrap();
        let path = dir.path().join("progress.sock");
        let receiver = UnixDatagram::bind(&path).unwrap();
        receiver.set_nonblocking(true).unwrap();
        let notifier = WorkNotifier::new(Some(path.into_os_string()));
        let mut message = [0; 128];
        notifier.probing_at(Duration::from_secs(29));
        assert_eq!(
            receiver.recv(&mut message).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        notifier.progress_at(Duration::from_secs(30));
        let len = receiver.recv(&mut message).unwrap();
        assert_eq!(&message[..len], PROGRESS_NOTIFICATION);
        notifier.probing_at(Duration::from_secs(59));
        assert_eq!(
            receiver.recv(&mut message).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        for elapsed in [60, 90, 300] {
            notifier.probing_at(Duration::from_secs(elapsed));
            let len = receiver.recv(&mut message).unwrap();
            assert_eq!(
                &message[..len],
                b"EXTEND_TIMEOUT_USEC=180000000\nSTATUS=Probing crypto endpoints"
            );
            notifier.progress_at(Duration::from_secs(elapsed + 29));
            assert_eq!(
                receiver.recv(&mut message).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }

    /// What a paced container writes while the volume is in use is nobody's
    /// business. While the daemon stops it extends that, at the same rate,
    /// from the beginning on.
    #[test]
    fn work_extends_a_stop_and_not_the_time_between() {
        let dir = crate::short_dir::tempdir().unwrap();
        let path = dir.path().join("progress.sock");
        let receiver = UnixDatagram::bind(&path).unwrap();
        receiver.set_nonblocking(true).unwrap();
        let notifier = WorkNotifier::new(Some(path.clone().into_os_string()));
        let received = || {
            let mut message = [0; 128];
            let received = receiver.recv(&mut message);
            received.ok().map(|len| message[..len].to_vec())
        };
        notifier.ready().unwrap();
        assert!(received().is_some());
        notifier.progress_at(Duration::from_secs(1000));
        assert_eq!(received(), None);
        let stopping = Some(STOPPING_NOTIFICATION.to_vec());
        notifier.stopping_at(Duration::from_secs(1010));
        assert_eq!(received(), stopping);
        for (elapsed, sent) in [(1039, false), (1040, true), (1041, false), (1300, true)] {
            notifier.progress_at(Duration::from_secs(elapsed));
            let expected = stopping.clone().filter(|_| sent);
            assert_eq!(received(), expected, "{elapsed}");
        }
        // Soon after the start, too.
        let notifier = WorkNotifier::new(Some(path.into_os_string()));
        notifier.stopping_at(Duration::from_secs(3));
        assert_eq!(received(), None);
        notifier.progress_at(PROGRESS_INTERVAL);
        assert_eq!(received(), stopping);
        // Nobody listens for a volume that systemd did not start.
        WorkNotifier::new(None).stopping_at(Duration::from_secs(60));
    }

    #[test]
    fn a_failed_extension_permanently_prevents_readiness() {
        let dir = crate::short_dir::tempdir().unwrap();
        let path = dir.path().join("missing.sock");
        let notifier = WorkNotifier::new(Some(path.clone().into_os_string()));
        notifier.progress_at(PROGRESS_INTERVAL);
        // Restoring the destination cannot erase the failed startup contract.
        let receiver = UnixDatagram::bind(&path).unwrap();
        receiver.set_nonblocking(true).unwrap();
        notifier.progress_at(PROGRESS_INTERVAL * 2);
        let startup = Startup::new();
        assert_eq!(
            startup.run(|| notifier.ready().map_err(|error| error.to_string())),
            -1
        );
        assert!(!startup.ready());
        assert_eq!(startup.run(|| panic!("failed startup must not retry")), -1);
        let mut message = [0; 128];
        assert_eq!(
            receiver.recv(&mut message).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    /// The refusal names what the failed extension met and when, not only
    /// that one failed: a full receiver queue, a refused connection and a
    /// missing socket call for different repairs.
    #[test]
    fn a_failed_extension_reports_its_os_error_and_time() {
        let dir = crate::short_dir::tempdir().unwrap();
        let path = dir.path().join("missing.sock");
        let notifier = WorkNotifier::new(Some(path.into_os_string()));
        notifier.probing_at(Duration::from_secs(95));
        let error = notifier.ready().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        let text = error.to_string();
        assert!(text.contains("startup progress notification"), "{text}");
        assert!(text.contains("95s"), "{text}");
        assert!(
            text.contains(&io::Error::from_raw_os_error(libc::ENOENT).to_string()),
            "{text}"
        );
        // The failure stays the same at every later look.
        assert_eq!(notifier.ready().unwrap_err().to_string(), text);
    }

    #[test]
    fn advancing_recovery_outlives_the_initial_deadline_before_ready() {
        use maki_core::volume::{Volume, VolumeOptions};
        use maki_format::{geometry::Geometry, init, superblock::Superblock};
        use std::sync::atomic::AtomicU64;

        let backing = std::sync::Arc::new(maki_backing::MemBacking::new());
        init::create_volume(
            backing.as_ref(),
            Superblock {
                generation: 0,
                volume_uuid: uuid::Uuid::from_u128(0xDEAD11),
                provider_type: "fake".into(),
                crypto_compatibility_id: "test-profile-v1".into(),
                key_identity: "fixture".into(),
                geometry: Geometry::compute(512, 512, 512, 512, 512 * 64, 512 * 64).unwrap(),
                format_version: 1,
                created_unix: 0,
            },
        )
        .unwrap();
        let mut volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
        for unit in 0..16 {
            volume.write_ct(unit, &[unit as u8; 512], false).unwrap();
        }
        volume.flush().unwrap();
        drop(volume);

        let dir = crate::short_dir::tempdir().unwrap();
        let path = dir.path().join("progress.sock");
        let receiver = UnixDatagram::bind(&path).unwrap();
        receiver.set_nonblocking(true).unwrap();
        let notifier = WorkNotifier::new(Some(path.into_os_string()));
        let elapsed = AtomicU64::new(0);
        let deadline = AtomicU64::new(180);
        let startup = Startup::new();
        assert_eq!(
            startup.run(|| {
                let volume = Volume::recover_with_progress(
                    backing.clone(),
                    VolumeOptions::default(),
                    &|| {
                        // Logical time makes every completed work item take 30s.
                        // No wall-clock sleep or background keepalive is involved.
                        let now = elapsed.fetch_add(30, Ordering::SeqCst) + 30;
                        assert!(now < deadline.load(Ordering::SeqCst));
                        notifier.progress_at(Duration::from_secs(now));
                        let mut message = [0; 128];
                        let len = receiver.recv(&mut message).unwrap();
                        assert_eq!(&message[..len], PROGRESS_NOTIFICATION);
                        deadline.store(now + 180, Ordering::SeqCst);
                    },
                )
                .map_err(|error| error.to_string())?;
                assert_eq!(volume.checkpoint_sequence(), 16);
                assert_eq!(volume.read_ct(15).unwrap().unwrap().1, vec![15; 512]);
                notifier.ready().map_err(|error| error.to_string())
            }),
            0
        );
        assert!(elapsed.load(Ordering::SeqCst) > 180);
        assert!(startup.ready());
        assert_eq!(
            startup.run(|| panic!("ready startup must not initialize twice")),
            0
        );
        let mut message = [0; 128];
        let len = receiver.recv(&mut message).unwrap();
        assert_eq!(&message[..len], b"READY=1\nSTATUS=Ready");
        assert_eq!(
            receiver.recv(&mut message).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn concurrent_callbacks_initialize_and_notify_only_once() {
        let startup = std::sync::Arc::new(Startup::new());
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let startup = startup.clone();
                let calls = calls.clone();
                std::thread::spawn(move || {
                    startup.run(|| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    })
                })
            })
            .collect();
        for thread in threads {
            assert_eq!(thread.join().unwrap(), 0);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(startup.ready());
    }

    #[test]
    fn errors_and_panics_stay_failed_without_unwinding_across_the_callback_boundary() {
        for panic in [false, true] {
            let startup = Startup::new();
            assert!(!startup.ready());
            assert_eq!(
                startup.run(|| {
                    assert!(!panic, "fixture startup panic");
                    Err("fixture startup error".into())
                }),
                -1
            );
            assert_eq!(startup.run(|| panic!("failed startup must not retry")), -1);
            assert!(!startup.ready());
        }
    }

    #[test]
    fn notification_addresses_fail_closed_and_absence_is_optional() {
        assert!(notify_ready(None).is_ok());
        for bad in ["", "@", "/", "relative", "@has\0nul"] {
            assert!(notify_ready(Some(OsStr::new(bad))).is_err());
        }
        assert!(notify_ready(Some(OsStr::new(&format!("@{}", "x".repeat(108))))).is_err());
        let dir = crate::short_dir::tempdir().unwrap();
        assert!(notify_ready(Some(dir.path().join("missing.sock").as_os_str())).is_err());
    }

    #[test]
    fn notification_uses_path_and_abstract_unix_datagram_addresses() {
        let dir = crate::short_dir::tempdir().unwrap();
        let path = dir.path().join("notify.sock");
        let pathname = UnixDatagram::bind(&path).unwrap();
        notify_ready(Some(path.as_os_str())).unwrap();
        let abstract_name = format!(
            "maki-ready-{}-{}",
            std::process::id(),
            dir.path().file_name().unwrap().to_str().unwrap()
        );
        let abstract_socket = UnixDatagram::bind_addr(
            &SocketAddr::from_abstract_name(abstract_name.as_bytes()).unwrap(),
        )
        .unwrap();
        notify_ready(Some(OsStr::new(&format!("@{abstract_name}")))).unwrap();
        for socket in [pathname, abstract_socket] {
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(1)))
                .unwrap();
            let mut bytes = [0; 64];
            let count = socket.recv(&mut bytes).unwrap();
            assert_eq!(&bytes[..count], b"READY=1\nSTATUS=Ready");
        }
    }

    /// Each kind of listening socket is told apart by its address; a socket
    /// that does not listen is no listener at all.
    #[test]
    fn listeners_are_classified_by_their_address() {
        use std::os::fd::AsRawFd;

        let dir = crate::short_dir::tempdir().unwrap();
        let path = dir.path().join("nbd.sock");
        let pathname = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert_eq!(
            listener(pathname.as_raw_fd()).unwrap(),
            Some(Listener::Pathname(path.to_str().unwrap().into()))
        );
        let name = format!(
            "maki-listener-{}-{}",
            std::process::id(),
            dir.path().file_name().unwrap().to_str().unwrap()
        );
        let abstract_listener = std::os::unix::net::UnixListener::bind_addr(
            &SocketAddr::from_abstract_name(name.as_bytes()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            listener(abstract_listener.as_raw_fd()).unwrap(),
            Some(Listener::Other("an abstract Unix socket".into()))
        );
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert_eq!(
            listener(tcp.as_raw_fd()).unwrap(),
            Some(Listener::Other(format!(
                "TCP address {}",
                tcp.local_addr().unwrap()
            )))
        );
        let datagram = UnixDatagram::bind(dir.path().join("datagram.sock")).unwrap();
        assert_eq!(listener(datagram.as_raw_fd()).unwrap(), None);
        let file = std::fs::File::open(dir.path()).unwrap();
        assert_eq!(listener(file.as_raw_fd()).unwrap(), None);
    }

    /// Any listener that is not a Unix pathname socket refuses startup,
    /// with `nbd.socket` unset as well as beside the pathname it names.
    #[test]
    fn a_listener_other_than_a_unix_pathname_refuses_startup() {
        let tcp = || Listener::Other("TCP address 0.0.0.0:10809".into());
        let pathname = || Listener::Pathname("/run/maki/example/nbd.sock".into());
        for (configured, listeners) in [
            (None, vec![(4, tcp())]),
            (None, vec![(3, pathname()), (4, tcp())]),
            (
                Some("/run/maki/example/nbd.sock"),
                vec![(3, pathname()), (4, tcp())],
            ),
            (
                None,
                vec![(3, Listener::Other("an abstract Unix socket".into()))],
            ),
        ] {
            let error = select_nbd_socket(configured, listeners).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            let message = error.to_string();
            assert!(
                message.contains("not a Unix pathname socket") && message.contains("-U"),
                "{message}"
            );
        }
        assert_eq!(
            select_nbd_socket(Some("/run/maki/example/nbd.sock"), vec![(3, pathname())])
                .unwrap()
                .as_deref(),
            Some("/run/maki/example/nbd.sock")
        );
        assert_eq!(
            select_nbd_socket(None, vec![(3, pathname())])
                .unwrap()
                .as_deref(),
            Some("/run/maki/example/nbd.sock")
        );
        // nbdkit -s serves its standard input and listens on nothing.
        assert_eq!(select_nbd_socket(None, Vec::new()).unwrap(), None);
    }

    #[test]
    fn maximum_length_abstract_address_is_supported() {
        let prefix = format!("maki-ready-max-{}-", std::process::id());
        let name = format!("{prefix}{}", "x".repeat(107 - prefix.len()));
        let receiver =
            UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(name.as_bytes()).unwrap())
                .unwrap();
        receiver
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        notify_ready(Some(OsStr::new(&format!("@{name}")))).unwrap();
        let mut bytes = [0; 64];
        let count = receiver.recv(&mut bytes).unwrap();
        assert_eq!(&bytes[..count], b"READY=1\nSTATUS=Ready");
    }
}
