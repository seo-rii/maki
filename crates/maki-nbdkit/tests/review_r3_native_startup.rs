//! Native, rootless startup qualification. No NBD client is opened before
//! readiness: recovery, provider validation and control binding must happen
//! independently of the first connection.
#![cfg(target_os = "linux")]

#[cfg(target_os = "linux")]
#[path = "../../maki-witness/tests/support/witness_tls.rs"]
mod witness_tls;

#[path = "support/native_plugin.rs"]
mod native_plugin;

#[path = "support/volume_config.rs"]
mod volume_config;

#[path = "support/short_dir.rs"]
mod short_dir;

#[path = "support/private_dir.rs"]
mod private_dir;

use std::io;
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(8);

/// Whether nbdkit can run here, probed once. Every test that cannot run
/// says so in its own output: a notice from the first caller alone left the
/// others reporting a bare `ok`.
fn native_available() -> bool {
    static AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let available =
        *AVAILABLE.get_or_init(|| match Command::new("nbdkit").arg("--version").output() {
            Ok(output) => {
                assert!(output.status.success(), "installed nbdkit cannot run");
                true
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => panic!("nbdkit probe failed: {error}"),
        });
    if !available {
        eprintln!("nbdkit unavailable; skipping optional native startup qualification");
    }
    available
}

struct Fixture {
    dir: tempfile::TempDir,
    config: PathBuf,
    control: PathBuf,
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        Self::with("", "")
    }

    /// A volume whose `[backing]` table also holds `backing` and whose
    /// configuration ends with `sections` (TOML tables).
    fn with(backing: &str, sections: &str) -> Self {
        let dir = short_dir::tempdir().unwrap();
        let root = dir.path().join("volume");
        let control = dir.path().join("control.sock");
        let config = dir.path().join("volume.toml");
        let raw = format!(
            r#"
config_schema_version = 1
[volume]
name = "native-startup"
max_virtual_size = "2MiB"
shard_logical_size = "256KiB"
[crypto]
provider = "fake"
crypto_compatibility_id = "test-profile-v1"
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4104
[backing]
root = {root:?}
{backing}
[control]
socket = {control:?}
{sections}
"#
        );
        volume_config::write(&config, &raw).unwrap();
        maki_nbdkit::daemon::create_volume_from_config_str(&raw).unwrap();
        Self {
            dir,
            config,
            control,
            root,
        }
    }

    fn notify(&self) -> (UnixDatagram, PathBuf) {
        let path = self.dir.path().join("notify.sock");
        let socket = UnixDatagram::bind(&path).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        (socket, path)
    }
}

struct Server {
    child: Child,
    stderr: tempfile::NamedTempFile,
}

impl Server {
    fn start(fixture: &Fixture, notify: Option<&Path>) -> Self {
        let mut command = Command::new("nbdkit");
        command.arg("-U").arg(fixture.dir.path().join("nbd.sock"));
        Self::start_command(fixture, notify, command)
    }

    /// `command` runs nbdkit with its listener arguments; the plugin, its
    /// configuration and the process settings are added here.
    fn start_command(fixture: &Fixture, notify: Option<&Path>, mut command: Command) -> Self {
        let plugin = native_plugin::path();
        let stderr = tempfile::NamedTempFile::new_in(fixture.dir.path()).unwrap();
        let stdout = tempfile::NamedTempFile::new_in(fixture.dir.path()).unwrap();
        command
            .arg("--foreground")
            .arg("--exit-with-parent")
            .arg(plugin)
            .arg(format!("config={}", fixture.config.display()))
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(stdout.reopen().unwrap())
            .stderr(stderr.reopen().unwrap());
        if let Some(notify) = notify {
            command.env("NOTIFY_SOCKET", notify);
        } else {
            command.env_remove("NOTIFY_SOCKET");
        }
        Self {
            child: command
                .spawn()
                .expect("nbdkit is required for this native test"),
            stderr,
        }
    }

    fn diagnostics(&mut self) -> String {
        use std::io::Read;
        // Inspect a bounded log only after this process has fully exited.
        if !self.stop_and_reap() {
            return "native process could not be reaped before the deadline; log left unread"
                .into();
        }
        let mut bytes = Vec::new();
        self.stderr
            .reopen()
            .unwrap()
            .take(4096)
            .read_to_end(&mut bytes)
            .unwrap();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn stop_and_reap(&mut self) -> bool {
        if self.child.try_wait().ok().flatten().is_some() {
            return true;
        }
        unsafe {
            libc::kill(-(self.child.id() as i32), libc::SIGKILL);
        }
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(2) {
            if self.child.try_wait().ok().flatten().is_some() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    fn wait_ready(&mut self, socket: &UnixDatagram) {
        let start = Instant::now();
        while start.elapsed() < DEADLINE {
            if ready(socket) {
                return;
            }
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "startup exited before READY: {}",
                self.diagnostics()
            );
        }
        panic!(
            "startup did not send READY before the deadline: {}",
            self.diagnostics()
        );
    }

    fn wait_failure_without_ready(&mut self, socket: &UnixDatagram) -> ExitStatus {
        let start = Instant::now();
        while start.elapsed() < DEADLINE {
            assert!(!ready(socket), "failed startup announced READY");
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(!status.success(), "invalid startup exited successfully");
                assert!(!ready(socket), "failed startup left a READY notification");
                return status;
            }
        }
        panic!(
            "invalid startup stayed alive until the deadline: {}",
            self.diagnostics()
        );
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // Only the test's own process group. Every polling loop has a bound.
        self.stop_and_reap();
    }
}

fn ready(socket: &UnixDatagram) -> bool {
    let mut buffer = [0; 4096];
    match socket.recv(&mut buffer) {
        Ok(count) => buffer[..count]
            .split(|byte| *byte == b'\n')
            .any(|line| line == b"READY=1"),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            false
        }
        Err(error) => panic!("notification receive failed: {error}"),
    }
}

fn status(path: &Path) -> serde_json::Value {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(3), async {
                let mut stream = tokio::net::UnixStream::connect(path)
                    .await
                    .expect("READY requires an already bound control socket");
                maki_control::protocol::send_command(
                    &mut stream,
                    &maki_control::protocol::Request::new("status"),
                )
                .await
                .unwrap();
                maki_control::protocol::read_response(&mut stream)
                    .await
                    .unwrap()
            })
            .await
            .expect("control status deadline")
        })
}

#[test]
fn ready_without_a_first_nbd_client_requires_recovery_and_control_binding() {
    if !native_available() {
        return;
    }
    let fixture = Fixture::new();
    let (notify, notify_path) = fixture.notify();
    let mut server = Server::start(&fixture, Some(&notify_path));
    server.wait_ready(&notify);
    let response = status(&fixture.control);
    assert_eq!(response["ok"], true);
    assert_eq!(response["data"]["io_state"], "running");
    use maki_backing::Backing;
    let backing = maki_backing::FileBacking::new(&fixture.root).unwrap();
    assert!(
        backing.try_lock(maki_format::layout::VOLUME_LOCK).is_err(),
        "recovered volume lock must already be held at READY"
    );
}

#[test]
fn invalid_configuration_exits_without_ready_or_a_client() {
    if !native_available() {
        return;
    }
    let fixture = Fixture::new();
    volume_config::write(&fixture.config, "not valid TOML").unwrap();
    let (notify, notify_path) = fixture.notify();
    let mut server = Server::start(&fixture, Some(&notify_path));
    server.wait_failure_without_ready(&notify);
    // The refusal must be the configuration's: a plugin that fails to load
    // or an nbdkit that rejects its arguments also exits before READY.
    let diagnostics = server.diagnostics();
    assert!(
        diagnostics.contains("maki-nbdkit: startup failed")
            && diagnostics.contains("config parse error"),
        "{diagnostics}"
    );
    assert!(!fixture.control.exists());
}

#[test]
fn failed_recovery_exits_without_ready_or_a_client() {
    if !native_available() {
        return;
    }
    let fixture = Fixture::new();
    std::fs::remove_file(fixture.root.join(maki_format::layout::SUPERBLOCK_A)).unwrap();
    std::fs::remove_file(fixture.root.join(maki_format::layout::SUPERBLOCK_B)).unwrap();
    let (notify, notify_path) = fixture.notify();
    let mut server = Server::start(&fixture, Some(&notify_path));
    server.wait_failure_without_ready(&notify);
    // The refusal must be recovery's, not any earlier failure to start.
    let diagnostics = server.diagnostics();
    assert!(
        diagnostics.contains("maki-nbdkit: startup failed")
            && diagnostics.contains("no valid superblock"),
        "{diagnostics}"
    );
    assert!(!fixture.control.exists());
}

#[test]
fn provider_selftest_failure_exits_without_ready() {
    if !native_available() {
        return;
    }
    let fixture = Fixture::new();
    let raw = std::fs::read_to_string(&fixture.config)
        .unwrap()
        .replace("test-profile-v1", "different-profile");
    volume_config::write(&fixture.config, raw).unwrap();
    let (notify, path) = fixture.notify();
    let mut server = Server::start(&fixture, Some(&path));
    server.wait_failure_without_ready(&notify);
    assert!(
        server.diagnostics().contains("compatibility"),
        "{}",
        server.diagnostics()
    );
    assert!(!fixture.control.exists());
}

#[test]
fn control_socket_directory_fails_validation_without_ready() {
    if !native_available() {
        return;
    }
    let fixture = Fixture::new();
    std::fs::create_dir(&fixture.control).unwrap();
    let (notify, path) = fixture.notify();
    let mut server = Server::start(&fixture, Some(&path));
    server.wait_failure_without_ready(&notify);
    let diagnostics = server.diagnostics();
    assert!(
        diagnostics.contains("config invalid: control.socket names a directory"),
        "{diagnostics}"
    );
    assert!(fixture.control.is_dir());
}

#[test]
fn control_bind_failure_exits_without_ready() {
    if !native_available() {
        return;
    }
    let fixture = Fixture::new();
    // A live listener passes path validation and blocks socket publication.
    let _other_listener = std::os::unix::net::UnixListener::bind(&fixture.control).unwrap();
    let (notify, path) = fixture.notify();
    let mut server = Server::start(&fixture, Some(&path));
    server.wait_failure_without_ready(&notify);
    let diagnostics = server.diagnostics();
    assert!(
        diagnostics.contains("control socket")
            && diagnostics.contains("already has a live listener"),
        "{diagnostics}"
    );
    assert!(fixture.control.exists());
}

#[test]
fn malformed_and_unreachable_notify_destinations_fail_startup() {
    if !native_available() {
        return;
    }
    for malformed in [false, true] {
        let fixture = Fixture::new();
        let (notify, _) = fixture.notify();
        let path = if malformed {
            PathBuf::from("relative-notify")
        } else {
            fixture.dir.path().join("absent.sock")
        };
        let mut server = Server::start(&fixture, Some(&path));
        server.wait_failure_without_ready(&notify);
        assert!(
            server.diagnostics().contains("readiness notification"),
            "{}",
            server.diagnostics()
        );
        // The attach had bound the control socket. nbdkit exits as soon as
        // after_fork fails, without calling unload, so the plugin must shut
        // the adapter down itself, which removes the socket.
        assert!(
            !fixture.control.exists(),
            "a failed readiness notification left the control socket"
        );
    }
}

/// A remote rollback witness the test serves on a loopback listener it
/// holds for its whole life (one authenticated RPC per connection).
struct Witness {
    address: std::net::SocketAddr,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
    writer: maki_witness::TlsFiles,
    _state: tempfile::TempDir,
    _tls: tempfile::TempDir,
}

impl Witness {
    fn start() -> Self {
        use maki_witness::{certificate_fingerprint, Principal, Role, Server, ServerOptions};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};
        let state = private_dir::tempdir().unwrap();
        let tls = tempfile::tempdir().unwrap();
        let server_key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let writer_key = rcgen::generate_simple_self_signed(vec!["writer".into()]).unwrap();
        let server_files =
            witness_tls::write(tls.path(), "server", &server_key, &writer_key.cert.pem());
        let writer = witness_tls::write(tls.path(), "writer", &writer_key, &server_key.cert.pem());
        let server = Server::new(ServerOptions {
            tls: server_files,
            principals: vec![Principal {
                certificate_sha256: certificate_fingerprint(writer_key.cert.der()),
                role: Role::Writer,
            }],
            timeout_ms: 2000,
            max_connections: 2,
        })
        .unwrap();
        let store = Arc::new(Mutex::new(
            maki_backing::remote_witness::StateStore::create(state.path(), [7; 16]).unwrap(),
        ));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let ending = stop.clone();
        let worker = std::thread::spawn(move || {
            let handler = move |role, value: &[u8], _| {
                let request = serde_json::from_slice(value).map_err(io::Error::other)?;
                let result = store.lock().unwrap().handle(role, &request)?;
                serde_json::to_value(result).map_err(io::Error::other)
            };
            for socket in listener.incoming() {
                if ending.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(socket) = socket else { continue };
                let _ = server.handle_connection(socket, &handler);
            }
        });
        Self {
            address,
            stop,
            worker: Some(worker),
            writer,
            _state: state,
            _tls: tls,
        }
    }

    /// `[backing]` keys that leave room for the rollback capacity below.
    const BACKING: &'static str = r#"journal_segment_size = "64KiB"
journal_max_bytes = "2MiB"
checkpoint_reserve_bytes = "64KiB"
journal_emergency_reserve_bytes = "64KiB"
"#;

    /// The configuration tables that protect a volume with this witness.
    fn sections(&self) -> String {
        format!(
            r#"[backing.rollback_protection]
capacity = "16MiB"
[backing.rollback_protection.remote]
address = "{}"
server_name = "localhost"
timeout_ms = 2000
ca_file = {:?}
client_cert_file = {:?}
client_key_file = {:?}
"#,
            self.address,
            self.writer.ca_file.display().to_string(),
            self.writer.cert_file.display().to_string(),
            self.writer.key_file.display().to_string()
        )
    }
}

impl Drop for Witness {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(self.address);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// The attach claims and activates a writer session at the remote witness
/// before the readiness notification is sent. When that notification fails,
/// nbdkit exits without calling unload and without running destructors, so
/// the session stayed active and the next start's claim was refused until an
/// administrator took it over. The plugin now shuts the adapter down itself,
/// which releases the session.
#[test]
fn a_failed_readiness_notification_releases_the_remote_writer_session() {
    if !native_available() {
        return;
    }
    let witness = Witness::start();
    let fixture = Fixture::with(Witness::BACKING, &witness.sections());
    let (notify, _) = fixture.notify();
    let absent = fixture.dir.path().join("absent.sock");
    let mut server = Server::start(&fixture, Some(&absent));
    server.wait_failure_without_ready(&notify);
    let diagnostics = server.diagnostics();
    assert!(
        diagnostics.contains("readiness notification"),
        "{diagnostics}"
    );
    let raw = std::fs::read_to_string(&fixture.config).unwrap();
    let parsed = maki_nbdkit::daemon::parse_and_validate(&raw).unwrap();
    // Opening the backing claims a writer, which the witness refuses unless
    // the previous session was released. Dropping it releases this claim.
    let reopened = maki_nbdkit::daemon::build_backing(&parsed);
    assert!(
        reopened.is_ok(),
        "the writer session of the failed start is still claimed: {:?}; {diagnostics}",
        reopened.err()
    );
}

#[test]
fn abstract_notification_completes_before_the_first_client() {
    if !native_available() {
        return;
    }
    use std::os::linux::net::SocketAddrExt;
    let fixture = Fixture::new();
    let name = format!(
        "maki-native-{}-{}",
        std::process::id(),
        fixture.dir.path().file_name().unwrap().to_str().unwrap()
    );
    let notify = UnixDatagram::bind_addr(
        &std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap(),
    )
    .unwrap();
    notify
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let mut server = Server::start(&fixture, Some(Path::new(&format!("@{name}"))));
    server.wait_ready(&notify);
    let response = status(&fixture.control);
    assert_eq!(response["ok"], true);
    assert_eq!(
        response["data"]["nbd_socket"],
        fixture.dir.path().join("nbd.sock").to_str().unwrap()
    );
}

#[test]
fn manual_start_without_notify_still_initializes_before_any_client() {
    if !native_available() {
        return;
    }
    let fixture = Fixture::new();
    let mut server = Server::start(&fixture, None);
    let started = Instant::now();
    while !fixture.control.exists() && started.elapsed() < DEADLINE {
        assert!(
            server.child.try_wait().unwrap().is_none(),
            "{}",
            server.diagnostics()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        fixture.control.exists(),
        "manual startup must initialize control without a client"
    );
    assert_eq!(status(&fixture.control)["ok"], true);
}

#[test]
fn first_nbd_opens_do_not_reinitialize_or_send_duplicate_ready() {
    if !native_available() {
        return;
    }
    for program in ["nbdinfo", "timeout"] {
        if Command::new(program).arg("--version").output().is_err() {
            eprintln!("{program} unavailable; skipping native first-open qualification");
            return;
        }
    }
    let fixture = Fixture::new();
    let (notify, path) = fixture.notify();
    let mut server = Server::start(&fixture, Some(&path));
    server.wait_ready(&notify);
    for _ in 0..2 {
        let output = Command::new("timeout")
            .args(["--kill-after=1s", "5s", "nbdinfo", "--json", "--list"])
            .arg(format!(
                "nbd+unix:///?socket={}",
                fixture.dir.path().join("nbd.sock").display()
            ))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "native first-open negotiation failed"
        );
    }
    assert!(!ready(&notify), "first opens must not send another READY");
    assert_eq!(status(&fixture.control)["ok"], true);
}

// F08: an explicit helper endpoint must name this nbdkit listener.
#[test]
fn review_f08_socket_mismatch_fails_before_ready_and_recovery() {
    if !native_available() {
        return;
    }
    let fixture = Fixture::new();
    let configured = fixture.dir.path().join("configured.sock");
    let raw = std::fs::read_to_string(&fixture.config).unwrap();
    volume_config::write(
        &fixture.config,
        format!("{raw}\n[nbd]\nsocket = {configured:?}\n"),
    )
    .unwrap();
    let (notify, notify_path) = fixture.notify();
    let mut server = Server::start(&fixture, Some(&notify_path));
    server.wait_failure_without_ready(&notify);
    assert!(server.diagnostics().contains("nbd.socket"));
    assert!(!fixture.control.exists());
    assert!(!configured.exists());
}

#[test]
fn review_f08_matching_explicit_socket_becomes_ready() {
    if !native_available() {
        return;
    }
    let fixture = Fixture::new();
    let configured = fixture.dir.path().join("nbd.sock");
    let raw = std::fs::read_to_string(&fixture.config).unwrap();
    volume_config::write(
        &fixture.config,
        format!("{raw}\n[nbd]\nsocket = {configured:?}\n"),
    )
    .unwrap();
    let (notify, notify_path) = fixture.notify();
    let mut server = Server::start(&fixture, Some(&notify_path));
    server.wait_ready(&notify);
    let response = status(&fixture.control);
    assert_eq!(response["ok"], true);
    assert_eq!(response["data"]["nbd_socket"], configured.to_str().unwrap());
}

#[test]
fn review_f08_unrelated_configured_socket_does_not_prove_this_listener() {
    if !native_available() {
        return;
    }
    let fixture = Fixture::new();
    let configured = fixture.dir.path().join("other-process.sock");
    let _other_listener = std::os::unix::net::UnixListener::bind(&configured).unwrap();
    let raw = std::fs::read_to_string(&fixture.config).unwrap();
    volume_config::write(
        &fixture.config,
        format!("{raw}\n[nbd]\nsocket = {configured:?}\n"),
    )
    .unwrap();
    let (notify, notify_path) = fixture.notify();
    let mut server = Server::start(&fixture, Some(&notify_path));
    server.wait_failure_without_ready(&notify);
    assert!(server.diagnostics().contains("nbd.socket"));
    assert!(!fixture.control.exists());
    assert!(configured.exists());
}

/// nbdkit started without `-U` listens on TCP (port 10809 on every
/// interface by default), where anyone who reaches the port reads and writes
/// the plaintext. Startup must refuse that before recovery and READY, also
/// with `nbd.socket` unset. Port 0 on the loopback address lets the kernel
/// pick a port no other test can be handed.
#[test]
fn a_tcp_listener_fails_startup_without_ready() {
    if !native_available() {
        return;
    }
    let fixture = Fixture::new();
    let (notify, notify_path) = fixture.notify();
    let mut command = Command::new("nbdkit");
    command.args(["-p", "0", "-i", "127.0.0.1"]);
    let mut server = Server::start_command(&fixture, Some(&notify_path), command);
    server.wait_failure_without_ready(&notify);
    let diagnostics = server.diagnostics();
    assert!(
        diagnostics.contains("127.0.0.1") && diagnostics.contains("not a Unix pathname socket"),
        "{diagnostics}"
    );
    assert!(!fixture.control.exists());
}

/// nbdkit started by socket activation (`LISTEN_FDS`) serves every
/// descriptor it is handed: a TCP listener beside the pathname listener that
/// `nbd.socket` names is served too, so it fails startup as well.
#[test]
fn a_tcp_listener_beside_the_configured_pathname_listener_fails_startup() {
    if !native_available() {
        return;
    }
    let fixture = Fixture::new();
    let path = fixture.dir.path().join("nbd.sock");
    configure_socket(&fixture, &path);
    let unix = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = tcp.local_addr().unwrap();
    let (notify, notify_path) = fixture.notify();
    let command = socket_activated(&[&unix, &tcp]);
    let mut server = Server::start_command(&fixture, Some(&notify_path), command);
    server.wait_failure_without_ready(&notify);
    let diagnostics = server.diagnostics();
    assert!(
        diagnostics.contains(&address.to_string())
            && diagnostics.contains("not a Unix pathname socket"),
        "{diagnostics}"
    );
    assert!(!fixture.control.exists());
}

/// The same socket activation with the pathname listener alone becomes
/// ready: the refusal above is the TCP listener's, not the activation's.
#[test]
fn a_socket_activated_pathname_listener_alone_becomes_ready() {
    if !native_available() {
        return;
    }
    let fixture = Fixture::new();
    let path = fixture.dir.path().join("nbd.sock");
    configure_socket(&fixture, &path);
    let unix = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let (notify, notify_path) = fixture.notify();
    let command = socket_activated(&[&unix]);
    let mut server = Server::start_command(&fixture, Some(&notify_path), command);
    server.wait_ready(&notify);
    let response = status(&fixture.control);
    assert_eq!(response["ok"], true);
    assert_eq!(response["data"]["nbd_socket"], path.to_str().unwrap());
}

fn configure_socket(fixture: &Fixture, path: &Path) {
    let raw = std::fs::read_to_string(&fixture.config).unwrap();
    volume_config::write(
        &fixture.config,
        format!("{raw}\n[nbd]\nsocket = {path:?}\n"),
    )
    .unwrap();
}

/// nbdkit, through a shell that names its own PID (which `exec` keeps) as
/// `LISTEN_PID`, with `listeners` at descriptors 3 and 4, as systemd's
/// socket activation hands them over. The test keeps its listeners open
/// for the whole run.
fn socket_activated(listeners: &[&dyn std::os::fd::AsRawFd]) -> Command {
    assert!(matches!(listeners.len(), 1 | 2));
    let first = listeners[0].as_raw_fd();
    let second = listeners.get(1).map(|listener| listener.as_raw_fd());
    let mut command = Command::new("sh");
    command.args([
        "-c",
        &format!(
            "LISTEN_PID=$$ LISTEN_FDS={} exec nbdkit \"$@\"",
            listeners.len()
        ),
        "sh",
    ]);
    // SAFETY: between fork and exec this calls only fcntl, dup2 and close,
    // which are async-signal-safe, and allocates nothing.
    unsafe {
        command.pre_exec(move || {
            // Copy each listener above the targets first, so that placing
            // one never closes the other, then close the copies: nbdkit
            // must see each listener once, at 3 or 4, without close-on-exec.
            let first = libc::fcntl(first, libc::F_DUPFD, 10);
            let second = second.map(|fd| libc::fcntl(fd, libc::F_DUPFD, 10));
            if first < 0 || libc::dup2(first, 3) < 0 || libc::close(first) < 0 {
                return Err(io::Error::last_os_error());
            }
            if let Some(second) = second {
                if second < 0 || libc::dup2(second, 4) < 0 || libc::close(second) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    command
}
