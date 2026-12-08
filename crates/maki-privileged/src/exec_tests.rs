use super::*;

/// Fixture directories are named by pid + wall clock; the clock can repeat
/// within one process (coarse ticks), so a per-process sequence keeps them
/// unique.
static FIXTURE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
use std::collections::HashMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;

use crate::config::{parse, AttachOverrides};
use crate::plan::{
    plan_attach, plan_detach, plan_grow, AttachRequest, GrowRequest, AUTO_NBD_DEVICE,
};

/// Starts the text of every panic with which a fixture stands for the
/// helper process being killed.
pub(super) const FIXTURE_KILL: &str = "fixture: helper killed";

/// Whether `run`, which a fixture is set to kill, died by that kill. Any
/// other panic (an executor bug, a fixture refusing a command it does not
/// model) goes on unwinding: it is the test's failure, not the kill.
pub(super) fn killed(run: impl FnOnce()) -> bool {
    let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) else {
        return false;
    };
    let text = payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&'static str>().copied());
    if text.is_some_and(|text| text.starts_with(FIXTURE_KILL)) {
        return true;
    }
    std::panic::resume_unwind(payload)
}

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "maki-exec-state-{}-{}",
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

    fn state(&self) -> TrustedState {
        state_at(&self.0)
    }
}

/// The attach state below the fixture directory `root`, opened anew: its
/// lock is a file description of its own, as another helper's would be.
fn state_at(root: &Path) -> TrustedState {
    TrustedState::open_beneath(
        File::open(root).unwrap(),
        Path::new("state"),
        root.metadata().unwrap().uid(),
    )
    .unwrap()
}

/// Whether no helper holds `state`'s attach lock: taking it does not wait.
/// A lock taken here is released at once.
fn lock_is_free(state: &TrustedState) -> bool {
    state.lock_until(Instant::now()).is_ok()
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn request() -> AttachRequest {
    parse("volume_uuid = '0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c'\n")
        .unwrap()
        .into_request("pg", AttachOverrides::default(), true)
        .unwrap()
}

fn pinned_request() -> AttachRequest {
    parse(
        r#"volume_uuid = '0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c'
[lvm_identity]
pv_uuids = ['111111-2222-3333-4444-5555-6666-777777']
vg_uuid = 'aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg'
lv_uuid = 'hhhhhh-iiii-jjjj-kkkk-llll-mmmm-nnnnnn'
"#,
    )
    .unwrap()
    .into_request("pg", AttachOverrides::default(), true)
    .unwrap()
}

#[test]
fn nbd_steps_address_the_validated_kernel_index() {
    assert_eq!(nbd_step_index("/dev/nbd15").unwrap(), 15);
    for device in ["nbd15", "/dev/sda", "/dev/nbd01", "/dev/nbd"] {
        assert!(nbd_step_index(device).is_err(), "{device}");
    }
}

/// A fake `/sys/block` with one directory per `(device, pid, backend)`.
fn raw_sysfs(fixture: &Fixture, devices: &[(&str, bool, Option<&str>)]) -> PathBuf {
    let sysfs = fixture.0.join("block");
    for (name, pid, backend) in devices {
        let directory = sysfs.join(name);
        std::fs::create_dir_all(&directory).unwrap();
        if *pid {
            std::fs::write(directory.join("pid"), "4242\n").unwrap();
        }
        if let Some(backend) = backend {
            std::fs::write(directory.join("backend"), format!("{backend}\n")).unwrap();
        }
    }
    sysfs
}

/// `nbd-connect` takes only a device that shows no connection and that no
/// trusted record names: a raw connection must never take another
/// attachment's device, connected or not.
#[test]
fn a_raw_connection_takes_only_a_free_device_no_record_names() {
    let fixture = Fixture::new();
    let sysfs = raw_sysfs(
        &fixture,
        &[
            ("nbd4", false, None),
            (
                "nbd5",
                true,
                Some("maki-0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c"),
            ),
            ("nbd6", true, None),
            ("nbd7", false, None),
            ("nbd8", false, Some("")),
        ],
    );
    let reserved = BTreeMap::from([("/dev/nbd7".to_string(), "db".to_string())]);
    for free in ["/dev/nbd4", "/dev/nbd8"] {
        raw_device_is_free(&sysfs, free, &reserved).unwrap();
    }
    for (device, why) in [
        ("/dev/nbd5", "already connected"),
        ("/dev/nbd6", "backend identifier"),
        ("/dev/nbd7", "volume db"),
    ] {
        let error = raw_device_is_free(&sysfs, device, &reserved).unwrap_err();
        assert!(error.to_string().contains(why), "{device}: {error}");
    }
}

/// `connect_raw` checks everything before it connects: a device a trusted
/// record names is refused even while it shows no connection, and so is a
/// value it must not take, before any step runs or socket opens.
#[test]
fn a_raw_connect_checks_the_device_and_its_values_before_connecting() {
    const OURS: &str = "maki-bootstrap-0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c";
    const SOCKET: &str = "/run/maki/pg/nbd.sock";
    let _netlink = crate::nbd_kernel::netlink::refuse_sockets();
    let fixture = Fixture::new();
    let sysfs = raw_sysfs(
        &fixture,
        &[
            ("nbd4", false, None),
            ("nbd5", false, None),
            ("nbd7", false, None),
        ],
    );
    let reserved = BTreeMap::from([("/dev/nbd7".to_string(), "db".to_string())]);
    for (socket, device, block_size, identifier, why) in [
        (SOCKET, "/dev/nbd7", 4096, OURS, "volume db"),
        (
            SOCKET,
            "/dev/nbd4",
            4096,
            "maki-0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c",
            "attach record",
        ),
        ("run/maki/pg/nbd.sock", "/dev/nbd4", 4096, OURS, "absolute"),
        (SOCKET, "/dev/nbd4", 1000, OURS, "--block-size"),
        (SOCKET, "/dev/nbd04", 4096, OURS, "invalid NBD device"),
    ] {
        let mut connected = false;
        let error = connect_raw_with(
            &sysfs,
            &reserved,
            socket,
            device,
            block_size,
            identifier,
            |_, _, _| {
                connected = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains(why), "{device}: {error}");
        assert!(!connected, "{device}: the connect ran");
    }
    // A free device is connected with the identifier, which the kernel must
    // then show.
    let mut steps = Vec::new();
    connect_raw_with(
        &sysfs,
        &reserved,
        SOCKET,
        "/dev/nbd4",
        512,
        OURS,
        |step, identifier, _| {
            steps.push((step.clone(), identifier.to_string()));
            std::fs::write(sysfs.join("nbd4/pid"), "4242\n").unwrap();
            std::fs::write(sysfs.join("nbd4/backend"), format!("{identifier}\n")).unwrap();
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        steps,
        [(
            PlannedStep::NbdConnect {
                socket: SOCKET.into(),
                device: "/dev/nbd4".into(),
                block_size: 512,
            },
            OURS.to_string()
        )]
    );
    // An acknowledged connect the kernel does not show is a failure.
    let error = connect_raw_with(
        &sysfs,
        &reserved,
        SOCKET,
        "/dev/nbd5",
        4096,
        OURS,
        |_, _, _| Ok(()),
    )
    .unwrap_err();
    assert!(error.to_string().contains("shows no connection"), "{error}");
}

/// Run `action` and return what it logged.
fn logged<T>(action: impl FnOnce() -> T) -> (T, String) {
    // A shared callsite must account for both the observing dispatcher
    // and the disabled context on other test threads. With just the first
    // registered, a sibling can cache its own disabled interest for both.
    static QUIET: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    QUIET.get_or_init(|| {
        use tracing_subscriber::layer::SubscriberExt;
        tracing::Dispatch::new(
            tracing_subscriber::registry().with(tracing_subscriber::filter::LevelFilter::OFF),
        )
    });

    #[derive(Clone, Default)]
    struct Lines(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let result = tracing::subscriber::with_default(subscriber, action);
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    (result, text)
}

/// A plan cannot know the backend identifier of a connect, which is made
/// for each attach, and prints a placeholder. The executed step sends a real
/// one, and its log line and its errors name that one: it is what
/// `/sys/block/nbdN/backend` shows, and what `nbd-disconnect` must be given.
#[test]
fn an_executed_connect_names_the_identifier_it_sends() {
    const OURS: &str = "maki-bootstrap-0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c";
    const SOCKET: &str = "/run/maki/pg/nbd.sock";
    let _netlink = crate::nbd_kernel::netlink::refuse_sockets();
    let step = PlannedStep::NbdConnect {
        socket: SOCKET.into(),
        device: "/dev/nbd4".into(),
        block_size: 4096,
    };
    let planned = step.to_string();
    assert!(
        planned.contains("backend identifier '<generated-connection-uuid>'"),
        "{planned}"
    );
    let executed = planned.replace("<generated-connection-uuid>", OURS);

    // The step itself: netlink sockets are refused here, so it fails.
    let (result, log) = logged(|| {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let _netlink = crate::nbd_kernel::netlink::refuse_sockets();
                assert!(run_step(&step, Some("uncaptured-connection")).is_err());
            });
        });
        run_step(&step, Some(OURS))
    });
    match result {
        Err(ExecError::Step { step, .. }) => assert_eq!(step, executed),
        other => panic!("{other:?}"),
    }
    assert!(log.contains(&format!("maki-attach: {executed}")), "{log}");
    assert!(!log.contains("uncaptured-connection"), "{log}");
    assert!(!log.contains("generated-connection-uuid"), "{log}");

    // `nbd-connect` waits for the device as an attach does: that wait is
    // given the same line for its error.
    let fixture = Fixture::new();
    let sysfs = raw_sysfs(&fixture, &[("nbd4", false, None)]);
    let error = connect_raw_with(
        &sysfs,
        &BTreeMap::new(),
        SOCKET,
        "/dev/nbd4",
        4096,
        OURS,
        |_, _, executed| {
            Err(ExecError::Step {
                step: executed.to_string(),
                message: "/dev/nbd4 did not become ready".into(),
            })
        },
    )
    .unwrap_err();
    assert!(
        matches!(&error, ExecError::Step { step, .. } if *step == executed),
        "{error}"
    );
}

/// An attach makes its identifier itself, so the line of its failed connect
/// is the only place that says which connection the attach was.
#[test]
fn an_attach_whose_device_never_becomes_ready_names_its_identifier() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem {
        readiness_failure: true,
        ..Default::default()
    };
    let error = execute_with(&plan_attach(&request()), Some(&state), &mut system)
        .unwrap_err()
        .to_string();
    assert!(error.contains("fixture readiness timeout"), "{error}");
    let identifier = error
        .split_once("backend identifier '")
        .and_then(|(_, rest)| rest.split_once('\''))
        .map(|(identifier, _)| identifier)
        .unwrap_or_else(|| panic!("no identifier in {error}"));
    let nonce = identifier
        .strip_prefix("maki-")
        .unwrap_or_else(|| panic!("{identifier} is not an attach's identifier: {error}"));
    crate::config::check_uuid("connection_id", nonce)
        .unwrap_or_else(|reason| panic!("{identifier}: {reason}"));
}

/// `nbd-disconnect` disconnects only the connection it names: a device that
/// shows no connection needs nothing, and any other backend, or one that
/// cannot be read, is refused.
#[test]
fn a_raw_disconnect_touches_only_its_own_connection() {
    const OURS: &str = "maki-bootstrap-0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c";
    let fixture = Fixture::new();
    let sysfs = raw_sysfs(
        &fixture,
        &[
            ("nbd4", false, None),
            ("nbd5", true, Some(OURS)),
            ("nbd6", true, None),
            (
                "nbd7",
                true,
                Some("maki-0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c"),
            ),
        ],
    );
    for absent in ["/dev/nbd4", "/dev/nbd9"] {
        assert!(!raw_backend_is(&sysfs, absent, OURS).unwrap(), "{absent}");
    }
    assert!(raw_backend_is(&sysfs, "/dev/nbd5", OURS).unwrap());
    for device in ["/dev/nbd6", "/dev/nbd7"] {
        assert!(raw_backend_is(&sysfs, device, OURS).is_err(), "{device}");
    }
}

/// The connect's busy retries, the identity checks and allocation read the
/// same two sysfs attributes and must give one answer for each state of
/// them: "no connection" only when both are known to be absent, an error
/// whenever what decides cannot be read, and a `pid` without a backend
/// identifier a connection (which the identity checks refuse to claim).
#[test]
fn the_connection_readers_agree_on_every_sysfs_state() {
    let fixture = Fixture::new();
    let sysfs = fixture.0.join("sys");
    // (pid, backend): None is absent, Some(None) a directory in its place,
    // which is there but cannot be read as an attribute.
    type Attribute = Option<Option<&'static str>>;
    let states: [(Attribute, Attribute); 7] = [
        (None, None),
        (Some(Some("4242")), None),
        (None, Some(Some("maki-x"))),
        (None, Some(Some(""))),
        (Some(Some("4242")), Some(Some("maki-x"))),
        (Some(Some("4242")), Some(None)),
        (None, Some(None)),
    ];
    for (index, (pid, backend)) in states.into_iter().enumerate() {
        let directory = sysfs.join(format!("nbd{index}"));
        std::fs::create_dir_all(&directory).unwrap();
        for (name, attribute) in [("pid", pid), ("backend", backend)] {
            match attribute {
                Some(Some(value)) => {
                    std::fs::write(directory.join(name), format!("{value}\n")).unwrap()
                }
                Some(None) => std::fs::create_dir(directory.join(name)).unwrap(),
                None => {}
            }
        }
    }
    // A device node that is not a directory: neither attribute can be read.
    std::fs::write(sysfs.join("nbd7"), "").unwrap();
    for index in 0..=8u32 {
        let device = format!("/dev/nbd{index}");
        let backend = nbd_backend_at(&sysfs, &device);
        let shows = crate::nbd_kernel::device_shows_connection(&sysfs, index);
        match (&backend, &shows) {
            (Ok(Some(_)), Ok(true)) | (Ok(None), Ok(false)) => {}
            (Err(error), Ok(true)) if error.kind() == io::ErrorKind::Unsupported => {}
            (Err(error), Err(_)) if error.kind() != io::ErrorKind::Unsupported => {}
            _ => panic!("nbd{index}: the backend reads {backend:?}, the connection {shows:?}"),
        }
    }
}

/// The kernel acknowledges a disconnect before the device stops showing the
/// connection: it keeps `pid` and `backend`, and refuses a new connect,
/// until the last opener of the device has closed it (udev probes a device
/// that was just written to). `nbd-disconnect` therefore waits, for a
/// bounded time, until the device no longer shows the connection, and says
/// what holds it when that does not happen.
#[test]
fn a_raw_disconnect_waits_until_the_device_shows_no_connection() {
    const OURS: &str = "maki-bootstrap-0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c";
    let disconnects = |device: &'static str| {
        move |step: &PlannedStep| {
            assert!(
                matches!(step, PlannedStep::NbdDisconnect { device: named } if named == device)
            );
            Ok(())
        }
    };

    // The opener lets go during the second sleep, 200 ms after the
    // acknowledgement.
    let fixture = Fixture::new();
    let sysfs = raw_sysfs(&fixture, &[("nbd5", true, Some(OURS))]);
    let attributes = sysfs.join("nbd5");
    let mut clock = ScriptedClock::new(|slept| {
        if slept == 2 {
            // The kernel removes them in this order.
            std::fs::remove_file(attributes.join("pid")).unwrap();
            std::fs::remove_file(attributes.join("backend")).unwrap();
        }
    });
    disconnect_raw_with(
        &sysfs,
        "/dev/nbd5",
        OURS,
        Duration::from_secs(10),
        &mut clock,
        disconnects("/dev/nbd5"),
    )
    .unwrap();
    assert_eq!(clock.sleeps, [NBD_RELEASE_INTERVAL; 2]);
    assert_eq!(
        nbd_backend_at(&sysfs, "/dev/nbd5").unwrap(),
        None,
        "returned while the device still showed the connection"
    );

    // Nothing lets go: a failure, at the end of the patience, that says
    // what the state is.
    let fixture = Fixture::new();
    let sysfs = raw_sysfs(&fixture, &[("nbd5", true, Some(OURS))]);
    let patience = Duration::from_millis(250);
    let mut clock = ScriptedClock::new(|_| {});
    let error = disconnect_raw_with(
        &sysfs,
        "/dev/nbd5",
        OURS,
        patience,
        &mut clock,
        disconnects("/dev/nbd5"),
    )
    .expect_err("a device that still shows the connection")
    .to_string();
    assert_eq!(
        clock.sleeps,
        [
            NBD_RELEASE_INTERVAL,
            NBD_RELEASE_INTERVAL,
            Duration::from_millis(50)
        ]
    );
    for expected in [
        "acknowledged the disconnect",
        "/dev/nbd5 still shows the connection",
        "something still has the device open",
    ] {
        assert!(error.contains(expected), "{error}");
    }

    // A connection made since under another identifier is not this one:
    // the disconnect is done.
    let fixture = Fixture::new();
    let sysfs = raw_sysfs(&fixture, &[("nbd5", true, Some(OURS))]);
    let backend = sysfs.join("nbd5/backend");
    let mut clock = ScriptedClock::new(|_| {});
    disconnect_raw_with(&sysfs, "/dev/nbd5", OURS, patience, &mut clock, |step| {
        std::fs::write(&backend, "maki-bootstrap-another\n").unwrap();
        disconnects("/dev/nbd5")(step)
    })
    .unwrap();
    assert!(clock.sleeps.is_empty(), "{:?}", clock.sleeps);

    // What cannot be read is not "gone". The kernel removes `pid` before
    // `backend`, so a `pid` without an identifier is no state that this
    // disconnect leaves behind. It is what a connection made since by an
    // ioctl client shows, and the command fails on it.
    let fixture = Fixture::new();
    let sysfs = raw_sysfs(&fixture, &[("nbd5", true, Some(OURS))]);
    let backend = sysfs.join("nbd5/backend");
    let mut clock = ScriptedClock::new(|_| {});
    let error = disconnect_raw_with(&sysfs, "/dev/nbd5", OURS, patience, &mut clock, |step| {
        std::fs::remove_file(&backend).unwrap();
        disconnects("/dev/nbd5")(step)
    })
    .expect_err("an unreadable device was taken for a disconnected one")
    .to_string();
    assert!(
        error.contains("backend identifier is unreadable"),
        "{error}"
    );
    assert!(clock.sleeps.is_empty(), "{:?}", clock.sleeps);

    // Without the connection there is no request, and nothing to wait for.
    let fixture = Fixture::new();
    let sysfs = raw_sysfs(
        &fixture,
        &[
            ("nbd4", false, None),
            ("nbd6", true, Some("maki-bootstrap-another")),
        ],
    );
    let no_request = |_: &PlannedStep| -> Result<(), ExecError> { panic!("a disconnect was sent") };
    let mut clock = ScriptedClock::new(|_| panic!("a wait without a disconnect"));
    disconnect_raw_with(&sysfs, "/dev/nbd4", OURS, patience, &mut clock, no_request).unwrap();
    assert!(
        disconnect_raw_with(&sysfs, "/dev/nbd6", OURS, patience, &mut clock, no_request).is_err()
    );
}

/// A step whose kernel answer could not be read stays an I/O error of its
/// kind (a timeout is still a timeout), never a plain refusal: the callers
/// decide from the device's backend identifier what is connected.
#[test]
fn an_unanswered_nbd_step_is_an_io_error_of_unknown_outcome() {
    let step = PlannedStep::NbdDisconnect {
        device: "/dev/nbd3".into(),
    };
    match nbd_step_error(
        &step,
        NbdError::Unknown(io::Error::new(io::ErrorKind::TimedOut, "no answer")),
    ) {
        ExecError::Io(error) => {
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(
                error.to_string().contains("backend identifier decides"),
                "{error}"
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        nbd_step_error(&step, NbdError::Failed("refused".into())),
        ExecError::Step { message, .. } if message == "refused"
    ));
    // A device that stayed busy is a refusal too, but one an attach can
    // answer with another device: it keeps its own kind.
    let busy = nbd_step_error(&step, NbdError::DeviceBusy("busy".into()));
    assert_eq!(
        busy.to_string(),
        format!("step {:?} failed: busy", step.to_string())
    );
    assert!(matches!(busy, ExecError::DeviceBusy { message, .. } if message == "busy"));
}

/// The connect and disconnect steps start no program: the helper
/// negotiates with the daemon and talks to the kernel itself, so no
/// `nbd-client` is needed or run. Netlink sockets are refused here, so
/// both steps fail before any request reaches the kernel.
#[test]
fn nbd_steps_start_no_external_program() {
    let recording = command::record_commands();
    let _netlink = crate::nbd_kernel::netlink::refuse_sockets();
    let connect = PlannedStep::NbdConnect {
        socket: "/run/maki/pg/nbd.sock".into(),
        device: "/dev/nbd3".into(),
        block_size: 4096,
    };
    let disconnect = PlannedStep::NbdDisconnect {
        device: "/dev/nbd3".into(),
    };
    for (step, identifier) in [
        (&connect, Some("maki-0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c")),
        (&disconnect, None),
    ] {
        match run_step(step, identifier) {
            Err(ExecError::Step { message, .. }) => {
                assert!(message.contains("netlink"), "{step}: {message}")
            }
            other => panic!("{step}: {other:?}"),
        }
    }
    assert_eq!(recording.programs(), Vec::<String>::new());
    // The other steps still run their commands, which the recording sees.
    assert!(run_step(&PlannedStep::ModprobeNbd, None).is_err());
    assert_eq!(recording.programs(), ["modprobe"]);
}

#[derive(Clone, Copy, Debug)]
enum BackendFault {
    Foreign,
    Missing,
    Unreadable,
}

/// A device that goes on showing its connection after an acknowledged
/// disconnect while something that held it open at the disconnect (a probe
/// of an earlier event, a monitoring tool) still does: after the executor's
/// sleep number `sleeps` since the disconnect, `then` happens.
#[derive(Clone, Copy, Debug)]
struct Linger {
    sleeps: usize,
    then: Released,
}

#[derive(Clone, Copy, Debug)]
enum Released {
    /// The last opener closes: the device shows no connection.
    Gone,
    /// Another netlink client connects the device under its own backend
    /// identifier.
    Replaced,
    /// A client connects it without an identifier (`pid`, no `backend`),
    /// which reads as unreadable.
    Unreadable,
}

/// Where the manual clocks of the test systems start.
fn manual_epoch() -> Instant {
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

/// A manual clock for a wait outside the executor's [`System`]: every
/// sleep, in order, and `on_sleep` run after each with its number, counted
/// from 1.
struct ScriptedClock<F: FnMut(usize)> {
    sleeps: Vec<Duration>,
    on_sleep: F,
}

impl<F: FnMut(usize)> ScriptedClock<F> {
    fn new(on_sleep: F) -> Self {
        Self {
            sleeps: Vec::new(),
            on_sleep,
        }
    }
}

impl<F: FnMut(usize)> Clock for ScriptedClock<F> {
    fn now(&self) -> Instant {
        manual_epoch() + self.sleeps.iter().sum::<Duration>()
    }
    fn sleep(&mut self, duration: Duration) {
        self.sleeps.push(duration);
        (self.on_sleep)(self.sleeps.len());
    }
}

#[test]
fn release_retries_transient_enodev_until_identity_can_be_checked() {
    let mut clock = ScriptedClock::new(|_| {});
    let observe = |clock: &ScriptedClock<_>| match clock.sleeps.len() {
        0 => Ok(Some("own".to_owned())),
        1 => Err(io::Error::from_raw_os_error(libc::ENODEV)),
        _ => Ok(None),
    };
    let result = await_release(&mut clock, "own", Duration::from_secs(2), observe, || {});
    assert_eq!(result.unwrap(), None);
    assert_eq!(clock.sleeps.len(), 2);
    let error = await_release(
        &mut clock,
        "own",
        NBD_RELEASE_INTERVAL,
        |_| Err(io::Error::from_raw_os_error(libc::ENODEV)),
        || {},
    )
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENODEV));
}

#[derive(Default)]
struct FakeSystem {
    lvm_report: Option<serde_json::Value>,
    wrong_activation_uuid: bool,
    mapping_during_preflight: bool,
    backends: HashMap<String, String>,
    steps: Vec<&'static str>,
    /// Log each step as it runs, so that a test can tell what was logged
    /// before it.
    announce_steps: bool,
    fail_at: Option<&'static str>,
    nonzero_at: Option<&'static str>,
    /// The step's command is terminated by a signal: the runner reports a
    /// failed step that carries no exit status.
    signalled_at: Option<&'static str>,
    readiness_failure: bool,
    replace_on_failure: bool,
    replace_after_deactivate: bool,
    /// `lvm-deactivate` exits 0 and leaves the mapping active, as a
    /// `--select` over a PV LVM cannot read does.
    deactivation_without_effect: bool,
    defer_disconnect: bool,
    /// See [`Linger`]; the device the disconnect left lingering, and the
    /// sleeps since.
    linger: Option<Linger>,
    lingering: Option<(String, usize)>,
    /// The executor's waits, on a manual clock: every sleep, in order.
    sleeps: Vec<Duration>,
    /// A mount, a mapping or another holder that takes the device with
    /// its disconnect. The kernel then keeps showing the connection, as it
    /// does while anything holds the device open, unless `early_release`.
    resource_after_disconnect: Option<&'static str>,
    /// The disconnect drops the device's `backend` while a mount, a
    /// mapping or another holder is still on it: a kernel that lets go of
    /// a connection earlier than the NBD driver that was read (AUD-203),
    /// the state outside it that the executor's defensive checks are for.
    early_release: bool,
    /// The attach records no mapping proof, as releases from before proofs
    /// did; production's observers refuse to clean up anything live of
    /// such a record.
    legacy_record: bool,
    obstruct_record_cleanup: Option<PathBuf>,
    mounted: bool,
    lv_size: u64,
    vg_active: bool,
    fail_after_at: Option<&'static str>,
    foreign_mount: bool,
    foreign_vg: bool,
    extra_holders: bool,
    observation_error: bool,
    observation_error_after: Option<&'static str>,
    process_death_before_activation: bool,
    process_death_after_activation: bool,
    holder_after_recovery_observation: bool,
    recovery_observations: std::cell::Cell<usize>,
    scoped_lvm_deactivations: usize,
    backend_fault_after: Option<(&'static str, BackendFault)>,
    backend_fault_on_probe: Option<(usize, BackendFault)>,
    backend_probes: std::cell::Cell<usize>,
    /// Once `backend_fault_on_probe` fired: the steps run by then, and the
    /// answer the fault replaced.
    backend_fault_fired: std::cell::Cell<Option<(usize, Option<String>)>>,
    /// Observations of the kernel state so far ([`ObservedSystem`]'s), and
    /// a change of the device's backend, from then on, right after the
    /// given one: the device changed while the executor looked at the rest.
    observations: std::cell::Cell<usize>,
    backend_change_after_observation: Option<(usize, BackendFault)>,
    /// The backend change made, and once made, the steps run by then and
    /// the answer it replaced.
    backend_changed: std::cell::Cell<Option<BackendFault>>,
    backend_change_made: std::cell::Cell<Option<(usize, Option<String>)>>,
    /// The overall limit each step ran under ([`command::finish_by`]).
    command_limits: Vec<Option<Instant>>,
    /// Runs after each sleep of the executor's waits, with its number
    /// counted from 1: what other actors do while the helper waits.
    on_sleep: Option<OnSleep>,
    /// Runs before each read of a backend identifier.
    on_backend: Option<Box<dyn Fn() + Send>>,
}

type OnSleep = Box<dyn FnMut(&mut FakeSystem, usize) + Send>;

fn lvm_report_fixture() -> serde_json::Value {
    serde_json::json!({"report": [{
        "vg": [{"vg_name": "vg_maki_pg", "vg_uuid": "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg",
            "vg_seqno": "1", "pv_count": "1", "vg_missing_pv_count": "0", "vg_partial": "0",
            "vg_exported": "0", "vg_systemid": "", "vg_lock_type": ""}],
        "pv": [{"pv_name": "/dev/nbd3", "pv_uuid": "111111-2222-3333-4444-5555-6666-777777",
            "vg_uuid": "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg", "pv_missing": "0", "pv_duplicate": "0"}],
        "lv": [{"lv_name": "data", "lv_uuid": "hhhhhh-iiii-jjjj-kkkk-llll-mmmm-nnnnnn",
            "vg_uuid": "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg", "lv_layout": "linear",
            "lv_role": "public"}]
    }]})
}

/// A test system that wraps another and changes some of its answers.
///
/// The implementations of [`System`] and [`Clock`] below hand every method
/// to the layer's method of the same name, whose default hands it on to
/// [`SystemLayer::Inner`]: a layer overrides only what it changes. A
/// hand-written wrapper that forgot a method compiled and took the trait's
/// provided default, which refuses or does less than the wrapped system. A
/// method added to `System` is added both here and below. A provided method
/// of `System` that calls another (`verify_rollback_lvm` calls
/// `verify_activated_lvm`) is handed on whole, so it reaches the inner
/// system's version of the other: a layer that changes one overrides both.
trait SystemLayer {
    type Inner: System;
    fn inner(&self) -> &Self::Inner;
    fn inner_mut(&mut self) -> &mut Self::Inner;

    fn now(&self) -> Instant {
        self.inner().now()
    }
    fn sleep(&mut self, duration: Duration) {
        self.inner_mut().sleep(duration);
    }
    fn lvm_preflight(
        &mut self,
        record: &BoundDeviceRecord,
    ) -> Result<lvm_preflight::VerifiedLvm, ExecError> {
        self.inner_mut().lvm_preflight(record)
    }
    fn activate_lvm(
        &mut self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
        attempted: &mut bool,
    ) -> Result<(), ExecError> {
        self.inner_mut().activate_lvm(record, verified, attempted)
    }
    fn verify_activated_lvm(
        &self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
    ) -> io::Result<()> {
        self.inner().verify_activated_lvm(record, verified)
    }
    fn verify_rollback_lvm(
        &self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
    ) -> io::Result<()> {
        self.inner().verify_rollback_lvm(record, verified)
    }
    fn deactivate_lvm(
        &mut self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
    ) -> Result<(), ExecError> {
        self.inner_mut().deactivate_lvm(record, verified)
    }
    fn recover_deactivate_lvm(
        &mut self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
    ) -> Result<(), ExecError> {
        self.inner_mut().recover_deactivate_lvm(record, verified)
    }
    fn deactivate_lvm_from_proof(&mut self, record: &BoundDeviceRecord) -> Result<(), ExecError> {
        self.inner_mut().deactivate_lvm_from_proof(record)
    }
    fn recovery_proof(
        &self,
        record: &BoundDeviceRecord,
    ) -> io::Result<Option<recover::RecoveryProof>> {
        self.inner().recovery_proof(record)
    }
    fn recovery_observation(&self, record: &BoundDeviceRecord) -> io::Result<DetachObservation> {
        self.inner().recovery_observation(record)
    }
    fn disconnected_recovery_observation(
        &self,
        record: &BoundDeviceRecord,
    ) -> io::Result<DetachObservation> {
        self.inner().disconnected_recovery_observation(record)
    }
    fn lv_size(&self, vg: &str, lv: &str) -> Result<u64, ExecError> {
        self.inner().lv_size(vg, lv)
    }
    fn announce_bound_device(&mut self, device: &str) {
        self.inner_mut().announce_bound_device(device);
    }
    fn run_step(&mut self, step: &PlannedStep, identifier: Option<&str>) -> Result<(), ExecError> {
        self.inner_mut().run_step(step, identifier)
    }
    fn wait_ready(&mut self, step: &str, device: &str) -> Result<(), ExecError> {
        self.inner_mut().wait_ready(step, device)
    }
    fn allocate_excluding(&mut self, reserved: &BTreeSet<String>) -> Result<String, ExecError> {
        self.inner_mut().allocate_excluding(reserved)
    }
    fn backend(&self, device: &str) -> io::Result<Option<String>> {
        self.inner().backend(device)
    }
    fn detach_observation(&self, record: &BoundDeviceRecord) -> io::Result<DetachObservation> {
        self.inner().detach_observation(record)
    }
    fn run_scoped_lvm(
        &mut self,
        step: &PlannedStep,
        command: std::process::Command,
    ) -> Result<(), ExecError> {
        self.inner_mut().run_scoped_lvm(step, command)
    }
    fn displaced_remains(
        &self,
        record: &BoundDeviceRecord,
        vg_uuid: &str,
    ) -> io::Result<Option<String>> {
        self.inner().displaced_remains(record, vg_uuid)
    }
}

impl<L: SystemLayer> Clock for L {
    fn now(&self) -> Instant {
        SystemLayer::now(self)
    }
    fn sleep(&mut self, duration: Duration) {
        SystemLayer::sleep(self, duration);
    }
}

impl<L: SystemLayer> System for L {
    fn lvm_preflight(
        &mut self,
        record: &BoundDeviceRecord,
    ) -> Result<lvm_preflight::VerifiedLvm, ExecError> {
        SystemLayer::lvm_preflight(self, record)
    }
    fn activate_lvm(
        &mut self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
        attempted: &mut bool,
    ) -> Result<(), ExecError> {
        SystemLayer::activate_lvm(self, record, verified, attempted)
    }
    fn verify_activated_lvm(
        &self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
    ) -> io::Result<()> {
        SystemLayer::verify_activated_lvm(self, record, verified)
    }
    fn verify_rollback_lvm(
        &self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
    ) -> io::Result<()> {
        SystemLayer::verify_rollback_lvm(self, record, verified)
    }
    fn deactivate_lvm(
        &mut self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
    ) -> Result<(), ExecError> {
        SystemLayer::deactivate_lvm(self, record, verified)
    }
    fn recover_deactivate_lvm(
        &mut self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
    ) -> Result<(), ExecError> {
        SystemLayer::recover_deactivate_lvm(self, record, verified)
    }
    fn deactivate_lvm_from_proof(&mut self, record: &BoundDeviceRecord) -> Result<(), ExecError> {
        SystemLayer::deactivate_lvm_from_proof(self, record)
    }
    fn recovery_proof(
        &self,
        record: &BoundDeviceRecord,
    ) -> io::Result<Option<recover::RecoveryProof>> {
        SystemLayer::recovery_proof(self, record)
    }
    fn recovery_observation(&self, record: &BoundDeviceRecord) -> io::Result<DetachObservation> {
        SystemLayer::recovery_observation(self, record)
    }
    fn disconnected_recovery_observation(
        &self,
        record: &BoundDeviceRecord,
    ) -> io::Result<DetachObservation> {
        SystemLayer::disconnected_recovery_observation(self, record)
    }
    fn lv_size(&self, vg: &str, lv: &str) -> Result<u64, ExecError> {
        SystemLayer::lv_size(self, vg, lv)
    }
    fn announce_bound_device(&mut self, device: &str) {
        SystemLayer::announce_bound_device(self, device);
    }
    fn run_step(&mut self, step: &PlannedStep, identifier: Option<&str>) -> Result<(), ExecError> {
        SystemLayer::run_step(self, step, identifier)
    }
    fn wait_ready(&mut self, step: &str, device: &str) -> Result<(), ExecError> {
        SystemLayer::wait_ready(self, step, device)
    }
    fn allocate_excluding(&mut self, reserved: &BTreeSet<String>) -> Result<String, ExecError> {
        SystemLayer::allocate_excluding(self, reserved)
    }
    fn backend(&self, device: &str) -> io::Result<Option<String>> {
        SystemLayer::backend(self, device)
    }
    fn detach_observation(&self, record: &BoundDeviceRecord) -> io::Result<DetachObservation> {
        SystemLayer::detach_observation(self, record)
    }
    fn run_scoped_lvm(
        &mut self,
        step: &PlannedStep,
        command: std::process::Command,
    ) -> Result<(), ExecError> {
        SystemLayer::run_scoped_lvm(self, step, command)
    }
    fn displaced_remains(
        &self,
        record: &BoundDeviceRecord,
        vg_uuid: &str,
    ) -> io::Result<Option<String>> {
        SystemLayer::displaced_remains(self, record, vg_uuid)
    }
}

/// Activation of the fixture report creates one kernel mapping per reported
/// LV, so the production mapping verification, proof capture and recovery
/// observers see the whole inventory that preflight admitted.
struct InventorySystem {
    inner: ObservedSystem,
    /// Device-mapper name and UUID of every reported LV after the configured one.
    extra: Vec<(String, String)>,
}

impl InventorySystem {
    /// Follow the fixture's activation state with the additional mappings.
    fn settle<T>(&self, result: T) -> T {
        for (index, (name, uuid)) in self.extra.iter().enumerate() {
            let kernel = format!("dm-{}", index + 1);
            let mapping = self.inner.sysfs.join(&kernel);
            let holder = self.inner.sysfs.join("nbd3/holders").join(&kernel);
            if self.inner.fake.vg_active {
                for directory in ["dm", "slaves", "holders"] {
                    std::fs::create_dir_all(mapping.join(directory)).unwrap();
                }
                std::fs::write(mapping.join("dm/name"), format!("{name}\n")).unwrap();
                std::fs::write(mapping.join("dm/uuid"), format!("{uuid}\n")).unwrap();
                std::fs::write(mapping.join("dev"), format!("253:{}\n", index + 1)).unwrap();
                std::fs::write(mapping.join("slaves/nbd3"), "").unwrap();
                std::fs::write(holder, "").unwrap();
            } else {
                let _ = std::fs::remove_dir_all(mapping);
                let _ = std::fs::remove_file(holder);
            }
        }
        result
    }
}

/// Every call that can change the host settles the additional mappings.
impl SystemLayer for InventorySystem {
    type Inner = ObservedSystem;
    fn inner(&self) -> &ObservedSystem {
        &self.inner
    }
    fn inner_mut(&mut self) -> &mut ObservedSystem {
        &mut self.inner
    }
    fn activate_lvm(
        &mut self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
        attempted: &mut bool,
    ) -> Result<(), ExecError> {
        let result = self.inner.activate_lvm(record, verified, attempted);
        self.settle(result)
    }
    fn deactivate_lvm(
        &mut self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
    ) -> Result<(), ExecError> {
        let result = self.inner.deactivate_lvm(record, verified);
        self.settle(result)
    }
    fn recover_deactivate_lvm(
        &mut self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
    ) -> Result<(), ExecError> {
        let result = self.inner.recover_deactivate_lvm(record, verified);
        self.settle(result)
    }
    fn deactivate_lvm_from_proof(&mut self, record: &BoundDeviceRecord) -> Result<(), ExecError> {
        let result = self.inner.deactivate_lvm_from_proof(record);
        self.settle(result)
    }
    fn run_step(&mut self, step: &PlannedStep, identifier: Option<&str>) -> Result<(), ExecError> {
        let result = self.inner.run_step(step, identifier);
        self.settle(result)
    }
    fn run_scoped_lvm(
        &mut self,
        step: &PlannedStep,
        command: std::process::Command,
    ) -> Result<(), ExecError> {
        let result = self.inner.run_scoped_lvm(step, command);
        self.settle(result)
    }
}

/// A VG of `count` linear LVs on `/dev/nbd3`: the configured `data` LV and
/// `count - 1` more, visible or hidden.
fn inventory_system(fixture: &Fixture, count: usize, hidden: bool) -> InventorySystem {
    let mut report = lvm_report_fixture();
    let lvs = report["report"][0]["lv"].as_array_mut().unwrap();
    let mut extra = Vec::new();
    for index in 1..count {
        let name = if hidden {
            format!("internal_{index}")
        } else {
            format!("extra_{index}")
        };
        let uuid = format!("{index:06}-iiii-jjjj-kkkk-llll-mmmm-nnnnnn");
        extra.push((
            format!("vg_maki_pg-{name}"),
            format!(
                "LVM-aaaaaabbbbccccddddeeeeffffgggggg{}",
                uuid.replace('-', "")
            ),
        ));
        lvs.push(serde_json::json!({
            "lv_name": if hidden { format!("[{name}]") } else { name },
            "lv_uuid": uuid,
            "vg_uuid": "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg",
            "lv_layout": "linear",
            "lv_role": if hidden { "private" } else { "public" }
        }));
    }
    let sysfs = fixture.0.join("sys");
    std::fs::create_dir_all(sysfs.join("nbd3/holders")).unwrap();
    std::fs::write(sysfs.join("nbd3/dev"), "43:3\n").unwrap();
    std::fs::write(sysfs.join("nbd3/size"), "1024\n").unwrap();
    InventorySystem {
        inner: ObservedSystem {
            fake: FakeSystem {
                lvm_report: Some(report),
                ..Default::default()
            },
            sysfs,
        },
        extra,
    }
}

fn assert_inventory_attaches(count: usize, hidden: bool) {
    let fixture = Fixture::new();
    let state = fixture.state();
    let mut system = inventory_system(&fixture, count, hidden);
    // The executor durably publishes and validates the full inventory
    // before activation; the previous 4 KiB record bound rejected this.
    // After activation it verifies every mapping and records the proof of
    // the topology: the NBD device and one mapping per LV.
    execute_with(&plan_attach(&request()), Some(&state), &mut system)
        .unwrap_or_else(|error| panic!("count={count}, hidden={hidden}: {error}"));
    assert!(system.inner.fake.steps.contains(&"lvm-activate"));
    assert!(system.inner.fake.mounted);
    let record = serde_json::to_value(state.read("pg").unwrap().unwrap()).unwrap();
    assert_eq!(
        record["recovery"]["nodes"].as_array().map(Vec::len),
        Some(count + 1),
        "count={count}, hidden={hidden}"
    );
    cleanup_with(&plan_detach(&request()), &state, &mut system).unwrap();
    assert!(state.read("pg").unwrap().is_none());
}

#[test]
fn allocated_nbd_device_conflicting_with_the_vg_fails_before_connect() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let mut request = request();
    request.vg_name = "nbd3".into();
    let mut system = FakeSystem::default();
    let error = execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap_err();
    assert!(error.to_string().contains("nbd_device"), "{error}");
    assert!(system.backends.is_empty());
    assert!(state.read("pg").unwrap().is_none());
    assert_eq!(system.steps, ["modprobe-nbd"]);
}

#[test]
fn supported_lvm_inventory_sizes_persist_activation_intent_and_attach() {
    for count in [1, 40, 64] {
        assert_inventory_attaches(count, false);
    }
}

#[test]
fn hidden_lvm_names_persist_activation_intent_and_attach() {
    for count in [3, 64] {
        assert_inventory_attaches(count, true);
    }
}

/// Cleanup's fallback after LVM exits nonzero removes the recorded mappings
/// directly: every LV's, not only the configured one's. The inventory
/// fixture must hand that fallback to the system it wraps, as it does every
/// other call, rather than take the trait's refusing default.
#[test]
fn cleanup_falls_back_to_every_recorded_lv_mapping_when_lvm_exits_nonzero() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let mut system = inventory_system(&fixture, 3, false);
    execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap();
    assert!(system.inner.sysfs.join("dm-2").exists());
    system.inner.fake.steps.clear();
    system.inner.fake.nonzero_at = Some("lvm-deactivate");

    let result = cleanup_with(&plan_detach(&request()), &state, &mut system);

    assert!(result.is_ok(), "the fallback was not reached: {result:?}");
    assert_eq!(
        system.inner.fake.steps,
        [
            "umount",
            "lvm-deactivate",
            "dm-proof-deactivate",
            "nbd-disconnect"
        ]
    );
    for mapping in ["dm-0", "dm-1", "dm-2"] {
        assert!(!system.inner.sysfs.join(mapping).exists(), "{mapping}");
    }
    assert!(state.read("pg").unwrap().is_none());
}

#[test]
fn oversized_lvm_inventory_is_rejected_before_activation() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let mut report = lvm_report_fixture();
    for index in 1..65 {
        report["report"][0]["lv"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "lv_name": format!("extra_{index}"),
                "lv_uuid": format!("{index:06}-iiii-jjjj-kkkk-llll-mmmm-nnnnnn"),
                "vg_uuid": "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg",
                "lv_layout": "linear",
                "lv_role": "public"
            }));
    }
    let mut system = FakeSystem {
        lvm_report: Some(report),
        ..Default::default()
    };
    let error = execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap_err();
    assert!(error.to_string().contains("LVM LV inventory exceeds"));
    assert!(
        error.to_string().contains("64 logical volumes"),
        "the refusal does not name the limit: {error}"
    );
    assert!(!system.steps.contains(&"lvm-activate"));
    assert!(!system.steps.contains(&"mount-xfs"));
    assert!(system.backends.is_empty());
    assert!(state.read("pg").unwrap().is_none());
}

#[test]
fn lvm_preflight_rejects_foreign_pv_before_activation() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let mut report = lvm_report_fixture();
    report["report"][0]["pv"][0]["pv_name"] = "/dev/sda".into();
    let mut system = FakeSystem {
        lvm_report: Some(report),
        ..Default::default()
    };
    let result = execute_with(&plan_attach(&request()), Some(&state), &mut system);
    assert!(result.is_err(), "foreign PV metadata was accepted");
    assert!(
        !system.steps.contains(&"lvm-activate"),
        "foreign PV reached vgchange"
    );
    assert!(!system.steps.contains(&"mount-xfs"));
}

#[test]
fn lvm_preflight_rejects_a_forged_unbound_activation_plan() {
    let mut plan = plan_attach(&request());
    plan.steps
        .retain(|s| matches!(s, PlannedStep::LvmActivate { .. }));
    let mut system = FakeSystem::default();
    assert!(execute_with(&plan, None, &mut system).is_err());
    assert!(
        system.steps.is_empty(),
        "unbound vgchange must have no execution path"
    );
}

/// Each verb has a run of its own: a plan whose steps belong to two of
/// attach, detach and grow is none of them, and nothing of it runs. No
/// plan builder makes one.
#[test]
fn a_plan_that_mixes_verbs_runs_no_step() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let mut system = FakeSystem::default();
    let mut attach_and_detach = plan_attach(&request());
    attach_and_detach
        .steps
        .extend(plan_detach(&request()).steps);
    let error = execute_with(&attach_and_detach, Some(&state), &mut system).unwrap_err();
    assert!(error.to_string().contains("mixes the steps of"), "{error}");
    assert!(system.steps.is_empty(), "{:?}", system.steps);
    assert!(system.backends.is_empty());
    assert!(state.read("pg").unwrap().is_none());

    execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap();
    let attached = state.read("pg").unwrap();
    system.steps.clear();
    for mixed in [
        [plan_detach(&request()), plan_grow(&grow_request())],
        [plan_grow(&grow_request()), plan_attach(&request())],
    ] {
        let [mut plan, other] = mixed;
        plan.steps.extend(other.steps);
        let error = execute_with(&plan, Some(&state), &mut system).unwrap_err();
        assert!(error.to_string().contains("mixes the steps of"), "{error}");
        assert!(system.steps.is_empty(), "{:?}", system.steps);
        assert_eq!(state.read("pg").unwrap(), attached);
    }
}

#[test]
fn lvm_preflight_failure_does_not_adopt_a_new_external_mapping_for_rollback() {
    for appeared in [false, true] {
        let fixture = Fixture::new();
        let state = fixture.state();
        let mut report = lvm_report_fixture();
        report["report"][0]["pv"][0]["pv_name"] = "/dev/sda".into();
        let mut system = FakeSystem {
            lvm_report: Some(report),
            mapping_during_preflight: appeared,
            ..Default::default()
        };
        assert!(execute_with(&plan_attach(&request()), Some(&state), &mut system).is_err());
        assert!(!system.steps.contains(&"lvm-activate"));
        assert!(
            !system.steps.contains(&"lvm-deactivate"),
            "preflight never owned the mapping"
        );
        assert_eq!(state.read("pg").unwrap().is_some(), appeared);
        assert_eq!(system.steps.contains(&"nbd-disconnect"), !appeared);
    }
}

#[test]
fn lvm_preflight_cachevol_metadata_never_reaches_activation() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let mut report = lvm_report_fixture();
    report["report"][0]["lv"][0]["lv_layout"] = "cache,cachevol".into();
    let mut system = FakeSystem {
        lvm_report: Some(report),
        ..Default::default()
    };
    assert!(execute_with(&plan_attach(&request()), Some(&state), &mut system).is_err());
    assert!(!system.steps.contains(&"lvm-activate"));
}

impl Clock for FakeSystem {
    fn now(&self) -> Instant {
        manual_epoch() + self.sleeps.iter().sum::<Duration>()
    }
    fn sleep(&mut self, duration: Duration) {
        self.sleeps.push(duration);
        self.linger_after_sleep();
        if let Some(mut on_sleep) = self.on_sleep.take() {
            let number = self.sleeps.len();
            on_sleep(self, number);
            self.on_sleep = Some(on_sleep);
        }
    }
}

impl BackendFault {
    fn answer(self) -> io::Result<Option<String>> {
        match self {
            Self::Foreign => Ok(Some("other-connection".into())),
            Self::Missing => Ok(None),
            Self::Unreadable => Err(io::Error::other("fixture backend unreadable")),
        }
    }
}

impl FakeSystem {
    /// Count an observation, and make `backend_change_after_observation`'s
    /// change once it is the one named.
    fn observed(&self, record: &BoundDeviceRecord) {
        let count = self.observations.get() + 1;
        self.observations.set(count);
        if let Some((after, change)) = self.backend_change_after_observation {
            if after == count {
                let shown = self.backends.get(&record.device).cloned();
                self.backend_change_made
                    .set(Some((self.steps.len(), shown)));
                self.backend_changed.set(Some(change));
            }
        }
    }

    /// The fake's one observation, as both recoveries' observers see it:
    /// like production's, they refuse a live attachment whose record holds
    /// neither a mapping proof nor an activation intent.
    fn proven_observation(&self, record: &BoundDeviceRecord) -> io::Result<DetachObservation> {
        let observed = self.detach_observation(record)?;
        if record.recovery.is_none() && record.recovery_intent.is_none() && observed.any_live() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "legacy attachment has no independent recovery proof; refusing live cleanup",
            ));
        }
        Ok(observed)
    }

    /// What a [`Linger`] does at the sleep just taken.
    fn linger_after_sleep(&mut self) {
        let Some((device, slept)) = &mut self.lingering else {
            return;
        };
        *slept += 1;
        let Some(linger) = self.linger.filter(|linger| linger.sleeps == *slept) else {
            return;
        };
        let device = device.clone();
        self.lingering = None;
        match linger.then {
            Released::Gone => {
                self.backends.remove(&device);
            }
            Released::Replaced => {
                self.backends.insert(device, "other-connection".into());
            }
            Released::Unreadable => {
                self.backend_fault_after = Some(("nbd-disconnect", BackendFault::Unreadable));
            }
        }
    }
}

impl System for FakeSystem {
    fn lvm_preflight(
        &mut self,
        record: &BoundDeviceRecord,
    ) -> Result<lvm_preflight::VerifiedLvm, ExecError> {
        if self.mapping_during_preflight {
            self.vg_active = true;
        }
        let report = self.lvm_report.clone().unwrap_or_else(lvm_report_fixture);
        Ok(lvm_preflight::validate(
            &serde_json::to_vec(&report).unwrap(),
            vec![lvm_preflight::Device {
                path: record.device.clone(),
                number: (43, 3),
                start: 0,
                sectors: 1024,
            }],
            [(
                record.device.clone(),
                "111111-2222-3333-4444-5555-6666-777777".into(),
            )]
            .into(),
            &record.attachment.vg_name,
            &record.attachment.lv_name,
            record.attachment.lvm_identity.as_ref(),
            |path| {
                if path == record.device {
                    Ok((43, 3))
                } else {
                    Err(io::Error::other("foreign device"))
                }
            },
        )?)
    }
    fn activate_lvm(
        &mut self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
        attempted: &mut bool,
    ) -> Result<(), ExecError> {
        if &self.lvm_preflight(record)? != verified {
            return Err(identity_error("fixture LVM metadata changed"));
        }
        *attempted = true;
        self.run_step(
            &PlannedStep::LvmActivate {
                vg_name: record.attachment.vg_name.clone(),
            },
            None,
        )
    }
    fn verify_activated_lvm(
        &self,
        _record: &BoundDeviceRecord,
        _verified: &lvm_preflight::VerifiedLvm,
    ) -> io::Result<()> {
        Ok(())
    }
    fn deactivate_lvm(
        &mut self,
        record: &BoundDeviceRecord,
        _verified: &lvm_preflight::VerifiedLvm,
    ) -> Result<(), ExecError> {
        self.scoped_lvm_deactivations += 1;
        self.run_step(
            &PlannedStep::LvmDeactivate {
                vg_name: record.attachment.vg_name.clone(),
            },
            None,
        )
    }
    fn recover_deactivate_lvm(
        &mut self,
        record: &BoundDeviceRecord,
        _verified: &lvm_preflight::VerifiedLvm,
    ) -> Result<(), ExecError> {
        self.run_step(
            &PlannedStep::LvmDeactivate {
                vg_name: record.attachment.vg_name.clone(),
            },
            None,
        )
    }
    fn lv_size(&self, _vg: &str, _lv: &str) -> Result<u64, ExecError> {
        Ok(self.lv_size)
    }
    fn run_step(&mut self, step: &PlannedStep, identifier: Option<&str>) -> Result<(), ExecError> {
        if self.announce_steps {
            tracing::info!("the fake system runs {}", step.kind());
        }
        self.steps.push(step.kind());
        self.command_limits.push(command::finish_by_limit());
        if self.nonzero_at == Some(step.kind()) || self.signalled_at == Some(step.kind()) {
            return Err(ExecError::StepFailed {
                step: step.to_string(),
                status: (self.signalled_at != Some(step.kind())).then_some(5),
                detail: "the command wrote nothing to stderr".into(),
            });
        }
        if self.fail_at == Some(step.kind()) {
            if self.replace_on_failure {
                self.backends
                    .insert("/dev/nbd3".into(), "other-connection".into());
            }
            return Err(identity_error("fixture command failed"));
        }
        match step {
            PlannedStep::MountXfs { .. } => self.mounted = true,
            PlannedStep::Umount { .. } => {
                if !self.mounted {
                    return Err(identity_error("fixture mount is already absent"));
                }
                self.mounted = false;
            }
            PlannedStep::LvmActivate { .. } => self.vg_active = true,
            PlannedStep::LvExtend { target_bytes, .. } => {
                self.lv_size = self.lv_size.max(*target_bytes)
            }
            PlannedStep::NbdConnect { device, .. } => {
                self.backends
                    .insert(device.clone(), identifier.unwrap().to_string());
            }
            PlannedStep::NbdDisconnect { device } => {
                match self.resource_after_disconnect {
                    Some("mount") => self.mounted = true,
                    Some("mapping") => self.vg_active = true,
                    Some("holder") => self.extra_holders = true,
                    _ => {}
                }
                // The kernel keeps the connection's `backend` while
                // anything holds the device open (see `early_release`).
                let held = self.mounted || self.vg_active || self.extra_holders;
                if self.linger.is_some() {
                    self.lingering = Some((device.clone(), 0));
                } else if !self.defer_disconnect && (self.early_release || !held) {
                    self.backends.remove(device);
                }
                if let Some(path) = &self.obstruct_record_cleanup {
                    std::fs::remove_file(path).unwrap();
                    std::fs::create_dir(path).unwrap();
                }
            }
            PlannedStep::LvmDeactivate { .. } => {
                self.vg_active &= self.deactivation_without_effect;
                if self.replace_after_deactivate {
                    self.backends
                        .insert("/dev/nbd3".into(), "other-connection".into());
                }
            }
            _ => {}
        }
        if self.fail_after_at == Some(step.kind()) {
            return Err(identity_error("fixture command failed after its effect"));
        }
        Ok(())
    }

    fn wait_ready(&mut self, step: &str, _device: &str) -> Result<(), ExecError> {
        if self.readiness_failure {
            // Like the real wait, the failure names the step it was given.
            Err(ExecError::Step {
                step: step.to_string(),
                message: "fixture readiness timeout".into(),
            })
        } else {
            Ok(())
        }
    }

    /// Always `/dev/nbd3`, reserved or not: the executor refuses a
    /// reserved answer itself.
    fn allocate_excluding(&mut self, _: &BTreeSet<String>) -> Result<String, ExecError> {
        Ok("/dev/nbd3".into())
    }

    /// The proof production's attach captures of the fixture's one LV: the
    /// record's NBD device and the LV's mapping on it, as
    /// [`ObservedSystem`] captures them from its sysfs. With
    /// `legacy_record` none, as releases from before proofs recorded.
    fn recovery_proof(
        &self,
        record: &BoundDeviceRecord,
    ) -> io::Result<Option<recover::RecoveryProof>> {
        if self.legacy_record {
            return Ok(None);
        }
        let nbd = record.device.strip_prefix("/dev/").unwrap();
        let index: u32 = nbd.strip_prefix("nbd").unwrap().parse().unwrap();
        let attachment = &record.attachment;
        let mapping = crate::probe::mapper_name(&attachment.vg_name, &attachment.lv_name);
        let proof = serde_json::json!({
            "nodes": [
                {"name": nbd, "device": [43, index], "dm_name": null, "dm_uuid": null,
                    "slaves": []},
                {"name": "dm-0", "device": [253, 0],
                    "dm_name": mapping,
                    "dm_uuid": "LVM-aaaaaabbbbccccddddeeeeffffgggggghhhhhhiiiijjjjkkkkllllmmmmnnnnnn",
                    "slaves": [nbd]},
            ],
            "mount_permitted": true,
        });
        Ok(Some(serde_json::from_value(proof).unwrap()))
    }

    fn recovery_observation(&self, record: &BoundDeviceRecord) -> io::Result<DetachObservation> {
        self.proven_observation(record)
    }

    fn disconnected_recovery_observation(
        &self,
        record: &BoundDeviceRecord,
    ) -> io::Result<DetachObservation> {
        self.proven_observation(record)
    }

    /// The fake runs no commands: a scoped LVM command is its step. A grow
    /// of a record that names its VG UUID (the proof the fake's attach
    /// records does) follows its `lvextend` with an `lvchange --refresh`,
    /// which reloads nothing more here and is logged on its own.
    fn run_scoped_lvm(
        &mut self,
        step: &PlannedStep,
        command: std::process::Command,
    ) -> Result<(), ExecError> {
        if command.get_program() == "lvchange" {
            self.steps.push("lvchange-refresh");
            return Ok(());
        }
        self.run_step(step, None)
    }

    /// Silent, like every fake, except in the child that gives the executor
    /// an unread stdout: there the line goes through the real writer.
    fn announce_bound_device(&mut self, device: &str) {
        if std::env::var_os(UNREAD_STDOUT_CHILD).is_some() {
            LinuxSystem.announce_bound_device(device);
        }
    }

    fn backend(&self, device: &str) -> io::Result<Option<String>> {
        if let Some(on_backend) = &self.on_backend {
            on_backend();
        }
        let probe = self.backend_probes.get() + 1;
        self.backend_probes.set(probe);
        if let Some((expected, fault)) = self.backend_fault_on_probe {
            if probe == expected {
                self.backend_fault_fired
                    .set(Some((self.steps.len(), self.backends.get(device).cloned())));
                return fault.answer();
            }
        }
        if let Some(fault) = self.backend_changed.get() {
            return fault.answer();
        }
        if let Some((step, fault)) = self.backend_fault_after {
            if self.steps.contains(&step) {
                return fault.answer();
            }
        }
        Ok(self.backends.get(device).cloned())
    }

    fn detach_observation(&self, _record: &BoundDeviceRecord) -> io::Result<DetachObservation> {
        if self.observation_error
            || self
                .observation_error_after
                .is_some_and(|step| self.steps.contains(&step))
            || (self.mounted && self.foreign_mount)
            || (self.vg_active && self.foreign_vg)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "fixture mismatched or unreadable attachment",
            ));
        }
        Ok(DetachObservation {
            mounted: self.mounted,
            writable: self.mounted,
            vg_active: self.vg_active,
            nbd_in_use: self.vg_active || self.extra_holders,
            nested: false,
        })
    }
}

#[test]
fn lvm_pin_mismatch_stops_before_activation_or_lvm_teardown() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let mut request = pinned_request();
    request.lvm_identity.as_mut().unwrap().vg_uuid =
        "333333-aaaa-bbbb-cccc-dddd-eeee-ffffff".into();
    let mut system = FakeSystem::default();

    assert!(execute_with(&plan_attach(&request), Some(&state), &mut system).is_err());
    assert!(!system.steps.contains(&"lvm-activate"));
    assert!(!system.steps.contains(&"lvm-deactivate"));
}

#[test]
fn changed_or_missing_lvm_pins_cannot_authorize_detach_mutations() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let pinned = pinned_request();
    let mut system = FakeSystem::default();
    execute_with(&plan_attach(&pinned), Some(&state), &mut system).unwrap();
    system.steps.clear();

    let mut changed = pinned.clone();
    changed.lvm_identity = None;
    assert!(execute_with(&plan_detach(&changed), Some(&state), &mut system).is_err());
    assert!(system.steps.is_empty());

    let mut changed = pinned;
    changed.lvm_identity.as_mut().unwrap().lv_uuid =
        "333333-aaaa-bbbb-cccc-dddd-eeee-ffffff".into();
    assert!(execute_with(&plan_detach(&changed), Some(&state), &mut system).is_err());
    assert!(system.steps.is_empty());
}

#[test]
fn new_auto_and_fixed_attachments_record_and_verify_the_kernel_identifier() {
    for device in [AUTO_NBD_DEVICE, "/dev/nbd3"] {
        let fixture = Fixture::new();
        let state = fixture.state();
        let _lock = state.lock().unwrap();
        let mut system = FakeSystem::default();
        let mut request = request();
        request.nbd_device = device.into();
        execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
        assert_eq!(
            system
                .steps
                .iter()
                .filter(|step| **step == "modprobe-nbd")
                .count(),
            1,
            "{device}"
        );
        let record = state.read("pg").unwrap().unwrap();
        assert_eq!(record.device, "/dev/nbd3");
        assert_eq!(record.attachment.volume_uuid, request.volume_uuid);
        assert_eq!(
            system.backend(&record.device).unwrap(),
            Some(record.connection_id)
        );
        system.steps.clear();
        execute_with(&plan_detach(&request), Some(&state), &mut system).unwrap();
        assert_eq!(system.steps, ["umount", "lvm-deactivate", "nbd-disconnect"]);
        assert!(state.read("pg").unwrap().is_none());
        assert!(system.backends.is_empty());
    }
}

const UNREAD_STDOUT_CHILD: &str = "MAKI_PRIVILEGED_EXEC_TEST_UNREAD_STDOUT";
/// The child's status for an attach that succeeded. The harness cannot
/// report on the closed stdout, and it exits 0 also when the filter matches
/// no test, so only this status shows that the child ran the attach.
const UNREAD_STDOUT_ATTACHED: i32 = 42;

/// Runs in a copy of this test binary (see the test below): an attach that
/// allocates its device, with a stdout nobody reads.
#[test]
fn child_attaches_with_an_allocated_device_and_an_unread_stdout() {
    use std::os::fd::AsRawFd;
    if std::env::var_os(UNREAD_STDOUT_CHILD).is_none() {
        return;
    }
    let fixture = Fixture::new();
    let state = fixture.state();
    let mut system = FakeSystem::default();
    let mut request = request();
    request.nbd_device = AUTO_NBD_DEVICE.into();
    let plan = plan_attach(&request);
    // The harness reports on stdout as well, so descriptor 1 becomes the
    // closed pipe only now, and the child exits before the harness writes
    // this test's result.
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    // SAFETY: both descriptors are open; `dup2` only replaces descriptor 1.
    assert_eq!(unsafe { libc::dup2(writer.as_raw_fd(), 1) }, 1);
    let attached = execute_with(&plan, Some(&state), &mut system).is_ok()
        && system.mounted
        && state.read("pg").is_ok_and(|record| record.is_some());
    drop(fixture);
    std::process::exit(if attached { UNREAD_STDOUT_ATTACHED } else { 1 });
}

/// The executor announces the device it allocated on stdout, after loading
/// the NBD module and before connecting. `println!` panics when that write
/// fails, so a reader that had gone ended the attach there with status 101.
#[test]
fn an_attach_that_allocates_its_device_survives_an_unread_stdout() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "exec::tests::child_attaches_with_an_allocated_device_and_an_unread_stdout",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(UNREAD_STDOUT_CHILD, "1")
        .env("RUST_BACKTRACE", "0")
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(UNREAD_STDOUT_ATTACHED),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn cleanup_is_idempotent_when_no_trusted_record_exists() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let mut system = FakeSystem::default();

    cleanup_with(&plan_detach(&request()), &state, &mut system).unwrap();

    assert!(system.steps.is_empty());
    assert_eq!(system.backend_probes.get(), 0);
    assert!(state.read("pg").unwrap().is_none());
}

/// What cleanup logs for the path it takes, which its plan names only as a
/// choice: an operator, and the kernel run of CI, read the path taken here.
const DETACH_PATH: &str = "shows the attachment's connection; cleanup follows the detach path";
const RECOVERY_PATH: &str = "shows no connection; cleanup follows disconnected recovery";

#[test]
fn another_threads_cleanup_does_not_suppress_either_logged_path() {
    fn clean_up_both_attachments() {
        for disconnected in [false, true] {
            let fixture = Fixture::new();
            let state = fixture.state();
            let mut system = FakeSystem::default();
            let request = request();
            execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
            if disconnected {
                system.backends.clear();
            }
            cleanup_with(&plan_detach(&request), &state, &mut system).unwrap();
            assert!(state.read("pg").unwrap().is_none());
        }
    }
    let ((), log) = logged(|| {
        std::thread::spawn(clean_up_both_attachments)
            .join()
            .unwrap();
        clean_up_both_attachments();
    });
    assert_eq!(
        [
            log.matches(DETACH_PATH).count(),
            log.matches(RECOVERY_PATH).count()
        ],
        [1, 1],
        "{log}"
    );
}

/// A cleanup's verdict, what it logged, the steps it ran, the device its
/// record named and whether the record is gone.
struct LoggedCleanup {
    result: Result<(), ExecError>,
    log: String,
    steps: Vec<&'static str>,
    device: String,
    retired: bool,
}

/// Each cleanup of an attachment of `request`, as a test that holds the
/// attach lock runs it ([`cleanup_with`]) and as the helper's own run does,
/// which takes the lock and lets go of it for a wait ([`cleanup_on`]).
fn logged_cleanups(
    request: &AttachRequest,
    prepare: impl Fn(&mut FakeSystem),
) -> Vec<LoggedCleanup> {
    let mut found = Vec::new();
    for held_by_the_run in [false, true] {
        let fixture = Fixture::new();
        let state = fixture.state();
        let mut system = FakeSystem::default();
        execute_with(&plan_attach(request), Some(&state), &mut system).unwrap();
        let device = state.read("pg").unwrap().unwrap().device;
        system.steps.clear();
        system.backend_probes.set(0);
        system.announce_steps = true;
        prepare(&mut system);
        let (result, log) = logged(|| {
            if held_by_the_run {
                cleanup_on(&plan_detach(request), &state, &mut system)
            } else {
                cleanup_with(&plan_detach(request), &state, &mut system)
            }
        });
        found.push(LoggedCleanup {
            result,
            log,
            steps: system.steps.clone(),
            device,
            retired: state.read("pg").unwrap().is_none(),
        });
    }
    found
}

/// The path's line comes before the line of the first step the path runs.
fn assert_logged_before_the_first_step(log: &str, path: &str) {
    let named = log.find(path).expect("the path is logged");
    let first = log
        .find("the fake system runs ")
        .expect("the path runs a step");
    assert!(
        named < first,
        "the path was logged after its first step:\n{log}"
    );
}

#[test]
fn cleanup_dispatches_an_owned_connection_to_detach() {
    for LoggedCleanup {
        result,
        log,
        steps,
        device,
        retired,
    } in logged_cleanups(&request(), |_| {})
    {
        result.unwrap();
        assert_eq!(steps, ["umount", "lvm-deactivate", "nbd-disconnect"]);
        assert!(retired);
        assert!(
            log.contains(&format!("maki-attach: {device} {DETACH_PATH}")),
            "{log}"
        );
        assert!(!log.contains(RECOVERY_PATH), "{log}");
        assert_logged_before_the_first_step(&log, DETACH_PATH);
    }
}

/// The record carries the mapping proof the fake's attach records, as
/// production's does. A device that shows no connection while the mount
/// and the mapping remain is a state the kernel does not normally show
/// (it keeps the connection while they hold the device), kept here because
/// it makes recovery run steps after the line it logs.
#[test]
fn cleanup_dispatches_a_known_absent_connection_to_recovery() {
    let absent = |system: &mut FakeSystem| system.backends.clear();
    for LoggedCleanup {
        result,
        log,
        steps,
        device,
        retired,
    } in logged_cleanups(&request(), absent)
    {
        result.unwrap();
        assert_eq!(steps, ["umount", "lvm-deactivate"]);
        assert!(retired);
        assert!(
            log.contains(&format!("maki-attach: {device} {RECOVERY_PATH}")),
            "{log}"
        );
        assert!(!log.contains(DETACH_PATH), "{log}");
        assert_logged_before_the_first_step(&log, RECOVERY_PATH);
    }
}

/// The fake's attach records a mapping proof, as production's does, so
/// that the executor's checks that depend on one run in the tests built on
/// it; a test of a record from before proofs asks for one without.
#[test]
fn the_fake_attach_records_a_mapping_proof_unless_asked_for_a_legacy_record() {
    for legacy_record in [false, true] {
        let fixture = Fixture::new();
        let state = fixture.state();
        let mut system = FakeSystem {
            legacy_record,
            ..Default::default()
        };
        execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap();
        let record = state.read("pg").unwrap().unwrap();
        assert_eq!(record.recovery.is_none(), legacy_record);
        assert!(record.recovery_intent.is_none());
    }
}

/// An attachment recorded without a mapping proof or an activation intent,
/// as releases from before proofs wrote it, whose device shows no
/// connection while its mount and mapping remain: production's observer
/// refuses live cleanup of such a record, so cleanup runs nothing and
/// keeps it. With a proof the same state is unmounted and deactivated
/// (`cleanup_dispatches_a_known_absent_connection_to_recovery`).
#[test]
fn cleanup_keeps_a_record_without_a_proof_whose_mount_and_mapping_remain() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let request = request();
    let mut system = FakeSystem {
        legacy_record: true,
        ..Default::default()
    };
    execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
    let record = state.read("pg").unwrap().unwrap();
    system.steps.clear();
    system.backends.clear();

    let error = cleanup_with(&plan_detach(&request), &state, &mut system)
        .unwrap_err()
        .to_string();

    assert!(
        error.contains("legacy attachment has no independent recovery proof"),
        "{error}"
    );
    assert!(system.steps.is_empty(), "{:?}", system.steps);
    assert_eq!(state.read("pg").unwrap(), Some(record));
}

#[test]
fn acknowledged_but_incomplete_disconnect_preserves_cleanup_authority_for_retry() {
    for disappears_between_retries in [false, true] {
        let fixture = Fixture::new();
        let state = fixture.state();
        let request = request();
        let mut system = FakeSystem::default();
        execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
        let record = state.read("pg").unwrap().unwrap();
        system.steps.clear();
        system.defer_disconnect = true;

        let error = cleanup_with(&plan_detach(&request), &state, &mut system).unwrap_err();
        assert!(error.to_string().contains("disconnect has not completed"));
        assert_eq!(system.steps, ["umount", "lvm-deactivate", "nbd-disconnect"]);
        assert_eq!(state.read("pg").unwrap(), Some(record.clone()));

        system.steps.clear();
        assert!(cleanup_with(&plan_detach(&request), &state, &mut system).is_err());
        assert_eq!(system.steps, ["nbd-disconnect"]);
        assert_eq!(state.read("pg").unwrap(), Some(record));

        system.steps.clear();
        system.defer_disconnect = false;
        if disappears_between_retries {
            system.backends.clear();
        }
        cleanup_with(&plan_detach(&request), &state, &mut system).unwrap();
        assert_eq!(
            system.steps,
            if disappears_between_retries {
                vec![]
            } else {
                vec!["nbd-disconnect"]
            }
        );
        assert!(state.read("pg").unwrap().is_none());
        assert!(system.backends.is_empty());
        execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
        assert!(system.mounted);
    }
}

/// Detach or cleanup of `request`'s attachment by `system`, taking the
/// attach lock of `state` as the helper's own run does.
fn tear_down(
    verb: &str,
    request: &AttachRequest,
    state: &TrustedState,
    system: &mut FakeSystem,
) -> Result<(), ExecError> {
    match verb {
        "detach" => execute_on(&plan_detach(request), Some(state), system),
        "cleanup" => cleanup_on(&plan_detach(request), state, system),
        _ => unreachable!("{verb}"),
    }
}

/// While something holds the device open at the disconnect, the kernel
/// acknowledges the disconnect before the device lets go of the connection:
/// it keeps `pid` and `backend` until that opener has closed the device.
/// Detach and cleanup wait for that as `nbd-disconnect` does, looking every
/// 100 ms, and retire the record in the same run once the device shows no
/// connection, without a second disconnect.
#[test]
fn detach_and_cleanup_wait_for_a_backend_that_outlives_its_disconnect() {
    for verb in ["detach", "cleanup"] {
        for sleeps in [1, 7, 150] {
            let fixture = Fixture::new();
            let state = fixture.state();
            let request = request();
            let mut system = FakeSystem::default();
            execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
            system.steps.clear();
            system.linger = Some(Linger {
                sleeps,
                then: Released::Gone,
            });

            tear_down(verb, &request, &state, &mut system)
                .unwrap_or_else(|error| panic!("{verb}, {sleeps} sleeps: {error}"));

            assert_eq!(
                system.steps,
                ["umount", "lvm-deactivate", "nbd-disconnect"],
                "{verb}, {sleeps} sleeps"
            );
            assert_eq!(
                system.sleeps,
                vec![NBD_RELEASE_INTERVAL; sleeps],
                "{verb}, {sleeps} sleeps"
            );
            assert!(
                state.read("pg").unwrap().is_none(),
                "{verb}, {sleeps} sleeps: the record was kept"
            );
            execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
            assert!(system.mounted, "{verb}, {sleeps} sleeps");
        }
    }
}

/// A device that still shows the connection when the wait is over keeps
/// the record, with the refusal of a detach that does not wait, and a later
/// run finishes once the opener has let go. The wait looks every 100 ms
/// for 15 s.
#[test]
fn a_backend_that_outlives_the_wait_keeps_the_record() {
    for verb in ["detach", "cleanup"] {
        let fixture = Fixture::new();
        let state = fixture.state();
        let request = request();
        let mut system = FakeSystem::default();
        execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
        let record = state.read("pg").unwrap().unwrap();
        system.steps.clear();
        system.linger = Some(Linger {
            sleeps: 151,
            then: Released::Gone,
        });

        let error = tear_down(verb, &request, &state, &mut system)
            .expect_err("retired the record of a device that shows the connection")
            .to_string();

        assert_eq!(
            error,
            "step \"nbd-identity\" failed: disconnect has not completed; keeping the attach \
             record for cleanup retry",
            "{verb}"
        );
        assert_eq!(
            system.steps,
            ["umount", "lvm-deactivate", "nbd-disconnect"],
            "{verb}"
        );
        assert_eq!(system.sleeps, vec![NBD_RELEASE_INTERVAL; 150], "{verb}");
        assert_eq!(
            system.sleeps.iter().sum::<Duration>(),
            NBD_RELEASE_TIMEOUT,
            "{verb}"
        );
        assert_eq!(state.read("pg").unwrap(), Some(record), "{verb}");

        // The opener lets go: the next run disconnects again, which the
        // kernel acknowledges again, and finishes.
        system.linger = None;
        system.lingering = None;
        system.steps.clear();
        system.sleeps.clear();
        tear_down(verb, &request, &state, &mut system).unwrap();
        assert_eq!(system.steps, ["nbd-disconnect"], "{verb}");
        assert!(system.sleeps.is_empty(), "{verb}");
        assert!(state.read("pg").unwrap().is_none(), "{verb}");
    }
}

/// A connection that another client makes while the device lets go of
/// this one, under a backend identifier of its own, means that this one is
/// gone, as for `nbd-disconnect`: the wait ends there. The device then
/// carries a connection that is not the record's, so the record is kept as
/// before, nothing touches that connection, and a later cleanup decides by
/// the rules of a displaced record.
#[test]
fn another_connection_during_the_wait_ends_it_and_keeps_the_record() {
    for verb in ["detach", "cleanup"] {
        let fixture = Fixture::new();
        let state = fixture.state();
        let request = request();
        let mut system = FakeSystem::default();
        execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
        let record = state.read("pg").unwrap().unwrap();
        system.steps.clear();
        system.linger = Some(Linger {
            sleeps: 3,
            then: Released::Replaced,
        });

        let error = tear_down(verb, &request, &state, &mut system)
            .expect_err("retired the record of a device that carries a connection")
            .to_string();

        // The disconnect did complete: the device is another client's now,
        // and the refusal says so instead of sending the operator to finish
        // a disconnect.
        assert!(
            !error.contains("disconnect has not completed"),
            "{verb}: {error}"
        );
        assert!(
            error.contains("/dev/nbd3 was disconnected, but another NBD client connected it"),
            "{verb}: {error}"
        );
        assert!(
            error.contains("`maki-attach cleanup --volume pg`"),
            "{verb}: {error}"
        );
        assert_eq!(system.sleeps, vec![NBD_RELEASE_INTERVAL; 3], "{verb}");
        assert_eq!(
            system.steps,
            ["umount", "lvm-deactivate", "nbd-disconnect"],
            "{verb}"
        );
        assert_eq!(
            system.backends.get("/dev/nbd3").map(String::as_str),
            Some("other-connection"),
            "{verb}"
        );
        assert_eq!(state.read("pg").unwrap(), Some(record.clone()), "{verb}");

        // The other connection is never disconnected, and the record goes
        // only when the host shows that nothing of it remains, which this
        // system cannot show.
        system.steps.clear();
        system.sleeps.clear();
        let error = cleanup_with(&plan_detach(&request), &state, &mut system)
            .expect_err("retired a displaced record without observing the host")
            .to_string();
        assert!(
            error.contains("connected under another identity"),
            "{verb}: {error}"
        );
        assert!(system.steps.is_empty(), "{verb}: {:?}", system.steps);
        assert!(system.sleeps.is_empty(), "{verb}");
        assert_eq!(state.read("pg").unwrap(), Some(record), "{verb}");
    }
}

/// A look that cannot be read ends the wait and fails the verb, as for
/// `nbd-disconnect`: a connection without an identifier (an ioctl client's)
/// is never taken for a released device. The record is kept.
#[test]
fn an_unreadable_backend_during_the_wait_fails_and_keeps_the_record() {
    for verb in ["detach", "cleanup"] {
        let fixture = Fixture::new();
        let state = fixture.state();
        let request = request();
        let mut system = FakeSystem::default();
        execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
        let record = state.read("pg").unwrap().unwrap();
        system.steps.clear();
        system.linger = Some(Linger {
            sleeps: 2,
            then: Released::Unreadable,
        });

        let error = tear_down(verb, &request, &state, &mut system)
            .expect_err("an unreadable device was taken for a released one");

        assert!(
            error.to_string().contains("fixture backend unreadable"),
            "{verb}: {error}"
        );
        assert_eq!(system.sleeps, vec![NBD_RELEASE_INTERVAL; 2], "{verb}");
        assert_eq!(
            system.steps,
            ["umount", "lvm-deactivate", "nbd-disconnect"],
            "{verb}"
        );
        assert_eq!(state.read("pg").unwrap(), Some(record), "{verb}");
    }
}

/// The kernel keeps a connection's `backend` and `pid` while anything
/// holds the device open, a mount or a mapping above all (AUD-203). A
/// mount, a mapping or another holder that takes the device between the
/// last observation and the disconnect therefore keeps the connection
/// shown: detach and cleanup wait the whole release timeout for it, run
/// nothing more, keep the record and say that the disconnect has not
/// completed.
#[test]
fn a_holder_that_takes_the_device_at_its_disconnect_keeps_the_record() {
    for verb in ["detach", "cleanup"] {
        for resource in ["mount", "mapping", "holder"] {
            let fixture = Fixture::new();
            let state = fixture.state();
            let request = request();
            let mut system = FakeSystem::default();
            execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
            let record = state.read("pg").unwrap().unwrap();
            system.steps.clear();
            system.resource_after_disconnect = Some(resource);

            let error = tear_down(verb, &request, &state, &mut system)
                .expect_err("retired the record of a device that shows the connection")
                .to_string();

            assert!(
                error.contains("disconnect has not completed"),
                "{verb}, {resource}: {error}"
            );
            assert_eq!(
                system.steps,
                ["umount", "lvm-deactivate", "nbd-disconnect"],
                "{verb}, {resource}"
            );
            assert_eq!(
                system.sleeps.iter().sum::<Duration>(),
                NBD_RELEASE_TIMEOUT,
                "{verb}, {resource}"
            );
            assert_eq!(
                system.backends.get(&record.device),
                Some(&record.connection_id),
                "{verb}, {resource}"
            );
            assert_eq!(
                state.read("pg").unwrap(),
                Some(record),
                "{verb}, {resource}"
            );
        }
    }
}

/// The wait ends by the deadline the caller set for all of its commands
/// (the failed-start hook's), as the disconnect step itself does: its last
/// sleep is cut short to end there. A deadline that has passed leaves one
/// look.
#[test]
fn the_wait_ends_by_the_callers_deadline() {
    for budget in [Duration::from_millis(1950), Duration::ZERO] {
        let fixture = Fixture::new();
        let state = fixture.state();
        let request = request();
        let mut system = FakeSystem::default();
        execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
        let record = state.read("pg").unwrap().unwrap();
        system.steps.clear();
        system.linger = Some(Linger {
            sleeps: 151,
            then: Released::Gone,
        });

        let started = Instant::now();
        let error = {
            let _bounded = command::finish_by(started + budget);
            cleanup_with(&plan_detach(&request), &state, &mut system)
        }
        .expect_err("retired the record of a device that shows the connection");

        assert!(
            error.to_string().contains("disconnect has not completed"),
            "{budget:?}: {error}"
        );
        let waited = system.sleeps.iter().sum::<Duration>();
        assert!(waited <= budget, "{budget:?}: waited {waited:?}");
        assert!(
            system
                .sleeps
                .iter()
                .all(|sleep| *sleep <= NBD_RELEASE_INTERVAL),
            "{budget:?}: {:?}",
            system.sleeps
        );
        if budget.is_zero() {
            assert!(system.sleeps.is_empty(), "{:?}", system.sleeps);
        } else {
            // What the steps before the wait took of the budget is left out.
            assert!(
                waited + started.elapsed() >= budget,
                "{budget:?}: waited {waited:?}"
            );
            assert!(
                system.sleeps.last() < Some(&NBD_RELEASE_INTERVAL),
                "{budget:?}: {:?}",
                system.sleeps
            );
        }
        assert_eq!(state.read("pg").unwrap(), Some(record), "{budget:?}");
    }
}

/// The checks after the disconnect. A mount, a mapping or a holder left
/// once the device let go of the connection is a state the NBD driver that
/// was read does not produce (it keeps the connection while they hold the
/// device: `a_holder_that_takes_the_device_at_its_disconnect_keeps_the_record`);
/// `early_release` models a kernel that does.
#[test]
fn final_teardown_requires_absent_backend_and_empty_readable_resources() {
    for (fault, refusal) in [
        ("foreign", "another NBD client connected it"),
        ("unreadable", "fixture backend unreadable"),
        ("mount", "disconnect left the attachment live"),
        ("mapping", "disconnect left the attachment live"),
        ("holder", "disconnect left the attachment live"),
        ("observation", "fixture mismatched or unreadable attachment"),
    ] {
        let fixture = Fixture::new();
        let state = fixture.state();
        let request = request();
        let mut system = FakeSystem::default();
        execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
        let record = state.read("pg").unwrap().unwrap();
        system.steps.clear();
        match fault {
            "foreign" => {
                system.backend_fault_after = Some(("nbd-disconnect", BackendFault::Foreign));
            }
            "unreadable" => {
                system.backend_fault_after = Some(("nbd-disconnect", BackendFault::Unreadable));
            }
            "observation" => system.observation_error_after = Some("nbd-disconnect"),
            _ => {
                system.resource_after_disconnect = Some(fault);
                system.early_release = true;
            }
        }
        let error = cleanup_with(&plan_detach(&request), &state, &mut system)
            .expect_err(fault)
            .to_string();
        assert!(error.contains(refusal), "{fault}: {error}");
        assert_eq!(system.steps, ["umount", "lvm-deactivate", "nbd-disconnect"]);
        assert_eq!(state.read("pg").unwrap(), Some(record), "{fault}");
    }
}

#[test]
fn cleanup_preserves_state_for_foreign_or_unreadable_connections() {
    for fault in [BackendFault::Foreign, BackendFault::Unreadable] {
        let fixture = Fixture::new();
        let state = fixture.state();
        let request = request();
        let mut system = FakeSystem::default();
        execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
        let record = state.read("pg").unwrap().unwrap();
        system.steps.clear();
        system.backend_probes.set(0);
        system.backend_fault_on_probe = Some((1, fault));

        assert!(cleanup_with(&plan_detach(&request), &state, &mut system).is_err());

        assert!(system.steps.is_empty(), "{fault:?}");
        assert_eq!(state.read("pg").unwrap(), Some(record), "{fault:?}");
    }
}

#[test]
fn missing_or_mismatched_identity_refuses_detach_before_any_command() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem::default();
    let mut request = request();
    request.nbd_device = "/dev/nbd3".into();
    assert!(execute_with(&plan_detach(&request), Some(&state), &mut system).is_err());
    assert!(
        system.steps.is_empty(),
        "a pinned device must not bypass the record"
    );
    execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
    system.steps.clear();
    for field in [
        "volume_uuid",
        "nbd_socket",
        "nbd_device",
        "mountpoint",
        "vg_name",
        "lv_name",
    ] {
        let mut changed = request.clone();
        match field {
            "volume_uuid" => changed.volume_uuid = "11111111-2222-4333-8444-555555555555".into(),
            "nbd_socket" => changed.nbd_socket = "/run/maki/other/nbd.sock".into(),
            "nbd_device" => changed.nbd_device = "/dev/nbd4".into(),
            "mountpoint" => changed.mountpoint = "/srv/other".into(),
            "vg_name" => changed.vg_name = "vg_other".into(),
            "lv_name" => changed.lv_name = "other".into(),
            _ => unreachable!(),
        }
        assert!(
            execute_with(&plan_detach(&changed), Some(&state), &mut system).is_err(),
            "{field}"
        );
        assert!(system.steps.is_empty(), "{field}");
    }
    system
        .backends
        .insert("/dev/nbd3".into(), "reconnected-device".into());
    assert!(execute_with(&plan_detach(&request), Some(&state), &mut system).is_err());
    assert!(system.steps.is_empty());
}

#[test]
fn a_disconnected_stale_record_can_be_replaced_but_an_active_attachment_cannot() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem::default();
    let mut request = request();
    request.nbd_device = "/dev/nbd3".into();
    execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
    let before = state.read("pg").unwrap().unwrap();
    system.steps.clear();
    assert!(execute_with(&plan_attach(&request), Some(&state), &mut system).is_err());
    assert!(system.steps.is_empty());
    assert_eq!(state.read("pg").unwrap().unwrap(), before);
    // A truly stale record can be replaced only when the volume is *fully*
    // detached: no backend, and no live mount/VG/holder either (FUP-002).
    system.backends.clear();
    system.mounted = false;
    system.vg_active = false;
    execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
    assert_ne!(
        state.read("pg").unwrap().unwrap().connection_id,
        before.connection_id
    );
}

#[test]
fn readiness_failure_rolls_back_only_the_attachment_just_created() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem {
        readiness_failure: true,
        ..Default::default()
    };
    let error = execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap_err();
    assert!(matches!(
        error,
        ExecError::RolledBack {
            rollback_failed: false,
            ..
        }
    ));
    assert_eq!(system.steps.last(), Some(&"nbd-disconnect"));
    assert!(system.backends.is_empty());
    assert!(state.read("pg").unwrap().is_none());
}

#[test]
fn record_cleanup_error_keeps_the_original_rollback_result() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem {
        readiness_failure: true,
        obstruct_record_cleanup: Some(fixture.0.join("state/pg.nbd")),
        ..Default::default()
    };
    let error = execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap_err();
    assert!(
        matches!(
            error,
            ExecError::RolledBack {
                rollback_failed: false,
                ..
            }
        ),
        "{error}"
    );
    assert!(error.to_string().contains("fixture readiness timeout"));
    assert!(system.backends.is_empty());
}

#[test]
fn rollback_does_not_disconnect_a_replacement_connection() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem {
        fail_at: Some("mount-xfs"),
        replace_on_failure: true,
        ..Default::default()
    };
    let error = execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap_err();
    assert!(matches!(
        error,
        ExecError::RolledBack {
            rollback_failed: true,
            ..
        }
    ));
    // A halted rollback names the supported way on, never a manual one.
    let text = error.to_string();
    assert!(
        text.contains("run `maki-attach cleanup --volume pg`"),
        "{text}"
    );
    assert!(!text.contains("manual cleanup"), "{text}");
    assert!(!system.steps.contains(&"nbd-disconnect"));
    assert_eq!(
        system.backends.get("/dev/nbd3").map(String::as_str),
        Some("other-connection")
    );
    assert!(state.read("pg").unwrap().is_some());
}

#[test]
fn r3_foreign_backend_stops_every_rollback_mutation() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem {
        fail_at: Some("mount-xfs"),
        replace_on_failure: true,
        ..Default::default()
    };
    assert!(execute_with(&plan_attach(&request()), Some(&state), &mut system).is_err());
    assert!(state.read("pg").unwrap().is_some());
    for forbidden in ["umount", "lvm-deactivate", "nbd-disconnect"] {
        assert!(
            !system.steps.contains(&forbidden),
            "backend ownership was lost, but rollback ran {forbidden}: {:?}",
            system.steps
        );
    }
}

fn assert_rollback_rechecks_backend_before_each_step(fault: BackendFault) {
    for (changed_after, expected) in [
        ("verify-mount-identity", vec![]),
        ("umount", vec!["umount"]),
        ("lvm-deactivate", vec!["umount", "lvm-deactivate"]),
    ] {
        let fixture = Fixture::new();
        let state = fixture.state();
        let _lock = state.lock().unwrap();
        let mut system = FakeSystem {
            fail_at: Some("verify-mount-identity"),
            backend_fault_after: Some((changed_after, fault)),
            ..Default::default()
        };
        let error = execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap_err();
        let destructive: Vec<_> = system
            .steps
            .iter()
            .copied()
            .filter(|step| matches!(*step, "umount" | "lvm-deactivate" | "nbd-disconnect"))
            .collect();
        assert_eq!(destructive, expected, "{fault:?} after {changed_after}");
        // Absence is safe only after all upper layers were already removed.
        let clean = matches!(fault, BackendFault::Missing) && expected.len() == 2;
        assert!(
            matches!(error, ExecError::RolledBack { rollback_failed, .. }
                if rollback_failed != clean),
            "{fault:?} after {changed_after}: {error}"
        );
        assert_eq!(
            state.read("pg").unwrap().is_none(),
            clean,
            "retain the recovery identity unless all resources are gone"
        );
        assert_eq!(system.mounted, expected.is_empty());
        assert_eq!(system.vg_active, expected.len() < 2);
        assert!(system.backends.contains_key("/dev/nbd3"));
    }
}

#[test]
fn r3_foreign_backend_is_rechecked_before_each_rollback_step() {
    assert_rollback_rechecks_backend_before_each_step(BackendFault::Foreign);
}

#[test]
fn r3_unreadable_backend_is_rechecked_before_each_rollback_step() {
    assert_rollback_rechecks_backend_before_each_step(BackendFault::Unreadable);
}

#[test]
fn r3_missing_backend_with_live_resources_stops_rollback() {
    assert_rollback_rechecks_backend_before_each_step(BackendFault::Missing);
}

#[test]
fn r3_absent_backend_without_live_resources_retires_record() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem {
        fail_at: Some("nbd-connect"),
        ..Default::default()
    };
    let error = execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap_err();
    assert!(matches!(
        error,
        ExecError::RolledBack {
            rollback_failed: false,
            ..
        }
    ));
    assert!(!system
        .steps
        .iter()
        .any(|step| matches!(*step, "umount" | "lvm-deactivate" | "nbd-disconnect")));
    assert!(state.read("pg").unwrap().is_none());
}

#[test]
fn detach_rechecks_identity_immediately_before_disconnect() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem::default();
    execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap();
    system.steps.clear();
    system.replace_after_deactivate = true;
    assert!(execute_with(&plan_detach(&request()), Some(&state), &mut system).is_err());
    assert_eq!(system.steps, ["umount", "lvm-deactivate"]);
    assert_eq!(
        system.backends.get("/dev/nbd3").map(String::as_str),
        Some("other-connection")
    );
}

#[test]
fn partial_detach_retry_resumes_after_completed_unmount_and_deactivation() {
    for failure in ["lvm-deactivate", "nbd-disconnect"] {
        let fixture = Fixture::new();
        let state = fixture.state();
        let _lock = state.lock().unwrap();
        let mut system = FakeSystem::default();
        execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap();
        system.fail_at = Some(failure);
        assert!(execute_with(&plan_detach(&request()), Some(&state), &mut system).is_err());
        assert!(!system.mounted);
        assert!(state.read("pg").unwrap().is_some());
        system.steps.clear();
        system.fail_at = None;
        execute_with(&plan_detach(&request()), Some(&state), &mut system)
            .unwrap_or_else(|error| panic!("retry after {failure}: {error}"));
        assert_eq!(
            system.steps,
            if failure == "lvm-deactivate" {
                vec!["lvm-deactivate", "nbd-disconnect"]
            } else {
                vec!["nbd-disconnect"]
            }
        );
        assert!(!system.vg_active);
        assert!(system.backends.is_empty());
        assert!(state.read("pg").unwrap().is_none());
    }
}

#[test]
fn completed_detach_retry_retires_record_without_repeating_commands() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem::default();
    execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap();
    let record = state.read("pg").unwrap().unwrap();
    execute_with(&plan_detach(&request()), Some(&state), &mut system).unwrap();
    // Model process death after the kernel disconnect but before record retirement.
    state.write(&record).unwrap();
    system.steps.clear();
    execute_with(&plan_detach(&request()), Some(&state), &mut system).unwrap();
    assert!(system.steps.is_empty());
    assert!(state.read("pg").unwrap().is_none());
}

#[test]
fn detach_retry_handles_commands_that_fail_after_completing_their_effect() {
    for failure in ["umount", "lvm-deactivate", "nbd-disconnect"] {
        let fixture = Fixture::new();
        let state = fixture.state();
        let _lock = state.lock().unwrap();
        let mut system = FakeSystem::default();
        execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap();
        system.fail_after_at = Some(failure);
        assert!(execute_with(&plan_detach(&request()), Some(&state), &mut system).is_err());
        assert!(state.read("pg").unwrap().is_some());
        system.fail_after_at = None;
        system.steps.clear();
        execute_with(&plan_detach(&request()), Some(&state), &mut system).unwrap();
        assert_eq!(
            system.steps,
            match failure {
                "umount" => vec!["lvm-deactivate", "nbd-disconnect"],
                "lvm-deactivate" => vec!["nbd-disconnect"],
                _ => vec![],
            }
        );
        assert!(state.read("pg").unwrap().is_none());
        assert!(system.backends.is_empty());
    }
}

#[test]
fn detach_refuses_changed_incomplete_or_unreadable_state_before_any_command() {
    for case in ["mount", "vg", "disconnected", "probe", "holders"] {
        let fixture = Fixture::new();
        let state = fixture.state();
        let _lock = state.lock().unwrap();
        let mut system = FakeSystem::default();
        execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap();
        system.steps.clear();
        match case {
            "mount" => system.foreign_mount = true,
            "vg" => system.foreign_vg = true,
            "disconnected" => system.backends.clear(),
            "probe" => system.observation_error = true,
            "holders" => {
                system.mounted = false;
                system.vg_active = false;
                system.extra_holders = true;
            }
            _ => unreachable!(),
        }
        assert!(
            execute_with(&plan_detach(&request()), Some(&state), &mut system).is_err(),
            "{case}"
        );
        assert!(system.steps.is_empty(), "{case}");
        assert!(state.read("pg").unwrap().is_some());
    }
}

/// O-02: a detach whose device is left on `auto` must disconnect the device
/// its attach recorded. Without a record it is refused before anything
/// runs: it never allocates "a free device" to disconnect.
#[test]
fn a_detach_without_a_record_is_refused_before_anything_runs() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem::default();
    let detach = plan_detach(&request());
    assert!(detach.needs_device_allocation(), "the device is on auto");
    let error = execute_with(&detach, Some(&state), &mut system).unwrap_err();
    assert!(
        error.to_string().contains("no trusted attach record"),
        "{error}"
    );
    assert!(system.steps.is_empty(), "{:?}", system.steps);
}

fn grow_request() -> GrowRequest {
    let r = request();
    GrowRequest {
        volume: r.volume,
        nbd_device: r.nbd_device,
        volume_uuid: r.volume_uuid,
        nbd_socket: r.nbd_socket,
        vg_name: r.vg_name,
        lv_name: r.lv_name,
        lvm_identity: r.lvm_identity,
        fs_uuid: None,
        target_bytes: 2 << 30,
        mountpoint: r.mountpoint,
    }
}

/// BUG-018: grow ran `lvextend`/`xfs_growfs` with no trusted record and no
/// attach lock, so it could extend an LVM/XFS unrelated to any current
/// attachment. It must refuse before any command when no record backs it.
#[test]
fn review_next_grow_requires_trusted_attachment_before_commands() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem::default();
    // No attach record for this volume.
    assert!(execute_with(&plan_grow(&grow_request()), Some(&state), &mut system).is_err());
    assert!(
        system.steps.is_empty(),
        "grow ran commands without a trusted attach record"
    );
    // The attach state lock is mandatory for a grow.
    let mut system = FakeSystem::default();
    assert!(execute_with(&plan_grow(&grow_request()), None, &mut system).is_err());
    assert!(system.steps.is_empty());
}

/// BUG-018: a grow whose targets differ from the record, or whose live NBD
/// backend no longer matches the recorded identity, must be refused before
/// any command; a matching grow of the live attachment runs.
#[test]
fn review_next_grow_rejects_reused_backend_and_changed_targets() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem::default();
    execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap();
    system.steps.clear();

    // Changed targets: a different VG/LV/mountpoint/uuid does not match.
    let mutations: [fn(&mut GrowRequest); 5] = [
        |g| g.nbd_device = "/dev/nbd8".into(),
        |g| g.vg_name = "vg_other".into(),
        |g| g.lv_name = "other".into(),
        |g| g.mountpoint = "/srv/other".into(),
        |g| g.volume_uuid = "11111111-2222-4333-8444-555555555555".into(),
    ];
    for mutate in mutations {
        let mut changed = grow_request();
        mutate(&mut changed);
        assert!(execute_with(&plan_grow(&changed), Some(&state), &mut system).is_err());
        assert!(
            system.steps.is_empty(),
            "a changed-target grow ran commands"
        );
    }

    // Reused backend: the device now carries a different connection identity.
    system
        .backends
        .insert("/dev/nbd3".into(), "reconnected-other".into());
    assert!(execute_with(&plan_grow(&grow_request()), Some(&state), &mut system).is_err());
    assert!(system.steps.is_empty());

    // A matching grow of the live attachment runs both commands.
    let live = state.read("pg").unwrap().unwrap().connection_id;
    system.backends.insert("/dev/nbd3".into(), live);
    execute_with(&plan_grow(&grow_request()), Some(&state), &mut system).unwrap();
    assert_eq!(system.steps, ["lvextend", "lvchange-refresh", "xfs-growfs"]);
    // The record is retained: a grow is not a detach.
    assert!(state.read("pg").unwrap().is_some());
}

/// Review R01 (2026-09-07): rollback compensations ran even after an earlier
/// one failed, so a failed umount did not stop the disconnect beneath it —
/// the backing could be torn out from under a still-mounted filesystem. A
/// failed upper-level cleanup must stop the destructive lower-level cleanup.
#[test]
fn audit_20260907_failed_unmount_must_not_disconnect_live_mount() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem {
        fail_after_at: Some("verify-mount-identity"),
        fail_at: Some("umount"),
        ..Default::default()
    };
    assert!(execute_with(&plan_attach(&request()), Some(&state), &mut system).is_err());
    assert!(
        system.mounted,
        "the injected umount failed before its effect"
    );
    assert!(
        !system.steps.contains(&"nbd-disconnect"),
        "rollback attempted NBD disconnect after failed umount: {:?}",
        system.steps
    );
    assert!(system.backends.contains_key("/dev/nbd3"));
    assert!(state.read("pg").unwrap().is_some());
}

/// Review R01 (2026-09-07): a command can report failure *after* its effect
/// took hold. Unlike NbdConnect, a failed mount was not folded into the
/// executed prefix, so rollback skipped its umount while still disconnecting
/// its backing. Rollback re-observes and either unmounts the live mount or
/// leaves its backing connected.
#[test]
fn audit_20260907_mount_failure_after_effect_requires_reobservation() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem {
        fail_after_at: Some("mount-xfs"),
        ..Default::default()
    };
    assert!(execute_with(&plan_attach(&request()), Some(&state), &mut system).is_err());
    // Either verified cleanup removes the mount, or its live backing must stay.
    assert!(
        !system.mounted || system.backends.contains_key("/dev/nbd3"),
        "failed mount command had an effect but rollback disconnected it: {:?}",
        system.steps
    );
}

/// Review R03 (2026-09-07): grow verified only the stored config and the live
/// NBD identity, not the current mount / VG topology, so a replaced mountpoint
/// or a foreign VG mapping (both leaving the record and NBD id intact) still
/// ran lvextend/xfs_growfs. Grow now re-observes the live attachment and
/// refuses before any mutation.
#[test]
fn audit_20260907_grow_rechecks_live_mount_and_vg_topology() {
    for fault in 0..3 {
        let fixture = Fixture::new();
        let state = fixture.state();
        let _lock = state.lock().unwrap();
        let mut system = FakeSystem::default();
        execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap();
        system.steps.clear();
        match fault {
            0 => system.foreign_mount = true,
            1 => system.foreign_vg = true,
            _ => system.observation_error = true,
        }
        // The trusted config and live NBD identifier are unchanged. Only the
        // currently mounted filesystem / active mapping became unsafe.
        let result = execute_with(&plan_grow(&grow_request()), Some(&state), &mut system);
        assert!(result.is_err(), "grow accepted live topology fault {fault}");
        assert!(
            !system.steps.contains(&"lvextend") && !system.steps.contains(&"xfs-growfs"),
            "grow changed storage before rejecting fault {fault}: {:?}",
            system.steps
        );
    }
}

// ---------- Follow-up review 2026-09-08: FUP-001 / FUP-002 / FUP-003 ----------

/// FUP-001: when the live state cannot be re-observed during rollback (EIO /
/// EACCES), the destructive lower-level teardown must halt rather than
/// disconnect a device whose mappings are unknown, and the trusted record must
/// be preserved for recovery.
#[test]
fn followup_observation_failure_after_activation_must_not_disconnect() {
    let f = Fixture::new();
    let state = f.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem {
        fail_after_at: Some("lvm-activate"),
        observation_error_after: Some("lvm-activate"),
        ..Default::default()
    };
    assert!(execute_with(&plan_attach(&request()), Some(&state), &mut system).is_err());
    assert!(system.vg_active, "fixture must leave activation in effect");
    assert!(
        !system.steps.contains(&"nbd-disconnect"),
        "unknown mappings must block lower teardown: {:?}",
        system.steps
    );
    assert!(
        state.read("pg").unwrap().is_some(),
        "preserve recovery provenance"
    );
}

/// FUP-002: a missing NBD backend does not authorize replacing the trusted
/// record while a live mount / VG / holder remains — that would discard the
/// recovery identity of a still partly-attached volume.
#[test]
fn followup_stale_backend_with_live_mapping_must_not_replace_record() {
    let f = Fixture::new();
    let state = f.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem::default();
    execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap();
    let old = state.read("pg").unwrap().unwrap();
    system.backends.clear();
    system.steps.clear();
    assert!(system.mounted && system.vg_active);
    assert!(execute_with(&plan_attach(&request()), Some(&state), &mut system).is_err());
    assert!(
        system.steps.is_empty(),
        "reattach must not mutate an incompletely detached volume: {:?}",
        system.steps
    );
    assert_eq!(state.read("pg").unwrap().unwrap(), old);
}

/// FUP-003: grow operates in place on a mounted, active filesystem; a missing
/// mount must be refused before any lvextend.
#[test]
fn followup_grow_requires_a_live_mount_before_extending_lv() {
    let f = Fixture::new();
    let state = f.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem::default();
    execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap();
    system.mounted = false;
    system.steps.clear();
    assert!(execute_with(&plan_grow(&grow_request()), Some(&state), &mut system).is_err());
    assert!(
        system.steps.is_empty(),
        "missing mount must be rejected before lvextend: {:?}",
        system.steps
    );
}

/// Command execution and kernel files are fixtures, while sentinel I/O,
/// mountinfo parsing, the final mount verifier, and executor ordering are
/// the actual implementation. No subprocess or real block device is used.
struct ReviewForeignMountSystem {
    inner: FakeSystem,
    mountinfo: String,
    sysfs: PathBuf,
}

impl ReviewForeignMountSystem {
    fn observe(&self, mountpoint: &str, nbd_device: &str, touch: bool) -> MountObservation {
        let entry = parse_mountinfo(&self.mountinfo, mountpoint);
        let start = entry.as_ref().and_then(|mount| {
            std::fs::read_dir(&self.sysfs)
                .unwrap()
                .flatten()
                .find(|device| {
                    std::fs::read_to_string(device.path().join("dev"))
                        .is_ok_and(|number| number.trim() == mount.major_minor)
                })
                .map(|device| device.file_name().to_string_lossy().into_owned())
        });
        let backing_devices = start
            .map(|start| {
                let mut slaves_of = |name: &str| {
                    std::fs::read_dir(self.sysfs.join(name).join("slaves"))
                        .map(|entries| {
                            entries
                                .flatten()
                                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                                .collect()
                        })
                        .unwrap_or_default()
                };
                resolve_leaf_devices(&start, &mut slaves_of)
                    .into_iter()
                    .map(|leaf| nbd_device_of(&leaf).unwrap_or_else(|| format!("/dev/{leaf}")))
                    .collect()
            })
            .unwrap_or_default();
        MountObservation {
            mountpoint_exists: Path::new(mountpoint).is_dir(),
            fstype: entry.as_ref().map(|entry| entry.fstype.clone()),
            fs_uuid: Some("11111111-2222-4333-8444-555555555555".into()),
            sentinel_volume_uuid: if touch {
                read_sentinel(mountpoint)
            } else {
                None
            },
            nbd_connected: self
                .sysfs
                .join(format!("nbd{}", nbd_index(nbd_device).unwrap()))
                .join("pid")
                .exists(),
            rw_probe: match entry {
                Some(_) if touch => rw_probe(mountpoint).map_err(|error| error.to_string()),
                _ => Err(RW_PROBE_NOT_RUN.into()),
            },
            mount_options: entry.map(|entry| entry.mount_options).unwrap_or_default(),
            backing_devices,
        }
    }
}

/// Mount verification and the observations read the fixture's mountinfo
/// and sysfs; everything else is the fake's.
impl SystemLayer for ReviewForeignMountSystem {
    type Inner = FakeSystem;
    fn inner(&self) -> &FakeSystem {
        &self.inner
    }
    fn inner_mut(&mut self) -> &mut FakeSystem {
        &mut self.inner
    }
    fn run_step(&mut self, step: &PlannedStep, identifier: Option<&str>) -> Result<(), ExecError> {
        self.inner.run_step(step, identifier)?;
        match step {
            PlannedStep::VerifyMountDevice {
                mountpoint,
                nbd_device,
            } => {
                let observed = self.observe(mountpoint, nbd_device, false);
                verify_mount_device(nbd_device, &observed)?;
                Ok(())
            }
            PlannedStep::WriteSentinel {
                mountpoint,
                volume_uuid,
            } => write_sentinel(step, mountpoint, volume_uuid),
            PlannedStep::VerifyMountIdentity {
                mountpoint,
                volume_uuid,
                fs_uuid,
                nbd_device,
            } => {
                let observed = self.observe(mountpoint, nbd_device, true);
                verify_mount_identity(
                    &MountExpectation {
                        fs_uuid: fs_uuid.clone(),
                        volume_uuid: volume_uuid.clone(),
                        nbd_device: nbd_device.clone(),
                    },
                    &observed,
                )?;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn detach_observation(&self, record: &BoundDeviceRecord) -> io::Result<DetachObservation> {
        crate::detach::observe_kernel(record, self.mountinfo.as_bytes(), &self.sysfs)
    }

    /// The attach under test never reaches a mounted volume: no proof.
    fn recovery_proof(&self, _: &BoundDeviceRecord) -> io::Result<Option<recover::RecoveryProof>> {
        Ok(None)
    }

    fn recovery_observation(&self, record: &BoundDeviceRecord) -> io::Result<DetachObservation> {
        SystemLayer::detach_observation(self, record)
    }

    fn disconnected_recovery_observation(
        &self,
        record: &BoundDeviceRecord,
    ) -> io::Result<DetachObservation> {
        SystemLayer::detach_observation(self, record)
    }
}

#[test]
fn review_next_attach_rejects_a_logical_volume_backed_by_an_unrelated_disk() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mountpoint = fixture.0.join("filesystem");
    std::fs::create_dir(&mountpoint).unwrap();
    let sysfs = fixture.0.join("sysfs");
    for directory in ["nbd3/holders", "dm-0/dm", "dm-0/slaves/sda", "sda/slaves"] {
        std::fs::create_dir_all(sysfs.join(directory)).unwrap();
    }
    for (path, contents) in [
        ("nbd3/pid", "123\n"),
        ("nbd3/dev", "43:96\n"),
        ("dm-0/dev", "253:0\n"),
        ("dm-0/dm/name", "vg_maki_pg-data\n"),
        ("dm-0/dm/uuid", "LVM-fixture\n"),
    ] {
        std::fs::write(sysfs.join(path), contents).unwrap();
    }
    let mut request = request();
    request.mountpoint = mountpoint.to_str().unwrap().into();
    request.init_sentinel = true;
    // fs_uuid is unpinned, as in the default first-boot configuration. The
    // configured VG/LV resolves to a local-disk mapping, not our NBD export.
    assert!(request.fs_uuid.is_none());
    let mut system = ReviewForeignMountSystem {
        inner: FakeSystem::default(),
        mountinfo: format!(
            "50 1 253:0 / {} rw,nosuid,nodev - xfs /dev/mapper/vg_maki_pg-data rw\n",
            request.mountpoint
        ),
        sysfs,
    };
    let expected_record = BoundDeviceRecord {
        version: 1,
        volume: request.volume.clone(),
        attachment: (&request).into(),
        device: "/dev/nbd3".into(),
        connection_id: "maki-fixture".into(),
        recovery: None,
        recovery_intent: None,
    };
    // Positive control: the production topology observer rejects this exact
    // mapping, and the fixture resolves its leaf to the unrelated local disk.
    let topology_error = System::detach_observation(&system, &expected_record).unwrap_err();
    assert!(
        topology_error
            .to_string()
            .contains("not backed exclusively by the recorded NBD device"),
        "{topology_error}"
    );
    assert_eq!(
        system
            .observe(&request.mountpoint, "/dev/nbd3", false)
            .backing_devices,
        ["/dev/sda"]
    );

    let result = execute_with(&plan_attach(&request), Some(&state), &mut system);
    assert!(
        !system.inner.steps.contains(&"nbd-connect"),
        "foreign topology must fail before connecting"
    );
    assert!(
        result.is_err() && read_sentinel(&request.mountpoint).is_none(),
        "attach accepted/initialized a non-NBD filesystem: result={result:?}, sentinel={:?}; commands={:?}",
        read_sentinel(&request.mountpoint),
        system.inner.steps
    );
}

// Audit fixtures: production observer + production executor; no real commands.
struct ObservedSystem {
    fake: FakeSystem,
    sysfs: PathBuf,
}

impl ObservedSystem {
    fn mounts(&self, record: &BoundDeviceRecord) -> String {
        if self.fake.mounted {
            format!(
                "40 25 253:0 / {} rw,nosuid,nodev - xfs /dev/mapper/vg_maki_pg-data rw\n",
                record.attachment.mountpoint
            )
        } else {
            String::new()
        }
    }
}

impl Clock for ObservedSystem {
    fn now(&self) -> Instant {
        self.fake.now()
    }
    fn sleep(&mut self, duration: Duration) {
        self.fake.sleep(duration);
    }
}

impl System for ObservedSystem {
    fn lvm_preflight(
        &mut self,
        record: &BoundDeviceRecord,
    ) -> Result<lvm_preflight::VerifiedLvm, ExecError> {
        self.fake.lvm_preflight(record)
    }
    fn activate_lvm(
        &mut self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
        attempted: &mut bool,
    ) -> Result<(), ExecError> {
        if self.fake.process_death_before_activation {
            panic!("{FIXTURE_KILL} after intent publication, before LVM activation");
        }
        if &self.fake.lvm_preflight(record)? != verified {
            return Err(identity_error("fixture LVM metadata changed"));
        }
        *attempted = true;
        self.run_step(
            &PlannedStep::LvmActivate {
                vg_name: record.attachment.vg_name.clone(),
            },
            None,
        )
    }
    fn verify_activated_lvm(
        &self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
    ) -> io::Result<()> {
        if self.fake.process_death_after_activation {
            panic!("{FIXTURE_KILL} after LVM activation");
        }
        lvm_preflight::verify_mapping(record, verified, &self.sysfs)
    }
    fn verify_rollback_lvm(
        &self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
    ) -> io::Result<()> {
        let verified = lvm_preflight::verify_rollback_mapping(record, verified, &self.sysfs);
        self.fake.observed(record);
        verified
    }
    fn deactivate_lvm(
        &mut self,
        record: &BoundDeviceRecord,
        _verified: &lvm_preflight::VerifiedLvm,
    ) -> Result<(), ExecError> {
        self.fake.scoped_lvm_deactivations += 1;
        self.run_step(
            &PlannedStep::LvmDeactivate {
                vg_name: record.attachment.vg_name.clone(),
            },
            None,
        )
    }
    fn recover_deactivate_lvm(
        &mut self,
        record: &BoundDeviceRecord,
        _verified: &lvm_preflight::VerifiedLvm,
    ) -> Result<(), ExecError> {
        self.run_step(
            &PlannedStep::LvmDeactivate {
                vg_name: record.attachment.vg_name.clone(),
            },
            None,
        )
    }
    fn deactivate_lvm_from_proof(&mut self, record: &BoundDeviceRecord) -> Result<(), ExecError> {
        verify_connection(record, self)?;
        self.fake.steps.push("dm-proof-deactivate");
        self.fake.vg_active = false;
        let _ = std::fs::remove_dir_all(self.sysfs.join("dm-0"));
        let _ = std::fs::remove_file(self.sysfs.join("nbd3/holders/dm-0"));
        Ok(())
    }
    fn recovery_proof(
        &self,
        record: &BoundDeviceRecord,
    ) -> io::Result<Option<recover::RecoveryProof>> {
        recover::capture(record, self.mounts(record).as_bytes(), &self.sysfs).map(Some)
    }
    fn recovery_observation(&self, record: &BoundDeviceRecord) -> io::Result<DetachObservation> {
        let observed = recover::observe(record, self.mounts(record).as_bytes(), &self.sysfs);
        self.fake.observed(record);
        observed
    }
    fn disconnected_recovery_observation(
        &self,
        record: &BoundDeviceRecord,
    ) -> io::Result<DetachObservation> {
        let observed =
            recover::observe_disconnected(record, self.mounts(record).as_bytes(), &self.sysfs);
        self.fake.observed(record);
        let observed = observed?;
        let count = self.fake.recovery_observations.get() + 1;
        self.fake.recovery_observations.set(count);
        if self.fake.holder_after_recovery_observation && count == 1 {
            std::fs::write(self.sysfs.join("nbd3/holders/dm-99"), "")?;
        }
        Ok(observed)
    }
    fn run_step(&mut self, step: &PlannedStep, id: Option<&str>) -> Result<(), ExecError> {
        let result = self.fake.run_step(step, id);
        let dm = self.sysfs.join("dm-0");
        if self.fake.vg_active {
            std::fs::create_dir_all(dm.join("dm")).unwrap();
            std::fs::create_dir_all(dm.join("slaves")).unwrap();
            std::fs::create_dir_all(dm.join("holders")).unwrap();
            std::fs::write(dm.join("dm/name"), "vg_maki_pg-data\n").unwrap();
            std::fs::write(
                dm.join("dm/uuid"),
                "LVM-aaaaaabbbbccccddddeeeeffffgggggghhhhhhiiiijjjjkkkkllllmmmmnnnnnn\n",
            )
            .unwrap();
            if self.fake.wrong_activation_uuid {
                std::fs::write(dm.join("dm/uuid"), "LVM-foreign\n").unwrap();
            }
            std::fs::write(dm.join("dev"), "253:0\n").unwrap();
            std::fs::write(dm.join("slaves/nbd3"), "").unwrap();
            std::fs::write(self.sysfs.join("nbd3/holders/dm-0"), "").unwrap();
        } else {
            let _ = std::fs::remove_dir_all(dm);
            let _ = std::fs::remove_file(self.sysfs.join("nbd3/holders/dm-0"));
            let _ = std::fs::remove_dir_all(self.sysfs.join("dm-1"));
            let _ = std::fs::remove_file(self.sysfs.join("nbd3/holders/dm-1"));
        }
        result
    }
    fn wait_ready(&mut self, s: &str, d: &str) -> Result<(), ExecError> {
        self.fake.wait_ready(s, d)
    }
    fn allocate_excluding(&mut self, reserved: &BTreeSet<String>) -> Result<String, ExecError> {
        self.fake.allocate_excluding(reserved)
    }
    fn backend(&self, d: &str) -> io::Result<Option<String>> {
        self.fake.backend(d)
    }
    /// The scoped command's effect is its step's, which settles sysfs.
    fn run_scoped_lvm(
        &mut self,
        step: &PlannedStep,
        command: std::process::Command,
    ) -> Result<(), ExecError> {
        drop(command);
        self.run_step(step, None)
    }
    fn detach_observation(&self, record: &BoundDeviceRecord) -> io::Result<DetachObservation> {
        let mounts = if self.fake.mounted {
            format!(
                "40 25 253:0 / {} rw,nosuid,nodev - xfs /dev/mapper/vg_maki_pg-data rw\n",
                record.attachment.mountpoint
            )
        } else {
            String::new()
        };
        let observed = crate::detach::observe_kernel(record, mounts.as_bytes(), &self.sysfs);
        self.fake.observed(record);
        observed
    }
}

#[test]
fn connected_detach_rechecks_resources_after_the_first_empty_observation() {
    for holder_appears in [false, true] {
        let fixture = Fixture::new();
        let state = fixture.state();
        let mut req = request();
        req.mountpoint = fixture.0.join("mount").to_str().unwrap().into();
        std::fs::create_dir(&req.mountpoint).unwrap();
        let sysfs = fixture.0.join("sys");
        std::fs::create_dir_all(sysfs.join("nbd3/holders")).unwrap();
        std::fs::write(sysfs.join("nbd3/dev"), "43:3\n").unwrap();
        let mut system = ObservedSystem {
            fake: FakeSystem::default(),
            sysfs,
        };
        execute_with(&plan_attach(&req), Some(&state), &mut system).unwrap();
        let record = state.read("pg").unwrap().unwrap();
        assert!(record.recovery.is_some());
        assert_eq!(
            system.backend(&record.device).unwrap(),
            Some(record.connection_id.clone())
        );
        system.fake.steps.clear();
        system.fake.recovery_observations.set(0);
        system.fake.holder_after_recovery_observation = holder_appears;

        let result = cleanup_with(&plan_detach(&req), &state, &mut system);
        assert_eq!(
            system.fake.steps,
            ["umount", "lvm-deactivate", "nbd-disconnect"]
        );
        assert!(system.fake.backends.is_empty());
        if holder_appears {
            assert!(result.is_err(), "retired after a new holder appeared");
            assert_eq!(state.read("pg").unwrap(), Some(record));
            let holder = system.sysfs.join("nbd3/holders/dm-99");
            assert!(holder.exists());
            std::fs::remove_file(holder).unwrap();
            system.fake.holder_after_recovery_observation = false;
            system.fake.steps.clear();
            cleanup_with(&plan_detach(&req), &state, &mut system).unwrap();
            assert!(system.fake.steps.is_empty());
        } else {
            result.unwrap();
        }
        assert!(state.read("pg").unwrap().is_none());
    }
}

fn mount_failure_after_effect(existing_sentinel: bool) {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut req = request();
    req.init_sentinel = true;
    req.mountpoint = fixture.0.join("mount").to_str().unwrap().to_string();
    std::fs::create_dir(&req.mountpoint).unwrap();
    if existing_sentinel {
        std::fs::write(
            Path::new(&req.mountpoint).join(SENTINEL_FILE),
            &req.volume_uuid,
        )
        .unwrap();
    }
    let sysfs = fixture.0.join("sys");
    std::fs::create_dir_all(sysfs.join("nbd3/holders")).unwrap();
    std::fs::write(sysfs.join("nbd3/dev"), "43:3\n").unwrap();
    let mut system = ObservedSystem {
        fake: FakeSystem {
            fail_after_at: Some("mount-xfs"),
            ..Default::default()
        },
        sysfs,
    };
    let result = execute_with(&plan_attach(&req), Some(&state), &mut system);
    let record_present = state.read("pg").unwrap().is_some();
    assert!(result.is_err(), "must inject failure after mount effect");
    assert!(!system.fake.mounted && !system.fake.vg_active && system.fake.backends.is_empty() && !record_present,
        "first-attach rollback must recover its own verified mount even before sentinel publication");
}

#[test]
fn existing_sentinel_allows_real_observer_rollback() {
    mount_failure_after_effect(true);
}
#[test]
fn missing_initial_sentinel_does_not_strand_our_mount() {
    mount_failure_after_effect(false);
}

#[test]
fn lvm_preflight_wrong_activated_uuid_cannot_authorize_rollback_deactivation() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let sysfs = fixture.0.join("sys");
    std::fs::create_dir_all(sysfs.join("nbd3/holders")).unwrap();
    std::fs::write(sysfs.join("nbd3/dev"), "43:3\n").unwrap();
    let mut system = ObservedSystem {
        fake: FakeSystem {
            wrong_activation_uuid: true,
            ..Default::default()
        },
        sysfs,
    };
    let result = execute_with(&plan_attach(&request()), Some(&state), &mut system);
    assert!(result.is_err());
    assert!(
        system.fake.steps.contains(&"lvm-activate"),
        "fixture must reach activation"
    );
    assert!(
        !system.fake.steps.contains(&"lvm-deactivate"),
        "wrong UUID must not authorize VG deactivation"
    );
    assert!(!system.fake.steps.contains(&"mount-xfs") && !system.fake.steps.contains(&"umount"));
    assert!(
        state.read("pg").unwrap().is_some(),
        "retain record for unresolved live mapping"
    );
}

#[test]
fn a_new_attach_does_not_adopt_unrecorded_live_resources() {
    for layer in ["mount", "vg", "holder"] {
        let fixture = Fixture::new();
        let state = fixture.state();
        let _lock = state.lock().unwrap();
        let mut req = request();
        req.nbd_device = "/dev/nbd3".into();
        req.init_sentinel = true;
        let mut system = FakeSystem {
            mounted: layer == "mount",
            vg_active: layer == "vg",
            extra_holders: layer == "holder",
            ..Default::default()
        };
        let result = execute_with(&plan_attach(&req), Some(&state), &mut system);
        assert!(result.is_err(), "adopted unrecorded {layer}");
        assert!(
            system.steps.is_empty(),
            "modified unrecorded {layer}: {:?}",
            system.steps
        );
        assert!(state.read("pg").unwrap().is_none());
    }
}

/// BUG-118: the pre-attach check looked only at mounts exactly at the
/// mountpoint. Attaching over a directory that already had a filesystem
/// mounted below it (another volume at `/srv/pg/wal`, attached first at
/// boot) hid that mount: its owner's later detach then resolved the same
/// path inside this volume, whose contents another daemon and workload
/// control. The verify gate already refuses nested mounts; attach does too.
#[test]
fn a_new_attach_refuses_a_mountpoint_with_mounts_below_it() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mountpoint = fixture.0.join("filesystem");
    std::fs::create_dir(&mountpoint).unwrap();
    let sysfs = fixture.0.join("sysfs");
    std::fs::create_dir_all(sysfs.join("nbd3/holders")).unwrap();
    std::fs::write(sysfs.join("nbd3/dev"), "43:96\n").unwrap();
    let mut request = request();
    request.mountpoint = mountpoint.to_str().unwrap().into();
    request.nbd_device = "/dev/nbd3".into();
    request.init_sentinel = true;
    let mut system = ReviewForeignMountSystem {
        inner: FakeSystem::default(),
        mountinfo: format!(
            "50 1 253:7 / {}/wal rw,nosuid,nodev - xfs /dev/mapper/vg_other-wal rw\n",
            request.mountpoint
        ),
        sysfs,
    };
    let result = execute_with(&plan_attach(&request), Some(&state), &mut system);
    let error = result.expect_err("attached over an existing nested mount");
    assert!(error.to_string().contains("below"), "{error}");
    assert!(
        system.inner.steps.is_empty(),
        "acted before refusing: {:?}",
        system.inner.steps
    );
    assert!(state.read("pg").unwrap().is_none());
}

/// A grow whose `lvextend` or `xfs_growfs` failed after taking effect is
/// retried to the same absolute target. A record that names its VG UUID
/// (one with a mapping proof) reloads the mapping after a failed
/// `lvextend` and goes on once it has the target size; a record from
/// before proofs fails and leaves that to the retry.
#[test]
fn growth_retry_does_not_apply_an_increase_twice() {
    for (failure, legacy_record) in [
        ("lvextend", true),
        ("lvextend", false),
        ("xfs-growfs", true),
        ("xfs-growfs", false),
    ] {
        let fixture = Fixture::new();
        let state = fixture.state();
        let _lock = state.lock().unwrap();
        let mut system = FakeSystem {
            lv_size: 1 << 30,
            legacy_record,
            ..Default::default()
        };
        execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap();
        let plan = plan_grow(&grow_request());
        system.fail_after_at = Some(failure);
        let first = execute_with(&plan, Some(&state), &mut system);
        let refreshed = failure == "lvextend" && !legacy_record;
        assert_eq!(
            first.is_ok(),
            refreshed,
            "{failure}, legacy {legacy_record}: {first:?}"
        );
        system.fail_after_at = None;
        execute_with(&plan, Some(&state), &mut system).unwrap();
        assert_eq!(
            system.lv_size,
            2 << 30,
            "retry after {failure} must reuse the same absolute target"
        );
    }
}

#[test]
fn growth_rechecks_ownership_between_lv_and_filesystem_changes() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem {
        lv_size: 1 << 30,
        ..Default::default()
    };
    execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap();
    system.steps.clear();
    system.backend_fault_after = Some(("lvextend", BackendFault::Foreign));
    assert!(execute_with(&plan_grow(&grow_request()), Some(&state), &mut system).is_err());
    assert_eq!(
        system.steps,
        ["lvextend"],
        "filesystem change must re-check live ownership"
    );
}

#[path = "recover_tests.rs"]
mod recover_tests;

#[path = "review_release_wait_lock.rs"]
mod review_release_wait_lock;

#[path = "filesystem_tests.rs"]
mod filesystem_tests;

#[path = "workload_verify_tests.rs"]
mod workload_verify_tests;

/// Every external command the root helper runs gets a controlled
/// environment: a fixed PATH, `LC_ALL=C`, nothing inherited from the caller
/// (`LD_*`, a hostile PATH, locale-dependent output). `recover` and the LVM
/// preflight already did; the attach/detach/grow steps and their probes
/// inherited everything. The PATH is systemd's default service PATH.
#[test]
fn step_commands_do_not_inherit_the_callers_environment() {
    // The caller's variable is set in a copy of this test binary from its
    // start: setting it here would change the environment of a process
    // whose other tests run meanwhile.
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "exec::tests::child_runs_a_step_with_a_variable_to_leak",
            "--test-threads=1",
        ])
        .env(ENV_PROBE_CHILD, "1")
        .env("MAKI_ENV_PROBE_LEAK", "leaked")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success()
            && stdout
                .contains("test exec::tests::child_runs_a_step_with_a_variable_to_leak ... ok"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

const ENV_PROBE_CHILD: &str = "MAKI_PRIVILEGED_EXEC_TEST_ENV_PROBE";

/// Runs only in the copy of this binary that the test above starts.
#[test]
fn child_runs_a_step_with_a_variable_to_leak() {
    if std::env::var_os(ENV_PROBE_CHILD).is_none() {
        return;
    }
    assert_eq!(
        std::env::var("MAKI_ENV_PROBE_LEAK").as_deref(),
        Ok("leaked")
    );
    let step = PlannedStep::ModprobeNbd;
    run(
        &step,
        "sh",
        &[
            "-c",
            "test -z \"$MAKI_ENV_PROBE_LEAK\" \
             && test \"$PATH\" = /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
             && test \"$LC_ALL\" = C",
        ],
    )
    .expect("the step saw the caller's environment");
}

/// The step runner reports a command that a signal terminated (the OOM
/// killer, a crash) as a failed step without an exit status, and one that
/// exited nonzero with that status. Cleanup's device-mapper fallback tells
/// the two apart: only the second is LVM's own refusal.
#[test]
fn a_step_killed_by_a_signal_reports_no_exit_status() {
    let step = PlannedStep::LvmDeactivate {
        vg_name: "vg_maki_pg".into(),
    };
    for (script, expected) in [("kill -KILL $$", None), ("exit 5", Some(5))] {
        match run(&step, "sh", &["-c", script]) {
            Err(ExecError::StepFailed { status, .. }) => assert_eq!(status, expected, "{script}"),
            other => panic!("{script}: expected a failed step, got {other:?}"),
        }
    }
}

/// A step whose program cannot be started names the program: on a host
/// without `kmod` an attach ended with "No such file or directory (os error
/// 2)" and nothing else. The error keeps its kind.
#[test]
fn a_step_whose_program_cannot_be_started_names_it() {
    let error = match run(
        &PlannedStep::ModprobeNbd,
        "maki-review-no-such-program",
        &[],
    ) {
        Err(ExecError::Io(error)) => error,
        other => panic!("{other:?}"),
    };
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert_eq!(
        error.to_string(),
        format!(
            "cannot run maki-review-no-such-program: {}",
            io::Error::from_raw_os_error(libc::ENOENT)
        )
    );
}

/// The error of a failed command prints the exit status as the number it
/// is, and says so when a signal left none.
#[test]
fn a_failed_step_prints_its_exit_status_as_a_number() {
    let failed = |status| {
        ExecError::StepFailed {
            step: "modprobe nbd".into(),
            status,
            detail: "the command wrote nothing to stderr".into(),
        }
        .to_string()
    };
    assert_eq!(
        failed(Some(1)),
        "step \"modprobe nbd\" failed with status 1: the command wrote nothing to stderr"
    );
    let signalled = failed(None);
    assert!(signalled.contains("a signal ended it"), "{signalled}");
    assert!(
        !signalled.contains("Some") && !signalled.contains("None"),
        "{signalled}"
    );
}

/// A failed command's error carries what the command wrote to stderr. It
/// said "failed with status 32: the command wrote nothing to stderr" for a busy
/// `umount`, so the operator had to run the command again by hand, outside
/// the attach lock, to learn why.
#[test]
fn a_failed_step_carries_what_the_command_wrote_to_stderr() {
    let step = PlannedStep::Umount {
        mountpoint: "/srv/pg".into(),
    };
    let error = run(
        &step,
        "sh",
        &["-c", "echo 'umount: /srv/pg: target is busy.' >&2; exit 32"],
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!("step \"{step}\" failed with status 32: umount: /srv/pg: target is busy.")
    );
    let silent = run(&step, "sh", &["-c", "echo on stdout; exit 1"])
        .unwrap_err()
        .to_string();
    assert!(
        silent.ends_with("failed with status 1: the command wrote nothing to stderr"),
        "{silent}"
    );
}

/// What LVM, XFS and mount print can echo names read from the volume. The
/// excerpt is one line of printable ASCII, so it can neither forge a log
/// line nor send a terminal sequence, and it is bounded, keeping the end,
/// where LVM puts its conclusion after its warnings.
#[test]
fn a_failed_steps_stderr_is_one_bounded_printable_line() {
    let step = PlannedStep::LvmDeactivate {
        vg_name: "vg_maki_pg".into(),
    };
    let text = run(
        &step,
        "sh",
        &[
            "-c",
            "printf '  WARNING: \\033[2Jgone\\tnow \\303\\251\\r\\nforged: line\\n\\n' >&2; exit 5",
        ],
    )
    .unwrap_err()
    .to_string();
    assert!(
        text.ends_with("WARNING: ?[2Jgone now ?? | forged: line"),
        "{text}"
    );
    let long = run(
        &step,
        "sh",
        &[
            "-c",
            "head -c 20000 /dev/zero | tr '\\0' a >&2; printf '\\n  Insufficient free space\\n' >&2; \
             exit 5",
        ],
    )
    .unwrap_err()
    .to_string();
    for text in [&text, &long] {
        assert!(text.bytes().all(|b| (0x20..0x7f).contains(&b)), "{text}");
    }
    assert!(long.len() < 1024, "{}", long.len());
    assert!(long.ends_with("aaa | Insufficient free space"), "{long}");
    assert!(long.contains(": ...aaa"), "{long}");
}

/// XFS keeps no blocks back for root: a filesystem the workload has filled
/// refuses the probe file, and the attach rolls back. The refusal says that
/// the filesystem is full and where the way out is described; every other
/// failure keeps its own error.
#[test]
fn a_probe_without_space_points_to_the_way_out() {
    for errno in [libc::ENOSPC, libc::EDQUOT] {
        let plain = io::Error::from_raw_os_error(errno);
        let error = rw_probe_failure(io::Error::from_raw_os_error(errno));
        assert_eq!(error.kind(), plain.kind());
        let text = error.to_string();
        assert!(text.starts_with(&plain.to_string()), "{text}");
        assert!(
            text.contains("A full filesystem cannot be attached"),
            "{text}"
        );
    }
    let other = rw_probe_failure(io::Error::from_raw_os_error(libc::EROFS));
    assert_eq!(other.raw_os_error(), Some(libc::EROFS));
}

/// Only an attach rolls back. A detach or a grow whose step fails is
/// resumed by its next attempt, so its error is the step's own: it ended in
/// "rolled back 0 step(s)", which told of an undo that never ran.
#[test]
fn a_failed_detach_or_grow_step_reports_no_rollback() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem::default();
    execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap();
    system.nonzero_at = Some("xfs-growfs");
    let error = execute_with(&plan_grow(&grow_request()), Some(&state), &mut system).unwrap_err();
    assert!(
        matches!(
            error,
            ExecError::StepFailed {
                status: Some(5),
                ..
            }
        ),
        "{error}"
    );
    assert!(!error.to_string().contains("rolled back"), "{error}");
    system.nonzero_at = Some("umount");
    let error = execute_with(&plan_detach(&request()), Some(&state), &mut system).unwrap_err();
    assert!(
        matches!(
            error,
            ExecError::StepFailed {
                status: Some(5),
                ..
            }
        ),
        "{error}"
    );
    assert!(!error.to_string().contains("rolled back"), "{error}");
    assert!(state.read("pg").unwrap().is_some());
}

/// Automatic allocation takes only the devices the module created: with
/// the default 16 all taken, the refusal names the module parameter that
/// gives more.
#[test]
fn no_free_device_names_the_module_parameter() {
    let text = ExecError::NoFreeDevice.to_string();
    assert!(text.contains("nbds_max"), "{text}");
}

/// BUG-096: the mount source comes from mountinfo, and whoever mounts on
/// top of the mountpoint chooses it: a FUSE `fsname=-c/etc/shadow` stacked
/// between `mount` and verification. Root's blkid must never read it as an
/// option (`-c` rewrites that file as a blkid cache), and a source that is
/// not an absolute device path cannot be the volume's filesystem at all.
#[test]
fn filesystem_uuid_probe_never_reads_a_mount_source_as_an_option() {
    for source in ["-c/etc/shadow", "--garbage-collect", "fuse-source", ""] {
        assert!(
            blkid_uuid_command(source).is_none(),
            "{source:?} must not be probed"
        );
    }
    let probe = blkid_uuid_command("/dev/mapper/vg-data").expect("a device path is probed");
    let args: Vec<String> = probe
        .get_args()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        args[args.len() - 2..],
        ["--".to_string(), "/dev/mapper/vg-data".to_string()],
        "{args:?}"
    );
}

#[test]
fn pinned_grow_probes_the_xfs_identity_before_either_mutation() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let _lock = state.lock().unwrap();
    let mut system = FakeSystem::default();
    execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap();
    let mut grow = grow_request();
    grow.fs_uuid = Some("9cb23df6-7933-403a-9c27-dec378eba46f".into());
    let plan = plan_grow(&grow);
    assert_eq!(
        plan.steps.iter().map(PlannedStep::kind).collect::<Vec<_>>(),
        [
            "verify-filesystem-identity",
            "lvextend",
            "verify-filesystem-identity",
            "xfs-growfs"
        ]
    );
    for i in [0, 2] {
        assert!(
            matches!(&plan.steps[i], PlannedStep::VerifyFilesystemIdentity {fs_uuid, device}
            if fs_uuid == &grow.fs_uuid && device == &format!("/dev/{}/{}", grow.vg_name, grow.lv_name))
        );
    }
    system.steps.clear();
    system.fail_at = Some("verify-filesystem-identity");
    assert!(execute_with(&plan, Some(&state), &mut system).is_err());
    assert_eq!(system.steps, ["verify-filesystem-identity"]);
}

#[test]
fn nbd_readiness_must_be_observed_by_the_deadline() {
    struct ProbeClock<'a>(&'a std::cell::Cell<Duration>);
    impl Clock for ProbeClock<'_> {
        fn now(&self) -> Instant {
            manual_epoch() + self.0.get()
        }
    }
    for (elapsed, expected) in [
        (Duration::ZERO, true),
        (NBD_READY_TIMEOUT, true),
        (NBD_READY_TIMEOUT + Duration::from_nanos(1), false),
    ] {
        let time = std::cell::Cell::new(Duration::ZERO);
        let ready = poll_nbd_ready(&mut ProbeClock(&time), || {
            time.set(elapsed);
            true
        });
        assert_eq!(ready, expected, "probe completed at {elapsed:?}");
    }
}

/// A refusal over what is left of an attachment names it: the mount, the
/// VG mapping or the holders of the device. "Still has active mounts or
/// mappings" sent the operator to mountinfo, `dmsetup ls` and sysfs for
/// what the helper had already observed.
#[test]
fn refusals_over_live_resources_name_what_is_left() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let request = request();
    let mut system = FakeSystem::default();
    execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
    let record = state.read("pg").unwrap().unwrap();

    // Still attached: the refusal names the commands that end it.
    let error = execute_with(&plan_attach(&request), Some(&state), &mut system)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("`maki-attach detach --volume pg`")
            && error.contains("`maki-attach cleanup --volume pg`"),
        "{error}"
    );

    // The connection is gone (a daemon that died), the attachment is not.
    system.backends.clear();
    let everything = [
        "/srv/pg is mounted",
        "VG vg_maki_pg has active mappings",
        "/dev/nbd3 has holders or a mount",
    ];
    for plan in [plan_attach(&request), plan_detach(&request)] {
        let error = execute_with(&plan, Some(&state), &mut system)
            .unwrap_err()
            .to_string();
        for found in everything {
            assert!(error.contains(found), "{found}: {error}");
        }
    }
    system.mounted = false;
    system.vg_active = false;
    system.extra_holders = true;
    let error = execute_with(&plan_attach(&request), Some(&state), &mut system)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("/dev/nbd3 has holders or a mount"),
        "{error}"
    );
    assert!(
        !error.contains("is mounted") && !error.contains("VG "),
        "{error}"
    );
    assert_eq!(state.read("pg").unwrap(), Some(record));

    // A holder left below a detach that is about to disconnect.
    let fixture = Fixture::new();
    let state = fixture.state();
    let mut system = FakeSystem::default();
    execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
    system.extra_holders = true;
    let error = execute_with(&plan_detach(&request), Some(&state), &mut system)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("/dev/nbd3 has holders or a mount")
            && !error.contains("is mounted")
            && !error.contains("VG "),
        "{error}"
    );

    // A holder that appears with the disconnect, on a kernel that drops the
    // connection all the same: the one that was read keeps showing it, and
    // the refusal is then that the disconnect has not completed.
    let fixture = Fixture::new();
    let state = fixture.state();
    let mut system = FakeSystem::default();
    execute_with(&plan_attach(&request), Some(&state), &mut system).unwrap();
    system.resource_after_disconnect = Some("holder");
    system.early_release = true;
    let error = execute_with(&plan_detach(&request), Some(&state), &mut system)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("disconnect left") && error.contains("/dev/nbd3 has holders or a mount"),
        "{error}"
    );

    // Resources a new attachment would adopt.
    let fixture = Fixture::new();
    let state = fixture.state();
    let mut system = FakeSystem {
        mounted: true,
        vg_active: true,
        ..Default::default()
    };
    let error = execute_with(&plan_attach(&request), Some(&state), &mut system)
        .unwrap_err()
        .to_string();
    for found in everything {
        assert!(error.contains(found), "{found}: {error}");
    }
    assert!(
        system.steps.iter().all(|step| *step == "modprobe-nbd"),
        "{:?}",
        system.steps
    );
}

/// A configuration that names another attachment than the trusted record
/// is refused with the settings that differ, by their names in the
/// configuration file, never their values. A verb without a configuration
/// file runs on the built-in defaults, which set no volume UUID: the
/// refusal then names `volume_uuid`.
#[test]
fn a_configuration_mismatch_names_the_settings_that_differ() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let mut system = FakeSystem::default();
    execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap();
    let record = state.read("pg").unwrap().unwrap();
    system.steps.clear();
    let existing = |text: &str| {
        parse(text)
            .unwrap()
            .into_existing_request("pg", AttachOverrides::default(), false)
            .unwrap()
    };
    let refused = |what: &str, fields: &str| {
        format!(
            "{what} configuration does not match the trusted attach record; it differs in {fields}"
        )
    };

    let defaults = existing("vg_name = 'vg_other'\nmountpoint = '/srv/other'\n");
    let error = execute_with(&plan_detach(&defaults), Some(&state), &mut system)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(&refused("detach", "volume_uuid, vg_name, mountpoint")),
        "{error}"
    );
    assert!(
        !error.contains("vg_other") && !error.contains("/srv/other"),
        "{error}"
    );
    let grow = GrowRequest {
        volume: defaults.volume.clone(),
        nbd_device: defaults.nbd_device.clone(),
        volume_uuid: defaults.volume_uuid.clone(),
        nbd_socket: defaults.nbd_socket.clone(),
        vg_name: defaults.vg_name.clone(),
        lv_name: defaults.lv_name.clone(),
        lvm_identity: None,
        fs_uuid: None,
        target_bytes: 2 << 30,
        mountpoint: defaults.mountpoint.clone(),
    };
    let error = execute_with(&plan_grow(&grow), Some(&state), &mut system)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(&refused("grow", "volume_uuid, vg_name, mountpoint")),
        "{error}"
    );

    let pinned = existing(
        "volume_uuid = '0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c'\nnbd_device = '/dev/nbd5'\n\
         lv_name = 'other'\n",
    );
    let error = execute_with(&plan_detach(&pinned), Some(&state), &mut system)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(&refused("detach", "nbd_device, lv_name")),
        "{error}"
    );

    // Cleanup beside another connection, and recovery of a disconnected
    // device, compare the same way.
    system
        .backends
        .insert("/dev/nbd3".into(), "other-connection".into());
    let error = cleanup_with(&plan_detach(&defaults), &state, &mut system)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(&refused("cleanup", "volume_uuid, vg_name, mountpoint")),
        "{error}"
    );
    system.backends.clear();
    let error = recover_with(&plan_detach(&defaults), &state, &mut system)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(&refused("recovery", "volume_uuid, vg_name, mountpoint")),
        "{error}"
    );
    assert!(system.steps.is_empty(), "{:?}", system.steps);
    assert_eq!(state.read("pg").unwrap(), Some(record));
}

/// Each setting of the attachment is named when it alone differs, and the
/// attachment's equality decides whether there is a refusal at all: the
/// names describe the mismatch, they never let one through.
#[test]
fn every_differing_setting_is_named_and_equality_decides() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let mut system = FakeSystem::default();
    execute_with(&plan_attach(&request()), Some(&state), &mut system).unwrap();
    let record = state.read("pg").unwrap().unwrap();
    let recorded = record.attachment.clone();
    let names = |configured: &crate::plan::AttachmentIdentity, device_differs: bool| {
        match configuration_mismatch("detach", Some(configured), device_differs, &record) {
            Some(ExecError::ConfigMismatch { differs, .. }) => Some(differs),
            Some(other) => panic!("{other}"),
            None => None,
        }
    };

    assert_eq!(names(&recorded, false), None);
    let mut spelled = recorded.clone();
    spelled.volume_uuid = spelled.volume_uuid.to_ascii_uppercase();
    assert_eq!(
        names(&spelled, false),
        None,
        "a UUID's case is not a setting"
    );
    assert_eq!(names(&recorded, true), Some(vec!["nbd_device"]));

    let pins = crate::plan::LvmIdentityPins {
        pv_uuids: vec!["111111-2222-3333-4444-5555-6666-777777".into()],
        vg_uuid: "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg".into(),
        lv_uuid: "hhhhhh-iiii-jjjj-kkkk-llll-mmmm-nnnnnn".into(),
    };
    type Change = fn(&mut crate::plan::AttachmentIdentity, &crate::plan::LvmIdentityPins);
    let changes: [(&str, Change); 6] = [
        ("volume_uuid", |a, _| {
            a.volume_uuid = "1e2d3c4b-5a69-4788-9a0b-1c2d3e4f5a6b".into()
        }),
        ("nbd_socket", |a, _| {
            a.nbd_socket = "/run/maki/other/nbd.sock".into()
        }),
        ("vg_name", |a, _| a.vg_name = "vg_other".into()),
        ("lv_name", |a, _| a.lv_name = "other".into()),
        ("lvm_identity", |a, pins| {
            a.lvm_identity = match a.lvm_identity {
                Some(_) => None,
                None => Some(pins.clone()),
            }
        }),
        ("mountpoint", |a, _| a.mountpoint = "/srv/other".into()),
    ];
    for (name, change) in changes {
        let mut configured = recorded.clone();
        change(&mut configured, &pins);
        assert_ne!(configured, recorded, "{name}");
        assert_eq!(names(&configured, false), Some(vec![name]));
        let with_device = names(&configured, true).unwrap();
        assert_eq!(with_device.len(), 2, "{name}: {with_device:?}");
        assert!(with_device.contains(&"nbd_device"), "{name}");
    }
}
