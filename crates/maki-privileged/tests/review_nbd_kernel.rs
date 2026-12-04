//! The helper's own NBD connect and disconnect against the real kernel:
//! nbdkit serves a memory export on a private socket, the helper's code
//! connects a free `/dev/nbdN` to it with a generated backend identifier,
//! and the device's sysfs attributes must show what the helper sent: the
//! identifier, the size, and the FLUSH and FUA flags (a write-back cache
//! with FUA). A write and an fsync go through the device, and after the
//! disconnect the device is free again.
//!
//! These tests change the host's kernel state: they load the `nbd` module
//! when it is not loaded and connect real `/dev/nbdN` devices. They run only
//! when `MAKI_TEST_REQUIRE_NBD=1` asks for them, which CI's root-only step
//! and `scripts/run_root_tests.py` pass on; otherwise each says so and is
//! skipped, also as root, so an ordinary test run never touches the kernel.
//! Asked for, they need root (the `nbd` family requires `CAP_SYS_ADMIN`),
//! the `nbd` module and nbdkit, and a missing one fails.
//!
//! On a host where the attach helper has run (`/run/maki-attach` exists),
//! each test holds the attach lock while it uses devices, as the helper
//! does, and refuses to run while any volume's attach record is there: the
//! tests choose devices from sysfs alone, and a recorded device can show no
//! connection while it is still that volume's. The tests never create that
//! directory.
#![cfg(target_os = "linux")]

#[path = "support/nbdkit.rs"]
mod nbdkit;

use std::fs::{File, OpenOptions};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use maki_privileged::nbd_kernel::{connect, disconnect, NbdError};

const REQUIRE: &str = "MAKI_TEST_REQUIRE_NBD";
const SIZE: u64 = 64 << 20;
const BLOCK_SIZE: u32 = 4096;
const SETTLE: Duration = Duration::from_secs(15);

/// One test at a time: each picks a free device when it starts.
static KERNEL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The highest-numbered device that shows no connection and has no size,
/// or the one `below` it by that many. The first test takes the lowest free
/// one, as the helper's allocation does: after a disconnect, udev probes
/// the freed device, and the kernel refuses a connect while anything has it
/// open (the helper's connect retries that for a few seconds), so the tests
/// use different devices and none depends on another's timing.
fn free_device_from_the_top(below: usize) -> String {
    let mut free: Vec<u32> = std::fs::read_dir("/sys/block")
        .unwrap()
        .filter_map(|entry| {
            let name = entry.unwrap().file_name().into_string().ok()?;
            let index: u32 = name.strip_prefix("nbd")?.parse().ok()?;
            let unused = !Path::new(&format!("/sys/block/{name}/pid")).exists()
                && sysfs(index, "size").as_deref() == Some("0");
            unused.then_some(index)
        })
        .collect();
    free.sort_unstable();
    free.reverse();
    let index = free.get(below).or(free.first()).expect("a free NBD device");
    format!("/dev/nbd{index}")
}

/// The attach helper's state directory and its lock (`maki_privileged`'s
/// `BOUND_DEVICE_RECORD_DIR` and `ATTACH_LOCK_FILE`).
const ATTACH_STATE: &str = "/run/maki-attach";
const ATTACH_LOCK: &str = "attach.lock";

/// What a test holds while it uses the host's NBD devices: this binary's
/// turn, and the attach lock where the helper has state on this host.
struct Kernel {
    _attach: Option<AttachLock>,
    _one_at_a_time: std::sync::MutexGuard<'static, ()>,
}

/// The held attach lock. It unlocks before it closes: a child forked while
/// it was held (nbdkit) would otherwise keep the lock past the test.
struct AttachLock(File);

impl Drop for AttachLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Whether `test` may use the kernel's NBD devices, and what it holds while
/// it does: `None` (with a notice) unless `MAKI_TEST_REQUIRE_NBD=1` asks for
/// the kernel tests. Asked for, every missing precondition fails.
fn kernel(test: &str) -> Option<Kernel> {
    if std::env::var_os(REQUIRE).is_none_or(|value| value != "1") {
        eprintln!(
            "{test}: skipped: it loads the nbd kernel module and connects this host's NBD \
             devices, which only {REQUIRE}=1 allows"
        );
        return None;
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        panic!("{REQUIRE}=1, but the nbd netlink family needs root (CAP_SYS_ADMIN)");
    }
    if let Err(what) = nbd_module_loaded() {
        panic!("{REQUIRE}=1, but {what}");
    }
    if !nbdkit::available(test) {
        panic!("{REQUIRE}=1, but nbdkit is not installed");
    }
    let one_at_a_time = KERNEL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let attach = attach_lock().unwrap_or_else(|what| panic!("{test}: {what}"));
    Some(Kernel {
        _attach: attach,
        _one_at_a_time: one_at_a_time,
    })
}

/// The attach lock, where the helper keeps state on this host, once no
/// volume's attach record is there. Without the directory no helper has run
/// since boot; one that starts meanwhile is not held off.
fn attach_lock() -> Result<Option<AttachLock>, String> {
    let state = Path::new(ATTACH_STATE);
    match std::fs::symlink_metadata(state) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{ATTACH_STATE} cannot be examined: {error}")),
        Ok(_) => {}
    }
    let path = state.join(ATTACH_LOCK);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|error| format!("cannot open {}: {error}", path.display()))?;
    file.lock()
        .map_err(|error| format!("cannot lock {}: {error}", path.display()))?;
    let lock = AttachLock(file);
    let mut records: Vec<String> = std::fs::read_dir(state)
        .map_err(|error| format!("cannot list {ATTACH_STATE}: {error}"))?
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            name.ends_with(".nbd").then_some(name)
        })
        .collect();
    if !records.is_empty() {
        records.sort();
        return Err(format!(
            "{ATTACH_STATE} holds attach records ({}): the kernel NBD tests choose devices from \
             sysfs alone and could take one that a volume's record still names. Run them on a \
             host without Maki attachments",
            records.join(", ")
        ));
    }
    Ok(Some(lock))
}

fn nbd_module_loaded() -> Result<(), String> {
    if Path::new("/sys/module/nbd").is_dir() {
        return Ok(());
    }
    let mut failures = Vec::new();
    for modprobe in ["modprobe", "/usr/sbin/modprobe", "/sbin/modprobe"] {
        match Command::new(modprobe).arg("nbd").output() {
            Ok(output) if output.status.success() && Path::new("/sys/module/nbd").is_dir() => {
                return Ok(())
            }
            Ok(output) => failures.push(format!(
                "{modprobe} nbd: {} {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )),
            Err(error) => failures.push(format!("{modprobe}: {error}")),
        }
    }
    Err(format!(
        "the nbd kernel module is not loaded and cannot be loaded ({})",
        failures.join("; ")
    ))
}

fn sysfs(index: u32, attribute: &str) -> Option<String> {
    std::fs::read_to_string(format!("/sys/block/nbd{index}/{attribute}"))
        .ok()
        .map(|value| value.trim().to_string())
}

fn wait_for(what: &str, condition: impl Fn() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(
            started.elapsed() < SETTLE,
            "{what} did not happen within {SETTLE:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Disconnects the device if the test ends before it did.
struct Connected(Option<u32>);

impl Drop for Connected {
    fn drop(&mut self) {
        if let Some(index) = self.0.take() {
            let _ = disconnect(index);
        }
    }
}

#[test]
fn the_helper_connects_and_disconnects_a_kernel_nbd_device() {
    let Some(_kernel) = kernel("the_helper_connects_and_disconnects_a_kernel_nbd_device") else {
        return;
    };
    let server = nbdkit::Server::start(&["memory", "64M"]);
    let device = maki_privileged::exec::allocate_nbd_device()
        .unwrap_or_else(|error| panic!("no free NBD device: {error}"));
    let index: u32 = device.strip_prefix("/dev/nbd").unwrap().parse().unwrap();
    let identifier = format!(
        "maki-{}",
        std::fs::read_to_string("/proc/sys/kernel/random/uuid")
            .unwrap()
            .trim()
    );

    let mut connected = Connected(Some(index));
    connect(server.socket(), index, BLOCK_SIZE, &identifier)
        .unwrap_or_else(|error| panic!("connect {device}: {error}: {}", server.log()));
    wait_for("the connection", || {
        Path::new(&format!("/sys/block/nbd{index}/pid")).exists()
            && sysfs(index, "size").is_some_and(|size| size != "0")
    });
    assert_eq!(
        sysfs(index, "backend").as_deref(),
        Some(identifier.as_str())
    );
    assert_eq!(sysfs(index, "size"), Some((SIZE / 512).to_string()));
    assert_eq!(
        sysfs(index, "queue/logical_block_size"),
        Some(BLOCK_SIZE.to_string())
    );
    // SEND_FLUSH and SEND_FUA reached the kernel.
    assert_eq!(
        sysfs(index, "queue/write_cache").as_deref(),
        Some("write back")
    );
    assert_eq!(sysfs(index, "queue/fua").as_deref(), Some("1"));

    // The kernel answers a connect of a connected device busy; the helper's
    // retry sees the connection and refuses: a definite failure that
    // changes nothing.
    match connect(server.socket(), index, BLOCK_SIZE, "maki-another") {
        Err(NbdError::Failed(message)) => assert!(
            message.contains("busy and now shows a connection"),
            "{message}"
        ),
        other => panic!("a second connect of {device}: {other:?}"),
    }
    assert_eq!(
        sysfs(index, "backend").as_deref(),
        Some(identifier.as_str())
    );

    {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&device)
            .unwrap();
        let written = vec![0x5a; BLOCK_SIZE as usize];
        file.write_all_at(&written, 0).unwrap();
        file.sync_all().unwrap();
        let mut read = vec![0; BLOCK_SIZE as usize];
        file.read_exact_at(&mut read, 0).unwrap();
        assert_eq!(read, written);
    }

    disconnect(index).unwrap_or_else(|error| panic!("disconnect {device}: {error}"));
    connected.0 = None;
    wait_for("the disconnect", || {
        !Path::new(&format!("/sys/block/nbd{index}/pid")).exists()
            && sysfs(index, "backend").is_none_or(|backend| backend.is_empty())
    });
}

/// The provisioning verbs' path (`maki-attach nbd-connect` and
/// `nbd-disconnect`): a raw connection under its own identifier, a refused
/// disconnect under another one, and its own disconnect.
#[test]
fn a_provisioning_connection_is_disconnected_only_under_its_own_identifier() {
    use maki_privileged::exec::{connect_raw, disconnect_raw};

    let Some(_kernel) =
        kernel("a_provisioning_connection_is_disconnected_only_under_its_own_identifier")
    else {
        return;
    };
    let server = nbdkit::Server::start(&["memory", "64M"]);
    let device = free_device_from_the_top(0);
    let index: u32 = device.strip_prefix("/dev/nbd").unwrap().parse().unwrap();
    let identifier = format!(
        "maki-bootstrap-{}",
        std::fs::read_to_string("/proc/sys/kernel/random/uuid")
            .unwrap()
            .trim()
    );
    let mut connected = Connected(Some(index));
    connect_raw(server.socket(), &device, BLOCK_SIZE, &identifier)
        .unwrap_or_else(|error| panic!("connect {device}: {error}: {}", server.log()));
    assert_eq!(
        sysfs(index, "backend").as_deref(),
        Some(identifier.as_str())
    );
    // A second raw connect of a connected device changes nothing.
    assert!(connect_raw(server.socket(), &device, BLOCK_SIZE, "maki-bootstrap-other").is_err());
    assert!(disconnect_raw(&device, "maki-bootstrap-other").is_err());
    assert_eq!(
        sysfs(index, "backend").as_deref(),
        Some(identifier.as_str())
    );
    disconnect_raw(&device, &identifier)
        .unwrap_or_else(|error| panic!("disconnect {device}: {error}"));
    connected.0 = None;
    // The provisioning disconnect returns only once the device shows no
    // connection: the kernel keeps the attributes while anything has the
    // device open, and its caller checks the device right away.
    assert!(
        !Path::new(&format!("/sys/block/nbd{index}/pid")).exists()
            && sysfs(index, "backend").is_none_or(|backend| backend.is_empty()),
        "{device} still shows the connection after the disconnect returned"
    );
    // Nothing left to disconnect is not a failure.
    disconnect_raw(&device, &identifier).unwrap();
}

/// The kernel refuses a connect while anything has the unconnected device
/// open, before it takes the socket. The helper keeps asking on the
/// connection it negotiated, and connects once the opener has let go.
#[test]
fn a_device_held_open_is_connected_once_it_is_released() {
    let Some(_kernel) = kernel("a_device_held_open_is_connected_once_it_is_released") else {
        return;
    };
    let server = nbdkit::Server::start(&["memory", "64M"]);
    let device = free_device_from_the_top(1);
    let index: u32 = device.strip_prefix("/dev/nbd").unwrap().parse().unwrap();
    let identifier = format!(
        "maki-{}",
        std::fs::read_to_string("/proc/sys/kernel/random/uuid")
            .unwrap()
            .trim()
    );
    const HELD: Duration = Duration::from_millis(700);
    // Before the device is opened: the release then comes no earlier than
    // `HELD` after this instant, whenever the releasing thread starts.
    let started = Instant::now();
    let opener = std::fs::File::open(&device).unwrap();
    let releasing = std::thread::spawn(move || {
        std::thread::sleep(HELD);
        drop(opener);
    });

    let mut connected = Connected(Some(index));
    connect(server.socket(), index, BLOCK_SIZE, &identifier)
        .unwrap_or_else(|error| panic!("connect {device}: {error}: {}", server.log()));
    assert!(
        started.elapsed() >= HELD,
        "{device} was connected after {:?}, while it was held open",
        started.elapsed()
    );
    releasing.join().unwrap();
    assert_eq!(
        sysfs(index, "backend").as_deref(),
        Some(identifier.as_str())
    );

    disconnect(index).unwrap_or_else(|error| panic!("disconnect {device}: {error}"));
    connected.0 = None;
    wait_for("the disconnect", || {
        !Path::new(&format!("/sys/block/nbd{index}/pid")).exists()
            && sysfs(index, "backend").is_none_or(|backend| backend.is_empty())
    });
}
