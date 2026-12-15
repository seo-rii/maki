//! Plan executor (Linux only): runs each planned step via the corresponding
//! system utility, with real mount-identity verification (review M-006),
//! NBD device allocation under the attach lock, readiness waits, and, when
//! an attach step fails, a rollback that observes the host again and tears
//! down what is there, top layer first ([`execute`], R01). The pure
//! planner, verifier and probe parsers hold the decisions that need no
//! host, so they are testable everywhere.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[path = "command.rs"]
pub(crate) mod command;

#[path = "recover.rs"]
pub(crate) mod recover;

#[path = "workload_verify.rs"]
mod workload_verify;

#[path = "lvm_preflight.rs"]
mod lvm_preflight;

#[path = "allocation.rs"]
mod allocation;

#[path = "displaced.rs"]
mod displaced;

#[path = "provision_exec.rs"]
pub mod provision;

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
#[path = "exec_fuzzing.rs"]
pub mod fuzzing;

use crate::detach::DetachObservation;
use crate::nbd_kernel::{DeviceConnection, NbdError};
use crate::plan::{AttachmentIdentity, Plan, PlannedStep, MOUNT_OPTIONS, SENTINEL_FILE};
use crate::probe::{nbd_device_of, nbd_index, parse_mountinfo, resolve_leaf_devices};
use crate::state::{BoundDeviceRecord, StateLock, TrustedState};
use crate::verify::{
    verify_filesystem_identity, verify_mount_device, verify_mount_identity, MountExpectation,
    MountObservation,
};

const NBD_READY_TIMEOUT: Duration = Duration::from_secs(15);
/// How long `nbd-disconnect`, detach and cleanup wait for a device to stop
/// showing the connection they disconnected, and how often they look
/// ([`await_release`]).
const NBD_RELEASE_TIMEOUT: Duration = Duration::from_secs(15);
const NBD_RELEASE_INTERVAL: Duration = Duration::from_millis(100);

/// The clock of the waits the helper does itself, between its looks at the
/// kernel. The provided methods are the real clock; a test system whose
/// device can go on showing a connection after its disconnect gives the
/// executor a manual one instead.
trait Clock {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn sleep(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

/// The real clock, for a wait outside the executor's [`System`].
struct RealClock;

impl Clock for RealClock {}

#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    /// An external command ended without success. `detail` is the end of
    /// what it wrote to stderr, as one line of printable ASCII, or, for a
    /// probe whose output is not shown, a fixed description.
    #[error("step {step:?} failed {}: {detail}", exit_status(*.status))]
    StepFailed {
        step: String,
        status: Option<i32>,
        detail: String,
    },
    #[error("step {step:?} failed: {message}")]
    Step { step: String, message: String },
    /// The kernel answered the connect step as busy until the helper gave
    /// up: the device was not changed, and something has it open.
    #[error("step {step:?} failed: {message}")]
    DeviceBusy { step: String, message: String },
    #[error("{0}")]
    Verify(#[from] crate::verify::MountVerifyError),
    /// Automatic allocation chooses among the devices the `nbd` module
    /// created when it was loaded (`nbds_max`, 16 by default).
    #[error(
        "no free /dev/nbdN device (all connected, in use or named by an attach record, or module \
         not loaded); the nbd module creates nbds_max devices (16 by default) when it is loaded: \
         load it with a higher nbds_max for more volumes"
    )]
    NoFreeDevice,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The configuration `verb` runs on names another attachment than the
    /// trusted record, and nothing was done. `differs` are the settings
    /// that differ, by their names in the attach configuration file.
    #[error(
        "step \"nbd-identity\" failed: {verb} configuration does not match the trusted attach \
         record; it differs in {}",
        .differs.join(", ")
    )]
    ConfigMismatch {
        verb: &'static str,
        differs: Vec<&'static str>,
    },
    /// An attach step failed and the rollback undid `rolled_back` steps.
    /// A rollback that stopped before it finished (`rollback_failed`, for
    /// the reason it logged) leaves something of the attachment and keeps
    /// the attach record, which `maki-attach cleanup` acts on: the packaged
    /// recovery coordinator runs it too.
    #[error(
        "{error}; rolled back {rolled_back} step(s){}",
        if *.rollback_failed {
            format!(
                ", then the rollback stopped (its reason is logged above) and kept the attach \
                 record: run `maki-attach cleanup --volume {volume}` once that is resolved"
            )
        } else {
            String::new()
        }
    )]
    RolledBack {
        #[source]
        error: Box<ExecError>,
        rolled_back: usize,
        rollback_failed: bool,
        volume: String,
    },
}

/// How a command that failed ended: its exit status, or none when a signal
/// ended it.
fn exit_status(status: Option<i32>) -> String {
    match status {
        Some(code) => format!("with status {code}"),
        None => "without an exit status (a signal ended it)".into(),
    }
}

/// Refuse a mountpoint whose path a non-trusted user could redirect.
///
/// `mount(8)` resolves the path it is given, as root, and the directories
/// along it may belong to the workload. Every ancestor must therefore be a
/// real directory (not a symlink) owned by a `trusted` uid and not writable
/// by group or others, so the path cannot change between this check and the
/// mount; the mountpoint itself must be such a directory too. Rollback and
/// detach look for the mount at the configured path, so a redirected mount
/// (say over `/etc`) could never be undone.
pub fn check_mount_target(mountpoint: &str, trusted: &[u32]) -> Result<(), ExecError> {
    use std::os::unix::fs::MetadataExt;

    let refuse = |message: String| ExecError::Step {
        step: "mount-target".into(),
        message,
    };
    let path = Path::new(mountpoint);
    if !path.is_absolute() {
        return Err(refuse(format!("mountpoint {mountpoint:?} is not absolute")));
    }
    let mut prefix = PathBuf::new();
    let components: Vec<_> = path.components().collect();
    for (index, component) in components.iter().enumerate() {
        prefix.push(component);
        let meta = std::fs::symlink_metadata(&prefix)
            .map_err(|e| refuse(format!("{}: {e}", prefix.display())))?;
        if meta.file_type().is_symlink() {
            return Err(refuse(format!(
                "{} is a symlink; a mountpoint path must not contain one",
                prefix.display()
            )));
        }
        if !meta.is_dir() {
            return Err(refuse(format!("{} is not a directory", prefix.display())));
        }
        // The mountpoint itself follows the same rule (R5-024): a workload
        // owning it could stack a FUSE mount there between this check and
        // the mount. It is hidden once the volume is mounted, so this costs
        // the workload nothing; the volume's own root carries its ownership.
        let what = if index + 1 == components.len() {
            "the mountpoint directory"
        } else {
            "every ancestor of the mountpoint"
        };
        if !trusted.contains(&meta.uid()) {
            return Err(refuse(format!(
                "{} is owned by uid {}; {what} must be owned by root",
                prefix.display(),
                meta.uid()
            )));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(refuse(format!(
                "{} is writable by group or others (mode {:04o}); the mountpoint path could \
                 be replaced or mounted over before the mount",
                prefix.display(),
                meta.mode() & 0o7777
            )));
        }
    }
    Ok(())
}

fn run(step: &PlannedStep, program: &str, args: &[&str]) -> Result<(), ExecError> {
    let mut command = command::controlled(program);
    command.args(args);
    run_command(step, command)
}

fn run_command(step: &PlannedStep, mut command: std::process::Command) -> Result<(), ExecError> {
    tracing::info!("maki-attach: {step}");
    let out = command::capture(&mut command, command::Policy::STEP)?;
    if !out.status.success() {
        return Err(ExecError::StepFailed {
            step: step.to_string(),
            status: out.status.code(),
            detail: stderr_excerpt(&out.stderr),
        });
    }
    Ok(())
}

/// Run `program` with `arguments` as the helper runs its own commands: in
/// the clean environment of `command::controlled`, in a process group of
/// its own that is ended with it, within `timeout` (output included) and
/// with output bounded as a probe's. Returns what it wrote to stdout. A
/// command that does not succeed fails as `step` with the end of its stderr;
/// one that overruns `timeout` or its output limit fails as an I/O error.
/// This is for a caller that runs commands outside the executor's steps, the
/// failed-start hook's `systemctl` calls, so that every command of the
/// helper runs one way.
pub fn run_bounded(
    step: &str,
    program: &str,
    arguments: &[&str],
    timeout: Duration,
) -> Result<Vec<u8>, ExecError> {
    let mut command = command::controlled(program);
    command.args(arguments);
    let out = command::capture(
        &mut command,
        command::Policy {
            timeout,
            ..command::Policy::PROBE
        },
    )?;
    if !out.status.success() {
        return Err(ExecError::StepFailed {
            step: step.to_owned(),
            status: out.status.code(),
            detail: stderr_excerpt(&out.stderr),
        });
    }
    Ok(out.stdout)
}

/// The most of a failed command's stderr that its error carries.
const STDERR_EXCERPT_BYTES: usize = 512;

/// What a failed command wrote to stderr, for the operator: "target is
/// busy", "Insufficient free space", "Module nbd not found", the LVM warning
/// a preflight refused on. Without it the operator had to run the command
/// again by hand, outside the attach lock and the helper's `--devices`
/// scope, and a transient cause was gone by then.
///
/// LVM, XFS and mount can echo names they read from the volume (VG, LV and
/// device names, which the administrator chose), never file contents, and
/// the excerpt goes where the helper's other errors go: its stderr, the
/// unit's journal. It is one line of printable ASCII: each line break of the
/// output becomes ` | `, a tab a space, and every other byte that is not
/// printable ASCII `?`, so the text can neither forge a log line nor send a
/// terminal sequence. Only the last [`STDERR_EXCERPT_BYTES`] are kept, after
/// `...`, because LVM prints its warnings first and its conclusion last.
fn stderr_excerpt(stderr: &[u8]) -> String {
    let lines: Vec<String> = stderr
        .split(|&byte| byte == b'\n' || byte == b'\r')
        .map(<[u8]>::trim_ascii)
        .filter(|line| !line.is_empty())
        .map(|line| {
            line.iter()
                .map(|&byte| match byte {
                    b'\t' => ' ',
                    0x20..=0x7e => char::from(byte),
                    _ => '?',
                })
                .collect()
        })
        .collect();
    if lines.is_empty() {
        return "the command wrote nothing to stderr".into();
    }
    let text = lines.join(" | ");
    match text.len().checked_sub(STDERR_EXCERPT_BYTES) {
        // Every character is ASCII, so any byte offset is a boundary.
        Some(cut) if cut > 0 => format!("...{}", &text[cut..]),
        _ => text,
    }
}

/// Load the attach configuration for a verb that executes: only an existing,
/// root-owned file below root-owned directories without group/other write
/// access, read through held descriptors. The verb runs as root on what the
/// file says (mountpoint, VG, NBD socket), so a file a non-root user could
/// write would hand them those choices (R5-030).
pub fn load_trusted_config(path: impl AsRef<Path>) -> Result<crate::config::AttachConfig, String> {
    let path = path.as_ref();
    let text = crate::state::read_verify_config(path).map_err(|error| {
        format!(
            "attach config {path:?} must be a root-owned regular file below root-owned \
             directories without group/other write access: {error}"
        )
    })?;
    crate::config::parse(&text).map_err(|error| error.to_string())
}

/// Whether `device` shows a connection of any kind; what cannot be read is
/// an error ([`crate::nbd_kernel::device_connection`]). A name that is not
/// a `/dev/nbdN` device shows none.
fn nbd_connected(device: &str) -> io::Result<bool> {
    match nbd_index(device) {
        Some(index) => crate::nbd_kernel::device_shows_connection(Path::new("/sys/block"), index),
        None => Ok(false),
    }
}

/// The backend identifier `device` shows under `sysfs`, or none when it
/// shows no connection. A connection without one is an error: no identity
/// check can claim it.
fn nbd_backend_at(sysfs: &Path, device: &str) -> io::Result<Option<String>> {
    let index = nbd_index(device)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid NBD device"))?;
    match crate::nbd_kernel::device_connection(sysfs, index)? {
        DeviceConnection::None => Ok(None),
        DeviceConnection::Backend(backend) => Ok(Some(backend)),
        DeviceConnection::PidOnly => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "connected NBD device has no backend identifier; netlink identity support is required",
        )),
    }
}

/// The mount table of the helper's namespace.
const MOUNTINFO: &str = "/proc/self/mountinfo";

/// Read the mount table as bytes. Linux escapes only space, tab, newline
/// and backslash in its fields and emits every other byte as is, so one
/// mount anywhere in the namespace whose path or source is not UTF-8 (a
/// user's FUSE mount, a Latin-1 CIFS or USB mount) is ordinary state, not a
/// failed observation. The `probe` parsers compare the exact bytes.
fn read_mountinfo() -> io::Result<Vec<u8>> {
    std::fs::read(MOUNTINFO)
}

/// Lowest unused `/dev/nbdN` in sysfs and the current mount namespace.
/// Connections, root/partition holders and direct mounts occupy a device.
/// Call with the attach lock held; observation failures refuse allocation.
/// This is the kernel's view only, for tests that need a free device: the
/// executor's own allocation also leaves out every device that another
/// volume's trusted record names.
pub fn allocate_nbd_device() -> Result<String, ExecError> {
    allocation::allocate(Path::new("/sys/class/block"), Path::new(MOUNTINFO))
}

/// Wait until `device` shows the connection that `step`, the executed
/// connect step as [`PlannedStep::executed_with`] describes it, made.
fn wait_nbd_ready(step: &str, device: &str) -> Result<(), ExecError> {
    let Some(n) = nbd_index(device) else {
        return Err(ExecError::Step {
            step: step.to_string(),
            message: format!("{device} is not a /dev/nbdN device"),
        });
    };
    let size_path = format!("/sys/block/nbd{n}/size");
    let ready = poll_nbd_ready(&mut RealClock, || {
        let size: u64 = std::fs::read_to_string(&size_path)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        // Unreadable is "not ready yet": the wait ends at its limit.
        size > 0 && nbd_connected(device).unwrap_or(false)
    });
    if ready {
        Ok(())
    } else {
        Err(ExecError::Step {
            step: step.to_string(),
            message: format!("{device} did not become ready within {NBD_READY_TIMEOUT:?}"),
        })
    }
}

fn poll_nbd_ready(clock: &mut impl Clock, mut ready: impl FnMut() -> bool) -> bool {
    let started = clock.now();
    loop {
        let observed = ready();
        let elapsed = clock.now().duration_since(started);
        if observed {
            return elapsed <= NBD_READY_TIMEOUT;
        }
        if elapsed >= NBD_READY_TIMEOUT {
            return false;
        }
        clock.sleep(Duration::from_millis(100).min(NBD_READY_TIMEOUT - elapsed));
    }
}

/// The filesystem UUID probe for a mount source. The source comes from
/// mountinfo and is chosen by whoever mounted there (a FUSE `fsname` can be
/// anything), so only an absolute path is probed, and `--` ends blkid's
/// options before it (BUG-096). The topology check still decides whether
/// the device is the volume's.
fn blkid_uuid_command(device: &str) -> Option<std::process::Command> {
    if !device.starts_with('/') {
        return None;
    }
    let mut command = command::controlled("blkid");
    command.args(["-o", "value", "-s", "UUID", "--", device]);
    Some(command)
}

fn blkid_uuid(device: &str) -> Option<String> {
    let out = command::capture(&mut blkid_uuid_command(device)?, command::Policy::PROBE).ok()?;
    blkid_value(&out)
}

/// The value `blkid -o value` printed, if it succeeded with one.
fn blkid_value(out: &std::process::Output) -> Option<String> {
    if !out.status.success() {
        return None;
    }
    let uuid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if uuid.is_empty() {
        None
    } else {
        Some(uuid)
    }
}

/// Treat probe failure and ambiguous/malformed output as unavailable evidence.
/// Low-level blkid probing bypasses its cache; successful process exit alone
/// does not establish the requested TYPE or UUID tags.
fn verify_filesystem_probe(
    expected_uuid: Option<&str>,
    output: &std::process::Output,
) -> Result<(), ExecError> {
    if !output.status.success() {
        return Err(ExecError::StepFailed {
            step: "verify-filesystem-identity".into(),
            status: output.status.code(),
            detail: "filesystem probe failed or returned ambiguous evidence".into(),
        });
    }
    let invalid = || ExecError::Step {
        step: "verify-filesystem-identity".into(),
        message: "filesystem probe returned invalid identity evidence".into(),
    };
    if output.stdout.len() > command::Policy::PROBE.max_output_bytes {
        return Err(invalid());
    }
    let text = std::str::from_utf8(&output.stdout).map_err(|_| invalid())?;
    let mut filesystem_type = None;
    let mut filesystem_uuid = None;
    for line in text.lines().filter(|line| !line.is_empty()) {
        let (key, value) = line.split_once('=').ok_or_else(invalid)?;
        if key.is_empty() || value.is_empty() || line.chars().any(char::is_control) {
            return Err(invalid());
        }
        let field = match key {
            "TYPE" => &mut filesystem_type,
            "UUID" => &mut filesystem_uuid,
            // DEVNAME and other informational tags do not select the device.
            _ => continue,
        };
        if field.replace(value).is_some() {
            return Err(invalid());
        }
    }
    verify_filesystem_identity(expected_uuid, filesystem_type, filesystem_uuid)?;
    Ok(())
}

/// Longest sentinel the helper reads: a UUID plus slack. Anything larger
/// is not a sentinel (and must not be read into memory as root).
pub const SENTINEL_MAX_BYTES: u64 = 4096;

fn sentinel_directory(mountpoint: &str) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(mountpoint)
}

// Both paths use a relative name. A valid mountpoint can already be
// PATH_MAX - 1 bytes long before appending the sentinel name.
fn open_sentinel(directory: &File, access: libc::c_int) -> io::Result<File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let name = std::ffi::CString::new(SENTINEL_FILE).expect("constant contains no NUL");
    // SAFETY: the directory and name remain alive for the call. Neither
    // access mode creates a file, so no mode argument is required.
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            access | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: openat returned a fresh owned descriptor.
        Ok(unsafe { File::from_raw_fd(descriptor) })
    }
}

/// Read the sentinel under `mountpoint`. The mount root belongs to the
/// workload, so as root we never follow a symlink there (`O_NOFOLLOW`),
/// never open anything but a regular file, and never read more than
/// [`SENTINEL_MAX_BYTES`] (O-01).
pub fn read_sentinel(mountpoint: &str) -> Option<String> {
    let directory = sentinel_directory(mountpoint).ok()?;
    let file = open_sentinel(&directory, libc::O_RDONLY).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > SENTINEL_MAX_BYTES {
        return None;
    }
    let mut text = String::new();
    file.take(SENTINEL_MAX_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    let value = text.trim().to_string();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

/// Publish only a fully written, synced sentinel, without replacing an
/// existing name. An identical sentinel is rewritten before every retry sync:
/// failed fsync may have cleared its dirty pages while leaving readable bytes.
fn write_sentinel(
    step: &PlannedStep,
    mountpoint: &str,
    volume_uuid: &str,
) -> Result<(), ExecError> {
    write_sentinel_with_boundary(step, mountpoint, volume_uuid, |_| Ok(()))
}

fn write_sentinel_with_boundary(
    step: &PlannedStep,
    mountpoint: &str,
    volume_uuid: &str,
    mut boundary: impl FnMut(&'static str) -> io::Result<()>,
) -> Result<(), ExecError> {
    use std::ffi::CString;
    use std::io::{Seek, SeekFrom};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::MetadataExt;
    let directory = sentinel_directory(mountpoint)?;
    let name = CString::new(SENTINEL_FILE).expect("constant contains no NUL");
    let open_existing = || open_sentinel(&directory, libc::O_RDWR);
    let payload = format!("{volume_uuid}\n");
    let persist = |file: &mut File,
                   boundary: &mut dyn FnMut(&'static str) -> io::Result<()>|
     -> io::Result<()> {
        boundary("write")?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(payload.as_bytes())?;
        file.set_len(payload.len() as u64)?;
        boundary("file-sync")?;
        file.sync_all()
    };
    let persist_existing = |mut file: File,
                            boundary: &mut dyn FnMut(&'static str) -> io::Result<()>|
     -> Result<(), ExecError> {
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > SENTINEL_MAX_BYTES {
            return Err(identity_error("sentinel is not a single regular file"));
        }
        let mut existing = String::new();
        (&mut file)
            .take(SENTINEL_MAX_BYTES)
            .read_to_string(&mut existing)?;
        if !existing.trim().eq_ignore_ascii_case(volume_uuid) {
            // Existing bytes belong to the workload and can be plaintext
            // unrelated to any UUID. Keep them out of every error rendering.
            return Err(ExecError::Step {
                step: step.to_string(),
                message: "sentinel does not match the expected volume UUID; refusing to overwrite"
                    .into(),
            });
        }
        persist(&mut file, boundary)?;
        Ok(())
    };
    match open_existing() {
        Ok(file) => persist_existing(file, &mut boundary)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // The mount root is the workload's, and a helper can be killed
            // at any point without unwinding. The new sentinel is staged as
            // an unnamed file and gets only its final name, once its bytes
            // are synced: no attempt, interrupted or not, leaves another
            // root-owned entry there. Every operation stays below the
            // pinned directory descriptor even if the mountpoint path is
            // renamed.
            let descriptor = unsafe {
                libc::openat(
                    directory.as_raw_fd(),
                    c".".as_ptr(),
                    libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if descriptor < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let mut file = unsafe { File::from_raw_fd(descriptor) };
            persist(&mut file, &mut boundary)?;
            boundary("publish")?;
            // linkat never replaces an existing name. Linking a descriptor
            // by AT_EMPTY_PATH needs CAP_DAC_READ_SEARCH; its /proc name
            // does not.
            let staged = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
                .expect("a descriptor number contains no NUL");
            let result = unsafe {
                libc::linkat(
                    libc::AT_FDCWD,
                    staged.as_ptr(),
                    directory.as_raw_fd(),
                    name.as_ptr(),
                    libc::AT_SYMLINK_FOLLOW,
                )
            };
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::AlreadyExists {
                    // A concurrent publisher is validated and re-synced by
                    // the same existing-file path; never replace its inode.
                    persist_existing(open_existing()?, &mut boundary)?;
                } else {
                    return Err(error.into());
                }
            } else {
                boundary("published")?;
            }
        }
        Err(error) => return Err(error.into()),
    }
    boundary("directory-sync")?;
    directory.sync_all()?;
    Ok(())
}

/// Write, fsync and read back an unnamed probe file in the mount root,
/// and say why when that fails.
///
/// The mount root is the workload's: the probe is an `O_TMPFILE` (with
/// `O_EXCL`, so it can never be linked) and is read back through the same
/// descriptor. It has no name, so nothing planted there can be followed,
/// truncated as root or block the helper (O-01), and a helper killed during
/// the probe leaves nothing behind: the file goes with its descriptor.
pub fn rw_probe(mountpoint: &str) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let result = (|| -> io::Result<()> {
        let payload = format!("maki-rw-probe {}", std::process::id());
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_TMPFILE | libc::O_EXCL | libc::O_NOFOLLOW)
            .open(mountpoint)?;
        file.write_all(payload.as_bytes())?;
        file.sync_all()?;
        let mut back = String::new();
        use std::io::Seek;
        file.seek(std::io::SeekFrom::Start(0))?;
        file.take(SENTINEL_MAX_BYTES).read_to_string(&mut back)?;
        if back != payload {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the probe file read back other bytes than were written",
            ));
        }
        Ok(())
    })();
    result.map_err(rw_probe_failure)
}

/// A probe that found no space says so. XFS keeps no blocks back for root,
/// so a filesystem the workload has filled refuses the probe file for root
/// too, and the attach fails until the operator frees space by hand.
fn rw_probe_failure(error: io::Error) -> io::Error {
    if matches!(error.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT)) {
        io::Error::new(
            error.kind(),
            format!(
                "{error}; the filesystem has no room for the probe file, which XFS refuses \
                 root too: see \"A full filesystem cannot be attached\" in the operations guide"
            ),
        )
    } else {
        error
    }
}

/// The block devices a mounted device (`major:minor`) ultimately lives
/// on: the sysfs name behind `/sys/dev/block/M:m`, then the `slaves`
/// relation down to devices with none (device-mapper and MD stack that
/// way). Partitions fold into their NBD device. Empty when sysfs cannot
/// answer, which the verifier treats as "not proven".
fn sysfs_leaf_devices(major_minor: &str) -> Vec<String> {
    let start = std::fs::read_link(format!("/sys/dev/block/{major_minor}"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
    let Some(start) = start else {
        return Vec::new();
    };
    let mut slaves_of = |name: &str| -> Vec<String> {
        std::fs::read_dir(format!("/sys/class/block/{name}/slaves"))
            .map(|entries| {
                entries
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default()
    };
    resolve_leaf_devices(&start, &mut slaves_of)
        .into_iter()
        .map(|leaf| nbd_device_of(&leaf).unwrap_or_else(|| format!("/dev/{leaf}")))
        .collect()
}

/// Why an observation holds no probe result: [`observe`] writes nothing to a
/// filesystem whose device it has not verified, or when nothing is mounted.
const RW_PROBE_NOT_RUN: &str = "not run (nothing is mounted, or its device is not verified yet)";

/// Gather every fact the verifier needs about a mounted volume. Only the
/// topology facts are collected when `touch` is false: nothing is written
/// to a filesystem whose device has not been verified yet (F02). A mount
/// table that cannot be read is an error, never "nothing is mounted".
fn observe(mountpoint: &str, nbd_device: &str, touch: bool) -> io::Result<MountObservation> {
    let mountpoint_exists = Path::new(mountpoint).is_dir();
    let entry = parse_mountinfo(&read_mountinfo()?, mountpoint);
    let fstype = entry.as_ref().map(|e| e.fstype.clone());
    let fs_uuid = entry.as_ref().and_then(|e| blkid_uuid(&e.source));
    let backing_devices = entry
        .as_ref()
        .map(|e| sysfs_leaf_devices(&e.major_minor))
        .unwrap_or_default();
    Ok(MountObservation {
        mountpoint_exists,
        fstype,
        fs_uuid,
        sentinel_volume_uuid: if touch {
            read_sentinel(mountpoint)
        } else {
            None
        },
        nbd_connected: nbd_connected(nbd_device)?,
        rw_probe: match entry {
            Some(_) if touch => rw_probe(mountpoint).map_err(|error| error.to_string()),
            _ => Err(RW_PROBE_NOT_RUN.into()),
        },
        mount_options: entry.map(|e| e.mount_options).unwrap_or_default(),
        backing_devices,
    })
}

/// Gather every fact the verifier needs about a mounted volume.
pub fn observe_mount(mountpoint: &str, nbd_device: &str) -> io::Result<MountObservation> {
    observe(mountpoint, nbd_device, true)
}

/// The kernel's index of a canonical `/dev/nbdN`: what the `nbd` netlink
/// family addresses a device by.
fn nbd_step_index(device: &str) -> Result<u32, ExecError> {
    nbd_index(device).ok_or_else(|| identity_error("invalid NBD device for a netlink step"))
}

/// A failed NBD step. The kernel refusing it, or a failure before the
/// request, is the step's failure, and a device that stayed busy is told
/// apart, because an attach may then take another; an answer that could not
/// be read is an I/O error of the step, like a command that ran out of
/// time, so that what is connected is decided by the backend identifier the
/// callers observe next, never by an assumption that nothing changed.
fn nbd_step_error(step: &dyn std::fmt::Display, error: NbdError) -> ExecError {
    match error {
        NbdError::Failed(message) => ExecError::Step {
            step: step.to_string(),
            message,
        },
        NbdError::DeviceBusy(message) => ExecError::DeviceBusy {
            step: step.to_string(),
            message,
        },
        NbdError::Unknown(cause) => {
            let kind = cause.kind();
            let unknown = NbdError::Unknown(cause);
            ExecError::Io(io::Error::new(kind, format!("{step}: {unknown}")))
        }
    }
}

fn run_step(step: &PlannedStep, connection_id: Option<&str>) -> Result<(), ExecError> {
    match step {
        PlannedStep::ModprobeNbd => run(step, "modprobe", &["nbd"]),
        PlannedStep::NbdConnect {
            socket,
            device,
            block_size,
        } => {
            let index = nbd_step_index(device)?;
            let identifier =
                connection_id.ok_or_else(|| identity_error("missing connect identifier"))?;
            // The log and the error name the identifier that is sent, which
            // the plan could only show as a placeholder.
            let executed = step.executed_with(identifier);
            tracing::info!("maki-attach: {executed}");
            crate::nbd_kernel::connect(socket, index, *block_size, identifier)
                .map_err(|error| nbd_step_error(&executed, error))
        }
        PlannedStep::SetBlockSize { device, block_size } => run(
            step,
            "blockdev",
            &["--setbsz", &block_size.to_string(), device],
        ),
        PlannedStep::LvmActivate { .. } => Err(identity_error(
            "LVM activation requires a connected record and verified preflight",
        )),
        // By name alone LVM looks for the VG on every device its own scan
        // admits: the recorded attachment's commands are built from its
        // record instead (`run_recorded_lvm`).
        PlannedStep::LvmDeactivate { .. } | PlannedStep::LvExtend { .. } => Err(identity_error(
            "LVM deactivation and growth run only within the recorded attachment's devices",
        )),
        PlannedStep::VerifyFilesystemIdentity { device, fs_uuid } => {
            let output = command::capture(
                command::controlled("blkid").args([
                    "--probe",
                    "--output",
                    "export",
                    "--match-tag",
                    "TYPE",
                    "--match-tag",
                    "UUID",
                    device,
                ]),
                command::Policy::PROBE,
            )?;
            verify_filesystem_probe(fs_uuid.as_deref(), &output)
        }
        PlannedStep::MountXfs { device, mountpoint } => {
            check_mount_target(mountpoint, &[0])?;
            run(
                step,
                "mount",
                &["-t", "xfs", "-o", MOUNT_OPTIONS, device, mountpoint],
            )
        }
        PlannedStep::VerifyMountDevice {
            mountpoint,
            nbd_device,
        } => {
            tracing::info!("maki-attach: {step}");
            let observed = observe(mountpoint, nbd_device, false)?;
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
            tracing::info!("maki-attach: {step}");
            let observed = observe_mount(mountpoint, nbd_device)?;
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
        PlannedStep::Umount { mountpoint } => run(step, "umount", &[mountpoint.as_str()]),
        PlannedStep::NbdDisconnect { device } => {
            let index = nbd_step_index(device)?;
            tracing::info!("maki-attach: {step}");
            crate::nbd_kernel::disconnect(index).map_err(|error| nbd_step_error(step, error))
        }
        PlannedStep::XfsGrowfs { mountpoint } => run(step, "xfs_growfs", &[mountpoint.as_str()]),
    }
}

/// Connect `device` to the export behind `socket` outside any attachment,
/// under the backend identifier `identifier` (`maki-attach nbd-connect`):
/// provisioning a new volume connects its raw export once to create the
/// PV, VG, LV and XFS, and the qualification runner does the same for its
/// fixtures. It uses the attach steps' own connect and waits until the
/// kernel shows the identifier.
///
/// The caller coordinates with maki-attach by holding the attach lock
/// ([`crate::plan::ATTACH_LOCK_FILE`] in the helper's state directory) for
/// its whole procedure, as the provisioning guide does; this takes no lock,
/// so that such a caller does not wait for itself. It refuses an identifier
/// of the attach-record form and a device that shows a connection or that a
/// trusted attach record names.
pub fn connect_raw(
    socket: &str,
    device: &str,
    block_size: u32,
    identifier: &str,
) -> Result<(), ExecError> {
    let reserved = match existing_state()? {
        // No volume has the empty name: every record counts.
        Some(state) => state.devices_of_other_volumes("")?,
        None => BTreeMap::new(),
    };
    connect_raw_with(
        Path::new("/sys/block"),
        &reserved,
        socket,
        device,
        block_size,
        identifier,
        |step, identifier, executed| {
            run_step(step, Some(identifier))?;
            wait_nbd_ready(executed, device)
        },
    )
}

/// [`connect_raw`] on the device tree `sysfs` with the devices trusted
/// records name (`reserved`): everything is checked before `connect`, which
/// runs the connect step and waits for the device, is called. It is given
/// the step, the identifier and the step as executed, which names the
/// identifier, for the wait's error.
fn connect_raw_with(
    sysfs: &Path,
    reserved: &BTreeMap<String, String>,
    socket: &str,
    device: &str,
    block_size: u32,
    identifier: &str,
    connect: impl FnOnce(&PlannedStep, &str, &str) -> Result<(), ExecError>,
) -> Result<(), ExecError> {
    let refused = |error: crate::config::ConfigError| identity_error(error.to_string());
    crate::config::check_raw_identifier(identifier).map_err(refused)?;
    crate::config::check_abs_path("--socket", socket).map_err(refused)?;
    crate::config::check_device_block_size("--block-size", block_size).map_err(refused)?;
    nbd_step_index(device)?;
    raw_device_is_free(sysfs, device, reserved)?;
    let step = PlannedStep::NbdConnect {
        socket: socket.into(),
        device: device.into(),
        block_size,
    };
    connect(&step, identifier, &step.executed_with(identifier))?;
    if !raw_backend_is(sysfs, device, identifier)? {
        return Err(identity_error(format!(
            "{device} shows no connection after the connect was acknowledged"
        )));
    }
    Ok(())
}

/// Disconnect `device` if it is connected under `identifier`, a
/// connection [`connect_raw`] made (`maki-attach nbd-disconnect`), and wait
/// until the device no longer shows it. A device without a connection needs
/// nothing; any other connection is refused.
///
/// The kernel acknowledges a disconnect before the connection is gone from
/// the device: it keeps the `pid` and `backend` attributes, and refuses a
/// new connect, until the last opener of the device has closed it (udev
/// probes a device that was just written to). A caller that goes on to use
/// the device, or to check that it is free, must not see that state as
/// success.
pub fn disconnect_raw(device: &str, identifier: &str) -> Result<(), ExecError> {
    disconnect_raw_with(
        Path::new("/sys/block"),
        device,
        identifier,
        NBD_RELEASE_TIMEOUT,
        &mut RealClock,
        |step| run_step(step, None),
    )
}

/// [`disconnect_raw`] on the device tree `sysfs`, with `patience` on
/// `clock` for the device to stop showing the connection after
/// `disconnect`, which runs the disconnect step.
fn disconnect_raw_with(
    sysfs: &Path,
    device: &str,
    identifier: &str,
    patience: Duration,
    clock: &mut impl Clock,
    disconnect: impl FnOnce(&PlannedStep) -> Result<(), ExecError>,
) -> Result<(), ExecError> {
    crate::config::check_raw_identifier(identifier)
        .map_err(|error| identity_error(error.to_string()))?;
    nbd_step_index(device)?;
    if !raw_backend_is(sysfs, device, identifier)? {
        tracing::info!("maki-attach: {device} shows no connection; nothing to disconnect");
        return Ok(());
    }
    disconnect(&PlannedStep::NbdDisconnect {
        device: device.into(),
    })?;
    let patience = release_patience(patience);
    // The caller holds the attach lock (the provisioning guide's `flock`),
    // which this command never takes or lets go of.
    match await_release(
        clock,
        identifier,
        patience,
        |_| nbd_backend_at(sysfs, device),
        || {},
    ) {
        Ok(Some(backend)) if backend == identifier => Err(identity_error(format!(
            "the kernel acknowledged the disconnect, but {device} still shows the connection \
             after {patience:?}: something still has the device open, and the kernel keeps a \
             connection's attributes, and refuses a new connect, until the last opener has \
             closed. Run the command again once it has let go"
        ))),
        // No connection, or one made since under another backend
        // identifier: this one is gone.
        Ok(_) => Ok(()),
        Err(error) => Err(identity_error(format!(
            "the kernel acknowledged the disconnect, but {device}'s backend identifier is \
             unreadable ({error}): it cannot be shown that the connection is gone"
        ))),
    }
}

/// Wait until the device that `backend` reads no longer shows the
/// connection `identifier`, whose disconnect the kernel acknowledged: look,
/// and while it still shows it, look again every [`NBD_RELEASE_INTERVAL`]
/// on `clock` for up to `patience`, the last time when it is over.
/// `nbd-disconnect`, detach and cleanup all wait so, for
/// [`release_patience`]. `waiting` runs before each sleep: detach and
/// cleanup let go of the attach lock there ([`Turn`]), so that a device
/// that lets go at the first look costs them no second turn on the lock.
/// Returns what the device showed at the last look:
/// no connection or one made since under another backend identifier, when
/// this one is gone, or still this one, when the time ran out. A look that
/// cannot be read ends the wait with its error: a connection made since
/// without an identifier (an ioctl client's: `pid`, no `backend`) reads so,
/// and is never taken for "gone".
///
/// The kernel acknowledges a disconnect before the connection is gone from
/// the device when anything holds the device open at the disconnect (a
/// probe of an earlier event, a monitoring tool, multipathd, an operator's
/// `blkid`): it keeps the `pid` and `backend` attributes, and refuses a new
/// connect, until the last opener has closed it. The disconnect's own change
/// event comes only when they go; the probe it starts opens the device
/// afterwards, and is what makes the next connect busy, not what keeps them.
fn await_release<C: Clock>(
    clock: &mut C,
    identifier: &str,
    patience: Duration,
    backend: impl Fn(&C) -> io::Result<Option<String>>,
    mut waiting: impl FnMut(),
) -> io::Result<Option<String>> {
    let acknowledged = clock.now();
    loop {
        let observation = backend(clock);
        let waited = clock.now().saturating_duration_since(acknowledged);
        match observation {
            Ok(shown) if shown.as_deref() != Some(identifier) || waited >= patience => {
                return Ok(shown);
            }
            Ok(_) => {}
            // During NBD teardown an attribute can disappear while it is read.
            // Confirm absence or a replacement with a fresh observation.
            Err(error) if error.raw_os_error() == Some(libc::ENODEV) && waited < patience => {}
            Err(error) => return Err(error),
        }
        waiting();
        clock.sleep(NBD_RELEASE_INTERVAL.min(patience - waited));
    }
}

/// How long [`await_release`] may wait after a disconnect: `limit`, but not
/// past the deadline that the thread's caller set for all of its commands
/// ([`command::finish_by`], the failed-start hook's), which the disconnect
/// step itself keeps too. Nothing, so one look, once that deadline has
/// passed.
fn release_patience(limit: Duration) -> Duration {
    match command::step_deadline() {
        Ok(deadline) => limit.min(deadline.saturating_duration_since(Instant::now())),
        Err(_) => Duration::ZERO,
    }
}

/// Refuse a device for a connection outside any attachment unless it shows
/// no connection and no trusted record (`reserved`) names it.
fn raw_device_is_free(
    sysfs: &Path,
    device: &str,
    reserved: &BTreeMap<String, String>,
) -> Result<(), ExecError> {
    if let Some(owner) = reserved.get(device) {
        return Err(identity_error(format!(
            "{device} is named by the attach record of volume {owner}; refusing a connection \
             outside that attachment"
        )));
    }
    match nbd_backend_at(sysfs, device) {
        Ok(None) => Ok(()),
        Ok(Some(backend)) => Err(identity_error(format!(
            "{device} is already connected (backend identifier {backend:?})"
        ))),
        Err(error) => Err(identity_error(format!(
            "{device} cannot be shown to be free: its backend identifier is unreadable \
             ({error})"
        ))),
    }
}

/// Whether `device` is connected under `identifier` (`true`) or shows no
/// connection (`false`); any other backend, or none that can be read, is
/// an error.
fn raw_backend_is(sysfs: &Path, device: &str, identifier: &str) -> Result<bool, ExecError> {
    match nbd_backend_at(sysfs, device) {
        Ok(None) => Ok(false),
        Ok(Some(backend)) if backend == identifier => Ok(true),
        Ok(Some(backend)) => Err(identity_error(format!(
            "{device} is connected under another identifier ({backend:?}); refusing to touch it"
        ))),
        Err(error) => Err(identity_error(format!(
            "{device}'s backend identifier is unreadable ({error}); refusing to touch it"
        ))),
    }
}

/// The command ran to its own end and reported failure. A command that a
/// signal terminated has no exit status: it never said whether it could do
/// its work, and may have stopped halfway through it.
fn exited_nonzero(error: &ExecError) -> bool {
    matches!(error, ExecError::StepFailed { status: Some(code), .. } if *code != 0)
}

/// The refusal of `verb` when the attachment it is `configured` for, or its
/// pinned NBD device (`device_differs`), is not the one `record` names; none
/// when both are.
pub(crate) fn configuration_mismatch(
    verb: &'static str,
    configured: Option<&AttachmentIdentity>,
    device_differs: bool,
    record: &BoundDeviceRecord,
) -> Option<ExecError> {
    // The attachment's own equality decides, as before; the names only
    // describe it, so a setting `differences` does not list yet can never
    // let a mismatch through.
    let mut differs = match configured {
        Some(configured) if configured == &record.attachment => Vec::new(),
        Some(configured) => match configured.differences(&record.attachment) {
            differs if differs.is_empty() => vec!["an attachment setting"],
            differs => differs,
        },
        None => vec!["every setting (the plan names no attachment)"],
    };
    if device_differs {
        // In the configuration file's order: after `volume_uuid`.
        let at = usize::from(differs.first() == Some(&"volume_uuid"));
        differs.insert(at, "nbd_device");
    }
    (!differs.is_empty()).then_some(ExecError::ConfigMismatch { verb, differs })
}

fn identity_error(message: impl Into<String>) -> ExecError {
    ExecError::Step {
        step: "nbd-identity".into(),
        message: message.into(),
    }
}

/// Run detach's or recovery's VG deactivation for `record`'s attachment,
/// addressed by the record's VG name within the devices and VG UUID attach
/// activated it with. By name alone, LVM resolves the VG over whatever its
/// own scan admits: another disk's VG of the same name (a second disk, a
/// cloned image) when the host's scan leaves the NBD devices out or the
/// daemon serves no reads, or a refusal for the duplicate name when it sees
/// both. Grow's commands are [`extend_recorded_lv`]'s.
fn run_recorded_lvm(
    system: &mut impl System,
    step: &PlannedStep,
    record: &BoundDeviceRecord,
) -> Result<(), ExecError> {
    let scope = lvm_preflight::recorded_scope(record)?;
    let command = match step {
        PlannedStep::LvmDeactivate { .. } => {
            lvm_preflight::recorded_deactivation_command(&scope, &record.attachment.vg_name)
        }
        _ => return Err(identity_error("not an LVM step of the recorded attachment")),
    };
    system.run_scoped_lvm(step, command)
}

/// Extend `record`'s LV to at least `target_bytes`, within the recorded
/// devices as [`run_recorded_lvm`] addresses the VG, and require its
/// mapping to have that size afterwards.
///
/// The metadata the device serves is the daemon's to choose, and LVM
/// reloads the mapping it finds under the device-mapper uuid that metadata
/// names, which can be a host LV's. For a record that names its VG UUID,
/// the metadata change therefore reaches no mapping, and the reload is
/// selected by the recorded VG UUID
/// ([`lvm_preflight::recorded_growth_commands`]). The reload also runs
/// after a failed `lvextend`: a retry finds the metadata at the target an
/// earlier attempt wrote before it was cut, and LVM refuses to extend an LV
/// to the size it already has. A selection that matches nothing succeeds
/// without effect, so the mapping's size is what proves the reload.
fn extend_recorded_lv(
    system: &mut impl System,
    step: &PlannedStep,
    record: &BoundDeviceRecord,
    target_bytes: u64,
) -> Result<(), ExecError> {
    let scope = lvm_preflight::recorded_scope(record)?;
    let identity = &record.attachment;
    let (extend, refresh) = lvm_preflight::recorded_growth_commands(
        &scope,
        &identity.vg_name,
        &identity.lv_name,
        target_bytes,
    );
    let Some(refresh) = refresh else {
        return system.run_scoped_lvm(step, extend);
    };
    let extended = system.run_scoped_lvm(step, extend);
    verify_live_attachment(record, system)?;
    let refreshed = system.run_scoped_lvm(step, refresh);
    if refreshed.is_ok() && system.lv_size(&identity.vg_name, &identity.lv_name)? >= target_bytes {
        if let Err(error) = extended {
            tracing::warn!(
                "maki-attach: lvextend failed ({error}), but the reloaded mapping has the target \
                 size: the metadata already had it"
            );
        }
        return Ok(());
    }
    extended.and(refreshed)?;
    Err(identity_error(format!(
        "{vg}/{lv} on {device} is still smaller than {target_bytes} bytes after lvextend and \
         lvchange --refresh: the LVM metadata on the device does not carry the recorded VG UUID \
         {uuid} with an LV of that size, so its mapping was not reloaded to it. Refusing to \
         grow the filesystem; the attach record is kept. The volume's LVM metadata is not what \
         attach verified: detach the volume and check it before attaching it again",
        vg = identity.vg_name,
        lv = identity.lv_name,
        device = record.device,
        uuid = scope.vg_uuid().unwrap_or_default(),
    )))
}

/// System interactions are isolated so tests exercise the same ordering,
/// record validation, and rollback decisions without touching devices. The
/// [`Clock`] is that of the executor's own waits.
///
/// The provided methods fail closed, print nothing, or check a rollback's
/// mappings as an activation's. A method whose stand-in would let a test
/// cover a weaker protocol than production (no recovery proof, the plain
/// detach observation for recovery, a chooser blind to reserved devices,
/// the bare step for a scoped LVM command) is required, so every
/// implementation states what it models.
trait System: Clock {
    fn lvm_preflight(
        &mut self,
        _record: &BoundDeviceRecord,
    ) -> Result<lvm_preflight::VerifiedLvm, ExecError> {
        Err(identity_error("LVM metadata preflight is unavailable"))
    }
    fn activate_lvm(
        &mut self,
        _record: &BoundDeviceRecord,
        _verified: &lvm_preflight::VerifiedLvm,
        _attempted: &mut bool,
    ) -> Result<(), ExecError> {
        Err(identity_error("verified LVM activation is unavailable"))
    }
    fn verify_activated_lvm(
        &self,
        _record: &BoundDeviceRecord,
        _verified: &lvm_preflight::VerifiedLvm,
    ) -> io::Result<()> {
        Err(io::Error::other(
            "activated LVM identity cannot be verified",
        ))
    }
    fn verify_rollback_lvm(
        &self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
    ) -> io::Result<()> {
        self.verify_activated_lvm(record, verified)
    }
    fn deactivate_lvm(
        &mut self,
        _record: &BoundDeviceRecord,
        _verified: &lvm_preflight::VerifiedLvm,
    ) -> Result<(), ExecError> {
        Err(identity_error("verified LVM rollback is unavailable"))
    }
    fn recover_deactivate_lvm(
        &mut self,
        _record: &BoundDeviceRecord,
        _verified: &lvm_preflight::VerifiedLvm,
    ) -> Result<(), ExecError> {
        Err(identity_error(
            "verified LVM recovery deactivation is unavailable",
        ))
    }
    fn deactivate_lvm_from_proof(&mut self, _record: &BoundDeviceRecord) -> Result<(), ExecError> {
        Err(identity_error(
            "proof-scoped device-mapper deactivation is unavailable",
        ))
    }
    /// The mapping proof an attach records once its VG is active; `None`
    /// records none, as attachments from before proofs existed.
    fn recovery_proof(
        &self,
        record: &BoundDeviceRecord,
    ) -> io::Result<Option<recover::RecoveryProof>>;
    fn recovery_observation(&self, record: &BoundDeviceRecord) -> io::Result<DetachObservation>;
    fn disconnected_recovery_observation(
        &self,
        record: &BoundDeviceRecord,
    ) -> io::Result<DetachObservation>;
    fn lv_size(&self, _vg: &str, _lv: &str) -> Result<u64, ExecError> {
        Err(identity_error("logical volume size cannot be observed"))
    }
    /// Tell the operator which device the plan's `auto` became. Only the
    /// real system prints.
    fn announce_bound_device(&mut self, _device: &str) {}
    fn run_step(&mut self, step: &PlannedStep, identifier: Option<&str>) -> Result<(), ExecError>;
    /// Wait for `device` after its connect step ran; `step` is that step as
    /// executed ([`PlannedStep::executed_with`]), for the error.
    fn wait_ready(&mut self, step: &str, device: &str) -> Result<(), ExecError>;
    /// A free device that is none of `reserved`, the devices other volumes'
    /// trusted records name. An implementation that knows only the kernel's
    /// view cannot look past a reserved device; the executor refuses that
    /// answer.
    fn allocate_excluding(&mut self, reserved: &BTreeSet<String>) -> Result<String, ExecError>;
    fn backend(&self, device: &str) -> io::Result<Option<String>>;
    fn detach_observation(&self, record: &BoundDeviceRecord) -> io::Result<DetachObservation>;
    /// Run `command`, an LVM command of `step` that [`run_recorded_lvm`] or
    /// [`extend_recorded_lv`] built from the record.
    fn run_scoped_lvm(
        &mut self,
        step: &PlannedStep,
        command: std::process::Command,
    ) -> Result<(), ExecError>;
    /// What the host still shows of `record`'s attachment, whose device
    /// carries another connection: see [`displaced::remains`].
    fn displaced_remains(
        &self,
        _record: &BoundDeviceRecord,
        _vg_uuid: &str,
    ) -> io::Result<Option<String>> {
        Err(io::Error::other(
            "the host's mappings and mounts cannot be observed",
        ))
    }
}

struct LinuxSystem;

impl Clock for LinuxSystem {}

impl System for LinuxSystem {
    fn announce_bound_device(&mut self, device: &str) {
        // Not `println!`, which panics when the write fails: this comes
        // after the NBD module is loaded and before the device is
        // connected, and a stdout nobody reads must not end the attach here.
        let _ = writeln!(io::stdout().lock(), "# bound NBD device: {device}");
    }

    fn lvm_preflight(
        &mut self,
        record: &BoundDeviceRecord,
    ) -> Result<lvm_preflight::VerifiedLvm, ExecError> {
        lvm_preflight::prepare(record)
    }
    fn activate_lvm(
        &mut self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
        attempted: &mut bool,
    ) -> Result<(), ExecError> {
        lvm_preflight::activate(record, verified, attempted)
    }
    fn verify_activated_lvm(
        &self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
    ) -> io::Result<()> {
        lvm_preflight::verify_mapping(record, verified, Path::new("/sys/class/block"))
    }
    fn verify_rollback_lvm(
        &self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
    ) -> io::Result<()> {
        lvm_preflight::verify_rollback_mapping(record, verified, Path::new("/sys/class/block"))
    }
    fn deactivate_lvm(
        &mut self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
    ) -> Result<(), ExecError> {
        lvm_preflight::deactivate(record, verified)
    }
    fn recover_deactivate_lvm(
        &mut self,
        record: &BoundDeviceRecord,
        verified: &lvm_preflight::VerifiedLvm,
    ) -> Result<(), ExecError> {
        lvm_preflight::deactivate_recovery(record, verified)
    }
    fn deactivate_lvm_from_proof(&mut self, record: &BoundDeviceRecord) -> Result<(), ExecError> {
        recover::deactivate_connected_from_proof(record)
    }
    fn recovery_proof(
        &self,
        record: &BoundDeviceRecord,
    ) -> io::Result<Option<recover::RecoveryProof>> {
        recover::capture(record, &read_mountinfo()?, Path::new("/sys/class/block")).map(Some)
    }
    fn recovery_observation(&self, record: &BoundDeviceRecord) -> io::Result<DetachObservation> {
        recover::observe(record, &read_mountinfo()?, Path::new("/sys/class/block"))
    }
    fn disconnected_recovery_observation(
        &self,
        record: &BoundDeviceRecord,
    ) -> io::Result<DetachObservation> {
        recover::observe_disconnected(record, &read_mountinfo()?, Path::new("/sys/class/block"))
    }
    fn lv_size(&self, vg: &str, lv: &str) -> Result<u64, ExecError> {
        let out = command::capture(
            command::controlled("blockdev").args(["--getsize64", &format!("/dev/{vg}/{lv}")]),
            command::Policy::PROBE,
        )?;
        lv_size_of(&out)
    }
    fn run_step(&mut self, step: &PlannedStep, identifier: Option<&str>) -> Result<(), ExecError> {
        run_step(step, identifier)
    }

    fn wait_ready(&mut self, step: &str, device: &str) -> Result<(), ExecError> {
        wait_nbd_ready(step, device)
    }

    fn allocate_excluding(&mut self, reserved: &BTreeSet<String>) -> Result<String, ExecError> {
        allocation::allocate_excluding(
            Path::new("/sys/class/block"),
            Path::new(MOUNTINFO),
            reserved,
        )
    }

    fn backend(&self, device: &str) -> io::Result<Option<String>> {
        nbd_backend_at(Path::new("/sys/block"), device)
    }

    fn run_scoped_lvm(
        &mut self,
        step: &PlannedStep,
        command: std::process::Command,
    ) -> Result<(), ExecError> {
        run_command(step, command)
    }

    fn detach_observation(&self, record: &BoundDeviceRecord) -> io::Result<DetachObservation> {
        crate::detach::observe_kernel(record, &read_mountinfo()?, Path::new("/sys/class/block"))
    }

    fn displaced_remains(
        &self,
        record: &BoundDeviceRecord,
        vg_uuid: &str,
    ) -> io::Result<Option<String>> {
        displaced::remains(
            record,
            vg_uuid,
            &read_mountinfo()?,
            Path::new("/sys/class/block"),
        )
    }
}

/// The size `blockdev --getsize64` printed.
fn lv_size_of(out: &std::process::Output) -> Result<u64, ExecError> {
    if !out.status.success() {
        return Err(identity_error("logical volume size probe failed"));
    }
    std::str::from_utf8(&out.stdout)
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
        .filter(|size| *size > 0)
        .ok_or_else(|| identity_error("logical volume size probe returned invalid bytes"))
}

/// The refusal of a verb that finds the recorded device connected under an
/// identity other than the recorded one. Nothing is changed and the record
/// is kept.
fn other_identity_message(record: &BoundDeviceRecord, refused: &str) -> String {
    format!(
        "{device} is recorded for volume {volume} but is connected under another identity; \
         refusing {refused} and keeping the attach record. Detach the volume or disconnect the \
         NBD client that uses {device} now, then run `maki-attach cleanup --volume {volume}`",
        device = record.device,
        volume = record.volume,
    )
}

fn other_identity(record: &BoundDeviceRecord, refused: &str) -> ExecError {
    identity_error(other_identity_message(record, refused))
}

/// Retire `record`, whose device was seen carrying the connection
/// `displaced_by`, when the host shows that nothing of the recorded
/// attachment remains; otherwise refuse `refused` and keep the record.
///
/// Nothing is run, and nothing of the device or of its present connection
/// is touched. The caller holds the attach lock, under which every record is
/// written, and has read `record` under it. The record is retired only when
/// it names its VG UUID, no other record names the device with the same or
/// no VG UUID, and two observations of the host, each followed by the same
/// backend, show nothing of the attachment (see [`displaced::remains`]).
fn retire_displaced(
    record: &BoundDeviceRecord,
    displaced_by: &str,
    refused: &str,
    state: &TrustedState,
    system: &impl System,
) -> Result<(), ExecError> {
    let kept = |reason: &dyn std::fmt::Display| {
        identity_error(format!(
            "{}. The record is not retired automatically: {reason}",
            other_identity_message(record, refused)
        ))
    };
    let vg_uuid = displaced::recorded_vg_uuid(record).map_err(|reason| kept(&reason))?;
    // With two records on one device, a mapping can be told to be the other
    // volume's only by its VG UUID.
    for other in state
        .records_of_other_volumes(&record.volume)
        .map_err(|error| kept(&error))?
        .into_iter()
        .filter(|other| other.device == record.device)
    {
        match displaced::recorded_vg_uuid(&other) {
            Ok(theirs) if theirs != vg_uuid => {}
            Ok(_) => {
                return Err(kept(&format!(
                    "the attach record of volume {} names {} with the same VG UUID, so their \
                     mappings cannot be told apart",
                    other.volume, other.device
                )))
            }
            Err(_) => {
                return Err(kept(&format!(
                    "the attach record of volume {} names {} and carries no VG UUID to tell \
                     their mappings apart",
                    other.volume, other.device
                )))
            }
        }
    }
    // A mapping or a mount can appear while the host is walked: look twice,
    // and hold the device to the same connection after each look.
    for _ in 0..2 {
        match system.displaced_remains(record, &vg_uuid) {
            Ok(None) => {}
            Ok(Some(remaining)) => return Err(kept(&remaining)),
            Err(error) => {
                return Err(kept(&format!(
                    "the host's mappings, holders and mounts cannot be read ({error})"
                )))
            }
        }
        if system.backend(&record.device)?.as_deref() != Some(displaced_by) {
            return Err(kept(&format!(
                "the connection on {} changed while the host was observed",
                record.device
            )));
        }
    }
    state.remove(&record.volume)?;
    tracing::warn!(
        "maki-attach: retired the attach record of volume {}: {} is connected under another \
         identity and nothing of the recorded attachment remains; nothing was run against the \
         device",
        record.volume,
        record.device
    );
    Ok(())
}

fn verify_connection(record: &BoundDeviceRecord, system: &impl System) -> Result<(), ExecError> {
    if system.backend(&record.device)?.as_deref() != Some(&record.connection_id) {
        return Err(identity_error(format!(
            "{} no longer has the recorded attachment identity; refusing to disconnect",
            record.device,
        )));
    }
    Ok(())
}

/// The connected, recorded mapping must still be unmounted before a block
/// probe or mount uses it. Repeat after probing, since probing can block.
fn verify_mount_target(record: &BoundDeviceRecord, system: &impl System) -> Result<(), ExecError> {
    verify_connection(record, system)?;
    if record.recovery.is_some() {
        let observed = system.recovery_observation(record)?;
        if observed.mounted || !observed.vg_active {
            return Err(identity_error(
                "mount target or mapping changed after recording recovery identity",
            ));
        }
        verify_connection(record, system)?;
    }
    Ok(())
}

fn verify_detach_state(
    record: &BoundDeviceRecord,
    system: &impl System,
) -> Result<(bool, DetachObservation), ExecError> {
    let connected = match system.backend(&record.device)? {
        Some(identifier) if identifier == record.connection_id => true,
        Some(_) => return Err(other_identity(record, "to act on the attachment")),
        None => false,
    };
    observe_detach_state(record, system, connected)
}

/// The detach observation of `record`, whose device is `connected` under
/// the recorded identity or carries no backend.
fn observe_detach_state(
    record: &BoundDeviceRecord,
    system: &impl System,
    connected: bool,
) -> Result<(bool, DetachObservation), ExecError> {
    let observed = if record.recovery.is_some() || record.recovery_intent.is_some() {
        system.recovery_observation(record)?
    } else {
        system.detach_observation(record)?
    };
    if !connected && observed.any_live() {
        return Err(identity_error(format!(
            "NBD connection is absent but the attachment is still live: {}",
            observed.live_resources(record)
        )));
    }
    Ok((connected, observed))
}

/// Re-observe the live attachment a grow is about to mutate: the recorded
/// backend must still be connected under its identity, and the observed mount
/// and VG must belong to this attachment (not foreign) and be readable. A
/// grow that verified only the NBD identity could `lvextend`/`xfs_growfs` a
/// replaced mountpoint or a foreign VG mapping even though the stored config
/// and the live NBD identity still matched (review R03). Shares
/// `verify_detach_state`'s observation so grow and detach agree on what "the
/// live attachment" is; unlike detach it requires the connection present.
fn verify_live_attachment(
    record: &BoundDeviceRecord,
    system: &impl System,
) -> Result<(), ExecError> {
    let (connected, observed) = match system.backend(&record.device)? {
        Some(identifier) if identifier != record.connection_id => {
            return Err(identity_error(format!(
                "{}. A grow needs the recorded attachment connected; cleanup retires the record \
                 without touching the device once it can show that nothing of the attachment \
                 remains",
                other_identity_message(record, "to grow")
            )))
        }
        backend => observe_detach_state(record, system, backend.is_some())?,
    };
    if !connected {
        return Err(identity_error(
            "recorded NBD device is no longer connected; refusing to grow",
        ));
    }
    // A grow operates in place on a mounted, active filesystem. A missing
    // mount or an inactive VG means the target is not the live attachment the
    // record names — extending it would lvextend an unmounted or foreign LV
    // (and xfs_growfs would then fail) — so require both before any mutation
    // (FUP-003).
    if !observed.mounted || !observed.vg_active {
        return Err(identity_error(
            "attachment is not fully live (mount or VG mapping missing); refusing to grow",
        ));
    }
    if !observed.writable {
        return Err(identity_error("grow requires a writable XFS mount"));
    }
    if let Some(proof) = &record.recovery {
        proof.verify_growth_topology(record)?;
    }
    Ok(())
}

/// Roll back a failed attach by re-observing live state and tearing down what
/// is actually present — mount, then VG, then our own NBD backend — top layer
/// first. Returns `true` only if it fully cleaned up. It never removes a lower
/// layer while an upper one remains, verifies backend ownership before every
/// teardown, and *fails closed* (stops and keeps the trusted record) on any
/// command failure, remaining holder, or unreadable observation — so a lower
/// layer is never torn out from under an unknown or still-live upper one
/// (R01 / FUP-001 / R3-002).
fn attach_rollback(
    plan: &Plan,
    record: &BoundDeviceRecord,
    system: &mut impl System,
    rolled_back: &mut usize,
    activation: Option<&lvm_preflight::VerifiedLvm>,
) -> bool {
    // Each successful step removes one of at most three layers; the bound just
    // guards against an observation that never converges.
    for _ in 0..16 {
        let observed = match system.detach_observation(record) {
            Ok(o) => o,
            Err(e) => {
                tracing::error!("maki-attach: rollback halted, live state unreadable: {e}");
                return false;
            }
        };
        if (observed.mounted || observed.vg_active)
            && activation
                .is_none_or(|identity| system.verify_rollback_lvm(record, identity).is_err())
        {
            tracing::error!(
                "maki-attach: rollback halted; upper mapping has no verified activation identity"
            );
            return false;
        }
        // Topology alone cannot prove ownership of a reused NBD device. Check
        // its recorded nonce after each observation, before any upper-layer
        // teardown as well as disconnect. Missing identity permits cleanup
        // only when observation proves that every live resource is gone.
        match system.backend(&record.device) {
            Ok(Some(id)) if id == record.connection_id => {}
            Ok(None) if !observed.any_live() => {
                return true;
            }
            Ok(None) => {
                tracing::error!(
                    "maki-attach: rollback halted, backend absent with live resources; \
                     keeping the attach record"
                );
                return false;
            }
            Ok(Some(_)) => {
                tracing::warn!(
                    "maki-attach: rollback left a replaced/foreign backend in place; \
                     keeping the attach record"
                );
                return false;
            }
            Err(e) => {
                tracing::error!("maki-attach: rollback halted, backend unreadable: {e}");
                return false;
            }
        }
        let step = if observed.mounted {
            plan.steps.iter().find_map(|s| match s {
                PlannedStep::MountXfs { mountpoint, .. } => Some(PlannedStep::Umount {
                    mountpoint: mountpoint.clone(),
                }),
                _ => None,
            })
        } else if observed.vg_active {
            plan.steps.iter().find_map(|s| match s {
                PlannedStep::LvmActivate { vg_name } => Some(PlannedStep::LvmDeactivate {
                    vg_name: vg_name.clone(),
                }),
                _ => None,
            })
        } else if observed.nbd_in_use {
            tracing::error!("maki-attach: rollback halted, device still has holders");
            return false;
        } else {
            Some(PlannedStep::NbdDisconnect {
                device: record.device.clone(),
            })
        };
        let Some(step) = step else {
            tracing::error!(
                "maki-attach: rollback halted, the plan has no step that undoes what is left"
            );
            return false;
        };
        let done = matches!(step, PlannedStep::NbdDisconnect { .. });
        let result = if matches!(step, PlannedStep::LvmDeactivate { .. }) {
            system.deactivate_lvm(record, activation.expect("active VG identity was checked"))
        } else {
            system.run_step(&step, None)
        };
        if let Err(e) = result {
            tracing::error!("maki-attach: rollback step {step} failed: {e}; stopping");
            return false;
        }
        *rolled_back += 1;
        if done {
            return true;
        }
    }
    tracing::error!("maki-attach: rollback halted, the attachment did not go away");
    false
}

fn detach_step_needed(
    step: &PlannedStep,
    record: &BoundDeviceRecord,
    system: &impl System,
) -> Result<bool, ExecError> {
    let (connected, observed) = verify_detach_state(record, system)?;
    match step {
        PlannedStep::Umount { .. } => Ok(observed.mounted),
        PlannedStep::LvmDeactivate { .. } if !observed.mounted => Ok(observed.vg_active),
        PlannedStep::NbdDisconnect { .. } if !observed.any_live() => Ok(connected),
        _ => Err(identity_error(format!(
            "earlier detach steps have not completed ({}); refusing to deactivate or disconnect",
            observed.live_resources(record)
        ))),
    }
}

/// The record of a new attachment of `plan` on `device`, once nothing
/// speaks against publishing it: no other volume's record names the device,
/// it shows no connection, and nothing the attachment would create is there
/// already.
fn prepare_attachment(
    plan: &Plan,
    device: String,
    reserved: &BTreeMap<String, String>,
    system: &impl System,
) -> Result<BoundDeviceRecord, ExecError> {
    let attachment = plan
        .attachment
        .as_ref()
        .ok_or_else(|| identity_error("missing attachment configuration identity"))?;
    // An automatic device becomes concrete only after loading the module.
    crate::config::check_vg_device(&attachment.vg_name, &device)
        .map_err(|error| identity_error(error.to_string()))?;
    // A pinned device never went through allocation, and an allocated
    // one is checked again: another volume's record keeps its device.
    if let Some(owner) = reserved.get(&device) {
        return Err(identity_error(format!(
            "{device} is named by the attach record of volume {owner}; refusing to attach \
             volume {volume} on it. If that attachment is gone, run `maki-attach cleanup \
             --volume {owner}` first; otherwise use another nbd_device",
            volume = plan.volume,
        )));
    }
    if system.backend(&device)?.is_some() {
        return Err(identity_error("requested NBD device is already connected"));
    }
    let nonce = std::fs::read_to_string("/proc/sys/kernel/random/uuid")?;
    let prepared = BoundDeviceRecord {
        version: 1,
        volume: plan.volume.clone(),
        attachment: attachment.clone(),
        device,
        connection_id: format!("maki-{}", nonce.trim()),
        recovery: None,
        recovery_intent: None,
    };
    // A new operation owns only resources it creates. Refuse an already
    // mounted target, active VG, or holder before connecting or publishing
    // a record that could later authorize their rollback.
    let before = system.detach_observation(&prepared)?;
    if before.any_live() {
        return Err(identity_error(format!(
            "new attachment would adopt what is already there ({}); refusing to adopt it",
            before.live_resources(&prepared)
        )));
    }
    // Mounting over a filesystem already mounted below the mountpoint
    // hides it, and its owner's detach would then resolve the same path
    // inside this volume (BUG-118). The verify gate refuses the same.
    if before.nested {
        return Err(identity_error(
            "a filesystem is already mounted below the mountpoint; refusing to mount over it",
        ));
    }
    Ok(prepared)
}

/// Run the connect step `plan.steps[at]` for `record`, wait for the device
/// and check its identity.
///
/// A device this attach allocated itself (`allocated`) and that the kernel
/// refused as busy to the end is given up for the next free one. Something
/// has such a device open, which shows nowhere in sysfs, so allocation would
/// hand it out again, to this volume and to every other. The record moves
/// first: under the attach lock the caller holds, this volume's record is
/// replaced by one that names the next device, with an identifier of its
/// own, before that device is connected, and a device another volume's
/// record names (`reserved`) is never taken. A pinned device is never given
/// up. All attempts together have the time of one step.
fn connect_recorded(
    plan: &mut Plan,
    at: usize,
    record: &mut BoundDeviceRecord,
    state: &TrustedState,
    system: &mut impl System,
    reserved: &BTreeMap<String, String>,
    allocated: bool,
) -> Result<(), ExecError> {
    let deadline = allocated.then(|| command::step_deadline().ok()).flatten();
    let _bounded = deadline.map(command::finish_by);
    let mut left_out: BTreeSet<String> = reserved.keys().cloned().collect();
    loop {
        let step = plan.steps[at].clone();
        let PlannedStep::NbdConnect { device, .. } = &step else {
            return Err(identity_error("the plan has no connect step here"));
        };
        let busy = match system.run_step(&step, Some(&record.connection_id)) {
            Ok(()) => {
                return system
                    .wait_ready(&step.executed_with(&record.connection_id), device)
                    .and_then(|()| verify_connection(record, system))
            }
            Err(busy @ ExecError::DeviceBusy { .. }) => busy,
            Err(error) => return Err(error),
        };
        // The kernel refused: nothing of this attach is on the device,
        // unless it shows a backend after all, which rollback then judges.
        if deadline.is_none_or(|deadline| Instant::now() >= deadline)
            || !matches!(system.backend(device), Ok(None))
        {
            return Err(busy);
        }
        left_out.insert(device.clone());
        let moved = match system.allocate_excluding(&left_out) {
            // A chooser that cannot look past a device gives it again.
            Ok(next) if left_out.contains(&next) => return Err(busy),
            Ok(next) => prepare_attachment(plan, next, reserved, system),
            Err(ExecError::NoFreeDevice) => return Err(busy),
            Err(error) => Err(error),
        };
        let moved = match moved {
            Ok(moved) => moved,
            Err(reason) => {
                tracing::warn!(
                    "maki-attach: {device} stayed busy, and no other device was taken: {reason}"
                );
                return Err(busy);
            }
        };
        tracing::warn!(
            "maki-attach: {device} stayed busy (something has it open); moving the attach to {}",
            moved.device
        );
        // Replacing this volume's record releases the device given up and
        // reserves the next one before it is connected.
        state.write(&moved)?;
        plan.rebind_device(device, &moved.device);
        system.announce_bound_device(&moved.device);
        *record = moved;
    }
}

/// How one run of a verb holds the attach lock, which it takes before it
/// reads any record.
///
/// A detach or cleanup whose device still shows the connection at the first
/// look after its disconnect lets go of the lock for the wait
/// ([`await_release`]): while something holds the device open the wait can
/// last 15 s, and every other helper on the host (the cleanups of the other
/// volumes stopping at the same time above all) would wait that long too. A
/// first look that shows no connection, or another backend identifier, needs
/// no wait: the lock is never let go of, and the run goes on, or fails, under
/// it without reading the record again. A wait without the lock that ends
/// with this connection still shown, or an unreadable one, fails the run
/// without the lock, changing nothing. One that ends with no connection, or
/// another backend identifier, takes the lock again, in turn, before the run
/// acts, and reads the volume's record again under it. Meanwhile only
/// another helper of the same volume can replace or retire the record;
/// until then it still names the device, so no other volume's attach and
/// no provisioning connect takes the device (SPEC §8), and such a helper
/// finds what it would find had this run been killed during the wait.
enum Turn {
    /// Held by the caller for the whole run, wait included: the failed-start
    /// hook's rollback, whose commands have a budget counted from the moment
    /// it got the lock and no room for a second turn on it, and the tests
    /// that hold the lock themselves.
    Kept,
    /// Held by the run itself (`None` while it is let go of).
    Held(Option<StateLock>),
}

impl Turn {
    /// Let go of the lock, if the run holds it itself and still does.
    /// Dropping the lock unlocks it before its descriptor is closed.
    fn release(&mut self) {
        if let Self::Held(lock) = self {
            *lock = None;
        }
    }

    /// Take `state`'s lock again, in turn behind the helpers that queued
    /// meanwhile, if the run let go of it: whether it did, and so whether
    /// another helper may have acted since.
    fn retake(&mut self, state: &TrustedState) -> io::Result<bool> {
        match self {
            Self::Held(lock @ None) => {
                *lock = Some(state.lock()?);
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

/// Execute under one root-controlled lock, resolving runtime records only
/// after taking it. A pinned device never bypasses identity verification.
pub fn execute(plan: &Plan) -> Result<(), ExecError> {
    let needs_lock = plan.steps.iter().any(|s| {
        matches!(
            s,
            PlannedStep::NbdConnect { .. }
                | PlannedStep::NbdDisconnect { .. }
                | PlannedStep::LvExtend { .. }
                | PlannedStep::XfsGrowfs { .. }
        )
    });
    let state = if needs_lock {
        Some(TrustedState::open()?)
    } else {
        None
    };
    execute_on(plan, state.as_ref(), &mut LinuxSystem)
}

/// [`execute`] on the attach state `state`, given when the plan needs it:
/// the run takes its attach lock, so that two helpers cannot pick the same
/// device or act on one record at once, before it reads any record. A
/// detach lets go of it only for its wait after the disconnect ([`Turn`]).
fn execute_on(
    plan: &Plan,
    state: Option<&TrustedState>,
    system: &mut impl System,
) -> Result<(), ExecError> {
    let Some(state) = state else {
        return execute_with(plan, None, system);
    };
    let mut turn = Turn::Held(Some(state.lock()?));
    execute_with_options(plan, Some(state), &mut turn, system, false)
}

/// Run `plan` with the attach lock of `state`, if any, held by the caller
/// throughout ([`Turn::Kept`]).
fn execute_with(
    plan: &Plan,
    state: Option<&TrustedState>,
    system: &mut impl System,
) -> Result<(), ExecError> {
    execute_with_options(plan, state, &mut Turn::Kept, system, false)
}

/// What a plan does, read from its steps once: each verb has a run of its
/// own, and a plan is run as one verb only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verb {
    /// Connects a device (`nbd-connect`): a new attachment, under a record
    /// it publishes before connecting.
    Attach,
    /// Disconnects the recorded device (`nbd-disconnect`).
    Detach,
    /// Extends the recorded attachment's LV or filesystem (`lvextend`,
    /// `xfs_growfs`).
    Grow,
    /// None of these: steps that need no record and no attach lock.
    Steps,
}

impl Verb {
    /// The verb of `plan`. A plan with the steps of two verbs is none of
    /// them: no plan builder makes one, and nothing of it runs.
    fn of(plan: &Plan) -> Result<Self, ExecError> {
        let has = |kind: fn(&PlannedStep) -> bool| plan.steps.iter().any(kind);
        let connects = has(|s| matches!(s, PlannedStep::NbdConnect { .. }));
        let disconnects = has(|s| matches!(s, PlannedStep::NbdDisconnect { .. }));
        // A grow changes an existing attachment's LVM/XFS in place. It must
        // be held against the same trusted record and serialized under the
        // attach lock as attach/detach, or it could extend an unrelated
        // volume group, or run while a detach is in flight (BUG-018).
        let grows = has(|s| {
            matches!(
                s,
                PlannedStep::LvExtend { .. } | PlannedStep::XfsGrowfs { .. }
            )
        });
        match (connects, disconnects, grows) {
            (true, false, false) => Ok(Self::Attach),
            (false, true, false) => Ok(Self::Detach),
            (false, false, true) => Ok(Self::Grow),
            (false, false, false) => Ok(Self::Steps),
            _ => Err(identity_error(
                "the plan mixes the steps of attach, detach and grow; it runs none of them",
            )),
        }
    }
}

/// Run `plan` as its verb ([`Verb`]). Every verb but [`Verb::Steps`] needs
/// the attach state `state`, whose lock the caller holds as `turn` says;
/// `allow_proof_deactivation` is cleanup's fallback in a detach
/// ([`deactivate_recorded`]).
fn execute_with_options(
    plan: &Plan,
    state: Option<&TrustedState>,
    turn: &mut Turn,
    system: &mut impl System,
    allow_proof_deactivation: bool,
) -> Result<(), ExecError> {
    let verb = Verb::of(plan)?;
    if plan.steps.iter().any(|step| matches!(step, PlannedStep::LvmActivate { vg_name }
        if verb != Verb::Attach || plan.attachment.as_ref().is_none_or(|identity| &identity.vg_name != vg_name))) {
        return Err(identity_error("LVM activation plan is not bound to the attachment identity"));
    }
    match (verb, state) {
        (Verb::Steps, _) => run_steps(plan, system),
        (_, None) => Err(identity_error("attach state lock is required")),
        (Verb::Attach, Some(state)) => attach(plan, state, system),
        (Verb::Detach, Some(state)) => detach(plan, state, turn, system, allow_proof_deactivation),
        (Verb::Grow, Some(state)) => grow(plan, state, system),
    }
}

/// Refuse a plan that is not an attach and still names the automatic
/// device: only an attach takes a device, under the lock under which the
/// records were read, and publishes its own record before connecting.
fn refuse_allocation(plan: &Plan) -> Result<(), ExecError> {
    if plan.needs_device_allocation() {
        return Err(identity_error(
            "only an attach allocates an NBD device; this plan connects none",
        ));
    }
    Ok(())
}

/// Run a plan that neither connects, disconnects nor grows, step by step;
/// a failed step ends it.
fn run_steps(plan: &Plan, system: &mut impl System) -> Result<(), ExecError> {
    refuse_allocation(plan)?;
    for step in &plan.steps {
        system.run_step(step, None)?;
    }
    Ok(())
}

/// Attach `plan`'s volume under the attach lock of `state`: judge the
/// volume's earlier record, take a device, publish the new record, and run
/// the steps, rolling back what is there when one fails.
fn attach(plan: &Plan, state: &TrustedState, system: &mut impl System) -> Result<(), ExecError> {
    let mut plan = plan.clone();
    if let Some(prior) = &state.read(&plan.volume)? {
        match system.backend(&prior.device)? {
            None => {
                // A missing NBD backend is not proof the volume is
                // fully detached: a crashed daemon can leave a live
                // mount, an active VG, or other holders behind.
                // Replacing the trusted record then would discard the
                // recovery identity of a volume that is still partly
                // attached, so re-observe and refuse unless every
                // upper-layer resource is also gone (FUP-002). An
                // unreadable observation fails closed via `?`.
                let observed = system.detach_observation(prior)?;
                if observed.any_live() {
                    return Err(identity_error(format!(
                        "recorded device is disconnected but the attachment is still \
                                 live ({}); complete detach before re-attaching",
                        observed.live_resources(prior)
                    )));
                }
            }
            Some(identifier) if identifier == prior.connection_id => {
                return Err(identity_error(format!(
                    "recorded device is still connected: volume {volume} is attached \
                             on {device}. Run `maki-attach detach --volume {volume}` before \
                             attaching it again, or `maki-attach cleanup --volume {volume}` for \
                             an attachment whose daemon is gone",
                    device = prior.device,
                    volume = prior.volume,
                )))
            }
            // The device is another connection's now. Its holders are
            // that connection's, so the check above cannot apply;
            // the record goes only if nothing of it remains, and
            // allocation below leaves the device out.
            Some(identifier) => retire_displaced(prior, &identifier, "to attach", state, system)?,
        }
    }
    // The devices other volumes' trusted records name, by device. A record
    // can outlive its connection, and its device then shows no backend,
    // holder or mount: only the records, read under the attach lock every
    // writer holds, show that it is still that volume's. This volume's own
    // record is judged above and replaced below.
    let reserved = state.devices_of_other_volumes(&plan.volume)?;
    // Whether this attach chose its device itself. Only such a device may
    // be given up for another when the kernel keeps refusing it as busy.
    let allocated = plan.needs_device_allocation();
    if allocated {
        system.run_step(&PlannedStep::ModprobeNbd, None)?;
        let device = system.allocate_excluding(&reserved.keys().cloned().collect())?;
        tracing::info!("maki-attach: allocated {device}");
        plan.bind_device(&device);
        system.announce_bound_device(&device);
    }
    let device = plan
        .steps
        .iter()
        .find_map(|s| match s {
            PlannedStep::NbdConnect { device, .. } => Some(device.clone()),
            _ => None,
        })
        .ok_or_else(|| identity_error("an attach plan connects a device"))?;
    let mut record = prepare_attachment(&plan, device, &reserved, system)?;
    // Persist the unique identity before connecting: process death
    // cannot leave an unrecorded connection or authorize a later reuse
    // of the same /dev/nbdN by a different attachment.
    state.write(&record)?;

    let mut activation_identity = None;
    let mut activation_attempted = false;
    // Allocation already loaded the module before looking for a free device.
    let mut next =
        usize::from(allocated && matches!(plan.steps.first(), Some(PlannedStep::ModprobeNbd)));
    while next < plan.steps.len() {
        // A copy: the connect step can move the plan to another device.
        let step = &plan.steps[next].clone();
        next += 1;
        // The connect request and the device becoming ready are two
        // outcomes: once the request is sent, a partially-connected device
        // is cleaned up by the observation-based rollback below, which
        // disconnects any backend that carries our identity — so a readiness
        // timeout, an unreadable kernel answer or a failure after the kernel
        // was configured never leaks a connected device (O-07), without a
        // separately tracked prefix.
        let result = match step {
            PlannedStep::NbdConnect { .. } => {
                match connect_recorded(
                    &mut plan,
                    next - 1,
                    &mut record,
                    state,
                    system,
                    &reserved,
                    allocated,
                ) {
                    Ok(()) => continue,
                    Err(e) => Err(e),
                }
            }
            PlannedStep::LvmActivate { .. } => {
                let current = &mut record;
                verify_connection(current, system).and_then(|()| {
                    let verified = system.lvm_preflight(current)?;
                    verify_connection(current, system)?;
                    activation_identity = Some(verified.clone());
                    current.recovery_intent = Some(recover::RecoveryIntent::new(&verified));
                    state.write(current)?;
                    verify_connection(current, system)?;
                    system.activate_lvm(current, &verified, &mut activation_attempted)?;
                    verify_connection(current, system)?;
                    system.verify_activated_lvm(current, &verified)?;
                    current.recovery = system.recovery_proof(current)?;
                    current.recovery_intent = None;
                    verify_connection(current, system)?;
                    state.write(current)?;
                    Ok(())
                })
            }
            PlannedStep::VerifyFilesystemIdentity { .. } => verify_mount_target(&record, system)
                .and_then(|()| {
                    system.run_step(step, None)?;
                    verify_mount_target(&record, system)
                }),
            PlannedStep::MountXfs { .. } => {
                verify_mount_target(&record, system).and_then(|()| system.run_step(step, None))
            }
            other => system.run_step(other, None),
        };
        if let Err(error) = result {
            // Roll back by re-observing live state and tearing down what is
            // actually present, top layer first, halting on any unknown or
            // still-live upper layer (R01 / FUP-001). Attach only: a failed
            // detach or grow is resumed on the next attempt, never rolled
            // back, so its error is the step's own and never claims a
            // rollback ("rolled back 0 step(s)").
            let mut rolled_back = 0usize;
            let clean = attach_rollback(
                &plan,
                &record,
                system,
                &mut rolled_back,
                activation_identity
                    .as_ref()
                    .filter(|_| activation_attempted),
            );
            if clean && matches!(system.backend(&record.device), Ok(None)) {
                if let Err(error) = state.remove(&plan.volume) {
                    // Preserve the original failure and rollback outcome.
                    // The record cannot authorize a different backend even
                    // if its cleanup failed.
                    tracing::warn!(
                        "maki-attach: rolled back but could not retire attach record: {error}"
                    );
                }
            }
            return Err(ExecError::RolledBack {
                error: Box::new(error),
                rolled_back,
                rollback_failed: !clean,
                volume: plan.volume.clone(),
            });
        }
    }
    Ok(())
}

/// The trusted record of `plan`'s volume, which a detach or a grow (`verb`)
/// acts on, once `plan` is found to name the attachment the record names
/// and no other device.
fn recorded_attachment(
    plan: &Plan,
    state: &TrustedState,
    verb: &'static str,
) -> Result<BoundDeviceRecord, ExecError> {
    let prior = state.read(&plan.volume)?.ok_or_else(|| identity_error(format!(
        "no trusted attach record at {}; legacy device-only records are not imported, and a pinned device cannot bypass verification",
        crate::plan::bound_device_record_path(&plan.volume).display(),
    )))?;
    let device_differs = plan.steps.iter().any(|step| {
        matches!(step, PlannedStep::NbdDisconnect { device } | PlannedStep::LvExtend { nbd_device: device, .. }
            if device != crate::plan::AUTO_NBD_DEVICE && device != &prior.device)
    });
    if let Some(refusal) =
        configuration_mismatch(verb, plan.attachment.as_ref(), device_differs, &prior)
    {
        return Err(refusal);
    }
    Ok(prior)
}

/// Detach `plan`'s volume from the device its trusted record names, under
/// the attach lock of `state`, which `turn` lets go of only for the wait
/// after the disconnect. Each step runs only while it is still needed, and
/// a failed one ends the run; the next attempt resumes. The record is
/// retired only once nothing of the attachment is left.
fn detach(
    plan: &Plan,
    state: &TrustedState,
    turn: &mut Turn,
    system: &mut impl System,
    allow_proof_deactivation: bool,
) -> Result<(), ExecError> {
    let mut plan = plan.clone();
    let record = recorded_attachment(&plan, state, "detach")?;
    // Verify before umount or VG deactivation can affect anything.
    let connected = match system.backend(&record.device)? {
        Some(identifier) if identifier == record.connection_id => true,
        // Another connection's device: nothing of this attachment
        // is left to detach once the record is retired.
        Some(identifier) => {
            retire_displaced(&record, &identifier, "to detach", state, system)?;
            tracing::warn!(
                "maki-attach: volume {} was not attached on {}; nothing was detached",
                plan.volume,
                record.device
            );
            return Ok(());
        }
        None => false,
    };
    observe_detach_state(&record, system, connected)?;
    plan.bind_device(&record.device);
    refuse_allocation(&plan)?;
    for step in &plan.steps {
        // Reobserve before each step: a previous attempt may already
        // have completed it, or the mount/device may have changed.
        if !detach_step_needed(step, &record, system)? {
            continue;
        }
        match step {
            PlannedStep::NbdDisconnect { .. } => {
                verify_connection(&record, system)?;
                system.run_step(step, None)?;
            }
            PlannedStep::LvmDeactivate { .. } => {
                deactivate_recorded(step, &record, system, allow_proof_deactivation)?
            }
            other => system.run_step(other, None)?,
        }
    }
    // Disconnect acknowledgement can precede the kernel dropping its last
    // open-device reference. Retire authority only after observing complete
    // teardown; otherwise a retry must still know which device it owns.
    let current = &record;
    // Whatever held the device open at the disconnect keeps the
    // connection's attributes until it closes: wait for that as
    // `nbd-disconnect` does, without the attach lock. Any connection the
    // device shows then, this one or another made since, keeps the
    // record, and one that cannot be read fails; neither needs the lock.
    let shown = await_release(
        system,
        &current.connection_id,
        release_patience(NBD_RELEASE_TIMEOUT),
        |system| system.backend(&current.device),
        || turn.release(),
    )?;
    let incomplete = || {
        identity_error("disconnect has not completed; keeping the attach record for cleanup retry")
    };
    // A connection under another backend identifier can be that of an
    // attach of this volume that replaced the record during the wait and
    // took the same device: it is told apart under the lock, below, and
    // never reported as a disconnect a cleanup should finish, which would
    // tear that attachment down. This connection, still shown, is not.
    let another = shown
        .as_deref()
        .is_some_and(|shown| shown != current.connection_id);
    if shown.is_some() && !another {
        return Err(incomplete());
    }
    // Everything from here on decides under the lock. Another helper of
    // this volume may have acted while it was let go of: one that
    // retired the record found nothing of the attachment left, and one
    // that replaced it attached the volume again.
    if turn.retake(state)? && !record_after_wait(state, &plan, current)? {
        return Ok(());
    }
    if another {
        // The disconnect completed: the device is another client's now.
        return Err(identity_error(format!(
            "{device} was disconnected, but another NBD client connected it while the helper \
                 waited for the device to let go; keeping the attach record of volume {volume}. \
                 Run `maki-attach cleanup --volume {volume}`: it removes the record, without \
                 touching that connection, once nothing of the attachment remains on the host",
            device = current.device,
            volume = current.volume,
        )));
    }
    let observed = system.disconnected_recovery_observation(current)?;
    if observed.any_live() {
        return Err(identity_error(format!(
            "disconnect left the attachment live ({}); keeping the attach record",
            observed.live_resources(current)
        )));
    }
    if system.backend(&current.device)?.is_some() {
        return Err(identity_error(
            "backend appeared during final teardown verification; keeping the attach record",
        ));
    }
    retire_when_released(current, state, system, |system| {
        if system.backend(&current.device)?.is_some() {
            return Err(identity_error(
                "backend appeared during final teardown verification; keeping the attach \
                 record",
            ));
        }
        Ok(())
    })
}

/// Detach's deactivation of `current`'s volume group (`step`). An
/// activation intent, which an attach that died before its mapping proof
/// leaves, is deactivated through LVM scoped to the intent; otherwise the
/// recorded LVM deactivation runs, and with `allow_proof_deactivation`
/// (cleanup) a nonzero exit falls back to the device-mapper removal the
/// mapping proof scopes.
fn deactivate_recorded(
    step: &PlannedStep,
    current: &BoundDeviceRecord,
    system: &mut impl System,
    allow_proof_deactivation: bool,
) -> Result<(), ExecError> {
    if let Some(intent) = &current.recovery_intent {
        verify_connection(current, system)?;
        let observed = system.recovery_observation(current)?;
        if observed.mounted || !observed.vg_active {
            return Err(identity_error(
                "persisted activation intent no longer identifies an active, unmounted mapping",
            ));
        }
        system.verify_rollback_lvm(current, intent.verified())?;
        verify_connection(current, system)?;
        // The intent has no other way down: the direct removal
        // below needs the completed mapping proof. LVM can also
        // end successfully without having found the volume
        // group, so look again instead of trusting its status.
        let outcome = match system.deactivate_lvm(current, intent.verified()) {
            Ok(()) => system
                .recovery_observation(current)?
                .vg_active
                .then(|| "left its mapping active".to_string()),
            Err(ExecError::Step { message, .. }) => Some(format!("failed ({message})")),
            Err(error) => Some(format!("failed ({error})")),
        };
        if let Some(outcome) = outcome {
            return Err(intent_deactivation_refused(current, &outcome));
        }
        Ok(())
    } else {
        match run_recorded_lvm(system, step, current) {
            Err(error)
                if allow_proof_deactivation
                    && current.recovery.is_some()
                    && exited_nonzero(&error) =>
            {
                system.deactivate_lvm_from_proof(current).map_err(|fallback| {
                    identity_error(format!(
                        "LVM deactivation returned {error}; proof-scoped device-mapper deactivation failed: {fallback}"
                    ))
                })
            }
            result => result,
        }
    }
}

/// Grow the attachment `plan`'s trusted record names, under the attach lock
/// of `state`. The attachment must still be the live one whose identity
/// the record names *and* whose live mount / VG the record describes,
/// before any lvextend/xfs_growfs — a stored config plus a matching NBD
/// identity can still coexist with a replaced mountpoint or a changed
/// active VG mapping (R03). A failed step ends the run; the next attempt
/// resumes.
fn grow(plan: &Plan, state: &TrustedState, system: &mut impl System) -> Result<(), ExecError> {
    let record = recorded_attachment(plan, state, "grow")?;
    verify_live_attachment(&record, system)?;
    refuse_allocation(plan)?;
    for step in &plan.steps {
        // Never let a changed mount/backend slip between lvextend and
        // xfs_growfs. Absolute targets make retries safe after either
        // command performed its effect but reported failure.
        verify_live_attachment(&record, system)?;
        match step {
            PlannedStep::LvExtend {
                vg_name,
                lv_name,
                target_bytes,
                ..
            } => {
                if *target_bytes == 0 {
                    return Err(identity_error("growth target must be positive"));
                }
                if system.lv_size(vg_name, lv_name)? >= *target_bytes {
                    continue;
                }
                verify_live_attachment(&record, system)?;
                extend_recorded_lv(system, step, &record, *target_bytes)?;
            }
            other => system.run_step(other, None)?,
        }
    }
    Ok(())
}

/// The retirement boundary detach and disconnected recovery share, once a
/// first observation showed nothing of `record`'s attachment and no
/// backend: a holder or mapping can appear during that observation even
/// while the backend stays absent, so the resources are observed again,
/// `absent` checks the backend once more, and only then is the record, and
/// with it the cleanup authority, retired.
fn retire_when_released<S: System>(
    record: &BoundDeviceRecord,
    state: &TrustedState,
    system: &S,
    absent: impl FnOnce(&S) -> Result<(), ExecError>,
) -> Result<(), ExecError> {
    let confirmed = system.disconnected_recovery_observation(record)?;
    absent(system)?;
    if confirmed.any_live() {
        return Err(identity_error(format!(
            "attachment gained live resources before record retirement ({}); keeping the attach \
             record",
            confirmed.live_resources(record)
        )));
    }
    state.remove(&record.volume)?;
    Ok(())
}

/// Whether `plan`'s volume still has the record `current`, which this run
/// disconnected, once the run holds the attach lock again after a wait
/// without it ([`Turn`]). No record: another helper retired it, which a
/// helper does only once nothing of the attachment remains, and nothing is
/// left to do. Another record: another helper attached the volume again,
/// and that is an error that leaves the record and its attachment alone.
fn record_after_wait(
    state: &TrustedState,
    plan: &Plan,
    current: &BoundDeviceRecord,
) -> Result<bool, ExecError> {
    match state.read(&plan.volume)? {
        Some(read) if read == *current => Ok(true),
        None => {
            tracing::info!(
                "maki-attach: another helper retired the attach record of volume {} while this \
                 one waited for {} to let go of the disconnected connection; nothing is left to \
                 do",
                plan.volume,
                current.device
            );
            Ok(false)
        }
        Some(_) => Err(identity_error(format!(
            "the volume's attach record was replaced while this helper waited for {} to let go \
             of the disconnected connection: another helper attached volume {} again. That \
             record and its attachment are left as they are",
            current.device, plan.volume
        ))),
    }
}

/// Recover only disconnected storage, under the same root-controlled lock as attach.
/// Callers must stop workloads first; this command never starts or repairs a database.
pub fn recover(plan: &Plan) -> Result<(), ExecError> {
    let state = TrustedState::open()?;
    let _lock = state.lock()?;
    recover_with(plan, &state, &mut LinuxSystem)
}

/// Converge trusted storage state, deciding under the attach lock: the
/// detach path lets go of it only for its wait after the disconnect and
/// takes it again before it acts (`Turn`).
///
/// An absent record is already clean. A record whose backend still has the
/// recorded connection identity follows the regular detach path; an absent
/// backend follows disconnected recovery. Foreign and unreadable backends
/// fail closed before either path can mutate storage.
pub fn cleanup(plan: &Plan) -> Result<(), ExecError> {
    cleanup_on(plan, &TrustedState::open()?, &mut LinuxSystem)
}

/// [`cleanup`] on the attach state `state`, whose attach lock the run takes
/// before it reads the record. Its detach path lets go of it only for the
/// wait after the disconnect ([`Turn`]).
fn cleanup_on(
    plan: &Plan,
    state: &TrustedState,
    system: &mut impl System,
) -> Result<(), ExecError> {
    let mut turn = Turn::Held(Some(state.lock()?));
    cleanup_in(plan, state, &mut turn, system)
}

/// Check the current caller namespace's complete attachment before starting
/// a workload. Uses existing trusted state and config only, without repairs.
pub fn verify(volume: &str, config_path: impl AsRef<Path>) -> Result<(), ExecError> {
    workload_verify::execute(volume, config_path.as_ref())
}

fn recover_with(
    plan: &Plan,
    state: &TrustedState,
    system: &mut impl System,
) -> Result<(), ExecError> {
    recover::execute(plan, state, system)
}

/// [`cleanup_in`] with the attach lock held by the caller throughout
/// ([`Turn::Kept`]), as the tests that hold it themselves run it.
#[cfg(test)]
fn cleanup_with(
    plan: &Plan,
    state: &TrustedState,
    system: &mut impl System,
) -> Result<(), ExecError> {
    cleanup_in(plan, state, &mut Turn::Kept, system)
}

fn cleanup_in(
    plan: &Plan,
    state: &TrustedState,
    turn: &mut Turn,
    system: &mut impl System,
) -> Result<(), ExecError> {
    let Some(record) = state.read(&plan.volume)? else {
        return Ok(());
    };
    // The plan names these paths only as a choice, and a disconnected
    // recovery that finds nothing left runs no step: say which one is taken.
    // The third path logs its own outcome.
    match system.backend(&record.device)? {
        Some(connection_id) if connection_id == record.connection_id => {
            tracing::info!(
                "maki-attach: {} shows the attachment's connection; cleanup follows the detach path",
                record.device
            );
            execute_with_options(plan, Some(state), turn, system, true)
        }
        None => {
            tracing::info!(
                "maki-attach: {} shows no connection; cleanup follows disconnected recovery",
                record.device
            );
            recover_with(plan, state, system)
        }
        Some(identifier) => {
            // The connected and disconnected paths each compare the plan
            // with the record before their first step; so does this one.
            let device_differs = plan.steps.iter().any(|step| {
                matches!(step, PlannedStep::NbdDisconnect { device }
                    if device != crate::plan::AUTO_NBD_DEVICE && device != &record.device)
            });
            if let Some(refusal) =
                configuration_mismatch("cleanup", plan.attachment.as_ref(), device_differs, &record)
            {
                return Err(refusal);
            }
            retire_displaced(&record, &identifier, "cleanup", state, system)
        }
    }
}

/// The refusal when the scoped deactivation of `record`'s activation intent
/// failed (`outcome` is "failed (<why>)") or ended without effect ("left
/// its mapping active"), as a `--select` over a PV LVM cannot read does.
/// Detach, cleanup and disconnected recovery say the same.
fn intent_deactivation_refused(record: &BoundDeviceRecord, outcome: &str) -> ExecError {
    identity_error(format!(
        "scoped LVM deactivation of the interrupted activation on {} {outcome}. LVM reads the \
         volume group from that device and can deactivate the mapping only while the volume's \
         daemon serves it; keeping the attach record",
        record.device
    ))
}

/// Finish the rollback of an attach that died between activating the volume
/// group and recording the mapping proof. This is the storage work of the
/// attach unit's failed-start hook, and `plan` is the detach plan.
///
/// Such a record holds only the activation intent, and its mapping can be
/// deactivated only through LVM, which reads the volume group from the NBD
/// device. The recovery coordinator stops the daemon before its cleanup, so
/// that deactivation has to happen first, while the daemon still serves the
/// device. Nothing else is done here: a record without an intent, or one
/// whose device does not carry the recorded connection, is left to the
/// coordinator, which stops the registered workloads first. An intent never
/// authorized a mount, and this never unmounts.
///
/// The attach lock must be granted by `lock_deadline`, and every command
/// then finishes within `commands`: the hook runs inside the unit's stop
/// timeout, and the coordinator waits for it. Returns whether an
/// interrupted activation was found and rolled back.
pub fn finish_interrupted_activation(
    plan: &Plan,
    lock_deadline: Instant,
    commands: Duration,
) -> Result<bool, ExecError> {
    let Some(state) = existing_state()? else {
        return Ok(false);
    };
    finish_interrupted_activation_by(plan, &state, &mut LinuxSystem, lock_deadline, commands)
}

/// Whether `volume`'s trusted record holds an activation intent, the state
/// [`finish_interrupted_activation`] rolls back. It only reads: no lock, no
/// configuration, and a missing state directory is no record. The hook asks
/// this first, so that a failed start that left no intent is not reported
/// as a rollback that failed for an unrelated reason.
pub fn interrupted_activation(volume: &str) -> io::Result<bool> {
    match existing_state()? {
        Some(state) => holds_activation_intent(&state, volume),
        None => Ok(false),
    }
}

fn existing_state() -> io::Result<Option<TrustedState>> {
    match TrustedState::open_existing() {
        Ok(state) => Ok(Some(state)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn holds_activation_intent(state: &TrustedState, volume: &str) -> io::Result<bool> {
    Ok(state
        .read(volume)?
        .is_some_and(|record| record.recovery_intent.is_some()))
}

fn finish_interrupted_activation_by(
    plan: &Plan,
    state: &TrustedState,
    system: &mut impl System,
    lock_deadline: Instant,
    commands: Duration,
) -> Result<bool, ExecError> {
    // Most failed starts leave no intent, and a start often fails because the
    // global lock was busy for too long. Only the volume's own helper writes
    // its record, atomically, and that helper is gone: look before queueing
    // for the lock. The decision itself is made again under the lock.
    if !holds_activation_intent(state, &plan.volume)? {
        return Ok(false);
    }
    let _lock = state.lock_until(lock_deadline)?;
    // The commands' time starts once the lock is held: a lock granted late
    // in its wait must not leave the scoped deactivation less than that.
    let _bounded = command::finish_by(Instant::now() + commands);
    finish_interrupted_activation_with(plan, state, system)
}

fn finish_interrupted_activation_with(
    plan: &Plan,
    state: &TrustedState,
    system: &mut impl System,
) -> Result<bool, ExecError> {
    let Some(record) = state.read(&plan.volume)? else {
        return Ok(false);
    };
    if record.recovery_intent.is_none()
        || system.backend(&record.device)?.as_deref() != Some(record.connection_id.as_str())
    {
        return Ok(false);
    }
    // The connected detach path verifies the intent against the live kernel
    // state before and between its steps. Without an unmount step, a mount
    // it did not expect can only stop it.
    let mut plan = plan.clone();
    plan.steps
        .retain(|step| !matches!(step, PlannedStep::Umount { .. }));
    // The hook keeps the lock through the wait after its disconnect: its
    // commands' budget starts when it got the lock (see `Turn::Kept`).
    execute_with_options(&plan, Some(state), &mut Turn::Kept, system, false)?;
    Ok(true)
}

// Test modules. The executor's suites live beside this file; each is a
// child of `exec`, so it reaches the executor's private items.

#[cfg(test)]
#[path = "exec_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "command_tests.rs"]
mod command_tests;

#[cfg(test)]
#[path = "sentinel_tests.rs"]
mod sentinel_tests;

#[cfg(test)]
#[path = "review_growth_topology.rs"]
mod review_growth_topology;

#[cfg(test)]
#[path = "review_step_faults.rs"]
mod review_step_faults;

#[cfg(test)]
#[path = "review_stale_attach_record.rs"]
mod review_stale_attach_record;
