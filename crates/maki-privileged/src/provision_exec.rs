//! The executor of `maki-attach provision` ([`crate::provision`] holds the
//! record, the commands and the plan).
//!
//! A run changes the host only after it has published its record, and every
//! run ends the same way: the export is released (unmounted, its mapping
//! deactivated, the connection of this run disconnected, the daemon
//! stopped), and then either the attach configuration is written, when the
//! record names the whole layout, or the record is removed and the run
//! fails. A run that cannot release keeps the record, and the next run
//! continues from it instead of looking at what the host shows: the record
//! holds the only copy of the connection identifier and of the identities
//! the run read.
//!
//! Nothing is deactivated, disconnected or stopped for a device whose
//! ownership the record does not show: a mapping is deactivated only while
//! the device shows the run's connection and unchanged size and each holder
//! is a mapping of the VG, and only the run's own connection is
//! disconnected.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{
    allocation, connect_raw_with, disconnect_raw_with, raw_backend_is, raw_device_is_free,
    read_mountinfo, run_bounded, run_step, sysfs_leaf_devices, wait_nbd_ready, Clock, ExecError,
    RealClock, MOUNTINFO, NBD_RELEASE_TIMEOUT,
};
use crate::config;
use crate::plan::PlannedStep;
use crate::probe::parse_mountinfo;
use crate::provision::{
    allocated_lv_bytes, commands, config_name, daemon_unit, earlier_record_name, largest_lv_bytes,
    mapping_prefix, record_name, volume_config_path, Invocation, ProvisionRequest, Record,
    ATTACH_DIRECTORY, SMALLEST_EXPORT_BYTES, XFS_MIN_BYTES,
};
use crate::state::{openat, trusted_walk, TrustedState};

/// The daemon start: the unit's own limit is 180 seconds, which completed
/// recovery work may extend.
const START_TIMEOUT: Duration = Duration::from_secs(600);
const STOP_TIMEOUT: Duration = Duration::from_secs(300);
/// An LVM command or a probe of the export.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);
/// `mkfs.xfs` discards the whole logical volume first, which the daemon
/// serves unit by unit: hours for a large volume are not a hang.
const MKFS_TIMEOUT: Duration = Duration::from_secs(6 * 60 * 60);
/// The most of a record or an attach configuration that is read.
const FILE_MAX_BYTES: u64 = 64 * 1024;

/// Where the host's files are: `/`, or the directory a test builds its
/// host in. Commands are always given the host's own paths.
struct Layout {
    root: PathBuf,
    /// Who owns the attach directory and a mountpoint: root.
    owner: u32,
}

impl Layout {
    fn system() -> Self {
        Self {
            root: PathBuf::from("/"),
            owner: 0,
        }
    }

    #[cfg(test)]
    fn beneath(root: &Path) -> io::Result<Self> {
        Ok(Self {
            owner: root.metadata()?.uid(),
            root: root.canonicalize()?,
        })
    }

    fn at(&self, absolute: &str) -> PathBuf {
        self.root.join(absolute.trim_start_matches('/'))
    }

    /// The host's name of `path`, which is below the root.
    fn host_path(&self, path: &Path) -> Option<String> {
        let relative = path.strip_prefix(&self.root).ok()?;
        Some(format!("/{}", relative.to_str()?))
    }
}

/// What is mounted at a mountpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mounted {
    Nothing,
    /// A filesystem that lives on the given NBD device alone.
    OnDevice,
    Other,
}

/// What a run does to the host beyond the files it reads and writes
/// itself: the real host, or a test's.
trait Host {
    /// Run `command` to its end within `timeout`; what it wrote to stdout
    /// when it succeeded.
    fn run(&mut self, command: &Invocation, timeout: Duration) -> Result<Vec<u8>, ExecError>;
    /// The connect step and the wait for the device, as `nbd-connect` runs
    /// them.
    fn connect(
        &mut self,
        step: &PlannedStep,
        identifier: &str,
        executed: &str,
    ) -> Result<(), ExecError>;
    /// A step of the attach and detach plans: the module load, the mount
    /// and its verification, the sentinel, the unmount, the disconnect.
    fn step(&mut self, step: &PlannedStep) -> Result<(), ExecError>;
    /// The lowest free NBD device that no attach record names.
    fn allocate(&mut self, reserved: &BTreeSet<String>) -> Result<String, ExecError>;
    fn mounted(&self, mountpoint: &str, device: &str) -> io::Result<Mounted>;
}

struct LinuxHost;

impl Host for LinuxHost {
    fn run(&mut self, command: &Invocation, timeout: Duration) -> Result<Vec<u8>, ExecError> {
        let line = command.to_string();
        tracing::info!("maki-attach: {line}");
        let arguments: Vec<&str> = command.arguments.iter().map(String::as_str).collect();
        run_bounded(&line, command.program, &arguments, timeout)
    }

    fn connect(
        &mut self,
        step: &PlannedStep,
        identifier: &str,
        executed: &str,
    ) -> Result<(), ExecError> {
        run_step(step, Some(identifier))?;
        match step {
            PlannedStep::NbdConnect { device, .. } => wait_nbd_ready(executed, device),
            _ => Ok(()),
        }
    }

    fn step(&mut self, step: &PlannedStep) -> Result<(), ExecError> {
        run_step(step, None)
    }

    fn allocate(&mut self, reserved: &BTreeSet<String>) -> Result<String, ExecError> {
        allocation::allocate_excluding(
            Path::new("/sys/class/block"),
            Path::new(MOUNTINFO),
            reserved,
        )
    }

    fn mounted(&self, mountpoint: &str, device: &str) -> io::Result<Mounted> {
        Ok(match parse_mountinfo(&read_mountinfo()?, mountpoint) {
            None => Mounted::Nothing,
            Some(entry) if sysfs_leaf_devices(&entry.major_minor) == [device] => Mounted::OnDevice,
            Some(_) => Mounted::Other,
        })
    }
}

/// A finished run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provisioned {
    pub volume: String,
    /// The attach configuration the run wrote.
    pub attach_config: String,
    pub mountpoint: String,
    pub lv_path: String,
}

impl Provisioned {
    /// What the command prints for a finished run: what exists now and the
    /// command that starts the volume, one per line.
    pub fn summary(&self) -> String {
        format!(
            "provisioned volume {}: XFS on {}, for {}\n\
             created {}\n\
             next, start it: systemctl start maki-workload@{}.target\n",
            self.volume, self.lv_path, self.mountpoint, self.attach_config, self.volume
        )
    }
}

/// Why a run did not finish, by what it left.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProvisionError {
    /// Refused before the first change: nothing was started, connected or
    /// written, and no record exists that this run made.
    #[error("{0}")]
    Refused(String),
    /// The run stopped, released the export, stopped the daemon and removed
    /// its record. `wrote` says whether it had started writing to the
    /// export, which the next run then refuses.
    #[error(
        "{cause}. The export is released, {unit} is stopped and the record of the run is \
         removed. {}",
        if *.wrote {
            "The run had started writing to the export, and the next run refuses an export \
             that holds anything: recreate the volume, which never held data, before running \
             this command again (\"Recovering from a failed provisioning\" in \
             docs/getting-started/first-volume.md)"
        } else {
            "Nothing was written to the export: resolve the cause and run this command again"
        }
    )]
    Released {
        cause: String,
        wrote: bool,
        unit: String,
    },
    /// The run stopped and could not release what it holds. Its record is
    /// kept, and the same command continues from it.
    #[error(
        "{}the export could not be released: {release}. {record} records the run: change \
         nothing else, resolve the cause and run the same command again, which continues from \
         the record",
        .cause.as_ref().map(|cause| format!("{cause}; then ")).unwrap_or_default()
    )]
    Kept {
        cause: Option<String>,
        release: String,
        record: String,
    },
}

/// Provision `request`'s volume: `maki-attach provision`.
pub fn provision(request: &ProvisionRequest) -> Result<Provisioned, ProvisionError> {
    let refused =
        |what: &str, error: io::Error| ProvisionError::Refused(format!("{what}: {error}"));
    let state = TrustedState::open()
        .map_err(|error| refused("the attach state cannot be opened", error))?;
    // Held to the end: no attach, detach or other provisioning runs
    // meanwhile.
    let _lock = state
        .lock()
        .map_err(|error| refused("the attach lock cannot be taken", error))?;
    let attached = state
        .read(&request.volume)
        .map_err(|error| refused("the attach record cannot be read", error))?
        .is_some();
    let reserved = state
        .devices_of_other_volumes("")
        .map_err(|error| refused("the attach records cannot be read", error))?;
    run(
        &Layout::system(),
        &mut LinuxHost,
        &mut RealClock,
        request,
        &reserved,
        attached,
    )
}

/// [`provision`] on `layout` and `host`, under the attach lock: `reserved`
/// are the devices attach records name, and `attached` says that one names
/// this volume.
fn run(
    layout: &Layout,
    host: &mut impl Host,
    clock: &mut impl Clock,
    request: &ProvisionRequest,
    reserved: &BTreeMap<String, String>,
    attached: bool,
) -> Result<Provisioned, ProvisionError> {
    let volume = &request.volume;
    if attached {
        return Err(ProvisionError::Refused(format!(
            "volume {volume} has an attach record: it is attached, or an attachment of it was \
             not cleaned up (`maki-attach cleanup --volume {volume}`). Provisioning is for a \
             volume that was never attached"
        )));
    }
    let directory = AttachDirectory::open(layout).map_err(|error| {
        ProvisionError::Refused(format!(
            "{ATTACH_DIRECTORY} must be a directory of root that only root can write to, below \
             such directories (the Maki package creates /etc/maki): {error}"
        ))
    })?;
    let record_path = format!("{ATTACH_DIRECTORY}/{}", record_name(volume));
    let earlier = earlier_record_name(volume);
    match directory.exists(&earlier) {
        Ok(false) => {}
        Ok(true) => {
            return Err(ProvisionError::Refused(format!(
                "{ATTACH_DIRECTORY}/{earlier} is the record of the provisioning procedure that \
                 earlier releases documented, which stopped on this host. This command does \
                 not continue it: leave the record and the host as they are and identify the \
                 layout by hand (\"Recovering from a failed provisioning\" in \
                 docs/getting-started/first-volume.md)"
            )))
        }
        Err(error) => {
            return Err(ProvisionError::Refused(format!(
                "{ATTACH_DIRECTORY}/{earlier} cannot be examined: {error}"
            )))
        }
    }
    // A run killed between linking its first record and removing the staged
    // name left the record with two names. A staged name is never read and
    // is removed before every write, so it goes here too, before the record
    // is required to have one name.
    directory
        .discard_staged(&record_name(volume))
        .map_err(|error| {
            ProvisionError::Refused(format!(
                "{record_path}.next, the staged name of the run's record, cannot be removed: \
                 {error}"
            ))
        })?;
    let stored = directory.read(&record_name(volume)).map_err(|error| {
        ProvisionError::Refused(format!(
            "{record_path} cannot be continued from: {error}. Leave it and the host as they \
             are, and identify the layout by hand (\"Recovering from a failed provisioning\" \
             in docs/getting-started/first-volume.md)"
        ))
    })?;
    let mut run = Run {
        layout,
        host,
        clock,
        directory: &directory,
        reserved,
        record_path,
    };
    match stored {
        None => run.fresh(request),
        Some(bytes) => run.resume(request, &bytes),
    }
}

struct Run<'a, H, C> {
    layout: &'a Layout,
    host: &'a mut H,
    clock: &'a mut C,
    directory: &'a AttachDirectory,
    reserved: &'a BTreeMap<String, String>,
    record_path: String,
}

/// A refusal of the run itself, in the form of a failed step.
fn stop(message: impl Into<String>) -> ExecError {
    ExecError::Step {
        step: "provision".into(),
        message: message.into(),
    }
}

/// What a refusal says: the message alone for one of the run's own, the
/// failed step for a command's.
fn reason(error: ExecError) -> String {
    match error {
        ExecError::Step { step, message } if step == "provision" => message,
        other => other.to_string(),
    }
}

/// One value a command printed: its output without surrounding white space.
fn printed(output: &[u8]) -> String {
    String::from_utf8_lossy(output).trim().to_string()
}

impl<H: Host, C: Clock> Run<'_, H, C> {
    /// A run that finds no record: check that everything it would create is
    /// unused, record the run, create the layout, and release.
    fn fresh(&mut self, request: &ProvisionRequest) -> Result<Provisioned, ProvisionError> {
        let mut record = self
            .preflight(request)
            .map_err(|error| ProvisionError::Refused(reason(error)))?;
        self.directory
            .publish(&record_name(&record.volume), &record.encode())
            .map_err(|error| {
                ProvisionError::Refused(format!(
                    "the record of the run, {}, cannot be created: {error}",
                    self.record_path
                ))
            })?;
        let cause = self
            .create(&mut record)
            .err()
            .map(|error| format!("provisioning stopped: {}", reason(error)));
        self.conclude(&record, cause)
    }

    /// A run that finds the record of one that stopped: what the record
    /// names is released, and the layout kept only if the record names all
    /// of it. Nothing is created.
    fn resume(
        &mut self,
        request: &ProvisionRequest,
        bytes: &[u8],
    ) -> Result<Provisioned, ProvisionError> {
        let path = &self.record_path;
        let record = Record::decode(&request.volume, bytes).map_err(|reason| {
            ProvisionError::Refused(format!(
                "{path} cannot be continued from: {reason}. Leave it and the host as they are, \
                 and identify the layout by hand (\"Recovering from a failed provisioning\" in \
                 docs/getting-started/first-volume.md)"
            ))
        })?;
        if let Some(reason) = record.differs_from(request) {
            return Err(ProvisionError::Refused(format!(
                "{path} records a run of this command that stopped, and {reason}. Run the \
                 command with the options that made the record"
            )));
        }
        tracing::info!("maki-attach: continuing from {path}, the record of a run that stopped");
        match std::fs::read_to_string(self.layout.at("/proc/sys/kernel/random/boot_id")) {
            Ok(boot_id) if boot_id.trim() == record.boot_id => {}
            _ => tracing::warn!(
                "maki-attach: the host has restarted since {path} was made, which ended its \
                 connection. If {} now shows another connection, this run refuses it",
                record.device
            ),
        }
        let cause = (!record.sentinel).then(|| {
            "an earlier run of this command stopped before the layout was complete, and this \
             run released what it left"
                .to_string()
        });
        // After a restart the host has no NBD device to look at until the
        // module is loaded, and the release reads the recorded one.
        if let Err(error) = self.host.step(&PlannedStep::ModprobeNbd) {
            return Err(ProvisionError::Kept {
                cause,
                release: reason(error),
                record: self.record_path.clone(),
            });
        }
        self.conclude(&record, cause)
    }

    /// Release the export, then keep the layout (`cause` is none) or give
    /// the run up.
    fn conclude(
        &mut self,
        record: &Record,
        cause: Option<String>,
    ) -> Result<Provisioned, ProvisionError> {
        if let Err(error) = self.release(record) {
            return Err(ProvisionError::Kept {
                cause,
                release: reason(error),
                record: self.record_path.clone(),
            });
        }
        let name = record_name(&record.volume);
        match cause {
            Some(cause) => match self.directory.remove(&name) {
                Ok(()) => Err(ProvisionError::Released {
                    cause,
                    wrote: record.wrote,
                    unit: daemon_unit(&record.volume),
                }),
                Err(error) => Err(ProvisionError::Kept {
                    cause: Some(cause),
                    release: format!("it is released, but removing the record failed ({error})"),
                    record: self.record_path.clone(),
                }),
            },
            None => {
                // The record goes only once the configuration is durable.
                let written = self
                    .publish_configuration(record)
                    .and_then(|()| self.directory.remove(&name).map_err(ExecError::Io));
                match written {
                    Ok(()) => Ok(Provisioned {
                        volume: record.volume.clone(),
                        attach_config: format!(
                            "{ATTACH_DIRECTORY}/{}",
                            config_name(&record.volume)
                        ),
                        mountpoint: record.mountpoint.clone(),
                        lv_path: record.lv_path(),
                    }),
                    Err(error) => Err(ProvisionError::Kept {
                        cause: None,
                        release: format!(
                            "it is released and the layout is complete, but the attach \
                             configuration could not be written ({})",
                            reason(error)
                        ),
                        record: self.record_path.clone(),
                    }),
                }
            }
        }
    }

    /// Everything a new run must find unused, and what it needs to know,
    /// before anything on the host changes. The module load is the one
    /// exception, as for an attach.
    fn preflight(&mut self, request: &ProvisionRequest) -> Result<Record, ExecError> {
        let volume = &request.volume;
        let config = config_name(volume);
        if self.directory.exists(&config)? {
            return Err(stop(format!(
                "{ATTACH_DIRECTORY}/{config} already exists: volume {volume} is provisioned \
                 already, or the name is another volume's. Provisioning never replaces an \
                 attach configuration"
            )));
        }
        self.free_mountpoint(&request.mountpoint)?;
        let lv_path = request.lv_path();
        if std::fs::symlink_metadata(self.layout.at(&lv_path)).is_ok() {
            return Err(stop(format!(
                "{lv_path} already exists: choose an unused volume group with --vg"
            )));
        }
        // A failed query stops the run: absence is not inferred from it.
        let groups = self.host.run(&commands::volume_groups(), COMMAND_TIMEOUT)?;
        if String::from_utf8_lossy(&groups)
            .lines()
            .any(|group| group.trim() == request.vg)
        {
            return Err(stop(format!(
                "the volume group {} already exists: choose an unused name with --vg",
                request.vg
            )));
        }
        let volume_uuid = match &request.volume_uuid {
            Some(uuid) => uuid.clone(),
            None => self.inspect(volume)?,
        };
        self.daemon_not_running(volume)?;
        self.host.step(&PlannedStep::ModprobeNbd)?;
        let device = match &request.nbd_device {
            Some(device) => {
                self.free_device(device)?;
                device.clone()
            }
            None => self
                .host
                .allocate(&self.reserved.keys().cloned().collect())?,
        };
        config::check_vg_device(&request.vg, &device).map_err(|error| stop(error.to_string()))?;
        let random = |name: &str| -> Result<String, ExecError> {
            let path = format!("/proc/sys/kernel/random/{name}");
            let value = std::fs::read_to_string(self.layout.at(&path))?
                .trim()
                .to_string();
            config::check_uuid(&path, &value).map_err(|error| stop(error.to_string()))?;
            Ok(value)
        };
        Ok(Record::new(
            request,
            volume_uuid,
            device,
            &random("uuid")?,
            random("boot_id")?,
        ))
    }

    /// The volume's UUID as `maki volume inspect` prints it.
    fn inspect(&mut self, volume: &str) -> Result<String, ExecError> {
        let command = commands::inspect(&volume_config_path(volume));
        let output = self.host.run(&command, COMMAND_TIMEOUT)?;
        let uuid = String::from_utf8_lossy(&output)
            .lines()
            .find_map(|line| {
                line.strip_prefix("uuid:")
                    .map(|rest| rest.trim().to_string())
            })
            .filter(|uuid| config::check_uuid("uuid", uuid).is_ok())
            .ok_or_else(|| {
                stop(format!(
                    "`{command}` printed no volume UUID: create the volume first (`maki volume \
                     setup`), or name its UUID with --uuid"
                ))
            })?;
        Ok(uuid)
    }

    /// The daemon of a volume that was never attached is not running. A run
    /// starts it and stops it at its end, so one that runs already (started
    /// by hand, or serving something) is refused, not stopped: only
    /// `inactive` and `failed` are states a start may follow.
    fn daemon_not_running(&mut self, volume: &str) -> Result<(), ExecError> {
        let unit = daemon_unit(volume);
        let state = printed(
            &self
                .host
                .run(&commands::daemon_state(&unit), COMMAND_TIMEOUT)?,
        );
        if state != "inactive" && state != "failed" {
            let state: String = state.chars().filter(char::is_ascii_graphic).collect();
            return Err(stop(format!(
                "{unit} is {state}: provisioning starts the daemon itself and stops it at its \
                 end. Stop it first (`systemctl stop {unit}`) and make sure nothing uses the \
                 volume"
            )));
        }
        Ok(())
    }

    /// The directories above a mountpoint, as far as they exist: each a
    /// directory of root, not a link, that only root can write to. The
    /// mount refuses anything else (`check_mount_target`), and by then the
    /// export has been written to.
    fn trusted_ancestors(&self, mountpoint: &str) -> Result<(), ExecError> {
        let mut shown = PathBuf::from("/");
        let ancestors = Path::new(mountpoint).parent().unwrap_or(Path::new("/"));
        for component in ancestors.components() {
            let std::path::Component::Normal(name) = component else {
                continue;
            };
            shown.push(name);
            let ancestor = shown.display();
            let metadata = match std::fs::symlink_metadata(self.layout.at(&shown.to_string_lossy()))
            {
                Ok(metadata) => metadata,
                // The run creates what is missing from here on.
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error.into()),
            };
            let refusal = if metadata.file_type().is_symlink() {
                format!("{ancestor} is a symbolic link")
            } else if !metadata.is_dir() {
                format!("{ancestor} is not a directory")
            } else if metadata.uid() != self.layout.owner {
                format!("{ancestor} is owned by uid {}, not by root", metadata.uid())
            } else if metadata.mode() & 0o022 != 0 {
                format!(
                    "{ancestor} is writable by group or others (mode {:04o})",
                    metadata.mode() & 0o7777
                )
            } else {
                continue;
            };
            return Err(stop(format!(
                "{refusal}: every directory above the mountpoint {mountpoint} must be a \
                 directory of root that only root can write to. Choose another mountpoint with \
                 --mountpoint, or correct the directory"
            )));
        }
        Ok(())
    }

    /// A mountpoint a run may use: none yet, or an empty directory of root
    /// that only root can write to, with nothing mounted on it, below
    /// directories of root that only root can write to.
    fn free_mountpoint(&mut self, mountpoint: &str) -> Result<(), ExecError> {
        self.trusted_ancestors(mountpoint)?;
        let path = self.layout.at(mountpoint);
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let usable = metadata.is_dir()
            && metadata.uid() == self.layout.owner
            && metadata.mode() & 0o022 == 0
            && std::fs::read_dir(&path)?.next().is_none()
            && self.host.mounted(mountpoint, "")? == Mounted::Nothing;
        if !usable {
            return Err(stop(format!(
                "{mountpoint} exists and is not an empty, unmounted directory of root that \
                 only root can write to: choose a new mountpoint with --mountpoint"
            )));
        }
        Ok(())
    }

    /// Make the mountpoint a directory only root can enter, unless it is
    /// one a run may use already.
    fn ensure_mountpoint(&mut self, mountpoint: &str) -> Result<(), ExecError> {
        self.free_mountpoint(mountpoint)?;
        let path = self.layout.at(mountpoint);
        if path.is_dir() {
            return Ok(());
        }
        let parent = path.parent().unwrap_or(&self.layout.root);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(parent)?;
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    }

    /// A device the operator named: it exists, no attach record names it,
    /// and it shows no connection and has no holder.
    fn free_device(&self, device: &str) -> Result<(), ExecError> {
        let name = device.strip_prefix("/dev/").unwrap_or(device);
        let sysfs = self.layout.at("/sys/block");
        if !sysfs.join(name).is_dir() {
            return Err(stop(format!(
                "{device} does not exist: the nbd module creates nbds_max devices (16 by \
                 default) when it is loaded"
            )));
        }
        raw_device_is_free(&sysfs, device, self.reserved)?;
        if !self.holders(device)?.is_empty() {
            return Err(stop(format!("{device} has holders: it is in use")));
        }
        Ok(())
    }

    /// The names under the device's `holders`.
    fn holders(&self, device: &str) -> Result<Vec<String>, ExecError> {
        let name = device.strip_prefix("/dev/").unwrap_or(device);
        let directory = self.layout.at(&format!("/sys/block/{name}/holders"));
        let mut holders = Vec::new();
        for entry in crate::sysfs::list(&directory)? {
            let name = entry?.file_name();
            holders.push(
                name.into_string()
                    .map_err(|_| stop("a holder's name is not valid UTF-8"))?,
            );
        }
        holders.sort();
        Ok(holders)
    }

    /// The device's size in bytes as the kernel shows it.
    fn device_bytes(&self, device: &str) -> Result<u64, ExecError> {
        let name = device.strip_prefix("/dev/").unwrap_or(device);
        let path = self.layout.at(&format!("/sys/block/{name}/size"));
        crate::sysfs::read(&path)?
            .trim()
            .parse::<u64>()
            .ok()
            .and_then(|sectors| sectors.checked_mul(512))
            .ok_or_else(|| stop(format!("{device} shows no size")))
    }

    /// The device still shows the run's connection and the size the run
    /// recorded: what every command that writes to the export, and the
    /// deactivation of a mapping, is preceded by.
    fn verify_backend(&self, record: &Record) -> Result<(), ExecError> {
        let device = &record.device;
        let sysfs = self.layout.at("/sys/block");
        if !raw_backend_is(&sysfs, device, &record.connection_id)? {
            return Err(stop(format!(
                "{device} no longer shows this run's connection"
            )));
        }
        let bytes = self.device_bytes(device)?;
        if record.export_bytes != Some(bytes) {
            return Err(stop(format!(
                "{device} shows {bytes} bytes, which is not the export size this run recorded"
            )));
        }
        Ok(())
    }

    fn save(&self, record: &Record) -> Result<(), ExecError> {
        self.directory
            .replace(&record_name(&record.volume), &record.encode())
            .map_err(|error| {
                stop(format!(
                    "the record of the run, {}, cannot be written: {error}",
                    self.record_path
                ))
            })
    }

    /// One LVM UUID a report printed.
    fn lvm_uuid(&mut self, command: &Invocation) -> Result<String, ExecError> {
        let uuid = printed(&self.host.run(command, COMMAND_TIMEOUT)?);
        config::check_lvm_uuid("the UUID", &uuid)
            .map_err(|_| stop(format!("`{command}` printed no LVM UUID")))?;
        Ok(uuid)
    }

    /// Create the layout: daemon, connection, PV, VG, LV, filesystem and
    /// sentinel. Every identity is recorded as soon as it is read.
    fn create(&mut self, record: &mut Record) -> Result<(), ExecError> {
        let device = record.device.clone();
        let (vg, lv) = (record.vg.clone(), record.lv.clone());
        self.host.run(
            &commands::start(&daemon_unit(&record.volume)),
            START_TIMEOUT,
        )?;
        let sysfs = self.layout.at("/sys/block");
        let host = &mut *self.host;
        connect_raw_with(
            &sysfs,
            self.reserved,
            &record.socket,
            &device,
            record.block_size,
            &record.connection_id,
            |step, identifier, executed| host.connect(step, identifier, executed),
        )?;
        let bytes = self.device_bytes(&device)?;
        if bytes == 0 {
            return Err(stop(format!("{device} is connected and shows no size")));
        }
        record.export_bytes = Some(bytes);
        self.save(record)?;
        self.verify_backend(record)?;
        // What `lvcreate` or `mkfs.xfs` would refuse is known here, while
        // the volume is still new: after the first write a stopped run
        // means creating the volume again.
        let largest = largest_lv_bytes(bytes);
        let lv_bytes = match record.lv_bytes {
            Some(asked) if allocated_lv_bytes(asked) > largest => {
                return Err(stop(format!(
                    "--size-bytes {asked} is more than the {largest} bytes a volume group on \
                     this export of {bytes} bytes holds (LVM keeps 1 MiB for its metadata and \
                     allocates whole 4 MiB extents). Nothing was written to the export"
                )))
            }
            Some(asked) => allocated_lv_bytes(asked),
            None => largest,
        };
        if lv_bytes < XFS_MIN_BYTES {
            return Err(stop(format!(
                "the logical volume would hold {lv_bytes} bytes, smaller than the {} MiB of the \
                 smallest XFS filesystem `mkfs.xfs` makes: {}. Nothing was written to the export",
                XFS_MIN_BYTES >> 20,
                match record.lv_bytes {
                    Some(_) => "choose a larger --size-bytes".to_string(),
                    None => format!(
                        "the volume needs at least {} MiB (`max_virtual_size` in {})",
                        SMALLEST_EXPORT_BYTES >> 20,
                        volume_config_path(&record.volume)
                    ),
                }
            )));
        }
        // Neither the PV nor the filesystem creation uses force: an export
        // that holds anything is not a new volume's.
        let signatures = printed(
            &self
                .host
                .run(&commands::signatures(&device), COMMAND_TIMEOUT)?,
        );
        if !signatures.is_empty() {
            let types: String = signatures
                .split_whitespace()
                .map(|kind| kind.chars().filter(char::is_ascii_graphic).collect())
                .collect::<Vec<String>>()
                .join(", ");
            return Err(stop(format!(
                "the export already holds a signature ({types}): it is not a new volume's and \
                 may hold data. Nothing was written to it"
            )));
        }
        record.wrote = true;
        self.save(record)?;
        self.host
            .run(&commands::pvcreate(&device), COMMAND_TIMEOUT)?;
        self.verify_backend(record)?;
        self.host
            .run(&commands::vgcreate(&device, &vg), COMMAND_TIMEOUT)?;
        self.verify_backend(record)?;
        self.host.run(
            &commands::lvcreate(&device, &vg, &lv, record.lv_bytes),
            COMMAND_TIMEOUT,
        )?;
        record.pv_uuid = Some(self.lvm_uuid(&commands::pv_uuid(&device))?);
        record.vg_uuid = Some(self.lvm_uuid(&commands::vg_uuid(&device, &vg))?);
        record.lv_uuid = Some(self.lvm_uuid(&commands::lv_uuid(&device, &vg, &lv))?);
        self.save(record)?;
        let lv_device = self.verified_mapping(record)?;
        self.host.run(&commands::mkfs(&lv_device), MKFS_TIMEOUT)?;
        let fs_uuid = printed(
            &self
                .host
                .run(&commands::fs_uuid(&lv_device), COMMAND_TIMEOUT)?,
        );
        config::check_uuid("the filesystem UUID", &fs_uuid)
            .map_err(|_| stop("the new filesystem shows no UUID"))?;
        record.fs_uuid = Some(fs_uuid);
        self.save(record)?;
        // The sentinel is planted here, where the filesystem is known to be
        // the one just created, so no attach is ever asked to plant one.
        let mountpoint = record.mountpoint.clone();
        self.ensure_mountpoint(&mountpoint)?;
        self.verify_backend(record)?;
        for step in [
            PlannedStep::MountXfs {
                device: lv_device,
                mountpoint: mountpoint.clone(),
            },
            PlannedStep::VerifyMountDevice {
                mountpoint: mountpoint.clone(),
                nbd_device: device,
            },
            PlannedStep::WriteSentinel {
                mountpoint: mountpoint.clone(),
                volume_uuid: record.volume_uuid.clone(),
            },
            PlannedStep::Umount { mountpoint },
        ] {
            self.host.step(&step)?;
        }
        record.sentinel = true;
        self.save(record)
    }

    /// The logical volume's device, `/dev/dm-N`, checked immediately before
    /// it is formatted: its device-mapper UUID is that of the VG and LV the
    /// run just read, and the run's NBD device is all it maps.
    fn verified_mapping(&self, record: &Record) -> Result<String, ExecError> {
        let lv_path = record.lv_path();
        let resolve = || -> Result<String, ExecError> {
            let device = crate::sysfs::canonicalize(&self.layout.at(&lv_path))?;
            self.layout
                .host_path(&device)
                .ok_or_else(|| stop(format!("{lv_path} leads outside /dev")))
        };
        let lv_device = resolve()?;
        let name = lv_device
            .strip_prefix("/dev/dm-")
            .filter(|index| !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit()))
            .map(|index| format!("dm-{index}"))
            .ok_or_else(|| stop(format!("{lv_path} is not a device-mapper device")))?;
        self.verify_backend(record)?;
        let mapping = self.layout.at(&format!("/sys/class/block/{name}"));
        let uuid = crate::sysfs::read(&mapping.join("dm/uuid"))?;
        if Some(uuid.trim()) != record.mapping_uuid().as_deref() {
            return Err(stop(format!(
                "{lv_path} is not the mapping of the VG and LV this run created"
            )));
        }
        let mut backing = Vec::new();
        for entry in crate::sysfs::list(&mapping.join("slaves"))? {
            backing.push(entry?.file_name());
        }
        let nbd = record
            .device
            .strip_prefix("/dev/")
            .unwrap_or(&record.device);
        if backing.len() != 1 || backing[0].as_bytes() != nbd.as_bytes() {
            return Err(stop(format!(
                "{lv_path} does not map {} alone",
                record.device
            )));
        }
        if resolve()? != lv_device {
            return Err(stop(format!("{lv_path} changed while it was checked")));
        }
        Ok(lv_device)
    }

    /// Release what the record names: unmount the run's filesystem,
    /// deactivate the VG's mappings of the device, disconnect the run's
    /// connection and stop the daemon. Each acts only on what is shown to
    /// be the run's.
    fn release(&mut self, record: &Record) -> Result<(), ExecError> {
        let device = &record.device;
        match self.host.mounted(&record.mountpoint, device)? {
            Mounted::Nothing => {}
            Mounted::OnDevice => {
                self.verify_backend(record)?;
                self.host.step(&PlannedStep::Umount {
                    mountpoint: record.mountpoint.clone(),
                })?;
            }
            Mounted::Other => {
                return Err(stop(format!(
                    "{} holds a mount that is not this run's filesystem",
                    record.mountpoint
                )))
            }
        }
        let holders = self.holders(device)?;
        if !holders.is_empty() {
            self.verify_backend(record)?;
            let live = self.lvm_uuid(&commands::vg_uuid(device, &record.vg))?;
            if record
                .vg_uuid
                .as_ref()
                .is_some_and(|recorded| *recorded != live)
            {
                return Err(stop(format!(
                    "the volume group {} on {device} is not the one this run created",
                    record.vg
                )));
            }
            let prefix = mapping_prefix(&live);
            let name = device.strip_prefix("/dev/").unwrap_or(device);
            for holder in &holders {
                let uuid = self
                    .layout
                    .at(&format!("/sys/block/{name}/holders/{holder}/dm/uuid"));
                if !crate::sysfs::read(&uuid).is_ok_and(|uuid| uuid.trim().starts_with(&prefix)) {
                    return Err(stop(format!(
                        "{holder} holds {device} and is not a mapping of the volume group {}",
                        record.vg
                    )));
                }
            }
            self.host
                .run(&commands::deactivate(device, &record.vg), COMMAND_TIMEOUT)?;
        }
        // Only this run's connection; nothing when the device shows none.
        let sysfs = self.layout.at("/sys/block");
        let host = &mut *self.host;
        disconnect_raw_with(
            &sysfs,
            device,
            &record.connection_id,
            NBD_RELEASE_TIMEOUT,
            self.clock,
            |step| host.step(step),
        )?;
        self.host
            .run(&commands::stop(&daemon_unit(&record.volume)), STOP_TIMEOUT)?;
        Ok(())
    }

    /// Write the attach configuration the record gives. One that exists is
    /// kept only if it is exactly that: an earlier run of this record wrote
    /// it and stopped before it removed the record.
    fn publish_configuration(&mut self, record: &Record) -> Result<(), ExecError> {
        let text = record
            .attach_configuration()
            .ok_or_else(|| stop("the record does not name the whole layout"))?;
        self.ensure_mountpoint(&record.mountpoint)?;
        let name = config_name(&record.volume);
        match self.directory.publish(&name, text.as_bytes()) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let existing = self.directory.read(&name)?;
                if existing.as_deref() != Some(text.as_bytes()) {
                    return Err(stop(format!(
                        "{ATTACH_DIRECTORY}/{name} already exists and is not the configuration \
                         this run writes"
                    )));
                }
                // It may exist only in the page cache.
                self.directory.sync(&name)?;
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }
}

/// `/etc/maki/attach`, held open: every file of a run is read, staged and
/// published relative to this descriptor, never through a path another user
/// could redirect.
struct AttachDirectory {
    directory: File,
    owner: u32,
}

impl AttachDirectory {
    /// Open the directory below directories of `owner` that only `owner`
    /// can write to, creating it (`0700`) when only it is missing.
    fn open(layout: &Layout) -> io::Result<Self> {
        let relative = Path::new(ATTACH_DIRECTORY)
            .strip_prefix("/")
            .expect("an absolute path");
        let directory = trusted_walk(File::open(&layout.root)?, relative, layout.owner, true)?;
        Ok(Self {
            directory,
            owner: layout.owner,
        })
    }

    fn name(name: &str) -> io::Result<CString> {
        CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
    }

    /// Whether an entry of any kind has this name.
    fn exists(&self, name: &str) -> io::Result<bool> {
        let name = Self::name(name)?;
        let mut status = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: the descriptor and the NUL-terminated name are valid, and
        // the kernel fills `status` on success.
        let result = unsafe {
            libc::fstatat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                status.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result == 0 {
            return Ok(true);
        }
        match io::Error::last_os_error() {
            error if error.kind() == io::ErrorKind::NotFound => Ok(false),
            error => Err(error),
        }
    }

    /// The file's content, or none when there is no such entry. Anything
    /// but a regular file of the owner with one name that nobody else can
    /// read is an error: nothing else is a file this helper wrote.
    fn read(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        let file = match openat(&self.directory, &Self::name(name)?, libc::O_RDONLY, 0) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            // O_NOFOLLOW refuses a symbolic link this way.
            Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "it is a symbolic link",
                ))
            }
            Err(error) => return Err(error),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != self.owner
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "it is not a regular file of root with mode 0600 and one name",
            ));
        }
        let mut content = Vec::new();
        file.take(FILE_MAX_BYTES + 1).read_to_end(&mut content)?;
        if content.len() as u64 > FILE_MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "it is too large",
            ));
        }
        Ok(Some(content))
    }

    fn unlink(&self, name: &CString) -> io::Result<()> {
        // SAFETY: the descriptor and the NUL-terminated name are valid.
        if unsafe { libc::unlinkat(self.directory.as_raw_fd(), name.as_ptr(), 0) } == 0 {
            return Ok(());
        }
        match io::Error::last_os_error() {
            error if error.kind() == io::ErrorKind::NotFound => Ok(()),
            error => Err(error),
        }
    }

    /// Write and sync `bytes` under the staged name of `name`. A staged
    /// file is never read: one an earlier run left is removed first.
    fn stage(&self, name: &str, bytes: &[u8]) -> io::Result<CString> {
        let staged = Self::name(&format!("{name}.next"))?;
        self.unlink(&staged)?;
        let mut file = openat(
            &self.directory,
            &staged,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )?;
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        if let Err(error) = written {
            let _ = self.unlink(&staged);
            return Err(error);
        }
        Ok(staged)
    }

    /// Remove the staged name of `name`, if there is one.
    fn discard_staged(&self, name: &str) -> io::Result<()> {
        self.unlink(&Self::name(&format!("{name}.next"))?)
    }

    /// Give `name` the staged file's content with `publish` and sync the
    /// directory; the staged name goes either way.
    fn finish(
        &self,
        name: &str,
        bytes: &[u8],
        publish: unsafe extern "C" fn(
            libc::c_int,
            *const libc::c_char,
            libc::c_int,
            *const libc::c_char,
        ) -> libc::c_int,
    ) -> io::Result<()> {
        let destination = Self::name(name)?;
        let staged = self.stage(name, bytes)?;
        let directory = self.directory.as_raw_fd();
        // SAFETY: the descriptor and both NUL-terminated names are valid.
        let result =
            unsafe { publish(directory, staged.as_ptr(), directory, destination.as_ptr()) };
        let error = (result != 0).then(io::Error::last_os_error);
        let _ = self.unlink(&staged);
        match error {
            Some(error) => Err(error),
            None => self.directory.sync_all(),
        }
    }

    /// Create `name` with `bytes`: all of them or no entry, and never in
    /// the place of an entry that exists (the link refuses it).
    fn publish(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        unsafe extern "C" fn link(
            from_directory: libc::c_int,
            from: *const libc::c_char,
            to_directory: libc::c_int,
            to: *const libc::c_char,
        ) -> libc::c_int {
            // SAFETY: the caller passes valid descriptors and names.
            unsafe { libc::linkat(from_directory, from, to_directory, to, 0) }
        }
        self.finish(name, bytes, link)
    }

    /// Replace `name` with `bytes`: the earlier content or all of the new.
    fn replace(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        self.finish(name, bytes, libc::renameat)
    }

    /// Sync the file `name` and the directory.
    fn sync(&self, name: &str) -> io::Result<()> {
        openat(&self.directory, &Self::name(name)?, libc::O_RDONLY, 0)?.sync_all()?;
        self.directory.sync_all()
    }

    /// Remove `name` and its staged name, and sync the directory.
    fn remove(&self, name: &str) -> io::Result<()> {
        self.unlink(&Self::name(name)?)?;
        self.unlink(&Self::name(&format!("{name}.next"))?)?;
        self.directory.sync_all()
    }
}

#[cfg(test)]
#[path = "provision_exec_tests.rs"]
mod tests;
