//! First provisioning of a new volume (`maki-attach provision`): the pure
//! part. `maki-attach attach` mounts an existing XFS filesystem on an
//! existing logical volume, and a new Maki volume exports an empty device,
//! so its PV, VG, LV and filesystem are created once, and their identities
//! written into the root-owned attach configuration.
//!
//! This module holds what needs no host: the request, the record of a run
//! (what a later run continues from), the commands a run executes, the plan
//! that lists them and the attach configuration a finished run writes. The
//! Linux executor is `exec::provision`.

use serde::{Deserialize, Serialize};

use crate::config::{self, ConfigError};
use crate::plan::{AttachRequest, MOUNT_OPTIONS, SENTINEL_FILE};

/// The version of [`Record`] this helper writes and continues from.
pub const RECORD_VERSION: u32 = 1;

/// What every connection identifier of a provisioning run starts with. The
/// rest is a UUID, so the identifier never has the form of an attach
/// record's (`maki-<uuid>`, [`config::check_raw_identifier`]).
pub const CONNECTION_PREFIX: &str = "maki-provision-";

/// `/etc/maki/attach`: the attach configurations and, during a run, its
/// record.
pub const ATTACH_DIRECTORY: &str = "/etc/maki/attach";

/// The volume configuration the daemon unit reads, which `maki volume
/// inspect` is given to learn the volume's UUID.
pub fn volume_config_path(volume: &str) -> String {
    format!("/etc/maki/volumes/{volume}.toml")
}

/// The file name of the run's record in [`ATTACH_DIRECTORY`].
pub fn record_name(volume: &str) -> String {
    format!("{volume}.provision")
}

/// The file name of the attach configuration in [`ATTACH_DIRECTORY`].
pub fn config_name(volume: &str) -> String {
    format!("{volume}.toml")
}

/// The record of the Bash procedure earlier releases documented. A host that
/// still has one is in the middle of that procedure, which this command
/// does not continue.
pub fn earlier_record_name(volume: &str) -> String {
    format!("{volume}.bootstrap")
}

/// The daemon unit of `volume`.
pub fn daemon_unit(volume: &str) -> String {
    format!("maki@{volume}.service")
}

/// What `maki-attach provision` was asked for, validated like an attach
/// request ([`config::AttachConfig::into_request`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionRequest {
    pub volume: String,
    /// `--uuid`; without it the UUID is read with `maki volume inspect`.
    pub volume_uuid: Option<String>,
    pub socket: String,
    /// `--nbd-device`; without it a free device is allocated.
    pub nbd_device: Option<String>,
    pub block_size: u32,
    pub vg: String,
    pub lv: String,
    /// `--size-bytes`; without it the logical volume takes the whole VG.
    pub lv_bytes: Option<u64>,
    pub mountpoint: String,
}

impl ProvisionRequest {
    /// The request for `attach`, the validated attach request of the
    /// volume's defaults and the command's options, with the volume UUID
    /// the command was given and the logical volume's size.
    pub fn new(
        attach: &AttachRequest,
        volume_uuid: Option<String>,
        lv_bytes: Option<u64>,
    ) -> Result<Self, String> {
        if let Some(bytes) = lv_bytes {
            // LVM refuses a byte size that is not sector aligned.
            if bytes == 0 || bytes % 512 != 0 {
                return Err(format!(
                    "--size-bytes {bytes} is not a multiple of 512 greater than 0; LVM refuses \
                     unaligned byte sizes"
                ));
            }
        }
        if let Some(uuid) = &volume_uuid {
            config::check_uuid("--uuid", uuid).map_err(|_| "--uuid is not a hyphenated UUID")?;
        }
        Ok(Self {
            volume: attach.volume.clone(),
            volume_uuid,
            socket: attach.nbd_socket.clone(),
            nbd_device: Some(attach.nbd_device.clone())
                .filter(|device| device != crate::plan::AUTO_NBD_DEVICE),
            block_size: attach.device_block_size,
            vg: attach.vg_name.clone(),
            lv: attach.lv_name.clone(),
            lv_bytes,
            mountpoint: attach.mountpoint.clone(),
        })
    }

    /// `/dev/<vg>/<lv>`.
    pub fn lv_path(&self) -> String {
        format!("/dev/{}/{}", self.vg, self.lv)
    }
}

/// What a run has done, written before its first change to the host and
/// again after each identity it reads: the only copy of the connection
/// identifier and of what the run created, which a later run continues
/// from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub version: u32,
    pub volume: String,
    pub volume_uuid: String,
    pub socket: String,
    pub device: String,
    pub block_size: u32,
    pub vg: String,
    pub lv: String,
    pub lv_bytes: Option<u64>,
    pub mountpoint: String,
    /// The backend identifier of the run's connection of the raw export.
    pub connection_id: String,
    /// The boot the run started in: a restart ends its connection.
    pub boot_id: String,
    /// The export's size, once the run has connected it.
    pub export_bytes: Option<u64>,
    /// Set before the first command that writes to the export.
    pub wrote: bool,
    pub pv_uuid: Option<String>,
    pub vg_uuid: Option<String>,
    pub lv_uuid: Option<String>,
    pub fs_uuid: Option<String>,
    /// The filesystem holds the volume's sentinel: the layout is complete.
    pub sentinel: bool,
}

impl Record {
    /// The record of a run that has not changed the host yet.
    pub fn new(
        request: &ProvisionRequest,
        volume_uuid: String,
        device: String,
        nonce: &str,
        boot_id: String,
    ) -> Self {
        Self {
            version: RECORD_VERSION,
            volume: request.volume.clone(),
            volume_uuid,
            socket: request.socket.clone(),
            device,
            block_size: request.block_size,
            vg: request.vg.clone(),
            lv: request.lv.clone(),
            lv_bytes: request.lv_bytes,
            mountpoint: request.mountpoint.clone(),
            connection_id: format!("{CONNECTION_PREFIX}{nonce}"),
            boot_id,
            export_bytes: None,
            wrote: false,
            pv_uuid: None,
            vg_uuid: None,
            lv_uuid: None,
            fs_uuid: None,
            sentinel: false,
        }
    }

    /// The record as stored: one JSON document and a line end.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(self).expect("a record of plain values encodes");
        bytes.push(b'\n');
        bytes
    }

    /// Read a stored record of `volume`. One that does not decode, is of
    /// another version or volume, or holds a value this helper never writes
    /// is refused whole: nothing is acted on that the record does not prove.
    pub fn decode(volume: &str, bytes: &[u8]) -> Result<Self, String> {
        let record: Self = serde_json::from_slice(bytes).map_err(|_| {
            "it is not a record this helper wrote (it is empty, cut short or changed)"
        })?;
        record.validate(volume)?;
        Ok(record)
    }

    fn validate(&self, volume: &str) -> Result<(), String> {
        let invalid = |error: ConfigError| error.to_string();
        if self.version != RECORD_VERSION {
            return Err(format!(
                "it has version {}, and this helper continues version {RECORD_VERSION}",
                self.version
            ));
        }
        if self.volume != volume {
            return Err(format!("it is the record of volume {:?}", self.volume));
        }
        config::check_volume_name(&self.volume).map_err(invalid)?;
        config::check_uuid("volume_uuid", &self.volume_uuid).map_err(invalid)?;
        config::check_uuid("boot_id", &self.boot_id).map_err(invalid)?;
        let nonce = self
            .connection_id
            .strip_prefix(CONNECTION_PREFIX)
            .ok_or("its connection identifier is not a provisioning run's")?;
        config::check_uuid("connection_id", nonce).map_err(invalid)?;
        config::check_raw_identifier(&self.connection_id).map_err(invalid)?;
        if crate::probe::nbd_index(&self.device).is_none() {
            return Err("its device is not a canonical /dev/nbdN".into());
        }
        config::check_abs_path("socket", &self.socket).map_err(invalid)?;
        config::check_abs_path("mountpoint", &self.mountpoint).map_err(invalid)?;
        config::check_lvm_name("vg", &self.vg).map_err(invalid)?;
        config::check_lvm_name("lv", &self.lv).map_err(invalid)?;
        config::check_device_block_size("block_size", self.block_size).map_err(invalid)?;
        let lvm = [&self.pv_uuid, &self.vg_uuid, &self.lv_uuid];
        for uuid in lvm.into_iter().flatten() {
            config::check_lvm_uuid("LVM UUID", uuid).map_err(invalid)?;
        }
        if let Some(uuid) = &self.fs_uuid {
            config::check_uuid("fs_uuid", uuid).map_err(invalid)?;
            if lvm.iter().any(|uuid| uuid.is_none()) {
                return Err("it names a filesystem without all three LVM UUIDs".into());
            }
        }
        if self.sentinel && self.fs_uuid.is_none() {
            return Err("it names a sentinel without a filesystem".into());
        }
        if lvm.iter().any(|uuid| uuid.is_some()) && !(self.wrote && self.export_bytes.is_some()) {
            return Err("it names LVM identities of an export it never connected".into());
        }
        Ok(())
    }

    /// Why this record is not the record of a run of `request`: the first
    /// value that differs. A later run must have the options that made the
    /// record; an option it leaves out (`--uuid`, `--nbd-device`) takes the
    /// record's value.
    pub fn differs_from(&self, request: &ProvisionRequest) -> Option<String> {
        let lv_bytes = |bytes: Option<u64>| match bytes {
            Some(bytes) => bytes.to_string(),
            None => "the whole volume group".into(),
        };
        let pairs = [
            ("--socket", self.socket.clone(), request.socket.clone()),
            (
                "--block-size",
                self.block_size.to_string(),
                request.block_size.to_string(),
            ),
            ("--vg", self.vg.clone(), request.vg.clone()),
            ("--lv", self.lv.clone(), request.lv.clone()),
            (
                "--size-bytes",
                lv_bytes(self.lv_bytes),
                lv_bytes(request.lv_bytes),
            ),
            (
                "--mountpoint",
                self.mountpoint.clone(),
                request.mountpoint.clone(),
            ),
            (
                "--nbd-device",
                self.device.clone(),
                request.nbd_device.clone().unwrap_or(self.device.clone()),
            ),
            (
                "--uuid",
                self.volume_uuid.clone(),
                request
                    .volume_uuid
                    .clone()
                    .unwrap_or(self.volume_uuid.clone()),
            ),
        ];
        pairs
            .into_iter()
            .find(|(_, recorded, requested)| recorded != requested)
            .map(|(option, recorded, requested)| {
                format!("it was made with {option} {recorded}, and this run has {requested}")
            })
    }

    /// `/dev/<vg>/<lv>`.
    pub fn lv_path(&self) -> String {
        format!("/dev/{}/{}", self.vg, self.lv)
    }

    /// The device-mapper UUID of the logical volume, once both LVM UUIDs
    /// are read: `LVM-` and the two without their hyphens.
    pub fn mapping_uuid(&self) -> Option<String> {
        Some(format!(
            "{}{}",
            mapping_prefix(self.vg_uuid.as_deref()?),
            self.lv_uuid.as_deref()?.replace('-', "")
        ))
    }

    /// The attach configuration of the finished layout, or none while the
    /// record does not name all of it.
    pub fn attach_configuration(&self) -> Option<String> {
        if !self.sentinel {
            return None;
        }
        let mut text = format!(
            "# Written by `maki-attach provision`, which created this layout.\n\
             volume_uuid = {}\n",
            toml_string(&self.volume_uuid)
        );
        if self.socket != default_socket(&self.volume) {
            text += &format!("nbd_socket = {}\n", toml_string(&self.socket));
        }
        text += &format!(
            "device_block_size = {}\n\
             vg_name = {}\n\
             lv_name = {}\n\
             mountpoint = {}\n\
             fs_uuid = {}\n\
             init_sentinel = false\n\
             \n\
             [lvm_identity]\n\
             pv_uuids = [{}]\n\
             vg_uuid = {}\n\
             lv_uuid = {}\n",
            self.block_size,
            toml_string(&self.vg),
            toml_string(&self.lv),
            toml_string(&self.mountpoint),
            toml_string(self.fs_uuid.as_deref()?),
            toml_string(self.pv_uuid.as_deref()?),
            toml_string(self.vg_uuid.as_deref()?),
            toml_string(self.lv_uuid.as_deref()?),
        );
        Some(text)
    }
}

/// The socket an attach configuration without `nbd_socket` means.
fn default_socket(volume: &str) -> String {
    format!("/run/maki/{volume}/nbd.sock")
}

/// What the device-mapper UUID of every mapping of the VG `vg_uuid` starts
/// with.
pub fn mapping_prefix(vg_uuid: &str) -> String {
    format!("LVM-{}", vg_uuid.replace('-', ""))
}

/// A TOML basic string of `value`.
fn toml_string(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            control if control.is_control() => {
                quoted.push_str(&format!("\\u{:04X}", u32::from(control)))
            }
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

/// An external command of a run: the program and its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    pub program: &'static str,
    pub arguments: Vec<String>,
}

impl Invocation {
    fn new(program: &'static str, arguments: &[&str]) -> Self {
        Self {
            program,
            arguments: arguments.iter().map(|&argument| argument.into()).collect(),
        }
    }

    /// The program's name without its directory, for messages.
    pub fn name(&self) -> &'static str {
        self.program.rsplit('/').next().unwrap_or(self.program)
    }
}

impl std::fmt::Display for Invocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())?;
        for argument in &self.arguments {
            write!(f, " {argument}")?;
        }
        Ok(())
    }
}

/// The commands of a run. Every LVM command that acts on the export takes
/// `--devices` with that one device: by name alone LVM looks for a VG on
/// every device its own scan admits (AUD-118).
pub mod commands {
    use super::Invocation;

    /// By absolute path, as the failed-start hook runs it.
    pub const SYSTEMCTL: &str = "/usr/bin/systemctl";

    pub fn inspect(volume_config: &str) -> Invocation {
        Invocation::new("maki", &["volume", "inspect", volume_config])
    }

    pub fn start(unit: &str) -> Invocation {
        Invocation::new(SYSTEMCTL, &["start", unit])
    }

    pub fn stop(unit: &str) -> Invocation {
        Invocation::new(SYSTEMCTL, &["stop", unit])
    }

    /// The unit's `ActiveState`, alone on a line.
    pub fn daemon_state(unit: &str) -> Invocation {
        Invocation::new(
            SYSTEMCTL,
            &["show", "--property", "ActiveState", "--value", unit],
        )
    }

    /// Every VG name the host's own LVM scan shows.
    pub fn volume_groups() -> Invocation {
        Invocation::new("vgs", &["--readonly", "--noheadings", "-o", "vg_name"])
    }

    /// The signatures on the device; nothing is erased.
    pub fn signatures(device: &str) -> Invocation {
        Invocation::new(
            "wipefs",
            &["--no-act", "--noheadings", "--output", "TYPE", device],
        )
    }

    pub fn pvcreate(device: &str) -> Invocation {
        Invocation::new("pvcreate", &["--devices", device, device])
    }

    /// Only maki-attach activates this VG: LVM's own autoactivation skips
    /// it.
    pub fn vgcreate(device: &str, vg: &str) -> Invocation {
        Invocation::new(
            "vgcreate",
            &["--devices", device, "--setautoactivation", "n", vg, device],
        )
    }

    pub fn lvcreate(device: &str, vg: &str, lv: &str, bytes: Option<u64>) -> Invocation {
        let size = match bytes {
            Some(bytes) => ["-L".to_string(), format!("{bytes}b")],
            None => ["-l".to_string(), "100%FREE".to_string()],
        };
        Invocation::new(
            "lvcreate",
            &[
                "--devices",
                device,
                "--type",
                "linear",
                &size[0],
                &size[1],
                "-n",
                lv,
                vg,
            ],
        )
    }

    fn report(program: &'static str, device: &str, field: &str, object: &str) -> Invocation {
        Invocation::new(
            program,
            &[
                "--readonly",
                "--devices",
                device,
                "--noheadings",
                "-o",
                field,
                object,
            ],
        )
    }

    pub fn pv_uuid(device: &str) -> Invocation {
        report("pvs", device, "pv_uuid", device)
    }

    pub fn vg_uuid(device: &str, vg: &str) -> Invocation {
        report("vgs", device, "vg_uuid", vg)
    }

    pub fn lv_uuid(device: &str, vg: &str, lv: &str) -> Invocation {
        report("lvs", device, "lv_uuid", &format!("{vg}/{lv}"))
    }

    /// Never with force: a device that holds a filesystem is refused.
    pub fn mkfs(lv_device: &str) -> Invocation {
        Invocation::new("mkfs.xfs", &[lv_device])
    }

    pub fn fs_uuid(lv_device: &str) -> Invocation {
        Invocation::new(
            "blkid",
            &[
                "--probe",
                "--cache-file",
                "/dev/null",
                "--match-tag",
                "UUID",
                "--output",
                "value",
                lv_device,
            ],
        )
    }

    pub fn deactivate(device: &str, vg: &str) -> Invocation {
        Invocation::new("vgchange", &["--devices", device, "-an", vg])
    }
}

/// The smallest filesystem `mkfs.xfs` makes (xfsprogs 5.19 and later refuse
/// a smaller one: "Filesystem must be larger than 300MB").
pub const XFS_MIN_BYTES: u64 = 300 << 20;

/// LVM's default extent size, and the room its metadata takes at the start
/// of a physical volume (the default data alignment).
const LVM_EXTENT_BYTES: u64 = 4 << 20;
const LVM_METADATA_BYTES: u64 = 1 << 20;

/// The smallest export whose volume group holds an XFS filesystem.
pub const SMALLEST_EXPORT_BYTES: u64 = XFS_MIN_BYTES + LVM_METADATA_BYTES;

/// The largest logical volume a new volume group on one physical volume of
/// `export_bytes` holds with LVM's defaults: whole extents after the
/// metadata.
pub fn largest_lv_bytes(export_bytes: u64) -> u64 {
    export_bytes.saturating_sub(LVM_METADATA_BYTES) / LVM_EXTENT_BYTES * LVM_EXTENT_BYTES
}

/// The size LVM gives a logical volume asked for with `bytes`: rounded up
/// to whole extents.
pub fn allocated_lv_bytes(bytes: u64) -> u64 {
    bytes
        .div_ceil(LVM_EXTENT_BYTES)
        .saturating_mul(LVM_EXTENT_BYTES)
}

/// What a run of `request` does, for `--plan`: nothing is read or changed.
pub fn plan(request: &ProvisionRequest) -> String {
    let volume = &request.volume;
    let device = request.nbd_device.as_deref().unwrap_or("/dev/nbd<auto>");
    let lv_device = request.lv_path();
    let unit = daemon_unit(volume);
    let record = format!("{ATTACH_DIRECTORY}/{}", record_name(volume));
    let attach_config = format!("{ATTACH_DIRECTORY}/{}", config_name(volume));
    let uuid = match &request.volume_uuid {
        Some(uuid) => format!("use the volume UUID {uuid}"),
        None => format!(
            "read the volume UUID: {}",
            commands::inspect(&volume_config_path(volume))
        ),
    };
    let connect = crate::plan::PlannedStep::NbdConnect {
        socket: request.socket.clone(),
        device: device.into(),
        block_size: request.block_size,
    }
    .executed_with(&format!("{CONNECTION_PREFIX}<generated-uuid>"));
    let steps = [
        format!(
            "under the attach lock, refuse unless {attach_config}, the mountpoint {} (or an \
             empty root-owned directory there, below directories of root that only root can \
             write to), {lv_device}, the VG name {} and {device} are unused and volume {volume} \
             has no attach record ({})",
            request.mountpoint,
            request.vg,
            commands::volume_groups()
        ),
        uuid,
        format!(
            "refuse unless {unit} is not running: {}",
            commands::daemon_state(&unit)
        ),
        format!("record the run in {record}, before the first change to the host"),
        commands::start(&unit).to_string(),
        connect,
        format!(
            "stop, with nothing written, unless the export holds the logical volume ({}) and \
             that is at least {} MiB, the smallest XFS `mkfs.xfs` makes",
            match request.lv_bytes {
                Some(bytes) => format!("{bytes} bytes"),
                None => "all of the volume group".into(),
            },
            XFS_MIN_BYTES >> 20
        ),
        format!(
            "refuse an export that holds any signature: {}",
            commands::signatures(device)
        ),
        commands::pvcreate(device).to_string(),
        commands::vgcreate(device, &request.vg).to_string(),
        commands::lvcreate(device, &request.vg, &request.lv, request.lv_bytes).to_string(),
        format!(
            "read the PV, VG and LV UUIDs and require {lv_device} to be the mapping of exactly \
             that VG and LV on {device} alone"
        ),
        format!("{} (never with force)", commands::mkfs(&lv_device)),
        format!(
            "mount it on {} ({MOUNT_OPTIONS}), write the volume UUID to {SENTINEL_FILE} and \
             unmount",
            request.mountpoint
        ),
        commands::deactivate(device, &request.vg).to_string(),
        format!("disconnect {device}, only while it shows this run's connection"),
        commands::stop(&unit).to_string(),
        format!(
            "write {attach_config} (root, 0600) with the volume, filesystem and LVM UUIDs and \
             init_sentinel = false, then remove {record}"
        ),
    ];
    let mut text = format!(
        "# provision volume {volume}: create its LVM layout and XFS filesystem once, then write \
         {attach_config}\n"
    );
    for (index, step) in steps.iter().enumerate() {
        text += &format!("{}. {step}\n", index + 1);
    }
    text
}

#[cfg(test)]
#[path = "provision_tests.rs"]
pub(crate) mod tests;
