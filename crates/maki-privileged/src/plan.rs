//! Deterministic operation plans for the privileged helper (SPEC §6).
//! Plans are pure data: auditable, testable, and rendered before execution.
//!
//! Review M-016: an attach may leave the NBD device unassigned
//! ([`AUTO_NBD_DEVICE`]); the executor allocates a free device under the
//! attach lock and binds it into the plan before running it. Every plan can
//! be rolled back: [`rollback_steps`] derives the compensating steps for the
//! prefix that already ran, in reverse order.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Placeholder for "allocate a free `/dev/nbdN` at execution time".
pub const AUTO_NBD_DEVICE: &str = "/dev/nbd<auto>";

/// Administrator-pinned LVM identity for a production attachment. PV UUIDs
/// are stored in sorted order so configuration order does not change the
/// trusted attachment identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LvmIdentityPins {
    pub pv_uuids: Vec<String>,
    pub vg_uuid: String,
    pub lv_uuid: String,
}

/// Name of the sentinel file the mount guard reads (SPEC §39).
pub const SENTINEL_FILE: &str = ".maki-sentinel";

/// Mount options of the volume's XFS filesystem. Its contents come from the
/// unprivileged daemon and an untrusted provider, so setuid bits and device
/// nodes in it are never honoured (R5-002).
pub const MOUNT_OPTIONS: &str = "noatime,nosuid,nodev";

#[derive(Debug, Clone)]
pub struct AttachRequest {
    pub volume: String,
    pub nbd_socket: String,
    /// A concrete `/dev/nbdN`, or [`AUTO_NBD_DEVICE`].
    pub nbd_device: String,
    pub device_block_size: u32,
    pub vg_name: String,
    pub lv_name: String,
    /// Exact PV/VG/target-LV identity required before LVM activation.
    pub lvm_identity: Option<LvmIdentityPins>,
    pub mountpoint: String,
    /// The Maki volume UUID the mounted filesystem's sentinel must carry.
    pub volume_uuid: String,
    /// Expected XFS filesystem UUID (`None` = not pinned).
    pub fs_uuid: Option<String>,
    /// Write the sentinel if the filesystem has none yet (first boot).
    pub init_sentinel: bool,
}

#[derive(Debug, Clone)]
pub struct GrowRequest {
    pub volume: String,
    /// A concrete device pin, or AUTO_NBD_DEVICE to use the attachment record.
    pub nbd_device: String,
    /// The Maki volume UUID and NBD socket of the attachment being grown;
    /// carried so the executor can verify the grow against the trusted
    /// attach record before running LVM/XFS commands (BUG-018).
    pub volume_uuid: String,
    pub nbd_socket: String,
    pub vg_name: String,
    pub lv_name: String,
    pub lvm_identity: Option<LvmIdentityPins>,
    /// Absolute minimum LV size; reuse the same target when retrying.
    pub target_bytes: u64,
    /// Optional expected XFS UUID, checked before each growth operation.
    pub fs_uuid: Option<String>,
    pub mountpoint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlannedStep {
    ModprobeNbd,
    NbdConnect {
        socket: String,
        device: String,
        block_size: u32,
    },
    /// `blockdev --setbsz`. The device's logical block size is the one the
    /// connect sends (`NBD_ATTR_BLOCK_SIZE_BYTES`); the soft block size this
    /// sets is the open device's and does not outlive `blockdev`. The step
    /// is also the helper's first open of the device after the connect,
    /// which may be what makes the kernel scan its partition table before
    /// the LVM preflight reads the partitions from sysfs: it stays until a
    /// real kernel shows whether the partitions are there without it.
    SetBlockSize {
        device: String,
        block_size: u32,
    },
    LvmActivate {
        vg_name: String,
    },
    LvmDeactivate {
        vg_name: String,
    },
    /// Probe the activated LV before mount can perform filesystem recovery.
    /// XFS is always required; an optional configured UUID pins its identity.
    VerifyFilesystemIdentity {
        device: String,
        fs_uuid: Option<String>,
    },
    MountXfs {
        device: String,
        mountpoint: String,
    },
    /// Prove the filesystem just mounted lives on `nbd_device` and nothing
    /// else, before anything is written to it (F02).
    VerifyMountDevice {
        mountpoint: String,
        nbd_device: String,
    },
    /// Create `<mountpoint>/.maki-sentinel` holding the volume UUID if it
    /// does not exist yet; never overwrite a different value.
    WriteSentinel {
        mountpoint: String,
        volume_uuid: String,
    },
    VerifyMountIdentity {
        mountpoint: String,
        volume_uuid: String,
        fs_uuid: Option<String>,
        nbd_device: String,
    },
    Umount {
        mountpoint: String,
    },
    NbdDisconnect {
        device: String,
    },
    LvExtend {
        nbd_device: String,
        vg_name: String,
        lv_name: String,
        target_bytes: u64,
    },
    XfsGrowfs {
        mountpoint: String,
    },
}

impl PlannedStep {
    pub fn kind(&self) -> &'static str {
        match self {
            PlannedStep::ModprobeNbd => "modprobe-nbd",
            PlannedStep::NbdConnect { .. } => "nbd-connect",
            PlannedStep::SetBlockSize { .. } => "set-block-size",
            PlannedStep::LvmActivate { .. } => "lvm-activate",
            PlannedStep::LvmDeactivate { .. } => "lvm-deactivate",
            PlannedStep::VerifyFilesystemIdentity { .. } => "verify-filesystem-identity",
            PlannedStep::MountXfs { .. } => "mount-xfs",
            PlannedStep::VerifyMountDevice { .. } => "verify-mount-device",
            PlannedStep::WriteSentinel { .. } => "write-sentinel",
            PlannedStep::VerifyMountIdentity { .. } => "verify-mount-identity",
            PlannedStep::Umount { .. } => "umount",
            PlannedStep::NbdDisconnect { .. } => "nbd-disconnect",
            PlannedStep::LvExtend { .. } => "lvextend",
            PlannedStep::XfsGrowfs { .. } => "xfs-growfs",
        }
    }

    /// Replace the auto-allocation placeholder with a concrete device.
    fn bind_device(&mut self, device: &str) {
        let fields: [&mut String; 1] = match self {
            PlannedStep::NbdConnect { device: d, .. }
            | PlannedStep::SetBlockSize { device: d, .. }
            | PlannedStep::NbdDisconnect { device: d }
            | PlannedStep::VerifyMountDevice { nbd_device: d, .. }
            | PlannedStep::VerifyMountIdentity { nbd_device: d, .. } => [d],
            _ => return,
        };
        for field in fields {
            if field == AUTO_NBD_DEVICE {
                *field = device.to_string();
            }
        }
    }

    /// Replace the device `from` with `to` wherever the step names it.
    fn rebind_device(&mut self, from: &str, to: &str) {
        match self {
            PlannedStep::NbdConnect { device, .. }
            | PlannedStep::SetBlockSize { device, .. }
            | PlannedStep::NbdDisconnect { device }
            | PlannedStep::VerifyMountDevice {
                nbd_device: device, ..
            }
            | PlannedStep::VerifyMountIdentity {
                nbd_device: device, ..
            } if device == from => *device = to.to_string(),
            _ => {}
        }
    }

    /// The step as its execution reports it. A plan cannot know the backend
    /// identifier of a connect, which is made for each attach, and prints a
    /// placeholder in its place; an executed connect names the `identifier`
    /// it sends. Every other step reads as its plan line.
    pub fn executed_with(&self, identifier: &str) -> String {
        match self {
            PlannedStep::NbdConnect {
                socket,
                device,
                block_size,
            } => connect_line(socket, device, *block_size, identifier),
            other => other.to_string(),
        }
    }
}

/// What a plan prints where a connect's backend identifier will be.
const GENERATED_IDENTIFIER: &str = "<generated-connection-uuid>";

/// The line of a connect step that sends `identifier`.
fn connect_line(socket: &str, device: &str, block_size: u32, identifier: &str) -> String {
    format!(
        "connect {} to {} over netlink (block size {block_size}, backend identifier \
         '{identifier}'; the export must advertise FLUSH and FUA)",
        shell_word(device.strip_prefix("/dev/").unwrap_or(device)),
        shell_word(socket)
    )
}

/// Render one argument in command-shaped plan output, preserving simple paths.
fn shell_word(word: &str) -> std::borrow::Cow<'_, str> {
    if !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_+-.,/@%:=".contains(&b))
    {
        word.into()
    } else {
        format!("'{}'", word.replace(char::from(39), "'\\''")).into()
    }
}

impl fmt::Display for PlannedStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlannedStep::ModprobeNbd => write!(f, "modprobe nbd"),
            PlannedStep::NbdConnect {
                socket,
                device,
                block_size,
            } => f.write_str(&connect_line(
                socket,
                device,
                *block_size,
                GENERATED_IDENTIFIER,
            )),
            PlannedStep::SetBlockSize { device, block_size } => {
                write!(f, "blockdev --setbsz {block_size} {}", shell_word(device))
            }
            PlannedStep::LvmActivate { vg_name } => write!(f,
                "preflight all PVs of {vg_name}; activate by verified VG UUID with verified devices and complete mode"),
            PlannedStep::LvmDeactivate { vg_name } => write!(
                f,
                "vgchange -an {vg_name}, on the recorded PVs only and by the recorded VG UUID \
                 where the record names one"
            ),
            PlannedStep::VerifyFilesystemIdentity { device, fs_uuid } => write!(
                f,
                "verify XFS identity on {device} before mount (fs uuid {})",
                fs_uuid.as_deref().unwrap_or("unpinned")
            ),
            PlannedStep::MountXfs { device, mountpoint } => {
                write!(f, "mount -t xfs -o {MOUNT_OPTIONS} {} {}", shell_word(device), shell_word(mountpoint))
            }
            PlannedStep::VerifyMountDevice {
                mountpoint,
                nbd_device,
            } => write!(
                f,
                "verify the filesystem at {mountpoint} is stored only on {nbd_device}"
            ),
            PlannedStep::WriteSentinel {
                mountpoint,
                volume_uuid,
            } => write!(
                f,
                "write sentinel {mountpoint}/{SENTINEL_FILE} = {volume_uuid} (create if absent, rewrite and sync a matching UUID, refuse a different UUID)"
            ),
            PlannedStep::VerifyMountIdentity {
                mountpoint,
                volume_uuid,
                fs_uuid,
                nbd_device,
            } => write!(
                f,
                "verify mount identity at {mountpoint} (volume {volume_uuid}, fs uuid {}, nbd {nbd_device})",
                fs_uuid.as_deref().unwrap_or("unpinned")
            ),
            PlannedStep::Umount { mountpoint } => write!(f, "umount {}", shell_word(mountpoint)),
            PlannedStep::NbdDisconnect { device } => write!(
                f,
                "disconnect {} over netlink",
                shell_word(device.strip_prefix("/dev/").unwrap_or(device))
            ),
            PlannedStep::LvExtend {
                vg_name,
                lv_name,
                target_bytes,
                ..
            } => write!(
                f,
                "lvextend -L {target_bytes}b {vg_name}/{lv_name}, on the recorded PVs only"
            ),
            PlannedStep::XfsGrowfs { mountpoint } => write!(f, "xfs_growfs {}", shell_word(mountpoint)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub description: String,
    /// The volume the plan is for (names the bound-device record).
    pub volume: String,
    /// Expected configuration identity for attach/detach. The executor
    /// compares this to the trusted record before any detach step runs.
    pub attachment: Option<AttachmentIdentity>,
    pub steps: Vec<PlannedStep>,
}

#[derive(Debug, Clone, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentIdentity {
    pub volume_uuid: String,
    pub nbd_socket: String,
    pub mountpoint: String,
    pub vg_name: String,
    pub lv_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lvm_identity: Option<LvmIdentityPins>,
}

impl PartialEq for AttachmentIdentity {
    fn eq(&self, other: &Self) -> bool {
        // Config and trusted records validate this hexadecimal UUID. Keep
        // old record spellings compatible without folding LVM's distinct,
        // case-sensitive alphanumeric identifiers or filesystem paths.
        self.volume_uuid.eq_ignore_ascii_case(&other.volume_uuid)
            && self.nbd_socket == other.nbd_socket
            && self.mountpoint == other.mountpoint
            && self.vg_name == other.vg_name
            && self.lv_name == other.lv_name
            && self.lvm_identity == other.lvm_identity
    }
}

impl AttachmentIdentity {
    /// The settings in which `self`, configured, names another attachment
    /// than `recorded`, by their names in the attach configuration file and
    /// in its order. Values are never named: a refusal reaches logs, and
    /// the operator has both sides to compare.
    pub fn differences(&self, recorded: &Self) -> Vec<&'static str> {
        [
            (
                "volume_uuid",
                self.volume_uuid.eq_ignore_ascii_case(&recorded.volume_uuid),
            ),
            ("nbd_socket", self.nbd_socket == recorded.nbd_socket),
            ("vg_name", self.vg_name == recorded.vg_name),
            ("lv_name", self.lv_name == recorded.lv_name),
            ("lvm_identity", self.lvm_identity == recorded.lvm_identity),
            ("mountpoint", self.mountpoint == recorded.mountpoint),
        ]
        .into_iter()
        .filter_map(|(name, same)| (!same).then_some(name))
        .collect()
    }
}

impl From<&AttachRequest> for AttachmentIdentity {
    fn from(request: &AttachRequest) -> Self {
        Self {
            volume_uuid: request.volume_uuid.clone(),
            nbd_socket: request.nbd_socket.clone(),
            mountpoint: request.mountpoint.clone(),
            vg_name: request.vg_name.clone(),
            lv_name: request.lv_name.clone(),
            lvm_identity: request.lvm_identity.clone(),
        }
    }
}

impl From<&GrowRequest> for AttachmentIdentity {
    fn from(request: &GrowRequest) -> Self {
        Self {
            volume_uuid: request.volume_uuid.clone(),
            nbd_socket: request.nbd_socket.clone(),
            mountpoint: request.mountpoint.clone(),
            vg_name: request.vg_name.clone(),
            lv_name: request.lv_name.clone(),
            lvm_identity: request.lvm_identity.clone(),
        }
    }
}

impl Plan {
    /// True when the plan would disconnect a device it never connected and
    /// does not know: a detach with the device still on `auto` and no
    /// record from the attach. Allocating "a free device" here would
    /// disconnect the wrong one (O-02); the executor refuses such a plan.
    pub fn unresolved_disconnect(&self) -> bool {
        let connects = self
            .steps
            .iter()
            .any(|s| matches!(s, PlannedStep::NbdConnect { .. }));
        !connects
            && self.steps.iter().any(
                |s| matches!(s, PlannedStep::NbdDisconnect { device } if device == AUTO_NBD_DEVICE),
            )
    }

    /// True if any step still refers to [`AUTO_NBD_DEVICE`].
    pub fn needs_device_allocation(&self) -> bool {
        self.steps.iter().any(|s| {
            matches!(
                s,
                PlannedStep::NbdConnect { device, .. }
                | PlannedStep::SetBlockSize { device, .. }
                | PlannedStep::NbdDisconnect { device }
                | PlannedStep::VerifyMountDevice { nbd_device: device, .. }
                | PlannedStep::VerifyMountIdentity { nbd_device: device, .. }
                if device == AUTO_NBD_DEVICE
            )
        })
    }

    /// Bind an allocated device into every placeholder.
    pub fn bind_device(&mut self, device: &str) {
        for step in &mut self.steps {
            step.bind_device(device);
        }
    }

    /// Move a plan bound to the allocated device `from` to the device `to`:
    /// an attach gives up a device the kernel keeps refusing as busy.
    pub fn rebind_device(&mut self, from: &str, to: &str) {
        for step in &mut self.steps {
            step.rebind_device(from, to);
        }
    }
}

impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "# {}", self.description)?;
        for (i, step) in self.steps.iter().enumerate() {
            writeln!(f, "{}. {}", i + 1, step)?;
        }
        Ok(())
    }
}

pub fn plan_attach(request: &AttachRequest) -> Plan {
    let mut steps = vec![
        PlannedStep::ModprobeNbd,
        PlannedStep::NbdConnect {
            socket: request.nbd_socket.clone(),
            device: request.nbd_device.clone(),
            block_size: request.device_block_size,
        },
        PlannedStep::SetBlockSize {
            device: request.nbd_device.clone(),
            block_size: request.device_block_size,
        },
        PlannedStep::LvmActivate {
            vg_name: request.vg_name.clone(),
        },
        PlannedStep::VerifyFilesystemIdentity {
            device: format!("/dev/{}/{}", request.vg_name, request.lv_name),
            fs_uuid: request.fs_uuid.clone(),
        },
        PlannedStep::MountXfs {
            device: format!("/dev/{}/{}", request.vg_name, request.lv_name),
            mountpoint: request.mountpoint.clone(),
        },
        // Before the sentinel or the probe touch the filesystem: it must
        // be on the device this plan connected, and only on it (F02).
        PlannedStep::VerifyMountDevice {
            mountpoint: request.mountpoint.clone(),
            nbd_device: request.nbd_device.clone(),
        },
    ];
    if request.init_sentinel {
        steps.push(PlannedStep::WriteSentinel {
            mountpoint: request.mountpoint.clone(),
            volume_uuid: request.volume_uuid.clone(),
        });
    }
    steps.push(PlannedStep::VerifyMountIdentity {
        mountpoint: request.mountpoint.clone(),
        volume_uuid: request.volume_uuid.clone(),
        fs_uuid: request.fs_uuid.clone(),
        nbd_device: request.nbd_device.clone(),
    });
    Plan {
        description: format!("attach volume {}", request.volume),
        volume: request.volume.clone(),
        attachment: Some(request.into()),
        steps,
    }
}

/// Where the executor records the NBD device it bound for `volume` at
/// attach, so a later detach (whose config normally leaves the device on
/// `auto`) disconnects *that* device and not a freshly allocated free one
/// (O-02).
pub fn bound_device_record_path(volume: &str) -> std::path::PathBuf {
    std::path::Path::new(BOUND_DEVICE_RECORD_DIR).join(format!("{volume}.nbd"))
}

/// Directory of the per-volume bound-device records.
pub const BOUND_DEVICE_RECORD_DIR: &str = "/run/maki-attach";

/// A detach never allocates a device: with the device on `auto`, the
/// executor resolves the trusted record under the attach lock. Plan
/// rendering never reads runtime state or trusts a device-only record.
pub fn plan_detach(request: &AttachRequest) -> Plan {
    Plan {
        description: format!("detach volume {}", request.volume),
        volume: request.volume.clone(),
        attachment: Some(request.into()),
        steps: vec![
            PlannedStep::Umount {
                mountpoint: request.mountpoint.clone(),
            },
            PlannedStep::LvmDeactivate {
                vg_name: request.vg_name.clone(),
            },
            PlannedStep::NbdDisconnect {
                device: request.nbd_device.clone(),
            },
        ],
    }
}

/// Online growth (SPEC §38): `lvextend` then `xfs_growfs`; no NBD resize.
pub fn plan_grow(request: &GrowRequest) -> Plan {
    let identity_check =
        request
            .fs_uuid
            .as_ref()
            .map(|uuid| PlannedStep::VerifyFilesystemIdentity {
                device: format!("/dev/{}/{}", request.vg_name, request.lv_name),
                fs_uuid: Some(uuid.clone()),
            });
    let mut steps = Vec::new();
    steps.extend(identity_check.clone());
    steps.push(PlannedStep::LvExtend {
        nbd_device: request.nbd_device.clone(),
        vg_name: request.vg_name.clone(),
        lv_name: request.lv_name.clone(),
        target_bytes: request.target_bytes,
    });
    steps.extend(identity_check);
    steps.push(PlannedStep::XfsGrowfs {
        mountpoint: request.mountpoint.clone(),
    });
    Plan {
        description: format!(
            "grow volume {} on {}",
            request.volume,
            if request.nbd_device == AUTO_NBD_DEVICE {
                "the recorded NBD device"
            } else {
                &request.nbd_device
            }
        ),
        volume: request.volume.clone(),
        attachment: Some(request.into()),
        steps,
    }
}

/// Compensating steps for an already-executed prefix, newest first: a
/// mount is unmounted, an activated VG deactivated, a connected NBD device
/// disconnected. Steps without side effects that outlive a failure (module
/// load, block-size hint, sentinel, verification, growth) have none.
pub fn rollback_steps(executed: &[PlannedStep]) -> Vec<PlannedStep> {
    executed
        .iter()
        .rev()
        .filter_map(|step| match step {
            PlannedStep::MountXfs { mountpoint, .. } => Some(PlannedStep::Umount {
                mountpoint: mountpoint.clone(),
            }),
            PlannedStep::LvmActivate { vg_name } => Some(PlannedStep::LvmDeactivate {
                vg_name: vg_name.clone(),
            }),
            PlannedStep::NbdConnect { device, .. } => Some(PlannedStep::NbdDisconnect {
                device: device.clone(),
            }),
            _ => None,
        })
        .collect()
}
