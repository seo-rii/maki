//! Read-only detach observations. Absence is distinct from a failed probe:
//! retries may skip completed work only after checking the current kernel
//! mount and device-mapper topology against the trusted attachment.

use std::collections::HashSet;
use std::io;
use std::path::Path;

use crate::state::BoundDeviceRecord;

#[derive(Debug, Clone, Copy)]
pub(crate) struct DetachObservation {
    pub mounted: bool,
    pub writable: bool,
    pub vg_active: bool,
    pub nbd_in_use: bool,
    /// Something is mounted strictly below the mountpoint (by path component).
    pub nested: bool,
}

impl DetachObservation {
    /// Whether anything of the attachment is still live: its mount, a
    /// mapping of its VG, or a holder or mount of the NBD device.
    pub(crate) fn any_live(&self) -> bool {
        self.mounted || self.vg_active || self.nbd_in_use
    }

    /// What of `record`'s attachment this observation shows live, for a
    /// refusal, or "nothing": the helper has already read mountinfo, the
    /// device mapper and the device's holders, and an operator told only
    /// that "mounts or mappings" remain has to read them again. A mapping
    /// of the VG holds the device too, so it is reported with the holders.
    pub(crate) fn live_resources(&self, record: &BoundDeviceRecord) -> String {
        let mut found = Vec::new();
        if self.mounted {
            found.push(format!("{} is mounted", record.attachment.mountpoint));
        }
        if self.vg_active {
            found.push(format!(
                "VG {} has active mappings",
                record.attachment.vg_name
            ));
        }
        if self.nbd_in_use {
            found.push(format!("{} has holders or a mount", record.device));
        }
        if found.is_empty() {
            "nothing".into()
        } else {
            found.join(", ")
        }
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(crate) fn device_number(value: &str) -> io::Result<(u32, u32)> {
    let (major, minor) = value
        .trim()
        .split_once(':')
        .ok_or_else(|| invalid("invalid kernel device number"))?;
    Ok((
        major
            .parse()
            .map_err(|_| invalid("invalid kernel device major"))?,
        minor
            .parse()
            .map_err(|_| invalid("invalid kernel device minor"))?,
    ))
}

/// A mountinfo `major:minor` field. The field is kernel-formatted digits;
/// anything else fails the observation.
pub(crate) fn mount_device_number(field: &[u8]) -> io::Result<(u32, u32)> {
    device_number(std::str::from_utf8(field).map_err(|_| invalid("invalid kernel device number"))?)
}

/// Whether an unescaped mountinfo path lies strictly below `root`, compared
/// by path component on the exact bytes (`/srv/pg-old` is not below
/// `/srv/pg`; every other absolute path is below `/`).
pub(crate) fn mounted_below(path: &[u8], root: &str) -> bool {
    use std::os::unix::ffi::OsStrExt;
    path != root.as_bytes() && Path::new(std::ffi::OsStr::from_bytes(path)).starts_with(root)
}

/// The device-mapper uuid LVM gives an LV: `LVM-` and the VG and LV UUIDs
/// without their hyphens. A layer below it, such as a thin pool's data,
/// appends a suffix (`-tdata`).
pub(crate) fn mapper_uuid(vg_uuid: &str, lv_uuid: &str) -> String {
    format!(
        "LVM-{}{}",
        vg_uuid.replace('-', ""),
        lv_uuid.replace('-', "")
    )
}

/// An LVM device-mapper uuid read into its parts: the VG and LV UUIDs as
/// [`mapper_uuid`] writes them, and the suffix of a layer below the LV
/// (`tdata`, `real`, ...), without its hyphen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LvmDmUuid<'a> {
    pub vg: &'a str,
    pub lv: &'a str,
    pub suffix: Option<&'a str>,
}

/// The one reading of an LVM device-mapper uuid,
/// `LVM-<VG UUID><LV UUID>[-suffix]`: each UUID 32 ASCII alphanumerics, a
/// suffix one or more ASCII alphanumerics or underscores. `None` for every
/// other uuid, an empty one, one cut short and one with a longer tail
/// included. A caller that accepts only some suffixes checks them itself.
pub(crate) fn lvm_dm_uuid(uuid: &str) -> Option<LvmDmUuid<'_>> {
    let (uuids, tail) = uuid.strip_prefix("LVM-")?.split_at_checked(64)?;
    if !uuids.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return None;
    }
    let suffix = match tail {
        "" => None,
        tail => Some(tail.strip_prefix('-').filter(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })?),
    };
    let (vg, lv) = uuids.split_at(32);
    Some(LvmDmUuid { vg, lv, suffix })
}

/// The VG name a device-mapper name of an LV starts with (see
/// [`crate::probe::mapper_name`]), or `None` for a name that has no single
/// hyphen.
pub(crate) fn mapped_volume_group(name: &str) -> Option<String> {
    let mut group = String::new();
    let mut chars = name.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '-' {
            if chars.peek() != Some(&'-') {
                return Some(group);
            }
            chars.next();
        }
        group.push(c);
    }
    None
}

pub(crate) fn is_nbd_partition(sysfs: &Path, name: &str, nbd: &str) -> io::Result<bool> {
    let Some(suffix) = name.strip_prefix(&format!("{nbd}p")) else {
        return Ok(false);
    };
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(false);
    }
    let expected: u32 = suffix
        .parse()
        .map_err(|_| invalid("invalid NBD partition number"))?;
    let actual: u32 = crate::sysfs::read(&sysfs.join(name).join("partition"))?
        .trim()
        .parse()
        .map_err(|_| invalid("invalid NBD partition number"))?;
    if expected == 0 || actual != expected {
        return Err(invalid(
            "NBD partition name does not match its kernel partition number",
        ));
    }
    Ok(true)
}

fn depends_only_on(
    sysfs: &Path,
    name: &str,
    nbd: &str,
    visiting: &mut HashSet<String>,
) -> io::Result<bool> {
    if name == nbd {
        return Ok(true);
    }
    // A partition of the recorded device is also backed by that device.
    if is_nbd_partition(sysfs, name, nbd)? {
        return Ok(true);
    }
    if visiting.len() >= 64 || !visiting.insert(name.to_string()) {
        return Err(invalid("cyclic or excessive block-device dependency depth"));
    }
    let mut any = false;
    for slave in crate::sysfs::list(&sysfs.join(name).join("slaves"))? {
        let name = slave?.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| invalid("invalid block-device name"))?;
        if !depends_only_on(sysfs, name, nbd, visiting)? {
            return Ok(false);
        }
        any = true;
    }
    visiting.remove(name);
    Ok(any)
}

/// Kernel-only observation, shared by detach, rollback and recovery: the
/// recorded LV by device number, root `/`, XFS, and an exclusive dependency
/// on the recorded NBD device. The sentinel inside the mount root is
/// workload-controlled, so it proves nothing here and must not be able to
/// block cleanup (R5-006); attach and `verify` still check it.
pub(crate) fn observe_kernel(
    record: &BoundDeviceRecord,
    mountinfo: &[u8],
    sysfs: &Path,
) -> io::Result<DetachObservation> {
    crate::sysfs::walk(|| observe_kernel_once(record, mountinfo, sysfs))
}

fn observe_kernel_once(
    record: &BoundDeviceRecord,
    mountinfo: &[u8],
    sysfs: &Path,
) -> io::Result<DetachObservation> {
    let nbd_index = crate::probe::nbd_index(&record.device)
        .ok_or_else(|| invalid("invalid recorded NBD device"))?;
    let nbd = format!("nbd{nbd_index}");
    let lv_name = crate::probe::mapper_name(&record.attachment.vg_name, &record.attachment.lv_name);
    let mut vg_active = false;
    let mut expected_lv_device = None;
    let mut nbd_devices = HashSet::new();
    let mut nbd_in_use = false;
    for entry in crate::sysfs::list(sysfs)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name == nbd || is_nbd_partition(sysfs, name, &nbd)? {
            nbd_devices.insert(device_number(&crate::sysfs::read(
                &entry.path().join("dev"),
            )?)?);
            if crate::sysfs::list(&entry.path().join("holders"))?
                .next()
                .transpose()?
                .is_some()
            {
                nbd_in_use = true;
            }
        }
        if !name.starts_with("dm-") {
            continue;
        }
        let dm_name = crate::sysfs::read(&entry.path().join("dm/name"))?;
        if mapped_volume_group(dm_name.trim()).as_deref() != Some(&record.attachment.vg_name) {
            continue;
        }
        let uuid = crate::sysfs::read(&entry.path().join("dm/uuid"))?;
        if !uuid.starts_with("LVM-") || !depends_only_on(sysfs, name, &nbd, &mut HashSet::new())? {
            return Err(invalid(
                "active VG mapping is not backed exclusively by the recorded NBD device",
            ));
        }
        vg_active = true;
        if dm_name.trim() == lv_name {
            expected_lv_device = Some(device_number(&crate::sysfs::read(
                &entry.path().join("dev"),
            )?)?);
        }
    }

    let mut mounted_device = None;
    let mut writable = false;
    let mut nested = false;
    for line in
        crate::probe::mountinfo_lines(mountinfo).filter(|line| !line.trim_ascii().is_empty())
    {
        let mount = crate::probe::mount_record(line)
            .ok_or_else(|| invalid("incomplete mountinfo observation"))?;
        let device = mount_device_number(mount.device)?;
        // Partitions have their own holders directories, and direct
        // filesystem mounts are represented in mountinfo rather than in
        // holders. Neither may be mistaken for an entirely unused NBD.
        nbd_in_use |= nbd_devices.contains(&device);
        let mounted_path = crate::probe::unescape(mount.mountpoint);
        nested |= mounted_below(&mounted_path, &record.attachment.mountpoint);
        if mounted_path == record.attachment.mountpoint.as_bytes() {
            // Every entry at the target must belong to the same complete
            // filesystem. A stacked or bind-subtree mount is not safe to
            // unmount as part of this recorded attachment.
            if crate::probe::unescape(mount.root) != b"/"
                || mount.fstype != b"xfs"
                || expected_lv_device != Some(device)
                || mounted_device.is_some()
            {
                return Err(invalid(
                    "mountpoint no longer identifies the recorded XFS logical volume",
                ));
            }
            mounted_device = Some(device);
            writable = [mount.options, mount.super_options]
                .iter()
                .all(|options| crate::probe::mount_options(options).any(|option| option == b"rw"));
        }
    }
    let mounted = mounted_device.is_some();
    Ok(DetachObservation {
        mounted,
        writable,
        vg_active,
        nbd_in_use,
        nested,
    })
}

#[cfg(test)]
#[path = "detach_tests.rs"]
mod tests;
