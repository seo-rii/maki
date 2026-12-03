//! Read-only automatic NBD admission. A missing connection does not imply
//! an unused device: stale mappings and direct mounts may remain, and so may
//! another volume's trusted record, published before its connection or not
//! yet retired after it. Selection runs under the attach lock; the executor
//! rechecks its chosen device before publishing an attachment or connecting
//! it.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::path::Path;

use super::ExecError;

const MAX_BLOCK_DEVICES: usize = 65_536;
const MAX_MOUNTINFO_BYTES: usize = 16 * 1024 * 1024;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// The kernel's view alone: no trusted record reserves a device.
pub(super) fn allocate(sysfs: &Path, mountinfo: &Path) -> Result<String, ExecError> {
    allocate_excluding(sysfs, mountinfo, &BTreeSet::new())
}

/// The mount table is bytes (paths need not be UTF-8); see `probe`.
/// `reserved` holds the devices other volumes' trusted records name.
pub(super) fn allocate_excluding(
    sysfs: &Path,
    mountinfo: &Path,
    reserved: &BTreeSet<String>,
) -> Result<String, ExecError> {
    let mut mounts = Vec::new();
    std::fs::File::open(mountinfo)?
        .take(MAX_MOUNTINFO_BYTES as u64 + 1)
        .read_to_end(&mut mounts)?;
    choose(sysfs, &mounts, reserved)
}

fn choose(
    sysfs: &Path,
    mountinfo: &[u8],
    reserved: &BTreeSet<String>,
) -> Result<String, ExecError> {
    crate::sysfs::walk(|| choose_once(sysfs, mountinfo, reserved))
}

impl crate::sysfs::ListingChanged for ExecError {
    fn listing_changed(&self) -> bool {
        matches!(self, ExecError::Io(error) if error.listing_changed())
    }
}

fn choose_once(
    sysfs: &Path,
    mountinfo: &[u8],
    reserved: &BTreeSet<String>,
) -> Result<String, ExecError> {
    if mountinfo.len() > MAX_MOUNTINFO_BYTES {
        return Err(invalid("mount inventory exceeds the allocation observation limit").into());
    }
    let mut mounted = BTreeSet::new();
    for line in
        crate::probe::mountinfo_lines(mountinfo).filter(|line| !line.trim_ascii().is_empty())
    {
        let record = crate::probe::mount_record(line)
            .ok_or_else(|| invalid("incomplete mount inventory during NBD allocation"))?;
        mounted.insert(crate::detach::mount_device_number(record.device)?);
    }

    // Group root devices and their partitions in one bounded sysfs pass.
    // Numeric root ordering keeps nbd2 ahead of nbd10.
    let mut devices: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for (count, entry) in crate::sysfs::list(sysfs)?.enumerate() {
        if count >= MAX_BLOCK_DEVICES {
            return Err(invalid("block inventory exceeds the allocation observation limit").into());
        }
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| invalid("invalid kernel block name"))?;
        let Some(device) = crate::probe::nbd_device_of(&name) else {
            continue;
        };
        let index =
            crate::probe::nbd_index(&device).ok_or_else(|| invalid("invalid kernel NBD name"))?;
        devices.entry(index).or_default().push(name);
    }
    'candidate: for (index, names) in devices {
        let root = format!("nbd{index}");
        let device = format!("/dev/{root}");
        // A recorded device is its volume's even with nothing connected.
        if reserved.contains(&device) {
            continue;
        }
        // A PID alone is sufficient to establish occupancy, including NBDs
        // connected by clients that do not publish a backend identifier.
        if sysfs.join(&root).join("pid").try_exists()?
            || super::nbd_backend_at(sysfs, &device)?.is_some()
        {
            continue;
        }
        if !names.contains(&root) {
            return Err(invalid("NBD root disappeared from the block inventory").into());
        }
        for name in names {
            if name != root && !crate::detach::is_nbd_partition(sysfs, &name, &root)? {
                return Err(invalid("invalid NBD partition in block inventory").into());
            }
            let path = sysfs.join(name);
            let number = crate::detach::device_number(&crate::sysfs::read(&path.join("dev"))?)?;
            // Direct mounts are absent from holders. Partition holders are
            // absent from the root NBD's holders, so both must be checked.
            if mounted.contains(&number)
                || crate::sysfs::list(&path.join("holders"))?
                    .next()
                    .transpose()?
                    .is_some()
            {
                continue 'candidate;
            }
        }
        return Ok(device);
    }
    Err(ExecError::NoFreeDevice)
}

/// Allocation's choice over a sysfs and a mount table, for the fuzz harness
/// ([`crate::exec::fuzzing`]).
#[cfg(feature = "fuzzing")]
pub(super) mod fuzzing {
    use super::*;

    pub(crate) fn choose(
        sysfs: &Path,
        mountinfo: &[u8],
        reserved: &BTreeSet<String>,
    ) -> Result<String, ExecError> {
        super::choose(sysfs, mountinfo, reserved)
    }
}

#[cfg(test)]
#[path = "allocation_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "review_stale_attach_record.rs"]
mod review_stale_attach_record;
