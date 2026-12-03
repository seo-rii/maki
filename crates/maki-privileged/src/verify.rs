//! Secure mount validation (SPEC §39). If any check fails, the dependent
//! container/service MUST NOT start.
//!
//! Two layers (third review, F02): [`verify_mount_device`] proves the
//! mounted filesystem's bytes live on the NBD device this attach connected
//! and nowhere else, and runs *before* anything is written to the
//! filesystem (sentinel, probe); [`verify_mount_identity`] then checks the
//! filesystem type and UUID, the sentinel, the NBD connection and the
//! read/write probe. A sentinel is never a substitute for the topology
//! check: on a fresh filesystem it is created by this very helper, so it
//! can only ever confirm which device the helper *thinks* it mounted.

#[derive(Debug, Clone)]
pub struct MountExpectation {
    /// Expected XFS filesystem UUID (None = skip, e.g. first boot).
    pub fs_uuid: Option<String>,
    /// The Maki volume UUID recorded in the sentinel file.
    pub volume_uuid: String,
    /// The NBD device (`/dev/nbdN`) every byte of the mounted filesystem
    /// must be stored on.
    pub nbd_device: String,
}

/// Facts gathered by the executor (or the mount-guard script).
#[derive(Debug, Clone)]
pub struct MountObservation {
    pub mountpoint_exists: bool,
    pub fstype: Option<String>,
    pub fs_uuid: Option<String>,
    /// Volume UUID read from `<mountpoint>/.maki-sentinel`.
    pub sentinel_volume_uuid: Option<String>,
    pub nbd_connected: bool,
    /// `Ok` when the read/write probe wrote, synced and read back its
    /// file; otherwise why it failed, or that it was not run.
    pub rw_probe: Result<(), String>,
    /// The block devices the mounted filesystem ultimately lives on: the
    /// leaves of the sysfs `slaves` walk from the mount source, as
    /// `/dev/...` names (partitions folded into their NBD device). Empty
    /// when the walk could not be done.
    pub backing_devices: Vec<String>,
    /// The per-mount options from mountinfo; empty when nothing is mounted.
    pub mount_options: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
#[error("secure mount validation failed: {0}")]
pub struct MountVerifyError(pub String);

/// The mounted filesystem is on `nbd_device` and only on it. A filesystem
/// with no resolvable backing, or with any other device underneath (a
/// local disk mounted by mistake, a volume group spanning the NBD device
/// and something else), is refused before it is touched.
pub fn verify_mount_device(
    nbd_device: &str,
    observed: &MountObservation,
) -> Result<(), MountVerifyError> {
    if !observed.mountpoint_exists {
        return Err(MountVerifyError("mountpoint does not exist".to_string()));
    }
    if observed.fstype.is_none() {
        return Err(MountVerifyError(
            "nothing is mounted at the mountpoint".to_string(),
        ));
    }
    if observed.backing_devices.is_empty() {
        return Err(MountVerifyError(
            "could not resolve the block devices under the mounted filesystem".to_string(),
        ));
    }
    if observed.backing_devices.iter().any(|d| d != nbd_device) {
        return Err(MountVerifyError(format!(
            "the mounted filesystem is not stored only on {nbd_device}: its backing devices \
             are {:?}",
            observed.backing_devices
        )));
    }
    // The filesystem's bytes come from the unprivileged daemon and an
    // untrusted provider: a setuid binary or a device node in it must not
    // take effect on the host (R5-002).
    if !["nosuid", "nodev"]
        .iter()
        .all(|option| observed.mount_options.iter().any(|o| o == option))
    {
        return Err(MountVerifyError(format!(
            "the volume must be mounted nosuid,nodev; its options are {:?}",
            observed.mount_options
        )));
    }
    Ok(())
}

/// Shared by the pre-mount block probe and the post-mount verification.
pub fn verify_filesystem_identity(
    expected_fs_uuid: Option<&str>,
    filesystem_type: Option<&str>,
    filesystem_uuid: Option<&str>,
) -> Result<(), MountVerifyError> {
    match filesystem_type {
        Some("xfs") => {}
        other => {
            return Err(MountVerifyError(format!(
                "filesystem type {other:?} is not XFS"
            )));
        }
    }
    if let Some(expected_fs_uuid) = expected_fs_uuid {
        // Config accepts either case of canonical hex UUIDs. Validate both
        // sides before comparing their spelling so malformed observations
        // cannot become identities merely by matching a caller's input.
        crate::config::check_uuid("expected filesystem UUID", expected_fs_uuid)
            .map_err(|error| MountVerifyError(error.to_string()))?;
        if let Some(filesystem_uuid) = filesystem_uuid {
            crate::config::check_uuid("observed filesystem UUID", filesystem_uuid)
                .map_err(|error| MountVerifyError(error.to_string()))?;
        }
        if !filesystem_uuid.is_some_and(|uuid| uuid.eq_ignore_ascii_case(expected_fs_uuid)) {
            return Err(MountVerifyError(format!(
                "filesystem UUID mismatch: {:?} != expected {:?}",
                filesystem_uuid, expected_fs_uuid
            )));
        }
    }
    Ok(())
}

pub fn verify_mount_identity(
    expected: &MountExpectation,
    observed: &MountObservation,
) -> Result<(), MountVerifyError> {
    verify_mount_device(&expected.nbd_device, observed)?;
    verify_filesystem_identity(
        expected.fs_uuid.as_deref(),
        observed.fstype.as_deref(),
        observed.fs_uuid.as_deref(),
    )?;
    match &observed.sentinel_volume_uuid {
        Some(uuid) if uuid.eq_ignore_ascii_case(&expected.volume_uuid) => {}
        Some(_) => {
            // The workload owns this file: a mismatch can contain arbitrary
            // decrypted data, not just a UUID. Never retain it in an error.
            return Err(MountVerifyError(
                "Maki volume sentinel does not match the expected volume UUID".into(),
            ));
        }
        None => {
            return Err(MountVerifyError(
                "Maki volume sentinel is missing or unreadable".into(),
            ));
        }
    }
    if !observed.nbd_connected {
        return Err(MountVerifyError("NBD connection is not active".to_string()));
    }
    if let Err(reason) = &observed.rw_probe {
        return Err(MountVerifyError(format!(
            "read/write probe failed: {reason}"
        )));
    }
    Ok(())
}
