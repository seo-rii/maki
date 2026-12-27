//! Shared sizing rules for the setup message and the provisioning helper.

/// The smallest filesystem that mkfs.xfs accepts.
pub const XFS_MIN_BYTES: u64 = 300 << 20;

/// Space before the first physical extent with LVM's default alignment.
pub(super) const LVM_METADATA_BYTES: u64 = 1 << 20;

/// The smallest export whose volume group holds an XFS filesystem.
pub const SMALLEST_EXPORT_BYTES: u64 = XFS_MIN_BYTES + LVM_METADATA_BYTES;
