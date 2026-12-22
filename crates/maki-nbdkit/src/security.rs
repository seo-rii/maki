//! The daemon applies the `[security]` settings before attach and reports
//! its posture in `status` (SPEC §36–§37, review M-013). Offline commands
//! apply the process controls before loading remote witness credentials.
//!
//! | Setting | Effect on Linux |
//! |---|---|
//! | `disable_core_dump` | `prctl(PR_SET_DUMPABLE, 0)` + `RLIMIT_CORE = 0`, verified |
//! | `madv_dontdump` | Honoured through `disable_core_dump` (a non-dumpable process writes no core); validation refuses it without that flag |
//! | `memory_lock_mode = "all"` | `mlockall(MCL_CURRENT \| MCL_FUTURE)`; failure refuses attach |
//! | `memory_lock_mode = "secure-buffers"` | Attempts to lock registered secret buffers for their lifetime. A failed lock is counted and the buffer remains usable. |
//! | `require_secure_swap_policy` | `/proc/swaps` must be readable and list only RAM-only zram devices (`/dev/zramN` with no `backing_dev`) or dm-crypt devices with independent physical backing (the same rule applies to zram writeback); anything else, including an LVM volume above dm-crypt, an unreadable file, or an unparseable one refuses attach |
//! | `cache.lock_memory` | Cache plaintext lives in `SecretBuffer`s, so it follows `memory_lock_mode` (validation refuses it with `off`) |
//! | `memory_budget` | Requires matching finite cgroup-v2 ceiling, visible ancestor headroom and sufficient `RLIMIT_MEMLOCK`, before recovery and readiness |
//!
//! Non-Linux hosts refuse whole-process locking, required swap verification
//! and measured memory budgets. Other development settings report a warning.
//! Production runs on Linux. The swap topology is checked
//! at attach; operators must keep it fixed for the lifetime of the attachment.

use parking_lot::Mutex;
use serde_json::{json, Value};

use maki_format::config::{MemoryLockMode, VolumeConfig};

use crate::daemon::DaemonError;

pub mod memory;

/// What was actually applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityPosture {
    /// "linux" or "unsupported-platform".
    pub platform: &'static str,
    pub core_dump_disabled: bool,
    pub memory_lock_mode: String,
    pub secret_buffers_locked: bool,
    pub process_locked: bool,
    /// Human-readable swap policy result.
    pub swap_policy: String,
    pub memory_budget: Option<memory::MemoryBudgetPosture>,
}

/// parking_lot's lock does not poison: a panic under it (none is known,
/// each section clones or replaces the posture) cannot turn every later
/// status read or attach into a panic.
fn posture_slot() -> &'static Mutex<Option<SecurityPosture>> {
    static SLOT: Mutex<Option<SecurityPosture>> = Mutex::new(None);
    &SLOT
}

/// The posture applied by the last [`apply`] in this process.
pub fn posture() -> Option<SecurityPosture> {
    posture_slot().lock().clone()
}

/// JSON for the control socket `status` document.
pub fn posture_json() -> Value {
    match posture() {
        None => json!({ "applied": false }),
        Some(p) => json!({
            "applied": true,
            "platform": p.platform,
            "core_dump_disabled": p.core_dump_disabled,
            "memory_lock_mode": p.memory_lock_mode,
            "secret_buffers_locked": p.secret_buffers_locked,
            "secret_buffer_lock_failures": maki_crypto::secret::page_lock_failures(),
            "process_locked": p.process_locked,
            "swap_policy": p.swap_policy,
            "memory_budget": p.memory_budget.map(|m| json!({
                "cgroup": m.cgroup,
                "max_bytes": m.max_bytes,
                "current_bytes": m.current_bytes,
                "available_bytes": m.available_bytes,
                "required_headroom_bytes": m.required_headroom_bytes,
                "memlock_soft_bytes": m.memlock_soft_bytes,
                "required_memlock_bytes": m.required_memlock_bytes,
                "visible_ancestors": m.visible_ancestors,
                "accounting": "cgroup-v2-charged-memory",
                "observation": "attach-admission-snapshot",
            })),
        }),
    }
}

/// How one swap device was classified for the secure-swap policy (F05:
/// the classification is by device identity, never by its name).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapSafety {
    /// A zram device with no writeback backing device: RAM only.
    RamOnly,
    /// A dm-crypt mapping with independent backing, or zram writing to one.
    Encrypted,
    /// Everything else, including devices that could not be classified.
    Unsafe,
}

/// One line of `/proc/swaps`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapEntry {
    pub name: String,
    pub kind: String,
}

fn swap_fields(line: &str) -> impl Iterator<Item = &str> {
    // swap_show separates columns with space/tab. Other ASCII controls and
    // Unicode whitespace can be literal filename bytes, so neither Rust's
    // Unicode nor ASCII whitespace split preserves the device identity.
    line.split([' ', '\t']).filter(|field| !field.is_empty())
}

/// Why [`unescape_kernel_path`] refused a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KernelEscapeError {
    /// A backslash without three bytes after it.
    Truncated,
    /// A backslash sequence the kernel does not write.
    Unknown,
}

/// Decode a path the kernel wrote into `/proc/swaps` or a mountinfo field
/// into its exact bytes. Both escape exactly space (`\040`), tab (`\011`),
/// newline (`\012`) and backslash (`\134`), so any other backslash sequence
/// is a malformed table. Decoded once, so a literal "\\040" stays literal.
fn unescape_kernel_path(bytes: &[u8]) -> Result<Vec<u8>, KernelEscapeError> {
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut offset = 0;
    while offset < bytes.len() {
        if bytes[offset] == b'\\' {
            decoded.push(
                match bytes
                    .get(offset + 1..offset + 4)
                    .ok_or(KernelEscapeError::Truncated)?
                {
                    b"040" => b' ',
                    b"011" => b'\t',
                    b"012" => b'\n',
                    b"134" => b'\\',
                    _ => return Err(KernelEscapeError::Unknown),
                },
            );
            offset += 4;
        } else {
            decoded.push(bytes[offset]);
            offset += 1;
        }
    }
    Ok(decoded)
}

fn decode_swap_filename(name: &str) -> Option<String> {
    if !name.starts_with('/') || name.contains('\0') {
        return None;
    }
    String::from_utf8(unescape_kernel_path(name.as_bytes()).ok()?).ok()
}

/// Parse `/proc/swaps`. The file always starts with a `Filename` header
/// line, even with no swap; anything else is not the file's format and is
/// an error, never "no swap" (a read failure must not pass the policy).
pub fn parse_proc_swaps(text: &str) -> Result<Vec<SwapEntry>, String> {
    let mut lines = text.lines();
    match lines.next() {
        Some(header)
            if swap_fields(header).eq(["Filename", "Type", "Size", "Used", "Priority"]) => {}
        _ => {
            return Err(
                "/proc/swaps does not start with the Filename Type Size Used Priority header"
                    .to_string(),
            )
        }
    }
    let mut entries = Vec::new();
    for (index, line) in lines.enumerate() {
        let invalid = || format!("unparseable /proc/swaps row at line {}", index + 2);
        let mut fields = swap_fields(line);
        let Some(name) = fields.next() else {
            continue;
        };
        let (Some(kind), Some(size), Some(used), Some(priority)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(invalid());
        };
        let unsigned = |value: &str| {
            !value.is_empty()
                && value.bytes().all(|byte| byte.is_ascii_digit())
                && value.parse::<u64>().is_ok()
        };
        let priority_digits = priority.strip_prefix('-').unwrap_or(priority);
        if fields.next().is_some()
            || !matches!(kind, "file" | "partition")
            || !unsigned(size)
            || !unsigned(used)
            || priority_digits.is_empty()
            || !priority_digits.bytes().all(|byte| byte.is_ascii_digit())
            || priority.parse::<i32>().is_err()
        {
            return Err(invalid());
        }
        entries.push(SwapEntry {
            name: decode_swap_filename(name).ok_or_else(invalid)?,
            kind: kind.to_string(),
        });
    }
    Ok(entries)
}

/// What `/proc/swaps` lists, classified for the secure-swap policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapInventory {
    /// How many swap areas are in use.
    pub areas: usize,
    /// The areas `classify` does not prove RAM-only or encrypted, by name.
    pub unsafe_names: Vec<String>,
}

/// Parse `/proc/swaps` and classify every area, as the secure-swap policy
/// does at attach. An unparseable file is an error, never "no swap".
pub fn swap_inventory(
    proc_swaps: &str,
    classify: impl Fn(&str) -> SwapSafety,
) -> Result<SwapInventory, String> {
    let entries = parse_proc_swaps(proc_swaps)?;
    Ok(SwapInventory {
        areas: entries.len(),
        unsafe_names: entries
            .into_iter()
            .filter(|entry| classify(&entry.name) == SwapSafety::Unsafe)
            .map(|entry| entry.name)
            .collect(),
    })
}

/// Swap entries `classify` does not prove RAM-only or encrypted (the
/// policy's [`swap_inventory`]). An unparseable file is an error.
pub fn unsafe_swaps(
    proc_swaps: &str,
    classify: impl Fn(&str) -> SwapSafety,
) -> Result<Vec<String>, String> {
    swap_inventory(proc_swaps, classify).map(|inventory| inventory.unsafe_names)
}

/// The index of a `/dev/zramN` device — exactly that path, so a swap file
/// or partition merely *named* like zram never matches.
pub fn zram_index(device: &str) -> Option<u32> {
    let rest = device.strip_prefix("/dev/zram")?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok()
}

/// The writeback target a zram device would page to, from its
/// `/sys/block/zramN/backing_dev` attribute. `None` means RAM only: the
/// attribute says `none`, or the kernel has no zram writeback support and
/// the attribute is absent.
pub fn zram_writeback_target(backing_dev: Option<&str>) -> Option<String> {
    let value = backing_dev?.trim();
    if value.is_empty() || value == "none" {
        None
    } else {
        Some(value.to_string())
    }
}

/// Classify a zram device from the *result* of reading its `backing_dev`
/// attribute plus a check for whether a writeback target is itself encrypted.
///
/// A missing attribute (`NotFound`) means the kernel lacks zram writeback
/// support, so the device is genuinely RAM-only. Any *other* read failure
/// (`PermissionDenied`, an I/O error, …) is ambiguous: the device may have a
/// plaintext writeback target we simply could not read, so it fails closed as
/// `Unsafe` rather than being trusted as RAM-only (MAKI-017).
pub fn classify_zram_backing(
    backing_dev: Result<String, std::io::ErrorKind>,
    is_encrypted: impl Fn(&str) -> bool,
) -> SwapSafety {
    match backing_dev {
        Ok(value) if value.trim().is_empty() => SwapSafety::Unsafe,
        Ok(value) => match zram_writeback_target(Some(&value)) {
            None => SwapSafety::RamOnly,
            Some(target) if is_encrypted(&target) => SwapSafety::Encrypted,
            Some(_) => SwapSafety::Unsafe,
        },
        Err(std::io::ErrorKind::NotFound) => SwapSafety::RamOnly,
        Err(_) => SwapSafety::Unsafe,
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    use std::collections::HashSet;
    use std::path::{Path, PathBuf};

    type Device = (u32, u32);

    fn device_number(path: &Path) -> Option<Device> {
        let value = std::fs::read_to_string(path.join("dev")).ok()?;
        let (major, minor) = value.trim().split_once(':')?;
        Some((major.parse().ok()?, minor.parse().ok()?))
    }

    /// Resolve through the kernel's major:minor index, then cross-check the
    /// target. A device pathname or a stale/inconsistent dependency is not proof.
    fn block_node(sysfs: &Path, device: Device) -> Option<PathBuf> {
        let path = sysfs
            .join(format!("dev/block/{}:{}", device.0, device.1))
            .canonicalize()
            .ok()?;
        (path.starts_with(sysfs.join("devices")) && device_number(&path) == Some(device))
            .then_some(path)
    }

    /// A bounded proof that every dependency terminates at a physical device.
    /// In particular, dm-crypt above Maki (or any other NBD server) can recurse
    /// into the process being paged out and is never safe swap for that process.
    struct IndependentBacking<'a> {
        sysfs: &'a Path,
        visiting: HashSet<Device>,
        proven: HashSet<Device>,
        remaining: usize,
    }

    impl IndependentBacking<'_> {
        fn prove(&mut self, device: Device, depth: usize) -> Option<()> {
            if depth >= 64 || self.remaining == 0 {
                return None;
            }
            self.remaining -= 1;
            let path = block_node(self.sysfs, device)?;
            let name = path.file_name()?.to_str()?;
            // NBD has the reserved block major 43; the name check also refuses
            // an unexpected sysfs identity instead of weakening the policy.
            if device.0 == 43 || name.starts_with("nbd") {
                return None;
            }
            if self.proven.contains(&device) {
                return Some(());
            }
            if !self.visiting.insert(device) {
                return None;
            }

            match std::fs::read_to_string(path.join("partition")) {
                Ok(index) => {
                    if index.trim().parse::<u32>().ok()? == 0 {
                        return None;
                    }
                    // A partition inherits the whole disk's dependencies.
                    let parent = path.parent()?;
                    let parent_device = device_number(parent)?;
                    if block_node(self.sysfs, parent_device)? != parent {
                        return None;
                    }
                    self.prove(parent_device, depth + 1)?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let mut has_dependencies = false;
                    for entry in std::fs::read_dir(path.join("slaves")).ok()? {
                        let dependency = entry.ok()?.path().canonicalize().ok()?;
                        let child = device_number(&dependency)?;
                        if block_node(self.sysfs, child)? != dependency {
                            return None;
                        }
                        has_dependencies = true;
                        self.prove(child, depth + 1)?;
                    }
                    if !has_dependencies {
                        // Loop, NBD, ublk, and other unknown virtual leaves do
                        // not establish independent backing. Physical leaves
                        // must expose a kernel device link outside virtual/.
                        let virtual_devices = self.sysfs.join("devices/virtual");
                        std::fs::read_link(path.join("device")).ok()?;
                        let physical = path.join("device").canonicalize().ok()?;
                        if path.starts_with(&virtual_devices)
                            || !physical.starts_with(self.sysfs.join("devices"))
                            || physical.starts_with(&virtual_devices)
                        {
                            return None;
                        }
                    }
                }
                Err(_) => return None,
            }
            // Fail closed if the indexed node disappeared or changed during
            // the walk. Operators must keep swap topology fixed while attached.
            if block_node(self.sysfs, device)? != path {
                return None;
            }
            self.visiting.remove(&device);
            self.proven.insert(device);
            Some(())
        }
    }

    /// cryptsetup names every device it activates `CRYPT-<TYPE>-…`, including
    /// ones that do not encrypt: standalone dm-integrity (`INTEGRITY`), the
    /// integrity layer under LUKS2 authenticated encryption (`SUBDEV`),
    /// dm-verity and temporary helpers (`TEMP`). Only encrypting types make
    /// encrypted swap (BUG-114); an unknown type fails closed. A mapping
    /// configured with `cipher_null` cannot be told apart in sysfs.
    fn is_encrypting_crypt_uuid(uuid: &str) -> bool {
        const ENCRYPTING: [&str; 7] = [
            "LUKS1", "LUKS2", "PLAIN", "LOOPAES", "TCRYPT", "BITLK", "FVAULT2",
        ];
        uuid.strip_prefix("CRYPT-")
            .and_then(|rest| rest.split('-').next())
            .is_some_and(|kind| ENCRYPTING.contains(&kind))
    }

    fn is_encrypted_swap(device: Device, sysfs: &Path) -> bool {
        let Some(path) = block_node(sysfs, device) else {
            return false;
        };
        if !std::fs::read_to_string(path.join("dm/uuid"))
            .is_ok_and(|uuid| is_encrypting_crypt_uuid(uuid.trim()))
        {
            return false;
        }
        IndependentBacking {
            sysfs,
            visiting: HashSet::new(),
            proven: HashSet::new(),
            remaining: 256,
        }
        .prove(device, 0)
        .is_some()
    }

    /// Resolve aliases to their block-device identity before inspecting sysfs.
    /// Only RAM-only zram or dm-crypt with proven independent backing passes.
    pub(super) fn classify_swap(device: &str) -> SwapSafety {
        classify_swap_with(device, Path::new("/sys"), &|path| {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            let metadata = std::fs::metadata(path).ok()?;
            if !metadata.file_type().is_block_device() {
                return None;
            }
            Some((libc::major(metadata.rdev()), libc::minor(metadata.rdev())))
        })
    }

    pub(super) fn classify_swap_with(
        device: &str,
        sysfs_root: &Path,
        resolve: &impl Fn(&str) -> Option<Device>,
    ) -> SwapSafety {
        let Some(device) = resolve(device) else {
            return SwapSafety::Unsafe;
        };
        let Ok(sysfs) = sysfs_root.canonicalize() else {
            return SwapSafety::Unsafe;
        };
        let Some(path) = block_node(&sysfs, device) else {
            return SwapSafety::Unsafe;
        };
        let is_zram = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| zram_index(&format!("/dev/{name}")))
            .is_some()
            && path.parent() == Some(sysfs.join("devices/virtual/block").as_path());
        if is_zram {
            let read = std::fs::read_to_string(path.join("backing_dev")).map_err(|e| e.kind());
            let result = classify_zram_backing(read, |target| {
                resolve(target).is_some_and(|target| is_encrypted_swap(target, &sysfs))
            });
            // A disappearing zram is not a device without writeback support.
            return if block_node(&sysfs, device).as_ref() == Some(&path) {
                result
            } else {
                SwapSafety::Unsafe
            };
        }
        if is_encrypted_swap(device, &sysfs) {
            SwapSafety::Encrypted
        } else {
            SwapSafety::Unsafe
        }
    }

    /// The refusal for swap devices the policy does not accept. The device
    /// itself is classified, so a mapping above dm-crypt (an installer's
    /// encrypted LVM puts swap on an LV above a LUKS PV) is refused although
    /// all of its storage is encrypted; the message says so.
    pub(super) fn unsafe_swap_refusal(entries: &[String]) -> String {
        format!(
            "security.require_secure_swap_policy: swap {entries:?} is neither RAM-only zram \
             nor dm-crypt with proven independent backing. A swap device must itself be the \
             dm-crypt mapping: an LVM volume above dm-crypt (the installers' encrypted LVM \
             layout) or another device above it is refused. Disable it, or put swap directly \
             on a dm-crypt mapping of an independent physical device (SPEC 37)"
        )
    }

    pub fn apply(
        config: &VolumeConfig,
        lock_mode: MemoryLockMode,
    ) -> Result<SecurityPosture, DaemonError> {
        let security = &config.security;
        let mut core_dump_disabled = false;
        if security.disable_core_dump {
            // glibc's variadic `prctl` reads each argument after the option
            // as an `unsigned long`; an `int` would leave its upper half
            // unspecified on LP64.
            let zero: libc::c_ulong = 0;
            // SAFETY: plain prctl/setrlimit calls with constant arguments of
            // the types the kernel reads; `limit` outlives the call.
            unsafe {
                if libc::prctl(libc::PR_SET_DUMPABLE, zero, zero, zero, zero) != 0 {
                    return Err(DaemonError::Refused(format!(
                        "security.disable_core_dump: PR_SET_DUMPABLE failed: {}",
                        std::io::Error::last_os_error()
                    )));
                }
                let limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
                    return Err(DaemonError::Refused(format!(
                        "security.disable_core_dump: RLIMIT_CORE=0 failed: {}",
                        std::io::Error::last_os_error()
                    )));
                }
                if libc::prctl(libc::PR_GET_DUMPABLE, zero, zero, zero, zero) != 0 {
                    return Err(DaemonError::Refused(
                        "security.disable_core_dump: process is still dumpable".to_string(),
                    ));
                }
            }
            core_dump_disabled = true;
        }

        let mut process_locked = false;
        let mut secret_buffers_locked = false;
        match lock_mode {
            MemoryLockMode::All => {
                // SAFETY: mlockall with constant flags.
                if unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) } != 0 {
                    return Err(DaemonError::Refused(format!(
                        "security.memory_lock_mode = \"all\": mlockall failed: {} \
                         (raise LimitMEMLOCK / RLIMIT_MEMLOCK or use secure-buffers)",
                        std::io::Error::last_os_error()
                    )));
                }
                process_locked = true;
                // Everything is locked already; no per-buffer syscalls needed.
                maki_crypto::secret::set_page_locking(false);
            }
            MemoryLockMode::SecureBuffers => {
                maki_crypto::secret::set_page_locking(true);
                secret_buffers_locked = true;
            }
            MemoryLockMode::Off => maki_crypto::secret::set_page_locking(false),
        }

        let swap_policy = if security.require_secure_swap_policy {
            // A check that cannot run has not passed: an unreadable or
            // garbled /proc/swaps refuses attach instead of reading as
            // "no swap" (F05).
            let text = std::fs::read_to_string("/proc/swaps").map_err(|e| {
                DaemonError::Refused(format!(
                    "security.require_secure_swap_policy: cannot read /proc/swaps ({e}); \
                     the swap layout is unknown, refusing to assume it is safe"
                ))
            })?;
            let inventory = swap_inventory(&text, classify_swap).map_err(|e| {
                DaemonError::Refused(format!(
                    "security.require_secure_swap_policy: {e}; refusing to assume it is safe"
                ))
            })?;
            if !inventory.unsafe_names.is_empty() {
                return Err(DaemonError::Refused(unsafe_swap_refusal(
                    &inventory.unsafe_names,
                )));
            }
            if inventory.areas == 0 {
                "enforced: no swap".to_string()
            } else {
                "enforced: RAM-only zram or independently backed encrypted swap only".to_string()
            }
        } else {
            "not required".to_string()
        };

        Ok(SecurityPosture {
            platform: "linux",
            core_dump_disabled,
            memory_lock_mode: lock_mode.as_str().to_string(),
            secret_buffers_locked,
            process_locked,
            swap_policy,
            memory_budget: None,
        })
    }
}

/// Apply the daemon's process controls and memory budget before attach,
/// then record the resulting posture. On Linux, failure to enforce a
/// required control refuses attach. Per-buffer locking is best effort.
/// Other hosts refuse whole-process locking, required swap verification
/// and measured memory budgets.
pub fn apply(config: &VolumeConfig) -> Result<SecurityPosture, DaemonError> {
    *posture_slot().lock() = None;
    // Read before anything is applied: `apply` is public and does not
    // validate, and a mode outside the closed set refuses here.
    let lock_mode = config.security.lock_mode()?;
    let memory_budget = memory::verify(config)?;
    let mut posture = apply_process(config, lock_mode)?;
    posture.memory_budget = memory_budget;
    *posture_slot().lock() = Some(posture.clone());
    Ok(posture)
}

/// Apply this process's core-dump, memory-lock and swap controls before it
/// loads credentials. Call once at the process entry point. The daemon's
/// cgroup budget and published attach posture belong to [`apply`].
pub fn protect_credentials(config: &VolumeConfig) -> Result<(), DaemonError> {
    apply_process(config, config.security.lock_mode()?).map(|_| ())
}

#[cfg(target_os = "linux")]
use linux::apply as apply_process;

#[cfg(not(target_os = "linux"))]
fn apply_process(
    config: &VolumeConfig,
    lock_mode: MemoryLockMode,
) -> Result<SecurityPosture, DaemonError> {
    if lock_mode == MemoryLockMode::All {
        return Err(DaemonError::Unsupported(
            "security.memory_lock_mode = \"all\" requires Linux".into(),
        ));
    }
    if config.security.require_secure_swap_policy {
        return Err(DaemonError::Unsupported(
            "security.require_secure_swap_policy requires Linux".into(),
        ));
    }
    tracing::warn!(
        "[security] settings are not enforced on this platform (development host); \
         production runs on Linux"
    );
    maki_crypto::secret::set_page_locking(false);
    Ok(SecurityPosture {
        platform: "unsupported-platform",
        core_dump_disabled: false,
        memory_lock_mode: lock_mode.as_str().to_string(),
        secret_buffers_locked: false,
        process_locked: false,
        swap_policy: "not enforced (platform)".to_string(),
        memory_budget: None,
    })
}

/// How many more bytes this process can lock; `None` without a limit.
#[cfg(target_os = "linux")]
pub(crate) fn room_to_lock() -> Option<u64> {
    let limit = memory::linux::memlock_limit()
        .ok()
        .filter(|l| *l != u64::MAX)?;
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    room_below(limit, &status)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn room_to_lock() -> Option<u64> {
    None
}

/// What a process with this `/proc/self/status` can lock below `limit`,
/// which does not bind one with `CAP_IPC_LOCK`.
#[cfg(target_os = "linux")]
fn room_below(limit: u64, status: &str) -> Option<u64> {
    const CAP_IPC_LOCK: u32 = 14;
    let field = |name: &str| {
        let mut lines = status.lines();
        lines.find_map(|line| Some(line.strip_prefix(name)?.trim()))
    };
    let capabilities = field("CapEff:").and_then(|set| u64::from_str_radix(set, 16).ok());
    if capabilities.is_some_and(|set| set >> CAP_IPC_LOCK & 1 == 1) {
        return None;
    }
    let locked = field("VmLck:").and_then(|size| size.strip_suffix("kB")?.trim().parse().ok());
    Some(limit.saturating_sub(locked.unwrap_or(0) * 1024))
}

/// Recovery can consume substantial memory. Refuse readiness if the measured
/// policy no longer leaves its required operating headroom.
pub fn recheck_memory_budget(config: &VolumeConfig) -> Result<(), DaemonError> {
    let observed = memory::verify(config)?;
    if let Some(posture) = posture_slot().lock().as_mut() {
        posture.memory_budget = observed;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swap_parser_flags_only_unencrypted_non_zram_entries() {
        let swaps = "Filename\t\t\t\tType\t\tSize\tUsed\tPriority
/dev/zram0                              partition\t8388604\t0\t100
/dev/dm-3                               partition\t4194300\t0\t-2
/swapfile                               file\t\t1048572\t0\t-3
";
        let classify = |name: &str| match name {
            "/dev/dm-3" => SwapSafety::Encrypted,
            "/dev/zram0" => SwapSafety::RamOnly,
            _ => SwapSafety::Unsafe,
        };
        let flagged = unsafe_swaps(swaps, classify).unwrap();
        assert_eq!(flagged, vec!["/swapfile".to_string()]);
        assert!(
            unsafe_swaps("Filename Type Size Used Priority\n", |_| SwapSafety::Unsafe)
                .unwrap()
                .is_empty()
        );
        assert!(
            unsafe_swaps("", |_| SwapSafety::Unsafe).is_err(),
            "an empty file is not the /proc/swaps format"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn what_is_locked_already_and_a_capability_count_for_the_limit() {
        let status = |capabilities: &str| {
            format!("Name:\tnbdkit\nVmLck:\t    2048 kB\nCapEff:\t{capabilities}\n")
        };
        assert_eq!(
            room_below(3 << 20, &status("0000000000000000")),
            Some(1 << 20)
        );
        assert_eq!(
            room_below(3 << 20, &status("000001ffffffbfff")),
            Some(1 << 20)
        );
        assert_eq!(room_below(1 << 20, &status("0000000000000000")), Some(0));
        assert_eq!(room_below(3 << 20, &status("0000000000004000")), None);
        assert_eq!(room_below(3 << 20, ""), Some(3 << 20));
    }

    /// The policy refuses by the unsafe names and words its posture by
    /// whether any swap is in use, from one classification of the file.
    #[test]
    fn the_swap_inventory_counts_every_area_and_names_the_unsafe_ones() {
        let swaps = "Filename\tType\tSize\tUsed\tPriority
/dev/zram0 partition 8388604 0 100
/swap\\040file file 1048572 0 -3
";
        let classify = |name: &str| match name {
            "/dev/zram0" => SwapSafety::RamOnly,
            _ => SwapSafety::Unsafe,
        };
        assert_eq!(
            swap_inventory(swaps, classify).unwrap(),
            SwapInventory {
                areas: 2,
                unsafe_names: vec!["/swap file".to_string()],
            }
        );
        assert_eq!(
            swap_inventory("Filename Type Size Used Priority\n", classify).unwrap(),
            SwapInventory {
                areas: 0,
                unsafe_names: Vec::new(),
            }
        );
    }

    /// `/proc/swaps` and mountinfo share one decoder of the kernel's four
    /// escapes, which refuses every other backslash sequence.
    #[test]
    fn kernel_path_escapes_decode_once_and_refuse_anything_else() {
        assert_eq!(
            unescape_kernel_path(br"/a\040b\011c\012d\134e\134040").unwrap(),
            b"/a b\tc\nd\\e\\040".to_vec()
        );
        assert_eq!(
            unescape_kernel_path(br"/a\04"),
            Err(KernelEscapeError::Truncated)
        );
        assert_eq!(
            unescape_kernel_path(br"/a\777"),
            Err(KernelEscapeError::Unknown)
        );
        assert_eq!(
            unescape_kernel_path(br"/a\000"),
            Err(KernelEscapeError::Unknown)
        );
    }

    /// MAKI-017: an unreadable `backing_dev` (EACCES/EIO) is ambiguous and must
    /// fail closed as Unsafe, not be trusted as RAM-only; only a genuinely
    /// absent attribute (NotFound) or an explicit `none` is RAM-only.
    #[test]
    fn zram_backing_read_failure_is_unsafe_not_ram_only() {
        use std::io::ErrorKind;
        let enc = |t: &str| t == "/dev/mapper/cryptswap";
        // Genuinely RAM-only: no writeback support, or writeback disabled.
        assert_eq!(
            classify_zram_backing(Err(ErrorKind::NotFound), enc),
            SwapSafety::RamOnly
        );
        assert_eq!(
            classify_zram_backing(Ok("none\n".to_string()), enc),
            SwapSafety::RamOnly
        );
        // Ambiguous read failures must not be trusted as RAM-only.
        for kind in [ErrorKind::PermissionDenied, ErrorKind::Other] {
            assert_eq!(
                classify_zram_backing(Err(kind), enc),
                SwapSafety::Unsafe,
                "{kind:?}"
            );
        }
        // A readable writeback target is classified by whether it is encrypted.
        assert_eq!(
            classify_zram_backing(Ok("/dev/sda2\n".to_string()), enc),
            SwapSafety::Unsafe
        );
        assert_eq!(
            classify_zram_backing(Ok("/dev/mapper/cryptswap\n".to_string()), enc),
            SwapSafety::Encrypted
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "security_swap_tests.rs"]
mod swap_topology_tests;
