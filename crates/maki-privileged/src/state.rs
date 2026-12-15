//! Root-controlled attach state. Every directory is opened relative to an
//! already verified descriptor; symlinks and non-root writable ancestors
//! are refused before any lock or record is opened.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::config::{check_abs_path, check_instance_name, check_lvm_name, check_uuid};
use crate::plan::{AttachmentIdentity, ATTACH_LOCK_FILE, BOUND_DEVICE_RECORD_DIR};
use crate::probe::nbd_index;

const CONFIG_MAX_BYTES: u64 = 64 * 1024;
// A record can include both the 64 KiB configuration's identity and a
// verified 64 KiB LVM report/topology. Allow JSON escaping and envelope
// overhead while keeping reads and serialization strictly bounded.
const RECORD_MAX_BYTES: u64 = 4 * CONFIG_MAX_BYTES;
// No host has more attachments than NBD devices; allocation reads at most
// this many block devices too.
const STATE_MAX_ENTRIES: usize = 65_536;

#[derive(Default)]
struct RecordBuffer(Vec<u8>);

impl Write for RecordBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > RECORD_MAX_BYTES as usize - self.0.len() {
            return Err(invalid("attach record exceeds size limit"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BoundDeviceRecord {
    pub version: u32,
    pub volume: String,
    pub attachment: AttachmentIdentity,
    pub device: String,
    /// Set as the device's kernel backend identifier when the helper
    /// connects it, and checked against the live kernel backend attribute,
    /// including before rollback.
    pub connection_id: String,
    /// Kernel identity captured with this backend still connected, before mount.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<crate::exec::recover::RecoveryProof>,
    /// Verified LVM identity published before activation. It authorizes only
    /// scoped recovery of that exact mapping if activation outlives the helper.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_intent: Option<crate::exec::recover::RecoveryIntent>,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

impl BoundDeviceRecord {
    fn validate(&self) -> io::Result<()> {
        check_instance_name(&self.volume).map_err(|e| invalid(e.to_string()))?;
        check_uuid("volume_uuid", &self.attachment.volume_uuid)
            .map_err(|e| invalid(e.to_string()))?;
        check_abs_path("nbd_socket", &self.attachment.nbd_socket)
            .map_err(|e| invalid(e.to_string()))?;
        check_abs_path("mountpoint", &self.attachment.mountpoint)
            .map_err(|e| invalid(e.to_string()))?;
        check_lvm_name("vg_name", &self.attachment.vg_name).map_err(|e| invalid(e.to_string()))?;
        check_lvm_name("lv_name", &self.attachment.lv_name).map_err(|e| invalid(e.to_string()))?;
        if let Some(pins) = &self.attachment.lvm_identity {
            crate::config::check_lvm_identity(pins).map_err(|e| invalid(e.to_string()))?;
        }
        let nonce = self
            .connection_id
            .strip_prefix("maki-")
            .ok_or_else(|| invalid("invalid attachment identifier"))?;
        check_uuid("connection_id", nonce).map_err(|e| invalid(e.to_string()))?;
        if self.version != 1 || nbd_index(&self.device).is_none() {
            return Err(invalid("unsupported or invalid attach record"));
        }
        if self.recovery.is_some() && self.recovery_intent.is_some() {
            return Err(invalid("attach record has conflicting recovery states"));
        }
        if let Some(intent) = &self.recovery_intent {
            intent.validate(self)?;
        }
        Ok(())
    }
}

pub(crate) struct TrustedState {
    directory: File,
    owner: u32,
    /// Where the directory is, for messages only: everything is opened
    /// relative to `directory`.
    path: PathBuf,
    /// Test seam: the record writes counted so far and the one made to fail.
    #[cfg(test)]
    write_faults: std::sync::Mutex<WriteFaults>,
}

/// Where a record write that a test makes fail stops.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WriteFault {
    /// Before its temporary file exists, as the state directory's full
    /// filesystem fails it (ENOSPC): the record on disk is the earlier one.
    BeforeTemporary,
    /// After the rename, when syncing the directory fails (EIO): the new
    /// record is the one on disk, and the write still reports the failure.
    AfterRename,
}

#[cfg(test)]
#[derive(Debug, Default)]
struct WriteFaults {
    writes: usize,
    fail: Option<(usize, WriteFault)>,
}

/// Name what could not be opened or locked. The operating system's error
/// alone ("No such file or directory") says neither which of the helper's
/// files it is about nor, to a caller that is not the files' `owner`, that
/// the helper runs as that user. The error keeps its kind.
pub(crate) fn named(what: &str, path: &Path, owner: u32, error: io::Error) -> io::Error {
    // SAFETY: geteuid has no preconditions.
    let caller = unsafe { libc::geteuid() };
    let hint = if error.kind() == io::ErrorKind::PermissionDenied && caller != owner {
        match owner {
            0 => "; run this command as root".to_string(),
            owner => format!("; run this command as uid {owner}"),
        }
    } else {
        String::new()
    };
    io::Error::new(
        error.kind(),
        format!("{what} {}: {error}{hint}", path.display()),
    )
}

/// Refuse the directory `file`, which is `path` on the walk below `/`,
/// unless `owner` owns it and neither group nor others may write it. The
/// refusal names the directory, the rule and what was found, as
/// `check_mount_target` does: the caller names only the path it walked.
fn trusted_directory(file: &File, owner: u32, path: &Path) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_dir() || metadata.uid() != owner || metadata.mode() & 0o022 != 0 {
        let owner = match owner {
            0 => "root".to_string(),
            owner => format!("uid {owner}"),
        };
        let what = if metadata.is_dir() {
            ""
        } else {
            "not a directory, "
        };
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} must be a directory owned by {owner} without group or other write access; it \
                 is {what}owned by uid {} with mode {:04o}",
                path.display(),
                metadata.uid(),
                metadata.mode() & 0o7777,
            ),
        ));
    }
    Ok(())
}

/// The directory `relative` below `directory`, which is `/` outside tests,
/// opened one component at a time without following a link, each checked
/// with [`trusted_directory`] through the descriptor that is then used. With
/// `create`, only the last component may be created. The attach state and
/// the attach configuration's directories are both walked so; errors name
/// the component, and the caller says which walk it was.
pub(crate) fn trusted_walk(
    mut directory: File,
    relative: &Path,
    owner: u32,
    create: bool,
) -> io::Result<File> {
    let mut reached = PathBuf::from("/");
    trusted_directory(&directory, owner, &reached)?;
    let components: Vec<_> = relative.components().collect();
    for (index, component) in components.iter().enumerate() {
        let Component::Normal(name) = component else {
            return Err(invalid(format!(
                "{} is not allowed: the path must not contain `..`",
                reached.join(component.as_os_str()).display()
            )));
        };
        reached.push(name);
        let name = CString::new(name.as_bytes()).map_err(|_| invalid("invalid directory"))?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY;
        let child = match openat(&directory, &name, flags, 0) {
            Ok(child) => child,
            Err(e)
                if create
                    && e.kind() == io::ErrorKind::NotFound
                    && index + 1 == components.len() =>
            {
                // Only the final helper directory may be created. Its
                // parent has already been verified through a held fd.
                let rc = unsafe { libc::mkdirat(directory.as_raw_fd(), name.as_ptr(), 0o700) };
                if rc != 0 && io::Error::last_os_error().kind() != io::ErrorKind::AlreadyExists {
                    return Err(io::Error::last_os_error());
                }
                openat(&directory, &name, flags, 0)?
            }
            Err(e) => return Err(e),
        };
        trusted_directory(&child, owner, &reached)?;
        directory = child;
    }
    Ok(directory)
}

fn private_regular_file(file: &File, owner: u32) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "attach state must be a private root-owned regular file with one link",
        ));
    }
    Ok(())
}

pub(crate) fn openat(directory: &File, name: &CString, flags: i32, mode: u32) -> io::Result<File> {
    // SAFETY: the directory descriptor and NUL-terminated name are valid;
    // a successful open returns a new descriptor owned by the File.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            mode,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// The held exclusive `attach.lock`. A `flock` lock belongs to the open file
/// description, which every command the helper forks shares until its `exec`
/// closes its copy, so closing the descriptor alone would leave the lock held
/// for such a child. Dropping unlocks first.
pub struct StateLock(File);

impl Drop for StateLock {
    fn drop(&mut self) {
        // Releasing a held lock does not fail on a valid descriptor; the
        // close that follows still releases it where no child shares it.
        let _ = self.0.unlock();
    }
}

impl TrustedState {
    pub fn open() -> io::Result<Self> {
        Self::open_beneath(
            File::open("/")?,
            Path::new(BOUND_DEVICE_RECORD_DIR)
                .strip_prefix("/")
                .unwrap(),
            0,
        )
    }

    pub fn open_existing() -> io::Result<Self> {
        Self::open_existing_beneath(
            File::open("/")?,
            Path::new(BOUND_DEVICE_RECORD_DIR)
                .strip_prefix("/")
                .unwrap(),
            0,
        )
    }

    pub(crate) fn open_beneath(directory: File, relative: &Path, owner: u32) -> io::Result<Self> {
        Self::open_named(directory, relative, owner, true)
    }

    pub(crate) fn open_existing_beneath(
        directory: File,
        relative: &Path,
        owner: u32,
    ) -> io::Result<Self> {
        Self::open_named(directory, relative, owner, false)
    }

    /// The attach state directory `relative` below `directory`, which is `/`
    /// outside tests: an error names the directory as that path.
    fn open_named(directory: File, relative: &Path, owner: u32, create: bool) -> io::Result<Self> {
        Self::open_directory(directory, relative, owner, create).map_err(|error| {
            named(
                "attach state directory",
                &Path::new("/").join(relative),
                owner,
                error,
            )
        })
    }

    fn open_directory(
        directory: File,
        relative: &Path,
        owner: u32,
        create: bool,
    ) -> io::Result<Self> {
        Ok(Self {
            directory: trusted_walk(directory, relative, owner, create)?,
            owner,
            path: Path::new("/").join(relative),
            #[cfg(test)]
            write_faults: std::sync::Mutex::default(),
        })
    }

    /// An error about `attach.lock`, named by its path.
    fn lock_error(&self, error: io::Error) -> io::Error {
        named(
            "attach lock",
            &self.path.join(ATTACH_LOCK_FILE),
            self.owner,
            error,
        )
    }

    fn lock_file(&self) -> io::Result<File> {
        let name = CString::new(ATTACH_LOCK_FILE).unwrap();
        openat(&self.directory, &name, libc::O_RDWR | libc::O_CREAT, 0o600)
            .and_then(|file| private_regular_file(&file, self.owner).map(|()| file))
            .map_err(|error| self.lock_error(error))
    }

    /// Whether the held `lock` is still on the file `attach.lock` names,
    /// with no other name. The file is checked when it is opened, but a
    /// request can wait in `flock` for a long time: root may remove the
    /// file meanwhile (an `rm` in this directory meant for a record), and a
    /// later helper then creates and locks a new one at once, while this one
    /// is granted the lock on the removed inode once its holder lets go.
    fn still_named(&self, lock: &StateLock) -> io::Result<bool> {
        let name = CString::new(ATTACH_LOCK_FILE).unwrap();
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: a valid directory descriptor, a NUL-terminated name and
        // initialized storage; the name is not followed if it is a link.
        let rc = unsafe {
            libc::fstatat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            let error = io::Error::last_os_error();
            return match error.kind() {
                io::ErrorKind::NotFound => Ok(false),
                _ => Err(self.lock_error(error)),
            };
        }
        let held = lock.0.metadata().map_err(|error| self.lock_error(error))?;
        // libc identity fields can be narrower than MetadataExt's u64.
        #[allow(clippy::unnecessary_cast)]
        let same = stat.st_dev as u64 == held.dev() && stat.st_ino as u64 == held.ino();
        Ok(same && held.nlink() == 1)
    }

    /// Takes the lock with `take` until it is granted on the file the name
    /// refers to. A lock on any other file is released and taken again from
    /// the open, which also checks the file again: so a helper waits for one
    /// that holds the lock on a file created after a removal, a verification
    /// fails as if the file had been missing, and a second name is refused.
    fn take_named(
        &self,
        deadline: Option<Instant>,
        mut take: impl FnMut() -> io::Result<StateLock>,
    ) -> io::Result<StateLock> {
        loop {
            let lock = take()?;
            if self.still_named(&lock)? {
                return Ok(lock);
            }
            if deadline.is_some_and(|limit| Instant::now() >= limit) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the attach lock was replaced and its deadline expired",
                ));
            }
        }
    }

    pub fn lock(&self) -> io::Result<StateLock> {
        self.take_named(None, || {
            let file = self.lock_file()?;
            file.lock().map_err(|error| self.lock_error(error))?;
            Ok(StateLock(file))
        })
    }

    /// Take the lock in turn, but give up at `deadline` rather than wait for
    /// as long as the helpers ahead of this one run.
    ///
    /// Requests that block in `flock` form a queue that the kernel serves in
    /// order, and every other helper blocks. A caller that only retried a
    /// non-blocking attempt would get the lock only when nobody is queued,
    /// so every helper that queued meanwhile would overtake it. The blocking
    /// request therefore runs on a thread of its own. At the deadline it is
    /// abandoned: a lock granted to it later is dropped with the channel it
    /// is sent into, which releases it, and the helper's exit ends a request
    /// that is still queued.
    pub fn lock_until(&self, deadline: Instant) -> io::Result<StateLock> {
        self.take_named(Some(deadline), || self.lock_once_until(deadline))
    }

    fn lock_once_until(&self, deadline: Instant) -> io::Result<StateLock> {
        let file = self.lock_file()?;
        match file.try_lock() {
            Ok(()) => return Ok(StateLock(file)),
            Err(std::fs::TryLockError::Error(error)) => return Err(error),
            Err(std::fs::TryLockError::WouldBlock) => {}
        }
        let held = || {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "the attach lock is held by another helper",
            )
        };
        let wait = deadline.saturating_duration_since(Instant::now());
        if wait.is_zero() {
            return Err(held());
        }
        let (granted, answer) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("attach-lock".into())
            .spawn(move || {
                let _ = granted.send(file.lock().map(|()| StateLock(file)));
            })?;
        match answer.recv_timeout(wait) {
            Ok(result) => result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(held()),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::other(
                "the attach lock request ended without an answer",
            )),
        }
    }

    /// Make record write number `at` (from 1, counted from this call) fail
    /// as `how` says; `None` stops failing writes. Either way the count
    /// starts again.
    #[cfg(test)]
    pub(crate) fn fail_write(&self, fault: Option<(usize, WriteFault)>) {
        *self.write_faults.lock().unwrap() = WriteFaults {
            writes: 0,
            fail: fault,
        };
    }

    /// The record writes since the last [`Self::fail_write`], or since
    /// this state was opened.
    #[cfg(test)]
    pub(crate) fn writes(&self) -> usize {
        self.write_faults.lock().unwrap().writes
    }

    /// Count one record write and say whether it is the one to fail.
    #[cfg(test)]
    fn next_write_fault(&self) -> Option<WriteFault> {
        let mut faults = self.write_faults.lock().unwrap();
        faults.writes += 1;
        let at = faults.writes;
        faults
            .fail
            .and_then(|(faulted, how)| (faulted == at).then_some(how))
    }

    /// How many lock requests of this process wait for `attach.lock`, from
    /// `/proc/locks`. Only the inode number is compared, not the device, so
    /// the process id keeps a blocked request on another filesystem's file
    /// with the same inode number out of the count.
    #[cfg(test)]
    pub(crate) fn lock_waiters(&self) -> usize {
        let inode = format!(":{}", self.lock_file().unwrap().metadata().unwrap().ino());
        let pid = std::process::id().to_string();
        std::fs::read_to_string("/proc/locks")
            .unwrap()
            .lines()
            .filter(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                fields.get(1) == Some(&"->")
                    && fields.contains(&pid.as_str())
                    && fields
                        .iter()
                        .any(|field| field.matches(':').count() == 2 && field.ends_with(&inode))
            })
            .count()
    }

    /// Verification joins the same exclusive lock without creating a file.
    pub fn lock_existing(&self) -> io::Result<StateLock> {
        let name = CString::new(ATTACH_LOCK_FILE).unwrap();
        self.take_named(None, || {
            let file = openat(&self.directory, &name, libc::O_RDONLY | libc::O_NOATIME, 0)
                .and_then(|file| private_regular_file(&file, self.owner).map(|()| file))
                .and_then(|file| file.lock().map(|()| file))
                .map_err(|error| self.lock_error(error))?;
            Ok(StateLock(file))
        })
    }

    fn record_name(volume: &str) -> io::Result<CString> {
        check_instance_name(volume).map_err(|e| invalid(e.to_string()))?;
        CString::new(format!("{volume}.nbd")).map_err(|_| invalid("invalid volume name"))
    }

    pub fn read(&self, volume: &str) -> io::Result<Option<BoundDeviceRecord>> {
        self.read_record(volume, false)
    }

    pub fn read_for_verify(&self, volume: &str) -> io::Result<Option<BoundDeviceRecord>> {
        self.read_record(volume, true)
    }

    fn read_record(&self, volume: &str, no_atime: bool) -> io::Result<Option<BoundDeviceRecord>> {
        let name = Self::record_name(volume)?;
        let flags = libc::O_RDONLY | if no_atime { libc::O_NOATIME } else { 0 };
        let file = match openat(&self.directory, &name, flags, 0) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        private_regular_file(&file, self.owner)?;
        let mut bytes = Vec::new();
        file.take(RECORD_MAX_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > RECORD_MAX_BYTES {
            return Err(invalid("attach record exceeds size limit"));
        }
        let record: BoundDeviceRecord = serde_json::from_slice(&bytes).map_err(|_| {
            invalid("invalid attach record; legacy device-only records are not trusted")
        })?;
        record.validate()?;
        if record.volume != volume {
            return Err(invalid("attach record belongs to a different volume"));
        }
        Ok(Some(record))
    }

    /// The NBD device each other volume's trusted record names, by device.
    ///
    /// A record can outlive its connection: a helper killed after publishing
    /// it and before connecting, or after disconnecting and before retiring
    /// it, leaves one whose device shows no backend, holder or mount. Such a
    /// device is still that volume's, so sysfs alone cannot show a device to
    /// be unclaimed. Call with the attach lock held, which every writer of
    /// these records holds.
    ///
    /// Every `<volume>.nbd` entry must be a readable trusted record. One that
    /// is not may name any device, so the listing fails and names the entry
    /// instead of leaving it out. Other names (the lock, a temporary record
    /// of a killed write) are not records.
    pub fn devices_of_other_volumes(&self, volume: &str) -> io::Result<BTreeMap<String, String>> {
        let mut devices = BTreeMap::new();
        for record in self.records_of_other_volumes(volume)? {
            devices.entry(record.device).or_insert(record.volume);
        }
        Ok(devices)
    }

    /// Every other volume's trusted record, by volume name, read as
    /// [`Self::devices_of_other_volumes`] reads them: an entry that cannot
    /// be read fails the listing and is named.
    pub fn records_of_other_volumes(&self, volume: &str) -> io::Result<Vec<BoundDeviceRecord>> {
        // List the directory this descriptor holds, wherever its path now
        // leads; each record is then opened relative to the descriptor.
        let listing = format!("/proc/self/fd/{}", self.directory.as_raw_fd());
        let mut names = Vec::new();
        for (count, entry) in std::fs::read_dir(listing)?.enumerate() {
            if count >= STATE_MAX_ENTRIES {
                return Err(invalid("attach state directory exceeds the listing limit"));
            }
            let name = entry?.file_name();
            if name.as_bytes().ends_with(b".nbd") {
                names.push(name);
            }
        }
        names.sort();
        let mut records = Vec::new();
        for name in names {
            let unreadable = |error: io::Error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "attach record {:?} cannot be read: {error}. It may name any NBD device, \
                         so no device is chosen while it exists; resolve that volume's \
                         attachment, or remove the record once nothing of it remains",
                        Path::new(BOUND_DEVICE_RECORD_DIR).join(&name),
                    ),
                )
            };
            let other = name
                .to_str()
                .and_then(|name| name.strip_suffix(".nbd"))
                .filter(|other| check_instance_name(other).is_ok())
                .ok_or_else(|| unreadable(invalid("not a volume's record name")))?;
            if other == volume {
                continue;
            }
            // An entry removed since the listing reserves nothing.
            records.extend(self.read(other).map_err(unreadable)?);
        }
        Ok(records)
    }

    pub fn write(&self, record: &BoundDeviceRecord) -> io::Result<()> {
        record.validate()?;
        // Validate the actual encoded size before creating a temporary file.
        // Oversized state never replaces an earlier cleanup authority.
        let mut bytes = RecordBuffer::default();
        serde_json::to_writer(&mut bytes, record).map_err(|e| invalid(e.to_string()))?;
        let destination = Self::record_name(&record.volume)?;
        let temporary = CString::new(format!(
            ".{}.{}.{}.tmp",
            record.volume,
            std::process::id(),
            record.connection_id,
        ))
        .map_err(|_| invalid("invalid temporary record name"))?;
        // A failure to store the record (a full or failing `/run`) names it:
        // the operating system's error alone does not say which file.
        self.store(&bytes.0, &temporary, &destination)
            .map_err(|error| {
                let path = self.path.join(format!("{}.nbd", record.volume));
                named("attach record", &path, self.owner, error)
            })
    }

    /// Write `bytes` under `temporary`, sync them, rename them over
    /// `destination` and sync the directory.
    fn store(&self, bytes: &[u8], temporary: &CString, destination: &CString) -> io::Result<()> {
        #[cfg(test)]
        let fault = self.next_write_fault();
        #[cfg(test)]
        if fault == Some(WriteFault::BeforeTemporary) {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let mut file = openat(
            &self.directory,
            temporary,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )?;
        let result = (|| {
            private_regular_file(&file, self.owner)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            let rc = unsafe {
                libc::renameat(
                    self.directory.as_raw_fd(),
                    temporary.as_ptr(),
                    self.directory.as_raw_fd(),
                    destination.as_ptr(),
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            #[cfg(test)]
            if fault == Some(WriteFault::AfterRename) {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            self.directory.sync_all()
        })();
        // Only remove the temporary name created exclusively by this call.
        let _ = unsafe { libc::unlinkat(self.directory.as_raw_fd(), temporary.as_ptr(), 0) };
        result
    }

    pub fn remove(&self, volume: &str) -> io::Result<()> {
        let name = Self::record_name(volume)?;
        let rc = unsafe { libc::unlinkat(self.directory.as_raw_fd(), name.as_ptr(), 0) };
        if rc != 0 && io::Error::last_os_error().kind() != io::ErrorKind::NotFound {
            return Err(io::Error::last_os_error());
        }
        self.directory.sync_all()
    }
}

/// Every executing verb accepts only an existing root-controlled config: it
/// runs as root on what the file says (R5-030). Plans read any file.
pub(crate) fn read_verify_config(path: &Path) -> io::Result<String> {
    let relative = path
        .strip_prefix("/")
        .map_err(|_| invalid("config path must be absolute"))?;
    read_config_beneath(File::open("/")?, relative, 0)
}

fn read_config_beneath(directory: File, relative: &Path, owner: u32) -> io::Result<String> {
    let parent = relative
        .parent()
        .ok_or_else(|| invalid("config path has no parent"))?;
    let name = relative
        .file_name()
        .ok_or_else(|| invalid("config path has no filename"))?;
    let directory = trusted_walk(directory, parent, owner, false)?;
    let name = CString::new(name.as_bytes()).map_err(|_| invalid("invalid config filename"))?;
    let file = openat(&directory, &name, libc::O_RDONLY | libc::O_NOATIME, 0)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() != 1
    {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied,
            "attach config must be a root-owned regular file without group/other write access and with one link"));
    }
    let mut content = String::new();
    file.take(CONFIG_MAX_BYTES + 1)
        .read_to_string(&mut content)?;
    if content.len() as u64 > CONFIG_MAX_BYTES {
        return Err(invalid("attach config exceeds size limit"));
    }
    Ok(content)
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;
