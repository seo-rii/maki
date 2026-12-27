//! `maki-backing` — the volume backing-store abstraction (SPEC §21).
//!
//! A `Backing` is a confined, filesystem-like namespace rooted at the volume
//! directory (`/var/lib/maki/<volume>`). All paths are relative,
//! forward-slash separated, and may never escape the root.
//!
//! Durability model mirrors POSIX:
//! - `write_at` data is volatile until `sync_data` on that file succeeds,
//! - namespace operations (create/remove/rename) are volatile until
//!   `sync_dir` on the parent directory succeeds.
//!
//! `FileBacking` talks to a real filesystem; `MemBacking` is an in-memory
//! stand-in; `maki-test-support::CrashableBacking` simulates crashes.

// Diagnostics go through `tracing`: the `print!` family panics when the
// write fails (a closed pipe, a full disk). Tests may print.
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

// Volume files are addressed with 64-bit offsets throughout. A 32-bit glibc
// target's `off_t` (and the plain `open`, `fallocate` and `stat` calls that
// take it) cannot address a file past 2 GiB, so Maki is built and packaged
// for 64-bit targets only.
#[cfg(not(target_pointer_width = "64"))]
compile_error!("Maki supports 64-bit targets only: volume files need a 64-bit off_t");

pub mod configured;
pub mod file;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
pub mod mem;
pub mod path;
pub mod remote_witness;
mod rollback;
pub mod witness;
pub use rollback::gc as remote_gc;
pub use rollback::{ReadOnlyRollbackBacking, RollbackBacking, MARKER as ROLLBACK_MARKER};

pub use file::FileBacking;
pub use mem::MemBacking;

/// Root names shared by directory and container initializers. A volume
/// created in the directory must neither occupy nor hide a container.
pub mod container {
    /// The published container.
    pub const CONTAINER: &str = "container";
    /// A container whose creation has not finished. Never read.
    pub const STAGED: &str = "container.next";
    /// Held exclusively while a container is created or attached.
    pub const LOCK: &str = "container.lock";
}

/// Ceiling for [`raise_open_file_limit`]: Linux's default `fs.nr_open`.
#[cfg(unix)]
const OPEN_FILE_LIMIT_CAP: u64 = 1 << 20;

/// Raise the soft `RLIMIT_NOFILE` to the hard limit (at most 2^20) and return
/// the soft limit now in effect; never lowers it.
///
/// Every cataloged shard keeps its data file open, and systemd starts
/// services with a soft limit of 1024 under a much higher hard limit, so a
/// volume with about a thousand shards would fail with EMFILE (BUG-124).
/// Nothing here uses `select(2)`, the reason that soft limit stays low.
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)] // `rlim_t` is `u64` on Linux, not on every Unix
pub fn raise_open_file_limit() -> io::Result<u64> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes into a valid, owned struct.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let target = (limit.rlim_max as u64).min(OPEN_FILE_LIMIT_CAP) as libc::rlim_t;
    if limit.rlim_cur >= target {
        return Ok(limit.rlim_cur as u64);
    }
    limit.rlim_cur = target;
    // SAFETY: setrlimit reads a valid struct; the soft limit stays within
    // the unchanged hard limit.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(target as u64)
}

/// No descriptor limit to raise on this platform.
#[cfg(not(unix))]
pub fn raise_open_file_limit() -> io::Result<u64> {
    Ok(u64::MAX)
}

// Share the executable crash model with this crate's unit tests without a
// dependency cycle through maki-test-support.
#[cfg(test)]
extern crate self as maki_backing;

// Rollback fixtures put the witness on another filesystem than the backing.
#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/support/other_filesystem.rs"]
mod other_filesystem;

use std::io;
use std::sync::Arc;

/// What [`Backing::try_lock`] answers when another holder has the lock file
/// `path`: `WouldBlock`, naming the file. Every backing answers so, a test
/// double included, so that a caller that words its own lock sees the same
/// error everywhere.
pub fn lock_held(path: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        format!("{path} is held by another process"),
    )
}

/// `error`, met taking a lock, with a held lock ([`lock_held`]) reworded by
/// `text`; any other error is returned unchanged.
pub fn reword_held_lock(error: io::Error, text: impl FnOnce() -> String) -> io::Error {
    if error.kind() == io::ErrorKind::WouldBlock {
        io::Error::new(io::ErrorKind::WouldBlock, text())
    } else {
        error
    }
}

/// What SPEC §21 prescribes when a volume's exclusive lock is held.
pub const VOLUME_ALREADY_ATTACHED: &str = "VOLUME_ALREADY_ATTACHED";

/// Take a volume's own exclusive lock, `volume.lock` or a rollback-protected
/// root's `rollback.lock`, through [`Backing::try_lock`]: a held one fails
/// with `WouldBlock` and [`VOLUME_ALREADY_ATTACHED`].
pub fn try_lock_volume(backing: &dyn Backing, path: &str) -> io::Result<Box<dyn VolumeLock>> {
    backing
        .try_lock(path)
        .map_err(|error| reword_held_lock(error, || VOLUME_ALREADY_ATTACHED.to_string()))
}

/// An open file within a backing namespace. Positional I/O only.
pub trait BackingFile: Send + Sync {
    /// The volume cipher and authenticated shard path for sealed slot headers.
    fn slot_cipher(&self) -> Option<(&dyn MetadataCipher, &str)> {
        None
    }

    /// Read exactly `buf.len()` bytes at `offset`, or fail with
    /// `UnexpectedEof` if the file is too short, or if a backing that
    /// authenticates what it stores finds the bytes damaged.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;

    /// Write all of `data` at `offset`, extending the file if needed.
    /// The write is volatile until `sync_data` succeeds.
    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()>;

    fn set_len(&self, len: u64) -> io::Result<()>;

    /// Replace the complete file, reasserting its length even on a retry.
    /// A backing that stores one framed record can prepare its replacement
    /// before changing the old file. The caller still orders and syncs the
    /// copies, since a failed replacement may have written only a prefix.
    fn replace_contents(&self, data: &[u8]) -> io::Result<()> {
        self.set_len(data.len() as u64)?;
        self.write_at(0, data)
    }

    /// Reserve physical storage for a byte range before the caller publishes
    /// work that will later depend on writing it. Real Linux files override
    /// this with `posix_fallocate`. A successful return allocates every hole
    /// in the range, which keeps later writes there from failing for lack
    /// of filesystem space only where the filesystem overwrites allocated
    /// extents in place. It does not unshare extents the file shares with
    /// another file, so it does not cover them: on XFS with reflink (the
    /// `mkfs.xfs` default since xfsprogs 5.1), a `cp --reflink` copy (GNU
    /// coreutils 9 `cp` defaults to `--reflink=auto`) shares every extent,
    /// `posix_fallocate` still returns success, and an in-place overwrite is
    /// copy-on-write and can fail with ENOSPC. Backing files must not share
    /// extents with copies. Nor does it cover a copy-on-write filesystem,
    /// where every overwrite of data already written needs new space even
    /// without sharing: btrfs by default, and ZFS. A btrfs NOCOW file
    /// (`chattr +C` while it is still empty, or inherited from its directory
    /// at creation) is overwritten in place unless btrfs falls back to
    /// copy-on-write, as it does for an extent a snapshot or reflink shares.
    /// Allocation metadata may remain volatile after this call even when
    /// the file length is already durable. Call `sync_all` before publishing
    /// a journal record that depends on crash-surviving completion space.
    /// In-memory backings may model allocation by extending the file;
    /// extent-aware tests must track unwritten reservations separately.
    /// A zero-length range reserves nothing: every backing returns success
    /// without changing the file (Linux `fallocate(2)` itself would refuse
    /// it with EINVAL).
    ///
    /// An allocation never shrinks the file. The default reads the length
    /// and then grows it in a second call, so it keeps that promise only
    /// where no write extends the file meanwhile: a write past the range's
    /// end that lands between the two calls is cut back to it. A backing
    /// whose files can be written from several threads at once overrides
    /// it with one that checks and grows under one lock, as `MemBacking`
    /// and the crash model do (`posix_fallocate` never shrinks a file).
    fn allocate_range(&self, offset: u64, len: u64) -> io::Result<()> {
        let end = offset
            .checked_add(len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "allocation overflow"))?;
        if len == 0 {
            return Ok(());
        }
        if self.len()? < end {
            self.set_len(end)?;
        }
        Ok(())
    }

    /// Replace an existing byte range with zeroes while allowing the backing
    /// store to release its physical storage. The file length is unchanged,
    /// and the change is volatile until `sync_data` succeeds.
    fn punch_hole(&self, _offset: u64, _len: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "hole punching is not supported by this backing",
        ))
    }

    fn len(&self) -> io::Result<u64>;

    fn is_empty(&self) -> io::Result<bool> {
        Ok(self.len()? == 0)
    }

    /// Forget what the system caches of a durable byte range, so that the
    /// next read asks the disk again: a read that went wrong on its way
    /// leaves its bytes in the page cache. Only a hint; the default and
    /// every backing without such a cache do nothing.
    fn drop_cached(&self, _offset: u64, _len: u64) {}

    /// Say that a byte range will be read soon, so that the system can fetch
    /// it while the caller goes on. Only a hint; the default and every
    /// backing without such a cache do nothing.
    fn will_read(&self, _offset: u64, _len: u64) {}

    /// Make all previously written data durable (fdatasync).
    fn sync_data(&self) -> io::Result<()>;

    /// Make data and allocation metadata durable. In-memory/transactional
    /// backings commit both together; filesystem backings must use fsync.
    fn sync_all(&self) -> io::Result<()> {
        self.sync_data()
    }

    /// The file's owner where the backing has Unix ownership; `None` where
    /// it has none (in-memory and non-Unix backings).
    fn owner(&self) -> io::Result<Option<FileOwner>> {
        Ok(None)
    }

    /// Give the open file to `owner` (`fchown` on the descriptor, no
    /// pathname lookup). Only a privileged process can give a file to
    /// another user, so callers decide when to ask. Like other inode
    /// metadata, the change is volatile until `sync_all` succeeds.
    fn set_owner(&self, owner: FileOwner) -> io::Result<()> {
        let _ = owner;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "file ownership is not supported by this backing",
        ))
    }
}

/// Whether a read failed because the disk cannot return what it holds
/// there: `EIO`, as for a bad sector. A disk that is gone answers so too.
pub fn is_unreadable(error: &io::Error) -> bool {
    // Its number on every Unix.
    const EIO: i32 = 5;
    cfg!(unix) && error.raw_os_error() == Some(EIO)
}

/// A barrier of several steps ([`Backing::begin_barrier`]).
pub trait Barrier {
    /// Make everything durable that was written before, or say that it may
    /// not be. Never put off, not even inside another barrier.
    fn finish(self: Box<Self>) -> io::Result<()>;
}

/// The barrier of a backing that puts no sync off: every step was synced
/// when it was made, and there is nothing to finish.
struct EveryStep;

impl Barrier for EveryStep {
    fn finish(self: Box<Self>) -> io::Result<()> {
        Ok(())
    }
}

/// A Unix file owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileOwner {
    pub uid: u32,
    pub gid: u32,
}

/// Held while a volume is attached; dropping releases the lock at once, even
/// while a child process forked meanwhile still holds a copy of the lock
/// file's descriptor.
pub trait VolumeLock: Send + Sync {}

/// What a backing's witness answers when a caller that is about to report a
/// failure asks it again ([`Backing::ask_witness_again`]).
#[derive(Debug)]
pub enum WitnessAnswer {
    /// It still selects what the backing read, or the backing has none.
    Selects,
    /// The session has stopped for this reason ([`Backing::session_stopped`]),
    /// which is the witness's own answer where it gave one: it no longer
    /// selects what was read, or it answered so that the session stopped (a
    /// denial, an invalid answer). Report it instead of the failure.
    Stopped(String),
    /// The witness could not be asked (a timeout, a refused connection): the
    /// failure is reported, saying so.
    Unanswered(io::Error),
}

/// Extra bytes in a metadata frame: random nonce and detached tag.
pub const METADATA_OVERHEAD: usize = 12 + 16;

/// Metadata protection at the storage boundary. All headers in the same
/// file have distinct byte offsets. Authentication failure is InvalidData.
pub trait MetadataCipher: Send + Sync {
    fn seal(&self, path: &str, offset: u64, plaintext: &[u8]) -> io::Result<Vec<u8>>;
    fn unseal(&self, path: &str, offset: u64, bytes: &[u8]) -> io::Result<Vec<u8>>;
}

/// Bytes of a sealed container page that are not its content: the random
/// nonce in front and the tag at the end.
pub const PAGE_CIPHER_OVERHEAD: usize = 12 + 16;

/// Authenticated encryption of a container's fixed-size pages, in place.
/// `page` is `nonce[12] || content || tag[16]`; `position` is authenticated
/// with the content, so a page moved to another position does not open.
/// An authentication failure is `InvalidData` and leaves `page` unspecified.
pub trait PageCipher: Send + Sync {
    /// Encrypt the content of `page` under a fresh random nonce.
    fn seal(&self, position: u64, page: &mut [u8]) -> io::Result<()>;
    /// Authenticate `page` and decrypt its content.
    fn open(&self, position: u64, page: &mut [u8]) -> io::Result<()>;
}

/// The keys of one container secret. The root page must open before the
/// container's identity is known, so it has a key of its own; every other
/// page is sealed under a key bound to that identity.
pub trait ContainerKeys {
    fn root(&self) -> io::Result<Arc<dyn PageCipher>>;
    fn pages(&self, container: &[u8; 16]) -> io::Result<Arc<dyn PageCipher>>;
}

/// A confined storage namespace for one volume.
pub trait Backing: Send + Sync + 'static {
    /// Expose the same volume key to the journal codec as to the other
    /// metadata codecs. Journal reservations include the framing overhead.
    fn metadata_cipher(&self) -> Option<&dyn MetadataCipher> {
        None
    }

    /// Whether syncing one data file can lose dirty writes only in that
    /// file. Return true only when distinct shard names have independent
    /// writeback domains. Backings with a shared arena or unknown writeback
    /// behavior keep the default, so a failed sync protects every shard.
    fn has_independent_file_syncs(&self) -> bool {
        false
    }

    /// Begin a barrier of several steps, whose syncs are there for their
    /// order: until the answer is finished or dropped, a sync that this
    /// thread makes through this backing or its files may succeed at once
    /// and make nothing durable. It still promises that whatever is written
    /// after it reaches the disk no earlier than what was written before
    /// it. Only a backing that always keeps the order of all its writes and
    /// changes, across files, may put syncs off so, and only if a sync that
    /// fails loses none of them: all that was written before it is part of
    /// the next one. A container does, whose commits hold everything made so
    /// far, those of a failed commit included. Every other one keeps this
    /// default and syncs as ever.
    ///
    /// Nobody may be told that what was written since the beginning is
    /// durable, and nothing may be done that is right only if it is, before
    /// [`Barrier::finish`] has succeeded. What a caller notes for itself
    /// meanwhile, such as that a file needs no further sync, stays true if
    /// it fails, because the next sync makes up for it. A caller that needs
    /// the order alone drops the barrier unfinished, and leaves it to the
    /// next one to make its steps durable.
    fn begin_barrier(&self) -> Box<dyn Barrier + '_> {
        Box::new(EveryStep)
    }

    /// Validate the independent freshness authority, if this backing has one.
    /// Callers serving cached data must also check this session guard.
    fn check_freshness(&self) -> io::Result<()> {
        Ok(())
    }

    /// Whether [`Self::check_freshness`] can answer anything but `Ok`. A
    /// caller may skip a check that would need its own blocking dispatch
    /// when this is false; checks made inline in storage work need not ask.
    /// The default is true, so a backing that overrides `check_freshness`
    /// is always asked; only a backing whose check is the default `Ok(())`
    /// (and that forwards it to no other backing) answers false.
    fn has_freshness_authority(&self) -> bool {
        true
    }

    /// Finish a drained writer session. Backings with a remote writer must
    /// confirm its release. A caller can retry after an ambiguous failure.
    fn release_writer(&self) -> io::Result<()> {
        Ok(())
    }

    /// Why this backing's session stopped for good, if it has. A backing
    /// with a freshness authority stops when the authority no longer names
    /// its state, when the outcome of a commit or of a page write is
    /// uncertain, or when a page its committed state references is missing,
    /// short or does not authenticate; it then refuses every later
    /// operation until the volume is opened again. Answers at once, without
    /// storage or witness I/O, so a status query never waits for either.
    fn session_stopped(&self) -> Option<String> {
        None
    }

    /// Ask the witness again, for a caller that is about to report a
    /// failure it met through this backing, whether it still selects what
    /// was read: a failure is reported only once it has been asked, and a
    /// witness that no longer does is reported instead (SPEC §27). Unlike
    /// [`Self::check_freshness`], a backing whose session stopped for
    /// another reason (a page that no longer authenticates) asks too, since
    /// only the witness says whether what was read is still the volume's
    /// state. The default asks [`Self::check_freshness`] and answers a
    /// stopped session with its reason.
    fn ask_witness_again(&self) -> WitnessAnswer {
        match self.check_freshness() {
            Ok(()) => WitnessAnswer::Selects,
            Err(error) => match self.session_stopped() {
                Some(reason) => WitnessAnswer::Stopped(reason),
                None => WitnessAnswer::Unanswered(error),
            },
        }
    }

    /// Open a file. With `create = true`, creates it (volatile until the
    /// parent directory is synced).
    fn open(&self, path: &str, create: bool) -> io::Result<Arc<dyn BackingFile>>;

    fn exists(&self, path: &str) -> io::Result<bool>;

    fn remove(&self, path: &str) -> io::Result<()>;

    /// Atomically rename a file. Directory moves are backend-specific;
    /// portable callers must use file paths.
    fn rename(&self, from: &str, to: &str) -> io::Result<()>;

    fn create_dir_all(&self, path: &str) -> io::Result<()>;

    /// Sorted file/dir names directly inside `dir` ("" = root). A name that
    /// is not UTF-8 fails the listing with `InvalidData`, so a caller that
    /// must account for every entry (one proving a directory empty) never
    /// misses one, and no name is converted lossily into one that opens a
    /// different entry.
    fn list(&self, dir: &str) -> io::Result<Vec<String>>;

    /// [`list`](Backing::list) without the names that are not UTF-8, for
    /// scans that look only for names the volume writes (all ASCII) and
    /// ignore every other entry: such a name is none of those, so it is
    /// skipped like any other unknown name instead of failing the scan.
    /// Each name returned is exact. A backing whose names are all UTF-8
    /// keeps this default; one that forwards `list` to a backing that can
    /// hold other names forwards this too, or it refuses them.
    fn list_skipping_non_utf8(&self, dir: &str) -> io::Result<Vec<String>> {
        self.list(dir)
    }

    /// Make namespace operations under `dir` durable (fsync of directory).
    fn sync_dir(&self, dir: &str) -> io::Result<()>;

    /// Acquire the exclusive lock file `path`, creating it if it is
    /// missing. Fails with `WouldBlock` if another holder has it
    /// ([`lock_held`]): the error names the file and nothing else, since a
    /// lock file may guard a volume, a witness or a remote operation, and
    /// the caller words what a held lock means ([`try_lock_volume`] for a
    /// volume's own lock).
    fn try_lock(&self, path: &str) -> io::Result<Box<dyn VolumeLock>>;

    /// Whether this backing only reads: it creates, writes, syncs and
    /// removes nothing, and refuses every such change
    /// ([`FileBacking::read_only`]). A check through it can neither make
    /// what it reads durable nor repair anything, and says so.
    fn is_read_only(&self) -> bool {
        false
    }

    /// Take the existing lock file `path` shared, through a read-only
    /// descriptor, and never create it: a missing file fails with
    /// `NotFound`. Shared holders admit each other; an exclusive
    /// [`try_lock`](Backing::try_lock) holder excludes it (`WouldBlock`) and
    /// is excluded while it is held. A backing without shared locks refuses
    /// with `Unsupported`.
    fn try_lock_shared_existing(&self, path: &str) -> io::Result<Box<dyn VolumeLock>> {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "shared locks are not supported by this backing",
        ))
    }

    /// Free space available to this namespace, if the backing can tell
    /// (`None` = unknown). Feeds the journal emergency reserve and the
    /// `maki_backing_free_bytes` metric.
    fn free_bytes(&self) -> io::Result<Option<u64>> {
        Ok(None)
    }

    /// The owner of directory `dir` ("" = root) where the backing has Unix
    /// ownership; `None` where it has none (in-memory and non-Unix
    /// backings, and views that do not forward it).
    fn directory_owner(&self, dir: &str) -> io::Result<Option<FileOwner>> {
        let _ = dir;
        Ok(None)
    }
}
