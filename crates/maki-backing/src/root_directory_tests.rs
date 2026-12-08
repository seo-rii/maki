//! Root-name durability is outside Backing::sync_dir("")'s namespace.
//! These tests use actual directories/fsync and inject only barrier failures.

use super::*;
use std::fs;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::time::Duration;

fn path(file: &File) -> PathBuf {
    fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap()
}

#[test]
fn new_nested_root_syncs_every_created_name_bottom_up() {
    let temp = tempfile::tempdir().unwrap();
    let parent = temp.path().join("new-parent");
    let root = parent.join("volume");
    let mut synced = Vec::new();
    Directory::new_with_sync(&root, |file| {
        synced.push(path(file));
        file.sync_all()
    })
    .unwrap();
    assert_eq!(
        &synced[..3],
        [root.clone(), parent.clone(), temp.path().to_path_buf()]
    );
    assert!(root.is_dir());
}

#[test]
fn existing_root_retries_failed_parent_barriers_and_preserves_eio() {
    let temp = tempfile::tempdir().unwrap();
    let parent = temp.path().join("new-parent");
    let root = parent.join("volume");
    for _ in 0..2 {
        let error = Directory::new_with_sync(&root, |file| {
            if path(file) == temp.path() {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            file.sync_all()
        })
        .err()
        .expect("an existing entry does not discharge its failed parent sync");
        assert_eq!(error.raw_os_error(), Some(libc::EIO));
        assert!(root.is_dir());
    }
    let mut synced = Vec::new();
    Directory::new_with_sync(&root, |file| {
        synced.push(path(file));
        file.sync_all()
    })
    .unwrap();
    assert!(synced.contains(&parent));
    assert!(synced.contains(&temp.path().to_path_buf()));
}

#[test]
fn concurrent_opener_syncs_a_name_before_its_creator_finishes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("volume");
    let watched_parent = temp.path().to_path_buf();
    let first_root = root.clone();
    let (waiting, arrived) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    let creator = std::thread::spawn(move || {
        Directory::new_with_sync(&first_root, |file| {
            if path(file) == watched_parent {
                waiting.send(()).unwrap();
                released.recv_timeout(Duration::from_secs(10)).unwrap();
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            file.sync_all()
        })
    });
    arrived.recv_timeout(Duration::from_secs(10)).unwrap();
    let mut parent_synced = false;
    let second = Directory::new_with_sync(&root, |file| {
        parent_synced |= path(file) == temp.path();
        file.sync_all()
    });
    release.send(()).unwrap();
    assert_eq!(
        creator.join().unwrap().err().unwrap().raw_os_error(),
        Some(libc::EIO)
    );
    second.unwrap();
    assert!(
        parent_synced,
        "observing another creator's entry still requires its parent barrier"
    );
}

#[test]
fn a_writable_descendant_below_a_search_only_ancestor_can_be_created() {
    let temp = tempfile::tempdir().unwrap();
    let ancestor = temp.path().join("search-only");
    let parent = ancestor.join("writable");
    fs::create_dir_all(&parent).unwrap();
    fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o111)).unwrap();
    let result = Directory::new(&parent.join("volume"));
    fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o700)).unwrap();
    result.expect("existing ancestors need only search permission");
}

#[test]
fn unreadable_parent_is_refused_before_creating_a_child() {
    // DAC cannot deny a root process with CAP_DAC_READ_SEARCH. The ordinary
    // Linux CI user exercises the actual permission error, without setuid.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let parent = temp.path().join("write-search-only");
    let root = parent.join("volume");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o311)).unwrap();
    let result = Directory::new(&root);
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        result.err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(!root.exists(), "failed sync preparation must precede mkdir");
}

#[test]
fn a_different_filesystem_discards_ancestor_syncs() {
    let Some(temp) = crate::other_filesystem::tempdir(Path::new("/")) else {
        return;
    };
    let selected_device = temp.path().metadata().unwrap().dev();
    Directory::new_with_sync(&temp.path().join("volume"), |file| {
        assert_eq!(file.metadata()?.dev(), selected_device);
        file.sync_all()
    })
    .unwrap();
}

#[test]
fn readonly_existing_filesystem_does_not_require_a_sync_barrier() {
    let root = File::open("/sys").unwrap();
    if writable_directory(&root).unwrap() {
        return;
    }
    Directory::new_with_sync(Path::new("/sys"), |_| {
        panic!("read-only existing filesystem must not require directory fsync")
    })
    .unwrap();
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct CapabilityData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const CAP_DAC_OVERRIDE: u32 = 1;

fn thread_capabilities(set: Option<&[CapabilityData; 2]>) -> io::Result<[CapabilityData; 2]> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    // pid 0 names the calling thread.
    let mut header = Header {
        version: 0x2008_0522,
        pid: 0,
    };
    let mut data = set.copied().unwrap_or_default();
    let call = if set.is_some() {
        libc::SYS_capset
    } else {
        libc::SYS_capget
    };
    // SAFETY: both pointers reference live, correctly laid out structures
    // for the duration of the call; capget writes two data words.
    if unsafe { libc::syscall(call, &mut header, data.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(data)
}

/// Clears CAP_DAC_OVERRIDE from the calling thread's effective set until
/// the guard drops, so mode bits apply to a root run too. Credentials are
/// per thread, and libtest runs each test on a thread of its own.
struct WithoutDacOverride([CapabilityData; 2]);

impl WithoutDacOverride {
    fn new() -> Self {
        let saved = thread_capabilities(None).unwrap();
        let mut reduced = saved;
        reduced[0].effective &= !(1 << CAP_DAC_OVERRIDE);
        thread_capabilities(Some(&reduced)).unwrap();
        Self(saved)
    }
}

impl Drop for WithoutDacOverride {
    fn drop(&mut self) {
        let _ = thread_capabilities(Some(&self.0));
    }
}

/// The documented deployment: root makes the volume directory in a parent
/// the daemon user may read but not write (`/var/lib/maki`, `root:maki
/// 0750`), and nothing else syncs that parent. The root's own name must be
/// made durable by the opener all the same.
#[test]
fn the_directory_holding_the_root_name_is_synced_although_it_cannot_be_written() {
    let temp = tempfile::tempdir().unwrap();
    let parent = temp.path().join("read-only-parent");
    let root = parent.join("volume");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o555)).unwrap();
    let mut synced = Vec::new();
    let result = {
        let _unprivileged = WithoutDacOverride::new();
        assert!(!writable_directory(&File::open(&parent).unwrap()).unwrap());
        Directory::new_with_sync(&root, |file| {
            synced.push(path(file));
            file.sync_all()
        })
    };
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    result.unwrap();
    assert_eq!(synced.first(), Some(&root));
    assert!(
        synced.contains(&parent),
        "the parent holding the root's name was not synced: {synced:?}"
    );
}

const FS_IMMUTABLE_FL: libc::c_int = 0x10;

fn set_immutable(path: &Path, immutable: bool) -> io::Result<()> {
    let file = File::open(path)?;
    let mut flags: libc::c_int = 0;
    // SAFETY: the descriptor is open and both ioctls access one c_int.
    unsafe {
        if libc::ioctl(file.as_raw_fd(), libc::FS_IOC_GETFLAGS, &mut flags) != 0 {
            return Err(io::Error::last_os_error());
        }
        if immutable {
            flags |= FS_IMMUTABLE_FL;
        } else {
            flags &= !FS_IMMUTABLE_FL;
        }
        if libc::ioctl(file.as_raw_fd(), libc::FS_IOC_SETFLAGS, &flags) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Clears the immutable flag again on drop.
struct Immutable(PathBuf);

impl Drop for Immutable {
    fn drop(&mut self) {
        let _ = set_immutable(&self.0, false);
    }
}

/// An immutable ancestor (`chattr +i`, kept so that volume directories are
/// not removed or renamed) answers the write probe EPERM. Nothing could be
/// created in it, so it owes no barrier and must not fail the open of the
/// writable root below it; the root's own parent is still synced.
#[test]
fn an_immutable_ancestor_does_not_fail_the_open_of_a_writable_root() {
    const TEST: &str = "an_immutable_ancestor_does_not_fail_the_open_of_a_writable_root";
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("{TEST}: skipped: setting the immutable flag needs root");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let top = temp.path().join("top");
    let parent = top.join("parent");
    let root = parent.join("volume");
    fs::create_dir_all(&root).unwrap();
    for immutable in [&top, &parent] {
        if let Err(error) = set_immutable(immutable, true) {
            eprintln!("{TEST}: skipped: the filesystem refuses the immutable flag ({error})");
            let _ = set_immutable(&top, false);
            return;
        }
    }
    let _top = Immutable(top.clone());
    let _parent = Immutable(parent.clone());
    let mut synced = Vec::new();
    Directory::new_with_sync(&root, |file| {
        synced.push(path(file));
        file.sync_all()
    })
    .expect("an immutable ancestor is not writable, not an error");
    assert_eq!(synced.first(), Some(&root));
    assert!(synced.contains(&parent), "{synced:?}");
    assert!(!synced.contains(&top), "{synced:?}");
}

static INTERRUPTIONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

extern "C" fn count_interruption(_: libc::c_int) {
    INTERRUPTIONS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

/// The syscall a thread of this process is blocked in, if any.
fn blocked_syscall(tid: libc::pid_t) -> Option<libc::c_long> {
    let text = fs::read_to_string(format!("/proc/self/task/{tid}/syscall")).ok()?;
    text.split_whitespace().next()?.parse().ok()
}

/// `openat` answers EINTR when a signal whose handler was installed without
/// SA_RESTART interrupts a blocking open (a FIFO here; a FUSE-style backing
/// in practice). Like std's `File::open`, the wrapper opens again instead of
/// failing the operation.
#[test]
fn an_open_interrupted_by_a_signal_is_retried() {
    let temp = tempfile::tempdir().unwrap();
    let fifo = temp.path().join("fifo");
    let fifo_name = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: the path is NUL terminated.
    assert_eq!(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) }, 0);
    // SAFETY: the handler only touches an atomic; SA_RESTART is left out so
    // the interrupted open returns EINTR.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = count_interruption as extern "C" fn(libc::c_int) as usize;
        libc::sigemptyset(&mut action.sa_mask);
        assert_eq!(
            libc::sigaction(libc::SIGUSR2, &action, std::ptr::null_mut()),
            0
        );
    }
    let directory = File::open(temp.path()).unwrap();
    let (tid_sender, tid) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        // SAFETY: gettid has no preconditions and cannot fail.
        let tid_value = unsafe { libc::syscall(libc::SYS_gettid) } as libc::pid_t;
        // SAFETY: pthread_self has no preconditions.
        tid_sender
            .send((tid_value, unsafe { libc::pthread_self() }))
            .unwrap();
        open_at(&directory, c"fifo", libc::O_RDONLY)
    });
    let (tid, thread) = tid.recv().unwrap();
    // Interrupt the open while it is blocked waiting for a writer.
    while blocked_syscall(tid) != Some(libc::SYS_openat) {
        std::thread::yield_now();
    }
    let before = INTERRUPTIONS.load(std::sync::atomic::Ordering::SeqCst);
    // SAFETY: the thread is alive: it is blocked in openat.
    assert_eq!(unsafe { libc::pthread_kill(thread, libc::SIGUSR2) }, 0);
    while INTERRUPTIONS.load(std::sync::atomic::Ordering::SeqCst) == before {
        std::thread::yield_now();
    }
    // Either the open fails with EINTR or it blocks in openat again.
    while !reader.is_finished() && blocked_syscall(tid) != Some(libc::SYS_openat) {
        std::thread::yield_now();
    }
    // A writer completes a blocked open; with no reader left it gets ENXIO.
    let writer = fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo);
    let opened = reader.join().unwrap();
    opened.expect("an interrupted open is retried, not failed with EINTR");
    writer.unwrap();
}

#[test]
fn snapshot_destination_refuses_a_different_mount_of_the_source_filesystem_before_creation() {
    let temp = tempfile::tempdir().unwrap();
    let source_path = temp.path().join("live");
    let source = Directory::new(&source_path).unwrap();
    let source_inode = source.root_metadata().unwrap().ino();
    let target = temp.path().join("nightly/first");
    // A bind mount can expose the source's subtree under another parent.
    // Model just the kernel mount IDs without mounting anything on the host.
    let result = source.snapshot_destination_with_mount_id(&target, |file| {
        Ok(if file.metadata()?.ino() == source_inode {
            11
        } else {
            22
        })
    });
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidInput));
    assert!(!temp.path().join("nightly").exists());
    source
        .snapshot_destination_with_mount_id(&target, |_| Ok(11))
        .unwrap();
}
