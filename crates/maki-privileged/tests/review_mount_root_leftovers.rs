//! The mount root belongs to the workload, and the attach helper can be
//! killed at any point (the unit's start timeout, the OOM killer, a power
//! loss), with no destructor run. A file the helper creates there under a
//! name of its own and removes afterwards stays behind as a root-owned
//! entry in the workload's directory, one more on every attempt. The write
//! probe and the sentinel's staging file are therefore unnamed (`O_TMPFILE`):
//! the probe never gets a name, and the sentinel gets only its final one,
//! which is linked when its bytes are synced. Watching the directory shows
//! every name either creates, however briefly.
#![cfg(target_os = "linux")]

use std::ffi::CStr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use maki_privileged::exec::{execute, rw_probe};
use maki_privileged::plan::{Plan, PlannedStep, SENTINEL_FILE};

static NEXT: AtomicU64 = AtomicU64::new(0);
const UUID: &str = "11111111-2222-3333-4444-555555555555";

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "maki-mount-root-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Every name created in, or moved into, a directory while it is watched.
struct Watch(OwnedFd);

impl Watch {
    fn new(directory: &Path) -> Self {
        let descriptor = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(descriptor >= 0, "{}", std::io::Error::last_os_error());
        let watch = Self(unsafe { OwnedFd::from_raw_fd(descriptor) });
        let path = std::ffi::CString::new(directory.to_str().unwrap()).unwrap();
        let added = unsafe {
            libc::inotify_add_watch(
                watch.0.as_raw_fd(),
                path.as_ptr(),
                libc::IN_CREATE | libc::IN_MOVED_TO,
            )
        };
        assert!(added >= 0, "{}", std::io::Error::last_os_error());
        watch
    }

    fn created(&self) -> Vec<String> {
        let mut names = Vec::new();
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let read =
                unsafe { libc::read(self.0.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
            if read < 0 {
                let error = std::io::Error::last_os_error();
                assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock, "{error}");
                return names;
            }
            let mut offset = 0;
            let header = std::mem::size_of::<libc::inotify_event>();
            while offset + header <= read as usize {
                let event: libc::inotify_event =
                    unsafe { std::ptr::read_unaligned(buffer[offset..].as_ptr().cast()) };
                assert_eq!(event.mask & libc::IN_Q_OVERFLOW, 0, "the watch lost events");
                let name = &buffer[offset + header..offset + header + event.len as usize];
                names.push(
                    CStr::from_bytes_until_nul(name)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                );
                offset += header + event.len as usize;
            }
        }
    }
}

#[test]
fn the_write_probe_never_names_a_file_in_the_mount_root() {
    let root = Scratch::new("probe");
    let watch = Watch::new(&root.0);
    rw_probe(root.path()).expect("a writable directory passes the probe");
    assert_eq!(watch.created(), Vec::<String>::new());
    assert_eq!(std::fs::read_dir(&root.0).unwrap().count(), 0);
}

#[test]
fn the_sentinel_is_named_only_once_it_is_complete() {
    let root = Scratch::new("sentinel");
    let plan = Plan {
        description: "plain-file sentinel test".into(),
        volume: "test".into(),
        attachment: None,
        steps: vec![PlannedStep::WriteSentinel {
            mountpoint: root.path().into(),
            volume_uuid: UUID.into(),
        }],
    };
    let watch = Watch::new(&root.0);
    execute(&plan).unwrap();
    assert_eq!(watch.created(), vec![SENTINEL_FILE.to_string()]);
    assert_eq!(
        std::fs::read(root.0.join(SENTINEL_FILE)).unwrap(),
        format!("{UUID}\n").as_bytes()
    );
    // A second attach rewrites the existing sentinel in place.
    execute(&plan).unwrap();
    assert_eq!(watch.created(), Vec::<String>::new());
    assert_eq!(std::fs::read_dir(&root.0).unwrap().count(), 1);
}
