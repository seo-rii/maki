//! Fixtures shared by the crate's unit tests.

use std::fs::File;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::state::TrustedState;

/// Names every [`TempRoot`] of this process apart: the tests of one binary
/// run as threads of one process, and pid + wall clock can repeat within it
/// (coarse ticks), which failed a fixture's `create_dir` with `EEXIST`.
static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

/// A fresh private directory below the temporary directory, removed with
/// everything in it on drop. Its name is `maki-<prefix>-<pid>-<nanoseconds>-<n>`:
/// the per-process sequence keeps it unique within a run, the clock across
/// runs that reuse a pid. It is created with mode `0700`, so nobody else can
/// place an entry in it while a test runs.
pub(crate) struct TempRoot(PathBuf);

impl TempRoot {
    pub(crate) fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "maki-{prefix}-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_ROOT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}

impl std::ops::Deref for TempRoot {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for TempRoot {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The attach state `state` below the directory `root`, trusted for the
/// owner of `root` and opened anew: its lock is a file description of its
/// own, as another helper's would be.
pub(crate) fn open_state(root: &Path) -> io::Result<TrustedState> {
    TrustedState::open_beneath(
        File::open(root)?,
        Path::new("state"),
        root.metadata()?.uid(),
    )
}
