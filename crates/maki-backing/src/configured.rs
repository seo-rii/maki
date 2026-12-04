//! The directories a volume configuration names, and the snapshot directory
//! a command is given. A command that must open one and cannot refuses it
//! with the directory, its path, the setting that names it (if one does) and
//! what to check, instead of the bare system error: a missing directory is
//! often a typo, or a filesystem that is not mounted.

use std::io;
use std::path::Path;

use crate::FileBacking;

/// A directory a configuration names, or a command, as its refusals
/// describe it.
pub struct ConfiguredDirectory {
    what: &'static str,
    /// The setting that names the directory; `None` for one given on the
    /// command line.
    key: Option<&'static str>,
    /// Whether a path that, followed, is something other than a directory
    /// is refused as invalid input: the rollback witness has always refused
    /// one so (its own check follows the path). Every other path that is
    /// not a directory keeps the system's NotADirectory.
    other_than_a_directory_is_input: bool,
}

/// `backing.root`.
pub const BACKING_ROOT: ConfiguredDirectory = ConfiguredDirectory {
    what: "backing root",
    key: Some("backing.root"),
    other_than_a_directory_is_input: false,
};

/// `backing.rollback_protection.witness_root`.
pub const WITNESS_ROOT: ConfiguredDirectory = ConfiguredDirectory {
    what: "rollback witness directory",
    key: Some("backing.rollback_protection.witness_root"),
    other_than_a_directory_is_input: true,
};

/// The snapshot directory that `maki volume restore` is given, which
/// `maki volume snapshot` wrote.
pub const SNAPSHOT_DIRECTORY: ConfiguredDirectory = ConfiguredDirectory {
    what: "snapshot directory",
    key: None,
    other_than_a_directory_is_input: false,
};

impl ConfiguredDirectory {
    /// Whether this process can open the directory at `path`, or its
    /// worded refusal ([`Self::refusal`]). It opens the directory read-only
    /// with the checks a backing applies (no symbolic link is followed)
    /// and changes nothing: it never creates a directory.
    pub fn reachable(&self, path: &Path) -> io::Result<()> {
        match FileBacking::read_only(path) {
            Ok(_) => Ok(()),
            Err(error) => Err(self.refusal(path, error)),
        }
    }

    /// Whether this process may create entries in the directory at `path`
    /// ([`FileBacking::may_write_root`]), or the worded refusal of a
    /// directory it cannot open or look at. It changes nothing.
    pub fn may_write(&self, path: &Path) -> io::Result<bool> {
        FileBacking::may_write_root(path).map_err(|error| self.refusal(path, error))
    }

    /// The directory at `path` as the refusals name it: "the backing root
    /// `<path>` (`backing.root`)", or "the snapshot directory `<path>`".
    pub fn named(&self, path: &Path) -> String {
        match self.key {
            Some(key) => format!("the {} {} (`{key}`)", self.what, path.display()),
            None => format!("the {} {}", self.what, path.display()),
        }
    }

    /// `error`, met while reaching or reading the directory at `path`,
    /// with the directory, its path, its setting and what to check. The
    /// kind is the one `error` has, but for what
    /// `other_than_a_directory_is_input` says.
    pub fn refusal(&self, path: &Path, error: io::Error) -> io::Error {
        let named = self.named(path);
        let (kind, message) = match error.kind() {
            io::ErrorKind::NotFound => (
                error.kind(),
                format!(
                    "{named} does not exist: check the {}path for a typo and that the \
                     filesystem that holds it is mounted",
                    if self.key.is_some() {
                        "configured "
                    } else {
                        ""
                    }
                ),
            ),
            io::ErrorKind::PermissionDenied => (
                error.kind(),
                format!(
                    "this process may not open {named}: {error}; check the owner and mode of \
                     the directory and of the directories above it"
                ),
            ),
            io::ErrorKind::NotADirectory => {
                // The path is opened without following a symbolic link in
                // any component. Say which is wrong: the path itself, or
                // the way to it.
                let wrong = match std::fs::symlink_metadata(path) {
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        "is a symbolic link, which is not followed: configure the directory \
                         itself"
                    }
                    Ok(metadata) if !metadata.is_dir() => "is not a directory",
                    Ok(_) => {
                        "is reached through a symbolic link, which is not followed: configure \
                         the path without it"
                    }
                    Err(_) => "cannot be reached: a component of its path is not a directory",
                };
                let input = self.other_than_a_directory_is_input
                    && std::fs::metadata(path).is_ok_and(|metadata| !metadata.is_dir());
                (
                    if input {
                        io::ErrorKind::InvalidInput
                    } else {
                        error.kind()
                    },
                    format!("{named} {wrong}"),
                )
            }
            _ => (error.kind(), format!("cannot open {named}: {error}")),
        };
        io::Error::new(kind, message)
    }
}
