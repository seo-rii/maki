//! Walks over the kernel's block-device inventory (`/sys/class/block`).
//!
//! A walk lists the inventory and then reads attributes of each entry it
//! listed. The kernel adds and removes entries meanwhile: a partition of a
//! disconnected NBD device goes when the next opener (udev's probe of the
//! disconnect's change event) rescans the empty disk, and any device-mapper
//! device on the host can be created or removed, with its `dm/` directory
//! registered after its entry and removed before it. An entry that went
//! between the listing and a read of it, or one whose attributes are not
//! there yet, answers that read with `NotFound` (ENODEV while it is being
//! removed), which says the listing changed, not that the observation cannot
//! be made. [`walk`] makes the whole observation again a bounded number of
//! times before it fails with that error; every other error ends it at once.
//! A walk is read-only, so making it again changes nothing, and each attempt
//! still decides on what it saw alone.
//!
//! [`read`], [`list`] and [`canonicalize`] name the path that failed, which
//! a bare "No such file or directory (os error 2)" does not.

use std::fs::DirEntry;
use std::io;
use std::path::{Path, PathBuf};

/// How many times a walk is made before a `NotFound` is its answer.
pub(crate) const WALK_ATTEMPTS: usize = 3;

/// An error that says the listing changed under a walk.
pub(crate) trait ListingChanged {
    fn listing_changed(&self) -> bool;
}

impl ListingChanged for io::Error {
    fn listing_changed(&self) -> bool {
        self.kind() == io::ErrorKind::NotFound
    }
}

/// Makes the observation `observe` again while it fails because the listing
/// changed under it, at most [`WALK_ATTEMPTS`] times in all.
pub(crate) fn walk<T, E: ListingChanged>(
    mut observe: impl FnMut() -> Result<T, E>,
) -> Result<T, E> {
    let mut attempt = 1;
    loop {
        match observe() {
            Err(error) if error.listing_changed() && attempt < WALK_ATTEMPTS => attempt += 1,
            result => return result,
        }
    }
}

/// `error` with the path that failed in its message. kernfs answers ENODEV
/// to an open or a read of an attribute whose device is being removed but is
/// still linked, so that error is a `NotFound` too: the device went.
fn located(path: &Path, error: io::Error) -> io::Error {
    let kind = match error.raw_os_error() {
        Some(libc::ENODEV) => io::ErrorKind::NotFound,
        _ => error.kind(),
    };
    io::Error::new(kind, format!("{}: {error}", path.display()))
}

/// An attribute's text.
pub(crate) fn read(path: &Path) -> io::Result<String> {
    #[cfg(test)]
    before_access(path);
    std::fs::read_to_string(path).map_err(|error| located(path, error))
}

/// A directory's entries, lazily, as `std::fs::read_dir` gives them.
pub(crate) fn list(directory: &Path) -> io::Result<impl Iterator<Item = io::Result<DirEntry>>> {
    #[cfg(test)]
    before_access(directory);
    let path = directory.to_path_buf();
    let entries = std::fs::read_dir(directory).map_err(|error| located(directory, error))?;
    Ok(entries.map(move |entry| entry.map_err(|error| located(&path, error))))
}

/// The kernel object an inventory entry names.
pub(crate) fn canonicalize(path: &Path) -> io::Result<PathBuf> {
    #[cfg(test)]
    before_access(path);
    path.canonicalize().map_err(|error| located(path, error))
}

#[cfg(test)]
type Hook = Box<dyn FnMut(&Path)>;

#[cfg(test)]
thread_local! {
    static BEFORE_ACCESS: std::cell::RefCell<Option<Hook>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn before_access(path: &Path) {
    // The hook is taken out while it runs, so it may itself use the walk's
    // helpers without seeing itself.
    let hook = BEFORE_ACCESS.take();
    if let Some(mut hook) = hook {
        hook(path);
        BEFORE_ACCESS.set(Some(hook));
    }
}

/// Until the guard is dropped, `hook` runs on this thread before each read,
/// listing or resolution a walk makes, with the path it is about to use: a
/// test changes the inventory there, after the walk listed it.
#[cfg(test)]
pub(crate) fn before_each_access(hook: impl FnMut(&Path) + 'static) -> HookGuard {
    HookGuard(BEFORE_ACCESS.replace(Some(Box::new(hook))))
}

#[cfg(test)]
pub(crate) struct HookGuard(Option<Hook>);

#[cfg(test)]
impl Drop for HookGuard {
    fn drop(&mut self) {
        BEFORE_ACCESS.set(self.0.take());
    }
}

/// Counts the uses a walk makes of the inventory entry `name` below `sysfs`
/// (a read, listing or resolution of it or of a path inside it) while it
/// exists, and removes it just before the `at`th one (counting from 1; 0
/// never removes it): it was listed, and is gone when used.
#[cfg(test)]
pub(crate) fn remove_at_use(
    sysfs: &Path,
    name: &str,
    at: usize,
) -> (HookGuard, std::rc::Rc<std::cell::Cell<usize>>) {
    let entry = sysfs.join(name);
    let uses = std::rc::Rc::new(std::cell::Cell::new(0));
    let counted = uses.clone();
    let guard = before_each_access(move |path| {
        if path.starts_with(&entry) && std::fs::symlink_metadata(&entry).is_ok() {
            counted.set(counted.get() + 1);
            if counted.get() == at {
                match std::fs::symlink_metadata(&entry).unwrap().is_dir() {
                    true => std::fs::remove_dir_all(&entry).unwrap(),
                    false => std::fs::remove_file(&entry).unwrap(),
                }
            }
        }
    });
    (guard, uses)
}

/// [`remove_at_use`] at the entry's first use.
#[cfg(test)]
pub(crate) fn remove_once_listed(sysfs: &Path, name: &str) -> HookGuard {
    remove_at_use(sysfs, name, 1).0
}

#[cfg(test)]
#[path = "sysfs_tests.rs"]
mod tests;
