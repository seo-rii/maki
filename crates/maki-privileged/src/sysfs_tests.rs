use super::*;
use std::cell::Cell;

struct Tree(PathBuf);

impl Tree {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "maki-sysfs-walk-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_walk_that_meets_a_changed_listing_is_made_again() {
    let attempts = Cell::new(0);
    let result: io::Result<usize> = walk(|| {
        attempts.set(attempts.get() + 1);
        if attempts.get() < WALK_ATTEMPTS {
            Err(io::Error::from(io::ErrorKind::NotFound))
        } else {
            Ok(attempts.get())
        }
    });
    assert_eq!(result.unwrap(), WALK_ATTEMPTS);
}

#[test]
fn a_listing_that_keeps_changing_fails_after_a_bounded_number_of_walks() {
    let attempts = Cell::new(0);
    let error = walk(|| -> io::Result<()> {
        attempts.set(attempts.get() + 1);
        Err(io::Error::from(io::ErrorKind::NotFound))
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert_eq!(attempts.get(), WALK_ATTEMPTS);
}

#[test]
fn any_other_failure_ends_the_walk_at_once() {
    for kind in [
        io::ErrorKind::InvalidData,
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::Other,
    ] {
        let attempts = Cell::new(0);
        let error = walk(|| -> io::Result<()> {
            attempts.set(attempts.get() + 1);
            Err(io::Error::from(kind))
        })
        .unwrap_err();
        assert_eq!(error.kind(), kind);
        assert_eq!(attempts.get(), 1, "{kind:?}");
    }
}

#[test]
fn a_failed_read_listing_or_resolution_names_its_path_and_keeps_its_kind() {
    let tree = Tree::new();
    let missing = tree.0.join("nbd3p1/partition");
    let error = read(&missing).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(
        error.to_string().contains(missing.to_str().unwrap()),
        "{error}"
    );
    let error = list(&tree.0.join("dm-4/slaves")).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(error.to_string().contains("dm-4/slaves"), "{error}");
    let error = canonicalize(&tree.0.join("nbd9")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(error.to_string().contains("nbd9"), "{error}");
}

#[test]
fn the_fixture_hook_removes_an_entry_only_once_it_is_used() {
    let tree = Tree::new();
    std::fs::create_dir_all(tree.0.join("nbd3p1")).unwrap();
    std::fs::write(tree.0.join("nbd3p1/partition"), "1\n").unwrap();
    let _guard = remove_once_listed(&tree.0, "nbd3p1");
    let names: Vec<_> = list(&tree.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, ["nbd3p1"]);
    assert_eq!(
        read(&tree.0.join("nbd3p1/partition")).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert!(!tree.0.join("nbd3p1").exists());
}

/// kernfs answers ENODEV, not ENOENT, to an open or a read of an attribute
/// whose device is being removed but is still linked: that device went too.
#[test]
fn an_attribute_of_a_device_being_removed_is_a_changed_listing() {
    let attempts = Cell::new(0);
    let path = Path::new("/sys/class/block/dm-4/dm/name");
    let result: io::Result<usize> = walk(|| {
        attempts.set(attempts.get() + 1);
        if attempts.get() == 1 {
            Err(located(path, io::Error::from_raw_os_error(libc::ENODEV)))
        } else {
            Ok(attempts.get())
        }
    });
    assert_eq!(result.unwrap(), 2);
    let error = walk(|| -> io::Result<()> {
        Err(located(path, io::Error::from_raw_os_error(libc::ENODEV)))
    })
    .unwrap_err();
    assert!(error.listing_changed());
    assert!(error.to_string().contains("dm-4/dm/name"), "{error}");
}
