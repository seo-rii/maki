//! A remote namespace's [`Scope`] forwards every method whose default would
//! answer differently from the root it scopes. It forwarded `list` to a
//! `FileBacking`, which can hold names that are not UTF-8, but not
//! `list_skipping_non_utf8`, whose default is `list`: a lenient scan through
//! it failed on such a name, against the rule the trait states for a
//! backing that forwards `list`. `directory_owner` answered `None`.

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;

use super::*;
use crate::FileOwner;

#[test]
fn a_scope_forwards_the_lenient_listing_and_the_directory_owner() {
    let dir = tempfile::tempdir().unwrap();
    let root: Arc<dyn Backing> = Arc::new(FileBacking::new(dir.path()).unwrap());
    let name = "remote-0000000000000001-00000000000000000000000000000001";
    root.create_dir_all(&format!("{name}/sub")).unwrap();
    root.open(&format!("{name}/sub/file"), true).unwrap();
    std::fs::write(
        dir.path()
            .join(name)
            .join("sub")
            .join(std::ffi::OsStr::from_bytes(b"photo-\x80")),
        b"x",
    )
    .unwrap();
    let scoped = scope(root, name).unwrap();

    assert_eq!(
        scoped.list("sub").unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(scoped.list_skipping_non_utf8("sub").unwrap(), ["file"]);

    let metadata = std::fs::metadata(dir.path().join(name).join("sub")).unwrap();
    assert_eq!(
        scoped.directory_owner("sub").unwrap(),
        Some(FileOwner {
            uid: metadata.uid(),
            gid: metadata.gid(),
        })
    );
}
