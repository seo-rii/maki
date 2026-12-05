//! Relative-path validation: a backing namespace must be escape-proof.

use std::io;

/// Validate a backing-relative path: non-empty (unless `allow_empty`),
/// forward slashes, no absolute paths, no `.`/`..` components, no drive
/// letters, no backslashes, no NUL.
pub fn validate(path: &str, allow_empty: bool) -> io::Result<()> {
    if path.is_empty() {
        return if allow_empty {
            Ok(())
        } else {
            Err(invalid(path, "empty path"))
        };
    }
    if path.starts_with('/') {
        return Err(invalid(path, "absolute path"));
    }
    if path.contains('\\') || path.contains('\0') || path.contains(':') {
        return Err(invalid(path, "forbidden character"));
    }
    for comp in path.split('/') {
        if comp.is_empty() {
            return Err(invalid(path, "empty component"));
        }
        if comp == "." || comp == ".." {
            return Err(invalid(path, "dot component"));
        }
    }
    Ok(())
}

fn invalid(path: &str, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("invalid backing path {path:?}: {why}"),
    )
}

/// Parent directory of a relative path ("" for top-level entries).
pub fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(i) => &path[..i],
        None => "",
    }
}

/// Final component of a relative path.
pub fn file_name(path: &str) -> &str {
    match path.rfind('/') {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

/// The POSIX lookup rule of an in-memory namespace: `dir` ("" = root) and
/// each of its ancestors must be a directory. A prefix that names a file is
/// `NotADirectory`, a missing one `NotFound`; both name the prefix.
pub fn require_dir(
    dir: &str,
    is_file: impl Fn(&str) -> bool,
    is_dir: impl Fn(&str) -> bool,
) -> io::Result<()> {
    let mut prefix = String::new();
    for part in dir.split('/').filter(|part| !part.is_empty()) {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(part);
        if is_file(&prefix) {
            return Err(io::Error::new(io::ErrorKind::NotADirectory, prefix));
        }
        if !is_dir(&prefix) {
            return Err(io::Error::new(io::ErrorKind::NotFound, prefix));
        }
    }
    Ok(())
}

/// The parent of `path` exists ([`require_dir`]) and `path` itself is not a
/// directory: a directory name cannot be opened, locked, renamed over or
/// unlinked as a file (`IsADirectory`, as Linux `FileBacking` reports).
pub fn require_file_name(
    path: &str,
    is_file: impl Fn(&str) -> bool,
    is_dir: impl Fn(&str) -> bool,
) -> io::Result<()> {
    require_dir(parent(path), is_file, &is_dir)?;
    if is_dir(path) {
        return Err(io::Error::new(
            io::ErrorKind::IsADirectory,
            path.to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_escapes() {
        for bad in [
            "", "/abs", "a/../b", "..", "a//b", "a\\b", "c:evil", "a/./b",
        ] {
            assert!(validate(bad, false).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn accepts_normal() {
        for good in ["superblock.a", "journal/seg-000001", "data/shard-0000/x"] {
            assert!(validate(good, false).is_ok(), "should accept {good:?}");
        }
    }

    #[test]
    fn parent_and_name() {
        assert_eq!(parent("journal/seg-1"), "journal");
        assert_eq!(parent("data/shard-0000/x"), "data/shard-0000");
        assert_eq!(parent("volume.lock"), "");
        assert_eq!(file_name("journal/seg-1"), "seg-1");
    }

    #[test]
    fn namespace_lookups_follow_posix_rules() {
        let is_file = |path: &str| path == "a/file";
        let is_dir = |path: &str| ["a", "a/dir"].contains(&path);
        let kind = |result: io::Result<()>| result.unwrap_err().kind();
        assert!(require_dir("", is_file, is_dir).is_ok());
        assert!(require_dir("a/dir", is_file, is_dir).is_ok());
        assert_eq!(
            kind(require_dir("a/file/x", is_file, is_dir)),
            io::ErrorKind::NotADirectory
        );
        assert_eq!(
            kind(require_dir("a/missing", is_file, is_dir)),
            io::ErrorKind::NotFound
        );
        assert!(require_file_name("a/new", is_file, is_dir).is_ok());
        assert!(require_file_name("top", is_file, is_dir).is_ok());
        assert_eq!(
            kind(require_file_name("a/dir", is_file, is_dir)),
            io::ErrorKind::IsADirectory
        );
        assert_eq!(
            kind(require_file_name("a/file/x", is_file, is_dir)),
            io::ErrorKind::NotADirectory
        );
        assert_eq!(
            kind(require_file_name("b/x", is_file, is_dir)),
            io::ErrorKind::NotFound
        );
    }
}
