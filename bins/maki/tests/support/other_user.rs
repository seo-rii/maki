//! Running a test's command as another user.
//!
//! A root-only test that drops to the daemon user (uid 65534) to run a
//! built binary, or this test executable again, needs that user to reach
//! the executable. Below a directory closed to others (a checkout under
//! `/root`, a `0750` home directory) the start fails with a bare EACCES
//! that names neither the user nor the directory; [`output`] names both
//! and the way out.

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output};

/// Run `command`, as `user` (uid, gid) when given, and collect its output.
/// Panics with [`spawn_failure`]'s explanation if it cannot be started.
pub fn output(command: &mut Command, user: Option<(u32, u32)>) -> Output {
    if let Some((uid, gid)) = user {
        command.uid(uid).gid(gid);
    }
    match command.output() {
        Ok(output) => output,
        Err(error) => panic!(
            "{}",
            spawn_failure(Path::new(command.get_program()), user, &error)
        ),
    }
}

/// Why `program` could not be started as `user`: for a refused start as
/// another user, the first directory above it that others may not search
/// and how to open the way.
pub fn spawn_failure(program: &Path, user: Option<(u32, u32)>, error: &std::io::Error) -> String {
    let Some((uid, _)) = user else {
        return format!("cannot start {}: {error}", program.display());
    };
    let start = format!("cannot start {} as uid {uid}: {error}", program.display());
    if error.kind() != std::io::ErrorKind::PermissionDenied {
        return start;
    }
    let mut directories: Vec<&Path> = program.ancestors().skip(1).collect();
    directories.reverse();
    let closed = directories.into_iter().find_map(|directory| {
        let mode = std::fs::metadata(directory).ok()?.permissions().mode();
        (mode & 0o001 == 0).then(|| {
            format!(
                "{} has mode {:04o}, which others may not search",
                directory.display(),
                mode & 0o7777
            )
        })
    });
    format!(
        "{start}: uid {uid} must reach the executable ({}); give other users search \
         permission on each directory above it (chmod o+x), or run the root-only tests \
         with `python3 -B scripts/run_root_tests.py --open-build-tree`, which does so \
         for the run",
        closed.unwrap_or_else(|| "no directory above it is closed to others".to_owned())
    )
}
