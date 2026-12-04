//! The root-only tests that run a built binary or their own executable as
//! the daemon user (uid 65534) start it through `support/other_user.rs`.
//! Below a directory closed to others (a checkout under `/root`) the start
//! fails with EACCES; the failure must name the user, the executable, the
//! directory in the way and the way out, not only "Permission denied".
//! Starting a command as another user needs root: without it the second
//! test prints why it is skipped.
#![cfg(target_os = "linux")]

#[path = "support/other_user.rs"]
mod other_user;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

/// Stands in for the daemon user. Distinct uid and gid, neither root's.
const DAEMON: (u32, u32) = (65534, 65533);

/// `top/closed/bin/program`, with `closed` at `0700` and the rest open.
/// The tree is below `/tmp`, not `TMPDIR`: a `TMPDIR` below a directory
/// closed to others would be the one the explanation names.
fn closed_tree() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let top = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::set_permissions(top.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let closed = top.path().join("closed");
    let bin = closed.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let program = bin.join("program");
    std::fs::write(&program, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
    (top, closed, program)
}

fn assert_explained(message: &str, program: &Path, closed: &Path) {
    for expected in [
        format!("cannot start {} as uid 65534", program.display()),
        "Permission denied".to_owned(),
        format!("{} has mode 0700", closed.display()),
        "chmod o+x".to_owned(),
        "scripts/run_root_tests.py --open-build-tree".to_owned(),
    ] {
        assert!(
            message.contains(&expected),
            "{expected:?} missing from: {message}"
        );
    }
}

#[test]
fn a_refused_start_as_the_daemon_user_names_the_closed_directory_and_the_way_out() {
    let (_top, closed, program) = closed_tree();
    let denied = std::io::Error::from_raw_os_error(libc::EACCES);
    assert_explained(
        &other_user::spawn_failure(&program, Some(DAEMON), &denied),
        &program,
        &closed,
    );

    // Any other failure, or one as this user, names the executable and the
    // error and offers no remedy it does not need.
    let missing = std::io::Error::from_raw_os_error(libc::ENOENT);
    let message = other_user::spawn_failure(&program, Some(DAEMON), &missing);
    assert!(
        message.starts_with(&format!("cannot start {} as uid 65534", program.display())),
        "{message}"
    );
    assert!(!message.contains("chmod"), "{message}");
    let message = other_user::spawn_failure(&program, None, &denied);
    assert!(
        message.starts_with(&format!("cannot start {}: ", program.display())),
        "{message}"
    );
    assert!(!message.contains("chmod"), "{message}");
}

#[test]
fn starting_an_unreachable_executable_as_the_daemon_user_explains_the_refusal() {
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!(
            "starting_an_unreachable_executable_as_the_daemon_user_explains_the_refusal: \
             skipped: starting a command as another user needs root"
        );
        return;
    }
    let (_top, closed, program) = closed_tree();
    let started =
        std::panic::catch_unwind(|| other_user::output(&mut Command::new(&program), Some(DAEMON)));
    let panic = started.expect_err("uid 65534 started an executable below a 0700 directory");
    let message = panic
        .downcast_ref::<String>()
        .cloned()
        .unwrap_or_else(|| format!("{panic:?}"));
    assert_explained(&message, &program, &closed);

    // Root reaches it, so the same start as this user runs the program.
    let output = other_user::output(&mut Command::new(&program), None);
    assert!(output.status.success(), "{output:?}");
}
