//! A control command builds a Tokio runtime before it connects, and the
//! build was unwrapped: when the reactor's descriptors could not be created
//! (a hard open-file limit `raise_open_file_limit` cannot lift, a system
//! without free descriptors, a seccomp profile), `maki status` panicked
//! and exited 101, a status `maki(8)` does not define. It is a failure:
//! status 1 with an `error:` line.
#![cfg(target_os = "linux")]

#[path = "support/short_dir.rs"]
mod short_dir;

use std::os::unix::process::CommandExt;
use std::process::Command;

#[test]
fn a_control_client_that_cannot_start_its_runtime_fails_with_1() {
    let dir = short_dir::tempdir().unwrap();
    let socket = dir.path().join("missing.sock");
    let mut command = Command::new(env!("CARGO_BIN_EXE_maki"));
    command
        .args(["status", "--socket", socket.to_str().unwrap()])
        .env_remove("MAKI_LOG")
        .env("RUST_BACKTRACE", "0");
    // SAFETY: runs in the forked child before exec and only makes a raw
    // system call. Standard input, output and error take three of the four
    // descriptors, which leaves none for the reactor's second.
    unsafe {
        command.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: 4,
                rlim_max: 4,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = command.output().expect("spawn maki");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.starts_with("error: cannot start the control client: "),
        "{stderr}"
    );
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert!(output.stdout.is_empty());
}
