//! The interrupted-command tests (`review_interrupted_local_create.rs`,
//! `review_interrupted_enrollment.rs`, `review_remote_gc_unreadable.rs` and
//! maki-nbdkit's `review_interrupted_volume_create.rs`) kill or fail their
//! child process at one system call with a seccomp filter
//! (`tests/support/seccomp.rs`). Where the filter cannot be installed, the
//! test prints that it is skipped and passes, and a run that does not show
//! passing tests' output reports a pass without anything having run.
//! `MAKI_TEST_REQUIRE_SECCOMP=1`, which CI sets, makes it a failure.
#![cfg(target_os = "linux")]

#[path = "support/seccomp.rs"]
mod seccomp;

use std::process::{Command, Output};

/// Set in a [`child_cannot_arrange_its_interruption`] run.
const CHILD: &str = "MAKI_TEST_SECCOMP_REQUIREMENT_CHILD";
const STEP: &str = "killed at the first write";

/// Run by [`an_unavailable_filter_fails_only_when_one_is_required`] in a
/// child process; does nothing otherwise. A first filter makes every later
/// `prctl` fail, as a container's policy that refuses filters would, so the
/// interruption cannot be arranged.
#[test]
fn child_cannot_arrange_its_interruption() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    // Where filters are unavailable already, this one is not needed.
    let _ = seccomp::on(libc::SYS_prctl, None, seccomp::fails_with(libc::EPERM));
    assert!(!seccomp::on(libc::SYS_pwrite64, None, seccomp::KILLS));
    seccomp::unavailable("child_cannot_arrange_its_interruption", STEP);
}

fn child(require: Option<&str>) -> (Output, String) {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "child_cannot_arrange_its_interruption",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .env_remove(seccomp::REQUIRE);
    if let Some(value) = require {
        command.env(seccomp::REQUIRE, value);
    }
    let output = command.output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output, text)
}

#[test]
fn an_unavailable_filter_fails_only_when_one_is_required() {
    let notice = format!(
        "child_cannot_arrange_its_interruption: skipped: cannot arrange `{STEP}` in a child process"
    );
    for require in [None, Some("0"), Some("")] {
        let (output, text) = child(require);
        assert!(output.status.success(), "{require:?}: {text}");
        assert!(text.contains(&notice), "{require:?}: {text}");
        assert!(text.contains("1 passed"), "{require:?}: {text}");
    }
    let (output, text) = child(Some("1"));
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("1 failed"), "{text}");
    assert!(
        text.contains("MAKI_TEST_REQUIRE_SECCOMP=1 requires it"),
        "{text}"
    );
    assert!(!text.contains("skipped"), "{text}");
}
