//! The quick start asked an operator to paste a Python program for the key,
//! a 40-line configuration, and an `install`/`runuser` sequence before the
//! first `maki volume create`. `maki key generate` and `maki volume setup`
//! do those steps: these tests run the real binary for what an unprivileged
//! process can show (key publication, misuse, the refusal to set up a
//! volume without root). The setup itself runs on a private layout in the
//! binary's unit tests (`setup_tests.rs`) and, as root with the packaged
//! layout, in the documented quick start that CI runs on a real host.
#![cfg(unix)]

use std::os::unix::fs::MetadataExt;
use std::process::{Command, Output};

fn maki(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_maki"))
        .args(args)
        .output()
        .expect("spawn maki")
}

fn status(output: &Output) -> i32 {
    output.status.code().expect("maki was not killed")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn key_generate_publishes_a_key_and_never_prints_or_replaces_it() {
    let directory = tempfile::tempdir().unwrap();
    let key = directory.path().join("demo.token");
    let path = key.to_str().unwrap();
    let created = maki(&["key", "generate", path]);
    assert_eq!(status(&created), 0, "{}", stderr(&created));
    let metadata = std::fs::symlink_metadata(&key).unwrap();
    assert_eq!(
        (metadata.len(), metadata.mode() & 0o7777),
        (32, 0o400),
        "a 32-byte key only its owner can read"
    );
    let bytes = std::fs::read(&key).unwrap();
    let said = stdout(&created) + &stderr(&created);
    assert!(said.contains(path) && said.contains("Back it up"), "{said}");
    // Neither the raw bytes nor their hexadecimal form is ever printed.
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    assert!(!said.contains(&hex));
    assert!(!created
        .stdout
        .windows(8)
        .any(|window| bytes.windows(8).any(|key| key == window)));

    let again = maki(&["key", "generate", path]);
    assert_eq!(status(&again), 1);
    assert!(
        stderr(&again).contains("never replaced"),
        "{}",
        stderr(&again)
    );
    assert!(stdout(&again).is_empty());
    assert_eq!(std::fs::read(&key).unwrap(), bytes, "the key was replaced");

    let xts = directory.path().join("xts.token");
    let created = maki(&["key", "generate", xts.to_str().unwrap(), "--bytes", "64"]);
    assert_eq!(status(&created), 0, "{}", stderr(&created));
    assert_eq!(std::fs::metadata(&xts).unwrap().len(), 64);
}

/// The key's mode does not depend on the caller's umask: one that leaves
/// new files open to everyone cannot widen it.
#[test]
fn a_generated_key_ignores_the_callers_umask() {
    let directory = tempfile::tempdir().unwrap();
    for (umask, name) in [("000", "open.token"), ("077", "closed.token")] {
        let key = directory.path().join(name);
        let output = Command::new("sh")
            .arg("-c")
            .arg(format!("umask {umask} && exec \"$0\" key generate \"$1\""))
            .arg(env!("CARGO_BIN_EXE_maki"))
            .arg(&key)
            .output()
            .unwrap();
        assert_eq!(status(&output), 0, "umask {umask}: {}", stderr(&output));
        assert_eq!(
            std::fs::metadata(&key).unwrap().mode() & 0o7777,
            0o400,
            "umask {umask}"
        );
    }
}

#[test]
fn misuse_of_the_new_commands_is_refused_before_anything_is_created() {
    let directory = tempfile::tempdir().unwrap();
    let key = directory.path().join("demo.token");
    let path = key.to_str().unwrap();
    for args in [
        vec!["key"],
        vec!["key", "generate"],
        vec!["key", "generate", path, "--bytes"],
        vec!["key", "generate", path, "--bytes", "16"],
        vec!["key", "generate", path, "--bytes", "032"],
        vec!["key", "generate", path, "extra"],
        vec!["key", "generate", "--bytes", "32"],
        vec!["key", "rotate", path],
        vec!["volume", "setup"],
        vec!["volume", "setup", "demo"],
        vec!["volume", "setup", "demo", "--size"],
        vec![
            "volume", "setup", "demo", "--size", "8GiB", "--size", "9GiB",
        ],
        vec![
            "volume",
            "setup",
            "demo",
            "--size",
            "8GiB",
            "--discard",
            "--discard",
        ],
        vec!["volume", "setup", "demo", "--size", "8GiB", "--force"],
        vec![
            "volume",
            "setup",
            "demo",
            "--size",
            "8GiB",
            "--backing-root",
        ],
        vec!["volume", "setup", "--size", "8GiB"],
        vec!["volume", "setup", "bad/name", "--size", "8GiB"],
        vec!["volume", "setup", "demo", "--size", "8GB"],
        vec!["volume", "setup", "demo", "--size", "eight"],
    ] {
        let output = maki(&args);
        assert_eq!(status(&output), 2, "{args:?}: {}", stderr(&output));
        assert!(stdout(&output).is_empty(), "{args:?}");
        assert!(!stderr(&output).is_empty(), "{args:?}");
    }
    assert!(!key.exists());
    assert!(std::fs::read_dir(directory.path())
        .unwrap()
        .next()
        .is_none());
}

/// Setup writes below `/etc/maki` and `/var/lib/maki` and creates the
/// volume for the daemon user, which only root can do. An unprivileged
/// caller is told so, with the failure status, and nothing is attempted.
/// Root is refused here too, whatever the host has installed, and before
/// anything is created: without the package there is no `maki` account or
/// no `/etc/maki`, and with it the backing root asked for has no parent
/// directory. The test never sets a volume up on the host it runs on.
#[test]
fn volume_setup_needs_root_and_the_daemon_account() {
    let name = format!("review-setup-{}", std::process::id());
    let nowhere = format!("/nonexistent-maki-review-{}/backing", std::process::id());
    let output = maki(&[
        "volume",
        "setup",
        &name,
        "--size",
        "64MiB",
        "--backing-root",
        &nowhere,
    ]);
    let error = stderr(&output);
    assert_eq!(status(&output), 1, "{error}");
    assert!(stdout(&output).is_empty(), "{}", stdout(&output));
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        assert!(error.contains("run it as root"), "{error}");
    } else {
        assert!(
            error.contains("does not exist")
                || error.contains("/etc/maki")
                || error.contains("the backing root's parent directory"),
            "{error}"
        );
    }
    for left in [
        format!("/etc/maki/secrets/{name}.token"),
        format!("/etc/maki/volumes/{name}.toml"),
        nowhere,
    ] {
        assert!(
            std::fs::symlink_metadata(&left).is_err(),
            "{left} was created"
        );
    }
}

#[test]
fn the_usage_lists_the_new_commands() {
    let output = maki(&["--help"]);
    let usage = stdout(&output);
    assert!(
        usage.contains("maki volume setup <name> --size <size>"),
        "{usage}"
    );
    assert!(
        usage.contains("--backing-root outside /tmp, /var/tmp, /home, /root and /run/user"),
        "{usage}"
    );
    assert!(usage.contains("maki key generate <key-file>"), "{usage}");
    assert!(
        usage.contains("maki-attach provision --volume <name>"),
        "{usage}"
    );
}

#[test]
fn review_invalid_volume_setup_geometry_is_usage_even_without_root() {
    // Deliberately use a missing parent even when running this test as root.
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("missing").join("data");
    let absolute = missing.to_str().unwrap();
    for (size, root) in [
        ("0", absolute),
        ("1000001", absolute),
        ("64MiB", "relative"),
    ] {
        let output = maki(&[
            "volume",
            "setup",
            "demo",
            "--size",
            size,
            "--backing-root",
            root,
        ]);
        let error = stderr(&output);
        assert_eq!(status(&output), 2, "{size}, {root}: {error}");
        assert!(!error.contains("run it as root"), "{error}");
        assert!(stdout(&output).is_empty());
    }
}
