//! End-to-end test of `maki-check` as a real process against a real
//! filesystem volume: passes on a fresh volume, survives one corrupt
//! superblock copy (A/B fallback), and fails closed when both are corrupt
//! or the root is not a volume.

use std::io::{Seek, SeekFrom, Write};
use std::process::{Command, Output};

use maki_backing::FileBacking;
use maki_format::geometry::Geometry;
use maki_format::init;
use maki_format::superblock::Superblock;

fn run(root: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_maki-check"))
        .arg(root)
        .output()
        .expect("spawn maki-check")
}

fn scribble(path: &str, offset: u64) {
    let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.write_all(&[0xFF; 16]).unwrap();
}

fn create_test_volume(root: &std::path::Path) {
    let backing = FileBacking::new(root).unwrap();
    init::create_volume(
        &backing,
        Superblock {
            generation: 0,
            volume_uuid: uuid::Uuid::from_u128(0xE2E),
            provider_type: "local-aes-gcm-siv".into(),
            crypto_compatibility_id: "local-aes-gcm-siv-v1".into(),
            key_identity: "k".into(),
            geometry: Geometry::compute(4096, 4096, 512, 4384, 1 << 20, 64 << 10).unwrap(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
}

#[test]
fn check_passes_then_fails_closed_on_corruption() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("vol").to_string_lossy().into_owned();
    create_test_volume(std::path::Path::new(&root));

    let out = run(&root);
    assert!(
        out.status.success(),
        "fresh volume must pass: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("check passed"));

    scribble(&format!("{root}/superblock.a"), 100);
    let out = run(&root);
    assert!(out.status.success(), "one corrupt copy must fall back");

    scribble(&format!("{root}/superblock.b"), 100);
    let out = run(&root);
    // A failed check, not a usage error (2) or a panic (101).
    assert_eq!(out.status.code(), Some(1), "both corrupt: must fail");
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(report.contains("no valid superblock"), "{report}");
    assert!(report.contains("check FAILED"), "{report}");
}

#[test]
fn check_rejects_a_root_that_is_not_a_volume() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty").to_string_lossy().into_owned();
    std::fs::create_dir_all(&empty).unwrap();
    let out = run(&empty);
    // The check ran and failed on the missing superblocks: not a usage
    // error (2), a panic (101) or a refusal to open the root.
    assert_eq!(out.status.code(), Some(1), "empty root must not pass");
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(report.contains("no valid superblock"), "{report}");
    assert!(report.contains("check FAILED"), "{report}");
}

/// R5-026: the checker opened the root with `FileBacking::new`, which
/// creates missing directories (owner-only), so `maki-check /typo/path`
/// silently created `/typo/path`. An offline checker never mutates.
#[test]
fn check_of_a_missing_root_creates_nothing() {
    let dir = tempfile::tempdir().unwrap();
    for deep in [false, true] {
        let missing = dir.path().join("typo").join("volume");
        let mut command = Command::new(env!("CARGO_BIN_EXE_maki-check"));
        command.arg(&missing);
        if deep {
            command.arg("--deep");
        }
        let out = command.output().expect("spawn maki-check");
        // Refused as a root that does not exist, not as misuse (2) or by a
        // panic (101).
        assert_eq!(out.status.code(), Some(1), "a missing root must not pass");
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(
            error
                .lines()
                .any(|line| line.starts_with(&format!("error: {}: ", missing.display()))),
            "{error}"
        );
        assert!(
            out.stdout.is_empty(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            !dir.path().join("typo").exists(),
            "the checker created the missing root"
        );
    }
}

/// BUG-112: help and version for the root-only checker too.
#[test]
fn maki_check_help_and_version_succeed() {
    let run = |flag: &str| {
        std::process::Command::new(env!("CARGO_BIN_EXE_maki-check"))
            .arg(flag)
            .output()
            .unwrap()
    };
    let help = run("--help");
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("usage:"));
    let version = run("--version");
    assert_eq!(version.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        format!("maki-check {}", env!("CARGO_PKG_VERSION"))
    );
}

#[cfg(unix)]
#[test]
fn checker_reads_a_volume_with_a_non_utf8_backing_path() {
    use std::os::unix::ffi::OsStrExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join(std::ffi::OsStr::from_bytes(b"caf\xe9"));
    create_test_volume(&root);
    let result = Command::new(env!("CARGO_BIN_EXE_maki-check"))
        .arg(&root)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("check passed"));
}

/// A keyless check must redirect to the configured checker even when only
/// one encrypted superblock copy survives, or the other copy is unencrypted.
#[test]
fn encrypted_metadata_needs_the_volume_configuration() {
    for (copy, mixed) in [
        ("superblock.a", false),
        ("superblock.b", false),
        ("superblock.b", true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        if mixed {
            create_test_volume(dir.path());
        }
        std::fs::write(dir.path().join(copy), b"MAKIMET1").unwrap();
        for deep in [false, true] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_maki-check"));
            command.arg(dir.path());
            if deep {
                command.arg("--deep");
            }
            let output = command.output().unwrap();
            assert_eq!(output.status.code(), Some(1), "{copy} deep={deep}");
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(error.contains("encrypted metadata"), "{error}");
            assert!(error.contains("maki check <config.toml>"), "{error}");
            assert!(output.stdout.is_empty());
        }
    }
}

/// So must a container, finished or not, which looks like an empty root.
#[test]
fn a_container_needs_the_volume_configuration() {
    for name in ["container", "container.next"] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(name), b"").unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_maki-check"))
            .arg(dir.path())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{name}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("holds a container"), "{error}");
        assert!(error.contains("maki check <config.toml>"), "{error}");
        assert!(output.stdout.is_empty());
    }
}
