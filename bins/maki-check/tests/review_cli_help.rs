//! `maki-check` answered `--help`, `-h`, `--version` and `-V` wherever they
//! stood on its command line: `maki-check <root> --deep --help` printed the
//! usage, checked nothing and exited 0, the status that means "check
//! passed", even for a root that did not exist. A wrapper that appends
//! arguments turned a check into a successful no-op. Like `maki`,
//! `maki-attach`, `maki-witness` and `maki-benchmark`, it now answers them
//! only as the sole argument; anywhere else they are misuse (status 2).
//!
//! It also accepted a repeated `--deep` or `--journal-segment-size`, the
//! last value winning, where the other binaries refuse a duplicate option;
//! a repeated option is now misuse too.

use std::path::Path;
use std::process::{Command, Output};

use maki_backing::FileBacking;
use maki_format::geometry::Geometry;
use maki_format::init;
use maki_format::superblock::Superblock;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_maki-check"))
        .args(args)
        .env("RUST_BACKTRACE", "0")
        .output()
        .expect("spawn maki-check")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn clean_volume(dir: &Path) -> String {
    let root = dir.join("vol");
    let backing = FileBacking::new(&root).unwrap();
    init::create_volume(
        &backing,
        Superblock {
            generation: 0,
            volume_uuid: uuid::Uuid::from_u128(0xC11_4E1),
            provider_type: "local-aes-gcm-siv".into(),
            crypto_compatibility_id: "local-aes-gcm-siv-v1".into(),
            key_identity: "k".into(),
            geometry: Geometry::compute(4096, 4096, 512, 4384, 1 << 20, 64 << 10).unwrap(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    root.to_str().unwrap().to_owned()
}

#[test]
fn help_and_version_are_answered_as_the_sole_argument() {
    for flag in ["--help", "-h"] {
        let out = run(&[flag]);
        assert_eq!(out.status.code(), Some(0), "{flag}: {}", text(&out.stderr));
        assert!(
            text(&out.stdout).starts_with("usage: maki-check "),
            "{flag}"
        );
        assert!(
            text(&out.stdout).contains("maki-check --help | --version"),
            "{flag}: {}",
            text(&out.stdout)
        );
        assert!(out.stderr.is_empty(), "{flag}: {}", text(&out.stderr));
    }
    for flag in ["--version", "-V"] {
        let out = run(&[flag]);
        assert_eq!(out.status.code(), Some(0), "{flag}: {}", text(&out.stderr));
        assert_eq!(
            text(&out.stdout),
            format!("maki-check {}\n", env!("CARGO_PKG_VERSION"))
        );
    }
}

#[test]
fn help_or_version_beside_another_argument_is_misuse() {
    let dir = tempfile::tempdir().unwrap();
    let root = clean_volume(dir.path());
    let missing = dir.path().join("missing");
    let missing = missing.to_str().unwrap();
    for flag in ["--help", "-h", "--version", "-V"] {
        for args in [
            vec![root.as_str(), flag],
            vec![flag, root.as_str()],
            vec![root.as_str(), "--deep", flag],
            vec![missing, "--deep", flag],
            vec![flag, "--deep"],
            vec![flag, "--help"],
        ] {
            let out = run(&args);
            let stderr = text(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
            assert!(out.stdout.is_empty(), "{args:?}: {}", text(&out.stdout));
            assert!(stderr.contains("usage: maki-check"), "{args:?}: {stderr}");
        }
    }
}

#[test]
fn a_repeated_option_is_misuse() {
    let dir = tempfile::tempdir().unwrap();
    let root = clean_volume(dir.path());
    for (args, option) in [
        (vec![root.as_str(), "--deep", "--deep"], "--deep"),
        (
            vec![
                root.as_str(),
                "--journal-segment-size",
                "4096",
                "--journal-segment-size",
                "4096",
            ],
            "--journal-segment-size",
        ),
    ] {
        let out = run(&args);
        let stderr = text(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(out.stdout.is_empty(), "{args:?}: {}", text(&out.stdout));
        assert!(
            stderr.contains(&format!("error: duplicate option: {option}")),
            "{args:?}: {stderr}"
        );
        assert!(stderr.contains("usage: maki-check"), "{args:?}: {stderr}");
    }
}

#[test]
fn each_option_once_still_checks() {
    let dir = tempfile::tempdir().unwrap();
    let root = clean_volume(dir.path());
    let out = run(&[&root, "--deep", "--journal-segment-size", "4096"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).contains("check passed"),
        "{}",
        text(&out.stdout)
    );
}
