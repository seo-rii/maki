//! `--journal-segment-size` is accepted for compatibility: the deep check
//! bounds each journal segment file by the largest file any valid
//! configuration (a segment size of at most 1 GiB) can produce, so no value
//! within that limit changes the verdict. A value above it was accepted all
//! the same and lifted that bound: with `18446744073709551615` the recovery
//! scanner's "larger than any journal segment a writer can produce" refusal
//! became unreachable, and a volume whose oversized segment attach and
//! `maki check` refuse as corrupt was reported `clean`. Values outside
//! `1..=1 GiB` are now refused as misuse (status 2) before anything is read.

use std::process::{Command, Output};
use std::sync::Arc;

use maki_backing::{Backing, FileBacking};
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::geometry::Geometry;
use maki_format::init;
use maki_format::journal::MAX_JOURNAL_SEGMENT_SIZE;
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

fn volume(dir: &std::path::Path) -> String {
    let root = dir.join("vol").to_string_lossy().into_owned();
    let backing = Arc::new(FileBacking::new(&root).unwrap());
    init::create_volume(
        backing.as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: uuid::Uuid::from_u128(0x5E6517E),
            provider_type: "local-aes-gcm-siv".into(),
            crypto_compatibility_id: "local-aes-gcm-siv-v1".into(),
            key_identity: "k".into(),
            geometry: Geometry::compute(512, 512, 512, 544, 1 << 20, 64 << 10).unwrap(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    let mut vol = Volume::recover(
        backing as Arc<dyn Backing>,
        VolumeOptions {
            journal_segment_size: 4096,
        },
    )
    .unwrap();
    vol.write_ct(3, &vec![0x11; 540], true).unwrap();
    vol.checkpoint().unwrap();
    root
}

#[test]
fn a_segment_size_outside_what_a_configuration_allows_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = volume(dir.path());
    let above = (MAX_JOURNAL_SEGMENT_SIZE + 1).to_string();
    let max = u64::MAX.to_string();
    for value in ["0", above.as_str(), max.as_str()] {
        for deep in [false, true] {
            let mut args = vec![root.as_str()];
            if deep {
                args.push("--deep");
            }
            args.extend(["--journal-segment-size", value]);
            let out = run(&args);
            let stderr = text(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
            assert!(
                stderr.contains("--journal-segment-size")
                    && stderr.contains(&MAX_JOURNAL_SEGMENT_SIZE.to_string()),
                "{args:?}: {stderr}"
            );
            assert!(out.stdout.is_empty(), "{args:?}: {}", text(&out.stdout));
        }
    }
}

#[test]
fn every_segment_size_a_configuration_allows_is_still_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let root = volume(dir.path());
    let max = MAX_JOURNAL_SEGMENT_SIZE.to_string();
    for value in ["1", "4096", "268435456", max.as_str()] {
        let out = run(&[&root, "--deep", "--journal-segment-size", value]);
        let stdout = text(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{value}: {stdout}{}",
            text(&out.stderr)
        );
        assert!(stdout.contains("check passed"), "{value}: {stdout}");
    }
}
