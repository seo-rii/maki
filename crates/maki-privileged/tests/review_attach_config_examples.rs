//! The attach configurations the project ships and documents must load with
//! the helper's own parser (`config::parse`, which refuses unknown keys) and
//! resolve into a request (`into_request`, which checks every value), so a
//! renamed key or a tightened value rule cannot leave them behind. The
//! volume-configuration examples are checked by maki-format's
//! `review_docs_config_examples.rs`, which lists these files and this block
//! as owned by this test.
//!
//! - `packaging/examples/attach.toml`, the template, keeps most keys
//!   commented out: it is loaded as written and with every commented key
//!   uncommented.
//! - `examples/postgres-local/attach.toml` is a reference with placeholders
//!   for the identities a deployment observes; they are substituted.
//! - docs/configuration.md's `[lvm_identity]` block.

use maki_privileged::config::{parse, AttachConfig, AttachOverrides};
use maki_privileged::plan::AttachRequest;
use std::path::{Path, PathBuf};

const VOLUME_UUID: &str = "0f1e2d3c-4b5a-4987-8899-aabbccddeeff";
const FS_UUID: &str = "11111111-2222-4333-8444-555555555555";
const LVM_UUID: &str = "Abc123-dEf4-5678-9aBc-DeF0-1234-56789a";

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(relative: &str) -> String {
    std::fs::read_to_string(repository().join(relative))
        .unwrap_or_else(|error| panic!("{relative}: {error}"))
}

fn request(what: &str, text: &str, volume: &str, overrides: AttachOverrides) -> AttachRequest {
    parse(text)
        .unwrap_or_else(|error| panic!("{what}: {error}"))
        .into_request(volume, overrides, true)
        .unwrap_or_else(|error| panic!("{what}: {error}"))
}

/// A commented-out assignment (`# key = value`) or table header
/// (`# [table]`), uncommented; anything else is prose and stays.
fn uncommented(line: &str) -> Option<&str> {
    let rest = line.trim().strip_prefix("# ")?;
    let table = rest.starts_with('[') && rest.ends_with(']');
    let assignment = rest.split_once(" = ").is_some_and(|(key, _)| {
        !key.is_empty()
            && key
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
    });
    (table || assignment).then_some(rest)
}

#[test]
fn the_packaged_template_loads_as_written_and_with_every_key_set() {
    const FILE: &str = "packaging/examples/attach.toml";
    let text = read(FILE);
    request(FILE, &text, "postgres-prod", AttachOverrides::default());

    let mut uncommented_keys = 0;
    let full: String = text
        .lines()
        .map(|line| match uncommented(line) {
            Some(key) => {
                uncommented_keys += 1;
                format!("{key}\n")
            }
            None => format!("{line}\n"),
        })
        .collect();
    let what = format!("{FILE} with its commented keys set");
    let config = parse(&full).unwrap_or_else(|error| panic!("{what}: {error}"));
    // Naming every field: a new attach key must be shown in the template,
    // commented out or not, and this test then checks it.
    let AttachConfig {
        volume_uuid,
        nbd_device,
        nbd_socket,
        device_block_size,
        vg_name,
        lv_name,
        lvm_identity,
        mountpoint,
        fs_uuid,
        init_sentinel: _,
    } = &config;
    for (key, set) in [
        ("volume_uuid", volume_uuid.is_some()),
        ("nbd_device", nbd_device.is_some()),
        ("nbd_socket", nbd_socket.is_some()),
        ("device_block_size", device_block_size.is_some()),
        ("vg_name", vg_name.is_some()),
        ("lv_name", lv_name.is_some()),
        ("lvm_identity", lvm_identity.is_some()),
        ("mountpoint", mountpoint.is_some()),
        ("fs_uuid", fs_uuid.is_some()),
    ] {
        assert!(set, "{FILE} does not show `{key}`");
    }
    assert!(uncommented_keys >= 10, "{FILE}: {uncommented_keys} keys");
    config
        .into_request("postgres-prod", AttachOverrides::default(), true)
        .unwrap_or_else(|error| panic!("{what}: {error}"));
}

#[test]
fn the_postgres_reference_loads_with_its_placeholders_filled_in() {
    const FILE: &str = "examples/postgres-local/attach.toml";
    let text = read(FILE)
        .replace("<volume-uuid>", VOLUME_UUID)
        .replace("<xfs-uuid>", FS_UUID)
        .replace("<pv-uuid>", LVM_UUID)
        .replace("<vg-uuid>", LVM_UUID)
        .replace("<lv-uuid>", LVM_UUID);
    let placeholders: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim_start().starts_with('#') && line.contains('<'))
        .collect();
    assert!(
        placeholders.is_empty(),
        "{FILE}: placeholders this test does not fill in: {placeholders:?}"
    );
    let request = request(FILE, &text, "postgres", AttachOverrides::default());
    assert!(request.lvm_identity.is_some(), "{FILE}: no [lvm_identity]");
    assert_eq!(request.fs_uuid.as_deref(), Some(FS_UUID));
}

#[test]
fn the_documented_lvm_identity_block_loads() {
    const DOCUMENT: &str = "docs/configuration.md";
    let text = read(DOCUMENT);
    let mut blocks = Vec::new();
    let mut open: Option<(bool, String)> = None;
    for line in text.lines() {
        match (&mut open, line.trim_start().strip_prefix("```")) {
            (None, Some(info)) => open = Some((info.trim() == "toml", String::new())),
            (Some(_), Some(_)) => {
                let (toml, block) = open.take().unwrap();
                if toml && block.lines().any(|line| line.trim() == "[lvm_identity]") {
                    blocks.push(block);
                }
            }
            (Some((_, block)), None) => {
                block.push_str(line.trim_start());
                block.push('\n');
            }
            (None, None) => {}
        }
    }
    assert_eq!(blocks.len(), 1, "{DOCUMENT}: [lvm_identity] examples");
    // The block shows the identity keys; the volume UUID is the one any
    // attach configuration carries.
    let request = request(
        DOCUMENT,
        &blocks[0],
        "postgres",
        AttachOverrides {
            volume_uuid: Some(VOLUME_UUID.into()),
            ..AttachOverrides::default()
        },
    );
    assert!(request.lvm_identity.is_some());
}
