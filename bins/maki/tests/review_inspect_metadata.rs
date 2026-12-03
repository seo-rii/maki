//! `maki volume inspect` prints what the superblock stores, and labels the
//! one value it takes from the configuration as configured: the superblock
//! has no name, and inspect does not compare the configuration with it.

#[path = "support/volume_config.rs"]
mod volume_config;

use std::process::{Command, Output};

use maki_backing::FileBacking;
use maki_format::superblock::{load_volume_superblock, CRYPTO_FORMAT_VERSION};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_maki"))
        .args(args)
        .env(
            "MAKI_CREDENTIAL_INSPECT_METADATA_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        )
        .output()
        .expect("spawn maki")
}

fn config(name: &str, root: &std::path::Path) -> String {
    format!(
        r#"
config_schema_version = 1
[volume]
name = "{name}"
max_virtual_size = "1MiB"
shard_logical_size = "64KiB"
[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "local-aes-gcm-siv-v1"
key = {{ source = "env", name = "inspect-metadata-key" }}
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
[backing]
root = {}
"#,
        serde_json::to_string(root.to_str().unwrap()).unwrap()
    )
}

fn field<'a>(output: &'a str, name: &str) -> &'a str {
    output
        .lines()
        .find_map(|line| line.split_once(':').filter(|(key, _)| key.trim() == name))
        .map(|(_, value)| value.trim())
        .unwrap_or_else(|| panic!("missing {name:?} in inspect output:\n{output}"))
}

#[test]
fn inspect_labels_the_configured_name_and_prints_the_stored_identity() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("volume");
    let created = directory.path().join("created.toml");
    volume_config::write(&created, config("stored-volume", &root)).unwrap();
    let output = run(&["volume", "create", created.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "create failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stored = load_volume_superblock(&FileBacking::new(root.clone()).unwrap())
        .unwrap()
        .superblock;

    // A copied configuration under another name: inspect still reads the
    // volume, and the name it prints is the configuration's, labelled so.
    let copied = directory.path().join("copied.toml");
    volume_config::write(&copied, config("copied-config", &root)).unwrap();
    let output = run(&["volume", "inspect", copied.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "inspect failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(field(&text, "configured name"), "copied-config");
    assert!(
        !text.lines().any(|line| line.starts_with("volume:")),
        "an unlabelled name reads as stored metadata:\n{text}"
    );
    assert_eq!(field(&text, "uuid"), stored.volume_uuid.to_string());
    assert_eq!(field(&text, "key identity"), "\"inspect-metadata-key\"");
    assert_eq!(
        field(&text, "crypto format"),
        CRYPTO_FORMAT_VERSION.to_string()
    );
    assert!(
        field(&text, "created").ends_with(&format!("(unix {})", stored.created_unix)),
        "{text}"
    );
}
