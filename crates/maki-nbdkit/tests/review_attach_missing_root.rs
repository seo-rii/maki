//! Attach opens an existing volume: it must never create a plain backing
//! root that is missing. A typo in `backing.root`, or a manual run while the
//! filesystem that holds it is not mounted, created the directory tree, took
//! the volume lock in it and failed with "no valid superblock", which reads
//! like a destroyed volume; a root the process could not open failed with a
//! bare system error that named neither the path nor the setting. Attach now
//! refuses such a root as the read-only commands do, with the path, the
//! setting and what to check, and creates nothing. Creation still makes a
//! missing root.

use maki_nbdkit::daemon::{attach_from_config, create_volume_from_config_str, parse_and_validate};
use std::path::Path;

fn config(root: &Path) -> String {
    format!(
        r#"
config_schema_version = 1
[volume]
name = "missingroot"
max_virtual_size = "1MiB"
shard_logical_size = "256KiB"
[crypto]
provider = "fake"
crypto_compatibility_id = "test-profile-v1"
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4104
[backing]
root = "{}"
journal_emergency_reserve_bytes = "0B"
"#,
        root.to_string_lossy().replace('\\', "/")
    )
}

#[tokio::test]
async fn attach_refuses_a_missing_plain_root_and_creates_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let parent = directory.path().join("unmounted");
    let root = parent.join("volume");
    let config = parse_and_validate(&config(&root)).unwrap();

    let error = attach_from_config(&config)
        .await
        .expect_err("attach of a missing root must be refused")
        .to_string();
    assert!(
        error.contains("(`backing.root`) does not exist"),
        "the refusal names the setting: {error}"
    );
    assert!(
        error.contains(&config.backing.root),
        "the refusal names the path: {error}"
    );
    assert!(
        !parent.exists(),
        "attach created the missing directories of {}",
        root.display()
    );
}

#[tokio::test]
async fn attach_names_a_root_that_is_not_a_directory() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("volume");
    std::fs::write(&root, b"not a volume").unwrap();
    let config = parse_and_validate(&config(&root)).unwrap();

    let error = attach_from_config(&config)
        .await
        .expect_err("attach of a regular file must be refused")
        .to_string();
    assert!(
        error.contains("(`backing.root`)"),
        "the refusal names the setting: {error}"
    );
    assert_eq!(std::fs::read(&root).unwrap(), b"not a volume");
}

/// Control: creation still makes a missing root, and attach opens it.
#[tokio::test]
async fn creation_still_makes_a_missing_root_that_attach_then_opens() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("new").join("volume");
    let raw = config(&root);
    create_volume_from_config_str(&raw).unwrap();
    let engine = attach_from_config(&parse_and_validate(&raw).unwrap())
        .await
        .unwrap();
    engine.write(0, &[0x5a; 4096], true).await.unwrap();
    assert_eq!(engine.read(0, 4096).await.unwrap(), vec![0x5a; 4096]);
}
