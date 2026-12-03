//! A creation the backing root refuses for something other than an existing
//! volume keeps its cause. A root holding files of an earlier volume but no
//! superblock is no volume `--destroy-data` can reuse: the refusal must say
//! that the root is not empty, with and without that flag, instead of
//! sending the operator to it.

#[path = "support/volume_config.rs"]
mod volume_config;

use std::process::{Command, Output};

const KEY_HEX: &str = "8899aabbccddeeff00112233445566778899aabbccddeeff0011223344556677";

fn run(config_path: &str, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_maki-benchmark"))
        .args(extra)
        .args([config_path, "1", "4096"])
        .env("MAKI_CREDENTIAL_REFUSAL_BENCH_KEY", KEY_HEX)
        .output()
        .expect("spawn maki-benchmark")
}

#[test]
fn a_root_with_leftovers_but_no_superblock_reports_why_it_cannot_be_created() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("vol");
    std::fs::create_dir_all(root.join("data")).unwrap();
    std::fs::write(root.join("data").join("x"), b"left over").unwrap();
    let config_path = dir
        .path()
        .join("volume.toml")
        .to_string_lossy()
        .into_owned();
    volume_config::write(
        &config_path,
        format!(
            r#"
config_schema_version = 1
[volume]
name = "benchvol"
max_virtual_size = "1MiB"
shard_logical_size = "64KiB"
[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "local-aes-gcm-siv-v1"
key = {{ source = "env", name = "refusal-bench-key" }}
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
[backing]
root = "{}"
journal_emergency_reserve_bytes = "0B"
"#,
            root.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();

    for extra in [&[][..], &["--destroy-data"][..]] {
        let out = run(&config_path, extra);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{extra:?}: {stderr}");
        assert!(
            stderr.contains("cannot create the volume")
                && stderr.contains("backing root is not empty: data/x"),
            "{extra:?}: {stderr}"
        );
        assert!(!stderr.contains("--destroy-data"), "{extra:?}: {stderr}");
        assert!(!stderr.contains("attach failed"), "{extra:?}: {stderr}");
    }
    assert_eq!(
        std::fs::read(root.join("data").join("x")).unwrap(),
        b"left over"
    );
    assert!(!root.join("superblock.a").exists());
}
