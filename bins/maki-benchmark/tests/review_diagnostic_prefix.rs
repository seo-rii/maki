//! Every diagnostic `maki-benchmark` prints for a refusal or a failure
//! starts with `error: `. A workload that did not fit the configuration or
//! the attached volume was reported as bare text, and a failed attach of an
//! existing volume as `attach failed: ...`, beside `error: ...` for every
//! other refusal.

#[path = "support/volume_config.rs"]
mod volume_config;

use std::process::{Command, Output};

const KEY_HEX: &str = "8899aabbccddeeff00112233445566778899aabbccddeeff0011223344556677";

fn run(args: &[&str], key: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_maki-benchmark"));
    command.args(args).env("RUST_BACKTRACE", "0");
    if key {
        command.env("MAKI_CREDENTIAL_PREFIX_BENCH_KEY", KEY_HEX);
    } else {
        command.env_remove("MAKI_CREDENTIAL_PREFIX_BENCH_KEY");
    }
    command.output().expect("spawn maki-benchmark")
}

fn config(dir: &std::path::Path) -> String {
    let root = dir.join("vol").to_string_lossy().replace('\\', "/");
    let path = dir.join("volume.toml").to_string_lossy().into_owned();
    volume_config::write(
        &path,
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
key = {{ source = "env", name = "prefix-bench-key" }}
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
[backing]
root = "{root}"
journal_emergency_reserve_bytes = "0B"
"#
        ),
    )
    .unwrap();
    path
}

#[test]
fn a_workload_that_does_not_fit_is_reported_as_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    for args in [
        vec![config.as_str(), "4", "1000"],
        vec!["--working-set", "6000", config.as_str(), "4", "4096"],
    ] {
        let output = run(&args, true);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(stderr.starts_with("error: "), "{args:?}: {stderr}");
        assert!(!dir.path().join("vol").exists(), "{args:?}");
    }
}

#[test]
fn a_failed_attach_of_an_existing_volume_is_reported_as_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    let created = run(&[&config, "1", "4096"], true);
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    // Without its key the existing volume cannot be attached.
    let output = run(&["--destroy-data", &config, "1", "4096"], false);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    // Recovery logs before the provider is built; the diagnostic is a line
    // of its own.
    assert!(
        stderr
            .lines()
            .any(|line| line.starts_with("error: cannot attach the volume: ")),
        "{stderr}"
    );
    assert!(!stderr.contains("attach failed"), "{stderr}");
}
