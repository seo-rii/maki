//! The `flush` and `concurrent_flush` sections divided their barrier counts
//! by the whole measured run, so in a phased run `elapsed_seconds` and `iops`
//! were diluted by the read phase, which issues no FLUSH. They now cover the
//! interval in which barriers are issued: the write phase of a phased run,
//! the whole workload of a mixed one.
//!
//! The text report omitted the provider, seed, read ratio, barrier spacing,
//! setup cost and FLUSH latency, so a saved text result did not identify the
//! run it described.
#[path = "support/volume_config.rs"]
mod volume_config;

use std::process::{Command, Output};

fn fixture() -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("volume.toml");
    volume_config::write(
        &config,
        format!(
            r#"
config_schema_version = 1
[volume]
name = "report-context"
max_virtual_size = "1MiB"
shard_logical_size = "64KiB"
[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "benchmark-v1"
key = {{ source = "env", name = "report-context-key" }}
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
[backing]
root = "{}"
journal_emergency_reserve_bytes = "0B"
"#,
            directory
                .path()
                .join("volume")
                .to_string_lossy()
                .replace('\\', "/")
        ),
    )
    .unwrap();
    (directory, config)
}

fn run(flags: &[&str]) -> Output {
    let (_directory, config) = fixture();
    let output = Command::new(env!("CARGO_BIN_EXE_maki-benchmark"))
        .args(flags)
        .arg(config)
        .args(["32", "4096"])
        .env("MAKI_CREDENTIAL_REPORT_CONTEXT_KEY", "25".repeat(32))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn seconds(section: &serde_json::Value) -> f64 {
    section["elapsed_seconds"].as_f64().unwrap()
}

#[test]
fn barrier_rates_cover_the_interval_in_which_barriers_are_issued() {
    for mixed in [false, true] {
        let mut flags = vec![
            "--json",
            "--flush-every",
            "8",
            "--concurrent-flush-every",
            "4",
        ];
        if mixed {
            flags.extend(["--read-percent", "50"]);
        }
        let output = run(&flags);
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let write = seconds(&report["write"]);
        for section in ["flush", "concurrent_flush"] {
            let stats = &report[section];
            assert_eq!(seconds(stats), write, "mixed {mixed}: {section}");
            let samples = stats["latency"]["samples"].as_f64().unwrap();
            assert!(samples > 0.0, "mixed {mixed}: {section}");
            // serde_json's default float parsing can be one ULP off.
            let iops = stats["iops"].as_f64().unwrap();
            assert!(
                (iops - samples / write).abs() <= iops * 1e-12,
                "mixed {mixed}: {section}: {iops} != {samples} / {write}"
            );
            assert_eq!(stats["mib_per_second"], 0.0);
        }
        if mixed {
            assert_eq!(seconds(&report["read"]), write);
        }
    }
}

#[test]
fn text_report_identifies_the_run() {
    let output = run(&[
        "--access",
        "random",
        "--read-percent",
        "25",
        "--working-set",
        "64KiB",
        "--flush-every",
        "9",
        "--seed",
        "12",
    ]);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains(
            "provider: local-aes-gcm-siv; seed: 12; read percent: 25; FLUSH every: 9 operations\n"
        ),
        "{text}"
    );
    assert!(
        text.contains("setup (excluded from measurement): 16 writes and 1 FLUSH in "),
        "{text}"
    );
    assert!(
        text.contains("FLUSH barriers: 4 issued, latency us: mean "),
        "{text}"
    );

    let output = run(&[]);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains(
            "provider: local-aes-gcm-siv; seed: 1; read percent: none; FLUSH every: final only\n"
        ),
        "{text}"
    );
    assert!(!text.contains("setup (excluded"), "{text}");
    assert!(
        text.contains("FLUSH barriers: 1 issued, latency us: mean "),
        "{text}"
    );
}

#[test]
fn help_says_the_json_report_is_the_complete_one() {
    let output = Command::new(env!("CARGO_BIN_EXE_maki-benchmark"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(
        help.contains("Text output is a summary; --json prints the complete report."),
        "{help}"
    );
}
