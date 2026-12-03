//! Settings that validate but do nothing, or that are implausibly long, draw
//! a warning from `VolumeConfig::warnings()`, which `maki volume create`,
//! `maki check` and attach report. None of them refuses the configuration:
//! each attached before these warnings existed.

use maki_format::config::{parse_config, MakiDuration, VolumeConfig};

/// A valid configuration of `provider`; `crypto` and `extra` are appended to
/// the `[crypto]` table and after the transport section.
fn config(provider: &str, crypto: &str, extra: &str) -> VolumeConfig {
    let transport = match provider {
        "remote-http" => {
            "[[crypto.http.endpoint]]\nname = \"a\"\nurl = \"https://crypto.internal\"\n\
             [crypto.http.encrypt]\npath = \"/encrypt\"\n[crypto.http.decrypt]\npath = \"/decrypt\"\n"
        }
        "remote-websocket" => {
            "[[crypto.websocket.endpoint]]\nname = \"a\"\nurl = \"wss://crypto.internal\"\n"
        }
        "remote-grpc" => {
            "[[crypto.grpc.endpoint]]\nname = \"a\"\nurl = \"https://crypto.internal\"\n"
        }
        _ => "",
    };
    let key = if provider.starts_with("local-") {
        "key = { source = \"env\", name = \"k\" }\n"
    } else {
        ""
    };
    let source = format!(
        r#"config_schema_version = 1
[volume]
name = "t"
max_virtual_size = "1GiB"
[crypto]
provider = "{provider}"
crypto_compatibility_id = "v1"
{key}{crypto}
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
{transport}{extra}
[backing]
root = "/x"
"#
    );
    let config = parse_config(&source).unwrap_or_else(|e| panic!("{e}:\n{source}"));
    config
        .validate()
        .unwrap_or_else(|e| panic!("{e}:\n{source}"));
    config
}

const PROVIDERS: [&str; 4] = [
    "local-aes-gcm-siv",
    "remote-http",
    "remote-websocket",
    "remote-grpc",
];

#[test]
fn max_operation_time_under_the_stall_policy_is_reported_as_ignored() {
    let expected = "[crypto] max_operation_time has no effect under availability_policy = \
                    \"stall\", the default: provider calls are retried without a deadline; set \
                    availability_policy = \"bounded-error\" to apply it"
        .to_string();
    for provider in PROVIDERS {
        for crypto in [
            "max_operation_time = \"5s\"",
            "availability_policy = \"stall\"\nmax_operation_time = \"5s\"",
        ] {
            assert_eq!(
                config(provider, crypto, "").warnings(),
                vec![expected.clone()],
                "{provider}: {crypto}"
            );
        }
        for crypto in [
            "",
            "availability_policy = \"stall\"",
            "availability_policy = \"bounded-error\"\nmax_operation_time = \"5s\"",
        ] {
            assert_eq!(
                config(provider, crypto, "").warnings(),
                Vec::<String>::new(),
                "{provider}: {crypto}"
            );
        }
    }
}

#[test]
fn a_transport_timeout_above_a_minute_is_reported() {
    for (provider, section) in [
        ("remote-http", "http"),
        ("remote-websocket", "websocket"),
        ("remote-grpc", "grpc"),
    ] {
        for timeout in ["10m", "61s", "60001ms"] {
            let mut config = config(provider, "", "");
            let value = timeout.parse::<MakiDuration>().unwrap();
            match section {
                "http" => config.crypto.http.as_mut().unwrap().timeout = Some(value),
                "websocket" => config.crypto.websocket.as_mut().unwrap().timeout = Some(value),
                _ => config.crypto.grpc.as_mut().unwrap().timeout = Some(value),
            }
            config.validate().unwrap();
            let warnings = config.warnings();
            assert_eq!(warnings.len(), 1, "{provider} {timeout}: {warnings:?}");
            assert_eq!(
                warnings[0],
                format!(
                    "[crypto.{section}] timeout is {:?}: above 60 s, a provider call that is \
                     never answered holds its in-flight slot that long before it fails or \
                     fails over",
                    value.0
                ),
            );
        }
        for timeout in ["60s", "1m", "10s"] {
            let mut config = config(provider, "", "");
            let value = timeout.parse::<MakiDuration>().unwrap();
            match section {
                "http" => config.crypto.http.as_mut().unwrap().timeout = Some(value),
                "websocket" => config.crypto.websocket.as_mut().unwrap().timeout = Some(value),
                _ => config.crypto.grpc.as_mut().unwrap().timeout = Some(value),
            }
            assert_eq!(
                config.warnings(),
                Vec::<String>::new(),
                "{provider} {timeout}"
            );
        }
    }
}

#[test]
fn a_batch_wait_above_a_second_is_reported_for_remote_providers() {
    for provider in &PROVIDERS[1..] {
        for wait in ["150m", "2s", "1001ms"] {
            let config = config(
                provider,
                "",
                &format!("[crypto.batch]\nmax_wait = \"{wait}\""),
            );
            assert_eq!(
                config.warnings(),
                [format!(
                    "[crypto.batch] max_wait is {:?}: above 1 s, every batch that reaches \
                     neither target_items nor target_bytes waits that long before it is sent",
                    config.crypto.batch.max_wait.0
                )],
                "{provider} {wait}"
            );
        }
        for wait in ["1s", "150us", "50ms", "0ms"] {
            let config = config(
                provider,
                "",
                &format!("[crypto.batch]\nmax_wait = \"{wait}\""),
            );
            assert_eq!(config.warnings(), Vec::<String>::new(), "{provider} {wait}");
        }
    }
    // A local provider is not called through the batch scheduler.
    let local = config(
        "local-aes-gcm-siv",
        "",
        "[crypto.batch]\nmax_wait = \"150m\"",
    );
    assert_eq!(local.warnings(), Vec::<String>::new());
}
