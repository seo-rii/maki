//! SPEC §18: a provider whose capabilities do not declare `retry_safe` is sent
//! each request at most once. Leaving the key out of `[crypto.capabilities]`
//! must therefore declare a provider that is not retry-safe, like the security
//! capabilities beside it, which default to `none`.

use maki_format::config::parse_config;

fn config(provider: &str, retry_safe: Option<bool>) -> String {
    let declaration = retry_safe
        .map(|value| format!("retry_safe = {value}"))
        .unwrap_or_default();
    let transport = provider.strip_prefix("remote-").unwrap();
    let url = if transport == "websocket" {
        "wss://crypto.example:8443"
    } else {
        "https://crypto.example:8443"
    };
    let mappings = if transport == "http" {
        "[crypto.http.encrypt]\npath = \"/encrypt\"\n[crypto.http.encrypt.response]\ndata_path = \"/ct\"\n[crypto.http.decrypt]\npath = \"/decrypt\"\n[crypto.http.decrypt.response]\ndata_path = \"/pt\""
    } else {
        ""
    };
    format!(
        r#"
config_schema_version = 1
[volume]
name = "retry-safe-default"
max_virtual_size = "1MiB"
[crypto]
provider = "{provider}"
crypto_compatibility_id = "test-profile-v1"
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4104
{declaration}
[[crypto.{transport}.endpoint]]
name = "primary"
url = "{url}"
{mappings}
[backing]
root = "/tmp/unused-retry-safe-default"
"#
    )
}

const REMOTE: [&str; 3] = ["remote-http", "remote-websocket", "remote-grpc"];

#[test]
fn an_undeclared_retry_safe_declares_a_provider_that_is_not_retry_safe() {
    for provider in REMOTE {
        let cfg = parse_config(&config(provider, None)).unwrap();
        cfg.validate().unwrap();
        assert!(
            !cfg.crypto.capabilities.retry_safe,
            "{provider}: an omitted retry_safe must not promise retry safety"
        );
    }
}

#[test]
fn a_declared_retry_safe_is_kept_either_way() {
    for provider in REMOTE {
        for value in [true, false] {
            let cfg = parse_config(&config(provider, Some(value))).unwrap();
            cfg.validate().unwrap();
            assert_eq!(cfg.crypto.capabilities.retry_safe, value, "{provider}");
        }
    }
}
