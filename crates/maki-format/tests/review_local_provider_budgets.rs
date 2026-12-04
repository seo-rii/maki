//! `[crypto.batch]`, the scheduler's pending bounds and the dispatcher's
//! in-flight byte budgets size what a remote provider is sent. A local
//! provider is called directly, without the batch scheduler or the endpoint
//! dispatcher, and the engine splits its requests by the local provider's
//! own batch capability. Before this check was gated on a remote provider,
//! a local volume with a 2 MiB unit was refused because the default
//! `crypto.batch.max_bytes` is 1 MiB, and one with an 8 MiB unit because
//! the default `limits.max_inflight_bytes_per_endpoint` (8 MiB) could not
//! hold one ciphertext unit, although such a volume has no endpoint.

use maki_format::config::{parse_config, VolumeConfig};

fn config(provider: &str, unit: u32, extra: &str) -> VolumeConfig {
    let (ciphertext, provider_section) = match provider {
        "local-aes-gcm-siv" => (
            unit + 28,
            "key = { source = \"credential\", name = \"volume-key\" }\n".to_string(),
        ),
        "local-aes-xts" => (
            unit,
            "key = { source = \"credential\", name = \"volume-key\" }\n".to_string(),
        ),
        _ => (unit + 28, String::new()),
    };
    let transport = if provider == "remote-websocket" {
        "[[crypto.websocket.endpoint]]\nname = \"a\"\nurl = \"wss://crypto.internal\"\n\
         [crypto.websocket]\nmax_frame_bytes = \"64MiB\"\n"
    } else {
        ""
    };
    let raw = format!(
        r#"
config_schema_version = 1
[volume]
name = "t"
max_virtual_size = "1GiB"
crypto_unit_size = {unit}
shard_logical_size = "64MiB"
[crypto]
provider = "{provider}"
crypto_compatibility_id = "v1"
{provider_section}
[crypto.capabilities]
supported_plaintext_sizes = [{unit}]
max_ciphertext_size = {ciphertext}
{transport}
{extra}
[nbd]
maximum_io = "16MiB"
[backing]
root = "/x"
journal_segment_size = "64MiB"
"#
    );
    parse_config(&raw).unwrap_or_else(|e| panic!("{e}\n{raw}"))
}

#[test]
fn a_local_provider_is_not_held_to_the_remote_batch_budgets() {
    for provider in ["local-aes-gcm-siv", "local-aes-xts"] {
        for unit in [2 << 20, 8 << 20] {
            config(provider, unit, "")
                .validate()
                .unwrap_or_else(|e| panic!("{provider}, unit {unit}: {e}"));
        }
        // Remote-only settings are not consulted at all, however small.
        config(
            provider,
            4096,
            "[crypto.batch]\nmax_bytes = 1\ntarget_bytes = 1\n\
             [limits]\nmax_crypto_inflight_bytes = 1\nmax_inflight_bytes_per_endpoint = 1\n\
             max_pending_crypto_bytes = 1\nmax_pending_crypto_items = 1\n",
        )
        .validate()
        .unwrap_or_else(|e| panic!("{provider}: {e}"));
    }
}

#[test]
fn a_remote_provider_still_needs_budgets_for_a_full_batch() {
    let error = config("remote-websocket", 2 << 20, "")
        .validate()
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("crypto.batch.max_bytes must hold at least one provider plaintext unit"),
        "{error}"
    );
    let error = config(
        "remote-websocket",
        8 << 20,
        "[crypto.batch]\nmax_bytes = \"8MiB\"\n",
    )
    .validate()
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("limits.max_inflight_bytes_per_endpoint"),
        "{error}"
    );
}

/// A `remote-http` mapping without `items_path` sends one unit per request,
/// so the scheduler, the dispatcher and the transport size its batches as
/// one item (`effective_batch_max_items`). The ciphertext budgets are held
/// to that batch, not to `crypto.batch.max_items` units it never sends.
#[test]
fn ciphertext_budgets_follow_the_effective_batch_size() {
    let http = |batch: bool| {
        let mut operations = String::new();
        for op in ["encrypt", "decrypt"] {
            operations += &if batch {
                format!(
                    "[crypto.http.{op}]\npath = \"/{op}\"\n[crypto.http.{op}.body]\n\
                     items_path = \"/items\"\n[crypto.http.{op}.body.item_fields]\n\
                     \"/data\" = {{ source = \"payload\" }}\n\
                     \"/unit\" = {{ source = \"unit_index\" }}\n\
                     [crypto.http.{op}.response]\nitems_path = \"/items\"\n\
                     data_path = \"/data\"\nitem_index_path = \"/unit\"\n"
                )
            } else {
                format!("[crypto.http.{op}]\npath = \"/{op}\"\n")
            };
        }
        let raw = format!(
            r#"
config_schema_version = 1
[volume]
name = "t"
max_virtual_size = "1GiB"
[crypto]
provider = "remote-http"
crypto_compatibility_id = "v1"
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
[[crypto.http.endpoint]]
name = "a"
url = "https://crypto.internal"
{operations}
[limits]
max_inflight_bytes_per_endpoint = "8KiB"
[backing]
root = "/x"
"#
        );
        parse_config(&raw).unwrap_or_else(|e| panic!("{e}\n{raw}"))
    };
    let per_item = http(false);
    assert_eq!(per_item.effective_batch_max_items(), 1);
    per_item.validate().unwrap();
    let error = http(true).validate().unwrap_err().to_string();
    assert!(
        error.contains("limits.max_inflight_bytes_per_endpoint (8192)"),
        "{error}"
    );
}
