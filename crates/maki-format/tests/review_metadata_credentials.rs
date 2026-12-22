//! A credential for a local metadata key must never be routed into a remote
//! request or TLS identity, even when the same reference would be valid there.

use maki_format::config::{parse_config, VolumeConfig};

fn configuration(keys: &str, transport: &str) -> VolumeConfig {
    parse_config(&format!(
        r#"
config_schema_version = 1
[volume]
name = "credential-review"
max_virtual_size = "1GiB"
[backing]
root = "/review-volume"
{keys}
[crypto]
provider = "remote-http"
crypto_compatibility_id = "review"
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
[[crypto.http.endpoint]]
name = "primary"
url = "https://crypto.internal"
[crypto.http.encrypt]
path = "/encrypt"
[crypto.http.decrypt]
path = "/decrypt"
{transport}
"#
    ))
    .unwrap()
}

const KEY: &str = r#"metadata_key = { source = "credential", name = "private-token" }"#;

fn assert_refused(config: &VolumeConfig, field: &str) {
    for result in [config.validate_credential_sources(), config.validate()] {
        let error = result.unwrap_err().to_string();
        assert!(error.contains(field), "{error}");
        assert!(!error.contains("private-token"), "{error}");
    }
}

#[test]
fn service_metadata_key_cannot_be_a_remote_credential() {
    for (location, field) in [
        ("crypto.http.encrypt.headers", "Authorization"),
        ("crypto.http.decrypt.headers", "X-Trace"),
        ("crypto.grpc.metadata", "authorization"),
        ("crypto.http.tls", "client_key"),
        ("crypto.grpc.tls", "client_key"),
        ("crypto.websocket.tls", "client_key"),
    ] {
        let transport = format!(
            "[{location}]\n{field} = {{ source = \"credential\", name = \"private-token\" }}"
        );
        assert_refused(&configuration(KEY, &transport), "backing.metadata_key");
    }
}

#[test]
fn normalized_environment_names_and_offline_file_aliases_are_refused() {
    assert_refused(
        &configuration(
            r#"metadata_key = { source = "env", name = "private-token" }"#,
            r#"[crypto.http.encrypt.headers]
Authorization = { source = "env", name = "PRIVATE.token", format = "Bearer {}" }"#,
        ),
        "backing.metadata_key",
    );
    let file = format!(
        "{KEY}\noffline_metadata_key = {{ source = \"file\", name = \"/secrets/private-token\" }}"
    );
    let request = r#"[crypto.http.decrypt.headers]
Authorization = { source = "file", name = "/secrets/./private-token" }"#;
    let config = configuration(&file, request);
    assert_refused(&config, "backing.offline_metadata_key");
    assert!(config.validate_document().is_err());
}

#[test]
fn separate_remote_tokens_and_local_data_key_reuse_are_allowed() {
    let config = configuration(
        KEY,
        r#"[crypto.http.encrypt.headers]
Authorization = { source = "credential", name = "remote-token" }"#,
    );
    config.validate().unwrap();

    let mut local = config;
    local.crypto.provider = "local-aes-gcm-siv".into();
    local.crypto.http = None;
    local.crypto.key = local.backing.metadata_key.clone();
    local.validate().unwrap();
}

#[cfg(unix)]
#[test]
fn live_checks_reject_existing_file_aliases_without_reading_the_secret() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("private-token");
    std::fs::write(&path, []).unwrap();
    let alias = dir.path().join("other");
    std::fs::hard_link(&path, &alias).unwrap();
    let config = configuration(
        &format!("metadata_key = {{ source = \"file\", name = {path:?} }}"),
        &format!(
            "[crypto.http.encrypt.headers]\nAuthorization = {{ source = \"file\", name = {alias:?} }}"
        ),
    );
    config.validate_document().unwrap();
    assert_refused(&config, "backing.metadata_key");
}
