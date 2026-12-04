//! `validate()` consults the host it runs on: it opens the transports' TLS
//! files and resolves symlinks in the existing ancestors of the socket, key,
//! backing and witness paths before comparing them. The same configuration
//! can therefore validate differently by user, host and time, and so could
//! the fuzz target that validated arbitrary documents. `validate_document()`
//! applies the same rules to the document alone: paths are compared as
//! written and the TLS files are checked only for absolute paths.

use maki_format::config::parse_config;

fn websocket_config(tls: &str) -> String {
    format!(
        r#"
config_schema_version = 1
[volume]
name = "host-view"
max_virtual_size = "1MiB"
[crypto]
provider = "remote-websocket"
crypto_compatibility_id = "test-profile-v1"
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4104
[[crypto.websocket.endpoint]]
name = "primary"
url = "wss://crypto.example:8443"
[crypto.websocket.tls]
{tls}
[backing]
root = "/tmp/unused-host-view"
"#
    )
}

#[test]
fn a_tls_file_the_host_lacks_is_refused_by_validate_and_not_by_validate_document() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("no-such-ca.pem");
    let cfg = parse_config(&websocket_config(&format!(
        "ca_file = {:?}",
        missing.to_str().unwrap()
    )))
    .unwrap();
    let error = cfg.validate().unwrap_err().to_string();
    assert!(error.contains("not readable"), "{error}");
    cfg.validate_document().unwrap();

    // A rule about the text itself holds in both.
    let cfg = parse_config(&websocket_config("ca_file = \"relative-ca.pem\"")).unwrap();
    for error in [cfg.validate(), cfg.validate_document()] {
        let error = error.unwrap_err().to_string();
        assert!(error.contains("must be an absolute path"), "{error}");
    }
}

#[cfg(unix)]
fn rollback_config(root: &str, witness: &str) -> String {
    format!(
        r#"
config_schema_version = 1
[volume]
name = "host-view"
max_virtual_size = "1GiB"
shard_logical_size = "8MiB"
[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "v1"
key = {{ source = "env", name = "MAKI_TEST_KEY" }}
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
[backing]
root = {root:?}
journal_segment_size = "64KiB"
journal_max_bytes = "1MiB"
checkpoint_reserve_bytes = "64KiB"
journal_emergency_reserve_bytes = "64KiB"
[backing.rollback_protection]
witness_root = {witness:?}
capacity = "64MiB"
[nbd]
maximum_io = "64KiB"
"#
    )
}

#[cfg(unix)]
#[test]
fn validate_document_compares_the_paths_as_written() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(&real, &alias).unwrap();
    let path = |parent: &std::path::Path| parent.join("vol").to_str().unwrap().to_owned();

    // The host makes the two written paths one directory.
    let cfg = parse_config(&rollback_config(&path(&real), &path(&alias))).unwrap();
    let error = cfg.validate().unwrap_err().to_string();
    assert!(error.contains("must be distinct"), "{error}");
    cfg.validate_document().unwrap();

    // The same path written twice is refused by both.
    let cfg = parse_config(&rollback_config(&path(&real), &path(&real))).unwrap();
    for error in [cfg.validate(), cfg.validate_document()] {
        let error = error.unwrap_err().to_string();
        assert!(error.contains("must be distinct"), "{error}");
    }
}
