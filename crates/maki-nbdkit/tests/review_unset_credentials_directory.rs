//! A credential declared with `source = "credential"` while the daemon runs
//! without `CREDENTIALS_DIRECTORY` (a unit that forgot `LoadCredential=`)
//! fails closed with one error, naming the credential, whether it is the
//! local provider's key or a remote provider's header secret: both are
//! routed by the same rule.

use maki_crypto::CryptoError;
use maki_nbdkit::daemon::{build_provider, parse_and_validate, DaemonError};

/// Marks the copy of this test binary that runs [`CHILD`] in the
/// environment it needs.
const MARKER: &str = "MAKI_REVIEW_UNSET_CREDENTIALS_DIRECTORY_CHILD";
const CHILD: &str = "child_reports_one_error_for_an_unset_credentials_directory";

fn local(root: &str) -> String {
    format!(
        r#"
config_schema_version = 1
[volume]
name = "unset-credentials"
max_virtual_size = "64KiB"
device_block_size = 512
crypto_unit_size = 4096
shard_logical_size = "64KiB"
[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "review-v1"
key = {{ source = "credential", name = "volume.key" }}
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4400
integrity = "verified"
context_binding = "verified"
[backing]
root = "{root}"
journal_segment_size = "64KiB"
journal_max_bytes = "1MiB"
checkpoint_reserve_bytes = "64KiB"
journal_emergency_reserve_bytes = "0B"
[nbd]
minimum_io = 512
"#
    )
}

fn remote(root: &str) -> String {
    format!(
        r#"
config_schema_version = 1
[volume]
name = "unset-credentials"
max_virtual_size = "1MiB"
[crypto]
provider = "remote-http"
crypto_compatibility_id = "review-v1"
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4124
retry_safe = true
[[crypto.http.endpoint]]
name = "local"
url = "http://127.0.0.1:9"
[crypto.http.encrypt]
path = "/encrypt"
[crypto.http.encrypt.headers]
Authorization = {{ source = "credential", name = "crypto-token" }}
[crypto.http.decrypt]
path = "/decrypt"
[crypto.http.decrypt.headers]
Authorization = {{ source = "credential", name = "crypto-token" }}
[backing]
root = "{root}"
"#
    )
}

/// Runs only in the copy of this binary that the test below starts, whose
/// environment has no credentials directory from its start: removing it
/// here would change the environment of a process whose other tests run
/// meanwhile.
#[tokio::test]
async fn child_reports_one_error_for_an_unset_credentials_directory() {
    if std::env::var_os(MARKER).is_none() {
        return;
    }
    assert!(std::env::var_os("CREDENTIALS_DIRECTORY").is_none());
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("vol").to_string_lossy().replace('\\', "/");
    for (name, raw) in [
        ("volume.key", local(&root)),
        ("crypto-token", remote(&root)),
    ] {
        let config = parse_and_validate(&raw).unwrap();
        let error = build_provider(&config)
            .await
            .err()
            .expect("no provider is built without its credential");
        let expected =
            format!("credential {name:?}: CREDENTIALS_DIRECTORY not set, failing closed");
        assert!(
            matches!(&error, DaemonError::Crypto(CryptoError::ProviderFatal(message)) if *message == expected),
            "{name}: {error:?}"
        );
    }
}

#[test]
fn an_unset_credentials_directory_is_reported_alike_for_every_credential() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", CHILD, "--test-threads=1"])
        .env(MARKER, "1")
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(&format!("test {CHILD} ... ok")),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
