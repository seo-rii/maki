//! Review M-014 / M-015: the shipped production sample must be usable as
//! written (parse, validate, create, and build its HTTP provider offline),
//! and TLS material that cannot be read must refuse the provider instead of
//! silently downgrading trust.

use maki_crypto_http::HttpCryptoProvider;
use maki_crypto_local::keysource::MapKeySource;
use maki_nbdkit::daemon::{create_volume_from_config_str, parse_and_validate};

const SAMPLE: &str = include_str!("../../../packaging/examples/postgres-prod.toml");

fn sample_with_root(root: &str) -> String {
    SAMPLE.replace(
        "root = \"/var/lib/maki/postgres-prod\"",
        &format!("root = \"{root}\""),
    )
}

#[test]
fn production_sample_builds_provider_successfully() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("vol").to_string_lossy().replace('\\', "/");
    let raw = sample_with_root(&root);
    let config = parse_and_validate(&raw).unwrap();

    create_volume_from_config_str(&raw).unwrap();

    let mut keys = MapKeySource::new();
    keys.insert("crypto-token", b"s3cr3t".to_vec());
    for endpoint in &config.crypto.http.as_ref().unwrap().endpoint {
        HttpCryptoProvider::from_config(&config, &endpoint.url, &keys)
            .unwrap_or_else(|e| panic!("{}: {e}", endpoint.name));
    }
}

#[test]
fn production_sample_fails_without_its_credential() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("vol").to_string_lossy().replace('\\', "/");
    let config = parse_and_validate(&sample_with_root(&root)).unwrap();
    let keys = MapKeySource::new();
    let url = &config.crypto.http.as_ref().unwrap().endpoint[0].url;
    let err = HttpCryptoProvider::from_config(&config, url, &keys).unwrap_err();
    assert!(err.to_string().contains("crypto-token"), "{err}");
}

#[test]
fn unreadable_tls_material_refuses_the_provider() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("vol").to_string_lossy().replace('\\', "/");
    let ca = dir.path().join("ca.pem");
    std::fs::write(
        &ca,
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let ca_path = ca.to_string_lossy().replace('\\', "/");
    let raw = format!(
        "{}\n[crypto.http.tls]\nca_file = \"{ca_path}\"\n",
        sample_with_root(&root)
    );
    let config = parse_and_validate(&raw).unwrap();
    let mut keys = MapKeySource::new();
    keys.insert("crypto-token", b"s3cr3t".to_vec());
    let url = &config.crypto.http.as_ref().unwrap().endpoint[0].url;

    // Validation saw the file; the provider reads it (either the parse
    // fails or the material is installed) and never ignores it.
    let _ = HttpCryptoProvider::from_config(&config, url, &keys);

    // Removed after validation (e.g. rotated away): a hard error, not
    // default trust.
    std::fs::remove_file(&ca).unwrap();
    let err = HttpCryptoProvider::from_config(&config, url, &keys).unwrap_err();
    assert!(err.to_string().contains("ca_file"), "{err}");
}

#[test]
fn client_key_credential_is_appended_to_the_identity() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("vol").to_string_lossy().replace('\\', "/");
    let cert = dir.path().join("client.pem");
    std::fs::write(
        &cert,
        b"-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let cert_path = cert.to_string_lossy().replace('\\', "/");
    let raw = format!(
        "{}\n[crypto.http.tls]\nclient_cert_file = \"{cert_path}\"\nclient_key = {{ source = \"credential\", name = \"client-key\" }}\n",
        sample_with_root(&root)
    );
    let config = parse_and_validate(&raw).unwrap();
    let mut keys = MapKeySource::new();
    keys.insert("crypto-token", b"s3cr3t".to_vec());
    let url = &config.crypto.http.as_ref().unwrap().endpoint[0].url;

    // Missing key credential: fail closed.
    let err = HttpCryptoProvider::from_config(&config, url, &keys).unwrap_err();
    assert!(err.to_string().contains("client-key"), "{err}");

    // With the key present the identity is assembled from cert + key; the
    // TLS stack validates the pair when it is used, so construction is the
    // point at which the credential must have been consumed.
    keys.insert(
        "client-key",
        b"-----BEGIN PRIVATE KEY-----\nBBB\n-----END PRIVATE KEY-----\n".to_vec(),
    );
    match HttpCryptoProvider::from_config(&config, url, &keys) {
        Ok(_) => {}
        Err(e) => assert!(
            !e.to_string().contains("client-key"),
            "key credential must have been consumed: {e}"
        ),
    }
}

/// Marks the copy of this test binary that runs
/// [`STRAY_ENVIRONMENT_CHILD`] in the environment it needs.
const STRAY_ENVIRONMENT: &str = "MAKI_REVIEW_SAMPLE_STRAY_ENVIRONMENT_CHILD";
const STRAY_ENVIRONMENT_CHILD: &str = "child_builds_no_provider_from_a_stray_environment_variable";

/// Runs only in the copy of this binary that the test below starts, whose
/// environment has no credentials directory and a stray
/// `MAKI_CREDENTIAL_CRYPTO_TOKEN` from its start: changing either here
/// would change the environment of a process whose other tests run
/// meanwhile.
#[tokio::test]
async fn child_builds_no_provider_from_a_stray_environment_variable() {
    if std::env::var_os(STRAY_ENVIRONMENT).is_none() {
        return;
    }
    assert!(std::env::var_os("CREDENTIALS_DIRECTORY").is_none());
    assert!(std::env::var_os("MAKI_CREDENTIAL_CRYPTO_TOKEN").is_some());
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("vol").to_string_lossy().replace('\\', "/");
    let config = parse_and_validate(&sample_with_root(&root)).unwrap();
    let err = maki_nbdkit::daemon::build_provider(&config)
        .await
        .err()
        .map(|e| e.to_string())
        .expect("attach must not proceed on an environment variable");
    assert!(
        err.contains("CREDENTIALS_DIRECTORY") || err.contains("crypto-token"),
        "{err}"
    );
}

/// O-06: a credential declared with `source = "credential"` is loaded from
/// the systemd credentials directory and nowhere else. With that directory
/// unset, a stray `MAKI_CREDENTIAL_*` environment variable must not let the
/// daemon attach.
#[test]
fn credential_source_never_falls_back_to_the_environment() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", STRAY_ENVIRONMENT_CHILD, "--test-threads=1"])
        .env(STRAY_ENVIRONMENT, "1")
        .env_remove("CREDENTIALS_DIRECTORY")
        .env("MAKI_CREDENTIAL_CRYPTO_TOKEN", "stray-development-token")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success()
            && stdout.contains(&format!("test {STRAY_ENVIRONMENT_CHILD} ... ok")),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn production_sample_requires_authenticated_full_context_encryption() {
    use maki_crypto::{Capability, CryptoProvider};
    let config = parse_and_validate(SAMPLE).unwrap();
    let mut keys = MapKeySource::new();
    keys.insert("crypto-token", b"test-token".to_vec());
    let provider = HttpCryptoProvider::from_config(
        &config,
        &config.crypto.http.as_ref().unwrap().endpoint[0].url,
        &keys,
    )
    .unwrap();
    let capabilities = provider.capabilities().await.unwrap();
    assert!(
        capabilities.integrity.present(),
        "production template must require ciphertext authentication"
    );
    assert!(
        capabilities.context_binding.present(),
        "production template must require full context binding"
    );
    assert_eq!(
        capabilities.replay_protection,
        Capability::Absent,
        "AEAD does not prove freshness"
    );
}

#[tokio::test]
async fn provider_policy_precedes_create_recovery_and_credential_lookup() {
    use maki_nbdkit::daemon::{attach_from_config, build_provider};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("uncreated");
    let raw = sample_with_root(&root.to_string_lossy().replace('\\', "/"))
        .replace("local-aead-or-remote-contract", "local-aead");
    let config = maki_format::config::parse_config(&raw).unwrap();
    let creation =
        create_volume_from_config_str(&raw).expect_err("create must refuse the remote provider");
    assert!(
        creation.to_string().contains("crypto.provider_policy"),
        "{creation}"
    );
    assert!(!root.exists());

    // These public entry points also accept programmatically supplied configs.
    let attach = attach_from_config(&config)
        .await
        .expect_err("attach must refuse before recovery");
    assert!(
        attach.to_string().contains("crypto.provider_policy"),
        "{attach}"
    );
    let keys = MapKeySource::new();
    let http = HttpCryptoProvider::from_config(&config, "https://crypto.internal", &keys)
        .expect_err("HTTP construction must refuse before looking up credentials");
    assert!(
        http.to_string().contains("crypto.provider_policy"),
        "{http}"
    );
    let provider = build_provider(&config)
        .await
        .map(|_| ())
        .expect_err("provider construction must apply the policy");
    assert!(
        provider.to_string().contains("crypto.provider_policy"),
        "{provider}"
    );
}
