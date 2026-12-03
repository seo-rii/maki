//! `config_schema_version` is read before the rest of the document. Every
//! section refuses unknown keys, so a configuration written for a newer
//! schema used to fail the typed parse at its first new key ("invalid TOML or
//! configuration schema at line N") and never reached the version check: the
//! field could not announce the change it exists for.

use maki_format::config::{parse_config, ConfigError};

/// A complete, valid version-1 configuration under `version`.
fn config(version: &str, extra: &str) -> String {
    format!(
        r#"config_schema_version = {version}
[volume]
name = "t"
max_virtual_size = "1GiB"
{extra}
[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "v1"
key = {{ source = "env", name = "k" }}
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
[backing]
root = "/x"
"#
    )
}

fn error(source: &str) -> String {
    match parse_config(source).and_then(|config| config.validate().map(|()| config)) {
        Ok(_) => panic!("accepted:\n{source}"),
        Err(error) => error.to_string(),
    }
}

#[test]
fn version_one_still_parses_and_validates() {
    parse_config(&config("1", ""))
        .unwrap()
        .validate()
        .expect("a version-1 configuration");
}

#[test]
fn another_version_on_a_version_one_body_is_refused_as_unsupported() {
    for version in ["0", "2", "-1", "4294967296"] {
        let message = error(&config(version, ""));
        assert_eq!(
            message,
            format!("config invalid: unsupported config_schema_version {version}"),
            "version {version}"
        );
    }
}

#[test]
fn a_newer_version_with_keys_this_release_does_not_know_names_the_version() {
    let source = config("2", "new_key = true\n[new_section]\nanything = 1");
    let error = parse_config(&source).unwrap_err();
    assert!(matches!(error, ConfigError::Invalid(_)), "{error:?}");
    assert_eq!(
        error.to_string(),
        "config invalid: unsupported config_schema_version 2"
    );
    // A version-1 document with the same unknown key is still a schema error.
    let error = parse_config(&config("1", "new_key = true")).unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("config parse error: invalid TOML or configuration schema at line"),
        "{error}"
    );
}

#[test]
fn a_version_that_is_not_an_integer_is_left_to_the_schema() {
    for version in ["\"2\"", "1.0", "true"] {
        let message = error(&config(version, ""));
        assert!(
            message.starts_with("config parse error: invalid TOML or configuration schema"),
            "version {version}: {message}"
        );
    }
}
