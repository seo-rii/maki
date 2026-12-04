//! A semantic validation error names the section, operation or credential
//! reference it is about, so an operator with two HTTP operations, several
//! header credentials and a TLS key does not have to bisect the file. The
//! location is schema text: header names, header values, credential names
//! and templates stay out of the message.

use maki_format::config::parse_config;

/// A valid batched remote-http configuration with a credential header in
/// each operation; tests replace parts of it.
fn http() -> String {
    let mut operations = String::new();
    for op in ["encrypt", "decrypt"] {
        operations += &format!(
            r#"
[crypto.http.{op}]
path = "/{op}"
[crypto.http.{op}.headers]
X-Trace = "trace-{op}"
Authorization = {{ source = "credential", name = "token-{op}", format = "Bearer {{}}" }}
[crypto.http.{op}.body]
items_path = "/items"
[crypto.http.{op}.body.item_fields]
"/data" = {{ source = "payload" }}
"/unit" = {{ source = "unit_index" }}
[crypto.http.{op}.response]
items_path = "/items"
data_path = "/data"
item_index_path = "/unit"
"#
        );
    }
    format!(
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
[backing]
root = "/x"
"#
    )
}

fn grpc(metadata: &str) -> String {
    format!(
        r#"
config_schema_version = 1
[volume]
name = "t"
max_virtual_size = "1GiB"
[crypto]
provider = "remote-grpc"
crypto_compatibility_id = "v1"
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
[[crypto.grpc.endpoint]]
name = "a"
url = "https://crypto.internal"
[crypto.grpc.metadata]
{metadata}
[backing]
root = "/x"
"#
    )
}

fn local(key: &str) -> String {
    format!(
        r#"
config_schema_version = 1
[volume]
name = "t"
max_virtual_size = "1GiB"
[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "v1"
key = {key}
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
[backing]
root = "/x"
"#
    )
}

fn error(raw: &str) -> String {
    parse_config(raw)
        .unwrap_or_else(|e| panic!("parse: {e}\n{raw}"))
        .validate()
        .expect_err(raw)
        .to_string()
}

/// `raw` with `from` replaced by `to` exactly once.
fn edit(raw: &str, from: &str, to: &str) -> String {
    assert_eq!(raw.matches(from).count(), 1, "{from:?} in\n{raw}");
    raw.replacen(from, to, 1)
}

#[test]
fn the_fixtures_validate() {
    for raw in [
        http(),
        grpc("x-tenant = \"demo\""),
        local("{ source = \"credential\", name = \"volume-key\" }"),
    ] {
        parse_config(&raw).unwrap().validate().unwrap();
    }
}

#[test]
fn a_credential_error_names_the_reference_it_is_about() {
    let message = error(&local("{ source = \"vault\", name = \"volume-key\" }"));
    assert!(message.contains("crypto.key"), "{message}");

    for op in ["encrypt", "decrypt"] {
        let other = if op == "encrypt" {
            "decrypt"
        } else {
            "encrypt"
        };
        for (from, to) in [
            (
                format!("source = \"credential\", name = \"token-{op}\""),
                format!("source = \"vault\", name = \"token-{op}\""),
            ),
            (
                format!("name = \"token-{op}\", format = \"Bearer {{}}\""),
                format!("name = \"token-{op}\", format = \"Bearer {{token}}\""),
            ),
            (
                format!("source = \"credential\", name = \"token-{op}\""),
                "source = \"credential\", name = \"\"".to_string(),
            ),
        ] {
            let message = error(&edit(&http(), &from, &to));
            assert!(
                message.contains(&format!("[crypto.http.{op}.headers]")),
                "{message}"
            );
            assert!(!message.contains(other), "{message}");
            assert!(
                !message.contains("token-") && !message.contains("Authorization"),
                "the reference's name and header stay out: {message}"
            );
        }
    }

    let message = error(&grpc(
        "authorization = { source = \"file\", name = \"relative/token\" }",
    ));
    assert!(message.contains("[crypto.grpc.metadata]"), "{message}");
    assert!(!message.contains("relative"), "{message}");

    // A TLS client key is checked before its files are looked at.
    let tls = edit(
        &http(),
        "[backing]",
        "[crypto.http.tls]\nclient_cert_file = \"/nonexistent/cert.pem\"\n\
         client_key = { source = \"credential\", name = \".hidden\" }\n[backing]",
    );
    let message = error(&tls);
    assert!(
        message.contains("[crypto.http.tls] client_key"),
        "{message}"
    );
    assert!(!message.contains(".hidden"), "{message}");
}

#[test]
fn a_header_error_names_the_operation_but_not_the_header() {
    for op in ["encrypt", "decrypt"] {
        let other = if op == "encrypt" {
            "decrypt"
        } else {
            "encrypt"
        };
        let cases = [
            // A literal value with a control character.
            edit(
                &http(),
                &format!("X-Trace = \"trace-{op}\""),
                &format!("X-Trace = \"trace-{op}\\u0001\""),
            ),
            // A name that is no HTTP field name.
            edit(
                &http(),
                &format!("X-Trace = \"trace-{op}\""),
                &format!("\"X Trace\" = \"trace-{op}\""),
            ),
            // The same name twice after case normalization.
            edit(
                &http(),
                &format!("X-Trace = \"trace-{op}\""),
                &format!("X-Trace = \"trace-{op}\"\nx-trace = \"again\""),
            ),
        ];
        for raw in cases {
            let message = error(&raw);
            assert!(
                message.contains(&format!("[crypto.http.{op}.headers]")),
                "{message}"
            );
            assert!(!message.contains(other), "{message}");
            assert!(
                !message.contains("trace-") && !message.contains("Trace"),
                "{message}"
            );
        }
    }
    let message = error(&grpc("x-tenant-bin = \"demo\""));
    assert!(message.contains("[crypto.grpc.metadata]"), "{message}");
    let message = error(&grpc("x-tenant = \"demo\\u0001\""));
    assert!(message.contains("[crypto.grpc.metadata]"), "{message}");
}

#[test]
fn a_response_mapping_error_names_its_operation() {
    for op in ["encrypt", "decrypt"] {
        let other = if op == "encrypt" {
            "decrypt"
        } else {
            "encrypt"
        };
        let response = format!(
            "[crypto.http.{op}.response]\nitems_path = \"/items\"\ndata_path = \"/data\"\n"
        );
        for (to, expected) in [
            (
                format!("{response}encoding = \"base32\"\n"),
                "unsupported HTTP response payload encoding",
            ),
            (
                format!(
                    "[crypto.http.{op}.response]\nitems_path = \"/items~2\"\ndata_path = \"/data\"\n"
                ),
                "pointer escape",
            ),
            (
                format!(
                    "[crypto.http.{op}.response]\nitems_path = \"items\"\ndata_path = \"/data\"\n"
                ),
                "begin with '/'",
            ),
        ] {
            let message = error(&edit(&http(), &response, &to));
            assert!(
                message.contains(&format!("[crypto.http.{op}.response]")),
                "{message}"
            );
            assert!(message.contains(expected), "{message}");
            assert!(!message.contains(other), "{message}");
        }
    }
}

#[test]
fn a_batch_echo_without_data_path_says_what_is_missing() {
    let message = error(&edit(
        &http(),
        "[crypto.http.decrypt.response]\nitems_path = \"/items\"\ndata_path = \"/data\"\n",
        "[crypto.http.decrypt.response]\nitems_path = \"/items\"\n",
    ));
    assert!(
        message.contains("[crypto.http.decrypt.response]"),
        "{message}"
    );
    assert!(message.contains("requires data_path"), "{message}");
    assert!(!message.contains("separate fields"), "{message}");
}
