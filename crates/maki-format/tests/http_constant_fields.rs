//! `source = "constant"`: a JSON request field whose value the
//! configuration holds, for what an endpoint wants in every request and
//! Maki knows nothing about (`key_id`, `algorithm`).
//!
//! The value stands in plain text in the configuration, so SPEC §9's rule
//! for header literals applies: a field named like a credential takes no
//! constant. Unlike a header, a field cannot fall back on a credential
//! reference, so names that only describe or identify a key are let through.

use maki_format::config::parse_config;

/// `body` is the body of both operations, its keys and tables.
fn check_with(capabilities: &str, body: &str, response: &str) -> Result<(), String> {
    let ops: String = ["encrypt", "decrypt"]
        .iter()
        .map(|op| {
            format!(
                "[crypto.http.{op}]\npath = \"/{op}\"\n\
                 [crypto.http.{op}.body]\n{}\n\
                 [crypto.http.{op}.response]\n{response}\n",
                body.replace("{op}", op)
            )
        })
        .collect();
    let config = parse_config(&format!(
        r#"
config_schema_version = 1
[volume]
name = "constant"
max_virtual_size = "1GiB"
[crypto]
provider = "remote-http"
crypto_compatibility_id = "v1"
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4385
{capabilities}
[[crypto.http.endpoint]]
name = "a"
url = "https://crypto.internal"
{ops}
[backing]
root = "/x"
"#
    ))
    .map_err(|e| e.to_string())?;
    config.validate().map_err(|e| e.to_string())
}

/// A single-item body that sends the payload and the field `pointer`.
fn check(pointer: &str, mapping: &str) -> Result<(), String> {
    check_with(
        "",
        &format!("fields = {{ \"/data\" = {{ source = \"payload\" }}, {pointer:?} = {mapping} }}"),
        "data_path = \"/data\"",
    )
}

fn constant(value: &str) -> String {
    format!("{{ source = \"constant\", value = {value} }}")
}

fn refused(result: Result<(), String>, words: &[&str]) -> String {
    let error = result.expect_err("accepted");
    for word in words {
        assert!(error.contains(word), "{word:?} missing in {error:?}");
    }
    error
}

#[test]
fn a_constant_is_a_string_an_integer_or_a_boolean() {
    for value in [
        "\"AES-256-GCM\"",
        "\"\"",
        "\"quote \\\" and \\u0007\"",
        "0",
        "-7",
        "9223372036854775807",
        "true",
        "false",
    ] {
        check("/options/mode", &constant(value)).unwrap_or_else(|e| panic!("{value}: {e}"));
    }
    // Neither has one JSON spelling every endpoint reads alike.
    for value in ["1.5", "2026-12-23", "[1]", "{ a = 1 }"] {
        refused(check("/options/mode", &constant(value)), &["line"]);
    }
}

#[test]
fn value_belongs_to_a_constant_and_a_constant_needs_one() {
    refused(
        check("/mode", "{ source = \"constant\" }"),
        &["/mode", "value"],
    );
    refused(
        check(
            "/mode",
            "{ source = \"constant\", value = \"gcm\", encoding = \"base64\" }",
        ),
        &["/mode", "encoding"],
    );
    for source in [
        "payload",
        "unit_index",
        "volume_id",
        "compatibility_id",
        "format_version",
        "batch_index",
    ] {
        let error = refused(
            check(
                "/mode",
                &format!("{{ source = \"{source}\", value = \"canary-value\" }}"),
            ),
            &["/mode", source, "constant"],
        );
        assert!(!error.contains("canary-value"), "{error}");
    }
    // The list of sources in the error names the new one.
    refused(check("/mode", "{ source = \"literal\" }"), &["constant"]);
}

/// A constant belongs to no item, so a batch may send it once beside the
/// array as well as in every element.
#[test]
fn a_batch_takes_constants_beside_and_inside_its_array() {
    let batch = |top: &str, item: &str| {
        check_with(
            "",
            &format!(
                "fields = {{ {top} }}\nitems_path = \"/items\"\n\
                 item_fields = {{ \"/unit\" = {{ source = \"unit_index\" }}, \
                 \"/data\" = {{ source = \"payload\" }}{item} }}"
            ),
            "items_path = \"/items\"\nitem_index_path = \"/unit\"\ndata_path = \"/data\"",
        )
    };
    let field = format!("\"/mode\" = {}", constant("\"gcm\""));
    batch(&field, &format!(", {field}")).unwrap();
    // As for every other field, a pointer at the array never reaches the wire.
    refused(
        batch(&format!("\"/items\" = {}", constant("1")), ""),
        &["overlaps items_path"],
    );
}

#[test]
fn a_constant_replaces_no_required_field() {
    refused(
        check_with(
            "",
            &format!("fields = {{ \"/data\" = {} }}", constant("\"YWJj\"")),
            "data_path = \"/data\"",
        ),
        &["payload"],
    );
    // Its text is not a context the provider could bind to.
    refused(
        check_with(
            "context_binding = \"contractual\"\nintegrity = \"contractual\"",
            &format!(
                "fields = {{ \"/data\" = {{ source = \"payload\" }}, \
                 \"/unit\" = {{ source = \"unit_index\" }}, \
                 \"/volume\" = {{ source = \"volume_id\" }}, \
                 \"/format\" = {{ source = \"format_version\" }}, \
                 \"/profile\" = {} }}",
                constant("\"v1\"")
            ),
            "data_path = \"/data\"",
        ),
        &["compatibility_id"],
    );
}

#[test]
fn a_constant_in_a_field_named_like_a_credential_is_refused() {
    for pointer in [
        "/key",
        "/apiKey",
        "/api_key",
        "/API-KEY",
        "/access_token",
        "/client_secret",
        "/password",
        "/otp",
        "/Authorization",
        // The name of an enclosing object counts too.
        "/auth/value",
        "/credentials/user",
        "/key/material",
        // JSON names: a word is told by its case as well.
        "/key_material",
        "/keyMaterial",
        "/keyBytes",
        "/privateKeyPem",
        "/dataKeyPlaintext",
        "/wrappingKEYValue",
        "/api_key_string",
        "/key1",
        "/keys/0",
        "/userOtp",
        "/passphrase",
        "/keystorePassphrase",
        "/pwd",
        "/dbPass",
        "/hsm/pin",
        "/creds",
        // An identifier of something other than a key may be the secret.
        "/secret_id",
        "/session_id",
        "/token/id",
        "/secret_key_id",
        // RFC 6901 escapes do not hide a name.
        "/x~1api_key",
    ] {
        for value in ["\"canary-value\"", "424242"] {
            let error = refused(check(pointer, &constant(value)), &["§9", "credential"]);
            assert!(
                !error.contains("canary-value") && !error.contains("424242"),
                "{pointer}: {error}"
            );
        }
        // A flag holds no secret.
        check(pointer, &constant("true")).unwrap_or_else(|e| panic!("{pointer}: {e}"));
    }
}

#[test]
fn a_constant_that_identifies_or_describes_a_key_is_accepted() {
    for pointer in [
        "/key_id",
        "/keyId",
        "/kms_key_id",
        "/api-key-id",
        "/key/id",
        "/key_name",
        "/encryption_key_version",
        "/key/alias",
        "/key_algorithm",
        "/data_key_spec",
        "/auth_tag_length",
        "/authTagLength",
        "/auth/type",
        "/signature_alg",
        "/token_format",
        "/auth/method",
        "/KMSKeyID",
        "/keyRing",
        "/key_label",
        "/keyArn",
        "/key_uri",
        "/key_slot",
        "/key_version_2",
        "/keyspace",
        "/compass",
        "/pinned",
        "/tenant",
        "/footprint",
    ] {
        check(pointer, &constant("\"abc-1\"")).unwrap_or_else(|e| panic!("{pointer}: {e}"));
    }
}

/// As for a header: `Bearer …` is a credential whatever carries it.
#[test]
fn a_constant_that_starts_with_an_authorization_scheme_is_refused() {
    for value in [
        "Bearer canary-value",
        "basic canary-value",
        " Token canary-value",
    ] {
        let error = refused(check("/caller", &constant(&format!("{value:?}"))), &["§9"]);
        assert!(!error.contains("canary-value"), "{error}");
    }
    check("/caller", &constant("\"bearer\"")).unwrap();
}

/// A raw body sends no field, and its fields are ignored with a warning. A
/// secret among them stands in the configuration all the same.
#[test]
fn a_raw_body_keeps_no_secret_in_the_fields_it_ignores() {
    for table in ["fields", "item_fields"] {
        let body = |pointer: &str, value: &str| {
            check_with(
                "",
                &format!(
                    "type = \"raw\"\n{table} = {{ {pointer:?} = {} }}",
                    constant(value)
                ),
                "type = \"raw\"",
            )
        };
        for (pointer, value) in [
            ("/api_key", "\"canary-value\""),
            ("api_key", "\"canary-value\""),
            ("/caller", "\"Bearer canary-value\""),
        ] {
            let error = refused(body(pointer, value), &["§9", table]);
            assert!(!error.contains("canary-value"), "{error}");
        }
        body("/algorithm", "\"gcm\"").unwrap();
    }
}
