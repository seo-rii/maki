//! `type = "text"` HTTP bodies and responses, whose whole content is one
//! unit's payload in its `encoding`, and the two payload encodings that
//! differ from `base64` and `base64url` in their padding alone.
//!
//! A text body has no field, so nothing but the payload reaches the
//! provider: keys that would claim otherwise are refused rather than
//! ignored, a declared context binding is refused as for a raw body, and a
//! batch cannot be answered with text.

use maki_format::config::{parse_config, HttpPayloadEncoding, VolumeConfig};

const ENCODINGS: [&str; 7] = [
    "base64",
    "base64-unpadded",
    "base64url",
    "base64url-padded",
    "hex",
    "hex-lower",
    "hex-upper",
];

const TEXT: &str = "[crypto.http.{op}.body]\ntype = \"text\"\n\
                    [crypto.http.{op}.response]\ntype = \"text\"\n";

/// `mapping` is used for both operations, with `{op}` replaced.
fn parse(capabilities: &str, http: &str, mapping: &str) -> Result<VolumeConfig, String> {
    let ops: String = ["encrypt", "decrypt"]
        .iter()
        .map(|op| {
            format!(
                "[crypto.http.{op}]\npath = \"/{op}\"\n{}\n",
                mapping.replace("{op}", op)
            )
        })
        .collect();
    parse_config(&format!(
        r#"
config_schema_version = 1
[volume]
name = "text"
max_virtual_size = "1GiB"
[crypto]
provider = "remote-http"
crypto_compatibility_id = "v1"
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4385
{capabilities}
[crypto.http]
{http}
[[crypto.http.endpoint]]
name = "a"
url = "https://crypto.internal"
{ops}
[backing]
root = "/x"
"#
    ))
    .map_err(|e| e.to_string())
}

fn check(capabilities: &str, http: &str, mapping: &str) -> Result<VolumeConfig, String> {
    let config = parse(capabilities, http, mapping)?;
    config.validate().map_err(|e| e.to_string())?;
    Ok(config)
}

fn refused(mapping: &str, words: &[&str]) {
    let error = check("", "", mapping).expect_err(mapping);
    for word in words {
        assert!(error.contains(word), "{word:?} missing in {error:?}");
    }
}

#[test]
fn text_bodies_and_responses_validate_in_every_encoding() {
    // Base64 by default, as for a JSON payload.
    let config = check("", "", TEXT).unwrap();
    let mapping_warnings: Vec<_> = config
        .warnings()
        .into_iter()
        .filter(|warning| warning.contains("[crypto.http.encrypt"))
        .collect();
    assert_eq!(mapping_warnings, Vec::<String>::new());
    for encoding in ENCODINGS {
        let mapping = TEXT.replace(
            "type = \"text\"\n",
            &format!("type = \"text\"\nencoding = \"{encoding}\"\n"),
        );
        check("", "", &mapping).unwrap_or_else(|e| panic!("{encoding}: {e}"));
    }
}

/// The request and the response are described apart: each side may be text
/// while the other is raw or JSON.
#[test]
fn a_text_side_combines_with_a_raw_or_json_one() {
    for (body, response) in [
        ("type = \"text\"", "type = \"raw\""),
        ("type = \"raw\"", "type = \"text\""),
        (
            "type = \"text\"",
            "type = \"json\"\ndata_path = \"/data\"\nencoding = \"hex\"",
        ),
        (
            "fields = { \"/data\" = { source = \"payload\" } }",
            "type = \"text\"",
        ),
    ] {
        check(
            "",
            "",
            &format!(
                "[crypto.http.{{op}}.body]\n{body}\n[crypto.http.{{op}}.response]\n{response}\n"
            ),
        )
        .unwrap_or_else(|e| panic!("{body} / {response}: {e}"));
    }
}

/// The encodings are accepted wherever a payload takes one.
#[test]
fn the_padding_variants_validate_in_a_json_mapping() {
    for encoding in ["base64-unpadded", "base64url-padded"] {
        check(
            "",
            "",
            &format!(
                "[crypto.http.{{op}}.body]\nfields = {{ \"/data\" = {{ source = \"payload\", \
                 encoding = \"{encoding}\" }} }}\n[crypto.http.{{op}}.response]\n\
                 data_path = \"/data\"\nencoding = \"{encoding}\"\n"
            ),
        )
        .unwrap_or_else(|e| panic!("{encoding}: {e}"));
    }
    for name in [
        "base64url-unpadded",
        "base64-padded",
        "base64_unpadded",
        "Base64-Unpadded",
    ] {
        assert_eq!(HttpPayloadEncoding::parse(name), None, "{name}");
    }
}

#[test]
fn an_unknown_text_encoding_is_refused_on_either_side() {
    for side in ["body", "response"] {
        refused(
            &format!("[crypto.http.{{op}}.{side}]\ntype = \"text\"\nencoding = \"base32\"\n"),
            &[&format!("[crypto.http.encrypt.{side}]"), "encoding"],
        );
    }
}

/// `text` is a new type: unlike the keys a raw mapping ignores with a
/// warning, because they always did, these never validated.
#[test]
fn text_refuses_the_json_keys_it_would_ignore() {
    for (key, value) in [
        ("fields", "{ \"/volume\" = { source = \"volume_id\" } }"),
        ("items_path", "\"/items\""),
        ("item_fields", "{ \"/data\" = { source = \"payload\" } }"),
    ] {
        refused(
            &format!("[crypto.http.{{op}}.body]\ntype = \"text\"\n{key} = {value}\n"),
            &["[crypto.http.encrypt.body]", "text", key],
        );
    }
    for key in ["data_path", "items_path", "item_index_path"] {
        refused(
            &format!("[crypto.http.{{op}}.response]\ntype = \"text\"\n{key} = \"/x\"\n"),
            &["[crypto.http.encrypt.response]", "text", key],
        );
    }
}

/// `encoding` of a body names the encoding of a text body alone. A JSON
/// body's payload field carries its own, and a raw body has none.
#[test]
fn a_body_encoding_is_refused_outside_a_text_body() {
    refused(
        "[crypto.http.{op}.body]\ntype = \"raw\"\nencoding = \"base64\"\n",
        &["[crypto.http.encrypt.body]", "encoding", "text"],
    );
    refused(
        "[crypto.http.{op}.body]\nencoding = \"base64\"\n\
         fields = { \"/data\" = { source = \"payload\" } }\n\
         [crypto.http.{op}.response]\ndata_path = \"/data\"\n",
        &["[crypto.http.encrypt.body]", "encoding", "fields"],
    );
}

#[test]
fn a_batch_is_never_answered_with_text() {
    refused(
        "[crypto.http.{op}.body]\nitems_path = \"/items\"\n\
         item_fields = { \"/data\" = { source = \"payload\" }, \"/unit\" = { source = \"unit_index\" } }\n\
         [crypto.http.{op}.response]\ntype = \"text\"\n",
        &["[crypto.http.encrypt.response]", "batch"],
    );
}

#[test]
fn an_unknown_type_names_all_three() {
    for side in ["body", "response"] {
        refused(
            &format!("[crypto.http.{{op}}.{side}]\ntype = \"xml\"\n"),
            &["\"xml\"", "json", "raw", "text"],
        );
    }
}

/// Nothing but the payload is sent, so no context can be bound.
#[test]
fn context_binding_is_refused_with_a_text_body() {
    let error = check("context_binding = \"contractual\"", "", TEXT).unwrap_err();
    assert!(
        error.contains("[crypto.http.encrypt.body]") && error.contains("volume_id"),
        "{error}"
    );
    check("integrity = \"contractual\"", "", TEXT).unwrap();
}

/// `max_response_bytes` must hold the encoded payload, to the byte. The
/// ciphertext size (4385) leaves two bytes in its last base64 group, so
/// the padded and unpadded lengths differ.
#[test]
fn the_response_limit_counts_the_encoded_text() {
    for (encoding, ciphertext) in [
        ("base64", 5848),
        ("base64-unpadded", 5847),
        ("base64url", 5847),
        ("base64url-padded", 5848),
        ("hex-lower", 8770),
        ("hex-upper", 8770),
    ] {
        let text =
            format!("[crypto.http.{{op}}.response]\ntype = \"text\"\nencoding = \"{encoding}\"\n");
        let json = format!(
            "[crypto.http.{{op}}.body]\nfields = {{ \"/d\" = {{ source = \"payload\" }} }}\n\
             [crypto.http.{{op}}.response]\ndata_path = \"/d\"\nencoding = \"{encoding}\"\n"
        );
        // {"d":"..."}
        for (mapping, bound) in [(&text, ciphertext), (&json, ciphertext + 8)] {
            let limit = |bytes: u64| format!("max_response_bytes = \"{bytes}B\"");
            check("", &limit(bound), mapping).unwrap_or_else(|e| panic!("{encoding}: {e}"));
            let error = check("", &limit(bound - 1), mapping).expect_err(encoding);
            assert!(error.contains("max_response_bytes"), "{encoding}: {error}");
        }
    }
}
