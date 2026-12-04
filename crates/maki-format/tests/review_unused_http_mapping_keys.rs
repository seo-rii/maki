//! HTTP mapping keys that the selected `type` or layout never reads load
//! with a warning that names the section and the keys. A raw body sends the
//! payload alone, a raw response is the payload itself (no unit echo is
//! checked), and a per-item request's response is never searched for an
//! `items_path`. These configurations validated before and still do
//! (BUG-093's `a_raw_body_with_items_path_counts_as_one_item_per_batch`,
//! `review_raw_response_budget_ignores_json_mappings`); an operator who
//! switched a response to raw and kept its `item_index_path` now learns
//! that the echo is no longer verified.

use maki_format::config::{parse_config, VolumeConfig};

fn config(encrypt: &str, decrypt: &str) -> VolumeConfig {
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
[crypto.http.encrypt]
path = "/encrypt"
{encrypt}
[crypto.http.decrypt]
path = "/decrypt"
{decrypt}
[backing]
root = "/x"
"#
    );
    let config = parse_config(&raw).unwrap_or_else(|e| panic!("{e}\n{raw}"));
    config
        .validate()
        .unwrap_or_else(|e| panic!("still valid: {e}\n{raw}"));
    config
}

fn mapping_warnings(config: &VolumeConfig) -> Vec<String> {
    config
        .warnings()
        .into_iter()
        .filter(|warning| {
            warning.starts_with("[crypto.http.") && !warning.starts_with("[crypto.http] ")
        })
        .collect()
}

const JSON_SINGLE: &str = r#"
[crypto.http.encrypt.body.fields]
"/data" = { source = "payload" }
"/unit" = { source = "unit_index" }
[crypto.http.encrypt.response]
data_path = "/ct"
item_index_path = "/unit"
"#;

#[test]
fn mappings_that_use_every_key_draw_no_warning() {
    let raw_response = "[crypto.http.decrypt.body]\ntype = \"raw\"\n\
                        [crypto.http.decrypt.response]\ntype = \"raw\"\n";
    assert_eq!(
        mapping_warnings(&config(JSON_SINGLE, raw_response)),
        Vec::<String>::new()
    );
    assert_eq!(mapping_warnings(&config("", "")), Vec::<String>::new());
}

#[test]
fn a_raw_body_names_the_json_keys_it_does_not_send() {
    let body = "[crypto.http.decrypt.body]\ntype = \"raw\"\nitems_path = \"/items\"\n\
                [crypto.http.decrypt.body.fields]\n\"/volume\" = { source = \"volume_id\" }\n\
                [crypto.http.decrypt.body.item_fields]\n\"/data\" = { source = \"payload\" }\n";
    let warnings = mapping_warnings(&config(JSON_SINGLE, body));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let warning = &warnings[0];
    assert!(
        warning.starts_with("[crypto.http.decrypt.body]"),
        "{warning}"
    );
    for key in ["fields", "items_path", "item_fields", "raw"] {
        assert!(warning.contains(key), "{key}: {warning}");
    }
    assert!(
        !warning.contains("/volume") && !warning.contains("/items"),
        "{warning}"
    );

    let only_fields = "[crypto.http.decrypt.body]\ntype = \"raw\"\n\
                       [crypto.http.decrypt.body.fields]\n\"/volume\" = { source = \"volume_id\" }\n";
    let warnings = mapping_warnings(&config(JSON_SINGLE, only_fields));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].contains("fields") && !warnings[0].contains("items_path"),
        "{warnings:?}"
    );
}

#[test]
fn a_raw_response_names_the_json_keys_it_ignores_and_the_echo_it_does_not_check() {
    let response = "[crypto.http.encrypt.response]\ntype = \"raw\"\ndata_path = \"/ct\"\n\
                    encoding = \"base32\"\nitems_path = \"/items\"\nitem_index_path = \"/unit\"\n";
    let warnings = mapping_warnings(&config(response, ""));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let warning = &warnings[0];
    assert!(
        warning.starts_with("[crypto.http.encrypt.response]"),
        "{warning}"
    );
    for key in [
        "data_path",
        "encoding",
        "items_path",
        "item_index_path",
        "raw",
        "echo",
    ] {
        assert!(warning.contains(key), "{key}: {warning}");
    }
    assert!(
        !warning.contains("base32") && !warning.contains("/unit"),
        "{warning}"
    );

    // Without an item_index_path, nothing claims an echo.
    let response = "[crypto.http.encrypt.response]\ntype = \"raw\"\ndata_path = \"/ct\"\n";
    let warnings = mapping_warnings(&config(response, ""));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].contains("data_path") && !warnings[0].contains("echo"),
        "{warnings:?}"
    );
}

#[test]
fn a_per_item_response_names_its_unused_items_path() {
    let response = JSON_SINGLE.replace(
        "data_path = \"/ct\"\n",
        "data_path = \"/ct\"\nitems_path = \"/items\"\n",
    );
    let warnings = mapping_warnings(&config(&response, ""));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let warning = &warnings[0];
    assert!(
        warning.starts_with("[crypto.http.encrypt.response]"),
        "{warning}"
    );
    assert!(warning.contains("items_path"), "{warning}");
    assert!(!warning.contains("/items"), "{warning}");

    // A batch reads it.
    let batch = r#"
[crypto.http.encrypt.body]
items_path = "/items"
[crypto.http.encrypt.body.item_fields]
"/data" = { source = "payload" }
"/unit" = { source = "unit_index" }
[crypto.http.encrypt.response]
items_path = "/items"
data_path = "/ct"
item_index_path = "/unit"
"#;
    assert_eq!(mapping_warnings(&config(batch, "")), Vec::<String>::new());
}
