//! `source = "constant"` on the wire: the configured value stands in every
//! request, as the JSON type it has in the configuration.
mod common;

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use common::{RecordedRequest, ResponseSpec, TestServer};
use maki_crypto::selftest::provider_self_test;
use maki_crypto::{CryptoContext, CryptoProvider, PlaintextUnit, SecretBuffer};
use maki_crypto_http::HttpCryptoProvider;
use maki_crypto_local::keysource::MapKeySource;
use maki_format::config::parse_config;
use serde_json::{json, Value};

const UNIT: usize = 512;
const CIPHER: usize = UNIT + 28;

/// `mapping` is used for both operations, with `{op}` replaced.
fn provider(url: &str, mapping: &str) -> HttpCryptoProvider {
    let ops: String = ["encrypt", "decrypt"]
        .iter()
        .map(|op| {
            format!(
                "[crypto.http.{op}]\npath = \"/{op}\"\n{}\n",
                mapping.replace("{op}", op)
            )
        })
        .collect();
    let config = parse_config(&format!(
        r#"
config_schema_version = 1
[volume]
name = "constant"
max_virtual_size = "1MiB"
device_block_size = 512
crypto_unit_size = 512
shard_logical_size = "64KiB"
[crypto]
provider = "remote-http"
crypto_compatibility_id = "constant-v1"
[crypto.capabilities]
supported_plaintext_sizes = [{UNIT}]
max_ciphertext_size = {CIPHER}
retry_safe = true
[[crypto.http.endpoint]]
name = "a"
url = "{url}"
{ops}
[backing]
root = "/unused"
"#
    ))
    .unwrap();
    config.validate().unwrap();
    HttpCryptoProvider::from_config(&config, url, &MapKeySource::new()).unwrap()
}

fn context() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0xAB),
        format_version: 1,
        crypto_compatibility_id: "constant-v1".into(),
    }
}

fn crypt(path: &str, data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = data.iter().map(|byte| byte ^ 0x5a).collect();
    out.resize(if path == "/encrypt" { CIPHER } else { UNIT }, 0x33);
    out
}

fn body(request: &RecordedRequest) -> Value {
    serde_json::from_slice(&request.body).unwrap()
}

#[tokio::test]
async fn every_single_item_request_carries_the_constants_as_configured() {
    let server = TestServer::start(Arc::new(|request: &RecordedRequest| {
        let sent = body(request);
        let mut rest = sent.clone();
        let data = rest["input"].as_object_mut().unwrap().remove("blob");
        // Types and values, and nothing beside them. An endpoint that
        // compares strictly answers no other request.
        if rest
            != json!({
                "input": { "encoding": "b64 \"std\"\n" },
                "key_id": "projects/x/keys/7",
                "options": { "auth_tag_length": 128, "offset": -1, "wrap": false },
            })
        {
            return ResponseSpec::status(400);
        }
        let data = STANDARD.decode(data.unwrap().as_str().unwrap()).unwrap();
        ResponseSpec::json(&json!({ "out": STANDARD.encode(crypt(&request.path, &data)) }))
    }))
    .await;
    let provider = provider(
        &server.url(),
        r#"[crypto.http.{op}.body.fields]
"/input/blob" = { source = "payload" }
"/input/encoding" = { source = "constant", value = "b64 \"std\"\n" }
"/key_id" = { source = "constant", value = "projects/x/keys/7" }
"/options/auth_tag_length" = { source = "constant", value = 128 }
"/options/offset" = { source = "constant", value = -1 }
"/options/wrap" = { source = "constant", value = false }
[crypto.http.{op}.response]
data_path = "/out"
"#,
    );
    provider_self_test(&provider, &context(), UNIT, "constant-v1")
        .await
        .unwrap();
}

#[tokio::test]
async fn a_batch_carries_constants_once_beside_and_once_in_each_element() {
    let server = TestServer::start(Arc::new(|request: &RecordedRequest| {
        let sent = body(request);
        let items: Vec<Value> = sent["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                let data = STANDARD.decode(item["data"].as_str().unwrap()).unwrap();
                json!({
                    "unit": item["unit"],
                    "data": STANDARD.encode(crypt(&request.path, &data)),
                })
            })
            .collect();
        ResponseSpec::json(&json!({ "items": items }))
    }))
    .await;
    let provider = provider(
        &server.url(),
        r#"[crypto.http.{op}.body]
fields = { "/algorithm" = { source = "constant", value = "gcm" } }
items_path = "/items"
[crypto.http.{op}.body.item_fields]
"/unit" = { source = "unit_index" }
"/data" = { source = "payload" }
"/version" = { source = "constant", value = 3 }
[crypto.http.{op}.response]
items_path = "/items"
item_index_path = "/unit"
data_path = "/data"
"#,
    );
    let units: Vec<PlaintextUnit> = (0..3u8)
        .map(|unit| PlaintextUnit {
            unit_index: u64::from(unit),
            data: SecretBuffer::from_slice(&[unit; UNIT]),
        })
        .collect();
    provider.encrypt_batch(&context(), &units).await.unwrap();
    let requests = server.requests.lock();
    assert_eq!(requests.len(), 1);
    let sent = body(&requests[0]);
    assert_eq!(sent["algorithm"], json!("gcm"));
    assert_eq!(sent.as_object().unwrap().len(), 2);
    let items = sent["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    for (index, item) in items.iter().enumerate() {
        assert_eq!(item["version"], json!(3));
        assert_eq!(item["unit"], json!(index));
        assert_eq!(item.as_object().unwrap().len(), 3);
    }
}
