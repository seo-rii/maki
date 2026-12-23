//! `type = "text"`: a request body or a response that is one unit's payload
//! in its `encoding` and nothing else, as an endpoint that takes and
//! returns bare base64 or hex speaks; and the payload encodings
//! `base64-unpadded` and `base64url-padded`, on the wire. Expected bytes
//! come from the base64 crate's own engines and from literals, never from
//! the provider's encoder.
mod common;

use std::sync::Arc;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use common::{RecordedRequest, ResponseSpec, TestServer};
use maki_crypto::selftest::provider_self_test;
use maki_crypto::{
    CiphertextUnit, CryptoContext, CryptoError, CryptoProvider, PlaintextUnit, SecretBuffer,
};
use maki_crypto_http::HttpCryptoProvider;
use maki_crypto_local::keysource::MapKeySource;
use maki_format::config::parse_config;
use serde_json::{json, Value};

const UNIT: usize = 512;
/// Two bytes in the last base64 group, so padding makes a difference.
const CIPHER: usize = UNIT + 30;
const ENCODINGS: [&str; 6] = [
    "base64",
    "base64-unpadded",
    "base64url",
    "base64url-padded",
    "hex-lower",
    "hex-upper",
];

fn encode(encoding: &str, data: &[u8]) -> String {
    match encoding {
        "base64" => STANDARD.encode(data),
        "base64-unpadded" => STANDARD_NO_PAD.encode(data),
        "base64url" => URL_SAFE_NO_PAD.encode(data),
        "base64url-padded" => URL_SAFE.encode(data),
        "hex-lower" => data.iter().map(|b| format!("{b:02x}")).collect(),
        "hex-upper" => data.iter().map(|b| format!("{b:02X}")).collect(),
        other => panic!("{other}"),
    }
}

fn decode(encoding: &str, text: &str) -> Vec<u8> {
    match encoding {
        "base64" => STANDARD.decode(text).unwrap(),
        "base64-unpadded" => STANDARD_NO_PAD.decode(text).unwrap(),
        "base64url" => URL_SAFE_NO_PAD.decode(text).unwrap(),
        "base64url-padded" => URL_SAFE.decode(text).unwrap(),
        _ => (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect(),
    }
}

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
name = "text"
max_virtual_size = "1MiB"
device_block_size = 512
crypto_unit_size = 512
shard_logical_size = "64KiB"
[crypto]
provider = "remote-http"
crypto_compatibility_id = "text-v1"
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

fn text(encoding: &str) -> String {
    format!(
        "[crypto.http.{{op}}.body]\ntype = \"text\"\nencoding = \"{encoding}\"\n\
         [crypto.http.{{op}}.response]\ntype = \"text\"\nencoding = \"{encoding}\"\n"
    )
}

fn context() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0xAB),
        format_version: 1,
        crypto_compatibility_id: "text-v1".into(),
    }
}

/// Every byte value, so both base64 alphabets differ in it.
fn plaintext() -> Vec<u8> {
    (0..UNIT).map(|i| i as u8).collect()
}

fn crypt(path: &str, data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = data.iter().map(|byte| byte ^ 0x5a).collect();
    out.resize(if path == "/encrypt" { CIPHER } else { UNIT }, 0x33);
    out
}

async fn encrypt(
    provider: &HttpCryptoProvider,
    data: &[u8],
) -> Result<Vec<CiphertextUnit>, CryptoError> {
    let units = [PlaintextUnit {
        unit_index: 7,
        data: SecretBuffer::from_slice(data),
    }];
    provider.encrypt_batch(&context(), &units).await
}

#[tokio::test]
async fn a_text_body_is_the_encoded_payload_and_nothing_else() {
    for encoding in ENCODINGS {
        let server = TestServer::start(Arc::new(move |request: &RecordedRequest| {
            let data = decode(encoding, std::str::from_utf8(&request.body).unwrap());
            let mut response =
                ResponseSpec::raw(encode(encoding, &crypt(&request.path, &data)).into_bytes());
            response.content_type = "text/plain; charset=utf-8".into();
            response
        }))
        .await;
        let provider = provider(&server.url(), &text(encoding));
        let encrypted = encrypt(&provider, &plaintext()).await.unwrap();
        assert_eq!(encrypted[0].unit_index, 7);
        assert_eq!(encrypted[0].data, crypt("/encrypt", &plaintext()));
        let decrypted = provider
            .decrypt_batch(&context(), &encrypted)
            .await
            .unwrap();
        assert_eq!(decrypted[0].data.expose(), plaintext(), "{encoding}");

        let requests = server.requests.lock();
        assert_eq!(requests.len(), 2, "{encoding}");
        for (request, sent) in requests
            .iter()
            .zip([plaintext(), crypt("/encrypt", &plaintext())])
        {
            assert_eq!(
                std::str::from_utf8(&request.body).unwrap(),
                encode(encoding, &sent),
                "{encoding}"
            );
            assert_eq!(
                request.headers.get("content-type").map(String::as_str),
                Some("text/plain"),
                "{encoding}"
            );
        }
    }
}

/// Literal vectors, so that this suite does not rest on one library: the
/// bytes 0xfb 0xff 0xfe 0x3e use both characters in which the alphabets
/// differ and leave a partial group.
#[tokio::test]
async fn the_padding_variants_are_strict_about_their_alphabet_and_padding() {
    const BYTES: [u8; 4] = [0xfb, 0xff, 0xfe, 0x3e];
    let spellings = [
        ("base64", "+//+Pg=="),
        ("base64-unpadded", "+//+Pg"),
        ("base64url", "-__-Pg"),
        ("base64url-padded", "-__-Pg=="),
    ];
    for (encoding, own) in spellings {
        for (_, answered) in spellings {
            let server = TestServer::start(Arc::new(move |_: &RecordedRequest| {
                ResponseSpec::json(&json!({ "data": answered }))
            }))
            .await;
            let provider = provider(
                &server.url(),
                &format!(
                    "[crypto.http.{{op}}.body]\nfields = {{ \"/data\" = {{ source = \"payload\", \
                     encoding = \"{encoding}\" }} }}\n[crypto.http.{{op}}.response]\n\
                     data_path = \"/data\"\nencoding = \"{encoding}\"\n"
                ),
            );
            let units = [CiphertextUnit {
                unit_index: 0,
                data: BYTES.to_vec(),
            }];
            let result = provider.decrypt_batch(&context(), &units).await;
            let sent: Value = serde_json::from_slice(&server.requests.lock()[0].body).unwrap();
            assert_eq!(sent, json!({ "data": own }), "{encoding}");
            if answered == own {
                assert_eq!(result.unwrap()[0].data.expose(), BYTES, "{encoding}");
            } else {
                assert!(
                    matches!(result, Err(CryptoError::Contract(_))),
                    "{encoding} read {answered}: {result:?}"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_text_side_combines_with_a_json_or_raw_one() {
    let fields = "fields = { \"/data\" = { source = \"payload\", encoding = \"hex\" } }";
    let bare = "type = \"text\"\nencoding = \"base64url-padded\"";
    for (body, response) in [
        (bare, "data_path = \"/data\"\nencoding = \"hex\""),
        (fields, bare),
        (bare, "type = \"raw\""),
        ("type = \"raw\"", bare),
    ] {
        let server = TestServer::start(Arc::new(move |request: &RecordedRequest| {
            let data = if body == bare {
                decode(
                    "base64url-padded",
                    std::str::from_utf8(&request.body).unwrap(),
                )
            } else if body == fields {
                let sent: Value = serde_json::from_slice(&request.body).unwrap();
                decode("hex-lower", sent["data"].as_str().unwrap())
            } else {
                request.body.clone()
            };
            let answer = crypt(&request.path, &data);
            if response == bare {
                ResponseSpec::raw(encode("base64url-padded", &answer).into_bytes())
            } else if response.contains("raw") {
                ResponseSpec::raw(answer)
            } else {
                ResponseSpec::json(&json!({ "data": encode("hex-upper", &answer) }))
            }
        }))
        .await;
        let provider = provider(
            &server.url(),
            &format!(
                "[crypto.http.{{op}}.body]\n{body}\n[crypto.http.{{op}}.response]\n{response}\n"
            ),
        );
        let encrypted = encrypt(&provider, &plaintext()).await.unwrap();
        let decrypted = provider
            .decrypt_batch(&context(), &encrypted)
            .await
            .unwrap();
        assert_eq!(
            decrypted[0].data.expose(),
            plaintext(),
            "{body} / {response}"
        );
    }
}

#[tokio::test]
async fn an_explicit_content_type_replaces_the_text_default() {
    let server = TestServer::start(Arc::new(|request: &RecordedRequest| {
        let data = decode("base64", std::str::from_utf8(&request.body).unwrap());
        ResponseSpec::raw(encode("base64", &crypt(&request.path, &data)).into_bytes())
    }))
    .await;
    let provider = provider(
        &server.url(),
        &format!(
            "headers = {{ \"CONTENT-type\" = \"application/base64\" }}\n{}",
            text("base64")
        ),
    );
    encrypt(&provider, &plaintext()).await.unwrap();
    assert_eq!(
        server.requests.lock()[0].headers["content-type"],
        "application/base64"
    );
}

/// A response is the encoded payload to its last byte. Anything around it
/// is refused as a contract error that quotes none of it: the payload of a
/// decrypt response is plaintext.
#[tokio::test]
async fn a_text_response_holds_nothing_but_the_payload() {
    let good = encode("base64", &crypt("/encrypt", &plaintext()));
    let cases: [(&str, Vec<u8>); 9] = [
        ("a line end", format!("{good}\n").into_bytes()),
        ("a CRLF", format!("{good}\r\n").into_bytes()),
        ("a leading space", format!(" {good}").into_bytes()),
        ("a JSON string", format!("\"{good}\"").into_bytes()),
        (
            "a JSON object",
            format!("{{\"data\":\"{good}\"}}").into_bytes(),
        ),
        (
            "line breaks inside",
            format!("{}\n{}", &good[..76], &good[76..]).into_bytes(),
        ),
        ("not UTF-8", [good.as_bytes(), &[0xff; 4]].concat()),
        (
            "a page",
            b"<html><body>Service under maintenance</body></html>".to_vec(),
        ),
        ("nothing", Vec::new()),
    ];
    for (what, body) in cases {
        let server = TestServer::start(Arc::new(move |_: &RecordedRequest| {
            ResponseSpec::raw(body.clone())
        }))
        .await;
        let provider = provider(&server.url(), &text("base64"));
        let error = encrypt(&provider, &plaintext()).await.expect_err(what);
        assert!(
            matches!(error, CryptoError::Contract(_)),
            "{what}: {error:?}"
        );
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains(&good[..8]), "{what}: {shown}");
        assert!(!shown.contains("maintenance"), "{what}: {shown}");
    }
}

/// As for a raw response, nothing else tells a ciphertext from another
/// body: `busy` is well-formed base64. A ciphertext shorter than its
/// plaintext is refused before a write is acknowledged with it.
#[tokio::test]
async fn a_text_ciphertext_shorter_than_its_plaintext_is_refused() {
    for (length, accepted) in [(3, false), (UNIT - 1, false), (UNIT, true)] {
        let answer = if length == 3 {
            "busy".to_string()
        } else {
            encode("base64", &vec![0xa7; length])
        };
        let server = TestServer::start(Arc::new(move |_: &RecordedRequest| {
            ResponseSpec::raw(answer.clone().into_bytes())
        }))
        .await;
        let provider = provider(&server.url(), &text("base64"));
        match encrypt(&provider, &plaintext()).await {
            Ok(units) => {
                assert!(accepted, "{length} bytes became a ciphertext");
                assert_eq!(units[0].data.len(), length);
            }
            Err(error) => {
                assert!(!accepted, "{length}: {error}");
                assert!(matches!(error, CryptoError::Contract(_)), "{error:?}");
                assert!(
                    error.to_string().contains("unit 7")
                        && error.to_string().contains(&length.to_string()),
                    "{error}"
                );
            }
        }
    }
}

/// The whole attach self-test passes over a bare base64 endpoint.
#[tokio::test]
async fn a_text_endpoint_passes_the_attach_self_test() {
    let server = TestServer::start(Arc::new(|request: &RecordedRequest| {
        let data = decode("base64", std::str::from_utf8(&request.body).unwrap());
        ResponseSpec::raw(encode("base64", &crypt(&request.path, &data)).into_bytes())
    }))
    .await;
    let provider = provider(&server.url(), &text("base64"));
    provider_self_test(&provider, &context(), UNIT, "text-v1")
        .await
        .unwrap();
}
