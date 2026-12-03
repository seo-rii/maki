//! A configured header may not name a field the HTTP transport sets. Only
//! a header's name syntax and case-insensitive duplicates were checked, so
//! a table copied from a captured request (`Content-Length = "1234"`)
//! validated, and hyper, which respects a length the caller set, then cut
//! every request body to it or failed the request as a retryable transport
//! error; `Transfer-Encoding` switched the body to chunked framing. The
//! operator saw a provider error at attach instead of a configuration error
//! naming the header. Validation and both constructors now refuse the
//! framing and connection fields; `Host` stays allowed (virtual hosts).

use std::time::Duration;

use maki_crypto::{BatchCapability, Capability, CryptoCapabilities, CryptoError};
use maki_crypto_http::{
    BodySpec, HttpCryptoProvider, HttpProviderSpec, OpSpec, PayloadEncoding, RespKind, RespSpec,
};
use maki_crypto_local::keysource::MapKeySource;
use maki_format::config::parse_config;

const TRANSPORT_HEADERS: [&str; 7] = [
    "Content-Length",
    "transfer-encoding",
    "Connection",
    "TE",
    "Upgrade",
    "Expect",
    "Trailer",
];

const VALUE: &str = "transport-value-5d1e";

fn config_with_header(op: &str, name: &str) -> maki_format::config::VolumeConfig {
    // Windows checkouts may carry CRLF line endings.
    let original =
        include_str!("../../../packaging/examples/postgres-prod.toml").replace("\r\n", "\n");
    let table = format!("[crypto.http.{op}.headers]\n");
    let text = original.replacen(&table, &format!("{table}\"{name}\" = \"{VALUE}\"\n"), 1);
    assert_ne!(text, original, "the fixture substitution must apply");
    parse_config(&text).unwrap()
}

fn keys() -> MapKeySource {
    let mut keys = MapKeySource::new();
    keys.insert("crypto-token", b"test-token".to_vec());
    keys
}

fn raw_op(headers: Vec<(String, String)>) -> OpSpec {
    OpSpec {
        method: "POST".into(),
        path: "/crypt".into(),
        headers,
        query: vec![],
        body: BodySpec::Raw,
        response: RespSpec {
            kind: RespKind::Raw,
            data_path: None,
            encoding: PayloadEncoding::Base64,
            items_path: None,
            item_index_path: None,
        },
    }
}

fn spec(headers: Vec<(String, String)>) -> HttpProviderSpec {
    HttpProviderSpec {
        // Never connected to: a refusal happens before any I/O.
        base_url: "http://127.0.0.1:9".into(),
        encrypt: raw_op(vec![]),
        decrypt: raw_op(headers),
        capabilities: CryptoCapabilities {
            provider_id: "transport-headers".into(),
            crypto_compatibility_id: "transport-headers-v1".into(),
            supported_plaintext_sizes: vec![64],
            max_ciphertext_size: 64,
            stateless: true,
            retry_safe: true,
            batch: BatchCapability::default(),
            integrity: Capability::Absent,
            context_binding: Capability::Absent,
            replay_protection: Capability::Absent,
        },
        timeout: Duration::from_secs(1),
        max_response_bytes: 4096,
        tls: None,
    }
}

fn assert_names_the_header(message: &str, name: &str) {
    assert!(
        message.contains(&format!("{name:?}")) && message.contains("HTTP transport"),
        "the refusal must name {name:?} as the transport's: {message}"
    );
    assert!(!message.contains(VALUE), "the value is echoed: {message}");
}

#[test]
fn validation_refuses_a_header_the_transport_sets() {
    for op in ["encrypt", "decrypt"] {
        for name in TRANSPORT_HEADERS {
            let config = config_with_header(op, name);
            let error = config
                .validate()
                .expect_err(&format!("{op}: {name} must be refused"));
            assert_names_the_header(&error.to_string(), name);

            let Err(error) =
                HttpCryptoProvider::from_config(&config, "https://crypto.internal", &keys())
            else {
                panic!("{op}: from_config accepted {name}");
            };
            assert!(matches!(error, CryptoError::ProviderFatal(_)), "{error:?}");
            assert_names_the_header(&error.to_string(), name);
        }
    }
}

#[test]
fn the_constructor_refuses_a_header_the_transport_sets() {
    for name in TRANSPORT_HEADERS {
        let Err(error) = HttpCryptoProvider::new(spec(vec![(name.into(), VALUE.into())])) else {
            panic!("the constructor accepted {name}");
        };
        assert!(matches!(error, CryptoError::ProviderFatal(_)), "{error:?}");
        assert_names_the_header(&error.to_string(), name);
    }
}

/// A virtual host behind a shared address is a legitimate use of `Host`.
#[test]
fn a_host_header_is_still_accepted() {
    let config = config_with_header("encrypt", "Host");
    config.validate().unwrap();
    HttpCryptoProvider::from_config(&config, "https://crypto.internal", &keys()).unwrap();
    HttpCryptoProvider::new(spec(vec![("Host".into(), "crypto.example".into())])).unwrap();
}
