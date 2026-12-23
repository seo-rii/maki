//! `HttpCryptoProvider::new` refuses an operation it cannot send or whose
//! response it cannot read. It checked only header names, the endpoint
//! URL's syntax and a batch body's unit index echo; everything else failed
//! at the first request: a bad method or operation path as a configuration
//! error, a header value or URL scheme reqwest refuses as a *retryable*
//! "transport error: builder error" (which a retry-safe set retries without
//! end under `stall`), and a JSON response without a payload pointer, or a
//! batch whose response has no item array, only after the request had gone
//! out with its plaintext. `from_config` refuses these through configuration
//! validation; the public constructor now refuses them too, before any I/O,
//! as configuration errors that never echo a header value.

use std::time::Duration;

use maki_crypto::{BatchCapability, Capability, CryptoCapabilities, CryptoError};
use maki_crypto_http::{
    BodySpec, FieldSource, HttpCryptoProvider, HttpProviderSpec, OpSpec, PayloadEncoding, RespKind,
    RespSpec,
};

const HEADER_SECRET: &str = "header-secret-91c2";

fn raw_op() -> OpSpec {
    OpSpec {
        method: "POST".into(),
        path: "/crypt".into(),
        headers: vec![("authorization".into(), format!("Bearer {HEADER_SECRET}"))],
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

fn batch_op() -> OpSpec {
    let mut op = raw_op();
    op.body = BodySpec::Json {
        fields: vec![],
        items_path: Some("/items".into()),
        item_fields: vec![
            (
                "/data".into(),
                FieldSource::Payload(PayloadEncoding::Base64),
            ),
            ("/unit".into(), FieldSource::UnitIndex),
        ],
    };
    op.response = RespSpec {
        kind: RespKind::Json,
        data_path: Some("/data".into()),
        encoding: PayloadEncoding::Base64,
        items_path: Some("/items".into()),
        item_index_path: Some("/unit".into()),
    };
    op
}

fn spec(base_url: &str, op: OpSpec) -> HttpProviderSpec {
    HttpProviderSpec {
        base_url: base_url.into(),
        encrypt: raw_op(),
        decrypt: op,
        capabilities: CryptoCapabilities {
            provider_id: "constructor-checks".into(),
            crypto_compatibility_id: "constructor-checks-v1".into(),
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

/// The URL is never connected to: a refusal happens before any I/O.
const URL: &str = "http://127.0.0.1:9";

fn refused(spec: HttpProviderSpec, what: &str) -> String {
    match HttpCryptoProvider::new(spec) {
        Ok(_) => panic!("{what}: the constructor accepted an operation it cannot complete"),
        Err(error) => {
            assert!(
                matches!(error, CryptoError::ProviderFatal(_)),
                "{what}: expected a configuration error, got {error:?}"
            );
            let message = error.to_string();
            assert!(
                !message.contains(HEADER_SECRET),
                "{what}: a header value is never echoed: {message}"
            );
            message
        }
    }
}

#[test]
fn the_valid_operations_of_these_tests_construct() {
    HttpCryptoProvider::new(spec(URL, raw_op())).unwrap();
    HttpCryptoProvider::new(spec(URL, batch_op())).unwrap();
    HttpCryptoProvider::new(spec("https://127.0.0.1:9/base?profile=a", raw_op())).unwrap();
}

#[test]
fn a_method_that_is_not_an_http_token_is_refused() {
    let mut op = raw_op();
    op.method = "PO ST".into();
    refused(spec(URL, op), "method");
}

#[test]
fn an_operation_path_that_does_not_parse_is_refused() {
    let mut op = raw_op();
    op.path = ":99999/crypt".into();
    refused(spec(URL, op), "path");
}

#[test]
fn a_header_value_with_a_control_character_is_refused_without_echoing_it() {
    for value in [
        format!("Bearer {HEADER_SECRET}\n"),
        format!("Bearer\r{HEADER_SECRET}"),
        format!("Bearer {HEADER_SECRET}\x7f"),
    ] {
        let mut op = raw_op();
        op.headers = vec![("authorization".into(), value)];
        refused(spec(URL, op), "header value");
    }
}

#[test]
fn a_url_scheme_other_than_http_or_https_is_refused() {
    for url in ["ftp://127.0.0.1:9", "ws://127.0.0.1:9", "file:///tmp/x"] {
        refused(spec(url, raw_op()), url);
    }
}

/// Plaintext HTTP carries block plaintext in clear, so the provider refuses
/// it to a host that is not loopback itself, as the gRPC provider does,
/// whoever built it: configuration validation is not the only caller.
#[test]
fn plaintext_http_to_a_host_that_is_not_loopback_is_refused() {
    for url in [
        "http://192.0.2.7:9",
        "HTTP://crypto.example/base",
        "http://[2001:db8::1]:9",
        "http://localhost.example:9",
        "http://10.0.0.1",
    ] {
        let message = refused(spec(url, raw_op()), url);
        assert!(message.contains("only on loopback"), "{url}: {message}");
    }
    for url in [
        "http://127.0.0.1:9",
        "http://127.0.0.7:9/base",
        "http://localhost:9",
        "http://LocalHost:9",
        "http://[::1]:9",
        "https://192.0.2.7:9",
        "https://crypto.example/base",
    ] {
        if let Err(error) = HttpCryptoProvider::new(spec(url, raw_op())) {
            panic!("{url}: refused: {error}");
        }
    }
}

#[test]
fn a_single_item_json_response_without_a_payload_pointer_is_refused() {
    let mut op = raw_op();
    op.response.kind = RespKind::Json;
    refused(spec(URL, op), "data_path");
}

#[test]
fn a_batch_whose_response_has_no_item_array_is_refused() {
    let mut op = batch_op();
    op.response.items_path = None;
    refused(spec(URL, op), "items_path");
    let mut op = batch_op();
    op.response.kind = RespKind::Raw;
    refused(spec(URL, op), "raw batch response");
    let mut op = batch_op();
    op.response.kind = RespKind::Text;
    refused(spec(URL, op), "text batch response");
}
