//! A TLS 1.2 connection whose traffic keys reach their record limit fails
//! the request it cannot write, at once, as a lost connection, and the next
//! request opens a new one; the endpoint's circuit is not opened (as on the
//! HTTP transport, its test of the same name).
//!
//! rustls allows a TLS 1.2 AES-GCM connection 2^24 records and then closes
//! it. It used to report the refused write as written: the request frame
//! was never sent, and the request and every other one in flight waited for
//! the peer to close or for the request timeout. The write now fails with
//! rustls's `EncryptError`, a local limit and not a failure of the endpoint.
//!
//! The process's default crypto provider here allows each TLS 1.2 connection
//! a few records, and the server never closes a connection on its own.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio_rustls::rustls;

use maki_crypto::{CryptoContext, CryptoProvider, ErrorClass, PlaintextUnit, SecretBuffer};
use maki_crypto_websocket::{WsCryptoProvider, WsProviderSpec, WsTlsOptions};

const UNIT: usize = 64;
const RECORD_LIMIT: u64 = 8;
const TIMEOUT: Duration = Duration::from_secs(10);

/// ring's suites, each TLS 1.2 one allowed `RECORD_LIMIT` records.
fn limited_provider() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = provider
        .cipher_suites
        .iter()
        .map(|suite| match suite {
            rustls::SupportedCipherSuite::Tls12(suite) => {
                rustls::SupportedCipherSuite::Tls12(Box::leak(Box::new(rustls::Tls12CipherSuite {
                    common: rustls::CipherSuiteCommon {
                        suite: suite.common.suite,
                        hash_provider: suite.common.hash_provider,
                        confidentiality_limit: RECORD_LIMIT,
                    },
                    prf_provider: suite.prf_provider,
                    kx: suite.kx,
                    sign: suite.sign,
                    aead_alg: suite.aead_alg,
                })))
            }
            other => *other,
        })
        .collect();
    provider
}

/// A TLS 1.2 WebSocket server that echoes each request's items for as long
/// as the client sends them, and holds a connection open after the client
/// has closed it. Returns its address, its certificate and the number of
/// connections it has accepted.
async fn wss12_server() -> (std::net::SocketAddr, Vec<u8>, Arc<AtomicUsize>) {
    let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certified.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()).into(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut ws) = tokio_tungstenite::accept_async(tls).await else {
                    return;
                };
                while let Some(Ok(message)) = ws.next().await {
                    let Ok(text) = message.into_text() else {
                        continue;
                    };
                    let request: serde_json::Value = serde_json::from_str(&text).unwrap();
                    let items = request["items"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|item| json!({"unit": item["unit"], "data": item["data"]}))
                        .collect::<Vec<_>>();
                    ws.send(
                        json!({"id": request["id"], "items": items})
                            .to_string()
                            .into(),
                    )
                    .await
                    .unwrap();
                }
                // The client closed (or broke) the connection. Keep it open:
                // only the client may end the request it waits for.
                let _ws = ws;
                std::future::pending::<()>().await;
            });
        }
    });
    (address, certified.cert.pem().into_bytes(), accepted)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_beyond_the_tls12_record_limit_fails_at_once_and_only_retires_its_connection() {
    limited_provider()
        .install_default()
        .expect("this test binary installs the only default provider");
    let (address, cert_pem, accepted) = wss12_server().await;
    let provider = WsCryptoProvider::new(WsProviderSpec {
        url: format!("wss://{address}/"),
        capabilities: maki_crypto::CryptoCapabilities {
            provider_id: "wss-tls12-record-limit".into(),
            crypto_compatibility_id: "wss-tls12-record-limit-v1".into(),
            supported_plaintext_sizes: vec![UNIT as u32],
            max_ciphertext_size: UNIT as u32,
            stateless: true,
            retry_safe: false,
            batch: Default::default(),
            integrity: maki_crypto::Capability::Absent,
            context_binding: maki_crypto::Capability::Absent,
            replay_protection: maki_crypto::Capability::Absent,
        },
        timeout: TIMEOUT,
        max_frame_bytes: 64 * 1024,
        tls: Some(WsTlsOptions {
            ca_pem: Some(cert_pem),
            ..Default::default()
        }),
    });
    let context = CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0x1224),
        format_version: 1,
        crypto_compatibility_id: "wss-tls12-record-limit-v1".into(),
    };
    let unit = || PlaintextUnit {
        unit_index: 3,
        data: SecretBuffer::from_slice(&[0x31; UNIT]),
    };

    let mut answered = 0;
    let error = loop {
        assert!(
            answered < RECORD_LIMIT,
            "the record limit never refused a request"
        );
        let started = Instant::now();
        match provider.encrypt_batch(&context, &[unit()]).await {
            Ok(ciphertexts) => {
                assert_eq!(ciphertexts[0].data, vec![0x31; UNIT]);
                answered += 1;
            }
            Err(error) => {
                assert!(
                    started.elapsed() < TIMEOUT / 2,
                    "the refused request waited {:?} instead of failing at once: {error}",
                    started.elapsed()
                );
                break error;
            }
        }
    };
    assert!(answered > 0, "no request fitted below the record limit");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    // A lost connection, not an endpoint failure; the request was handed to
    // the connection, so it counts as sent.
    assert_eq!(error.class(), ErrorClass::Retryable, "{error}");
    assert!(!error.is_not_sent(), "{error:?}");

    // The connection is retired: the next request opens a new one.
    let ciphertexts = provider.encrypt_batch(&context, &[unit()]).await.unwrap();
    assert_eq!(ciphertexts[0].data, vec![0x31; UNIT]);
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}
