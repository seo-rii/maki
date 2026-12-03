//! A TLS 1.2 connection whose traffic keys reach their record limit fails
//! the request it cannot write, at once, as a retryable failure that retires
//! only that connection.
//!
//! rustls allows a TLS 1.2 AES-GCM connection 2^24 records and then closes
//! it. It used to report the refused write as written: the request was
//! never sent and waited for the peer to close or for the request timeout.
//! Its write now fails with rustls's `EncryptError`, a local limit and not a
//! failure of the endpoint, so it must not open the endpoint's circuit.
//!
//! The process's default crypto provider here allows each TLS 1.2 connection
//! a few records, and the server never closes a connection on its own: it
//! does not react to the client's close_notify, which nothing obliges a peer
//! to do at once.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls;

use maki_crypto::{
    BatchCapability, Capability, CryptoCapabilities, CryptoContext, CryptoProvider, ErrorClass,
    PlaintextUnit, SecretBuffer,
};
use maki_crypto_http::{
    BodySpec, FieldSource, HttpCryptoProvider, HttpProviderSpec, OpSpec, PayloadEncoding, RespKind,
    RespSpec, TlsSpec,
};

const UNIT: usize = 128;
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

/// A TLS 1.2 server that answers requests on each connection for as long as
/// the client sends them, and holds a connection open after the client has
/// closed it. Returns its address, its certificate and the number of
/// connections it has accepted.
async fn tls12_server() -> (std::net::SocketAddr, Vec<u8>, Arc<AtomicUsize>) {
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
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    return;
                };
                while let Some(body) = read_request(&mut stream).await {
                    let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let data = base64::engine::general_purpose::STANDARD
                        .decode(request["data"].as_str().unwrap())
                        .unwrap();
                    let xored: Vec<u8> = data.iter().map(|b| b ^ 0x77).collect();
                    let response = serde_json::to_vec(&json!({
                        "result": base64::engine::general_purpose::STANDARD.encode(xored)
                    }))
                    .unwrap();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\n\r\n",
                        response.len()
                    );
                    stream.write_all(head.as_bytes()).await.unwrap();
                    stream.write_all(&response).await.unwrap();
                    stream.flush().await.unwrap();
                }
                // The client closed (or broke) the connection. Keep it open:
                // only the client may end the request it waits for.
                let _stream = stream;
                std::future::pending::<()>().await;
            });
        }
    });
    (address, certified.cert.pem().into_bytes(), accepted)
}

/// One request's body, or None once the client has closed the connection.
async fn read_request(
    stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.unwrap_or(0) == 0 {
            return None;
        }
        head.push(byte[0]);
    }
    let length: usize = String::from_utf8_lossy(&head)
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|value| value.trim().parse().unwrap())
        })
        .unwrap();
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await.ok()?;
    Some(body)
}

fn provider(address: std::net::SocketAddr, cert_pem: Vec<u8>) -> HttpCryptoProvider {
    let op = OpSpec {
        method: "POST".into(),
        path: "/op".into(),
        headers: vec![],
        query: vec![],
        body: BodySpec::Json {
            fields: vec![(
                "/data".into(),
                FieldSource::Payload(PayloadEncoding::Base64),
            )],
            items_path: None,
            item_fields: vec![],
        },
        response: RespSpec {
            kind: RespKind::Json,
            data_path: Some("/result".into()),
            encoding: PayloadEncoding::Base64,
            items_path: None,
            item_index_path: None,
        },
    };
    HttpCryptoProvider::new(HttpProviderSpec {
        base_url: format!("https://127.0.0.1:{}", address.port()),
        encrypt: op.clone(),
        decrypt: op,
        capabilities: CryptoCapabilities {
            provider_id: "https-tls12-record-limit".into(),
            crypto_compatibility_id: "https-tls12-record-limit-v1".into(),
            supported_plaintext_sizes: vec![UNIT as u32],
            max_ciphertext_size: UNIT as u32,
            stateless: true,
            // Reuse one connection so writes accumulate against its record limit.
            // The transport itself never retries this request.
            retry_safe: true,
            batch: BatchCapability::default(),
            integrity: Capability::Absent,
            context_binding: Capability::Absent,
            replay_protection: Capability::Absent,
        },
        timeout: TIMEOUT,
        max_response_bytes: 4096,
        tls: Some(TlsSpec {
            ca_pem: Some(cert_pem),
            identity_pem: None,
        }),
    })
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_beyond_the_tls12_record_limit_fails_at_once_and_only_retires_its_connection() {
    limited_provider()
        .install_default()
        .expect("this test binary installs the only default provider");
    let (address, cert_pem, accepted) = tls12_server().await;
    let provider = provider(address, cert_pem);
    let context = CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0x1224),
        format_version: 1,
        crypto_compatibility_id: "https-tls12-record-limit-v1".into(),
    };
    let unit = || PlaintextUnit {
        unit_index: 5,
        data: SecretBuffer::from_slice(&[0x11; UNIT]),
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
                assert_eq!(ciphertexts[0].data, vec![0x11 ^ 0x77; UNIT]);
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
    // A local limit, not an endpoint failure; the request was handed to the
    // connection, so it counts as sent.
    assert_eq!(error.class(), ErrorClass::Retryable, "{error}");
    assert!(!error.is_not_sent(), "{error:?}");

    // The connection is retired: the next request opens a new one.
    let ciphertexts = provider.encrypt_batch(&context, &[unit()]).await.unwrap();
    assert_eq!(ciphertexts[0].data, vec![0x11 ^ 0x77; UNIT]);
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}
