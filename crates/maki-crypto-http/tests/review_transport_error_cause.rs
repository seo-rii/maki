//! A transport failure names its cause. Before, reqwest's own text was all
//! a failure carried once the URL was removed from it: a refused connection,
//! a name that does not resolve, a connection closed before the response
//! and a body cut short all read "transport error: error sending request"
//! or "... error decoding response body", and every TLS failure read
//! "TLS authentication or protocol failure", an expired certificate and one
//! for another name alike. An operator whose volume stopped on an endpoint
//! failure had to reproduce it with other tools to learn which it was.
//!
//! The message now ends with the cause: the operating system's or the HTTP
//! library's own text for a connection failure, and for a TLS failure a
//! fixed description of rustls's typed error, never its text, which for a
//! certificate issued for other names lists the names the peer presented.

use std::sync::Arc;
use std::time::Duration;

use maki_crypto::{
    BatchCapability, Capability, CryptoCapabilities, CryptoContext, CryptoError, CryptoProvider,
    ErrorClass, PlaintextUnit, SecretBuffer,
};
use maki_crypto_http::{
    BodySpec, HttpCryptoProvider, HttpProviderSpec, OpSpec, PayloadEncoding, RespKind, RespSpec,
    TlsSpec,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls;

const UNIT: usize = 64;
/// A name the peer's certificate presents and the endpoint does not have.
const OTHER_NAME: &str = "presented-name.example";
/// A query value the error must never carry.
const QUERY_SECRET: &str = "query-secret-7f3a";

fn provider(url: String, tls: Option<TlsSpec>) -> HttpCryptoProvider {
    let op = OpSpec {
        method: "POST".into(),
        path: "/crypt".into(),
        headers: vec![],
        query: vec![("token".into(), QUERY_SECRET.into())],
        body: BodySpec::Raw,
        response: RespSpec {
            kind: RespKind::Raw,
            data_path: None,
            encoding: PayloadEncoding::Base64,
            items_path: None,
            item_index_path: None,
        },
    };
    HttpCryptoProvider::new(HttpProviderSpec {
        base_url: url,
        encrypt: op.clone(),
        decrypt: op,
        capabilities: CryptoCapabilities {
            provider_id: "transport-error-cause".into(),
            crypto_compatibility_id: "transport-error-cause-v1".into(),
            supported_plaintext_sizes: vec![UNIT as u32],
            max_ciphertext_size: UNIT as u32,
            stateless: true,
            retry_safe: false,
            batch: BatchCapability::default(),
            integrity: Capability::Absent,
            context_binding: Capability::Absent,
            replay_protection: Capability::Absent,
        },
        timeout: Duration::from_secs(10),
        max_response_bytes: 4096,
        tls,
    })
    .unwrap()
}

async fn encrypt(provider: &HttpCryptoProvider) -> CryptoError {
    provider
        .encrypt_batch(
            &CryptoContext {
                volume_uuid: uuid::Uuid::from_u128(0x5eed),
                format_version: 1,
                crypto_compatibility_id: "transport-error-cause-v1".into(),
            },
            &[PlaintextUnit {
                unit_index: 1,
                data: SecretBuffer::from_slice(&[0x42; UNIT]),
            }],
        )
        .await
        .unwrap_err()
}

fn assert_no_url(message: &str) {
    assert!(
        !message.contains(QUERY_SECRET) && !message.contains("127.0.0.1"),
        "a transport error must not carry the request URL: {message}"
    );
}

/// A loopback server that reads one request (head and `UNIT`-byte body)
/// and then answers with `reply`, or closes without a word when it is
/// empty.
async fn answering(reply: &'static [u8]) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut seen = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            let n = socket.read(&mut buffer).await.unwrap();
            assert!(n > 0, "the client closed before its request was read");
            seen.extend_from_slice(&buffer[..n]);
            if let Some(end) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                if seen.len() >= end + 4 + UNIT {
                    break;
                }
            }
        }
        socket.write_all(reply).await.unwrap();
        socket.flush().await.unwrap();
    });
    (url, task)
}

#[tokio::test]
async fn a_refused_connection_names_the_operating_systems_error() {
    // Bound and never listening: refused for as long as the test holds it,
    // and no other test is handed its port meanwhile.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let url = format!("http://{}", socket.local_addr().unwrap());
    let error = encrypt(&provider(url, None)).await;
    let message = error.to_string();
    assert_eq!(error.class(), ErrorClass::Retryable, "{message}");
    assert!(error.is_not_sent(), "{error:?}");
    assert!(
        message.starts_with("retryable: transport error: error sending request: "),
        "{message}"
    );
    let os_text = std::io::Error::from_raw_os_error(refused_code()).to_string();
    assert!(
        message.ends_with(&os_text),
        "the cause must be the operating system's refusal ({os_text:?}): {message}"
    );
    assert_no_url(&message);
    drop(socket);
}

/// ECONNREFUSED / WSAECONNREFUSED.
fn refused_code() -> i32 {
    if cfg!(windows) {
        10061
    } else if cfg!(any(target_os = "macos", target_os = "freebsd")) {
        61
    } else {
        111
    }
}

#[tokio::test]
async fn a_connection_closed_before_the_response_says_so() {
    let (url, server) = answering(b"").await;
    let error = encrypt(&provider(url, None)).await;
    server.await.unwrap();
    let message = error.to_string();
    assert_eq!(error.class(), ErrorClass::Retryable, "{message}");
    assert_eq!(
        message,
        "retryable: transport error: error sending request: \
         connection closed before message completed"
    );
}

#[tokio::test]
async fn a_body_cut_short_says_so() {
    let (url, server) =
        answering(b"HTTP/1.1 200 OK\r\ncontent-length: 64\r\n\r\nonly a few bytes").await;
    let error = encrypt(&provider(url, None)).await;
    server.await.unwrap();
    let message = error.to_string();
    assert_eq!(error.class(), ErrorClass::Retryable, "{message}");
    assert!(
        message.starts_with("retryable: transport error: ")
            && message.ends_with(": end of file before message length reached"),
        "{message}"
    );
    assert_no_url(&message);
}

/// A TLS server whose certificate names only `OTHER_NAME`, and the PEM of
/// that self-signed certificate.
async fn tls_server() -> (String, Vec<u8>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let certified = rcgen::generate_simple_self_signed(vec![OTHER_NAME.into()]).unwrap();
    let cert_pem = certified.cert.pem().into_bytes();
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()).into(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            // The client refuses the handshake; nothing else is served.
            let _ = acceptor.accept(tcp).await;
        }
    });
    (url, cert_pem)
}

#[tokio::test]
async fn a_certificate_for_other_names_is_named_without_the_names_it_presents() {
    let (url, cert_pem) = tls_server().await;
    let tls = TlsSpec {
        ca_pem: Some(cert_pem),
        identity_pem: None,
    };
    let error = encrypt(&provider(url, Some(tls))).await;
    let message = error.to_string();
    assert_eq!(error.class(), ErrorClass::EndpointFatal, "{message}");
    assert_eq!(
        message,
        "endpoint fatal: TLS authentication or protocol failure: \
         invalid peer certificate: not valid for the endpoint's name"
    );
    assert!(!message.contains(OTHER_NAME), "{message}");
}

#[tokio::test]
async fn a_certificate_from_an_untrusted_issuer_is_named() {
    let (url, _) = tls_server().await;
    let error = encrypt(&provider(url, None)).await;
    let message = error.to_string();
    assert_eq!(error.class(), ErrorClass::EndpointFatal, "{message}");
    assert_eq!(
        message,
        "endpoint fatal: TLS authentication or protocol failure: \
         invalid peer certificate: unknown issuer"
    );
}
