use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio_rustls::rustls;

use maki_crypto::{CryptoContext, CryptoProvider, ErrorClass, PlaintextUnit, SecretBuffer};
use maki_crypto_websocket::{WsCryptoProvider, WsProviderSpec, WsTlsOptions};

const UNIT: usize = 64;
const TLS_HOST: &str = "127.0.0.1";

fn install_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn caps() -> maki_crypto::CryptoCapabilities {
    maki_crypto::CryptoCapabilities {
        provider_id: "wss-test".into(),
        crypto_compatibility_id: "wss-v1".into(),
        supported_plaintext_sizes: vec![UNIT as u32],
        max_ciphertext_size: UNIT as u32,
        stateless: true,
        retry_safe: false,
        batch: Default::default(),
        integrity: maki_crypto::Capability::Absent,
        context_binding: maki_crypto::Capability::Absent,
        replay_protection: maki_crypto::Capability::Absent,
    }
}

fn ctx() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(7),
        format_version: 1,
        crypto_compatibility_id: "wss-v1".into(),
    }
}

fn pt() -> PlaintextUnit {
    PlaintextUnit {
        unit_index: 3,
        data: SecretBuffer::from_slice(&[0x31; UNIT]),
    }
}

struct ServerIdentity {
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    cert_der: rustls::pki_types::CertificateDer<'static>,
    key_der: rustls::pki_types::PrivateKeyDer<'static>,
}

fn identity(san: &str) -> ServerIdentity {
    identity_from(rcgen::generate_simple_self_signed(vec![san.into()]).unwrap())
}

/// A self-signed identity for `san` that is valid only from `not_before` to
/// `not_after` (year, month, day); rcgen's default runs to the year 4096.
fn identity_valid(
    san: &str,
    not_before: (i32, u8, u8),
    not_after: (i32, u8, u8),
) -> ServerIdentity {
    let mut params = rcgen::CertificateParams::new(vec![san.to_string()]).unwrap();
    params.not_before = rcgen::date_time_ymd(not_before.0, not_before.1, not_before.2);
    params.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    identity_from(rcgen::CertifiedKey { cert, key_pair })
}

fn expired(san: &str) -> ServerIdentity {
    identity_valid(san, (1990, 1, 1), (2000, 1, 1))
}

fn not_yet_valid(san: &str) -> ServerIdentity {
    identity_valid(san, (2999, 1, 1), (3000, 1, 1))
}

fn identity_from(certified: rcgen::CertifiedKey) -> ServerIdentity {
    ServerIdentity {
        cert_pem: certified.cert.pem().into_bytes(),
        key_pem: certified.key_pair.serialize_pem().into_bytes(),
        cert_der: certified.cert.der().clone(),
        key_der: rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der())
            .into(),
    }
}

#[allow(clippy::result_large_err)] // tungstenite fixes the handshake callback's error type
async fn wss_server(
    server: ServerIdentity,
    client_ca: Option<rustls::pki_types::CertificateDer<'static>>,
    expected_uri: &'static str,
) -> std::net::SocketAddr {
    install_crypto_provider();
    // TLS 1.2 is the oldest protocol rustls supports. Constraining the test
    // peer to it verifies the client's lower bound remains interoperable.
    let builder = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS12]);
    let config = match client_ca {
        None => builder.with_no_client_auth(),
        Some(cert) => {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert).unwrap();
            builder.with_client_cert_verifier(
                rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
                    .build()
                    .unwrap(),
            )
        }
    }
    .with_single_cert(vec![server.cert_der], server.key_der)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(
                    tls,
                    move |request: &tokio_tungstenite::tungstenite::handshake::server::Request,
                          response| {
                        assert_eq!(
                            request.uri().path_and_query().map(|value| value.as_str()),
                            Some(expected_uri)
                        );
                        Ok(response)
                    },
                )
                .await
                else {
                    return;
                };
                while let Some(Ok(message)) = ws.next().await {
                    let Ok(text) = message.into_text() else {
                        continue;
                    };
                    let Ok(request) = serde_json::from_str::<serde_json::Value>(&text) else {
                        continue;
                    };
                    let items = request["items"].as_array().unwrap().iter().map(|item| {
                        let data = base64::engine::general_purpose::STANDARD
                            .decode(item["data"].as_str().unwrap()).unwrap();
                        json!({"unit": item["unit"], "data": base64::engine::general_purpose::STANDARD.encode(data)})
                    }).collect::<Vec<_>>();
                    let _ = ws
                        .send(
                            json!({"id": request["id"], "items": items})
                                .to_string()
                                .into(),
                        )
                        .await;
                }
            });
        }
    });
    addr
}

/// A client certificate for `maki-client` issued by a CA of its own, which no
/// server here trusts. (A self-signed one would carry the same subject as the
/// trusted client certificate and be refused for its signature instead.)
fn issued_by_another_ca() -> rcgen::CertifiedKey {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.distinguished_name = rcgen::DistinguishedName::new();
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "another client CA");
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca.self_signed(&ca_key).unwrap();
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["maki-client".to_string()])
        .unwrap()
        .signed_by(&key_pair, &ca, &ca_key)
        .unwrap();
    rcgen::CertifiedKey { cert, key_pair }
}

/// A WSS listener (TLS 1.2, like [`wss_server`]) that requires a client
/// certificate issued by `client_ca` and accepts one connection, which its
/// acceptor must refuse. The handle yields the rustls error the refusal ended
/// with: the test sees that the server was reached and why it refused.
async fn refusing_mtls_server(
    server: &ServerIdentity,
    client_ca: rustls::pki_types::CertificateDer<'static>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<rustls::Error>) {
    install_crypto_provider();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(client_ca).unwrap();
    let config = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
        .with_client_cert_verifier(
            rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
                .build()
                .unwrap(),
        )
        .with_single_cert(vec![server.cert_der.clone()], server.key_der.clone_key())
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let refusal = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let Err(error) = acceptor.accept(tcp).await else {
            panic!("the server accepted a client it must refuse");
        };
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
            .unwrap_or_else(|| panic!("the handshake failed without a TLS refusal: {error:?}"))
            .clone()
    });
    (addr, refusal)
}

fn provider(addr: std::net::SocketAddr, tls: Option<WsTlsOptions>) -> WsCryptoProvider {
    provider_at(addr, "/", tls)
}

fn provider_at(
    addr: std::net::SocketAddr,
    path: &str,
    tls: Option<WsTlsOptions>,
) -> WsCryptoProvider {
    WsCryptoProvider::new(WsProviderSpec {
        // Connect to the exact address the fixture bound. On Windows,
        // localhost may resolve to ::1 first while this listener is IPv4,
        // consuming the whole request timeout before trying 127.0.0.1.
        url: format!("WsS://{addr}{path}"),
        capabilities: caps(),
        timeout: Duration::from_secs(2),
        max_frame_bytes: 64 * 1024,
        tls,
    })
}

#[test]
fn uppercase_wss_scheme_accepts_tls_options() {
    let result = WsCryptoProvider::new_checked(WsProviderSpec {
        url: "WSS://localhost:443/crypto".into(),
        capabilities: caps(),
        timeout: Duration::from_secs(2),
        max_frame_bytes: 64 * 1024,
        tls: Some(WsTlsOptions::default()),
    });
    assert!(result.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_ca_and_hostname_verification_allow_wss_roundtrip() {
    let server = identity(TLS_HOST);
    let ca_pem = server.cert_pem.clone();
    let addr = wss_server(server, None, "/crypto?profile=wss-v1").await;
    let result = provider_at(
        addr,
        "/crypto?profile=wss-v1",
        Some(WsTlsOptions {
            ca_pem: Some(ca_pem),
            ..Default::default()
        }),
    )
    .encrypt_batch(&ctx(), &[pt()])
    .await
    .unwrap();
    assert_eq!(result[0].data, vec![0x31; UNIT]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f04_untrusted_ca_is_endpoint_fatal() {
    let server = identity(TLS_HOST);
    let addr = wss_server(server, None, "/").await;
    assert_eq!(
        provider(addr, None)
            .encrypt_batch(&ctx(), &[pt()])
            .await
            .unwrap_err()
            .class(),
        ErrorClass::EndpointFatal
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f04_wrong_hostname_is_endpoint_fatal() {
    let server = identity("wrong.invalid");
    let ca_pem = server.cert_pem.clone();
    let addr = wss_server(server, None, "/").await;
    assert_eq!(
        provider(
            addr,
            Some(WsTlsOptions {
                ca_pem: Some(ca_pem),
                ..Default::default()
            })
        )
        .encrypt_batch(&ctx(), &[pt()])
        .await
        .unwrap_err()
        .class(),
        ErrorClass::EndpointFatal
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_requires_and_accepts_a_client_certificate_key_pair() {
    let client = identity("maki-client");
    let client_ca = client.cert_der.clone();
    let server = identity(TLS_HOST);
    let ca_pem = server.cert_pem.clone();

    // Without a client certificate, and with one from a CA the server does
    // not trust: refused. Under TLS 1.2 the refusal ends the handshake, before
    // the upgrade and long before a frame is handed over, so the request was
    // not sent. The call sees the server's alert (an endpoint failure) or,
    // when the connection is lost before the alert is read, a lost
    // connection (retryable).
    let stranger = issued_by_another_ca();
    for (identity, refusal) in [
        (None, rustls::Error::NoCertificatesPresented),
        (
            Some(stranger),
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
        ),
    ] {
        let (addr, refused) = refusing_mtls_server(&server, client_ca.clone()).await;
        let error = provider(
            addr,
            Some(WsTlsOptions {
                ca_pem: Some(ca_pem.clone()),
                client_cert_pem: identity.as_ref().map(|id| id.cert.pem().into_bytes()),
                client_key_pem: identity.map(|id| {
                    Arc::new(SecretBuffer::from_vec(
                        id.key_pair.serialize_pem().into_bytes(),
                    ))
                }),
            }),
        )
        .encrypt_batch(&ctx(), &[pt()])
        .await
        .unwrap_err();
        let refused = tokio::time::timeout(Duration::from_secs(10), refused)
            .await
            .expect("the server was never reached");
        assert_eq!(refused.unwrap(), refusal);
        match error.class() {
            ErrorClass::EndpointFatal => assert_eq!(
                error.to_string(),
                "endpoint fatal: websocket TLS authentication or protocol failure",
                "{refusal:?}"
            ),
            ErrorClass::Retryable => assert!(
                error
                    .to_string()
                    .starts_with("retryable: websocket connection failed before upgrade completed"),
                "{refusal:?}: {error}"
            ),
            _ => panic!("{refusal:?}: {error:?}"),
        }
        assert!(error.is_not_sent(), "{refusal:?}: {error:?}");
    }

    let addr = wss_server(server, Some(client_ca), "/").await;

    let client_cert_pem = client.cert_pem.clone();
    let client_key_pem = client.key_der.secret_der().to_vec();
    // DER is deliberately invalid for a PEM-only option.
    let malformed = provider(
        addr,
        Some(WsTlsOptions {
            ca_pem: Some(ca_pem.clone()),
            client_cert_pem: Some(client_cert_pem.clone()),
            client_key_pem: Some(Arc::new(SecretBuffer::from_vec(client_key_pem))),
        }),
    )
    .encrypt_batch(&ctx(), &[pt()])
    .await
    .unwrap_err();
    assert_eq!(malformed.class(), ErrorClass::ProviderFatal);

    let accepted_identity = WsTlsOptions {
        ca_pem: Some(ca_pem),
        client_cert_pem: Some(client.cert_pem),
        client_key_pem: Some(Arc::new(SecretBuffer::from_vec(client.key_pem))),
    };
    let result = provider(addr, Some(accepted_identity))
        .encrypt_batch(&ctx(), &[pt()])
        .await
        .unwrap();
    assert_eq!(result[0].data, vec![0x31; UNIT]);
}

#[tokio::test]
async fn incomplete_identity_and_tls_on_plain_ws_are_configuration_errors() {
    let missing_key = provider(
        "127.0.0.1:9".parse().unwrap(),
        Some(WsTlsOptions {
            client_cert_pem: Some(b"certificate".to_vec()),
            ..Default::default()
        }),
    )
    .encrypt_batch(&ctx(), &[pt()])
    .await
    .unwrap_err();
    assert_eq!(missing_key.class(), ErrorClass::ProviderFatal);

    let p = WsCryptoProvider::new(WsProviderSpec {
        url: "ws://127.0.0.1:9".into(),
        capabilities: caps(),
        timeout: Duration::from_millis(100),
        max_frame_bytes: 1024,
        tls: Some(WsTlsOptions::default()),
    });
    assert_eq!(
        p.encrypt_batch(&ctx(), &[pt()]).await.unwrap_err().class(),
        ErrorClass::ProviderFatal
    );
}

/// A plaintext `ws://` endpoint carries block plaintext in clear, so the
/// provider refuses one whose host is not loopback itself, as the gRPC
/// provider does, whoever built it: configuration validation is not the
/// only caller of the public constructors. `new` cannot refuse, so every
/// request of such a provider fails before any I/O.
#[tokio::test]
async fn plaintext_ws_to_a_host_that_is_not_loopback_is_refused() {
    let spec = |url: &str| WsProviderSpec {
        url: url.into(),
        capabilities: caps(),
        timeout: Duration::from_millis(100),
        max_frame_bytes: 1024,
        tls: None,
    };
    for url in [
        "ws://192.0.2.7:9/crypto",
        "WS://crypto.example/crypto",
        "ws://[2001:db8::1]:9/",
        "ws://localhost.example:9/",
        "ws://10.0.0.1/",
    ] {
        let message = match WsCryptoProvider::new_checked(spec(url)) {
            Ok(_) => panic!("{url}: plaintext to a host that is not loopback was accepted"),
            Err(error) => {
                assert_eq!(error.class(), ErrorClass::ProviderFatal, "{url}: {error:?}");
                error.to_string()
            }
        };
        assert!(message.contains("only on loopback"), "{url}: {message}");
        let error = WsCryptoProvider::new(spec(url))
            .encrypt_batch(&ctx(), &[pt()])
            .await
            .unwrap_err();
        assert_eq!(error.class(), ErrorClass::ProviderFatal, "{url}: {error:?}");
    }
    for url in [
        "ws://127.0.0.1:9/",
        "ws://127.0.0.7:9/",
        "ws://localhost:9/",
        "ws://LocalHost:9/",
        "ws://[::1]:9/",
        "wss://192.0.2.7:9/",
        "wss://crypto.example/",
    ] {
        assert!(
            WsCryptoProvider::new_checked(spec(url)).is_ok(),
            "{url}: refused"
        );
    }
}

/// Certificate validity is rustls's own check: no transport installs a
/// verifier or a time provider of its own. A server certificate from a
/// trusted CA that has expired or is not valid yet is an endpoint failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_certificate_outside_its_validity_period_is_endpoint_fatal() {
    for (server, why) in [
        (expired(TLS_HOST), "expired"),
        (not_yet_valid(TLS_HOST), "not valid yet"),
    ] {
        let ca_pem = server.cert_pem.clone();
        let addr = wss_server(server, None, "/").await;
        let error = provider(
            addr,
            Some(WsTlsOptions {
                ca_pem: Some(ca_pem),
                ..Default::default()
            }),
        )
        .encrypt_batch(&ctx(), &[pt()])
        .await
        .unwrap_err();
        assert_eq!(error.class(), ErrorClass::EndpointFatal, "{why}: {error:?}");
        assert!(error.is_not_sent(), "{why}: {error:?}");
    }
}

/// The server (TLS 1.2, where the refusal ends the handshake) refuses an
/// expired client certificate it would otherwise trust.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_client_certificate_is_refused_as_an_endpoint_failure() {
    let client = expired("maki-client");
    let client_ca = client.cert_der.clone();
    let server = identity(TLS_HOST);
    let ca_pem = server.cert_pem.clone();
    let addr = wss_server(server, Some(client_ca), "/").await;
    let error = provider(
        addr,
        Some(WsTlsOptions {
            ca_pem: Some(ca_pem),
            client_cert_pem: Some(client.cert_pem),
            client_key_pem: Some(Arc::new(SecretBuffer::from_vec(client.key_pem))),
        }),
    )
    .encrypt_batch(&ctx(), &[pt()])
    .await
    .unwrap_err();
    assert_eq!(error.class(), ErrorClass::EndpointFatal, "{error:?}");
    assert!(error.is_not_sent(), "{error:?}");
}
