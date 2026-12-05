//! Phase 8 — TLS: CA trust, SAN verification, mTLS (SPEC §50).

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls;

use maki_crypto::{CryptoContext, CryptoProvider, ErrorClass, PlaintextUnit, SecretBuffer};
use maki_crypto_http::{
    BodySpec, FieldSource, HttpCryptoProvider, HttpProviderSpec, OpSpec, PayloadEncoding, RespKind,
    RespSpec, TlsSpec,
};

const UNIT: usize = 128;

fn ctx() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0x99),
        format_version: 1,
        crypto_compatibility_id: "vendor-profile-v1".to_string(),
    }
}

fn caps() -> maki_crypto::CryptoCapabilities {
    maki_crypto::CryptoCapabilities {
        provider_id: "remote-https-test".to_string(),
        crypto_compatibility_id: "vendor-profile-v1".to_string(),
        supported_plaintext_sizes: vec![UNIT as u32],
        max_ciphertext_size: UNIT as u32,
        stateless: true,
        retry_safe: true,
        batch: Default::default(),
        integrity: maki_crypto::Capability::Absent,
        context_binding: maki_crypto::Capability::Absent,
        replay_protection: maki_crypto::Capability::Absent,
    }
}

fn op() -> OpSpec {
    OpSpec {
        method: "POST".to_string(),
        path: "/op".to_string(),
        headers: vec![],
        query: vec![],
        body: BodySpec::Json {
            fields: vec![(
                "/data".to_string(),
                FieldSource::Payload(PayloadEncoding::Base64),
            )],
            items_path: None,
            item_fields: vec![],
        },
        response: RespSpec {
            kind: RespKind::Json,
            data_path: Some("/result".to_string()),
            encoding: PayloadEncoding::Base64,
            items_path: None,
            item_index_path: None,
        },
    }
}

fn install_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    });
}

/// A self-signed certificate for `san` that is valid only from `not_before`
/// to `not_after` (year, month, day); rcgen's default runs to the year 4096.
fn certificate_valid(
    san: &str,
    not_before: (i32, u8, u8),
    not_after: (i32, u8, u8),
) -> rcgen::CertifiedKey {
    let mut params = rcgen::CertificateParams::new(vec![san.to_string()]).unwrap();
    params.not_before = rcgen::date_time_ymd(not_before.0, not_before.1, not_before.2);
    params.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    rcgen::CertifiedKey { cert, key_pair }
}

fn expired(san: &str) -> rcgen::CertifiedKey {
    certificate_valid(san, (1990, 1, 1), (2000, 1, 1))
}

fn not_yet_valid(san: &str) -> rcgen::CertifiedKey {
    certificate_valid(san, (2999, 1, 1), (3000, 1, 1))
}

/// Minimal HTTPS xor server; optionally requires a client certificate.
async fn tls_server(
    san: &str,
    require_client_cert_from: Option<&rcgen::CertifiedKey>,
) -> (std::net::SocketAddr, String /* server cert pem */) {
    let server_cert = rcgen::generate_simple_self_signed(vec![san.to_string()]).unwrap();
    tls_server_with(server_cert, require_client_cert_from, rustls::ALL_VERSIONS).await
}

/// [`tls_server`] presenting `server_cert` and speaking only `versions`.
async fn tls_server_with(
    server_cert: rcgen::CertifiedKey,
    require_client_cert_from: Option<&rcgen::CertifiedKey>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> (std::net::SocketAddr, String /* server cert pem */) {
    install_crypto_provider();
    let cert_der = server_cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(server_cert.key_pair.serialize_der());

    let builder = rustls::ServerConfig::builder_with_protocol_versions(versions);
    let config = match require_client_cert_from {
        None => builder.with_no_client_auth(),
        Some(client_ca) => {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(client_ca.cert.der().clone()).unwrap();
            builder.with_client_cert_verifier(
                rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
                    .build()
                    .unwrap(),
            )
        }
    }
    .with_single_cert(vec![cert_der], key_der.into())
    .unwrap();

    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let pem = server_cert.cert.pem();

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    return;
                };
                // Read one request (headers + content-length body).
                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    buf.push(byte[0]);
                    if buf.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let len: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse().unwrap_or(0))
                    })
                    .unwrap_or(0);
                let mut body = vec![0u8; len];
                if len > 0 && stream.read_exact(&mut body).await.is_err() {
                    return;
                }
                let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or(json!({}));
                let data = v
                    .pointer("/data")
                    .and_then(|d| d.as_str())
                    .unwrap_or_default();
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(data)
                    .unwrap_or_default();
                let xored: Vec<u8> = decoded.iter().map(|b| b ^ 0x77).collect();
                let response_body = serde_json::to_vec(&json!({
                    "result": base64::engine::general_purpose::STANDARD.encode(xored)
                }))
                .unwrap();
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    response_body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&response_body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, pem)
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

/// An HTTPS listener (TLS 1.3, as [`tls_server`] negotiates) that requires a
/// client certificate issued by `client_ca` and accepts one connection, which
/// its acceptor must refuse. The handle yields the rustls error the refusal
/// ended with: the test sees that the server was reached and why it refused.
async fn refusing_mtls_server(
    client_ca: &rcgen::CertifiedKey,
) -> (
    std::net::SocketAddr,
    String, /* server cert pem */
    tokio::task::JoinHandle<rustls::Error>,
) {
    install_crypto_provider();
    let server_cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(server_cert.key_pair.serialize_der());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(client_ca.cert.der().clone()).unwrap();
    let config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(
            rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
                .build()
                .unwrap(),
        )
        .with_single_cert(vec![server_cert.cert.der().clone()], key_der.into())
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
    (addr, server_cert.cert.pem(), refusal)
}

fn provider(url: &str, tls: TlsSpec) -> HttpCryptoProvider {
    HttpCryptoProvider::new(HttpProviderSpec {
        base_url: url.to_string(),
        encrypt: op(),
        decrypt: op(),
        capabilities: caps(),
        timeout: Duration::from_secs(5),
        max_response_bytes: 1 << 20,
        tls: Some(tls),
    })
    .unwrap()
}

fn pt() -> PlaintextUnit {
    PlaintextUnit {
        unit_index: 1,
        data: SecretBuffer::from_slice(&[0x11; UNIT]),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_ca_is_trusted_and_roundtrip_works() {
    let (addr, cert_pem) = tls_server("localhost", None).await;
    let p = provider(
        &format!("https://localhost:{}", addr.port()),
        TlsSpec {
            ca_pem: Some(cert_pem.into_bytes()),
            identity_pem: None,
        },
    );
    let cts = p.encrypt_batch(&ctx(), &[pt()]).await.unwrap();
    assert_eq!(cts[0].data, vec![0x11 ^ 0x77; UNIT]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn untrusted_ca_is_rejected() {
    let (addr, _cert_pem) = tls_server("localhost", None).await;
    // No custom CA installed: the self-signed server must be rejected.
    let p = provider(
        &format!("https://localhost:{}", addr.port()),
        TlsSpec::default(),
    );
    let err = p.encrypt_batch(&ctx(), &[pt()]).await.unwrap_err();
    assert_eq!(err.class(), ErrorClass::EndpointFatal, "{err:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn san_mismatch_is_rejected() {
    // Certificate for a different name; we connect via localhost.
    let (addr, cert_pem) = tls_server("wrong-host.invalid", None).await;
    let p = provider(
        &format!("https://localhost:{}", addr.port()),
        TlsSpec {
            ca_pem: Some(cert_pem.into_bytes()),
            identity_pem: None,
        },
    );
    let err = p.encrypt_batch(&ctx(), &[pt()]).await.unwrap_err();
    assert_eq!(err.class(), ErrorClass::EndpointFatal, "{err:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_requires_and_accepts_client_identity() {
    let client_identity = rcgen::generate_simple_self_signed(vec!["maki-client".into()]).unwrap();
    let identity_pem = |identity: &rcgen::CertifiedKey| {
        format!(
            "{}{}",
            identity.key_pair.serialize_pem(),
            identity.cert.pem()
        )
    };

    // Without a client certificate, and with one from a CA the server does
    // not trust: refused. Under TLS 1.3 the server refuses after the client
    // has finished its side of the handshake and written the request, so the
    // call sees the server's alert (an endpoint failure) or, when the
    // connection ends before the alert is read, a cancelled request
    // (retryable); both occur. Either way the request counts as sent.
    let stranger = issued_by_another_ca();
    for (identity, refusal, alert) in [
        (
            None,
            rustls::Error::NoCertificatesPresented,
            rustls::AlertDescription::CertificateRequired,
        ),
        (
            Some(identity_pem(&stranger)),
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
            rustls::AlertDescription::UnknownCA,
        ),
    ] {
        let (addr, cert_pem, server) = refusing_mtls_server(&client_identity).await;
        let p = provider(
            &format!("https://{addr}"),
            TlsSpec {
                ca_pem: Some(cert_pem.into_bytes()),
                identity_pem: identity.map(String::into_bytes),
            },
        );
        let err = p.encrypt_batch(&ctx(), &[pt()]).await.unwrap_err();
        let refused = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("the server was never reached");
        assert_eq!(refused.unwrap(), refusal);
        match err.class() {
            ErrorClass::EndpointFatal => assert!(
                err.to_string().ends_with(&format!(
                    "TLS authentication or protocol failure: received fatal alert: {alert:?}"
                )),
                "{refusal:?}: {err}"
            ),
            ErrorClass::Retryable => assert!(
                err.to_string().starts_with("retryable: transport error: "),
                "{refusal:?}: {err}"
            ),
            _ => panic!("{refusal:?}: {err:?}"),
        }
        assert!(!err.is_not_sent(), "{refusal:?}: {err:?}");
    }

    // With the client identity: works.
    let (addr, cert_pem) = tls_server("localhost", Some(&client_identity)).await;
    let url = format!("https://localhost:{}", addr.port());
    let p = provider(
        &url,
        TlsSpec {
            ca_pem: Some(cert_pem.into_bytes()),
            identity_pem: Some(identity_pem(&client_identity).into_bytes()),
        },
    );
    let cts = p.encrypt_batch(&ctx(), &[pt()]).await.unwrap();
    assert_eq!(cts[0].data, vec![0x11 ^ 0x77; UNIT]);
}

/// Certificate validity is rustls's own check: no transport installs a
/// verifier or a time provider of its own. A server certificate from a
/// trusted CA that has expired or is not valid yet is an endpoint failure
/// that says which.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_certificate_outside_its_validity_period_is_endpoint_fatal() {
    for (certificate, why) in [
        (expired("127.0.0.1"), "expired"),
        (not_yet_valid("127.0.0.1"), "not valid yet"),
    ] {
        let ca_pem = certificate.cert.pem().into_bytes();
        let (addr, _) = tls_server_with(certificate, None, rustls::ALL_VERSIONS).await;
        let p = provider(
            &format!("https://{addr}"),
            TlsSpec {
                ca_pem: Some(ca_pem),
                identity_pem: None,
            },
        );
        let err = p.encrypt_batch(&ctx(), &[pt()]).await.unwrap_err();
        assert_eq!(err.class(), ErrorClass::EndpointFatal, "{why}: {err:?}");
        assert!(err.is_not_sent(), "{why}: {err:?}");
        assert!(
            err.to_string()
                .ends_with(&format!("invalid peer certificate: {why}")),
            "{why}: {err}"
        );
    }
}

/// The server refuses an expired client certificate it would otherwise
/// trust. The server speaks TLS 1.2, where the refusal ends the handshake.
/// Under TLS 1.3 its alert arrives after the client has finished its side of
/// the handshake and races the request's dispatch: it reaches the call
/// either as this alert or as a cancelled request (`Retryable`), so it pins
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_client_certificate_is_refused_as_an_endpoint_failure() {
    let client_identity = expired("maki-client");
    let server_cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let (addr, cert_pem) = tls_server_with(
        server_cert,
        Some(&client_identity),
        &[&rustls::version::TLS12],
    )
    .await;
    let identity_pem = format!(
        "{}{}",
        client_identity.key_pair.serialize_pem(),
        client_identity.cert.pem()
    );
    let p = provider(
        &format!("https://{addr}"),
        TlsSpec {
            ca_pem: Some(cert_pem.into_bytes()),
            identity_pem: Some(identity_pem.into_bytes()),
        },
    );
    let err = p.encrypt_batch(&ctx(), &[pt()]).await.unwrap_err();
    assert_eq!(err.class(), ErrorClass::EndpointFatal, "{err:?}");
    assert!(err.is_not_sent(), "{err:?}");
    assert!(
        err.to_string()
            .ends_with("received fatal alert: CertificateExpired"),
        "{err}"
    );
}
