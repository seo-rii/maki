//! A resumed TLS 1.3 handshake restores the certificate chain that the
//! session's full handshake verified and calls no verifier, so neither the
//! chain's validity period nor its trust is looked at again. Both sides keep
//! resumption (a full handshake for every RPC would add two signatures to
//! each FLUSH) and verify the restored chain at the current time, so a
//! certificate past its notAfter stops authenticating at its expiry, not at
//! the next restart of the client or the frontend.

use super::*;
use crate::witness_tls;
use rustls::pki_types::UnixTime;
use rustls::time_provider::TimeProvider;
use std::sync::atomic::AtomicU64;

/// 2030-01-01T00:00:00Z, the notAfter of an expiring certificate.
const EXPIRY: u64 = 1_893_456_000;

#[derive(Debug)]
struct ManualTime(AtomicU64);

impl ManualTime {
    fn set(&self, seconds: u64) {
        self.0.store(seconds, Ordering::SeqCst);
    }
}

impl TimeProvider for ManualTime {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(
            self.0.load(Ordering::SeqCst),
        )))
    }
}

/// A self-signed certificate valid from 2020 until [`EXPIRY`], or until 2040.
fn certificate(name: &str, expires: bool) -> rcgen::CertifiedKey {
    let mut params = rcgen::CertificateParams::new(vec![name.into()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = if expires {
        rcgen::date_time_ymd(2030, 1, 1)
    } else {
        rcgen::date_time_ymd(2040, 1, 1)
    };
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    rcgen::CertifiedKey { cert, key_pair }
}

/// A serving frontend and a writer client that read one manual clock, set
/// to a minute before [`EXPIRY`].
struct Witness {
    _dir: tempfile::TempDir,
    client: Client,
    logs: std::sync::mpsc::Receiver<String>,
    time: Arc<ManualTime>,
}

impl Witness {
    fn new(client_expires: bool, server_expires: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let server_cert = certificate("localhost", server_expires);
        let client_cert = certificate("alice", client_expires);
        let server_tls =
            witness_tls::write(dir.path(), "server", &server_cert, &client_cert.cert.pem());
        let client_tls =
            witness_tls::write(dir.path(), "client", &client_cert, &server_cert.cert.pem());
        let time = Arc::new(ManualTime(AtomicU64::new(EXPIRY - 60)));
        let server = Arc::new(
            Server::with_time(
                ServerOptions {
                    tls: server_tls,
                    principals: vec![Principal {
                        certificate_sha256: certificate_fingerprint(client_cert.cert.der()),
                        role: Role::Writer,
                    }],
                    timeout_ms: 20_000,
                    max_connections: 2,
                },
                time.clone(),
            )
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handler: Arc<Handler> = Arc::new(|_, _, _| Ok(serde_json::Value::from("answer")));
        let (sent, logs) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            // The two calls, the resumption check and the final call.
            for socket in listener.incoming().take(4) {
                let (_, log) = super::server_tests::logged(|| {
                    server.handle_connection(socket.unwrap(), handler.as_ref())
                });
                if sent.send(log).is_err() {
                    break;
                }
            }
        });
        let client = Client::with_tls(
            ClientOptions {
                address,
                server_name: "localhost".into(),
                timeout_ms: 20_000,
                tls: client_tls,
            },
            |files| Client::tls_config_at(files, time.clone()),
        )
        .unwrap();
        Self {
            _dir: dir,
            client,
            logs,
            time,
        }
    }

    fn call(&self) -> io::Result<serde_json::Value> {
        self.client.call(&"inspect")
    }

    /// Whether the client's next handshake resumes a session. It spends one
    /// of the client's tickets and sends no request.
    fn resumes(&self) -> bool {
        let mut socket = TcpStream::connect(self.client.address).unwrap();
        let mut connection = rustls::ClientConnection::new(
            self.client.tls.config.clone(),
            self.client.server_name.clone(),
        )
        .unwrap();
        while connection.is_handshaking() {
            connection.complete_io(&mut socket).unwrap();
        }
        connection.handshake_kind() == Some(rustls::HandshakeKind::Resumed)
    }
}

#[test]
fn a_client_certificate_stops_authenticating_at_its_expiry_on_a_resumed_session() {
    let witness = Witness::new(true, false);
    assert_eq!(witness.call().unwrap(), "answer");
    assert!(witness.resumes(), "the client did not resume its session");
    // Before its expiry a resumed session still authenticates the writer.
    witness.time.set(EXPIRY - 30);
    assert_eq!(witness.call().unwrap(), "answer");
    witness.time.set(EXPIRY + 60);
    let error = witness.call().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
    let log = witness.logs.iter().last().unwrap();
    assert!(
        log.contains("resumed client certificate chain no longer verifies"),
        "{log}"
    );
    assert!(!log.contains("allow-list"), "{log}");
}

#[test]
fn a_server_certificate_stops_authenticating_at_its_expiry_on_a_resumed_session() {
    let witness = Witness::new(false, true);
    assert_eq!(witness.call().unwrap(), "answer");
    assert!(witness.resumes(), "the client did not resume its session");
    witness.time.set(EXPIRY - 30);
    assert_eq!(witness.call().unwrap(), "answer");
    witness.time.set(EXPIRY + 60);
    let error = witness.call().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
}
