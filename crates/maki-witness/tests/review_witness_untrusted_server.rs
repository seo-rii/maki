//! A frontend whose server certificate the writer cannot verify (its CA
//! bundle does not name the issuer, or the certificate does not name the
//! configured `server_name`) fails the client's side of the TLS handshake.
//! The client reports that as `InvalidData`, a final answer, as the
//! frontend's etcd client does for its backend
//! (`certificate_authentication_failure_does_not_try_another_backend` in
//! `etcd_ha.rs`): failover does not try another frontend and a remote
//! rollback session stops. Nothing pinned this direction: the one test of a
//! rejected server certificate (`transport.rs`) asserted only that the call
//! failed, which a timeout or a refused connection does too.
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use maki_backing::remote_witness::{Action, Request, Role, Rpc, StateStore};
use maki_witness::failover::FailoverClient;
use maki_witness::{
    certificate_fingerprint, Client, ClientOptions, Handler, Principal, Server, ServerOptions,
    TlsFiles,
};

const IDENTITY: [u8; 16] = [7; 16];

/// The certificate a frontend presents.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Presents {
    /// Issued for `localhost` by a certificate the writer trusts.
    Trusted,
    /// Issued for `localhost` by a certificate the writer does not trust
    /// (one with the same subject name, so rustls reports a bad signature).
    UnknownIssuer,
    /// Trusted by the writer, but issued for another name.
    OtherName,
}

const REJECTED: [Presents; 2] = [Presents::UnknownIssuer, Presents::OtherName];

fn save(dir: &Path, name: &str, key: &rcgen::CertifiedKey, ca: &str) -> TlsFiles {
    let tls = TlsFiles {
        ca_file: dir.join(format!("{name}.ca.pem")),
        cert_file: dir.join(format!("{name}.cert.pem")),
        key_file: dir.join(format!("{name}.key.pem")),
    };
    std::fs::write(&tls.ca_file, ca).unwrap();
    std::fs::write(&tls.cert_file, key.cert.pem()).unwrap();
    std::fs::write(&tls.key_file, key.key_pair.serialize_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tls.key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    tls
}

struct Fixture {
    directory: tempfile::TempDir,
    trusted: TlsFiles,
    unknown_issuer: TlsFiles,
    other_name: TlsFiles,
    writer: TlsFiles,
    writer_fingerprint: String,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let trusted = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let unknown = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let other = rcgen::generate_simple_self_signed(vec!["other.invalid".into()]).unwrap();
        let writer = rcgen::generate_simple_self_signed(vec!["writer".into()]).unwrap();
        // The writer trusts the certificates of two frontends, one of which
        // was issued for another name, and never the third.
        let writer_ca = format!("{}{}", trusted.cert.pem(), other.cert.pem());
        let frontend_ca = writer.cert.pem();
        Self {
            trusted: save(directory.path(), "trusted", &trusted, &frontend_ca),
            unknown_issuer: save(directory.path(), "unknown", &unknown, &frontend_ca),
            other_name: save(directory.path(), "other", &other, &frontend_ca),
            writer: save(directory.path(), "writer", &writer, &writer_ca),
            writer_fingerprint: certificate_fingerprint(writer.cert.der()),
            directory,
        }
    }

    fn server(&self, presents: Presents) -> Server {
        Server::new(ServerOptions {
            tls: match presents {
                Presents::Trusted => self.trusted.clone(),
                Presents::UnknownIssuer => self.unknown_issuer.clone(),
                Presents::OtherName => self.other_name.clone(),
            },
            principals: vec![Principal {
                certificate_sha256: self.writer_fingerprint.clone(),
                role: Role::Writer,
            }],
            timeout_ms: 5_000,
            max_connections: 4,
        })
        .unwrap()
    }

    fn options(&self, address: SocketAddr) -> ClientOptions {
        ClientOptions {
            address,
            server_name: "localhost".into(),
            timeout_ms: 5_000,
            tls: self.writer.clone(),
        }
    }

    /// An authority whose handler counts its calls in `calls`.
    fn state(&self, name: &str, calls: &Arc<AtomicUsize>) -> Arc<Handler> {
        let handler = maki_witness::state_handler(maki_witness::LocalAuthority::from(
            StateStore::create(&self.directory.path().join(name), IDENTITY).unwrap(),
        ));
        let calls = calls.clone();
        Arc::new(move |role, request, deadline| {
            calls.fetch_add(1, Ordering::SeqCst);
            handler(role, request, deadline)
        })
    }
}

/// One frontend address whose certificate can change between connections,
/// as across a restart with a reissued certificate.
struct Service {
    address: SocketAddr,
    accepted: Arc<AtomicUsize>,
    #[cfg(target_os = "linux")]
    presents: Arc<Mutex<Presents>>,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Service {
    fn start(fixture: &Fixture, presents: Presents, handler: Arc<Handler>) -> Self {
        let servers = [
            (Presents::Trusted, fixture.server(Presents::Trusted)),
            (
                Presents::UnknownIssuer,
                fixture.server(Presents::UnknownIssuer),
            ),
            (Presents::OtherName, fixture.server(Presents::OtherName)),
        ];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let presents = Arc::new(Mutex::new(presents));
        let stop = Arc::new(AtomicBool::new(false));
        let worker = std::thread::spawn({
            let (accepted, presents, stop) = (accepted.clone(), presents.clone(), stop.clone());
            move || {
                for socket in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    accepted.fetch_add(1, Ordering::SeqCst);
                    let presents = *presents.lock().unwrap();
                    let (_, server) = servers.iter().find(|(kind, _)| *kind == presents).unwrap();
                    let _ = server.handle_connection(socket.unwrap(), handler.as_ref());
                }
            }
        });
        Self {
            address,
            accepted,
            #[cfg(target_os = "linux")]
            presents,
            stop,
            worker: Some(worker),
        }
    }

    #[cfg(target_os = "linux")]
    fn present(&self, presents: Presents) {
        *self.presents.lock().unwrap() = presents;
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.address);
        self.worker.take().unwrap().join().unwrap();
    }
}

fn inspect() -> Request {
    Request {
        authorization: None,
        operation_id: [9; 16],
        expected: None,
        action: Action::Inspect,
    }
}

/// `error` is the client's rejection of the server certificate: a final
/// `InvalidData` that carries rustls's certificate error, not a timeout or
/// a refused connection.
fn assert_rejected_certificate(error: &io::Error, presents: Presents) {
    assert_eq!(
        error.kind(),
        io::ErrorKind::InvalidData,
        "{presents:?}: {error:?}"
    );
    let rustls_error = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    assert!(
        matches!(rustls_error, Some(rustls::Error::InvalidCertificate(_))),
        "{presents:?}: {error:?}"
    );
}

#[test]
fn a_frontend_certificate_the_writer_rejects_is_a_final_tls_failure() {
    let fixture = Fixture::new();
    let calls = Arc::new(AtomicUsize::new(0));
    for presents in REJECTED {
        let service = Service::start(
            &fixture,
            presents,
            fixture.state(&format!("{presents:?}"), &calls),
        );
        let client = Client::new(fixture.options(service.address)).unwrap();
        let error = Rpc::call(&client, &inspect()).unwrap_err();
        assert_rejected_certificate(&error, presents);
        assert!(maki_backing::remote_witness::is_final_answer(&error));
        assert_eq!(service.accepted(), 1);
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "a rejected frontend was asked"
    );
}

#[test]
fn failover_stops_at_a_frontend_whose_certificate_the_writer_rejects() {
    let fixture = Fixture::new();
    let calls = Arc::new(AtomicUsize::new(0));
    for presents in REJECTED {
        let state = |name: &str| fixture.state(&format!("{presents:?}-{name}"), &calls);
        let rejected = Service::start(&fixture, presents, state("rejected"));
        let trusted = Service::start(&fixture, Presents::Trusted, state("trusted"));
        let client = FailoverClient::new(
            vec![
                fixture.options(rejected.address),
                fixture.options(trusted.address),
            ],
            IDENTITY,
            5_000,
        )
        .unwrap();
        let error = client
            .call(&inspect())
            .expect_err("failover moved past a rejected certificate");
        assert_rejected_certificate(&error, presents);
        assert_eq!(rejected.accepted(), 1);
        assert_eq!(trusted.accepted(), 0, "failover tried another frontend");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

/// A frontend that restarts with a certificate the writer rejects (reissued
/// with the wrong name, or by a CA the writer does not know) ends the
/// running session at its next freshness check, and presenting the trusted
/// certificate again does not resume it.
#[cfg(target_os = "linux")]
#[test]
fn a_rejected_frontend_certificate_stops_the_remote_session() {
    use maki_backing::{Backing, RollbackBacking};

    for presents in REJECTED {
        let fixture = Fixture::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let service = Service::start(&fixture, Presents::Trusted, fixture.state("state", &calls));
        let client: Arc<dyn Rpc> = Arc::new(
            FailoverClient::new(vec![fixture.options(service.address)], IDENTITY, 5_000).unwrap(),
        );
        let root = tempfile::tempdir().unwrap();
        let backing = RollbackBacking::create_remote(root.path(), client, 32 * 4096).unwrap();
        backing.check_freshness().unwrap();

        service.present(presents);
        let error = backing.check_freshness().unwrap_err();
        assert_rejected_certificate(&error, presents);

        service.present(Presents::Trusted);
        let asked = calls.load(Ordering::SeqCst);
        let error = backing
            .check_freshness()
            .expect_err("a session continued after its frontend's certificate was rejected");
        assert!(error.to_string().contains("session stopped"), "{error}");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            asked,
            "a stopped session asked the witness again"
        );
    }
}
