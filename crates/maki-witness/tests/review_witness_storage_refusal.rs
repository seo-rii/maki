//! A failure of the witness's own state directory is an outage, never the
//! authority's verdict. The local store reads `remote.state` again before
//! every request, and `FileBacking` refuses a state file with a second hard
//! link (what a backup's `cp -al` or rsnapshot of the directory adds) as
//! `InvalidInput`, the kind of a rejected request; an EACCES or EPERM (an
//! SELinux denial, a file re-owned by configuration management) is
//! `PermissionDenied`, the kind of a denial. The server answered such a
//! failure by its kind, so the client took it as final and the daemon's
//! remote session stopped for good, although the record never changed and
//! the store served the next request normally. It must refuse only the
//! operations that met it.
#![cfg(unix)]

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use maki_backing::remote_witness::{Action, Request, Role, Rpc, StateStore};
use maki_backing::{Backing, RollbackBacking};
use maki_witness::{Client, ClientOptions, Principal, Server, ServerOptions, TlsFiles};

struct Service {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Service {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.address);
        self.worker.take().unwrap().join().unwrap();
    }
}

struct Fixture {
    directory: tempfile::TempDir,
    client: TlsFiles,
    server: TlsFiles,
    fingerprint: String,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let server = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let writer = rcgen::generate_simple_self_signed(vec!["writer".into()]).unwrap();
        let save = |name: &str, key: &rcgen::CertifiedKey, ca: String| {
            let tls = TlsFiles {
                ca_file: directory.path().join(format!("{name}.ca")),
                cert_file: directory.path().join(format!("{name}.cert")),
                key_file: directory.path().join(format!("{name}.key")),
            };
            std::fs::write(&tls.ca_file, ca).unwrap();
            std::fs::write(&tls.cert_file, key.cert.pem()).unwrap();
            std::fs::write(&tls.key_file, key.key_pair.serialize_pem()).unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tls.key_file, std::fs::Permissions::from_mode(0o600))
                .unwrap();
            tls
        };
        let client = save("writer", &writer, server.cert.pem());
        let files = save("server", &server, writer.cert.pem());
        Self {
            directory,
            client,
            server: files,
            fingerprint: maki_witness::certificate_fingerprint(writer.cert.der()),
        }
    }

    fn service(&self) -> Service {
        let server = Server::new(ServerOptions {
            tls: self.server.clone(),
            principals: vec![Principal {
                certificate_sha256: self.fingerprint.clone(),
                role: Role::Writer,
            }],
            timeout_ms: 2000,
            max_connections: 8,
        })
        .unwrap();
        let handler =
            maki_witness::state_handler(StateStore::create(&self.authority(), [1; 16]).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let worker = std::thread::spawn(move || {
            for socket in listener.incoming() {
                if stopped.load(Ordering::SeqCst) {
                    break;
                }
                let _ = server.handle_connection(socket.unwrap(), handler.as_ref());
            }
        });
        Service {
            address,
            stop,
            worker: Some(worker),
        }
    }

    fn authority(&self) -> PathBuf {
        self.directory.path().join("authority")
    }

    fn options(&self, address: SocketAddr) -> ClientOptions {
        ClientOptions {
            address,
            server_name: "localhost".into(),
            timeout_ms: 2000,
            tls: self.client.clone(),
        }
    }
}

fn inspect() -> Request {
    Request {
        authorization: None,
        operation_id: *uuid::Uuid::new_v4().as_bytes(),
        expected: None,
        action: Action::Inspect,
    }
}

/// The kinds the witness callers treat as a final answer from the authority.
fn final_answer(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::PermissionDenied
            | io::ErrorKind::InvalidData
            | io::ErrorKind::InvalidInput
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::NotFound
    )
}

#[test]
fn a_hard_link_to_the_served_state_refuses_operations_without_stopping_the_session() {
    let f = Fixture::new();
    let service = f.service();
    let client: Arc<dyn Rpc> = Arc::new(Client::new(f.options(service.address)).unwrap());
    let root = tempfile::tempdir().unwrap();
    let backing = RollbackBacking::create_remote(root.path(), client.clone(), 32 * 4096).unwrap();
    let file = backing.open("payload", true).unwrap();
    file.write_at(0, b"before").unwrap();
    file.sync_data().unwrap();
    backing.check_freshness().unwrap();

    let backup = f.directory.path().join("backup.state");
    std::fs::hard_link(f.authority().join("remote.state"), &backup).unwrap();
    let errors = [
        client.call(&inspect()).unwrap_err(),
        backing.check_freshness().unwrap_err(),
    ];
    for error in &errors {
        assert!(
            !final_answer(error.kind()),
            "the state directory's own refusal was reported as the witness's final answer: \
             {error:?}"
        );
    }
    assert_eq!(backing.session_stopped(), None);

    std::fs::remove_file(&backup).unwrap();
    client.call(&inspect()).unwrap();
    backing
        .check_freshness()
        .expect("a state directory failure stopped the remote session");
    file.write_at(0, b"after!").unwrap();
    file.sync_data().unwrap();
    let mut bytes = [0; 6];
    file.read_at(0, &mut bytes).unwrap();
    assert_eq!(&bytes, b"after!");
}
