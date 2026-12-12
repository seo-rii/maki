//! Protocol regressions plus a real, disposable three-member quorum gate.

#[path = "support/witness_tls.rs"]
mod witness_tls;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{mpsc, Arc};

use base64::Engine as _;
use maki_backing::remote_witness::{Action, CanonicalState, Request, Role};
use maki_witness::etcd::{EtcdEndpoint, EtcdOptions, EtcdStore};
use maki_witness::TlsFiles;
use serde_json::{json, Value};
use uuid::Uuid;

const IDENTITY: [u8; 16] = [19; 16];
const CLUSTER_ID: u64 = 42;

fn encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn inspect() -> Request {
    Request {
        authorization: None,
        operation_id: [1; 16],
        expected: None,
        action: Action::Inspect,
    }
}

struct Credentials {
    _dir: tempfile::TempDir,
    client: TlsFiles,
    #[cfg(all(unix, feature = "etcd-qualification"))]
    server_files: TlsFiles,
    server: Arc<rustls::ServerConfig>,
}

impl Credentials {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let server = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let client = rcgen::generate_simple_self_signed(vec!["witness-backend".into()]).unwrap();
        let client_files = witness_tls::write(dir.path(), "client", &client, &server.cert.pem());
        #[cfg(all(unix, feature = "etcd-qualification"))]
        let server_files = witness_tls::write(dir.path(), "server", &server, &client.cert.pem());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(client.cert.der().clone()).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .unwrap();
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(client_key(&server)).into(),
        )
        .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            _dir: dir,
            client: client_files,
            #[cfg(all(unix, feature = "etcd-qualification"))]
            server_files,
            server: Arc::new(config),
        }
    }

    fn options(&self, address: SocketAddr) -> EtcdOptions {
        EtcdOptions {
            endpoints: vec![EtcdEndpoint {
                address,
                server_name: "localhost".into(),
            }],
            cluster_id: CLUSTER_ID,
            storage_identity: Uuid::from_bytes(IDENTITY),
            key: "/maki/witness/test".into(),
            timeout_ms: 2000,
            tls: self.client.clone(),
        }
    }
}

fn client_key(cert: &rcgen::CertifiedKey) -> Vec<u8> {
    cert.key_pair.serialize_der()
}

type Gateway = (
    SocketAddr,
    mpsc::Receiver<(String, Value)>,
    std::thread::JoinHandle<()>,
);

/// What the gateway does with one request.
enum Reply {
    /// Answer `200 OK` with this JSON body.
    Answer(Value),
    /// Answer with this status line (code and reason) and these extra
    /// header lines, without a body.
    Status(&'static str, Vec<String>),
    /// Take the request and close the connection without an answer: the
    /// request may have been carried out.
    Lost,
    HoldBody(mpsc::Receiver<()>),
}

impl From<Option<Value>> for Reply {
    fn from(reply: Option<Value>) -> Self {
        reply.map_or(Reply::Lost, Reply::Answer)
    }
}

/// One HTTP request per TLS connection; None commits then loses its reply.
fn gateway<R: Into<Reply>>(credentials: &Credentials, replies: Vec<R>) -> Gateway {
    gateway_connections(
        credentials,
        replies.into_iter().map(|reply| vec![reply]).collect(),
    )
}

fn gateway_connections<R: Into<Reply>>(
    credentials: &Credentials,
    connections: Vec<Vec<R>>,
) -> Gateway {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (requests, worker) = serve(listener, credentials, connections);
    (address, requests, worker)
}

/// Serve `connections` on `listener`, one after another, and then drop the
/// listener (a caller that must see later connection attempts keeps a clone).
fn serve<R: Into<Reply>>(
    listener: TcpListener,
    credentials: &Credentials,
    connections: Vec<Vec<R>>,
) -> (mpsc::Receiver<(String, Value)>, std::thread::JoinHandle<()>) {
    let connections: Vec<Vec<Reply>> = connections
        .into_iter()
        .map(|replies| replies.into_iter().map(Into::into).collect())
        .collect();
    let config = credentials.server.clone();
    let (sender, requests) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        for replies in connections {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            socket
                .set_write_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let conn = rustls::ServerConnection::new(config.clone()).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, socket);
            let mut replies = replies.into_iter().peekable();
            while let Some(reply) = replies.next() {
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    tls.read_exact(&mut byte).unwrap();
                    header.push(byte[0]);
                    assert!(header.len() < 8192);
                }
                let header = String::from_utf8(header).unwrap();
                let length: usize = header
                    .lines()
                    .find_map(|line| {
                        line.split_once(':').and_then(|(name, value)| {
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse().unwrap())
                        })
                    })
                    .unwrap();
                assert!(length < 256 * 1024);
                let mut body = vec![0; length];
                tls.read_exact(&mut body).unwrap();
                sender
                    .send((
                        header.lines().next().unwrap().to_owned(),
                        serde_json::from_slice(&body).unwrap(),
                    ))
                    .unwrap();
                let connection = if replies.peek().is_some() {
                    "keep-alive"
                } else {
                    "close"
                };
                match reply {
                    Reply::Answer(reply) => {
                        let body = serde_json::to_vec(&reply).unwrap();
                        write!(tls, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {connection}\r\n\r\n", body.len()).unwrap();
                        let result = tls.write_all(&body).and_then(|()| tls.flush());
                        if body.len() <= 256 * 1024 {
                            result.unwrap();
                        }
                    }
                    Reply::Status(status, headers) => {
                        write!(tls, "HTTP/1.1 {status}\r\n").unwrap();
                        for header in headers {
                            write!(tls, "{header}\r\n").unwrap();
                        }
                        write!(tls, "Content-Length: 0\r\nConnection: {connection}\r\n\r\n")
                            .unwrap();
                        tls.flush().unwrap();
                    }
                    Reply::Lost => {}
                    Reply::HoldBody(release) => {
                        write!(tls, "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{{").unwrap();
                        tls.flush().unwrap();
                        let _ = release.recv_timeout(std::time::Duration::from_secs(10));
                    }
                }
            }
        }
    });
    (requests, worker)
}

fn range(state: &CanonicalState, revision: u64) -> Value {
    json!({
        "header": {"cluster_id": CLUSTER_ID.to_string(), "revision": revision.to_string()},
        "kvs": [{"key": encode(b"/maki/witness/test"), "value": encode(&state.encode().unwrap()), "mod_revision": revision.to_string()}],
        "count": "1"
    })
}

#[test]
fn a_range_body_deadline_is_reported_as_a_read_timeout() {
    let credentials = Credentials::new();
    let (release, wait) = mpsc::channel();
    let (address, requests, worker) = gateway(&credentials, vec![Reply::HoldBody(wait)]);
    let mut options = credentials.options(address);
    options.timeout_ms = 1500;
    let error = EtcdStore::open(options).err().unwrap();
    release.send(()).unwrap();
    worker.join().unwrap();
    assert!(requests.recv().unwrap().0.contains("/v3/kv/range"));
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut, "{error}");
    assert_eq!(error.to_string(), "etcd range read deadline expired");
}

#[test]
fn sequential_inspects_reuse_a_gateway_connection() {
    let credentials = Credentials::new();
    let state = CanonicalState::initial(IDENTITY).unwrap();
    let claimed = state.apply(Role::Writer, &claim()).unwrap();
    let (address, requests, worker) = gateway_connections(
        &credentials,
        vec![vec![
            Some(range(&state, 1)),
            Some(range(&state, 1)),
            Some(range(&claimed, 2)),
        ]],
    );
    let store = EtcdStore::open(credentials.options(address)).unwrap();
    for expected in [&state, &claimed] {
        assert_eq!(
            store.handle(Role::Writer, &inspect()).unwrap(),
            *expected.record()
        );
    }
    let body = json!({"key": encode(b"/maki/witness/test"), "serializable": false, "limit": "1"});
    assert_eq!(received(&requests, 3), vec![("range", body); 3]);
    worker.join().unwrap();
    assert_eq!(requests.into_iter().count(), 0);
}

/// A gateway's session cache that counts the sessions a client resumed.
#[derive(Debug)]
struct CountedResumptions {
    cache: Arc<rustls::server::ServerSessionMemoryCache>,
    resumed: Arc<std::sync::atomic::AtomicUsize>,
}

impl rustls::server::StoresServerSessions for CountedResumptions {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.cache.put(key, value)
    }
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.cache.get(key)
    }
    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        let value = self.cache.take(key);
        if value.is_some() {
            self.resumed
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        value
    }
    fn can_cache(&self) -> bool {
        true
    }
}

/// A resumed handshake restores the gateway's certificate chain without
/// verifying it again, so a gateway certificate past its notAfter would keep
/// authenticating for as long as the store kept a ticket. The store's
/// connections are pooled, so it verifies the chain on each new one instead.
#[test]
fn a_new_gateway_connection_verifies_the_certificate_again() {
    let mut credentials = Credentials::new();
    let resumed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let gateway_config = Arc::get_mut(&mut credentials.server).unwrap();
    gateway_config.session_storage = Arc::new(CountedResumptions {
        cache: rustls::server::ServerSessionMemoryCache::new(16),
        resumed: resumed.clone(),
    });
    let state = CanonicalState::initial(IDENTITY).unwrap();
    // Each reply closes its connection, so every request connects again.
    let (address, requests, worker) = gateway(&credentials, vec![Some(range(&state, 1)); 3]);
    let store = EtcdStore::open(credentials.options(address)).unwrap();
    for _ in 0..2 {
        assert_eq!(
            store.handle(Role::Writer, &inspect()).unwrap(),
            *state.record()
        );
    }
    worker.join().unwrap();
    assert_eq!(requests.into_iter().count(), 3);
    assert_eq!(resumed.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[test]
fn inspect_checks_preconditions_on_the_linearizable_record() {
    let credentials = Credentials::new();
    let state = CanonicalState::initial(IDENTITY).unwrap();
    let (address, requests, worker) = gateway(&credentials, vec![Some(range(&state, 1)); 4]);
    let store = EtcdStore::open(credentials.options(address)).unwrap();
    let mut request = inspect();
    request.expected = Some(state.record().clone());
    assert_eq!(
        store.handle(Role::Writer, &request).unwrap(),
        *state.record()
    );
    request.expected.as_mut().unwrap().fence += 1;
    assert!(store.handle(Role::Writer, &request).is_err());
    request.expected = None;
    request.authorization =
        Some(maki_backing::remote_witness::SessionAuthorization::from_bytes([1; 32]));
    assert_eq!(
        store.handle(Role::Writer, &request).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    worker.join().unwrap();
    assert!(requests
        .into_iter()
        .all(|(path, _)| path.contains("/v3/kv/range")));
}

#[test]
fn lost_cas_reply_is_resolved_by_exact_role_bound_latest_operation() {
    let credentials = Credentials::new();
    let initial = CanonicalState::initial(IDENTITY).unwrap();
    let request = Request {
        authorization: Some(
            maki_backing::remote_witness::SessionAuthorization::from_bytes([2; 32]),
        ),
        operation_id: [2; 16],
        expected: Some(initial.record().clone()),
        action: Action::Claim,
    };
    let claimed = initial.apply(Role::Writer, &request).unwrap();
    let (address, requests, worker) = gateway(
        &credentials,
        vec![
            Some(range(&initial, 1)),
            Some(range(&initial, 1)),
            None,
            Some(range(&claimed, 2)),
        ],
    );
    let store = EtcdStore::open(credentials.options(address)).unwrap();
    assert_eq!(
        store.handle(Role::Writer, &request).unwrap(),
        *claimed.record()
    );
    worker.join().unwrap();
    let requests: Vec<_> = requests.into_iter().collect();
    assert_eq!(requests.len(), 4);
    for (path, request) in &requests {
        if path.contains("/v3/kv/range") {
            assert_eq!(request["serializable"], false);
            assert_eq!(request["key"], encode(b"/maki/witness/test"));
        }
    }
    let transaction = &requests[2].1;
    assert!(requests[2].0.contains("/v3/kv/txn"));
    assert_eq!(transaction["compare"][0]["target"], "MOD");
    assert_eq!(transaction["compare"][0]["mod_revision"], "1");
    assert_eq!(transaction["compare"][1]["target"], "VALUE");
    assert_eq!(
        transaction["compare"][1]["value"],
        encode(&initial.encode().unwrap())
    );
    assert_eq!(
        transaction["success"][0]["request_put"]["value"],
        encode(&claimed.encode().unwrap())
    );
}

#[test]
fn missing_state_and_wrong_cluster_are_never_initialized_by_open() {
    let credentials = Credentials::new();
    for reply in [
        json!({"header":{"cluster_id": "42"}, "count": "0"}),
        json!({"header":{"cluster_id": "43"}, "count": "0"}),
    ] {
        let expected = if reply["header"]["cluster_id"] == "42" {
            std::io::ErrorKind::NotFound
        } else {
            std::io::ErrorKind::InvalidData
        };
        let (address, requests, worker) = gateway(&credentials, vec![Some(reply)]);
        assert_eq!(
            EtcdStore::open(credentials.options(address))
                .err()
                .unwrap()
                .kind(),
            expected
        );
        worker.join().unwrap();
        assert!(requests.recv().unwrap().0.contains("/v3/kv/range"));
        assert!(requests.try_recv().is_err());
    }
}

#[test]
fn initialization_is_one_create_if_absent_transaction() {
    let credentials = Credentials::new();
    let (address, requests, worker) = gateway(
        &credentials,
        vec![
            Some(json!({"header":{"cluster_id":"42"},"count":"0"})),
            Some(json!({"header":{"cluster_id":"42"},"succeeded":true})),
        ],
    );
    EtcdStore::create(credentials.options(address), IDENTITY).unwrap();
    worker.join().unwrap();
    assert!(requests.recv().unwrap().0.contains("/v3/kv/range"));
    let (path, body) = requests.recv().unwrap();
    assert!(path.contains("/v3/kv/txn"));
    assert_eq!(body["compare"][0]["target"], "VERSION");
    assert_eq!(body["compare"][0]["version"], "0");
    assert!(body["success"][0]["request_put"].get("lease").is_none());
    let initial = CanonicalState::initial(IDENTITY).unwrap();
    assert_eq!(
        body["success"][0]["request_put"]["value"],
        encode(&initial.encode().unwrap())
    );
}

#[test]
fn protobuf_gateway_omits_false_succeeded_on_a_conflicting_transaction() {
    let credentials = Credentials::new();
    let initial = CanonicalState::initial(IDENTITY).unwrap();
    let request = Request {
        authorization: Some(
            maki_backing::remote_witness::SessionAuthorization::from_bytes([2; 32]),
        ),
        operation_id: [2; 16],
        expected: Some(initial.record().clone()),
        action: Action::Claim,
    };
    let mut winner = request.clone();
    winner.operation_id = [3; 16];
    let claimed = initial.apply(Role::Writer, &winner).unwrap();
    let (address, requests, worker) = gateway(
        &credentials,
        vec![
            Some(range(&initial, 1)),
            Some(range(&initial, 1)),
            Some(
                json!({"header":{"cluster_id":"42"},"responses":[{"response_range":range(&claimed, 2)}]}),
            ),
        ],
    );
    let store = EtcdStore::open(credentials.options(address)).unwrap();
    assert_eq!(
        store.handle(Role::Writer, &request).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    worker.join().unwrap();
    assert_eq!(requests.into_iter().count(), 3);
}

#[test]
fn invalid_etcd_configuration_is_rejected_before_connecting() {
    let credentials = Credentials::new();
    let address: SocketAddr = "127.0.0.1:2379".parse().unwrap();
    let base = credentials.options(address);
    let mut cases = Vec::new();
    let mut config = base.clone();
    config.cluster_id = 0;
    cases.push(config);
    let mut config = base.clone();
    config.storage_identity = Uuid::nil();
    cases.push(config);
    let mut config = base.clone();
    config.endpoints.clear();
    cases.push(config);
    let mut config = base.clone();
    config.endpoints = vec![config.endpoints[0].clone(); 9];
    cases.push(config);
    let mut config = base.clone();
    config.endpoints.push(config.endpoints[0].clone());
    cases.push(config);
    let mut config = base.clone();
    config.endpoints[0].address.set_port(0);
    cases.push(config);
    let mut config = base.clone();
    config.endpoints[0].server_name.clear();
    cases.push(config);
    let mut config = base.clone();
    config.endpoints[0].server_name = "localhost/evil".into();
    cases.push(config);
    let mut config = base.clone();
    config.endpoints[0].server_name = "203.0.113.1".into();
    cases.push(config);
    let mut config = base.clone();
    config.timeout_ms = 0;
    cases.push(config);
    let mut config = base.clone();
    config.timeout_ms = 60_001;
    cases.push(config);
    let mut config = base.clone();
    config.key = "/maki/witness/../other".into();
    cases.push(config);
    let mut config = base;
    config.key = format!("/maki/witness/{}", "x".repeat(1024));
    cases.push(config);
    for config in cases {
        assert_eq!(
            EtcdStore::open(config).err().unwrap().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
}

#[test]
fn cluster_identity_config_supports_all_unsigned_etcd_ids_as_decimal_strings() {
    let credentials = Credentials::new();
    let mut value =
        serde_json::to_value(credentials.options("127.0.0.1:2379".parse().unwrap())).unwrap();
    value["cluster_id"] = json!(u64::MAX.to_string());
    let parsed: EtcdOptions = serde_json::from_value(value).unwrap();
    assert_eq!(parsed.cluster_id, u64::MAX);
    assert_eq!(
        serde_json::to_value(parsed).unwrap()["cluster_id"],
        u64::MAX.to_string()
    );
}

#[test]
fn certificate_authentication_failure_does_not_try_another_backend() {
    let credentials = Credentials::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bad_address = listener.local_addr().unwrap();
    let config = credentials.server.clone();
    let worker = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut connection = rustls::ServerConnection::new(config).unwrap();
        assert!(connection.complete_io(&mut socket).is_err());
    });
    let untouched = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut options = credentials.options(bad_address);
    options.timeout_ms = 300;
    options.endpoints[0].server_name = "wrong.invalid".into();
    options.endpoints.push(EtcdEndpoint {
        address: untouched.local_addr().unwrap(),
        server_name: "localhost".into(),
    });
    assert_eq!(
        EtcdStore::open(options).err().unwrap().kind(),
        std::io::ErrorKind::InvalidData
    );
    worker.join().unwrap();
    untouched.set_nonblocking(true).unwrap();
    assert_eq!(
        untouched.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn leased_corrupt_oversized_or_wrong_identity_state_is_never_authority() {
    let credentials = Credentials::new();
    let state = CanonicalState::initial(IDENTITY).unwrap();
    let base = range(&state, 1);
    let mut replies = Vec::new();
    let mut reply = base.clone();
    reply["kvs"][0]["lease"] = json!("7");
    replies.push(reply);
    let mut reply = base.clone();
    reply["kvs"][0]["key"] = json!(encode(b"/maki/witness/other"));
    replies.push(reply);
    let mut reply = base.clone();
    reply["kvs"][0]["mod_revision"] = json!("0");
    replies.push(reply);
    let mut reply = base.clone();
    reply["kvs"][0]["mod_revision"] = json!("18446744073709551615");
    replies.push(reply);
    let mut reply = base.clone();
    reply["header"]["cluster_id"] = json!("042");
    replies.push(reply);
    let mut reply = base.clone();
    reply["kvs"][0]["value"] = json!("a".repeat(90_000));
    replies.push(reply);
    let mut damaged = state.encode().unwrap();
    damaged[9] ^= 1;
    let mut reply = base.clone();
    reply["kvs"][0]["value"] = json!(encode(&damaged));
    replies.push(reply);
    let wrong = CanonicalState::initial([20; 16]).unwrap();
    let mut reply = base.clone();
    reply["kvs"][0]["value"] = json!(encode(&wrong.encode().unwrap()));
    replies.push(reply);
    let mut reply = base;
    reply["more"] = json!(true);
    replies.push(reply);
    for reply in replies {
        let (address, requests, worker) = gateway(&credentials, vec![Some(reply)]);
        assert_eq!(
            EtcdStore::open(credentials.options(address))
                .err()
                .unwrap()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
        worker.join().unwrap();
        assert_eq!(requests.into_iter().count(), 1);
    }
}

#[test]
fn json_response_body_limit_is_enforced_before_large_body_allocation() {
    let credentials = Credentials::new();
    let mut oversized = range(&CanonicalState::initial(IDENTITY).unwrap(), 1);
    oversized["extra"] = json!("x".repeat(270_000));
    let (address, requests, worker) = gateway(&credentials, vec![Some(oversized)]);
    assert_eq!(
        EtcdStore::open(credentials.options(address))
            .err()
            .unwrap()
            .kind(),
        std::io::ErrorKind::InvalidData
    );
    worker.join().unwrap();
    assert_eq!(requests.into_iter().count(), 1);
}

/// Options for one store over these gateways, in this order. The budget is
/// generous: these tests count requests, not time.
fn members(credentials: &Credentials, addresses: &[SocketAddr]) -> EtcdOptions {
    let mut options = credentials.options(addresses[0]);
    options.timeout_ms = 10_000;
    options.endpoints = addresses
        .iter()
        .map(|&address| EtcdEndpoint {
            address,
            server_name: "localhost".into(),
        })
        .collect();
    options
}

/// A listener served by a gateway, kept listening after the gateway is done
/// so that a later connection attempt waits in its queue and can be seen.
fn member<R: Into<Reply>>(
    credentials: &Credentials,
    connections: Vec<Vec<R>>,
) -> (
    TcpListener,
    mpsc::Receiver<(String, Value)>,
    std::thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (requests, worker) = serve(listener.try_clone().unwrap(), credentials, connections);
    (listener, requests, worker)
}

/// Fails if anything connected to `listener` that its gateway did not serve.
fn assert_not_contacted(listener: &TcpListener, what: &str) {
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "{what} was contacted"
    );
}

/// The first `count` requests a gateway received, each as its kind and
/// body. A store that sent fewer fails here rather than leaving the test
/// waiting for its gateway, which still waits for them.
fn received(
    requests: &mpsc::Receiver<(String, Value)>,
    count: usize,
) -> Vec<(&'static str, Value)> {
    (0..count)
        .map(|index| {
            let (line, body) = requests
                .recv_timeout(std::time::Duration::from_secs(30))
                .unwrap_or_else(|_| panic!("request {index} of {count} never arrived"));
            let kind = if line.contains("/v3/kv/range") {
                "range"
            } else if line.contains("/v3/kv/txn") {
                "txn"
            } else {
                panic!("unexpected request {line}")
            };
            (kind, body)
        })
        .collect()
}

/// The kinds of the `count` requests a gateway received.
fn kinds(requests: &mpsc::Receiver<(String, Value)>, count: usize) -> Vec<&'static str> {
    received(requests, count)
        .into_iter()
        .map(|(kind, _)| kind)
        .collect()
}

fn claim() -> Request {
    let initial = CanonicalState::initial(IDENTITY).unwrap();
    Request {
        authorization: Some(
            maki_backing::remote_witness::SessionAuthorization::from_bytes([2; 32]),
        ),
        operation_id: [2; 16],
        expected: Some(initial.record().clone()),
        action: Action::Claim,
    }
}

fn unavailable() -> Reply {
    Reply::Status("503 Service Unavailable", Vec::new())
}

/// An authentication refusal, a request the gateway rejects and a redirect
/// are verdicts that every member would give alike: each is returned with
/// its kind, at open and on a transaction, and no other member is asked.
/// A redirect is never followed either: its target is a member's address.
#[test]
fn final_gateway_answers_keep_their_kind_and_are_not_tried_elsewhere() {
    let credentials = Credentials::new();
    let initial = CanonicalState::initial(IDENTITY).unwrap();
    for (status, kind) in [
        ("401 Unauthorized", std::io::ErrorKind::PermissionDenied),
        ("403 Forbidden", std::io::ErrorKind::PermissionDenied),
        ("400 Bad Request", std::io::ErrorKind::InvalidInput),
        ("307 Temporary Redirect", std::io::ErrorKind::InvalidData),
        ("308 Permanent Redirect", std::io::ErrorKind::InvalidData),
    ] {
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        let other_address = other.local_addr().unwrap();
        let answer = || {
            Reply::Status(
                status,
                vec![format!("Location: https://{other_address}/v3/kv/range")],
            )
        };

        let (first, requests, worker) = member(&credentials, vec![vec![answer()]]);
        let options = members(&credentials, &[first.local_addr().unwrap(), other_address]);
        let error = EtcdStore::open(options.clone()).err().unwrap();
        assert_eq!(error.kind(), kind, "{status} at open");
        assert_eq!(kinds(&requests, 1), ["range"], "{status} at open");
        worker.join().unwrap();
        assert_not_contacted(&first, "the refusing member");

        let (first, requests, worker) = member(
            &credentials,
            vec![
                vec![Reply::Answer(range(&initial, 1))],
                vec![Reply::Answer(range(&initial, 1))],
                vec![answer()],
            ],
        );
        let options = members(&credentials, &[first.local_addr().unwrap(), other_address]);
        let store = EtcdStore::open(options).unwrap();
        let error = store.handle(Role::Writer, &claim()).unwrap_err();
        assert_eq!(error.kind(), kind, "{status} on the transaction");
        assert_eq!(
            kinds(&requests, 3),
            ["range", "range", "txn"],
            "{status} on the transaction"
        );
        worker.join().unwrap();
        assert_not_contacted(&first, "the refusing member");
        assert_not_contacted(&other, "another member");
    }
}

/// A member that cannot serve now, whose gateway answers 503 or whose
/// address refuses connections, is passed over for the next one; the store
/// remembers the member that answered and starts its next call there.
#[test]
fn an_unavailable_member_is_passed_over_and_the_next_call_starts_after_it() {
    let credentials = Credentials::new();
    let state = CanonicalState::initial(IDENTITY).unwrap();

    let (first, first_requests, first_worker) = member(&credentials, vec![vec![unavailable()]]);
    let (second, second_requests, second_worker) =
        member(&credentials, vec![vec![Some(range(&state, 1)); 3]]);
    let store = EtcdStore::open(members(
        &credentials,
        &[first.local_addr().unwrap(), second.local_addr().unwrap()],
    ))
    .unwrap();
    for _ in 0..2 {
        assert_eq!(
            store.handle(Role::Writer, &inspect()).unwrap(),
            *state.record()
        );
    }
    assert_eq!(kinds(&first_requests, 1), ["range"]);
    assert_eq!(kinds(&second_requests, 3), ["range"; 3]);
    first_worker.join().unwrap();
    second_worker.join().unwrap();
    assert_not_contacted(&first, "the unavailable member");
    assert_not_contacted(&second, "the answering member");

    // Bound and never listening, for the whole test: the connect is
    // refused, and a test beside this one cannot be given the port.
    let closed = tokio::net::TcpSocket::new_v4().unwrap();
    closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let (second, second_requests, second_worker) =
        member(&credentials, vec![vec![Some(range(&state, 1)); 2]]);
    let store = EtcdStore::open(members(
        &credentials,
        &[closed.local_addr().unwrap(), second.local_addr().unwrap()],
    ))
    .unwrap();
    assert_eq!(
        store.handle(Role::Writer, &inspect()).unwrap(),
        *state.record()
    );
    assert_eq!(kinds(&second_requests, 2), ["range"; 2]);
    second_worker.join().unwrap();
}

/// A transaction answered with 503 may or may not have been carried out:
/// the store moves to the next member, reads the key there again and,
/// finding it unchanged, sends the identical transaction there. The member
/// that failed it is not asked again.
#[test]
fn an_unanswered_transaction_is_retried_through_a_fresh_range_on_the_next_member() {
    let credentials = Credentials::new();
    let initial = CanonicalState::initial(IDENTITY).unwrap();
    let claimed = initial.apply(Role::Writer, &claim()).unwrap();
    let (first, first_requests, first_worker) = member(
        &credentials,
        vec![
            vec![Reply::Answer(range(&initial, 1))],
            vec![Reply::Answer(range(&initial, 1))],
            vec![unavailable()],
        ],
    );
    let (second, second_requests, second_worker) = member(
        &credentials,
        vec![
            vec![Reply::Answer(range(&initial, 1))],
            vec![Reply::Answer(
                json!({"header":{"cluster_id":"42"},"succeeded":true}),
            )],
        ],
    );
    let store = EtcdStore::open(members(
        &credentials,
        &[first.local_addr().unwrap(), second.local_addr().unwrap()],
    ))
    .unwrap();
    assert_eq!(
        store.handle(Role::Writer, &claim()).unwrap(),
        *claimed.record()
    );
    let first_requests = received(&first_requests, 3);
    let second_requests = received(&second_requests, 2);
    first_worker.join().unwrap();
    second_worker.join().unwrap();
    assert_eq!(first_requests[2].0, "txn");
    assert_eq!(second_requests[0].0, "range");
    assert_eq!(second_requests[1].0, "txn");
    assert_eq!(
        second_requests[1].1, first_requests[2].1,
        "the retried transaction differs from the unanswered one"
    );
    assert_not_contacted(&first, "the member that failed the transaction");
    assert_not_contacted(&second, "the member that committed it");
}

#[test]
fn a_failed_range_after_a_lost_transaction_reports_the_uncertain_outcome() {
    let credentials = Credentials::new();
    let initial = CanonicalState::initial(IDENTITY).unwrap();
    let (release, wait) = mpsc::channel();
    let (address, requests, worker) = gateway(
        &credentials,
        vec![
            Reply::Answer(range(&initial, 1)),
            Reply::Answer(range(&initial, 1)),
            Reply::Lost,
            Reply::HoldBody(wait),
        ],
    );
    let mut options = credentials.options(address);
    options.timeout_ms = 1500;
    let store = EtcdStore::open(options).unwrap();
    let error = store.handle(Role::Writer, &claim()).unwrap_err();
    release.send(()).unwrap();
    assert_eq!(kinds(&requests, 4), ["range", "range", "txn", "range"]);
    worker.join().unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut, "{error}");
    assert_eq!(
        error.to_string(),
        "etcd range read deadline expired. The preceding transaction may have committed"
    );
}

/// When no attempt's transaction is answered, the store gives up after two
/// rounds over the members and two more attempts, alternating between them,
/// and returns the uncertain outcome as an error, never as success, with
/// the kind of an outage rather than of a verdict.
#[test]
fn a_transaction_that_stays_unanswered_returns_the_uncertain_error() {
    let credentials = Credentials::new();
    let initial = CanonicalState::initial(IDENTITY).unwrap();
    let attempt = || vec![vec![Reply::Answer(range(&initial, 1))], vec![unavailable()]];
    // Two members: 2 × 2 + 2 = 6 attempts, starting at the first, which
    // also answers the open.
    let mut first_connections = vec![vec![Reply::Answer(range(&initial, 1))]];
    let mut second_connections = Vec::new();
    for _ in 0..3 {
        first_connections.extend(attempt());
        second_connections.extend(attempt());
    }
    let (first, first_requests, first_worker) = member(&credentials, first_connections);
    let (second, second_requests, second_worker) = member(&credentials, second_connections);
    let store = EtcdStore::open(members(
        &credentials,
        &[first.local_addr().unwrap(), second.local_addr().unwrap()],
    ))
    .unwrap();
    let error = store.handle(Role::Writer, &claim()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::Other, "{error}");
    assert_eq!(
        kinds(&first_requests, 7),
        ["range", "range", "txn", "range", "txn", "range", "txn"]
    );
    assert_eq!(
        kinds(&second_requests, 6),
        ["range", "txn", "range", "txn", "range", "txn"]
    );
    first_worker.join().unwrap();
    second_worker.join().unwrap();
    assert_not_contacted(&first, "the first member after the last attempt");
    assert_not_contacted(&second, "the second member after the last attempt");
}

#[cfg(all(unix, feature = "etcd-qualification"))]
mod quorum {
    use super::*;
    use maki_backing::remote_witness::{namespace, Descriptor, Phase};
    use maki_backing::witness::Anchor;
    use std::net::TcpStream;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    struct PeerProxy {
        address: SocketAddr,
        blocked: Arc<AtomicBool>,
        stop: Arc<AtomicBool>,
        sockets: Arc<Mutex<Vec<TcpStream>>>,
        worker: Option<std::thread::JoinHandle<()>>,
    }

    impl PeerProxy {
        fn new(target: SocketAddr) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let blocked = Arc::new(AtomicBool::new(false));
            let stop = Arc::new(AtomicBool::new(false));
            let sockets = Arc::new(Mutex::new(Vec::new()));
            let proxy_blocked = blocked.clone();
            let proxy_stop = stop.clone();
            let proxy_sockets = sockets.clone();
            let worker = std::thread::spawn(move || {
                let mut forwards = Vec::new();
                while let Ok((incoming, _)) = listener.accept() {
                    if proxy_stop.load(Ordering::SeqCst) {
                        break;
                    }
                    if proxy_blocked.load(Ordering::SeqCst) {
                        continue;
                    }
                    let Ok(outgoing) =
                        TcpStream::connect_timeout(&target, Duration::from_millis(200))
                    else {
                        continue;
                    };
                    // Synchronize cut with registration so no connection escapes
                    // the partition after observing the old permit.
                    let mut sockets = proxy_sockets.lock().unwrap();
                    if proxy_blocked.load(Ordering::SeqCst) {
                        continue;
                    }
                    sockets.push(incoming.try_clone().unwrap());
                    sockets.push(outgoing.try_clone().unwrap());
                    drop(sockets);
                    forwards.push(std::thread::spawn(move || {
                        let mut reader = incoming.try_clone().unwrap();
                        let mut writer = outgoing.try_clone().unwrap();
                        let other = std::thread::spawn(move || {
                            let _ = std::io::copy(&mut reader, &mut writer);
                            let _ = reader.shutdown(std::net::Shutdown::Both);
                            let _ = writer.shutdown(std::net::Shutdown::Both);
                        });
                        let mut reader = outgoing;
                        let mut writer = incoming;
                        let _ = std::io::copy(&mut reader, &mut writer);
                        let _ = reader.shutdown(std::net::Shutdown::Both);
                        let _ = writer.shutdown(std::net::Shutdown::Both);
                        other.join().unwrap();
                    }));
                }
                for forward in forwards {
                    forward.join().unwrap();
                }
            });
            Self {
                address,
                blocked,
                stop,
                sockets,
                worker: Some(worker),
            }
        }

        fn cut(&self) {
            self.blocked.store(true, Ordering::SeqCst);
            let mut sockets = self.sockets.lock().unwrap();
            for socket in sockets.drain(..) {
                let _ = socket.shutdown(std::net::Shutdown::Both);
            }
        }

        fn heal(&self) {
            self.blocked.store(false, Ordering::SeqCst);
        }
    }

    impl Drop for PeerProxy {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            self.cut();
            let _ = TcpStream::connect(self.address);
            if let Some(worker) = self.worker.take() {
                worker.join().unwrap();
            }
        }
    }

    struct Member {
        process: Child,
        address: SocketAddr,
        arguments: Vec<std::ffi::OsString>,
    }

    struct Cluster {
        dir: tempfile::TempDir,
        members: Vec<Member>,
        proxies: Vec<PeerProxy>,
        client: TlsFiles,
        etcdctl: std::path::PathBuf,
        cluster_id: u64,
    }

    fn address() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    }

    impl Cluster {
        fn new() -> Self {
            let binary = std::env::var_os("MAKI_ETCD_BIN")
                .map(std::path::PathBuf::from)
                .expect(
                    "set MAKI_ETCD_BIN to a verified etcd v3.6 binary; this gate must not skip",
                );
            let etcdctl = binary.with_file_name("etcdctl");
            assert!(etcdctl.is_file(), "matching etcdctl binary required");
            let dir = tempfile::tempdir().unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let ca_key = rcgen::KeyPair::generate().unwrap();
            let ca_cert = params.self_signed(&ca_key).unwrap();
            let signed = |name: &str, names: Vec<String>| {
                let mut params = rcgen::CertificateParams::new(names).unwrap();
                params
                    .distinguished_name
                    .push(rcgen::DnType::CommonName, name);
                params.extended_key_usages = vec![
                    rcgen::ExtendedKeyUsagePurpose::ServerAuth,
                    rcgen::ExtendedKeyUsagePurpose::ClientAuth,
                ];
                let key_pair = rcgen::KeyPair::generate().unwrap();
                let cert = params.signed_by(&key_pair, &ca_cert, &ca_key).unwrap();
                rcgen::CertifiedKey { cert, key_pair }
            };
            let client_cert = signed("maki-test-service", vec!["maki-test-service".into()]);
            let client = witness_tls::write(dir.path(), "client", &client_cert, &ca_cert.pem());
            let clients: Vec<_> = (0..3).map(|_| address()).collect();
            let peers: Vec<_> = (0..3).map(|_| address()).collect();
            let proxies: Vec<_> = peers.iter().map(|peer| PeerProxy::new(*peer)).collect();
            let initial_cluster = proxies
                .iter()
                .enumerate()
                .map(|(i, proxy)| format!("node{i}=http://{}", proxy.address))
                .collect::<Vec<_>>()
                .join(",");
            let token = Uuid::new_v4().to_string();
            let mut cluster = Self {
                dir,
                members: Vec::new(),
                proxies,
                client,
                etcdctl,
                cluster_id: 0,
            };
            for i in 0..3 {
                let cert = signed("localhost", vec!["localhost".into(), "127.0.0.1".into()]);
                let tls = witness_tls::write(
                    cluster.dir.path(),
                    &format!("node{i}"),
                    &cert,
                    &ca_cert.pem(),
                );
                let log_path = cluster.dir.path().join(format!("node{i}.log"));
                use std::os::unix::fs::OpenOptionsExt;
                let log = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(log_path)
                    .unwrap();
                let mut command = Command::new(&binary);
                command
                    .arg("--name")
                    .arg(format!("node{i}"))
                    .arg("--data-dir")
                    .arg(cluster.dir.path().join(format!("data{i}")))
                    .arg("--listen-client-urls")
                    .arg(format!("https://{}", clients[i]))
                    .arg("--advertise-client-urls")
                    .arg(format!("https://{}", clients[i]))
                    .arg("--listen-peer-urls")
                    .arg(format!("http://{}", peers[i]))
                    .arg("--initial-advertise-peer-urls")
                    .arg(format!("http://{}", cluster.proxies[i].address))
                    .arg("--initial-cluster")
                    .arg(&initial_cluster)
                    .arg("--initial-cluster-token")
                    .arg(&token)
                    .arg("--initial-cluster-state")
                    .arg("new")
                    .arg("--client-cert-auth")
                    .arg("--trusted-ca-file")
                    .arg(&tls.ca_file)
                    .arg("--cert-file")
                    .arg(&tls.cert_file)
                    .arg("--key-file")
                    .arg(&tls.key_file)
                    .arg("--tls-min-version")
                    .arg("TLS1.3")
                    .arg("--heartbeat-interval")
                    .arg("50")
                    .arg("--election-timeout")
                    .arg("500")
                    .arg("--quota-backend-bytes")
                    .arg("16777216")
                    .arg("--log-level")
                    .arg("warn")
                    .stdin(Stdio::null())
                    .stdout(log.try_clone().unwrap())
                    .stderr(log);
                let arguments = command.get_args().map(std::ffi::OsStr::to_owned).collect();
                let process = command.spawn().unwrap();
                cluster.members.push(Member {
                    process,
                    address: clients[i],
                    arguments,
                });
            }
            cluster.cluster_id = cluster.wait_ready();
            cluster
        }

        fn wait_ready(&mut self) -> u64 {
            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                if let Some(status) = self.status() {
                    if status.len() == 3
                        && status
                            .iter()
                            .all(|row| row["Status"]["leader"].as_u64().is_some_and(|id| id != 0))
                    {
                        return status[0]["Status"]["header"]["cluster_id"]
                            .as_u64()
                            .unwrap();
                    }
                }
                assert!(
                    Instant::now() < deadline,
                    "three-member etcd fixture did not become ready"
                );
                assert!(
                    self.members.iter_mut().all(|member| member
                        .process
                        .try_wait()
                        .unwrap()
                        .is_none()),
                    "etcd fixture member exited during startup"
                );
                // This polling is only process readiness, never a correctness delay.
                std::thread::yield_now();
            }
        }

        fn restart_all(&mut self) {
            for member in &mut self.members {
                let _ = member.process.kill();
                let _ = member.process.wait();
            }
            for (index, member) in self.members.iter_mut().enumerate() {
                let log = std::fs::OpenOptions::new()
                    .append(true)
                    .open(self.dir.path().join(format!("node{index}.log")))
                    .unwrap();
                member.process = Command::new(self.etcdctl.with_file_name("etcd"))
                    .args(&member.arguments)
                    .stdin(Stdio::null())
                    .stdout(log.try_clone().unwrap())
                    .stderr(log)
                    .spawn()
                    .unwrap();
            }
            assert_eq!(
                self.wait_ready(),
                self.cluster_id,
                "restart changed the pinned quorum identity"
            );
        }

        fn config_text(&self, prefix: &str) -> String {
            let header = if prefix.is_empty() {
                String::new()
            } else {
                format!("[{prefix}]\n")
            };
            let nested = if prefix.is_empty() {
                String::new()
            } else {
                format!("{prefix}.")
            };
            let endpoints = self
                .members
                .iter()
                .map(|member| {
                    format!(
                        "[[{nested}endpoints]]\naddress = '{}'\nserver_name = 'localhost'\n",
                        member.address
                    )
                })
                .collect::<String>();
            format!("{header}cluster_id = '{}'\nstorage_identity = '{}'\nkey = '/maki/witness/test'\ntimeout_ms = 5000\n{endpoints}[{nested}tls]\n{}",
                self.cluster_id, Uuid::from_bytes(IDENTITY), tls_text(&self.client))
        }

        fn status(&self) -> Option<Vec<Value>> {
            let endpoints = self
                .members
                .iter()
                .map(|member| format!("https://{}", member.address))
                .collect::<Vec<_>>()
                .join(",");
            let output = Command::new(&self.etcdctl)
                .arg("--endpoints")
                .arg(endpoints)
                .arg("--cacert")
                .arg(&self.client.ca_file)
                .arg("--cert")
                .arg(&self.client.cert_file)
                .arg("--key")
                .arg(&self.client.key_file)
                .arg("--dial-timeout=200ms")
                .arg("--command-timeout=500ms")
                .args(["endpoint", "status", "--write-out=json"])
                .output()
                .unwrap();
            output
                .status
                .success()
                .then(|| serde_json::from_slice(&output.stdout).unwrap())
        }

        fn options(&self) -> EtcdOptions {
            EtcdOptions {
                endpoints: self
                    .members
                    .iter()
                    .map(|member| EtcdEndpoint {
                        address: member.address,
                        server_name: "localhost".into(),
                    })
                    .collect(),
                cluster_id: self.cluster_id,
                storage_identity: Uuid::from_bytes(IDENTITY),
                key: "/maki/witness/test".into(),
                timeout_ms: 5000,
                tls: self.client.clone(),
            }
        }
    }

    impl Drop for Cluster {
        fn drop(&mut self) {
            for member in &mut self.members {
                let _ = member.process.kill();
                let _ = member.process.wait();
            }
        }
    }

    struct Frontend {
        process: Child,
        address: SocketAddr,
        client: maki_witness::Client,
    }

    fn cli_binary() -> std::path::PathBuf {
        std::env::var_os("MAKI_WITNESS_BIN")
            .map(std::path::PathBuf::from)
            .expect("set MAKI_WITNESS_BIN to the built maki-witness CLI for the real frontend gate")
    }

    fn tls_text(files: &TlsFiles) -> String {
        format!(
            "ca_file = {:?}\ncert_file = {:?}\nkey_file = {:?}\n",
            files.ca_file, files.cert_file, files.key_file
        )
    }

    impl Frontend {
        fn new(cluster: &Cluster, credentials: &Credentials) -> Self {
            let binary = cli_binary();
            let address = address();
            let config = cluster
                .dir
                .path()
                .join(format!("frontend-{}.toml", address.port()));
            let text = format!("listen = '{address}'\n[server]\ntimeout_ms = 10000\nmax_connections = 16\n[server.tls]\n{}[[server.principals]]\ncertificate_sha256 = '{}'\nrole = 'writer'\n{}",
                tls_text(&credentials.server_files), maki_witness::certificate_file_fingerprint(&credentials.client.cert_file).unwrap(), cluster.config_text("etcd"));
            std::fs::write(&config, text).unwrap();
            use std::os::unix::fs::OpenOptionsExt;
            let log = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(
                    cluster
                        .dir
                        .path()
                        .join(format!("frontend-{}.log", address.port())),
                )
                .unwrap();
            let process = Command::new(binary)
                .arg("serve")
                .arg(&config)
                .stdin(Stdio::null())
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .unwrap();
            let mut frontend = Self {
                process,
                address,
                client: maki_witness::Client::new(maki_witness::ClientOptions {
                    address,
                    server_name: "localhost".into(),
                    timeout_ms: 8000,
                    tls: credentials.client.clone(),
                })
                .unwrap(),
            };
            let ready = maki_witness::Client::new(maki_witness::ClientOptions {
                address,
                server_name: "localhost".into(),
                timeout_ms: 300,
                tls: credentials.client.clone(),
            })
            .unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                if ready
                    .call::<_, maki_backing::remote_witness::Record>(&inspect())
                    .is_ok()
                {
                    break;
                }
                assert!(
                    frontend.process.try_wait().unwrap().is_none(),
                    "etcd frontend exited before readiness"
                );
                assert!(
                    Instant::now() < deadline,
                    "etcd frontend did not become ready"
                );
                std::thread::yield_now();
            }
            frontend
        }

        fn call(&self, request: &Request) -> std::io::Result<maki_backing::remote_witness::Record> {
            maki_backing::remote_witness::Rpc::call(&self.client, request)
        }
    }

    impl Drop for Frontend {
        fn drop(&mut self) {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }

    #[test]
    #[ignore = "requires verified MAKI_ETCD_BIN, matching etcdctl, and built MAKI_WITNESS_BIN; launches a disposable quorum and two mTLS frontends"]
    fn real_three_member_quorum_cas_leader_failover_and_majority_loss() {
        let mut cluster = Cluster::new();
        let enrollment = cluster.dir.path().join("enroll-etcd.toml");
        std::fs::write(&enrollment, cluster.config_text("")).unwrap();
        let initialize = || {
            Command::new(cli_binary())
                .arg("init-etcd")
                .arg(&enrollment)
                .arg(Uuid::from_bytes(IDENTITY).to_string())
                .output()
                .unwrap()
        };
        let initialized = initialize();
        assert!(
            initialized.status.success(),
            "{}",
            String::from_utf8_lossy(&initialized.stderr)
        );
        let enrolled: maki_backing::remote_witness::Record =
            serde_json::from_slice(&initialized.stdout).unwrap();
        assert_eq!(enrolled.fence, 0);
        assert!(
            !initialize().status.success(),
            "CLI initialization overwrote the existing authority"
        );
        let primary = Arc::new(EtcdStore::open(cluster.options()).unwrap());
        assert_eq!(
            EtcdStore::create(cluster.options(), IDENTITY)
                .err()
                .unwrap()
                .kind(),
            std::io::ErrorKind::AlreadyExists
        );
        let other = Arc::new(EtcdStore::open(cluster.options()).unwrap());
        let credentials = Credentials::new();
        let first_frontend = Frontend::new(&cluster, &credentials);
        let second_frontend = Frontend::new(&cluster, &credentials);
        let initial = primary.handle(Role::Writer, &inspect()).unwrap();
        assert_eq!(initial, other.handle(Role::Writer, &inspect()).unwrap());
        assert_eq!(first_frontend.call(&inspect()).unwrap(), initial);
        assert_eq!(second_frontend.call(&inspect()).unwrap(), initial);
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let threads: Vec<_> = (0..16)
            .map(|i| {
                let store = if i % 2 == 0 {
                    primary.clone()
                } else {
                    other.clone()
                };
                let expected = initial.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    store.handle(
                        Role::Writer,
                        &Request {
                            authorization: Some(
                                maki_backing::remote_witness::SessionAuthorization::from_bytes(
                                    [i + 2; 32],
                                ),
                            ),
                            operation_id: [i + 2; 16],
                            expected: Some(expected),
                            action: Action::Claim,
                        },
                    )
                })
            })
            .collect();
        let results: Vec<_> = threads
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        for result in results.iter().filter(|result| result.is_err()) {
            let error = result.as_ref().err().unwrap();
            assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock, "{error}");
        }
        let claim = results.into_iter().find_map(Result::ok).unwrap();
        let activate = Request {
            authorization: Some(
                maki_backing::remote_witness::SessionAuthorization::from_bytes(
                    [claim.session[0]; 32],
                ),
            ),
            operation_id: [40; 16],
            expected: Some(claim.clone()),
            action: Action::Activate {
                descriptor: Descriptor {
                    anchor: Anchor {
                        identity: IDENTITY,
                        generation: 0,
                        root: [7; 32],
                    },
                    epoch: 0,
                    namespace: namespace(claim.fence, claim.session),
                },
            },
        };
        let active = primary.handle(Role::Writer, &activate).unwrap();
        assert_eq!(active.phase, Phase::Active);
        assert_eq!(other.handle(Role::Writer, &activate).unwrap(), active);
        assert_eq!(second_frontend.call(&activate).unwrap(), active);
        assert_eq!(
            other.handle(Role::Admin, &activate).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );

        let status = cluster.status().unwrap();
        let leader_id = status[0]["Status"]["leader"].as_u64().unwrap();
        let leader = status
            .iter()
            .position(|row| row["Status"]["header"]["member_id"].as_u64() == Some(leader_id))
            .unwrap();
        cluster.members[leader].process.kill().unwrap();
        cluster.members[leader].process.wait().unwrap();
        drop(first_frontend); // Independent frontend failure cannot elect a new writer.
        let advance = Request {
            authorization: Some(
                maki_backing::remote_witness::SessionAuthorization::from_bytes(
                    [active.session[0]; 32],
                ),
            ),
            operation_id: [41; 16],
            expected: Some(active),
            action: Action::Advance {
                anchor: Anchor {
                    identity: IDENTITY,
                    generation: 1,
                    root: [8; 32],
                },
            },
        };
        let advanced = second_frontend.call(&advance).unwrap();
        assert_eq!(
            second_frontend.call(&activate).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "an old idempotency record survived an intervening mutation"
        );
        assert_eq!(primary.handle(Role::Writer, &advance).unwrap(), advanced);
        assert_eq!(primary.handle(Role::Writer, &inspect()).unwrap(), advanced);

        // Stop a second member: the remaining member cannot serve a stale read.
        let stopped = (0..3).find(|i| *i != leader).unwrap();
        assert_eq!(
            unsafe { libc::kill(cluster.members[stopped].process.id() as i32, libc::SIGSTOP) },
            0
        );
        let mut minority_options = cluster.options();
        minority_options.endpoints.retain(|endpoint| {
            endpoint.address != cluster.members[leader].address
                && endpoint.address != cluster.members[stopped].address
        });
        minority_options.timeout_ms = 750;
        let before = Instant::now();
        assert!(
            EtcdStore::open(minority_options).is_err(),
            "a minority must never serve cached freshness authority"
        );
        assert!(
            before.elapsed() < Duration::from_secs(2),
            "minority read exceeded its total deadline"
        );
        assert_eq!(
            unsafe { libc::kill(cluster.members[stopped].process.id() as i32, libc::SIGCONT) },
            0
        );
        assert_eq!(other.handle(Role::Writer, &inspect()).unwrap(), advanced);

        // Cut real raft TCP streams while HTTPS client endpoints stay alive.
        for proxy in &cluster.proxies {
            proxy.cut();
        }
        let live = (0..3).find(|i| *i != leader).unwrap();
        let mut partition = cluster.options();
        partition
            .endpoints
            .retain(|endpoint| endpoint.address == cluster.members[live].address);
        partition.timeout_ms = 750;
        let before = Instant::now();
        assert!(
            EtcdStore::open(partition).is_err(),
            "isolated raft member acknowledged a freshness read"
        );
        assert!(
            before.elapsed() < Duration::from_secs(2),
            "partition exceeded the total operation deadline"
        );
        for proxy in &cluster.proxies {
            proxy.heal();
        }
        assert_eq!(second_frontend.call(&inspect()).unwrap(), advanced);

        // SIGKILL all members, then recover the acknowledged state from WALs.
        cluster.restart_all();
        assert_eq!(second_frontend.call(&inspect()).unwrap(), advanced);
        assert_eq!(primary.handle(Role::Writer, &inspect()).unwrap(), advanced);

        let mut wrong_cluster = cluster.options();
        wrong_cluster.cluster_id ^= 1;
        assert_eq!(
            EtcdStore::open(wrong_cluster).err().unwrap().kind(),
            std::io::ErrorKind::InvalidData
        );
        let mut wrong_identity = cluster.options();
        wrong_identity.storage_identity = Uuid::new_v4();
        assert_eq!(
            EtcdStore::open(wrong_identity).err().unwrap().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(primary.handle(Role::Writer, &inspect()).unwrap(), advanced);
    }

    /// The authority's client through a frontend, recording the action of
    /// every request it sends.
    #[cfg(target_os = "linux")]
    struct Recorded {
        client: maki_witness::Client,
        actions: Mutex<Vec<&'static str>>,
    }

    #[cfg(target_os = "linux")]
    impl maki_backing::remote_witness::Rpc for Recorded {
        fn call(&self, request: &Request) -> std::io::Result<maki_backing::remote_witness::Record> {
            self.actions.lock().unwrap().push(match request.action {
                Action::Inspect => "inspect",
                _ => "change",
            });
            maki_backing::remote_witness::Rpc::call(&self.client, request)
        }
    }

    /// `maki check` and `maki volume inspect` read a remote-protected volume
    /// through `ReadOnlyRollbackBacking`. Over a real three-member etcd
    /// quorum behind an mTLS frontend it opens with two inspections, reads
    /// the committed payload, asks once more when asked for freshness and
    /// sends nothing else: the record at the quorum and the backing root are
    /// unchanged. A takeover made at the quorum afterwards stops the view at
    /// its next freshness check.
    #[test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires verified MAKI_ETCD_BIN, matching etcdctl, and built MAKI_WITNESS_BIN; launches a disposable quorum and an mTLS frontend"]
    fn a_remote_volume_on_an_etcd_quorum_is_read_with_inspections_only() {
        use maki_backing::{Backing, ReadOnlyRollbackBacking, RollbackBacking};
        let cluster = Cluster::new();
        let enrollment = cluster.dir.path().join("enroll-etcd.toml");
        std::fs::write(&enrollment, cluster.config_text("")).unwrap();
        let initialized = Command::new(cli_binary())
            .arg("init-etcd")
            .arg(&enrollment)
            .arg(Uuid::from_bytes(IDENTITY).to_string())
            .output()
            .unwrap();
        assert!(
            initialized.status.success(),
            "{}",
            String::from_utf8_lossy(&initialized.stderr)
        );
        let credentials = Credentials::new();
        let frontend = Frontend::new(&cluster, &credentials);
        let rpc = Arc::new(Recorded {
            client: maki_witness::Client::new(maki_witness::ClientOptions {
                address: frontend.address,
                server_name: "localhost".into(),
                timeout_ms: 8000,
                tls: credentials.client.clone(),
            })
            .unwrap(),
            actions: Mutex::new(Vec::new()),
        });
        let root = tempfile::tempdir().unwrap();
        let payload: Vec<u8> = (0..3 * 4096 + 100).map(|i| (i % 251) as u8 + 1).collect();
        {
            let writer =
                RollbackBacking::create_remote(root.path(), rpc.clone(), 32 * 4096).unwrap();
            let file = writer.open("payload", true).unwrap();
            file.write_at(0, &payload).unwrap();
            file.sync_data().unwrap();
            writer.sync_dir("").unwrap();
        }
        let store = EtcdStore::open(cluster.options()).unwrap();
        let record = store.handle(Role::Writer, &inspect()).unwrap();
        assert_eq!(record.phase, Phase::Released);
        let listing = || {
            let mut entries = Vec::new();
            let mut pending = vec![root.path().to_path_buf()];
            while let Some(path) = pending.pop() {
                let metadata = std::fs::symlink_metadata(&path).unwrap();
                if metadata.is_dir() {
                    for entry in std::fs::read_dir(&path).unwrap() {
                        pending.push(entry.unwrap().path());
                    }
                    entries.push((path, None, metadata.modified().unwrap()));
                } else {
                    let bytes = std::fs::read(&path).unwrap();
                    entries.push((path, Some(bytes), metadata.modified().unwrap()));
                }
            }
            entries.sort();
            entries
        };
        let unchanged = listing();
        rpc.actions.lock().unwrap().clear();
        let view = ReadOnlyRollbackBacking::open_remote(root.path(), rpc.clone()).unwrap();
        let file = view.open("payload", false).unwrap();
        let mut read = vec![0; payload.len()];
        file.read_at(0, &mut read).unwrap();
        assert_eq!(read, payload);
        view.check_freshness().unwrap();
        assert_eq!(*rpc.actions.lock().unwrap(), ["inspect"; 3]);
        assert_eq!(store.handle(Role::Writer, &inspect()).unwrap(), record);
        assert_eq!(listing(), unchanged, "the read-only view changed the root");

        store
            .handle(
                Role::Admin,
                &Request {
                    authorization: Some(
                        maki_backing::remote_witness::SessionAuthorization::from_bytes([77; 32]),
                    ),
                    operation_id: [78; 16],
                    expected: Some(record),
                    action: Action::Takeover,
                },
            )
            .unwrap();
        let error = view.check_freshness().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{error}");
        assert!(view.session_stopped().is_some());
        assert!(file.read_at(0, &mut read).is_err());
        assert!(
            rpc.actions
                .lock()
                .unwrap()
                .iter()
                .all(|action| *action == "inspect"),
            "the read-only view sent more than inspections"
        );
        drop(frontend);
    }
}

#[test]
fn enrollment_requires_evidence_of_an_existing_key_to_report_a_conflict() {
    let credentials = Credentials::new();
    let initial = CanonicalState::initial(IDENTITY).unwrap();
    for (transaction, kind) in [
        (json!({"succeeded":"yes"}), std::io::ErrorKind::InvalidData),
        (json!({}), std::io::ErrorKind::InvalidData),
        (
            json!({"responses":[{"response_range":{}}]}),
            std::io::ErrorKind::InvalidData,
        ),
        (
            json!({"responses":[{"response_range":range(&initial, 1)}]}),
            std::io::ErrorKind::AlreadyExists,
        ),
    ] {
        let mut transaction = transaction;
        transaction["header"] = json!({"cluster_id":"42"});
        let (address, _requests, worker) = gateway(
            &credentials,
            vec![
                Some(json!({"header":{"cluster_id":"42"},"count":"0"})),
                Some(transaction),
            ],
        );
        let error = EtcdStore::create(credentials.options(address), IDENTITY)
            .err()
            .unwrap();
        assert_eq!(error.kind(), kind);
        worker.join().unwrap();
    }
}

/// The frontend's handler stops the backend work at the connection's
/// deadline, which began when the connection was accepted, rather than at
/// a budget of its own: an answer produced after that deadline is never
/// sent, and the worker was held for the whole etcd budget (up to 60 s) for
/// a client that had already given up and would replay.
#[test]
fn the_frontend_handler_ends_backend_work_at_the_connection_deadline() {
    let credentials = Credentials::new();
    let initial = CanonicalState::initial(IDENTITY).unwrap();
    let (member, requests, worker) =
        member(&credentials, vec![vec![Reply::Answer(range(&initial, 1))]]);
    let store = EtcdStore::open(members(&credentials, &[member.local_addr().unwrap()])).unwrap();
    assert_eq!(kinds(&requests, 1), ["range"]);
    worker.join().unwrap();
    let handler = maki_witness::record_handler(store);
    let claim = serde_json::to_vec(&claim()).unwrap();

    // A deadline that has passed: nothing is sent to etcd.
    let error = handler(Role::Writer, &claim, std::time::Instant::now()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut, "{error}");
    assert_not_contacted(&member, "the member after the connection deadline");

    // A member that never answers: the call ends at the connection's
    // deadline, well before the store's own 10 s.
    member.set_nonblocking(false).unwrap();
    let started = std::time::Instant::now();
    let deadline = started + std::time::Duration::from_millis(300);
    let error = handler(Role::Writer, &claim, deadline).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut, "{error}");
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "the handler worked {elapsed:?} past a 300 ms connection deadline"
    );
}
