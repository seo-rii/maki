use super::*;
use std::sync::mpsc;

struct Fixture {
    _dir: tempfile::TempDir,
    server: Arc<Server>,
    client: Client,
    listener: TcpListener,
}

pub(super) fn files(dir: &Path, name: &str, cert: &rcgen::CertifiedKey, ca: &str) -> TlsFiles {
    let tls = TlsFiles {
        ca_file: dir.join(format!("{name}.ca.pem")),
        cert_file: dir.join(format!("{name}.cert.pem")),
        key_file: dir.join(format!("{name}.key.pem")),
    };
    std::fs::write(&tls.ca_file, ca).unwrap();
    std::fs::write(&tls.cert_file, cert.cert.pem()).unwrap();
    std::fs::write(&tls.key_file, cert.key_pair.serialize_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tls.key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    tls
}

impl Fixture {
    fn new() -> Self {
        Self::listing(true)
    }

    /// A fixture whose allow-list names the client's certificate, or, with
    /// `listed` false, only another one: the client is trusted by the CA but
    /// has no role.
    fn listing(listed: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let server_cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let client_cert = rcgen::generate_simple_self_signed(vec!["alice".into()]).unwrap();
        let server_tls = files(dir.path(), "server", &server_cert, &client_cert.cert.pem());
        let client_tls = files(dir.path(), "client", &client_cert, &server_cert.cert.pem());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        Self {
            server: Arc::new(
                Server::new(ServerOptions {
                    tls: server_tls,
                    principals: vec![Principal {
                        certificate_sha256: if listed {
                            certificate_fingerprint(client_cert.cert.der())
                        } else {
                            "ab".repeat(32)
                        },
                        role: Role::Writer,
                    }],
                    timeout_ms: 20_000,
                    max_connections: 1,
                })
                .unwrap(),
            ),
            client: Client::new(ClientOptions {
                address: listener.local_addr().unwrap(),
                server_name: "localhost".into(),
                timeout_ms: 20_000,
                tls: client_tls,
            })
            .unwrap(),
            listener,
            _dir: dir,
        }
    }

    fn client_fingerprint(&self) -> String {
        let path = self._dir.path().join("client.cert.pem");
        certificate_fingerprint(&CertificateDer::from_pem_file(path).unwrap())
    }

    fn sockets(&self) -> (TcpStream, TcpStream) {
        let client = TcpStream::connect(self.client.address).unwrap();
        let (server, _) = self.listener.accept().unwrap();
        (client, server)
    }
}

#[derive(Default)]
struct Counts {
    tasks: Arc<AtomicUsize>,
    waiters: Arc<AtomicUsize>,
    tls: Arc<AtomicUsize>,
}

fn count_live(count: &Arc<AtomicUsize>) -> ConnectionPermit {
    count.fetch_add(1, Ordering::AcqRel);
    ConnectionPermit(count.clone())
}

type ClientStream = rustls::StreamOwned<rustls::ClientConnection, DeadlineIo>;

fn authenticated_waiter(
    fixture: &Fixture,
    table: &Arc<Handshakes>,
    counts: &Counts,
    hold_teardown: Option<mpsc::Receiver<()>>,
) -> (ClientStream, std::thread::JoinHandle<io::Result<()>>) {
    let deadline = Instant::now() + Duration::from_secs(20);
    let (client, socket) = fixture.sockets();
    let ticket = table.admit(&socket, deadline).unwrap();
    let server = fixture.server.clone();
    let tasks = counts.tasks.clone();
    let tls_count = counts.tls.clone();
    let waiters = counts.waiters.clone();
    let (ready_tx, ready_rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let _task = count_live(&tasks);
        let ticket = ticket;
        let (tls, _) = server.authenticate(socket, deadline).unwrap();
        let tls_guard = count_live(&tls_count);
        let waiting = count_live(&waiters);
        ready_tx.send(()).unwrap();
        let result = server
            .reserve_until(deadline, &ticket)
            .and_then(|_permit| ticket.worker_acquired());
        drop(waiting);
        if let Some(hold) = hold_teardown {
            hold.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        drop(tls);
        drop(tls_guard);
        result
    });
    let connection = rustls::ClientConnection::new(
        fixture.client.tls.config.clone(),
        fixture.client.server_name.clone(),
    )
    .unwrap();
    let mut client = rustls::StreamOwned::new(
        connection,
        DeadlineIo {
            socket: client,
            deadline,
        },
    );
    // Flush the client's final TLS flight; the server signals only after it
    // has authenticated and is about to wait with a real ServerStream alive.
    client.write_all(&[0]).unwrap();
    client.flush().unwrap();
    ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    (client, worker)
}

#[test]
fn evicted_authenticated_waiters_release_threads_and_tls_before_deadline() {
    let fixture = Fixture::new();
    let occupied = fixture.server.try_reserve_connection().unwrap();
    let table = Arc::new(Handshakes::new(1));
    let counts = Counts::default();
    let mut clients = Vec::new();
    let mut workers = Vec::new();
    for _ in 0..32 {
        let (client, worker) = authenticated_waiter(&fixture, &table, &counts, None);
        clients.push(client);
        workers.push(worker);
        assert!(counts.tasks.load(Ordering::Acquire) <= 5);
        assert!(counts.waiters.load(Ordering::Acquire) <= 5);
        assert!(counts.tls.load(Ordering::Acquire) <= 5);
    }
    // These are real join handles, independently of the pending table and
    // its lifetime counter. Eviction must retire tasks while workers remain
    // unavailable, rather than letting every waiter survive to its deadline.
    let stopped = Instant::now() + Duration::from_secs(2);
    while workers
        .iter()
        .filter(|worker| !worker.is_finished())
        .count()
        > 4
    {
        assert!(Instant::now() < stopped, "evicted threads remained alive");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(counts.tasks.load(Ordering::Acquire), 4);
    assert_eq!(counts.waiters.load(Ordering::Acquire), 4);
    assert_eq!(counts.tls.load(Ordering::Acquire), 4);
    drop(occupied);
    let mut evicted = 0;
    for worker in workers {
        if let Err(error) = worker.join().unwrap() {
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            evicted += 1;
        }
    }
    assert_eq!(evicted, 28);
    assert_eq!(counts.tasks.load(Ordering::Acquire), 0);
    assert_eq!(counts.waiters.load(Ordering::Acquire), 0);
    assert_eq!(counts.tls.load(Ordering::Acquire), 0);
    assert_eq!(table.state.lock().unwrap().live, 0);
}

#[test]
fn eviction_does_not_reuse_capacity_before_tls_teardown() {
    let fixture = Fixture::new();
    let occupied = fixture.server.try_reserve_connection().unwrap();
    let table = Arc::new(Handshakes::new(1));
    let counts = Counts::default();
    let mut connections = Vec::new();
    let mut releases = Vec::new();
    for _ in 0..5 {
        let (release, hold) = mpsc::channel();
        connections.push(authenticated_waiter(&fixture, &table, &counts, Some(hold)));
        releases.push(release);
    }
    let (_client, socket) = fixture.sockets();
    let error = table.admit(&socket, Instant::now() + Duration::from_millis(50));
    assert!(matches!(error, Err(e) if e.kind() == io::ErrorKind::TimedOut));
    assert_eq!(counts.tasks.load(Ordering::Acquire), 5);
    assert_eq!(counts.tls.load(Ordering::Acquire), 5);
    assert_eq!(
        connections
            .iter()
            .filter(|(_, task)| !task.is_finished())
            .count(),
        5
    );
    assert_eq!(table.state.lock().unwrap().live, 5);
    // Releasing retired tasks allows admission even though worker capacity
    // is still occupied; shutdown alone must not have done so.
    releases.remove(0).send(()).unwrap();
    let (client, retired) = connections.remove(0);
    assert_eq!(
        retired.join().unwrap().unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    drop(client);
    let ticket = table
        .admit(&socket, Instant::now() + Duration::from_secs(2))
        .unwrap();
    drop(ticket);
    drop(occupied);
    for release in releases {
        release.send(()).unwrap();
    }
    for (_, task) in connections {
        let _ = task.join().unwrap();
    }
    assert_eq!(counts.tls.load(Ordering::Acquire), 0);
    assert_eq!(table.state.lock().unwrap().live, 0);
}

#[test]
fn failed_thread_spawn_releases_connection_and_serves_next_client() {
    let fixture = Fixture::new();
    let table = Arc::new(Handshakes::new(1));
    let server = fixture.server.clone();
    let listener = fixture.listener;
    let handshakes = table.clone();
    let handled = Arc::new(AtomicUsize::new(0));
    let calls = handled.clone();
    let handler: Arc<Handler> = Arc::new(move |_, request, _| {
        calls.fetch_add(1, Ordering::AcqRel);
        serde_json::from_slice(request).map_err(io::Error::other)
    });
    let (failed_tx, failed_rx) = mpsc::channel();
    let acceptor = std::thread::spawn(move || {
        let mut attempts = 0;
        let mut workers = Vec::new();
        let result =
            server.serve_incoming(listener.incoming().take(2), handler, handshakes, |task| {
                attempts += 1;
                if attempts == 1 {
                    // Builder::spawn drops the closure when OS thread
                    // creation fails. Inject that failure deterministically.
                    drop(task);
                    failed_tx.send(()).unwrap();
                    return Err(io::Error::new(io::ErrorKind::WouldBlock, "spawn failure"));
                }
                workers.push(std::thread::spawn(task));
                Ok(())
            });
        for worker in workers {
            worker.join().unwrap();
        }
        result.unwrap();
        assert_eq!(attempts, 2);
    });
    assert!(fixture
        .client
        .call::<_, serde_json::Value>(&serde_json::json!({"first": true}))
        .is_err());
    failed_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    {
        let state = table.state.lock().unwrap();
        assert_eq!(state.live, 0);
        assert!(state.pending.is_empty());
    }
    let request = serde_json::json!({"after": "spawn failure"});
    assert_eq!(
        fixture
            .client
            .call::<_, serde_json::Value>(&request)
            .unwrap(),
        request
    );
    acceptor.join().unwrap();
    assert_eq!(handled.load(Ordering::Acquire), 1);
    assert_eq!(fixture.server.active.load(Ordering::Acquire), 0);
    assert_eq!(table.state.lock().unwrap().live, 0);
}

/// What the server logged while `action` ran on this thread.
fn logged<T>(action: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);
    impl Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let result = tracing::subscriber::with_default(subscriber, action);
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    (result, text)
}

/// Serve `connections` connections of the fixture's listener on this thread,
/// running each connection task in place, while `client` runs beside it.
fn serve_inline<C: Send + 'static>(
    fixture: Fixture,
    connections: usize,
    handler: Arc<Handler>,
    client: impl FnOnce(Client) -> C + Send + 'static,
) -> (C, String) {
    let server = fixture.server.clone();
    let caller = fixture.client.clone();
    let client = std::thread::spawn(move || client(caller));
    let ((), text) = logged(|| {
        server
            .serve_incoming(
                fixture.listener.incoming().take(connections),
                handler,
                Arc::new(Handshakes::new(1)),
                |task| {
                    task();
                    Ok(())
                },
            )
            .unwrap()
    });
    (client.join().unwrap(), text)
}

fn inspect_request() -> Request {
    Request {
        operation_id: [3; 16],
        expected: None,
        action: maki_backing::remote_witness::Action::Inspect,
        authorization: None,
    }
}

/// The server logged nothing at all: an operator could not tell a healthy
/// authority from one that refused or failed every request.
#[test]
fn a_request_answered_as_unavailable_is_logged_with_its_role_action_and_cause() {
    let fixture = Fixture::new();
    let fingerprint = fixture.client_fingerprint();
    let handler: Arc<Handler> =
        Arc::new(|_, _, _| Err(io::Error::other("the state directory cannot be read")));
    let (answer, text) = serve_inline(fixture, 1, handler, |client| {
        client.call::<_, serde_json::Value>(&inspect_request())
    });
    assert!(answer.is_err());
    assert!(text.contains("WARN"), "{text}");
    assert!(
        text.contains("the state directory cannot be read"),
        "{text}"
    );
    assert!(text.contains("unavailable"), "{text}");
    assert!(text.contains("inspect"), "{text}");
    assert!(text.contains("writer"), "{text}");
    assert!(text.contains(&fingerprint), "{text}");
}

#[test]
fn a_denied_request_is_logged_with_its_certificate_role_and_action() {
    let fixture = Fixture::new();
    let fingerprint = fixture.client_fingerprint();
    let handler: Arc<Handler> = Arc::new(|_, _, _| {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "role may not perform this action",
        ))
    });
    let (answer, text) = serve_inline(fixture, 1, handler, |client| {
        client.call::<_, serde_json::Value>(&inspect_request())
    });
    assert_eq!(answer.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert!(text.contains("WARN"), "{text}");
    assert!(text.contains("denied"), "{text}");
    assert!(text.contains("role may not perform this action"), "{text}");
    assert!(text.contains("inspect"), "{text}");
    assert!(text.contains("writer"), "{text}");
    assert!(text.contains(&fingerprint), "{text}");
}

/// A trusted certificate missing from the allow-list (a rotation mistake)
/// must be visible on the server, with the fingerprint to add.
#[test]
fn an_unlisted_certificate_is_logged_with_its_fingerprint() {
    let fixture = Fixture::listing(false);
    let fingerprint = fixture.client_fingerprint();
    let handler: Arc<Handler> = Arc::new(|_, _, _| unreachable!("an unlisted client has no role"));
    let (answer, text) = serve_inline(fixture, 1, handler, |client| {
        client.call::<_, serde_json::Value>(&inspect_request())
    });
    assert_eq!(answer.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert!(text.contains("WARN"), "{text}");
    assert!(text.contains("allow-list"), "{text}");
    assert!(text.contains(&fingerprint), "{text}");
}

/// A connection that fails before its request is answered (a client that
/// hangs up, an untrusted certificate, a timeout) is logged with its peer,
/// at most once per interval: anyone who can reach the port can fail a
/// handshake.
#[test]
fn failed_connections_are_logged_once_per_interval() {
    let fixture = Fixture::new();
    let address = fixture.client.address;
    let handler: Arc<Handler> = Arc::new(|_, _, _| unreachable!("no request is sent"));
    let ((), text) = serve_inline(fixture, 2, handler, move |_| {
        for _ in 0..2 {
            drop(TcpStream::connect(address).unwrap());
        }
    });
    let failures = text
        .lines()
        .filter(|line| line.contains("witness connection from 127.0.0.1:"))
        .count();
    assert_eq!(failures, 1, "{text}");
}

/// EMFILE and its kin are retried (BUG-111), but silently: a server that
/// could accept nothing looked healthy.
#[test]
fn accept_failures_are_logged_with_the_os_error_once_per_interval() {
    let fixture = Fixture::new();
    let server = fixture.server.clone();
    let ((), text) = logged(|| {
        server
            .serve_incoming(
                (0..2).map(|_| Err(io::Error::from_raw_os_error(libc_emfile()))),
                Arc::new(never) as Arc<Handler>,
                Arc::new(Handshakes::new(1)),
                |_| unreachable!("nothing is accepted"),
            )
            .unwrap()
    });
    let expected = io::Error::from_raw_os_error(libc_emfile()).to_string();
    assert_eq!(text.matches(&expected).count(), 1, "{text}");
    assert!(text.contains("accept"), "{text}");
}

fn never(_: Role, _: &[u8], _: Instant) -> io::Result<serde_json::Value> {
    unreachable!("no connection reaches the handler")
}

fn libc_emfile() -> i32 {
    // EMFILE on Linux, macOS and the BSDs; Windows' WSAEMFILE.
    if cfg!(windows) {
        10024
    } else {
        24
    }
}

#[test]
fn failed_thread_spawns_are_logged_with_their_error() {
    let fixture = Fixture::new();
    let server = fixture.server.clone();
    let (_client, socket) = fixture.sockets();
    let ((), text) = logged(|| {
        server
            .serve_incoming(
                [Ok(socket)],
                Arc::new(never) as Arc<Handler>,
                Arc::new(Handshakes::new(1)),
                |_| {
                    Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "no thread for you",
                    ))
                },
            )
            .unwrap()
    });
    assert!(text.contains("no thread for you"), "{text}");
    assert!(text.contains("thread"), "{text}");
}

/// A state store that can no longer be trusted answers every later request
/// as unavailable until a restart; the server says so once, with the cause.
#[test]
fn a_poisoned_state_store_is_reported_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("authority");
    std::fs::create_dir(&path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let handler = record_handler(StateStore::create(&path, [5; 16]).unwrap());
    let request = serde_json::to_vec(&inspect_request()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    handler(Role::Writer, &request, deadline).unwrap();
    std::fs::write(path.join("remote.state"), b"").unwrap();
    let (results, text) = logged(|| {
        (0..3)
            .map(|_| handler(Role::Writer, &request, deadline).is_err())
            .collect::<Vec<_>>()
    });
    assert_eq!(results, [true, true, true]);
    let reports = text
        .lines()
        .filter(|line| line.contains("ERROR") && line.contains("until"))
        .count();
    assert_eq!(reports, 1, "{text}");
    assert!(text.contains("restart"), "{text}");
}

#[test]
fn a_throttle_lets_one_line_through_per_interval_and_counts_the_rest() {
    let throttle = Throttle::default();
    let start = Instant::now();
    assert_eq!(throttle.admit(start), Some(0));
    assert_eq!(throttle.admit(start + Duration::from_secs(1)), None);
    assert_eq!(
        throttle.admit(start + DIAGNOSTIC_INTERVAL - Duration::from_millis(1)),
        None
    );
    assert_eq!(throttle.admit(start + DIAGNOSTIC_INTERVAL), Some(2));
    assert_eq!(throttle.admit(start + DIAGNOSTIC_INTERVAL), None);
    assert_eq!(throttle.admit(start + DIAGNOSTIC_INTERVAL * 3), Some(1));
}

/// The handler is told the connection's deadline, which began when the
/// connection was accepted: the server drops an answer produced after it,
/// so a handler working to a budget of its own held a worker for nothing.
#[test]
fn the_handler_receives_the_connection_deadline() {
    let fixture = Fixture::new();
    let timeout = fixture.server.timeout;
    let seen = Arc::new(Mutex::new(None));
    let record = seen.clone();
    let handler: Arc<Handler> = Arc::new(move |_, _, deadline| {
        *record.lock().unwrap() = Some((Instant::now(), deadline));
        Ok(serde_json::Value::from("answer"))
    });
    let started = Instant::now();
    let (answer, _) = serve_inline(fixture, 1, handler, |client| {
        client.call::<_, serde_json::Value>(&inspect_request())
    });
    answer.unwrap();
    let (called, deadline) = seen.lock().unwrap().take().expect("handler was called");
    // Accepted after the client started and before the handler ran.
    assert!(deadline >= started + timeout);
    assert!(deadline <= called + timeout);
}

/// The local authority waits for its state lock without a deadline (a
/// blocked filesystem operation cannot be cancelled), but once it holds the
/// lock it does not apply an operation whose connection deadline has
/// passed: the answer would never be sent.
#[test]
fn the_local_authority_does_not_apply_an_operation_past_its_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("authority");
    std::fs::create_dir(&path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let handler = record_handler(StateStore::create(&path, [5; 16]).unwrap());
    let inspect = serde_json::to_vec(&inspect_request()).unwrap();
    let later = Instant::now() + Duration::from_secs(60);
    let initial = handler(Role::Writer, &inspect, later).unwrap();
    let claim = serde_json::to_vec(&Request {
        operation_id: [4; 16],
        expected: Some(initial.clone()),
        action: maki_backing::remote_witness::Action::Claim,
        authorization: Some(
            maki_backing::remote_witness::SessionAuthorization::generate().unwrap(),
        ),
    })
    .unwrap();
    let error = handler(Role::Writer, &claim, Instant::now()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
    assert_eq!(handler(Role::Writer, &inspect, later).unwrap(), initial);
    // The same claim within its deadline is applied.
    assert_ne!(handler(Role::Writer, &claim, later).unwrap(), initial);
}
