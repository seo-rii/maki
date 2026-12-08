use super::*;
use crate::witness_tls;
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc;

struct Fixture {
    _dir: tempfile::TempDir,
    server: Arc<Server>,
    client: Client,
    listener: TcpListener,
}

impl Fixture {
    fn new() -> Self {
        Self::listing(true)
    }

    /// A fixture whose allow-list names the client's certificate, or, with
    /// `listed` false, only another one: the client is trusted by the CA but
    /// has no role.
    fn listing(listed: bool) -> Self {
        install_log_capture();
        let dir = tempfile::tempdir().unwrap();
        let server_cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let client_cert = rcgen::generate_simple_self_signed(vec!["alice".into()]).unwrap();
        let server_tls =
            witness_tls::write(dir.path(), "server", &server_cert, &client_cert.cert.pem());
        let client_tls =
            witness_tls::write(dir.path(), "client", &client_cert, &server_cert.cert.pem());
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

/// Counts one live object of a kind until it is dropped.
struct Live(Arc<AtomicUsize>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn count_live(count: &Arc<AtomicUsize>) -> Live {
    count.fetch_add(1, Ordering::AcqRel);
    Live(count.clone())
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
    let table = fixture.server.handshakes();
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
    let table = fixture.server.handshakes();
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
fn an_expired_waiter_cannot_take_a_free_worker() {
    let workers = Arc::new(Workers::new(1));
    let result = workers.reserve_until(Instant::now(), &AtomicBool::new(false));
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::TimedOut));
    assert!(workers.lock().waiting.is_empty());
    assert!(workers.try_reserve().is_ok());
}

/// Authenticated connections waiting for a worker take freed slots in the
/// order they began waiting, each as soon as the slot before it is released:
/// polling handed a freed slot to whichever waiter looked first, so the
/// oldest, the one eviction cuts off first, could be overtaken.
#[test]
fn waiting_connections_take_freed_workers_in_arrival_order() {
    let fixture = Fixture::new();
    let table = fixture.server.handshakes();
    let occupied = fixture.server.try_reserve_connection().unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let (served_tx, served) = mpsc::channel();
    let mut releases = Vec::new();
    let mut waiters = Vec::new();
    let mut clients = Vec::new();
    for index in 0..4 {
        let (client, socket) = fixture.sockets();
        clients.push(client);
        let ticket = table.admit(&socket, deadline).unwrap();
        let server = fixture.server.clone();
        let served_tx = served_tx.clone();
        let (release, hold) = mpsc::channel::<()>();
        releases.push(release);
        waiters.push(std::thread::spawn(move || {
            let _socket = socket;
            let permit = server.reserve_until(deadline, &ticket).unwrap();
            ticket.worker_acquired().unwrap();
            served_tx.send(index).unwrap();
            hold.recv_timeout(Duration::from_secs(10)).unwrap();
            drop(permit);
        }));
        // Start the next waiter only once this one is in line.
        let lined_up = Instant::now() + Duration::from_secs(5);
        while fixture.server.workers.lock().waiting.len() < index + 1 {
            assert!(Instant::now() < lined_up, "waiter {index} never waited");
            std::thread::yield_now();
        }
    }
    // A free slot is not taken past the waiters either.
    assert!(fixture.server.try_reserve_connection().is_err());
    drop(occupied);
    for (index, release) in releases.into_iter().enumerate() {
        assert_eq!(served.recv_timeout(Duration::from_secs(5)).unwrap(), index);
        assert!(
            served.try_recv().is_err(),
            "a second waiter was served while one held the only worker"
        );
        release.send(()).unwrap();
    }
    for waiter in waiters {
        waiter.join().unwrap();
    }
    assert_eq!(fixture.server.workers.lock().active, 0);
    assert!(fixture.server.workers.lock().waiting.is_empty());
    assert_eq!(table.state.lock().unwrap().live, 0);
}

#[test]
fn failed_thread_spawn_releases_connection_and_serves_next_client() {
    let fixture = Fixture::new();
    let table = fixture.server.handshakes();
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
    assert_eq!(fixture.server.workers.lock().active, 0);
    assert_eq!(table.state.lock().unwrap().live, 0);
}

thread_local! {
    static CAPTURED: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

/// Install the subscriber before any fixture can serve requests. A callsite
/// first reached on a thread without a subscriber can otherwise cache no
/// interest and suppress the same event on the capturing thread.
fn install_log_capture() {
    struct Lines;
    impl Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            CAPTURED.with_borrow_mut(|capture| {
                if let Some(lines) = capture {
                    lines.extend_from_slice(bytes);
                }
            });
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(|| Lines)
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
    });
}

/// What the server logged while `action` ran on this thread.
pub(super) fn logged<T>(action: impl FnOnce() -> T) -> (T, String) {
    install_log_capture();
    let previous = CAPTURED.replace(Some(Vec::new()));
    let result = action();
    let text = String::from_utf8(CAPTURED.replace(previous).unwrap()).unwrap();
    (result, text)
}

#[test]
fn captures_a_callsite_first_used_by_another_thread() {
    fn emit(label: &str) {
        tracing::warn!(label);
    }

    let ((), text) = logged(|| {
        std::thread::spawn(|| emit("uncaptured first use"))
            .join()
            .unwrap();
        emit("captured second use");
    });
    assert!(text.contains("captured second use"), "{text}");
    assert!(!text.contains("uncaptured first use"), "{text}");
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
                fixture.server.handshakes(),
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
    assert_eq!(answer.unwrap_err().kind(), io::ErrorKind::Other);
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
                fixture.server.handshakes(),
                |_| unreachable!("nothing is accepted"),
            )
            .unwrap()
    });
    let expected = io::Error::from_raw_os_error(libc_emfile()).to_string();
    assert_eq!(text.matches(&expected).count(), 1, "{text}");
    assert!(text.contains("accept"), "{text}");
}

/// BUG-111 apart from the process's descriptor table: an accept that fails
/// with EMFILE is followed by the next connection, which is served.
/// (`tests/accept_exhaustion.rs` makes the kernel fail it.)
#[test]
fn a_failed_accept_is_followed_by_the_next_connection() {
    let fixture = Fixture::new();
    let server = fixture.server.clone();
    let handshakes = fixture.server.handshakes();
    let caller = fixture.client.clone();
    let request = serde_json::json!({"after": "EMFILE"});
    let sent = request.clone();
    let client = std::thread::spawn(move || caller.call::<_, serde_json::Value>(&sent));
    let (socket, _) = fixture.listener.accept().unwrap();
    let handled = Arc::new(AtomicUsize::new(0));
    let calls = handled.clone();
    let handler: Arc<Handler> = Arc::new(move |_, request, _| {
        calls.fetch_add(1, Ordering::AcqRel);
        serde_json::from_slice(request).map_err(io::Error::other)
    });
    let pulled = Arc::new(AtomicUsize::new(0));
    let incoming = [Err(io::Error::from_raw_os_error(libc_emfile())), Ok(socket)]
        .into_iter()
        .inspect({
            let pulled = pulled.clone();
            move |_| {
                pulled.fetch_add(1, Ordering::AcqRel);
            }
        });
    let served = server.serve_incoming(incoming, handler, handshakes, |task| {
        task();
        Ok(())
    });
    assert!(served.is_ok(), "serve ended at a failed accept: {served:?}");
    assert_eq!(
        pulled.load(Ordering::Acquire),
        2,
        "the next connection was never taken"
    );
    assert_eq!(handled.load(Ordering::Acquire), 1);
    assert_eq!(client.join().unwrap().unwrap(), request);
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
                fixture.server.handshakes(),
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
    let handler = record_handler(LocalAuthority::from(
        StateStore::create(&path, [5; 16]).unwrap(),
    ));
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
    let client = fixture.client.clone();
    let caller =
        std::thread::spawn(move || client.call::<_, serde_json::Value>(&inspect_request()));
    let (socket, _) = fixture.listener.accept().unwrap();
    // A connection with only part of its budget left after admission.
    // Giving the handler a fresh full timeout would produce a different Instant.
    let deadline = Instant::now() + fixture.server.timeout / 2;
    fixture
        .server
        .handle_until(socket, deadline, &move |_, _, passed| {
            assert_eq!(passed, deadline);
            Ok(serde_json::Value::from("answer"))
        })
        .unwrap();
    assert_eq!(caller.join().unwrap().unwrap(), "answer");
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
    let handler = record_handler(LocalAuthority::from(
        StateStore::create(&path, [5; 16]).unwrap(),
    ));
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

/// A `remote.state` that changes while the server holds its lock (here an
/// earlier valid state put back, as a restored backup would) is refused as
/// invalid by the next request, which the client takes as the authority's
/// final answer, and every later request is answered as unavailable until a
/// restart (docs/remote-witness-service.md).
#[test]
fn a_state_changed_while_locked_is_refused_as_invalid_then_as_unavailable() {
    let fixture = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("authority");
    std::fs::create_dir(&path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store = Mutex::new(StateStore::create(&path, [5; 16]).unwrap());
    let handler = move |role, bytes: &[u8], _deadline| -> io::Result<serde_json::Value> {
        let record = store.lock().unwrap().handle(role, &operation(bytes)?)?;
        Ok(serde_json::to_value(record).unwrap())
    };
    let call = |request: Request| {
        let client = fixture.client.clone();
        let caller = std::thread::spawn(move || Rpc::call(&client, &request));
        let (socket, _) = fixture.listener.accept().unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let _ = fixture.server.handle_until(socket, deadline, &handler);
        caller.join().unwrap()
    };

    let earlier = std::fs::read(path.join("remote.state")).unwrap();
    let initial = call(inspect_request()).unwrap();
    let claimed = call(Request {
        operation_id: [4; 16],
        expected: Some(initial.clone()),
        action: Action::Claim,
        authorization: Some(
            maki_backing::remote_witness::SessionAuthorization::generate().unwrap(),
        ),
    })
    .unwrap();
    assert_ne!(claimed, initial);
    std::fs::write(path.join("remote.state"), &earlier).unwrap();

    let refused = call(inspect_request()).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{refused}");
    assert!(
        maki_backing::remote_witness::is_final_answer(&refused),
        "{refused}"
    );
    for _ in 0..2 {
        let unavailable = call(inspect_request()).unwrap_err();
        assert!(
            !maki_backing::remote_witness::is_final_answer(&unavailable),
            "{unavailable}"
        );
    }
}
