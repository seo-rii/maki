//! A response whose head arrives in time and whose body then stops, or
//! comes a byte at a time, must still end at the request's `timeout`: the
//! gRPC provider once let a server that stalled after its headers pin an
//! in-flight slot for good (BUG-017). The provider reads the body with
//! `Response::chunk` and has no deadline of its own around that loop; the
//! bound is reqwest's total timeout, which also covers the body. These tests
//! hold that bound, so a dependency upgrade or a change to how the body is
//! read cannot remove it unnoticed.
//!
//! The endpoint answers its first connection with a valid head that
//! declares a `Content-Length` and then either stops after part of the body,
//! holding the connection open, or sends one byte of it per interval, too
//! slowly to finish before the `timeout`. Every later connection is answered
//! in full. Time is paused and only the test advances it, so the request
//! must fail exactly at its `timeout`, not before.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use maki_crypto::{
    BatchCapability, Capability, CiphertextUnit, CryptoCapabilities, CryptoContext, CryptoError,
    CryptoProvider, ErrorClass, PlaintextUnit, SecretBuffer,
};
use maki_crypto_http::{
    BodySpec, HttpCryptoProvider, HttpProviderSpec, OpSpec, PayloadEncoding, RespKind, RespSpec,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const UNIT: usize = 64;
const XOR: u8 = 0x5a;
const TIMEOUT: Duration = Duration::from_secs(1);
/// How often the trickling endpoint sends a byte: 64 bytes need 3.2 s.
const INTERVAL: Duration = Duration::from_millis(50);
const TICK: Duration = Duration::from_millis(1);
/// The part of the body the stalling endpoint sends before it stops.
const PARTIAL: usize = 16;
/// Wall-clock bound on loopback I/O under paused time.
const PATIENCE: Duration = Duration::from_secs(10);
/// Wall-clock time given to loopback I/O between two steps of paused time.
const SETTLE: Duration = Duration::from_millis(50);

/// What the endpoint does with its first connection's response body.
#[derive(Clone, Copy, Debug)]
enum Body {
    /// Send `PARTIAL` bytes and then nothing, keeping the connection open.
    Stall,
    /// Send one byte per `INTERVAL`.
    Trickle,
}

struct Endpoint {
    url: String,
    /// Connections accepted so far.
    connections: Arc<AtomicUsize>,
    /// Whether the first connection's head has been written.
    head_written: Arc<AtomicUsize>,
    /// Body bytes written on the first connection.
    body_bytes: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Endpoint {
    async fn start(body: Body) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let connections = Arc::new(AtomicUsize::new(0));
        let head_written = Arc::new(AtomicUsize::new(0));
        let body_bytes = Arc::new(AtomicUsize::new(0));
        let (accepted, head, bytes) = (
            connections.clone(),
            head_written.clone(),
            body_bytes.clone(),
        );
        let task = tokio::spawn(async move {
            let mut served = tokio::task::JoinSet::new();
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                socket.set_nodelay(true).unwrap();
                let first = accepted.fetch_add(1, Ordering::SeqCst) == 0;
                if first {
                    served.spawn(slow(socket, body, head.clone(), bytes.clone()));
                } else {
                    served.spawn(healthy(socket));
                }
            }
        });
        Self {
            url,
            connections,
            head_written,
            body_bytes,
            task,
        }
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn head_written(&self) -> bool {
        self.head_written.load(Ordering::SeqCst) != 0
    }

    fn body_bytes(&self) -> usize {
        self.body_bytes.load(Ordering::SeqCst)
    }

    fn provider(&self) -> HttpCryptoProvider {
        let operation = OpSpec {
            method: "POST".into(),
            path: "/encrypt".into(),
            headers: vec![],
            query: vec![],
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
            base_url: self.url.clone(),
            encrypt: operation.clone(),
            decrypt: operation,
            capabilities: CryptoCapabilities {
                provider_id: "http-stalled-body".into(),
                crypto_compatibility_id: "http-stalled-body-v1".into(),
                supported_plaintext_sizes: vec![UNIT as u32],
                max_ciphertext_size: UNIT as u32,
                stateless: true,
                // Only a retry-safe provider keeps connections in its pool,
                // so only it could send the next request on the stalled one.
                retry_safe: true,
                batch: BatchCapability {
                    supported: false,
                    max_items: 1,
                    max_bytes: UNIT as u64,
                },
                integrity: Capability::Absent,
                context_binding: Capability::Absent,
                replay_protection: Capability::Absent,
            },
            timeout: TIMEOUT,
            max_response_bytes: 4096,
            tls: None,
        })
        .unwrap()
    }
}

/// Answer the request with a head that declares the whole unit and a body
/// that never arrives in time.
async fn slow(
    mut socket: TcpStream,
    body: Body,
    head_written: Arc<AtomicUsize>,
    body_bytes: Arc<AtomicUsize>,
) {
    let mut buffer = Vec::new();
    let Some(request) = read_request(&mut socket, &mut buffer).await else {
        return;
    };
    let ciphertext: Vec<u8> = request.iter().map(|byte| byte ^ XOR).collect();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        ciphertext.len()
    );
    socket.write_all(head.as_bytes()).await.unwrap();
    match body {
        Body::Stall => {
            socket.write_all(&ciphertext[..PARTIAL]).await.unwrap();
            body_bytes.store(PARTIAL, Ordering::SeqCst);
            head_written.store(1, Ordering::SeqCst);
            // Hold the connection open without another byte.
            std::future::pending::<()>().await;
        }
        Body::Trickle => {
            head_written.store(1, Ordering::SeqCst);
            for byte in &ciphertext {
                tokio::time::sleep(INTERVAL).await;
                if socket.write_all(std::slice::from_ref(byte)).await.is_err() {
                    return;
                }
                body_bytes.fetch_add(1, Ordering::SeqCst);
            }
            std::future::pending::<()>().await;
        }
    }
}

/// Answer every request of the connection in full.
async fn healthy(mut socket: TcpStream) {
    let mut buffer = Vec::new();
    while let Some(request) = read_request(&mut socket, &mut buffer).await {
        let ciphertext: Vec<u8> = request.iter().map(|byte| byte ^ XOR).collect();
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            ciphertext.len()
        )
        .into_bytes();
        response.extend_from_slice(&ciphertext);
        if socket.write_all(&response).await.is_err() {
            return;
        }
    }
}

/// Read one request with a `Content-Length` body; `None` at end of stream.
async fn read_request(socket: &mut TcpStream, buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = buffer.windows(4).position(|part| part == b"\r\n\r\n") {
            let head = std::str::from_utf8(&buffer[..end]).unwrap();
            let length = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .map(|(_, value)| value.trim().parse::<usize>().unwrap())
                .unwrap_or(0);
            if buffer.len() >= end + 4 + length {
                let body = buffer[end + 4..end + 4 + length].to_vec();
                buffer.drain(..end + 4 + length);
                return Some(body);
            }
        }
        match socket.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
        }
    }
}

fn context() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0x57a11),
        format_version: 1,
        crypto_compatibility_id: "http-stalled-body-v1".into(),
    }
}

fn unit() -> [PlaintextUnit; 1] {
    [PlaintextUnit {
        unit_index: 0,
        data: SecretBuffer::from_slice(&[0x42; UNIT]),
    }]
}

type Request<'a> = Pin<Box<dyn Future<Output = Result<Vec<CiphertextUnit>, CryptoError>> + 'a>>;

/// Poll the request with loopback I/O running for `wall` of real time, or
/// until it is ready, while paused time stays where the test put it: a
/// runtime that is never idle does not advance the clock.
async fn drive(
    request: &mut Request<'_>,
    wall: Duration,
) -> Poll<Result<Vec<CiphertextUnit>, CryptoError>> {
    let started = std::time::Instant::now();
    loop {
        if let Poll::Ready(result) = futures_util::poll!(request.as_mut()) {
            return Poll::Ready(result);
        }
        if started.elapsed() >= wall {
            return Poll::Pending;
        }
        tokio::task::yield_now().await;
    }
}

/// Drive the request until `ready` holds, within `PATIENCE`.
async fn drive_until(request: &mut Request<'_>, ready: impl Fn() -> bool, what: &str) {
    let started = std::time::Instant::now();
    while !ready() {
        assert!(
            drive(request, TICK).await.is_pending(),
            "the request ended before {what}"
        );
        assert!(started.elapsed() < PATIENCE, "{what} did not happen");
    }
}

fn assert_pending(poll: Poll<Result<Vec<CiphertextUnit>, CryptoError>>, at: Duration) {
    if let Poll::Ready(result) = poll {
        panic!("the request ended at {at:?}, before its {TIMEOUT:?} timeout: {result:?}");
    }
}

/// The request must end now, at its timeout, as a retryable request
/// timeout raised while the body was being read, not marked unsent: the
/// request was written.
async fn assert_timed_out(request: &mut Request<'_>) {
    let Poll::Ready(result) = drive(request, PATIENCE).await else {
        panic!("a body that stalled or trickled past the {TIMEOUT:?} timeout held the request");
    };
    let error = result.expect_err("the body never completed");
    assert_eq!(error.class(), ErrorClass::Retryable, "{error}");
    let message = error.to_string();
    assert!(message.contains("request timeout"), "{message}");
    // The head was read: the timeout ran out in the body, not the send.
    assert!(message.contains("body"), "{message}");
    assert!(!error.is_not_sent(), "{error:?}");
}

/// The next request must not go out on the stalled connection: it opens a
/// second one and is served in full.
async fn assert_next_request_uses_a_new_connection(
    endpoint: &Endpoint,
    provider: &HttpCryptoProvider,
) {
    let (context, units) = (context(), unit());
    let mut request: Request<'_> = Box::pin(provider.encrypt_batch(&context, &units));
    let Poll::Ready(result) = drive(&mut request, PATIENCE).await else {
        panic!("the next request did not finish on loopback");
    };
    let ciphertext = result.expect("a healthy connection serves the next request");
    assert_eq!(ciphertext[0].data, vec![0x42 ^ XOR; UNIT]);
    assert_eq!(endpoint.connections(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_body_that_stops_after_the_head_ends_at_the_timeout() {
    let endpoint = Endpoint::start(Body::Stall).await;
    let provider = endpoint.provider();
    let (context, units) = (context(), unit());
    let mut request: Request<'_> = Box::pin(provider.encrypt_batch(&context, &units));
    drive_until(
        &mut request,
        || endpoint.head_written(),
        "the head and part of the body were written",
    )
    .await;
    // Let the client read what was written.
    assert_pending(drive(&mut request, SETTLE).await, Duration::ZERO);

    tokio::time::advance(TIMEOUT - TICK).await;
    assert_pending(drive(&mut request, SETTLE).await, TIMEOUT - TICK);
    tokio::time::advance(TICK).await;
    assert_timed_out(&mut request).await;
    assert_eq!(endpoint.body_bytes(), PARTIAL);
    drop(request);

    assert_next_request_uses_a_new_connection(&endpoint, &provider).await;
}

#[tokio::test(start_paused = true)]
async fn a_body_that_trickles_past_the_timeout_ends_at_the_timeout() {
    let endpoint = Endpoint::start(Body::Trickle).await;
    let provider = endpoint.provider();
    let (context, units) = (context(), unit());
    let mut request: Request<'_> = Box::pin(provider.encrypt_batch(&context, &units));
    drive_until(
        &mut request,
        || endpoint.head_written(),
        "the head was written",
    )
    .await;

    // Each byte arrives well within any per-read bound; only the whole
    // request's bound can end it.
    let mut elapsed = Duration::ZERO;
    while elapsed + INTERVAL < TIMEOUT {
        tokio::time::advance(INTERVAL).await;
        elapsed += INTERVAL;
        let sent = endpoint.body_bytes();
        drive_until(
            &mut request,
            || endpoint.body_bytes() > sent,
            "the next byte was written",
        )
        .await;
        assert_pending(drive(&mut request, TICK).await, elapsed);
    }
    let remaining = TIMEOUT - elapsed;
    tokio::time::advance(remaining - TICK).await;
    assert_pending(drive(&mut request, SETTLE).await, TIMEOUT - TICK);
    tokio::time::advance(TICK).await;
    assert_timed_out(&mut request).await;
    let sent = endpoint.body_bytes();
    assert!(
        (19..UNIT).contains(&sent),
        "{sent} body bytes were sent before the timeout"
    );
    drop(request);

    assert_next_request_uses_a_new_connection(&endpoint, &provider).await;
}
