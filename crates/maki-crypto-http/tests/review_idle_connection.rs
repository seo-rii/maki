//! A connection left idle in the client's pool can be closed by the server
//! (its keep-alive timeout ran out) while the next request is being written
//! on it. That request fails after it may have been sent, so a provider that
//! is not retry-safe would return an I/O error although the endpoint is
//! healthy. Such a provider therefore never reuses a connection: each request
//! opens its own. A retry-safe provider reuses one only while it has been idle
//! for less than `IDLE_CONNECTION_TIMEOUT`, below the keep-alive timeout of
//! common servers, instead of reqwest's 90 s.
//!
//! The endpoint answers each connection's first request. A later request on
//! the same connection is what the race looks like from the client: the
//! server reads it and closes the connection without an answer, or (a proxy
//! such as HAProxy) answers 408 and closes it.

use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use maki_crypto::{
    BatchCapability, Capability, CryptoCapabilities, CryptoContext, CryptoProvider, PlaintextUnit,
    SecretBuffer,
};
use maki_crypto_http::{
    BodySpec, HttpCryptoProvider, HttpProviderSpec, OpSpec, PayloadEncoding, RespKind, RespSpec,
    IDLE_CONNECTION_TIMEOUT,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const UNIT: usize = 64;
const XOR: u8 = 0x3c;
const TICK: Duration = Duration::from_millis(1);
/// Wall-clock bound on loopback I/O under paused time.
const PATIENCE: Duration = Duration::from_secs(10);

/// What the endpoint does with a request that arrives on a connection that
/// has already served one.
#[derive(Clone, Copy, Debug)]
enum Reused {
    /// Answer it, as a server whose keep-alive timeout has not run out.
    Answer,
    /// Read it and close the connection without an answer: the server's
    /// keep-alive timeout ran out while the request was on its way.
    Close,
    /// Read it, answer 408 and close: a proxy's idle timeout.
    RequestTimeout,
}

/// One request the endpoint read: the connection it came on (numbered from
/// 0 in accept order) and whether it was answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Served {
    connection: usize,
    answered: bool,
}

struct Endpoint {
    url: String,
    served: Arc<parking_lot::Mutex<Vec<Served>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Endpoint {
    async fn start(reused: Reused) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let served = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let log = served.clone();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            for connection in 0..=usize::MAX {
                let (socket, _) = listener.accept().await.unwrap();
                connections.spawn(serve(socket, connection, reused, log.clone()));
            }
        });
        Self { url, served, task }
    }

    fn served(&self) -> Vec<Served> {
        self.served.lock().clone()
    }

    fn provider(&self, retry_safe: bool) -> HttpCryptoProvider {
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
                provider_id: "http-idle".into(),
                crypto_compatibility_id: "http-idle-v1".into(),
                supported_plaintext_sizes: vec![UNIT as u32],
                max_ciphertext_size: UNIT as u32,
                stateless: true,
                retry_safe,
                batch: BatchCapability {
                    supported: false,
                    max_items: 1,
                    max_bytes: UNIT as u64,
                },
                integrity: Capability::Absent,
                context_binding: Capability::Absent,
                replay_protection: Capability::Absent,
            },
            timeout: Duration::from_secs(10),
            max_response_bytes: 4096,
            tls: None,
        })
        .unwrap()
    }
}

/// Serve the requests of one connection in turn, the first with an answer
/// that keeps the connection open, later ones as `reused` says.
async fn serve(
    mut socket: TcpStream,
    connection: usize,
    reused: Reused,
    log: Arc<parking_lot::Mutex<Vec<Served>>>,
) {
    let mut buffer = Vec::new();
    for request in 0.. {
        let Some(body) = read_request(&mut socket, &mut buffer).await else {
            return;
        };
        let answer = request == 0 || matches!(reused, Reused::Answer);
        log.lock().push(Served {
            connection,
            answered: answer,
        });
        if answer {
            let ciphertext: Vec<u8> = body.iter().map(|byte| byte ^ XOR).collect();
            let mut response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                ciphertext.len()
            )
            .into_bytes();
            response.extend_from_slice(&ciphertext);
            if socket.write_all(&response).await.is_err() {
                return;
            }
            continue;
        }
        if matches!(reused, Reused::RequestTimeout) {
            let _ = socket
                .write_all(b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
        let _ = socket.shutdown().await;
        return;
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
        volume_uuid: uuid::Uuid::from_u128(0x1d1e),
        format_version: 1,
        crypto_compatibility_id: "http-idle-v1".into(),
    }
}

fn unit() -> [PlaintextUnit; 1] {
    [PlaintextUnit {
        unit_index: 0,
        data: SecretBuffer::from_slice(&[0x42; UNIT]),
    }]
}

/// Encrypt one unit with loopback I/O running, while paused time stays
/// where the test put it: a runtime that is never idle does not advance the
/// clock (an idle one would jump to the request's timeout).
async fn encrypt(provider: &HttpCryptoProvider) {
    let (context, units) = (context(), unit());
    let mut request = provider.encrypt_batch(&context, &units);
    let started = std::time::Instant::now();
    let result = loop {
        if let Poll::Ready(result) = futures_util::poll!(&mut request) {
            break result;
        }
        assert!(
            started.elapsed() < PATIENCE,
            "the request did not finish on loopback"
        );
        tokio::task::yield_now().await;
    };
    let ciphertext = result.expect("a healthy endpoint serves the request");
    assert_eq!(ciphertext[0].data, vec![0x42 ^ XOR; UNIT]);
}

fn first(connection: usize) -> Served {
    Served {
        connection,
        answered: true,
    }
}

#[tokio::test(start_paused = true)]
async fn a_provider_that_is_not_retry_safe_never_sends_on_a_connection_the_server_may_close() {
    for reused in [Reused::Close, Reused::RequestTimeout] {
        let endpoint = Endpoint::start(reused).await;
        let provider = endpoint.provider(false);
        for _ in 0..3 {
            encrypt(&provider).await;
        }
        assert_eq!(
            endpoint.served(),
            vec![first(0), first(1), first(2)],
            "{reused:?}: every request must open its own connection"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_retry_safe_provider_reuses_a_connection_only_while_it_has_been_idle_briefly() {
    let endpoint = Endpoint::start(Reused::Answer).await;
    let provider = endpoint.provider(true);
    encrypt(&provider).await;
    tokio::time::advance(IDLE_CONNECTION_TIMEOUT - TICK).await;
    encrypt(&provider).await;
    assert_eq!(
        endpoint.served(),
        vec![first(0), first(0)],
        "a connection idle for less than the bound is reused"
    );

    tokio::time::advance(IDLE_CONNECTION_TIMEOUT + TICK).await;
    encrypt(&provider).await;
    assert_eq!(
        endpoint.served(),
        vec![first(0), first(0), first(1)],
        "a connection idle for longer than the bound is not reused"
    );
}

#[tokio::test(start_paused = true)]
async fn a_retry_safe_provider_does_not_send_on_a_connection_idle_past_the_bound() {
    for reused in [Reused::Close, Reused::RequestTimeout] {
        let endpoint = Endpoint::start(reused).await;
        let provider = endpoint.provider(true);
        encrypt(&provider).await;
        // A server whose keep-alive timeout is a little longer than the
        // bound: the connection is not used again, so the request is not
        // written into the server's close.
        tokio::time::advance(IDLE_CONNECTION_TIMEOUT + TICK).await;
        encrypt(&provider).await;
        assert_eq!(endpoint.served(), vec![first(0), first(1)], "{reused:?}");
    }
}
