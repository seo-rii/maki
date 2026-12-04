//! `maki-crypto-websocket` — WebSocket/WSS remote crypto transport
//! (SPEC §18, §51).
//!
//! Protocol: one JSON object per text frame.
//! Request:  `{"id": n, "op": "encrypt"|"decrypt", "profile": …,
//!             "volume": …, "format": v,
//!             "items": [{"unit": u, "data": base64}, …]}`
//! (`profile`, `volume` and `format` are the crypto context a context-binding
//! provider must tie ciphertext to.)
//! Response: `{"id": n, "items": [{"unit": u, "data": base64}, …]}`
//!        or `{"id": n, "error": {"class": …, "message": …}}`
//! (each response item echoes the `unit` of the request item it answers, in
//! request order; a missing or different `unit` is a contract violation.)
//! Integrity errors require `class: "integrity"` and a `reason` of exactly
//! `"auth-tag-mismatch"` or `"context-mismatch"`; remote messages are ignored.
//! Context refusals require `class: "unsupported-context"` and a `reason` of
//! exactly `"unsupported-format-version"` or `"unsupported-compatibility-id"`.
//! The remaining classes are `"throttled"`, `"retryable"` and
//! `"bad-request"`; any other class, and either class above without one of
//! its reasons, is a contract violation.
//!
//! Concurrency-safe request/response correlation by `id`: responses may
//! arrive out of order; responses with unknown ids (stale, from an earlier
//! connection generation) are dropped. On connection failure, pending
//! requests fail `Retryable` and the next call reconnects transparently.
//! A failure before a request frame reached the connection (TCP, TLS, the
//! upgrade) is marked as not sent, so the dispatcher may fail it over.
//! Frame sizes are bounded in both directions. Invalid receive framing is
//! an endpoint contract failure, so that operation is never resent to it.
//! A connect resolves the URL's host and dials its addresses. The other
//! address family starts 300 ms after the first, as in the gRPC transport's
//! connector, or halfway to the connect's deadline if that is sooner, so a
//! short timeout still reaches it. Each family's addresses but the last
//! have an equal share of what is left of the request's timeout and the
//! last has the rest (gRPC gives each a fixed share), so one that never
//! answers does not use it up. TLS verifies the URL's host.

// Diagnostics go through `tracing`: the `print!` family panics when the
// write fails (a closed pipe, a full disk). Tests may print.
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use futures_util::future::BoxFuture;
use futures_util::{SinkExt, StreamExt};
use response::Value;
use rustls::pki_types::pem::PemObject as _;
#[cfg(test)]
use serde_json::json;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};
use tokio::task::AbortHandle;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};

use maki_crypto::remote::OTHER_FAMILY_DELAY;
use maki_crypto::{
    CiphertextUnit, CryptoCapabilities, CryptoContext, CryptoError, CryptoProvider, ErrorClass,
    PlaintextUnit, SecretBuffer,
};

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
mod request;
mod response;

/// TLS trust and optional mutual-TLS identity for a `wss://` endpoint.
///
/// The configured CA augments the platform and public roots. Client
/// certificate and key must be provided together. The key uses the protected
/// secret owner and is never included in debug output.
#[derive(Clone, Default)]
pub struct WsTlsOptions {
    pub ca_pem: Option<Vec<u8>>,
    pub client_cert_pem: Option<Vec<u8>>,
    pub client_key_pem: Option<Arc<SecretBuffer>>,
}

impl std::fmt::Debug for WsTlsOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsTlsOptions")
            .field(
                "ca_pem",
                &self
                    .ca_pem
                    .as_ref()
                    .map(|value| format!("{} bytes", value.len())),
            )
            .field(
                "client_cert_pem",
                &self
                    .client_cert_pem
                    .as_ref()
                    .map(|value| format!("{} bytes", value.len())),
            )
            .field(
                "client_key_pem",
                &self.client_key_pem.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Clone)]
pub struct WsProviderSpec {
    pub url: String,
    pub capabilities: CryptoCapabilities,
    pub timeout: Duration,
    pub max_frame_bytes: usize,
    pub tls: Option<WsTlsOptions>,
}

/// A URL may carry userinfo or a token query: print scheme and host only
/// (C-11).
pub fn redacted_url(url: &str) -> String {
    let no_query = url.split(['?', '#']).next().unwrap_or("");
    match no_query.split_once("://") {
        Some((scheme, rest)) => {
            let authority = rest.split('/').next().unwrap_or("");
            let host = authority.rsplit('@').next().unwrap_or("");
            format!("{scheme}://{host}/<redacted>")
        }
        None => "<redacted>".to_string(),
    }
}

impl std::fmt::Debug for WsProviderSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsProviderSpec")
            .field("url", &redacted_url(&self.url))
            .field("capabilities", &self.capabilities)
            .field("timeout", &self.timeout)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("tls", &self.tls)
            .finish()
    }
}

/// Each connection owns its replies, including while it drains after replacement.
type Pending = Arc<parking_lot::Mutex<PendingReplies>>;
type Reply = oneshot::Sender<Result<Value, CryptoError>>;

#[derive(Default)]
struct PendingReplies {
    by_id: HashMap<u64, (usize, Reply)>,
    by_size: BTreeSet<(usize, u64)>,
}

impl PendingReplies {
    fn insert(&mut self, id: u64, items: usize, reply: Reply) {
        if let Some((old, _)) = self.by_id.insert(id, (items, reply)) {
            self.by_size.remove(&(old, id));
        }
        self.by_size.insert((items, id));
    }

    fn remove(&mut self, id: u64) -> Option<Reply> {
        let (items, reply) = self.by_id.remove(&id)?;
        self.by_size.remove(&(items, id));
        Some(reply)
    }

    fn max_items(&self) -> usize {
        self.by_size.last().map_or(0, |(items, _)| *items)
    }
}

struct Connection {
    sender: mpsc::Sender<QueuedMessage>,
    generation: u64,
    cancellation: ConnectionCancellation,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.cancellation.stop_accepting();
    }
}

#[derive(Clone)]
struct ConnectionCancellation {
    task: AbortHandle,
    pending: Pending,
    dead_generation: Arc<AtomicU64>,
    generation: u64,
    owners: Arc<parking_lot::Mutex<RequestOwners>>,
}

struct RequestOwners {
    accepting: bool,
    active: usize,
}

// The queue retains a revocable owner, so cancelling a queued request erases
// its serialized frame even while another request's socket write is blocked.
type QueuedMessage = Arc<parking_lot::Mutex<Option<Message>>>;

impl ConnectionCancellation {
    fn register(&self) -> bool {
        let mut owners = self.owners.lock();
        if !owners.accepting || self.dead_generation.load(Ordering::SeqCst) >= self.generation {
            return false;
        }
        owners.active += 1;
        true
    }

    fn stop_accepting(&self) {
        let idle = {
            let mut owners = self.owners.lock();
            owners.accepting = false;
            owners.active == 0
        };
        if idle {
            self.retire();
        }
    }

    fn finish_request(&self, completed: bool) {
        let retire = {
            let mut owners = self.owners.lock();
            owners.active -= 1;
            if !completed {
                // Drain this generation without failing its live siblings.
                // New callers get a replacement; the final owner closes it.
                owners.accepting = false;
            }
            !owners.accepting && owners.active == 0
        };
        if retire {
            self.retire();
        }
    }

    fn retire(&self) {
        self.owners.lock().accepting = false;
        WsCryptoProvider::fail_pending_generation(
            &self.pending,
            &self.dead_generation,
            self.generation,
            &retryable("connection lost: retired"),
        );
        self.task.abort();
    }
}

struct PendingRequest<'a> {
    id: u64,
    cancellation: ConnectionCancellation,
    queued: QueuedMessage,
    /// The attempt's `handed_over`, cleared again when the request ends
    /// with its frame still in `queued`.
    handed_over: &'a AtomicBool,
    // Keep the writer alive when a replacement evicts a draining connection
    // from the provider's cache while this request still awaits a response.
    _sender: mpsc::Sender<QueuedMessage>,
    completed: bool,
}

impl Drop for PendingRequest<'_> {
    fn drop(&mut self) {
        self.cancellation.pending.lock().remove(self.id);
        // The writer takes a frame from its slot, under this mutex, before
        // it writes a byte of it. A frame still here was never written,
        // only queued (behind a write that has not finished, or on a
        // connection that was lost first), and erasing it makes sure it
        // never will be: the request was not sent.
        if self.queued.lock().take().is_some() {
            self.handed_over.store(false, Ordering::SeqCst);
        }
        self.cancellation.finish_request(self.completed);
    }
}

struct MarkDeadOnDrop {
    pending: Pending,
    dead_generation: Arc<AtomicU64>,
    generation: u64,
    failure: CryptoError,
}

impl Drop for MarkDeadOnDrop {
    fn drop(&mut self) {
        WsCryptoProvider::fail_pending_generation(
            &self.pending,
            &self.dead_generation,
            self.generation,
            &self.failure,
        );
    }
}

/// Where a connection's TCP stream comes from: the addresses the endpoint's
/// host resolves to, and a connection to one of them. The provider resolves
/// and dials itself, and runs TLS and the upgrade over the stream it gets.
/// Production uses the system resolver and a direct connection (no proxy is
/// read); tests substitute both to give a name addresses that never answer.
trait Dialer: Send + Sync {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> BoxFuture<'static, std::io::Result<Vec<SocketAddr>>>;
    fn dial(&self, address: SocketAddr) -> BoxFuture<'static, std::io::Result<TcpStream>>;
}

struct SystemDialer;

impl Dialer for SystemDialer {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> BoxFuture<'static, std::io::Result<Vec<SocketAddr>>> {
        let host = host.to_owned();
        // An IP literal is parsed without a lookup; a name goes to the
        // system resolver on a blocking thread.
        Box::pin(async move {
            Ok(tokio::net::lookup_host((host.as_str(), port))
                .await?
                .collect())
        })
    }

    fn dial(&self, address: SocketAddr) -> BoxFuture<'static, std::io::Result<TcpStream>> {
        Box::pin(TcpStream::connect(address))
    }
}

/// Dial the resolved `addresses`, racing the two families as hyper-util's
/// connector does for the gRPC transport. The family of the first address
/// goes first, the other family starts [`OTHER_FAMILY_DELAY`] later
/// (hyper-util's delay), or once half of what is left of `deadline` has
/// passed if that is sooner, or at once when the first family has failed
/// outright, and each family's addresses are dialed in turn (`dial_in_turn`).
/// Unlike that connector, which waits the 300 ms whatever its timeout, gives
/// every address a fixed `timeout / n` and keeps a family's first error, the
/// other family always has at least half of what is left, a family shares out
/// what is left of `deadline`, its last address has the rest, and the last
/// error is returned. The first stream that connects wins; the other family's
/// attempt is dropped, which closes its socket. Only the TCP connect is
/// raced: TLS and the upgrade run on the stream that won, and their failure
/// is never retried at another address.
async fn dial_addresses(
    dialer: &dyn Dialer,
    addresses: Vec<SocketAddr>,
    deadline: Option<tokio::time::Instant>,
) -> std::io::Result<TcpStream> {
    use futures_util::future::{select, Either};

    let first_is_ipv6 = addresses.first().is_some_and(SocketAddr::is_ipv6);
    let (first, other): (Vec<_>, Vec<_>) = addresses
        .into_iter()
        .partition(|address| address.is_ipv6() == first_is_ipv6);
    if other.is_empty() {
        return dial_in_turn(dialer, first, deadline).await;
    }
    let first = std::pin::pin!(dial_in_turn(dialer, first, deadline));
    // Not polled, so not dialed, before the delay or the first family's end.
    let other = std::pin::pin!(dial_in_turn(dialer, other, deadline));
    // With less than 600 ms left, a fixed 300 ms would leave the other
    // family less than half of it, or none: start it halfway instead.
    let delay = deadline.map_or(OTHER_FAMILY_DELAY, |deadline| {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        OTHER_FAMILY_DELAY.min(left / 2)
    });
    let delay = std::pin::pin!(tokio::time::sleep(delay));
    let (result, rest) = match select(first, delay).await {
        Either::Left((result, _delay)) => (result, Either::Right(other)),
        Either::Right(((), first)) => match select(first, other).await {
            Either::Left((result, other)) => (result, Either::Right(other)),
            Either::Right((result, first)) => (result, Either::Left(first)),
        },
    };
    match result {
        // Returning drops the attempt still pending.
        Ok(socket) => Ok(socket),
        Err(_) => rest.await,
    }
}

/// Dial `addresses` in the resolver's order, one at a time, and return the
/// first stream that connects, or the last failure. Each address but the
/// last may take an equal share of the time left to `deadline`, so one that
/// never answers leaves the others their time; the last has what remains,
/// bounded by the connect deadline itself. An address that fails sooner
/// leaves its time to those after it, and one whose share runs out is
/// dropped.
async fn dial_in_turn(
    dialer: &dyn Dialer,
    addresses: Vec<SocketAddr>,
    deadline: Option<tokio::time::Instant>,
) -> std::io::Result<TcpStream> {
    let mut last_error = None;
    let mut left = addresses.len();
    for address in addresses {
        let attempt = dialer.dial(address);
        left -= 1;
        let result = match deadline {
            Some(deadline) if left > 0 => {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let share = remaining / u32::try_from(left + 1).unwrap_or(u32::MAX);
                tokio::time::timeout(share, attempt)
                    .await
                    .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
            }
            _ => attempt.await,
        };
        match result {
            Ok(socket) => return Ok(socket),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "could not resolve to any address",
        )
    }))
}

pub struct WsCryptoProvider {
    spec: WsProviderSpec,
    dialer: Arc<dyn Dialer>,
    tls_connector: Result<Option<Connector>, String>,
    connection: AsyncMutex<Option<Connection>>,
    next_id: AtomicU64,
    generation: AtomicU64,
    /// Highest connection generation whose reader has exited. A registered
    /// connection at or below this is a corpse: requests must reconnect
    /// instead of sending into it (its responses can never arrive).
    dead_generation: Arc<AtomicU64>,
}

/// What the reader takes from one message of the peer.
enum Received {
    /// A ping or a pong, which tungstenite answers itself.
    Control,
    /// A response for the request `id`, or why its frame is refused.
    Response(u64, Result<Value, CryptoError>),
}

/// The reader's reading of one message. `items` gives how many response
/// items to keep: as many as the largest request registered on the
/// connection carries. An error ends the connection's generation.
fn receive(msg: Message, items: impl FnOnce() -> usize) -> Result<Received, CryptoError> {
    // Responses are JSON text frames with a numeric correlation id; only an
    // unknown or stale id is discarded. Anything else breaks the receive
    // contract and fails this generation at once, instead of leaving every
    // request to time out and be resent or retried under `stall` (BUG-117).
    // Payloads are still taken into guarded buffers before they drop.
    let text = matches!(msg, Message::Text(_));
    let control = matches!(msg, Message::Ping(_) | Message::Pong(_));
    let closing = matches!(msg, Message::Close(_));
    let frame = response::own_message(msg);
    if control {
        return Ok(Received::Control);
    }
    if closing {
        return Err(retryable("connection lost: closed"));
    }
    let violation = |what: &str| {
        CryptoError::Contract(format!(
            "websocket peer sent {what}; responses are JSON text frames with a numeric id"
        ))
    };
    if !text {
        return Err(violation("a non-text frame"));
    }
    // Later items are only counted, so a frame of many small items costs no
    // more than the items it may carry (`max_frame_bytes` bounds only wire
    // bytes).
    let Ok(value) = frame.parse(items()) else {
        return Err(violation("a text frame that is not a JSON response"));
    };
    let Some(id) = value.get("id").and_then(|v| v.as_u64()) else {
        return Err(violation("a response without a numeric id"));
    };
    let frame = if matches!(
        value
            .get("error")
            .and_then(|error| error.get("class"))
            .and_then(Value::as_str),
        Some("integrity" | "unsupported-context")
    ) && !value.valid_probe_envelope()
    {
        Err(CryptoError::Contract(
            "remote crypto provider returned an invalid probe error envelope".into(),
        ))
    } else {
        Ok(value)
    };
    Ok(Received::Response(id, frame))
}

#[cfg(test)]
fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn retryable(msg: impl std::fmt::Display) -> CryptoError {
    CryptoError::Retryable(msg.to_string())
}

/// HTTP upgrade authentication and TLS identity errors are endpoint failures,
/// just as in HTTP/gRPC. Only transient transport failures may reconnect with
/// the same credentials. Never format a remote body/header or credentialed URL.
///
/// Unlike an HTTP provider's 4xx, an upgrade refusal never answers a crypto
/// request: the upgrade is the same static GET on every connection. Any 4xx
/// other than 408/429 is therefore the endpoint's fault (a proxy that cannot
/// upgrade, a wrong route), never `NonRetryableRequest`, which would stop the
/// dispatcher from failing over and attach from quarantining the endpoint.
fn classify_connect(error: tokio_tungstenite::tungstenite::Error) -> CryptoError {
    use tokio_tungstenite::tungstenite::{error::ProtocolError, Error};

    match error {
        Error::Http(response) => {
            let code = response.status().as_u16();
            match code {
                429 => CryptoError::Throttled(format!("websocket upgrade HTTP {code}")),
                408 => retryable(format!("websocket upgrade HTTP {code}")),
                300..=499 => CryptoError::EndpointFatal(format!("websocket upgrade HTTP {code}")),
                500..=599 => retryable(format!("websocket upgrade HTTP {code}")),
                _ => CryptoError::EndpointFatal(format!("invalid websocket upgrade HTTP {code}")),
            }
        }
        // tokio-tungstenite's rustls connector carries handshake errors in
        // io::Error, so matching only Error::Tls misses certificate failures.
        Error::Io(error) if holds_tls_error(&error) => tls_failure(),
        Error::Tls(_) => CryptoError::EndpointFatal(
            "websocket TLS authentication or configuration failure".into(),
        ),
        // Name the cause, so a name that does not resolve, a refused
        // connection and a peer that closed during the upgrade read apart.
        Error::Io(error) => match io_cause(&error) {
            Some(cause) => retryable(format!("{BEFORE_UPGRADE}: {cause}")),
            None => retryable(BEFORE_UPGRADE),
        },
        Error::ConnectionClosed | Error::AlreadyClosed => {
            retryable(format!("{BEFORE_UPGRADE}: the connection was closed"))
        }
        Error::Protocol(ProtocolError::HandshakeIncomplete) => retryable(format!(
            "{BEFORE_UPGRADE}: the connection ended during the upgrade"
        )),
        _ => CryptoError::EndpointFatal("invalid websocket upgrade or configuration".into()),
    }
}

const BEFORE_UPGRADE: &str = "websocket connection failed before upgrade completed";

/// The largest header of a frame the client sends: two bytes, an eight-byte
/// extended length and the four-byte mask.
const MAX_CLIENT_FRAME_HEADER: usize = 14;

/// The connection's limits: `max_frame_bytes` bounds every frame received
/// and every request sent, and the output buffer holds one such request
/// beside tungstenite's write buffer. Unlimited (tungstenite's default), the
/// output buffer took a pong for every ping read while the socket could not
/// take more bytes, so a peer that sends pings and never reads grew the heap
/// without bound. Bounded, a pong that does not fit waits in tungstenite's
/// single reply slot, where the next ping's pong replaces it, and a request
/// that does not fit fails its connection's writer, which retires the
/// generation.
fn websocket_config(max_frame_bytes: usize) -> WebSocketConfig {
    let config = WebSocketConfig::default()
        .max_message_size(Some(max_frame_bytes))
        .max_frame_size(Some(max_frame_bytes));
    let max_write_buffer_size = config
        .write_buffer_size
        .saturating_add(max_frame_bytes)
        .saturating_add(MAX_CLIENT_FRAME_HEADER);
    config.max_write_buffer_size(max_write_buffer_size)
}

/// What a connect that failed before the upgrade shows of its cause: the
/// text of the deepest I/O error in `error`'s chain, the operating system's
/// (a refused connection), the resolver's (a name that does not resolve)
/// or the dialer's own, as the HTTP and gRPC transports show it. An I/O
/// error that holds a rustls error displays rustls's text, which can name
/// what the peer's certificate presents, so with one anywhere in the chain
/// nothing is shown.
fn io_cause(error: &std::io::Error) -> Option<String> {
    let mut io = error;
    let mut cause = Some(error as &(dyn std::error::Error + 'static));
    while let Some(error) = cause {
        if error.is::<rustls::Error>() {
            return None;
        }
        if let Some(error) = error.downcast_ref::<std::io::Error>() {
            io = error;
        }
        // As in `holds_tls_error`: an I/O error's `source()` skips its inner
        // error.
        cause = error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            .map(|inner| inner as &(dyn std::error::Error + 'static))
            .or_else(|| error.source());
    }
    Some(io.to_string())
}

/// A TLS authentication or protocol failure of the connection: an endpoint
/// failure, in the connection attempt and on an established connection.
fn tls_failure() -> CryptoError {
    CryptoError::EndpointFatal("websocket TLS authentication or protocol failure".into())
}

/// Whether a rustls error that fails the endpoint is in `error`'s chain
/// (`tls_trust::endpoint_tls_error`: not a write refused at the TLS 1.2
/// record limit, which ends only its connection, and looked for inside each
/// `io::Error` too, which is how the TLS stream reports one). An error's
/// text never decides.
fn holds_tls_error(error: &(dyn std::error::Error + 'static)) -> bool {
    maki_crypto::tls_trust::endpoint_tls_error(error).is_some()
}

/// The roots this transport trusts: the host's trust store, the compiled-in
/// public roots and the configured `ca_file`, the same for every remote
/// transport (`maki_crypto::tls_trust`). Read when the connector is built:
/// once with a TLS section, for every new connection without one.
fn trusted_roots(tls: &WsTlsOptions) -> Result<rustls::RootCertStore, String> {
    maki_crypto::tls_trust::trusted_roots(tls.ca_pem.as_deref()).map_err(|error| error.to_string())
}

fn is_wss(url: &str) -> bool {
    url.split_once("://")
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("wss"))
}

/// Whether `url` is a plaintext `ws://` URL whose host is neither
/// `localhost` nor a loopback address, the only hosts configuration
/// validation allows plaintext to. A URL that does not parse or names no
/// host is left to the handshake, which refuses it before any I/O.
fn plaintext_to_a_remote_host(url: &str) -> bool {
    use tokio_tungstenite::tungstenite::http::Uri;

    let Ok(uri) = url.parse::<Uri>() else {
        return false;
    };
    let plaintext = uri
        .scheme_str()
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("ws"));
    let Some(host) = uri.host().filter(|_| plaintext) else {
        return false;
    };
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    !(host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback()))
}

impl WsCryptoProvider {
    pub fn new(mut spec: WsProviderSpec) -> Self {
        // The handshake library compares ws/wss literally. Preserve the path and query.
        if let Some(end) = spec.url.find("://") {
            spec.url[..end].make_ascii_lowercase();
        }
        // Preserve deferred default-root loading: a WSS connection without
        // explicit TLS options reloads the host's trust store on every new
        // connection. Any other URL is checked now: its refusal, kept here,
        // fails every connect before any I/O.
        let tls_connector = if spec.tls.is_some() || !is_wss(&spec.url) {
            Self::build_tls_connector(&spec)
        } else {
            Ok(None)
        };
        Self {
            spec,
            dialer: Arc::new(SystemDialer),
            tls_connector,
            connection: AsyncMutex::new(None),
            next_id: AtomicU64::new(1),
            generation: AtomicU64::new(0),
            dead_generation: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Construct a provider after validating its TLS configuration, and that
    /// a plaintext `ws://` URL names a loopback host.
    pub fn new_checked(spec: WsProviderSpec) -> Result<Self, CryptoError> {
        let provider = Self::new(spec);
        if let Err(message) = &provider.tls_connector {
            return Err(CryptoError::ProviderFatal(message.clone()));
        }
        Ok(provider)
    }

    fn build_tls_connector(spec: &WsProviderSpec) -> Result<Option<Connector>, String> {
        let is_wss = is_wss(&spec.url);
        if spec.tls.is_some() && !is_wss {
            return Err("websocket TLS options require a wss:// URL".into());
        }
        if !is_wss {
            // Block plaintext never crosses the network in clear, whoever
            // built this provider: configuration validation refuses such an
            // endpoint too, as the gRPC provider does itself.
            if plaintext_to_a_remote_host(&spec.url) {
                return Err("plaintext ws:// endpoints are permitted only on loopback".into());
            }
            return Ok(None);
        }
        // Always supply our own WSS connector, including the default-root
        // case. Without a process default, the dependency's fallback infers
        // a provider from crate features and panics if both backends exist.
        let default_tls = WsTlsOptions::default();
        let tls = spec.tls.as_ref().unwrap_or(&default_tls);
        if tls.client_cert_pem.is_some() != tls.client_key_pem.is_some() {
            return Err("client certificate and private key must be configured together".into());
        }

        let roots = trusted_roots(tls)?;

        let identity = match (&tls.client_cert_pem, &tls.client_key_pem) {
            (Some(cert_pem), Some(key_pem)) => {
                let certificates = rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|error| format!("bad client certificate: {error}"))?;
                if certificates.is_empty() {
                    return Err("bad client certificate: PEM contains no certificates".into());
                }
                let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.expose())
                    .map_err(|error| format!("bad client private key: {error}"))?;
                Some((certificates, key))
            }
            (None, None) => None,
            _ => unreachable!("certificate/key pairing checked above"),
        };
        // An embedder's installed crypto provider, else ring, without
        // installing process state (`tls_trust::client_config`).
        let config = maki_crypto::tls_trust::client_config(roots, identity)
            .map_err(|error| error.to_string())?;
        Ok(Some(Connector::Rustls(Arc::new(config))))
    }

    /// Fail only the requests owned by the retiring connection generation.
    fn fail_pending_generation(
        pending: &Pending,
        dead_generation: &AtomicU64,
        generation: u64,
        failure: &CryptoError,
    ) {
        let mut map = pending.lock();
        // Publish death and its verdict under the same lock. Otherwise a
        // reconnect could see the dead flag and retire this connection with
        // a generic Retryable sweep before its Contract reaches the callers.
        dead_generation.fetch_max(generation, Ordering::SeqCst);
        let replies = std::mem::take(&mut *map);
        drop(map);
        for (_, tx) in replies.by_id.into_values() {
            let _ = tx.send(Err(failure.duplicate()));
        }
    }

    /// Connect within `timeout`, and no later than `until`: a request's
    /// attempt passes its own deadline, which may have run while it waited
    /// for the connection mutex.
    async fn connect(
        &self,
        until: Option<tokio::time::Instant>,
    ) -> Result<Connection, CryptoError> {
        self.connect_with_tls(until, || {
            match self
                .tls_connector
                .as_ref()
                .map_err(|message| CryptoError::ProviderFatal(message.clone()))?
            {
                Some(connector) => Ok(Some(connector.clone())),
                // Build an explicit WSS connector for every default-root connect,
                // retaining native-root reloads without the implicit TLS provider.
                None => Self::build_tls_connector(&self.spec).map_err(CryptoError::ProviderFatal),
            }
        })
        .await
    }

    /// `connect_async_tls_with_config` with the TCP connection made here: the
    /// URL's host and port, its addresses from the dialer, dialed within
    /// `deadline` by `dial_addresses`, then TLS and the upgrade over the
    /// stream. TLS verifies the certificate against the URL's host, never an
    /// address it resolved to.
    async fn open_websocket(
        &self,
        deadline: Option<tokio::time::Instant>,
        config: WebSocketConfig,
        connector: Option<Connector>,
    ) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, CryptoError> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
        use tokio_tungstenite::tungstenite::error::{Error, UrlError};

        let handshake = async {
            let request = self.spec.url.as_str().into_client_request()?;
            let uri = request.uri();
            let host = uri.host().ok_or(Error::Url(UrlError::NoHostName))?;
            // An IPv6 literal without its brackets, as the resolver takes it.
            let host = maki_crypto::remote::unbracketed_host(host).to_owned();
            let port = uri
                .port_u16()
                .or(match uri.scheme_str() {
                    Some("wss") => Some(443),
                    Some("ws") => Some(80),
                    _ => None,
                })
                .ok_or(Error::Url(UrlError::UnsupportedUrlScheme))?;
            let addresses = self.dialer.resolve(&host, port).await?;
            let socket = dial_addresses(&*self.dialer, addresses, deadline).await?;
            // Requests are pipelined on this connection, one small frame per
            // write: with Nagle's algorithm on, each frame written while the
            // previous one is unacknowledged waits for that acknowledgement
            // (the previous response, or the peer's delayed ACK). The gRPC
            // transport and reqwest disable it too.
            socket.set_nodelay(true)?;
            tokio_tungstenite::client_async_tls_with_config(
                request,
                socket,
                Some(config),
                connector,
            )
            .await
        };
        let (ws, _response) = handshake.await.map_err(|error| {
            let error = classify_connect(error);
            // The classified error, which holds no URL and no peer text.
            tracing::debug!("websocket connection attempt failed: {error}");
            error
        })?;
        Ok(ws)
    }

    // Keep TLS preparation inside the connection budget. The injectable loader
    // also lets the deadline tests model a slow synchronous native-root scan.
    async fn connect_with_tls(
        &self,
        until: Option<tokio::time::Instant>,
        prepare_tls: impl FnOnce() -> Result<Option<Connector>, CryptoError>,
    ) -> Result<Connection, CryptoError> {
        // The addresses share what is left of this deadline, so it must not
        // reach past the request that asked for the connection.
        let deadline = [
            tokio::time::Instant::now().checked_add(self.spec.timeout),
            until,
        ]
        .into_iter()
        .flatten()
        .min();
        let connector = prepare_tls()?;
        // Native-root discovery is synchronous and cannot be preempted here.
        // Once it returns, an exhausted budget must not open a socket, and
        // network setup receives only the time left from this same deadline.
        if deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
            return Err(retryable("websocket connect timeout"));
        }
        let config = websocket_config(self.spec.max_frame_bytes);
        // Resolution, the TCP connect and the HTTP upgrade have no timeout of
        // their own: a peer that accepts and never answers would hold the
        // connection mutex forever, and with it every request on this
        // provider (C-05). The deadline also divides the time among each
        // family's resolved addresses, so one that never answers cannot
        // spend it all.
        let connection = self.open_websocket(deadline, config, connector);
        let ws = match deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, connection)
                .await
                .map_err(|_| retryable("websocket connect timeout"))?,
            // Match Tokio's relative timeout behavior for durations too large
            // to represent as an Instant: keep polling without a deadline.
            None => connection.await,
        }?;

        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let (mut sink, mut source) = ws.split();
        let (tx, mut rx) = mpsc::channel::<QueuedMessage>(64);

        // One task owns both halves. Completion of either future drops the
        // other, and aborting the owner always releases the whole socket.
        let writer = async move {
            while let Some(queued) = rx.recv().await {
                let message = queued.lock().take();
                let Some(msg) = message else { continue };
                if sink.send(msg).await.is_err() {
                    return;
                }
            }
        };

        // Correlate responses only with requests on this generation.
        let pending = Pending::default();
        let connection_pending = pending.clone();
        let dead_generation = self.dead_generation.clone();
        let reader_pending = pending.clone();
        let reader = async move {
            loop {
                match source.next().await {
                    Some(Ok(msg)) => {
                        // A request registers before it is sent, so a frame
                        // answering it can only reach a request registered on
                        // this generation already: keeping as many items as
                        // the largest of those loses none it could deliver.
                        let received = match receive(msg, || reader_pending.lock().max_items()) {
                            Ok(received) => received,
                            Err(failure) => return failure,
                        };
                        let Received::Response(id, frame) = received else {
                            // tungstenite answers pings itself.
                            continue;
                        };
                        let response = reader_pending.lock().remove(id);
                        match response {
                            Some(tx) => {
                                let _ = tx.send(frame);
                            }
                            None => {
                                // Stale or foreign response (SPEC §51):
                                // never delivered to a caller.
                                tracing::debug!("websocket: stale response id {id} dropped");
                            }
                        }
                    }
                    Some(Err(e)) => {
                        tracing::debug!("websocket: reader exited: {e}");
                        use tokio_tungstenite::tungstenite::{error::ProtocolError, Error};
                        return match e {
                            Error::Capacity(_) | Error::Utf8 => CryptoError::Contract(
                                "websocket peer violated the receive size or encoding contract"
                                    .into(),
                            ),
                            // EOF without a closing handshake is an ordinary
                            // lost transport, including during peer failover.
                            Error::Protocol(ProtocolError::ResetWithoutClosingHandshake) => {
                                retryable("connection lost: closed")
                            }
                            Error::Protocol(_) => CryptoError::Contract(
                                "websocket peer violated the receive framing contract".into(),
                            ),
                            // A TLS protocol failure under the connection (a
                            // record that does not decrypt, a fatal alert)
                            // is an endpoint failure, as in the connection
                            // attempt. A request it reaches was handed to the
                            // connection and may have been sent: `request`
                            // does not mark it unsent, and does not send it
                            // again on a new connection.
                            Error::Io(error) if holds_tls_error(&error) => tls_failure(),
                            _ => retryable("connection lost: closed"),
                        };
                    }
                    None => {
                        return retryable("connection lost: closed");
                    }
                }
            }
        };
        let task = tokio::spawn(async move {
            // Natural exit and abort share the same generation-scoped
            // cleanup, including failure of the writer before a response.
            let mut mark_dead = MarkDeadOnDrop {
                pending,
                dead_generation,
                generation,
                failure: retryable("connection lost: closed"),
            };
            tokio::select! {
                // Preserve a receive verdict when the writer has also
                // stopped. Mark/sweep atomically for this generation on drop,
                // before callers can reconnect or retire its pending peers.
                biased;
                failure = reader => { mark_dead.failure = failure; },
                _ = writer => {},
            }
        });

        Ok(Connection {
            sender: tx,
            generation,
            cancellation: ConnectionCancellation {
                task: task.abort_handle(),
                pending: connection_pending,
                dead_generation: self.dead_generation.clone(),
                generation,
                owners: Arc::new(parking_lot::Mutex::new(RequestOwners {
                    accepting: true,
                    active: 0,
                })),
            },
        })
    }

    /// `handed_over` becomes true in the same poll that queues the request
    /// frame for the connection's writer. Until then no byte of the request
    /// can have been written: TCP, TLS and the upgrade carry none of it.
    /// When the attempt ends, by its result or by being dropped, a frame the
    /// writer has not taken from its slot is erased and `handed_over` is
    /// cleared again (`PendingRequest::drop`): it waited in the send queue
    /// and no byte of it was written.
    /// `lost_reused` becomes true when the request was registered on a
    /// connection this attempt did not open and that connection then ended
    /// under it (its writer gone, or its reader failing its requests); a
    /// timeout never sets it.
    async fn request_once(
        &self,
        id: u64,
        items: usize,
        encoded: SecretBuffer,
        handed_over: &AtomicBool,
        lost_reused: &AtomicBool,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Value, CryptoError> {
        let queued = Arc::new(parking_lot::Mutex::new(Some(request::into_message(
            encoded,
        )?)));

        let (tx, rx) = oneshot::channel();
        let mut reply = Some(tx);
        let (mut pending_request, reused) = {
            let mut guard = self.connection.lock().await;
            let mut reused;
            loop {
                let connecting = guard.is_none();
                reused = !connecting;
                if connecting {
                    *guard = Some(self.connect(deadline).await?);
                }
                let conn = guard.as_ref().unwrap();
                // Publish the owner and reply under the same lock used to
                // mark/sweep dead generations, so a dying reader cannot miss
                // a request registered just after its final sweep.
                let registered = {
                    let mut pending = conn.cancellation.pending.lock();
                    if conn.cancellation.register() {
                        pending.insert(id, items, reply.take().unwrap());
                        true
                    } else {
                        false
                    }
                };
                if registered {
                    break;
                }
                // A cancelled request stops new admissions to its generation.
                // Existing request owners retain the old socket until done.
                *guard = None;
                if connecting {
                    // A peer may close immediately after its handshake. Let
                    // the dispatcher's retry policy handle that failure.
                    return Err(retryable(
                        "websocket connection closed before request registration",
                    ));
                }
            }
            let conn = guard.as_ref().unwrap();
            let generation = conn.generation;
            let pending_request = PendingRequest {
                id,
                cancellation: conn.cancellation.clone(),
                queued: queued.clone(),
                handed_over,
                _sender: conn.sender.clone(),
                completed: false,
            };
            let sent = tokio::time::timeout(self.spec.timeout, conn.sender.send(queued)).await;
            if matches!(sent, Ok(Ok(()))) {
                handed_over.store(true, Ordering::SeqCst);
            } else {
                // Writer gone or wedged: drop this connection if it's still
                // the registered one.
                if reused && matches!(sent, Ok(Err(_))) {
                    lost_reused.store(true, Ordering::SeqCst);
                }
                if guard.as_ref().map(|c| c.generation) == Some(generation) {
                    conn.cancellation.retire();
                    *guard = None;
                }
                return Err(retryable("websocket send failed"));
            }
            (pending_request, reused)
        };

        match tokio::time::timeout(self.spec.timeout, rx).await {
            Ok(Ok(result)) => {
                if result.is_ok() {
                    pending_request.completed = true;
                } else if reused {
                    lost_reused.store(true, Ordering::SeqCst);
                }
                result
            }
            Ok(Err(_)) => {
                if reused {
                    lost_reused.store(true, Ordering::SeqCst);
                }
                Err(retryable("websocket response channel closed"))
            }
            Err(_) => {
                // Stop reusing this generation, allowing live sibling
                // requests to finish before its final owner closes it.
                Err(retryable("websocket request timeout"))
            }
        }
    }

    /// One logical request, sent once more on a new connection only when
    /// the connection it found open (one an earlier request opened) was lost
    /// under it with a retryable failure: a peer may close an idle
    /// connection just as a request is written to it. That second attempt
    /// starts at once, outside the dispatcher's backoff and retry budget
    /// (SPEC §31, §32), so it is kept to that one case. Every other failure,
    /// of a connection the attempt opened (connect, TLS, a refused upgrade,
    /// a lost connection) or a timeout, is returned to the dispatcher, which
    /// retries it with backoff and charges the retry to the endpoint's
    /// budget. A provider that is not `retry_safe` is never sent the same
    /// request twice (review M-010): the transport failure is surfaced
    /// as-is. A failure before the connection's writer took the
    /// frame of any attempt (connect, TLS, upgrade, the send queue, or the
    /// attempt timeout or a lost connection while the frame still waited in
    /// that queue) is marked [`CryptoError::not_sent`], so the dispatcher
    /// may send the request to a peer.
    async fn request(
        &self,
        op: &str,
        context: &CryptoContext,
        items: &[(u64, &[u8])],
    ) -> Result<Vec<SecretBuffer>, CryptoError> {
        let mut last_err = None;
        // Whether any attempt of this call may have written its frame.
        let mut may_have_sent = false;
        let attempts = if self.spec.capabilities.retry_safe {
            2
        } else {
            1
        };
        for _attempt in 0..attempts {
            let id = self.next_id.fetch_add(1, Ordering::SeqCst);
            let encoded =
                request::encode_request(id, op, context, items, self.spec.max_frame_bytes)?;
            // A single attempt budget includes the connection mutex queue,
            // connection setup, send queue and response wait. Timing each IO
            // stage alone lets concurrent callers wait through every earlier
            // handshake before starting their own full timeout. Dropping the
            // attempt keeps PendingRequest's generation-scoped cleanup and
            // live-sibling ownership unchanged.
            let handed_over = AtomicBool::new(false);
            let lost_reused = AtomicBool::new(false);
            // A connection this attempt opens ends with the attempt, also
            // after the attempt waited for the connection mutex.
            let deadline = tokio::time::Instant::now().checked_add(self.spec.timeout);
            let result = tokio::time::timeout(
                self.spec.timeout,
                self.request_once(
                    id,
                    items.len(),
                    encoded,
                    &handed_over,
                    &lost_reused,
                    deadline,
                ),
            )
            .await
            .unwrap_or_else(|_| Err(retryable("websocket request timeout")));
            may_have_sent |= handed_over.load(Ordering::SeqCst);
            let result = result.map_err(|error| {
                if may_have_sent {
                    error
                } else {
                    error.not_sent()
                }
            });
            match result {
                Ok(response) => return self.parse_response(&response, items),
                Err(e)
                    if e.class() == ErrorClass::Retryable && lost_reused.load(Ordering::SeqCst) =>
                {
                    last_err = Some(e)
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap())
    }

    /// Every response item must echo its request unit, in request order
    /// (review M-012): a reordered, duplicated, dropped, or foreign item is
    /// a contract violation, never silently re-labelled by position.
    fn parse_response(
        &self,
        response: &Value,
        requested: &[(u64, &[u8])],
    ) -> Result<Vec<SecretBuffer>, CryptoError> {
        let expected = requested.len();
        if let Some(error) = response.get("error") {
            // The remote error *message* is untrusted and may reflect secrets
            // or inject log lines: it is dropped. Only the allowlisted `class`
            // token (from our own protocol) selects the error, and the message
            // is a fixed description — no remote text (MAKI-016 / FUP-006).
            let class = error.get("class").and_then(|c| c.as_str()).unwrap_or("");
            // The error a `reason` token names, the same in every transport.
            let reason = |error: &Value| {
                error
                    .get("reason")
                    .and_then(Value::as_str)
                    .and_then(|reason| maki_crypto::remote::refusal_reason(reason.as_bytes()))
            };
            return Err(match class {
                "throttled" => {
                    CryptoError::Throttled("remote crypto provider signalled throttling".into())
                }
                "retryable" => CryptoError::Retryable(
                    "remote crypto provider signalled a retryable error".into(),
                ),
                "bad-request" => CryptoError::NonRetryableRequest(
                    "remote crypto provider rejected the request".into(),
                ),
                // Each class takes only its own tokens.
                "integrity" => match reason(error) {
                    Some(error @ CryptoError::Integrity(_)) => error,
                    _ => CryptoError::Contract(
                        "remote crypto provider returned an unrecognized integrity reason".into(),
                    ),
                },
                "unsupported-context" => match reason(error) {
                    Some(error @ CryptoError::UnsupportedContext(_)) => error,
                    _ => CryptoError::Contract(
                        "remote crypto provider returned an unrecognized context refusal".into(),
                    ),
                },
                _ => CryptoError::Contract(
                    "remote crypto provider returned an unrecognized error class".into(),
                ),
            });
        }
        let (length, items) = response
            .get("items")
            .and_then(|i| i.as_array())
            .ok_or_else(|| CryptoError::Contract("response missing items array".to_string()))?;
        if length != expected {
            return Err(CryptoError::Contract(format!(
                "response has {length} item(s), expected {expected}"
            )));
        }
        // The reader keeps as many items as the largest request registered
        // when the frame arrived. Fewer than this request's own count means
        // the frame arrived before the request was sent.
        if items.len() != length {
            return Err(CryptoError::Contract(
                "response arrived before its request was sent".into(),
            ));
        }
        items
            .iter()
            .zip(requested.iter())
            .enumerate()
            .map(|(position, (item, (unit, _)))| {
                let echoed = item.get("unit").and_then(|u| u.as_u64());
                if echoed != Some(*unit) {
                    return Err(CryptoError::Contract(format!(
                        "response item {position} echoes unit {echoed:?}, expected {unit}"
                    )));
                }
                let data = item
                    .get("data")
                    .and_then(|d| d.as_str())
                    .ok_or_else(|| CryptoError::Contract("item missing data".to_string()))?;
                // STANDARD requires complete four-byte groups, including
                // canonical padding. Divide before multiplying so the exact
                // output length cannot overflow. A nonempty group yields
                // three bytes before subtracting at most two padding bytes.
                let bytes = data.as_bytes();
                if !bytes.len().is_multiple_of(4) {
                    return Err(CryptoError::Contract(
                        "bad base64: invalid encoded length".into(),
                    ));
                }
                let padding =
                    usize::from(bytes.ends_with(b"=")) + usize::from(bytes.ends_with(b"=="));
                let decoded_len = bytes.len() / 4 * 3 - padding;
                // Own the zeroization/page-lock guard before the first
                // decoded byte. A late decoder failure wipes partial output;
                // a later item failure also wipes all earlier decoded items.
                let mut decoded = SecretBuffer::zeroed(decoded_len);
                let written = base64::engine::general_purpose::STANDARD
                    .decode_slice(data, decoded.expose_mut())
                    .map_err(|e| CryptoError::Contract(format!("bad base64: {e}")))?;
                if written != decoded_len {
                    return Err(CryptoError::Contract(
                        "bad base64: decoded length mismatch".into(),
                    ));
                }
                Ok(decoded)
            })
            .collect()
    }
}

#[async_trait]
impl CryptoProvider for WsCryptoProvider {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        Ok(self.spec.capabilities.clone())
    }

    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        let payloads: Vec<(u64, &[u8])> = items
            .iter()
            .map(|i| (i.unit_index, i.data.expose()))
            .collect();
        let results = self.request("encrypt", context, &payloads).await?;
        Ok(results
            .into_iter()
            .zip(items.iter())
            .map(|(data, item)| CiphertextUnit {
                unit_index: item.unit_index,
                data: data.into_vec(),
            })
            .collect())
    }

    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        let payloads: Vec<(u64, &[u8])> = items
            .iter()
            .map(|i| (i.unit_index, i.data.as_slice()))
            .collect();
        let results = self.request("decrypt", context, &payloads).await?;
        Ok(results
            .into_iter()
            .zip(items.iter())
            .map(|(data, item)| PlaintextUnit {
                unit_index: item.unit_index,
                data,
            })
            .collect())
    }
}

#[cfg(test)]
#[path = "decoded_response_tests.rs"]
mod decoded_response_tests;

#[cfg(test)]
#[path = "request_secret_tests.rs"]
mod request_secret_tests;

#[cfg(test)]
#[path = "response_secret_tests.rs"]
mod response_secret_tests;

#[cfg(test)]
#[path = "connect_deadline_tests.rs"]
mod connect_deadline_tests;

#[cfg(test)]
mod connect_address_tests;

#[cfg(test)]
mod cancellation_tests;

#[cfg(test)]
mod queued_frame_tests;

#[cfg(test)]
mod trust_tests;

#[cfg(test)]
mod tls_error_tests {
    use super::holds_tls_error;

    /// rustls refuses a write once this side's TLS 1.2 keys reach their
    /// record limit: that ends the connection, not the endpoint.
    #[test]
    fn a_write_refused_at_the_tls12_record_limit_is_not_a_tls_failure() {
        let refused =
            std::io::Error::new(std::io::ErrorKind::InvalidData, rustls::Error::EncryptError);
        assert!(!holds_tls_error(&refused));
        let broken =
            std::io::Error::new(std::io::ErrorKind::InvalidData, rustls::Error::DecryptError);
        assert!(holds_tls_error(&broken));
    }
}

#[cfg(test)]
mod pending_reply_tests {
    use super::*;

    #[test]
    fn decoder_limit_tracks_surviving_requests_on_this_connection() {
        let mut pending = PendingReplies::default();
        for (id, items) in [(1, 2), (2, 8), (3, 8)] {
            pending.insert(id, items, oneshot::channel().0);
        }
        assert_eq!(pending.max_items(), 8);
        pending.remove(2);
        assert_eq!(pending.max_items(), 8);
        pending.remove(3);
        assert_eq!(pending.max_items(), 2);
        pending.remove(1);
        assert_eq!(pending.max_items(), 0);
    }
}
