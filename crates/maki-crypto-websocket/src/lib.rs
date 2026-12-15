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
//! A success response may carry `"error": null`, which is read as no
//! `error` member; any other `error` value is an error response.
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

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
#[cfg(test)]
use base64::Engine as _;
use response::Value;
#[cfg(test)]
use serde_json::json;
use tokio::net::TcpStream;
use tokio::sync::{oneshot, Mutex as AsyncMutex};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};

use maki_crypto::{
    CiphertextUnit, CryptoCapabilities, CryptoContext, CryptoError, CryptoProvider, ErrorClass,
    PlaintextUnit, SecretBuffer,
};

use connection::{Connection, PendingRequest};
use dial::{Dialer, SystemDialer};
use tls::{holds_tls_error, tls_failure};

mod connection;
mod dial;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
mod request;
mod response;
mod tls;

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
    // The chain walk every transport uses, which looks inside each I/O
    // error: its `source()` skips the error it holds.
    for cause in maki_crypto::error::causes(error) {
        if cause.is::<rustls::Error>() {
            return None;
        }
        if let Some(cause) = cause.downcast_ref::<std::io::Error>() {
            io = cause;
        }
    }
    Some(io.to_string())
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
        let tls_connector = if spec.tls.is_some() || !tls::is_wss(&spec.url) {
            tls::connector(&spec)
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
                None => tls::connector(&self.spec).map_err(CryptoError::ProviderFatal),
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
            let socket = dial::dial_addresses(&*self.dialer, addresses, deadline).await?;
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
        Ok(connection::start(
            ws,
            generation,
            self.dead_generation.clone(),
        ))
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
        // Tokio polls the inner future before its timer. Both can be
        // ready after an await, so check before each handoff and before
        // treating a lost connection as eligible for an immediate retry.
        let check_deadline = || {
            if deadline.is_some_and(|end| tokio::time::Instant::now() >= end) {
                Err(retryable("websocket request timeout"))
            } else {
                Ok(())
            }
        };
        let queued = Arc::new(parking_lot::Mutex::new(Some(request::into_message(
            encoded,
        )?)));

        let (tx, rx) = oneshot::channel();
        let mut reply = Some(tx);
        let (mut pending_request, reused) = {
            let mut guard = self.connection.lock().await;
            let mut reused;
            loop {
                check_deadline()?;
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
            // Reserve first. A direct send could let the writer take
            // this frame before we noticed the attempt had expired.
            let reservation = conn.sender.reserve().await;
            check_deadline()?;
            if reservation.map(|slot| slot.send(queued)).is_ok() {
                handed_over.store(true, Ordering::SeqCst);
            } else {
                // Writer gone: drop this connection if it's still the
                // registered one.
                if reused {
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

        // The response wait, too, ends with the attempt's deadline: dropping
        // `pending_request` stops reusing this generation, allowing live
        // sibling requests to finish before its final owner closes it.
        let reply = rx.await;
        check_deadline()?;
        match reply {
            Ok(result) => {
                if result.is_ok() {
                    pending_request.completed = true;
                } else if reused {
                    lost_reused.store(true, Ordering::SeqCst);
                }
                result
            }
            Err(_) => {
                if reused {
                    lost_reused.store(true, Ordering::SeqCst);
                }
                Err(retryable("websocket response channel closed"))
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
                Ok(response) => return response::decode(&response, items),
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
    use super::connection::PendingReplies;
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
