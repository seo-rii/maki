//! A connection generation: the socket's reader and writer, which run in
//! one task, and the requests that own the generation.
//!
//! A request registers on a generation before its frame is queued, under
//! the lock of the generation's pending replies (`PendingRequest`), and
//! gives up its ownership when it ends. A generation stops admitting
//! requests when one of them ends unanswered, and is retired (its task
//! aborted, its unanswered requests failed) by its last owner, by a send to
//! a writer that is gone, or when its reader ends: `MarkDeadOnDrop` sweeps
//! the generation however the task ends, and only that generation.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use maki_crypto::CryptoError;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use crate::response::{self, Value};
use crate::retryable;
use crate::tls::{holds_tls_error, tls_failure};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Each connection owns its replies, including while it drains after replacement.
pub(crate) type Pending = Arc<parking_lot::Mutex<PendingReplies>>;
type Reply = oneshot::Sender<Result<Value, CryptoError>>;

#[derive(Default)]
pub(crate) struct PendingReplies {
    by_id: HashMap<u64, (usize, Reply)>,
    by_size: BTreeSet<(usize, u64)>,
}

impl PendingReplies {
    pub(crate) fn insert(&mut self, id: u64, items: usize, reply: Reply) {
        if let Some((old, _)) = self.by_id.insert(id, (items, reply)) {
            self.by_size.remove(&(old, id));
        }
        self.by_size.insert((items, id));
    }

    pub(crate) fn remove(&mut self, id: u64) -> Option<Reply> {
        let (items, reply) = self.by_id.remove(&id)?;
        self.by_size.remove(&(items, id));
        Some(reply)
    }

    pub(crate) fn max_items(&self) -> usize {
        self.by_size.last().map_or(0, |(items, _)| *items)
    }
}

pub(crate) struct Connection {
    pub(crate) sender: mpsc::Sender<QueuedMessage>,
    pub(crate) generation: u64,
    pub(crate) cancellation: ConnectionCancellation,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.cancellation.stop_accepting();
    }
}

#[derive(Clone)]
pub(crate) struct ConnectionCancellation {
    pub(crate) task: AbortHandle,
    pub(crate) pending: Pending,
    pub(crate) dead_generation: Arc<AtomicU64>,
    pub(crate) generation: u64,
    pub(crate) owners: Arc<parking_lot::Mutex<RequestOwners>>,
}

pub(crate) struct RequestOwners {
    pub(crate) accepting: bool,
    pub(crate) active: usize,
}

// The queue retains a revocable owner, so cancelling a queued request erases
// its serialized frame even while another request's socket write is blocked.
pub(crate) type QueuedMessage = Arc<parking_lot::Mutex<Option<Message>>>;

impl ConnectionCancellation {
    pub(crate) fn register(&self) -> bool {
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

    pub(crate) fn retire(&self) {
        self.owners.lock().accepting = false;
        fail_pending_generation(
            &self.pending,
            &self.dead_generation,
            self.generation,
            &retryable("connection lost: retired"),
        );
        self.task.abort();
    }
}

pub(crate) struct PendingRequest<'a> {
    pub(crate) id: u64,
    pub(crate) cancellation: ConnectionCancellation,
    pub(crate) queued: QueuedMessage,
    /// The attempt's `handed_over`, cleared again when the request ends
    /// with its frame still in `queued`.
    pub(crate) handed_over: &'a AtomicBool,
    // Keep the writer alive when a replacement evicts a draining connection
    // from the provider's cache while this request still awaits a response.
    pub(crate) _sender: mpsc::Sender<QueuedMessage>,
    pub(crate) completed: bool,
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
        fail_pending_generation(
            &self.pending,
            &self.dead_generation,
            self.generation,
            &self.failure,
        );
    }
}

/// Fail only the requests owned by the retiring connection generation.
pub(crate) fn fail_pending_generation(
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

/// What the reader takes from one message of the peer.
pub(crate) enum Received {
    /// A ping or a pong, which tungstenite answers itself.
    Control,
    /// A response for the request `id`, or why its frame is refused.
    Response(u64, Result<Value, CryptoError>),
}

/// The reader's reading of one message. `items` gives how many response
/// items to keep: as many as the largest request registered on the
/// connection carries. An error ends the connection's generation.
pub(crate) fn receive(
    msg: Message,
    items: impl FnOnce() -> usize,
) -> Result<Received, CryptoError> {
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

/// Start the task of an upgraded connection, generation `generation`.
pub(crate) fn start(ws: Socket, generation: u64, dead_generation: Arc<AtomicU64>) -> Connection {
    let (sink, source) = ws.split();
    let (sender, queue) = mpsc::channel::<QueuedMessage>(64);
    // Correlate responses only with requests on this generation.
    let pending = Pending::default();
    let task = tokio::spawn(run(
        sink,
        source,
        queue,
        pending.clone(),
        dead_generation.clone(),
        generation,
    ));
    Connection {
        sender,
        generation,
        cancellation: ConnectionCancellation {
            task: task.abort_handle(),
            pending,
            dead_generation,
            generation,
            owners: Arc::new(parking_lot::Mutex::new(RequestOwners {
                accepting: true,
                active: 0,
            })),
        },
    }
}

/// One task owns both halves. Completion of either future drops the other,
/// and aborting the owner always releases the whole socket.
async fn run(
    sink: SplitSink<Socket, Message>,
    source: SplitStream<Socket>,
    queue: mpsc::Receiver<QueuedMessage>,
    pending: Pending,
    dead_generation: Arc<AtomicU64>,
    generation: u64,
) {
    // Natural exit and abort share the same generation-scoped cleanup,
    // including failure of the writer before a response.
    let mut mark_dead = MarkDeadOnDrop {
        pending: pending.clone(),
        dead_generation,
        generation,
        failure: retryable("connection lost: closed"),
    };
    tokio::select! {
        // Preserve a receive verdict when the writer has also stopped.
        // Mark/sweep atomically for this generation on drop, before callers
        // can reconnect or retire its pending peers.
        biased;
        failure = read(source, pending) => { mark_dead.failure = failure; },
        _ = write(sink, queue) => {},
    }
}

/// Write each queued frame the request still owns, in order, until the
/// queue closes or a write fails.
async fn write(mut sink: SplitSink<Socket, Message>, mut queue: mpsc::Receiver<QueuedMessage>) {
    while let Some(queued) = queue.recv().await {
        let message = queued.lock().take();
        let Some(msg) = message else { continue };
        if sink.send(msg).await.is_err() {
            return;
        }
    }
}

/// Deliver each response to the request of this generation it answers,
/// until the connection ends; returns the failure that ends it.
async fn read(mut source: SplitStream<Socket>, pending: Pending) -> CryptoError {
    loop {
        match source.next().await {
            Some(Ok(msg)) => {
                // A request registers before it is sent, so a frame
                // answering it can only reach a request registered on this
                // generation already: keeping as many items as the largest
                // of those loses none it could deliver.
                let received = match receive(msg, || pending.lock().max_items()) {
                    Ok(received) => received,
                    Err(failure) => return failure,
                };
                let Received::Response(id, frame) = received else {
                    // tungstenite answers pings itself.
                    continue;
                };
                let response = pending.lock().remove(id);
                match response {
                    Some(tx) => {
                        let _ = tx.send(frame);
                    }
                    None => {
                        // Stale or foreign response (SPEC §51): never
                        // delivered to a caller.
                        tracing::debug!("websocket: stale response id {id} dropped");
                    }
                }
            }
            Some(Err(e)) => {
                tracing::debug!("websocket: reader exited: {e}");
                use tokio_tungstenite::tungstenite::{error::ProtocolError, Error};
                return match e {
                    Error::Capacity(_) | Error::Utf8 => CryptoError::Contract(
                        "websocket peer violated the receive size or encoding contract".into(),
                    ),
                    // EOF without a closing handshake is an ordinary lost
                    // transport, including during peer failover.
                    Error::Protocol(ProtocolError::ResetWithoutClosingHandshake) => {
                        retryable("connection lost: closed")
                    }
                    Error::Protocol(_) => CryptoError::Contract(
                        "websocket peer violated the receive framing contract".into(),
                    ),
                    // A TLS protocol failure under the connection (a record
                    // that does not decrypt, a fatal alert) is an endpoint
                    // failure, as in the connection attempt. A request it
                    // reaches was handed to the connection and may have been
                    // sent: `request` does not mark it unsent, and does not
                    // send it again on a new connection.
                    Error::Io(error) if holds_tls_error(&error) => tls_failure(),
                    _ => retryable("connection lost: closed"),
                };
            }
            None => {
                return retryable("connection lost: closed");
            }
        }
    }
}
