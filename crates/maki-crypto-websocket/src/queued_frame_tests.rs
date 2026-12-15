//! A request frame waits in its connection's send queue until the writer
//! takes it from its slot, and the writer takes one frame at a time: while
//! it writes one, the frames behind it stay in their slots. A request that
//! fails while its frame is still in the slot was never written, so its
//! error is marked unsent and the dispatcher may send it to another endpoint
//! even when the provider is not retry-safe. A frame the writer took may
//! have been written, and its request's error stays unmarked.
//!
//! The connection here is built by hand: the test plays the writer, taking
//! the first frame and never finishing its write (a peer that stopped
//! reading), and the reader, sweeping the generation when the connection is
//! lost.

use maki_crypto::ErrorClass;
use tokio::sync::mpsc;

use super::connection::{
    fail_pending_generation, ConnectionCancellation, Pending, QueuedMessage, RequestOwners,
};
use super::*;

const TIMEOUT: Duration = Duration::from_secs(5);
/// The plaintext size of the shared test provider.
const UNIT: usize = 257;

fn test_context() -> CryptoContext {
    CryptoContext {
        volume_uuid: uuid::Uuid::from_u128(0x0a1),
        format_version: 1,
        crypto_compatibility_id: "decoded-response-test".into(),
    }
}

struct Harness {
    provider: Arc<WsCryptoProvider>,
    /// The writer's end of the send queue.
    queue: mpsc::Receiver<QueuedMessage>,
    pending: Pending,
    dead_generation: Arc<AtomicU64>,
    _task: tokio::task::JoinHandle<()>,
}

impl Harness {
    async fn new() -> Self {
        let mut provider = super::decoded_response_tests::provider();
        provider.spec.timeout = TIMEOUT;
        // One attempt: a request that is not retry-safe is never sent twice.
        provider.spec.capabilities.retry_safe = false;
        let generation = provider.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let (sender, queue) = mpsc::channel(64);
        let task = tokio::spawn(std::future::pending::<()>());
        let pending = Pending::default();
        let dead_generation = provider.dead_generation.clone();
        *provider.connection.lock().await = Some(Connection {
            sender,
            generation,
            cancellation: ConnectionCancellation {
                task: task.abort_handle(),
                pending: pending.clone(),
                dead_generation: dead_generation.clone(),
                generation,
                owners: Arc::new(parking_lot::Mutex::new(RequestOwners {
                    accepting: true,
                    active: 0,
                })),
            },
        });
        Self {
            provider: Arc::new(provider),
            queue,
            pending,
            dead_generation,
            _task: task,
        }
    }

    /// Start one request and wait until its frame is in the send queue.
    async fn enqueue(
        &mut self,
        unit: u64,
    ) -> (
        tokio::task::JoinHandle<Result<Vec<SecretBuffer>, CryptoError>>,
        QueuedMessage,
    ) {
        let provider = self.provider.clone();
        let request = tokio::spawn(async move {
            let context = test_context();
            let data = [0x42; UNIT];
            provider
                .request("encrypt", &context, &[(unit, &data[..])])
                .await
        });
        let queued = self.queue.recv().await.expect("the request was not queued");
        (request, queued)
    }

    /// Fail every request of the generation, as the reader does when the
    /// connection is lost.
    fn lose_connection(&self) {
        fail_pending_generation(
            &self.pending,
            &self.dead_generation,
            1,
            &retryable("connection lost: closed"),
        );
    }
}

fn failure(
    result: Result<Result<Vec<SecretBuffer>, CryptoError>, tokio::task::JoinError>,
) -> CryptoError {
    match result.unwrap() {
        Ok(_) => panic!("the request succeeded without an answer"),
        Err(error) => error,
    }
}

#[tokio::test(start_paused = true)]
async fn a_frame_queued_behind_a_blocked_write_is_unsent_when_its_request_times_out() {
    let mut harness = Harness::new().await;
    let (first, first_frame) = harness.enqueue(1).await;
    // The writer takes the first frame and blocks writing it.
    let writing = first_frame.lock().take();
    assert!(writing.is_some(), "the first frame was not queued");
    let (second, second_frame) = harness.enqueue(2).await;

    let second = failure(second.await);
    assert_eq!(second.class(), ErrorClass::Retryable, "{second:?}");
    assert!(
        second.is_not_sent(),
        "a request whose frame never left the send queue was reported as possibly sent: {second:?}"
    );
    assert!(
        second_frame.lock().is_none(),
        "the timed-out request left its frame for the writer"
    );

    let first = failure(first.await);
    assert_eq!(first.class(), ErrorClass::Retryable, "{first:?}");
    assert!(
        !first.is_not_sent(),
        "a request whose frame the writer took was reported as unsent: {first:?}"
    );
    drop(writing);
}

#[tokio::test(start_paused = true)]
async fn a_frame_still_queued_when_the_connection_is_lost_is_unsent() {
    let mut harness = Harness::new().await;
    let (first, first_frame) = harness.enqueue(1).await;
    let writing = first_frame.lock().take();
    assert!(writing.is_some(), "the first frame was not queued");
    let (second, _second_frame) = harness.enqueue(2).await;
    let started = tokio::time::Instant::now();

    harness.lose_connection();

    let second = failure(second.await);
    assert!(
        started.elapsed() < TIMEOUT,
        "the request waited for its timeout instead of the lost connection"
    );
    assert_eq!(second.class(), ErrorClass::Retryable, "{second:?}");
    assert!(
        second.is_not_sent(),
        "a request whose frame never left the send queue was reported as possibly sent: {second:?}"
    );

    let first = failure(first.await);
    assert_eq!(first.class(), ErrorClass::Retryable, "{first:?}");
    assert!(
        !first.is_not_sent(),
        "a request whose frame the writer took was reported as unsent: {first:?}"
    );
    drop(writing);
}

#[tokio::test(start_paused = true)]
async fn a_frame_still_queued_when_the_attempt_timeout_drops_its_request_is_unsent() {
    let mut harness = Harness::new().await;
    let (first, first_frame) = harness.enqueue(1).await;
    let writing = first_frame.lock().take();
    assert!(writing.is_some(), "the first frame was not queued");

    // The second attempt waits for the connection mutex first, so its
    // response wait would end after its attempt budget: the attempt
    // timeout drops the request while it waits, instead of the request
    // returning its own timeout.
    let held = harness.provider.connection.lock().await;
    let started = tokio::time::Instant::now();
    let provider = harness.provider.clone();
    let second = tokio::spawn(async move {
        let context = test_context();
        let data = [0x42; UNIT];
        provider
            .request("encrypt", &context, &[(2, &data[..])])
            .await
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    drop(held);
    let second_frame = harness
        .queue
        .recv()
        .await
        .expect("the request was not queued");

    let second = failure(second.await);
    assert_eq!(
        started.elapsed(),
        TIMEOUT,
        "the request ended by its own response timeout, not the attempt timeout"
    );
    assert_eq!(second.class(), ErrorClass::Retryable, "{second:?}");
    assert!(
        second.is_not_sent(),
        "a request whose frame never left the send queue was reported as possibly sent: {second:?}"
    );
    assert!(
        second_frame.lock().is_none(),
        "the dropped request left its frame for the writer"
    );

    let first = failure(first.await);
    assert!(
        !first.is_not_sent(),
        "a request whose frame the writer took was reported as unsent: {first:?}"
    );
    drop(writing);
}

/// A request waiting for room in a full send queue is ended by its attempt
/// timeout, as one waiting for its response is: it reports a timeout, marked
/// unsent, not a failed send.
#[tokio::test(start_paused = true)]
async fn a_request_waiting_for_a_full_send_queue_ends_with_its_attempt_timeout() {
    let harness = Harness::new().await;
    let sender = {
        let connection = harness.provider.connection.lock().await;
        connection.as_ref().unwrap().sender.clone()
    };
    // The writer takes nothing: the queue stays full.
    while sender.capacity() > 0 {
        sender
            .try_send(Arc::new(parking_lot::Mutex::new(None)))
            .unwrap();
    }
    let started = tokio::time::Instant::now();
    let provider = harness.provider.clone();
    let request = tokio::spawn(async move {
        let context = test_context();
        let data = [0x42; UNIT];
        provider
            .request("encrypt", &context, &[(1, &data[..])])
            .await
    });

    let error = failure(request.await);
    assert_eq!(started.elapsed(), TIMEOUT);
    assert_eq!(error.class(), ErrorClass::Retryable, "{error:?}");
    assert!(error.is_not_sent(), "{error:?}");
    assert!(
        error.to_string().contains("websocket request timeout"),
        "a send that waited out the attempt reported something else: {error}"
    );
    drop(sender);
}

/// A writer that is gone fails the send at once and retires its generation.
#[tokio::test(start_paused = true)]
async fn a_send_to_a_writer_that_is_gone_fails_and_retires_the_generation() {
    let Harness {
        provider,
        queue,
        dead_generation,
        _task,
        ..
    } = Harness::new().await;
    drop(queue);
    let started = tokio::time::Instant::now();
    let context = test_context();
    let data = [0x42; UNIT];
    let error = provider
        .request("encrypt", &context, &[(1, &data[..])])
        .await
        .expect_err("a request without a writer succeeded");
    assert_eq!(started.elapsed(), Duration::ZERO);
    assert_eq!(error.class(), ErrorClass::Retryable, "{error:?}");
    assert!(error.is_not_sent(), "{error:?}");
    assert!(
        error.to_string().contains("websocket send failed"),
        "{error}"
    );
    assert!(dead_generation.load(Ordering::SeqCst) >= 1);
    assert!(provider.connection.lock().await.is_none());
}

/// BUG-411: the response and the timeout can both be ready when the
/// request runs again. Polling the response first must not extend the
/// attempt or keep its generation available for new requests.
#[tokio::test(start_paused = true)]
async fn a_ready_response_must_still_meet_the_attempt_deadline() {
    let tick = Duration::from_millis(1);
    for delay in [TIMEOUT - tick, TIMEOUT, TIMEOUT + tick] {
        let mut harness = Harness::new().await;
        let context = test_context();
        let id = harness.provider.next_id.load(Ordering::SeqCst);
        let data = [0x42; UNIT];
        let items = [(1, &data[..])];
        let mut task = std::pin::pin!(harness.provider.request("encrypt", &context, &items));
        assert!(futures_util::poll!(&mut task).is_pending());
        let frame = harness.queue.try_recv().unwrap();
        assert!(frame.lock().take().is_some());

        tokio::time::advance(delay).await;
        let body = serde_json::json!({"id":id,"items":[{"unit":1,"data":b64(&data)}]});
        let reply = response::parse(&body.to_string(), 1).unwrap();
        let sender = harness.pending.lock().remove(id).unwrap();
        assert!(sender.send(Ok(reply)).is_ok());

        let result = task.await;
        if delay < TIMEOUT {
            assert_eq!(result.unwrap()[0].expose(), data);
            assert_eq!(harness.dead_generation.load(Ordering::SeqCst), 0);
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.class(), ErrorClass::Retryable);
            assert!(error.to_string().contains("websocket request timeout"));
            assert!(!error.is_not_sent());
            assert_eq!(harness.dead_generation.load(Ordering::SeqCst), 1);
        }
    }
}

/// Once the deadline passes, neither fresh room in the queue nor the
/// writer's disappearance may win over the attempt timer.
#[tokio::test(start_paused = true)]
async fn expiry_while_waiting_for_the_writer_never_enqueues_a_late_frame() {
    for close in [false, true] {
        let mut harness = Harness::new().await;
        {
            let connection = harness.provider.connection.lock().await;
            let sender = &connection.as_ref().unwrap().sender;
            while sender.capacity() > 0 {
                sender
                    .try_send(Arc::new(parking_lot::Mutex::new(None)))
                    .unwrap();
            }
        }
        let context = test_context();
        let data = [0x42; UNIT];
        let items = [(1, &data[..])];
        let mut task = std::pin::pin!(harness.provider.request("encrypt", &context, &items));
        assert!(futures_util::poll!(&mut task).is_pending());
        tokio::time::advance(TIMEOUT).await;
        if close {
            harness.queue.close();
        } else {
            harness.queue.try_recv().unwrap();
        }
        let queued = harness.queue.len();
        let error = task.await.unwrap_err();
        assert!(error.is_not_sent());
        assert!(
            error.to_string().contains("websocket request timeout"),
            "{error}"
        );
        assert_eq!(harness.queue.len(), queued);
        assert_eq!(harness.dead_generation.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn expiry_while_waiting_for_the_connection_lock_leaves_the_generation_alone() {
    let harness = Harness::new().await;
    let guard = harness.provider.connection.lock().await;
    let context = test_context();
    let data = [0x42; UNIT];
    let items = [(1, &data[..])];
    let mut task = std::pin::pin!(harness.provider.request("encrypt", &context, &items));
    assert!(futures_util::poll!(&mut task).is_pending());
    tokio::time::advance(TIMEOUT).await;
    drop(guard);
    let error = task.await.unwrap_err();
    assert!(error.is_not_sent());
    assert!(
        error.to_string().contains("websocket request timeout"),
        "{error}"
    );
    assert!(harness.queue.is_empty());
    assert_eq!(harness.dead_generation.load(Ordering::SeqCst), 0);
}
