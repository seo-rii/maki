//! Cross-request batch scheduler (SPEC §30 "bounded queue → batch
//! scheduler"; config `[crypto.batch]` and `[limits]`
//! `max_pending_crypto_*` / `max_ciphertext_bytes`).
//!
//! `BatchScheduler` wraps a provider and coalesces concurrent requests into
//! fewer, larger provider calls: a batch is flushed as soon as
//! `target_items` / `target_bytes` are reached, and at the latest
//! `max_wait` after its oldest live group entered the admitted queue,
//! subject to dispatch capacity; it never exceeds `max_items` / `max_bytes`.
//! Requests are whole groups: a request's items are never
//! split across batches and their order is preserved, so per-position
//! validation in `CheckedProvider` keeps working. Requests that share a unit
//! are never coalesced: two versions of one unit are interchangeable to
//! every per-position check, so a provider that answers a batch by unit
//! index could hand both callers the same result (BUG-102). A request larger
//! than a lane can admit as one group — more than `max_items`/`max_bytes`, or more
//! than the lane's pending capacity — is *rejected*, never split or silently
//! clamped, so its pending charge can never exceed the budget (R04). Encrypt
//! and decrypt run on separate lanes, each bounded (count + bytes) so pending
//! crypto work can never grow without limit (SPEC §12).
//!
//! A request with a unit the provider stack refuses before sending anything
//! (an empty or oversized ciphertext, or plaintext of a size the inner
//! provider does not accept) is rejected at admission and fails alone: the
//! dispatcher and the random-prefix wrapper refuse a whole call for one such
//! unit, which would otherwise fail every request coalesced with it.
//! A transport-class provider error reaches every request of the batch.
//! An integrity or other request-specific rejection of a coalesced batch
//! may concern one request only. For a retry-safe provider each request is
//! then re-sent independently within the lane's inflight limit and gets its
//! own verdict: a tampered unit read by one client never turns another
//! client's healthy read into EIO. A provider that is not retry-safe is never
//! sent a request twice, so its rejection reaches every request of the batch
//! (R5-004).
//!
//! Costs: a request pays at most `max_wait` of extra latency when it is
//! alone, and plaintext is copied once into the lane (the provider trait
//! takes slices). Local providers gain nothing from coalescing, so the
//! daemon only wraps remote ones.

use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{stream::FuturesUnordered, StreamExt};
use tokio::sync::{mpsc, oneshot, Notify, OnceCell};

use crate::clock::{deadline_race, Clock};
use crate::endpoint::{deadline_error, observe_dispatch, DispatchObserver};
use crate::error::CryptoError;
use crate::flow::{DualPermit, DualSemaphore};
use crate::provider::{
    private::{SelfTestCaller, ValidationCaller},
    CryptoProvider,
};
use crate::types::{CiphertextUnit, CryptoCapabilities, CryptoContext, PlaintextUnit};

#[derive(Debug, Clone)]
pub struct SchedulerConfig {
    pub target_items: usize,
    pub target_bytes: u64,
    pub max_items: usize,
    pub max_bytes: u64,
    pub max_wait: Duration,
    /// Bound on queued (not yet dispatched) items per lane.
    pub max_pending_items: u32,
    /// Bound on queued plaintext bytes (encrypt lane).
    pub max_pending_plaintext_bytes: u64,
    /// Bound on queued ciphertext bytes (decrypt lane).
    pub max_pending_ciphertext_bytes: u64,
    /// Batches a lane keeps in flight at once. One would serialize every
    /// request behind a single provider round trip (C-04); the dispatcher's
    /// own inflight limits bound what actually reaches the endpoints.
    pub max_inflight_batches: u32,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            target_items: 64,
            target_bytes: 256 << 10,
            max_items: 128,
            max_bytes: 1 << 20,
            max_wait: Duration::from_micros(150),
            max_pending_items: 4096,
            max_pending_plaintext_bytes: 128 << 20,
            max_pending_ciphertext_bytes: 160 << 20,
            max_inflight_batches: 8,
        }
    }
}

/// Observability (SPEC §40 `maki_crypto_pending_*`, `maki_ciphertext_bytes`).
#[derive(Default)]
pub struct SchedulerStats {
    pending: parking_lot::Mutex<Pending>,
    batches: AtomicU64,
    batched_items: AtomicU64,
    coalesced_batches: AtomicU64,
    inflight_batches: AtomicU64,
    deadline_exceeded: Arc<AtomicU64>,
}

/// What both lanes hold queued, not yet dispatched.
#[derive(Default)]
struct Pending {
    items: u64,
    /// Plaintext (encrypt lane) and ciphertext (decrypt lane) together.
    bytes: u64,
    /// The decrypt lane's share of `bytes`.
    ciphertext_bytes: u64,
}

impl SchedulerStats {
    /// Queued items and resident bytes, both lanes together, from the same
    /// observation.
    pub fn pending(&self) -> (u64, u64) {
        let (items, bytes, _) = self.pending_with_ciphertext();
        (items, bytes)
    }

    /// Queued items, their bytes and the decrypt lane's share of those
    /// bytes, sampled under one lock for a consistent metrics response.
    pub fn pending_with_ciphertext(&self) -> (u64, u64, u64) {
        let pending = self.pending.lock();
        (pending.items, pending.bytes, pending.ciphertext_bytes)
    }

    /// Ciphertext queued in the decrypt lane: what
    /// `max_pending_ciphertext_bytes` bounds (SPEC §40
    /// `maki_ciphertext_bytes`).
    pub fn pending_ciphertext_bytes(&self) -> u64 {
        self.pending.lock().ciphertext_bytes
    }

    pub fn pending_items(&self) -> u64 {
        self.pending().0
    }

    /// Provider calls dispatched and not yet answered (SPEC §40
    /// `maki_crypto_inflight_batches`).
    pub fn inflight_batches(&self) -> u64 {
        self.inflight_batches.load(Ordering::SeqCst)
    }

    pub fn pending_bytes(&self) -> u64 {
        self.pending().1
    }

    /// Provider calls made.
    pub fn batches_total(&self) -> u64 {
        self.batches.load(Ordering::SeqCst)
    }

    /// Items carried by those calls.
    pub fn batched_items_total(&self) -> u64 {
        self.batched_items.load(Ordering::SeqCst)
    }

    /// Provider calls that carried more than one request.
    pub fn coalesced_batches_total(&self) -> u64 {
        self.coalesced_batches.load(Ordering::SeqCst)
    }

    /// Completed encrypt/decrypt callers whose operation deadline expired,
    /// whatever error they returned: their own budget (admission,
    /// coalescing, slot waits and the RPC) ran out, or the dispatcher
    /// serving them ended the call at its deadline. Each caller is counted
    /// once even when several callers share the same provider RPC.
    pub fn deadline_exceeded_total(&self) -> u64 {
        self.deadline_exceeded.load(Ordering::SeqCst)
    }
}

/// A batch item addressed by its crypto unit.
trait UnitIndexed {
    /// The lane's queued bytes are ciphertext (the decrypt lane).
    const CIPHERTEXT: bool = false;

    fn unit_index(&self) -> u64;
}

impl UnitIndexed for PlaintextUnit {
    fn unit_index(&self) -> u64 {
        self.unit_index
    }
}

impl UnitIndexed for CiphertextUnit {
    const CIPHERTEXT: bool = true;

    fn unit_index(&self) -> u64 {
        self.unit_index
    }
}

struct Group<I, O> {
    context: CryptoContext,
    items: Vec<I>,
    logical_bytes: u64,
    /// Queue age survives waiting behind another batch or being carried
    /// over because the group does not fit the current batch (BUG-153).
    enqueued_at: Duration,
    reply: Reply<O>,
    /// What the dispatcher serving this group has seen.
    observer: DispatchObserver,
    /// Queue capacity, released when the group is dispatched.
    _pending: PendingCharge,
}

type Reply<O> = oneshot::Sender<Result<Vec<O>, CryptoError>>;

/// The queued data owns both its admission and its metrics. Cancellation
/// and a stopped lane release them together, before dispatch or on drop.
struct PendingCharge {
    stats: Arc<SchedulerStats>,
    items: u64,
    bytes: u64,
    ciphertext_bytes: u64,
    _permit: DualPermit,
}

impl Drop for PendingCharge {
    fn drop(&mut self) {
        let mut pending = self.stats.pending.lock();
        pending.items -= self.items;
        pending.bytes -= self.bytes;
        pending.ciphertext_bytes -= self.ciphertext_bytes;
    }
}

/// Cancellation drops a provider future and its in-flight charge together.
struct InflightCall(Arc<SchedulerStats>);

impl InflightCall {
    fn enter(stats: Arc<SchedulerStats>, items: usize, coalesced: bool) -> Self {
        stats.batches.fetch_add(1, Ordering::SeqCst);
        stats
            .batched_items
            .fetch_add(items as u64, Ordering::SeqCst);
        if coalesced {
            stats.coalesced_batches.fetch_add(1, Ordering::SeqCst);
        }
        stats.inflight_batches.fetch_add(1, Ordering::SeqCst);
        Self(stats)
    }
}

impl Drop for InflightCall {
    fn drop(&mut self) {
        self.0.inflight_batches.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A shared provider call remains necessary until its last caller leaves.
async fn all_replies_closed<'a, O: 'a>(replies: impl Iterator<Item = &'a mut Reply<O>>) {
    for reply in replies {
        reply.closed().await;
    }
}

/// A dropped submit future wakes its lane to release cancelled groups. Close
/// the receiver first so a concurrently running lane sees the cancellation.
struct PendingReply<'a, O> {
    receiver: oneshot::Receiver<Result<Vec<O>, CryptoError>>,
    cancelled: &'a Notify,
}

impl<O> Drop for PendingReply<'_, O> {
    fn drop(&mut self) {
        if !self.receiver.is_terminated() {
            self.receiver.close();
            self.cancelled.notify_one();
        }
    }
}

/// A provider call hands its items back with the result, so a batch whose
/// failure may concern only one of its requests can be re-sent request by
/// request without copying any plaintext.
type CallFuture<I, O> = std::pin::Pin<
    Box<dyn std::future::Future<Output = (Vec<I>, Result<Vec<O>, CryptoError>)> + Send>,
>;
type LaneCall<I, O> = Arc<dyn Fn(CryptoContext, Vec<I>) -> CallFuture<I, O> + Send + Sync>;
/// Whether the inner provider may be sent the same request twice. Asked
/// only on the failure path, before a coalesced batch is re-sent request by
/// request (R5-004).
type ResendSafe = Arc<
    dyn Fn()
            -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, CryptoError>> + Send>>
        + Send
        + Sync,
>;

struct RetryGroup<I, O> {
    items: Vec<I>,
    reply: Reply<O>,
    observer: DispatchObserver,
}

/// A lone group and one retry after a split have identical accounting,
/// cancellation and output validation. Both keep the input allocation.
async fn dispatch_one<I: Send + 'static, O: Send + 'static>(
    context: CryptoContext,
    group: RetryGroup<I, O>,
    call: LaneCall<I, O>,
    stats: Arc<SchedulerStats>,
) {
    let len = group.items.len();
    let mut reply = group.reply;
    tokio::select! {
        biased;
        _ = reply.closed() => {},
        (_, result) = async {
            let _call = InflightCall::enter(stats, len, false);
            observe_dispatch(vec![group.observer], call(context, group.items)).await
        } => deliver_one(result, len, reply),
    }
}

// A normal RPC completion must not
// rescan every unstarted retry. The notify permit also covers a close
// between registration and the first poll of the waiter.
#[derive(Default)]
struct RetryCancellation(Notify);

impl std::task::Wake for RetryCancellation {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

impl RetryCancellation {
    fn watch<I, O>(self: &Arc<Self>, pending: &mut VecDeque<RetryGroup<I, O>>) {
        let waker = std::task::Waker::from(self.clone());
        let mut cx = std::task::Context::from_waker(&waker);
        // Re-arm on notification. A cooperative yield can wake this
        // waiter even before a sender registered its close notification.
        pending.retain_mut(|group| group.reply.poll_closed(&mut cx).is_pending());
    }
}

/// The failed batch's permit reserves its remaining input while one retry
/// borrows it. Extra retries acquire the same lane's permits, so ordinary
/// batches and retries share one bound. Reusing the original permit also
/// guarantees progress when the lane has only one slot.
async fn run_retries<I: Send + 'static, O: Send + 'static>(
    context: CryptoContext,
    mut pending: VecDeque<RetryGroup<I, O>>,
    call: LaneCall<I, O>,
    stats: Arc<SchedulerStats>,
    inflight: Arc<tokio::sync::Semaphore>,
    slot: tokio::sync::OwnedSemaphorePermit,
) {
    // A true result returns use of the original slot. Other futures own
    // their extra slot and release it on completion or cancellation.
    let make_retry = |group: RetryGroup<I, O>, extra_slot, original| {
        let context = context.clone();
        let call = call.clone();
        let stats = stats.clone();
        async move {
            let _extra_slot: Option<tokio::sync::OwnedSemaphorePermit> = extra_slot;
            dispatch_one(context, group, call, stats).await;
            original
        }
    };
    let mut original_slot = Some(slot);
    let mut original_available = true;
    // Waiting for a slow sibling must not poll it again on every
    // unrelated completion. Each retry registers its own waker.
    let mut active = FuturesUnordered::new();
    let cancelled = Arc::new(RetryCancellation::default());
    cancelled.watch(&mut pending);

    loop {
        while !pending.is_empty() {
            let (extra_slot, original) = if original_available {
                original_available = false;
                (None, true)
            } else if let Ok(slot) = inflight.clone().try_acquire_owned() {
                (Some(slot), false)
            } else {
                break;
            };
            let group = pending.pop_front().expect("pending retry");
            active.push(make_retry(group, extra_slot, original));
        }
        if original_available && pending.is_empty() {
            // Remaining active retries each own an extra permit; no input
            // or provider call relies on the original reservation now.
            drop(original_slot.take());
        }
        if active.is_empty() && pending.is_empty() {
            return;
        }

        tokio::select! {
            biased;
            _ = cancelled.0.notified(), if !pending.is_empty() => {
                cancelled.watch(&mut pending);
            },
            Some(original) = active.next() => {
                if original { original_available = true; }
            },
            slot = inflight.clone().acquire_owned(), if !pending.is_empty() => {
                let slot = slot.expect("semaphore closed");
                let group = pending.pop_front().expect("pending retry");
                active.push(make_retry(group, Some(slot), false));
            },
        }
    }
}

struct LaneInbox<I, O> {
    requests: mpsc::Receiver<Group<I, O>>,
    cancelled: Arc<Notify>,
}

struct Lane<I, O> {
    cancelled: Arc<Notify>,
    tx: mpsc::Sender<Group<I, O>>,
    clock: Arc<dyn Clock>,
    admission: DualSemaphore,
    /// The largest single request this lane can admit whole: the batch
    /// maxima capped by the lane's pending capacity. A request beyond it is
    /// rejected (this scheduler never splits a request); config validation
    /// makes pending ≥ the batch maxima so a valid config only ever rejects a
    /// request that already exceeds `max_items`/`max_bytes` (review R04).
    max_admit_items: usize,
    max_admit_logical_bytes: u64,
}

impl<I: UnitIndexed + Send + 'static, O: Send + 'static> Lane<I, O> {
    fn spawn(
        config: SchedulerConfig,
        max_pending_bytes: u64,
        clock: Arc<dyn Clock>,
        stats: Arc<SchedulerStats>,
        call: LaneCall<I, O>,
        resend_safe: ResendSafe,
    ) -> Self {
        let admission = DualSemaphore::new(config.max_pending_items.max(1), max_pending_bytes);
        // Tokio's channel also uses a semaphore, so its capacity must agree
        // with the effective admission limit, including on 32-bit targets.
        let (tx, rx) = mpsc::channel::<Group<I, O>>(admission.max_items());
        let inflight = Arc::new(tokio::sync::Semaphore::new(
            (config.max_inflight_batches.max(1) as usize).min(tokio::sync::Semaphore::MAX_PERMITS),
        ));
        let max_admit_items = config.max_items.min(admission.max_items()).max(1);
        let max_admit_logical_bytes = config.max_bytes;
        let cancelled = Arc::new(Notify::new());
        tokio::spawn(run_lane(
            LaneInbox {
                requests: rx,
                cancelled: cancelled.clone(),
            },
            config,
            clock.clone(),
            stats,
            call,
            resend_safe,
            inflight,
        ));
        Self {
            cancelled,
            tx,
            clock,
            admission,
            max_admit_items,
            max_admit_logical_bytes,
        }
    }

    /// Reject a request that cannot be admitted as one group: more items than
    /// `max_admit_items` or more bytes than `max_admit_bytes`. Callers check
    /// this before copying the payload, so an inadmissible request neither
    /// duplicates plaintext nor charges the pending counters — the two ways
    /// the old clamp-and-serialize path let a group exceed the budget (R04).
    fn check_admissible(
        &self,
        group: &[I],
        logical_bytes: u64,
        resident_bytes: u64,
    ) -> Result<(), CryptoError> {
        let items = group.len();
        if items > self.max_admit_items
            || logical_bytes > self.max_admit_logical_bytes
            || resident_bytes > self.admission.max_bytes()
        {
            return Err(CryptoError::NonRetryableRequest(format!(
                "request of {items} item(s) / {logical_bytes} logical byte(s) / \
                 {resident_bytes} resident byte(s) exceeds the scheduler maximum of \
                 {} item(s) / {} logical byte(s) / {} resident byte(s)",
                self.max_admit_items,
                self.max_admit_logical_bytes,
                self.admission.max_bytes()
            )));
        }
        // Engine groups are in ascending order, so validating the common
        // case needs no allocation. A library caller may use any order.
        if group
            .windows(2)
            .any(|pair| pair[0].unit_index() >= pair[1].unit_index())
        {
            let mut seen = HashSet::with_capacity(items);
            if group.iter().any(|item| !seen.insert(item.unit_index())) {
                return Err(CryptoError::NonRetryableRequest(
                    "a scheduler request contains a repeated unit index".into(),
                ));
            }
        }
        Ok(())
    }

    async fn submit(
        &self,
        context: &CryptoContext,
        items: Vec<I>,
        bytes: u64,
        logical_bytes: u64,
        permit: DualPermit,
        stats: &Arc<SchedulerStats>,
    ) -> Result<Vec<O>, CryptoError> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let count = items.len() as u64;
        let ciphertext_bytes = if I::CIPHERTEXT { bytes } else { 0 };
        {
            let mut pending = stats.pending.lock();
            pending.items += count;
            pending.bytes += bytes;
            pending.ciphertext_bytes += ciphertext_bytes;
        }
        let group = Group {
            context: context.clone(),
            items,
            logical_bytes,
            enqueued_at: self.clock.now(),
            reply: reply_tx,
            // The submitting caller's, set by `BatchScheduler::with_deadline`.
            observer: DispatchObserver::current(),
            _pending: PendingCharge {
                stats: stats.clone(),
                items: count,
                bytes,
                ciphertext_bytes,
                _permit: permit,
            },
        };
        if self.tx.send(group).await.is_err() {
            return Err(CryptoError::ProviderFatal(
                "crypto batch scheduler has stopped".to_string(),
            ));
        }
        let mut reply = PendingReply {
            receiver: reply_rx,
            cancelled: &self.cancelled,
        };
        (&mut reply.receiver).await.unwrap_or_else(|_| {
            Err(CryptoError::Retryable(
                "crypto batch scheduler dropped the request".to_string(),
            ))
        })
    }
}

/// One lane's aggregation loop: form batches of whole groups, dispatch,
/// route results back. Exits when every sender is gone.
async fn run_lane<I: UnitIndexed + Send + 'static, O: Send + 'static>(
    mut inbox: LaneInbox<I, O>,
    config: SchedulerConfig,
    clock: Arc<dyn Clock>,
    stats: Arc<SchedulerStats>,
    call: LaneCall<I, O>,
    resend_safe: ResendSafe,
    inflight: Arc<tokio::sync::Semaphore>,
) {
    // Groups received while a full lane waits keep their payload and queue
    // admission together. Unlike an unread mpsc tail, this FIFO can observe
    // and remove cancelled callers even while an earlier live RPC stalls.
    // Arrivals only append. A cancellation notification can cover multiple
    // callers, so sweep all the groups we own when consuming it.
    let mut queued = VecDeque::new();
    let mut receiver_closed = false;
    'lane: loop {
        let first = match queued.pop_front() {
            Some(g) => g,
            None => match inbox.requests.recv().await {
                Some(g) => g,
                None => return,
            },
        };
        if first.reply.is_closed() {
            continue;
        }
        let mut deadline = first.enqueued_at.saturating_add(config.max_wait);
        let mut batch: Vec<Group<I, O>> = vec![first];
        let mut items: usize = batch[0].items.len();
        let mut bytes: u64 = batch[0].logical_bytes;
        let mut units = HashSet::new();

        while items < config.target_items && bytes < config.target_bytes {
            let remaining = deadline.saturating_sub(clock.now());
            // An expired window ends only the wait for new arrivals. Groups
            // already here (queued behind a full lane, or received and not
            // yet read) still join while they fit, so a backlog does not
            // dispatch one provider call per group.
            let next = if let Some(group) = queued.pop_front() {
                Some(group)
            } else if remaining.is_zero() {
                inbox.requests.try_recv().ok()
            } else {
                tokio::select! {
                    _ = inbox.cancelled.notified() => {
                        batch.retain(|g| !g.reply.is_closed());
                        if batch.is_empty() { continue 'lane; }
                        deadline = batch.iter().map(|g| g.enqueued_at).min()
                            .expect("live batch").saturating_add(config.max_wait);
                        items = batch.iter().map(|g| g.items.len()).sum();
                        bytes = batch.iter().map(|g| g.logical_bytes).sum();
                        units.clear();
                        continue;
                    },
                    g = inbox.requests.recv() => g,
                    _ = clock.sleep(remaining) => None,
                }
            };
            let Some(group) = next else {
                break;
            };
            if group.reply.is_closed() {
                continue;
            }
            // A unit already in this batch closes it (BUG-102): results are
            // matched by position and unit index only, which cannot tell
            // two versions of one unit apart.
            let fits = items + group.items.len() <= config.max_items
                && bytes + group.logical_bytes <= config.max_bytes
                && group.context == batch[0].context
                && {
                    // Every group is nonempty. Build the index on the first
                    // eligible merge, or rebuild it after a cancellation.
                    if units.is_empty() {
                        units.extend(
                            batch
                                .iter()
                                .flat_map(|g| g.items.iter().map(UnitIndexed::unit_index)),
                        );
                    }
                    group
                        .items
                        .iter()
                        .all(|item| !units.contains(&item.unit_index()))
                };
            if !fits {
                queued.push_front(group);
                break;
            }
            items += group.items.len();
            bytes += group.logical_bytes;
            deadline = deadline.min(group.enqueued_at.saturating_add(config.max_wait));
            units.extend(group.items.iter().map(UnitIndexed::unit_index));
            batch.push(group);
        }

        // Keep queued ownership while a prior batch occupies the lane. An
        // abandoned batch must never wait forever for that slot or reach
        // the provider after its caller has already cancelled it.
        let slot = loop {
            tokio::select! {
                biased;
                _ = inbox.cancelled.notified() => {
                    batch.retain(|g| !g.reply.is_closed());
                    queued.retain(|g| !g.reply.is_closed());
                    if batch.is_empty() { continue 'lane; }
                },
                slot = inflight.clone().acquire_owned() => break slot.expect("semaphore closed"),
                group = inbox.requests.recv(), if !receiver_closed => {
                    match group {
                        Some(group) if !group.reply.is_closed() => queued.push_back(group),
                        Some(_) => {},
                        None => receiver_closed = true,
                    }
                },
            }
        };
        batch.retain(|g| !g.reply.is_closed());
        if batch.is_empty() {
            continue;
        }
        if batch.len() == 1 {
            let Group {
                context,
                items,
                reply,
                observer,
                ..
            } = batch.pop().unwrap();
            let call = call.clone();
            let stats = stats.clone();
            tokio::spawn(async move {
                let _slot = slot;
                dispatch_one(
                    context,
                    RetryGroup {
                        items,
                        reply,
                        observer,
                    },
                    call,
                    stats,
                )
                .await;
            });
            continue;
        }
        let items = batch.iter().map(|g| g.items.len()).sum::<usize>();
        let context = batch[0].context.clone();
        let mut lengths = Vec::with_capacity(batch.len());
        let mut replies = Vec::with_capacity(batch.len());
        let mut observers = Vec::with_capacity(batch.len());
        let mut all_items = Vec::with_capacity(items);
        for g in batch {
            lengths.push(g.items.len());
            replies.push(g.reply);
            observers.push(g.observer);
            all_items.extend(g.items);
            // `_pending` drops here: the group left the queue.
        }
        // Dispatch off the lane task so the next batch forms while this one
        // is in flight (C-04); the inflight semaphore bounds the overlap.
        let call = call.clone();
        let stats = stats.clone();
        let resend_safe = resend_safe.clone();
        let inflight = inflight.clone();
        tokio::spawn(async move {
            // `inflight_batches` counts provider calls dispatched and not
            // yet answered (SPEC 40), abandoned ones included until they
            // are dropped.
            let result = tokio::select! {
                biased;
                _ = all_replies_closed(replies.iter_mut()) => None,
                result = async {
                    let _call = InflightCall::enter(stats.clone(), items, true);
                    observe_dispatch(observers.clone(), call(context.clone(), all_items)).await
                } => Some(result),
            };
            let Some((all_items, result)) = result else {
                return;
            };
            // An integrity or other request-specific rejection of a
            // coalesced batch may concern a single request: re-send each
            // request alone so an unrelated request's verdict is its own.
            // Transport-class errors say nothing per request and fan out,
            // and a provider that is not retry-safe is never sent the same
            // request twice (M-010, R5-004).
            let per_request = matches!(
                &result,
                Err(error) if error.class() == crate::error::ErrorClass::NonRetryableRequest
            );
            let per_request = if per_request {
                // The batch call has ended, and a caller's re-send may wait
                // for the capability call below or for a lane slot: until
                // its own dispatch starts, nothing of its request is in
                // progress, so the batch call's endpoint errors are not
                // what it reports at its deadline (SPEC §35).
                for observer in &observers {
                    observer.request_ended();
                }
                // This public-provider capability call can itself wait. It
                // owns the original inputs and lane slot until completion,
                // so it must end when the last caller leaves too (BUG-083).
                tokio::select! {
                    biased;
                    _ = all_replies_closed(replies.iter_mut()) => return,
                    safe = resend_safe() => match safe {
                        Ok(retry_safe) => retry_safe,
                        Err(error) => {
                            // A failed recheck cannot attribute the original
                            // rejection to any single caller. Do not resend
                            // or claim that the original batch was unsent.
                            deliver(Err(error.maybe_sent()), items, lengths, replies);
                            return;
                        }
                    },
                }
            } else {
                false
            };
            if !per_request {
                deliver(result, items, lengths, replies);
                return;
            }
            let mut input = all_items.into_iter();
            let pending = lengths
                .into_iter()
                .zip(replies)
                .zip(observers)
                .map(|((len, reply), observer)| RetryGroup {
                    items: input.by_ref().take(len).collect(),
                    reply,
                    observer,
                })
                .collect();
            run_retries(context, pending, call, stats, inflight, slot).await;
        });
    }
}

/// Split one provider result back into the groups that formed the batch;
/// a provider error (or a wrong result count) reaches every waiter.
fn deliver_one<O>(result: Result<Vec<O>, CryptoError>, items: usize, reply: Reply<O>) {
    let result = result.and_then(|out| {
        if out.len() == items {
            Ok(out)
        } else {
            Err(CryptoError::Contract(format!(
                "provider returned {} results for {items} items",
                out.len()
            )))
        }
    });
    let _ = reply.send(result);
}

fn deliver<O>(
    result: Result<Vec<O>, CryptoError>,
    items: usize,
    lengths: Vec<usize>,
    replies: Vec<oneshot::Sender<Result<Vec<O>, CryptoError>>>,
) {
    match result {
        Ok(out) if out.len() == items => {
            let mut out = out.into_iter();
            for (len, reply) in lengths.into_iter().zip(replies) {
                let part: Vec<O> = out.by_ref().take(len).collect();
                let _ = reply.send(Ok(part));
            }
        }
        Ok(out) => {
            let err = CryptoError::Contract(format!(
                "provider returned {} results for {items} items",
                out.len()
            ));
            for reply in replies {
                let _ = reply.send(Err(err.duplicate()));
            }
        }
        Err(err) => {
            for reply in replies {
                let _ = reply.send(Err(err.duplicate()));
            }
        }
    }
}

/// Refuse, per request, every unit the provider stack below refuses before
/// sending anything. `EndpointSet` and `RandomPrefixProvider` check each unit
/// of a call before the first RPC and refuse the whole call for one they
/// cannot carry. Once coalesced, that refusal reaches every request of the
/// batch, and a provider that is not retry-safe never has a rejected batch
/// re-sent request by request (R5-004), so one bad unit (say, a slot holding
/// a CRC-valid empty ciphertext) would fail the healthy requests beside it
/// although nothing was sent. Requests in one batch share their context, so
/// a context the stack refuses fails them all alike and is not checked here.
fn check_plaintext_units(
    items: &[PlaintextUnit],
    caps: &CryptoCapabilities,
) -> Result<(), CryptoError> {
    match items.iter().find(|item| {
        !caps.accepts_plaintext_size(item.data.len())
            || item.data.len() as u64 > caps.batch.max_bytes
    }) {
        Some(item) => Err(CryptoError::NonRetryableRequest(format!(
            "unit {} has plaintext size {}, which the provider does not accept",
            item.unit_index,
            item.data.len()
        ))),
        None => Ok(()),
    }
}

/// The decrypt counterpart of [`check_plaintext_units`]. An empty unit is
/// never ciphertext a provider made: `CheckedProvider` and the engine refuse
/// an empty encrypt result.
fn check_ciphertext_units(
    items: &[CiphertextUnit],
    caps: &CryptoCapabilities,
) -> Result<(), CryptoError> {
    match items
        .iter()
        .find(|item| item.data.is_empty() || item.data.len() > caps.max_ciphertext_size as usize)
    {
        Some(item) => Err(CryptoError::NonRetryableRequest(format!(
            "unit {} has ciphertext size {}, outside the declared 1 to {} bytes",
            item.unit_index,
            item.data.len(),
            caps.max_ciphertext_size
        ))),
        None => Ok(()),
    }
}

/// A provider that coalesces concurrent requests into batched calls to an
/// inner provider.
pub struct BatchScheduler {
    inner: Arc<dyn CryptoProvider>,
    clock: Arc<dyn Clock>,
    encrypt: Lane<PlaintextUnit, CiphertextUnit>,
    decrypt: Lane<CiphertextUnit, PlaintextUnit>,
    stats: Arc<SchedulerStats>,
    unit_size: Option<u32>,
    caps: OnceCell<CryptoCapabilities>,
}

impl BatchScheduler {
    /// Spawns the two lane tasks on the current tokio runtime.
    pub fn new(
        inner: Arc<dyn CryptoProvider>,
        config: SchedulerConfig,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::build(inner, config, clock, None)
    }

    /// Pin logical decrypt cost to the attached volume's plaintext unit size.
    /// The unpinned constructor conservatively uses the provider's largest
    /// supported plaintext size because ciphertext does not encode this cost.
    pub fn with_unit_size(
        inner: Arc<dyn CryptoProvider>,
        config: SchedulerConfig,
        clock: Arc<dyn Clock>,
        unit_size: u32,
    ) -> Self {
        Self::build(inner, config, clock, Some(unit_size))
    }

    fn build(
        inner: Arc<dyn CryptoProvider>,
        config: SchedulerConfig,
        clock: Arc<dyn Clock>,
        unit_size: Option<u32>,
    ) -> Self {
        let stats = Arc::new(SchedulerStats::default());
        let caps_inner = inner.clone();
        let resend_safe: ResendSafe = Arc::new(move || {
            let inner = caps_inner.clone();
            Box::pin(async move { inner.capabilities().await.map(|caps| caps.retry_safe) })
        });
        let enc_inner = inner.clone();
        let encrypt = Lane::spawn(
            config.clone(),
            config.max_pending_plaintext_bytes,
            clock.clone(),
            stats.clone(),
            Arc::new(move |context, items: Vec<PlaintextUnit>| {
                let inner = enc_inner.clone();
                Box::pin(async move {
                    let result = inner.encrypt_batch(&context, &items).await;
                    (items, result)
                })
            }),
            resend_safe.clone(),
        );
        let dec_inner = inner.clone();
        let decrypt = Lane::spawn(
            config.clone(),
            config.max_pending_ciphertext_bytes,
            clock.clone(),
            stats.clone(),
            Arc::new(move |context, items: Vec<CiphertextUnit>| {
                let inner = dec_inner.clone();
                Box::pin(async move {
                    let result = inner.decrypt_batch(&context, &items).await;
                    (items, result)
                })
            }),
            resend_safe,
        );
        Self {
            inner,
            clock,
            encrypt,
            decrypt,
            stats,
            unit_size,
            caps: OnceCell::new(),
        }
    }

    pub fn stats(&self) -> Arc<SchedulerStats> {
        self.stats.clone()
    }

    /// The inner provider's contract, learned on first use.
    async fn inner_caps(&self) -> Result<&CryptoCapabilities, CryptoError> {
        self.caps
            .get_or_try_init(|| self.inner.capabilities())
            .await
    }

    fn decrypt_unit_size(&self, caps: &CryptoCapabilities) -> Result<u32, CryptoError> {
        self.unit_size
            .or_else(|| caps.supported_plaintext_sizes.iter().copied().max())
            .filter(|size| *size > 0 && caps.supported_plaintext_sizes.contains(size))
            .ok_or_else(|| {
                CryptoError::Contract("provider has no compatible plaintext unit size".into())
            })
    }

    /// Start the caller's budget before its first queue-admission wait.
    /// Expiry drops the submit future; the lane then removes that group or
    /// abandons an RPC whose final caller has expired (BUG-012 / BUG-013).
    /// The operation runs with this caller's dispatch observer, which its
    /// queued group carries to the dispatcher that serves it.
    async fn with_deadline<T>(
        &self,
        operation: impl std::future::Future<Output = Result<T, CryptoError>>,
    ) -> Result<T, CryptoError> {
        let deadline = self
            .max_operation_time()
            .map(|limit| self.clock.now().saturating_add(limit));
        // The observer records nothing at or after the deadline: a failure
        // the dispatcher sees then arrived too late for this caller.
        let observer =
            DispatchObserver::until(self.clock.clone(), deadline, &self.stats.deadline_exceeded);
        let operation = observe_dispatch(vec![observer.clone()], operation);
        // `None`: the caller's own budget ran out first. The timer may wake
        // on a later tick: the race checks the clock after the operation's
        // final poll, as the dispatcher does.
        let result = deadline_race(self.clock.as_ref(), deadline, operation).await;
        let report = observer.take();
        // The caller owns this outcome, whether its queue timer or the inner
        // dispatcher's timer expired first, and whatever error it returns.
        // Ordinary cancellation never reaches this point and must not be
        // counted as a timeout (BUG-154).
        if result.is_none() || report.deadline_expired {
            observer.count_expiry(&self.stats.deadline_exceeded);
        }
        // Leave as the dispatcher serving this request would have at the
        // deadline: with the last endpoint error of the request then in
        // progress, or the deadline error if none failed it.
        result.unwrap_or_else(|| Err(report.last_error.unwrap_or_else(deadline_error)))
    }
}

#[async_trait]
impl CryptoProvider for BatchScheduler {
    fn checks_plaintext_echo(&self, caller: ValidationCaller) -> bool {
        // The lane copies input bytes unchanged, then gives each caller its
        // original consecutive slice of the provider's ordered output.
        self.inner.checks_plaintext_echo(caller)
    }

    fn max_operation_time(&self) -> Option<Duration> {
        self.inner.max_operation_time()
    }

    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        let mut caps = self.with_deadline(self.inner_caps()).await?.clone();
        let decrypt_unit = u64::from(self.decrypt_unit_size(&caps)?);
        // Both lanes admit whole groups. The decrypt lane charges a fixed
        // logical size and must hold each unit's worst-case ciphertext.
        let max_items = (self.encrypt.max_admit_items as u64)
            .min(self.decrypt.max_admit_logical_bytes / decrypt_unit)
            .min(self.decrypt.admission.max_bytes() / u64::from(caps.max_ciphertext_size.max(1)));
        caps.batch.max_items = u64::from(caps.batch.effective_max_items()).min(max_items) as u32;
        caps.batch.max_bytes = caps
            .batch
            .max_bytes
            .min(self.encrypt.max_admit_logical_bytes)
            .min(self.encrypt.admission.max_bytes());
        caps.supported_plaintext_sizes
            .retain(|size| *size > 0 && u64::from(*size) <= caps.batch.max_bytes);
        if caps.batch.max_items == 0
            || caps.supported_plaintext_sizes.is_empty()
            || self
                .unit_size
                .is_some_and(|size| !caps.supported_plaintext_sizes.contains(&size))
        {
            return Err(CryptoError::Contract(
                "scheduler budgets cannot admit a supported unit".into(),
            ));
        }
        Ok(caps)
    }

    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        self.with_deadline(async {
            let bytes: u64 = items.iter().map(|i| i.data.len() as u64).sum();
            // Validate before duplicating the plaintext: an inadmissible
            // request must not copy secrets or charge pending capacity (R04).
            self.encrypt.check_admissible(items, bytes, bytes)?;
            if items.is_empty() {
                return Ok(Vec::new());
            }
            check_plaintext_units(items, self.inner_caps().await?)?;
            // Reserve before copying: waiting callers retain only their own
            // input, never an uncharged duplicate owned by this scheduler.
            let permit = self
                .encrypt
                .admission
                .acquire_n(items.len() as u32, bytes)
                .await?;
            let owned: Vec<PlaintextUnit> = items
                .iter()
                .map(|i| PlaintextUnit {
                    unit_index: i.unit_index,
                    data: i.data.duplicate(),
                })
                .collect();
            self.encrypt
                .submit(context, owned, bytes, bytes, permit, &self.stats)
                .await
        })
        .await
    }

    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        self.with_deadline(async {
            let bytes: u64 = items.iter().map(|i| i.data.len() as u64).sum();
            if items.is_empty() {
                return Ok(Vec::new());
            }
            let caps = self.inner_caps().await?;
            let unit_size = self.decrypt_unit_size(caps)?;
            let logical_bytes = (items.len() as u64)
                .checked_mul(u64::from(unit_size))
                .ok_or_else(|| {
                    CryptoError::NonRetryableRequest("logical batch size overflow".into())
                })?;
            check_ciphertext_units(items, caps)?;
            // Check logical batching independently of resident ciphertext,
            // then reserve its full resident cost before cloning (R3-003).
            self.decrypt.check_admissible(items, logical_bytes, bytes)?;
            let permit = self
                .decrypt
                .admission
                .acquire_n(items.len() as u32, bytes)
                .await?;
            self.decrypt
                .submit(
                    context,
                    items.to_vec(),
                    bytes,
                    logical_bytes,
                    permit,
                    &self.stats,
                )
                .await
        })
        .await
    }

    /// The self-test's compatibility-id probe bypasses the decrypt lane,
    /// which calls the inner provider's ordinary decrypt: a translating
    /// layer below (the random-prefix wrapper) must receive it as the probe.
    /// It keeps the caller's deadline; it is one unit, sent once at attach.
    async fn decrypt_compatibility_probe(
        &self,
        caller: SelfTestCaller,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        self.with_deadline(
            self.inner
                .decrypt_compatibility_probe(caller, context, items),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn completing_split_retries_do_not_repoll_sleeping_siblings() {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};

        // The first half never wake. Each completion in the second half
        // used to visit every one of them again.
        const SLEEPERS: usize = 16;
        let slots = Arc::new(tokio::sync::Semaphore::new(2 * SLEEPERS));
        let permit = slots.clone().acquire_owned().await.unwrap();
        let polls = Arc::new(AtomicU64::new(0));
        let mut replies = Vec::new();
        let groups = (0..2 * SLEEPERS)
            .map(|unit| {
                let (reply, result) = oneshot::channel();
                replies.push(result);
                RetryGroup {
                    items: vec![unit],
                    reply,
                    observer: DispatchObserver::current(),
                }
            })
            .collect();
        let counter = polls.clone();
        let call: LaneCall<usize, usize> = Arc::new(move |_, items| {
            let counter = counter.clone();
            Box::pin(async move {
                if items[0] < SLEEPERS {
                    std::future::poll_fn(|_| {
                        counter.fetch_add(1, Ordering::Relaxed);
                        Poll::<()>::Pending
                    })
                    .await;
                }
                let unit = items[0];
                (items, Ok(vec![unit]))
            })
        });
        let context = CryptoContext {
            volume_uuid: uuid::Uuid::nil(),
            format_version: 1,
            crypto_compatibility_id: "test".into(),
        };
        let mut dispatch = std::pin::pin!(run_retries(
            context,
            groups,
            call,
            Arc::default(),
            slots.clone(),
            permit,
        ));
        assert!(dispatch
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
        for (unit, reply) in replies.iter_mut().enumerate().skip(SLEEPERS) {
            assert_eq!(reply.try_recv().unwrap().unwrap(), [unit]);
        }
        assert_eq!(polls.load(Ordering::Relaxed), SLEEPERS as u64);
        assert_eq!(slots.available_permits(), SLEEPERS);
        drop(replies);
        dispatch.await;
        assert_eq!(slots.available_permits(), 2 * SLEEPERS);
    }

    #[test]
    fn queue_totals_and_their_ciphertext_share_are_one_snapshot() {
        let stats = SchedulerStats::default();
        *stats.pending.lock() = Pending {
            items: 3,
            bytes: 145,
            ciphertext_bytes: 80,
        };
        let snapshot = stats.pending_with_ciphertext();
        *stats.pending.lock() = Pending::default();
        assert_eq!(snapshot, (3, 145, 80));
        assert_eq!(stats.pending_with_ciphertext(), (0, 0, 0));
    }

    #[test]
    fn a_single_caller_receives_the_provider_result_buffer() {
        let out: Vec<_> = (0..117u64).collect();
        let pointer = out.as_ptr();
        let (reply, mut receiver) = oneshot::channel();
        deliver_one(Ok(out), 117, reply);
        let received = receiver.try_recv().unwrap().unwrap();
        assert_eq!(received.len(), 117);
        assert_eq!(received.as_ptr(), pointer);
    }

    struct CountedUnit(Arc<AtomicU64>);

    impl UnitIndexed for CountedUnit {
        fn unit_index(&self) -> u64 {
            self.0.fetch_add(1, Ordering::Relaxed);
            7
        }
    }

    #[tokio::test]
    async fn immediate_batches_skip_the_coalescing_unit_index() {
        let context = CryptoContext {
            volume_uuid: uuid::Uuid::nil(),
            format_version: 1,
            crypto_compatibility_id: "test".into(),
        };
        for (target_items, max_wait) in [(1, Duration::from_secs(1)), (4, Duration::ZERO)] {
            let stats = Arc::new(SchedulerStats::default());
            let lane = Lane::spawn(
                SchedulerConfig {
                    target_items,
                    max_wait,
                    ..SchedulerConfig::default()
                },
                64,
                Arc::new(crate::SystemClock::new()),
                stats.clone(),
                Arc::new(|_, items| Box::pin(async move { (items, Ok(vec![()])) })),
                Arc::new(|| Box::pin(async { Ok(false) })),
            );
            let lookups = Arc::new(AtomicU64::new(0));
            let permit = lane.admission.acquire(64).await.unwrap();
            let reply = lane
                .submit(
                    &context,
                    vec![CountedUnit(lookups.clone())],
                    64,
                    64,
                    permit,
                    &stats,
                )
                .await
                .unwrap();
            assert_eq!(reply.len(), 1);
            assert_eq!(lookups.load(Ordering::Relaxed), 0);
        }
    }
}
