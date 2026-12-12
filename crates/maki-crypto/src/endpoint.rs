//! Multi-endpoint crypto dispatcher (SPEC §30–§35).
//!
//! `EndpointSet` implements `CryptoProvider` over N interchangeable
//! endpoints (same compatibility profile — verified at attach by the
//! cross-endpoint self-test). Per call:
//!
//! - endpoint selection: validated + healthy + circuit admits + least
//!   inflight (§34),
//! - global and per-endpoint count+byte budgets held **only** around the
//!   RPC — never across a backoff sleep (§31),
//! - within one pass, failure on one endpoint fails over to the next (§34);
//! - between passes: full-jitter backoff; retries into an endpoint are gated
//!   by that endpoint's own retry budget, whose minimum probe rate keeps a
//!   recovery path alive even at zero budget (§32);
//! - `stall` retries without an attempt limit or deadline (§35);
//!   `max_operation_time` is an absolute wall-clock deadline for
//!   `bounded-error`: it bounds backoff *and* cancels an in-flight RPC
//!   (review M-010). Wherever it expires, the operation returns the last
//!   endpoint error that the request in progress received before it, with
//!   that error's class, or the deadline error when no endpoint failed that
//!   request, and counts once in `deadline_exceeded_total`. A request is one
//!   RPC batch with its retries and failovers: an operation sent as several
//!   requests reports only the current one, and a scheduler caller the
//!   request in progress at its own deadline;
//! - a provider that is not `retry_safe` is never sent the same request
//!   twice: after an RPC may have been sent, no retry and no failover
//!   happens (review M-010). An attempt whose error the transport marked
//!   [`CryptoError::not_sent`] (connect, TLS or upgrade failure before any
//!   request byte was written) does not count as sent;
//! - endpoints whose cross-endpoint validation could not run at attach are
//!   quarantined: they never serve until the validator (run against a
//!   validated endpoint, with the real volume context) succeeds (review
//!   M-011). Only proof that an endpoint serves another contract excludes
//!   it for the life of the set; a validation that merely failed to
//!   complete is retried with exponential backoff (see
//!   `proves_another_contract`).
//! - in a set with a validator, an endpoint whose circuit opened serves
//!   again only once the validator has passed it anew: it may come back
//!   from its outage as another backend (another key or profile). Without
//!   a validated, admitting peer (every circuit opened together, or a lone
//!   endpoint) it is validated against itself, which leaves the checks that
//!   need no peer, the daemon's key canary above all. A set without a
//!   validator re-admits it on breaker success alone.
//! - each circuit transition is logged with the endpoint's name (and, when
//!   it opens, the error that opened it), and each endpoint keeps the last
//!   failure charged to it for [`EndpointStatus`].

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{Mutex as AsyncMutex, Notify, OnceCell};

use crate::breaker::{BreakerConfig, CircuitBreaker, CircuitState, CircuitTransition};
use crate::checked::{validate_decrypt_result, validate_owned_encrypt_result, CheckedProvider};
use crate::clock::{deadline_race, Clock};
use crate::error::{CryptoError, ErrorClass};
use crate::flow::semaphore_limits;
use crate::provider::{private::ValidationCaller, CryptoProvider};
use crate::retry::{
    full_jitter_delay, RetryAdmission, RetryBudget, RetryBudgetConfig, RetryPolicy,
};
use crate::types::{CiphertextUnit, CryptoCapabilities, CryptoContext, PlaintextUnit};

#[derive(Debug, Clone)]
pub struct DispatchConfig {
    pub retry: RetryPolicy,
    pub budget: RetryBudgetConfig,
    pub breaker: BreakerConfig,
    pub global_max_inflight_batches: u32,
    pub global_max_inflight_bytes: u64,
    pub per_endpoint_max_inflight: u32,
    pub per_endpoint_max_bytes: u64,
    /// Optional pass limit for callers that explicitly bound attempts. The
    /// daemon uses the operation deadline for its bounded-error policy.
    pub max_attempts: Option<u32>,
    /// Absolute wall-clock budget for one operation (SPEC §35
    /// `bounded-error`): backoff never sleeps past it and an in-flight RPC
    /// is abandoned when it expires. `None` = no deadline.
    pub max_operation_time: Option<Duration>,
    /// The provider's declared `retry_safe` capability. When false, a
    /// request is sent at most once: no retry, no failover once an attempt
    /// may have sent it. Attempts that failed with a
    /// [`CryptoError::not_sent`] error did not send it.
    pub retry_safe: bool,
    /// Spacing before a quarantined endpoint is validated again after an
    /// inconclusive attempt. It doubles after each further inconclusive
    /// attempt, up to `breaker.open_max` (never below this interval).
    pub validation_interval: Duration,
}

#[derive(Default)]
pub struct DispatchMetrics {
    retries: AtomicU64,
    failovers: AtomicU64,
    deadline_exceeded: AtomicU64,
    retries_refused_unsafe: AtomicU64,
    /// Only completed attempts contribute a sample (SPEC §40).
    rpc: parking_lot::Mutex<RpcLatency>,
}

#[derive(Default)]
struct RpcLatency {
    count: u64,
    total: Duration,
}

impl DispatchMetrics {
    pub fn retries_total(&self) -> u64 {
        self.retries.load(Ordering::SeqCst)
    }

    /// Completed RPC attempts (successful or failed).
    pub fn rpc_count(&self) -> u64 {
        self.rpc.lock().count
    }

    /// Total latency of completed RPC attempts, in seconds.
    pub fn rpc_seconds_sum(&self) -> f64 {
        self.rpc.lock().total.as_secs_f64()
    }

    /// Count and total seconds of completed RPCs from one observation.
    pub fn rpc_latency(&self) -> (u64, f64) {
        let rpc = self.rpc.lock();
        (rpc.count, rpc.total.as_secs_f64())
    }

    pub fn failovers_total(&self) -> u64 {
        self.failovers.load(Ordering::SeqCst)
    }

    /// Operations (encrypt or decrypt calls on this set) that ended because
    /// their deadline expired, whatever error they returned: the last
    /// endpoint error or the deadline error. Each counts once. A nested
    /// set's expiry is a failure of that peer, counted by the nested set.
    pub fn deadline_exceeded_total(&self) -> u64 {
        self.deadline_exceeded.load(Ordering::SeqCst)
    }

    /// Retries that would have happened but were refused because the
    /// provider is not retry-safe.
    pub fn retries_refused_unsafe_total(&self) -> u64 {
        self.retries_refused_unsafe.load(Ordering::SeqCst)
    }
}

pub type ValidationFuture = Pin<Box<dyn Future<Output = Result<(), CryptoError>> + Send>>;

/// Proves a quarantined endpoint interchangeable with a validated one,
/// under the real volume context (SPEC §34), and an endpoint whose circuit
/// opened still the one that was validated. It is called with the
/// validated reference and the candidate, each seen through the set's
/// validation view of that endpoint. An endpoint validated before whose
/// circuit opened is its own reference when no other validated endpoint
/// admits requests (every circuit opened together, or a lone endpoint): the
/// cross-endpoint check then proves nothing, and only the checks that need
/// no peer (the self-test, the volume's key canary) can tell another key.
/// Its error decides the candidate's fate: `ProviderFatal` or
/// `UnsupportedContext` excludes it for the life of the set, any other
/// error defers it to a later attempt. The views
/// relabel every failure an endpoint returns that is not evidence about
/// the candidate (see `ValidationProvider::failure`), so the checks of
/// [`crate::selftest`] reach a verdict only from the candidate's own
/// replies. A layer that the validator stacks above a view (the daemon
/// stacks the random-prefix wrapper) must not report a refusal of its own
/// with either class, or the candidate is excluded for it.
/// The validator must use its own volume context when the dispatch that
/// starts the attempt carries a metadata context.
pub type EndpointValidator = Arc<
    dyn Fn(Arc<dyn CryptoProvider>, Arc<dyn CryptoProvider>, CryptoContext) -> ValidationFuture
        + Send
        + Sync,
>;

#[derive(Clone, Copy, Default)]
struct AttemptState {
    tried: bool,
    excluded: bool,
    contract_failed: bool,
}

struct Endpoint {
    index: usize,
    name: String,
    provider: Arc<dyn CryptoProvider>,
    breaker: CircuitBreaker,
    budget: RetryBudget,
    /// RPCs admitted to this endpoint and their bytes, from admission until
    /// the RPC ends: its share of the set's [`RpcBudget`] and its inflight
    /// count (SPEC §34).
    capacity: Arc<RpcBudget>,
    /// Cross-endpoint validation passed (at attach or later). In a set with
    /// a validator the endpoint serves only while its circuit has not
    /// opened since: see [`EndpointSet::serves`].
    validated: AtomicBool,
    /// The breaker's [`CircuitBreaker::times_opened`] when the validation
    /// behind `validated` started.
    validated_through: AtomicU64,
    /// Validation proved the endpoint serves another contract: never
    /// retried.
    rejected: AtomicBool,
    /// The peer could not participate when the serving contract was frozen.
    contract_deferred: AtomicBool,
    /// A background validation of this endpoint is running.
    validating: AtomicBool,
    revalidation: parking_lot::Mutex<Revalidation>,
    /// The last failure charged to this endpoint, with the set's clock
    /// time it was recorded at.
    last_failure: parking_lot::Mutex<Option<(ErrorClass, String, Duration)>>,
}

impl Endpoint {
    /// RPCs admitted to this endpoint that have not ended.
    fn inflight(&self) -> u32 {
        u32::try_from(self.capacity.inflight().0).unwrap_or(u32::MAX)
    }

    /// Keep a failure charged to this endpoint for its status, and log the
    /// circuit transition it caused: the breaker knows neither the
    /// endpoint nor the error. A transition is rate-limited by the open
    /// interval, so every one is logged.
    fn charge(&self, now: Duration, error: &CryptoError, transition: Option<CircuitTransition>) {
        *self.last_failure.lock() = Some((error.class(), error.to_string(), now));
        self.budget.note_failure();
        if let Some(CircuitTransition::Opened { open_for, reopened }) = transition {
            let again = if reopened {
                " again after a failed probe"
            } else {
                ""
            };
            tracing::warn!(
                "crypto endpoint {:?} circuit opened{again} for {open_for:?}: {error}",
                self.name
            );
        }
    }

    /// Log the transition a success caused. A circuit that closed fills
    /// the endpoint's retry budget (see [`RetryBudget::refill`]); a retry
    /// that spent a token gets it back while the endpoint stays healthy.
    fn served(&self, transition: Option<CircuitTransition>, retry: Option<RetryAdmission>) {
        if transition == Some(CircuitTransition::Closed) {
            self.budget.refill();
            tracing::info!(
                "crypto endpoint {:?} circuit closed: half-open probes succeeded",
                self.name
            );
        }
        if let Some(admission) = retry {
            self.budget.retry_succeeded(admission);
        }
    }
}

/// The last failure charged to an endpoint (an error that counted against
/// its circuit), as [`EndpointStatus`] reports it.
#[derive(Debug, Clone, PartialEq)]
pub struct EndpointFailure {
    pub class: ErrorClass,
    /// The error's text, as an operation that ended on it returns it.
    pub message: String,
    /// How long ago it was recorded, on the set's clock.
    pub age: Duration,
}

/// When a quarantined endpoint may be validated again. Only inconclusive
/// attempts advance it: the spacing starts at `validation_interval` and
/// doubles per inconclusive attempt up to the cap, like a circuit
/// breaker's open interval, measured on the set's clock from the moment
/// the attempt failed.
struct Revalidation {
    /// No attempt starts before this time.
    not_before: Duration,
    next_reference: usize,
    /// Spacing after the next inconclusive attempt.
    delay: Duration,
}

impl Revalidation {
    fn new(config: &DispatchConfig) -> Self {
        Self {
            not_before: Duration::ZERO,
            next_reference: 0,
            delay: config.validation_interval,
        }
    }

    /// Schedule the next attempt after an inconclusive one at `now`; returns
    /// the spacing applied.
    fn defer(&mut self, now: Duration, cap: Duration) -> Duration {
        let delay = self.delay.min(cap);
        self.not_before = now.saturating_add(delay);
        self.delay = delay.saturating_mul(2).min(cap);
        delay
    }
}

/// Whether a failed validation proves that the candidate serves another
/// contract, so it is excluded for the life of the set (review M-011).
/// The self-test, the cross-endpoint check and the daemon's canary check
/// reach such a verdict only from definitive replies: replies that passed
/// validation (another compatibility id, a decrypt to the wrong plaintext,
/// a claimed capability it does not honour) or a refusal of ciphertext the
/// other endpoint produced or attach authenticated (another key), and
/// report it as `ProviderFatal`; a candidate's explicit refusal of the
/// volume's real context (`UnsupportedContext`) is such a reply too.
///
/// Everything else shows only that an exchange failed: transport errors,
/// timeouts, admission limits, and replies that do not parse, are
/// truncated or have the wrong shape (`Contract`: a proxy error page, a
/// restart mid-response). A request refused without an integrity verdict
/// (a generic HTTP 4xx, a `bad-request` reply) and a fatal error that the
/// candidate's own provider reports (`ProviderFatal`: a backend or
/// transport that says it cannot serve) are such failures too, but at
/// attach the two checks read them as verdicts, so [`ValidationProvider`]
/// relabels them as retryable before they see them, together with the
/// reference's own failures, which say nothing about the candidate
/// (BUG-068). Such an attempt is retried with backoff, and the endpoint
/// serves only once a later validation succeeds in full.
fn proves_another_contract(error: &CryptoError) -> bool {
    matches!(
        error,
        CryptoError::ProviderFatal(_) | CryptoError::UnsupportedContext(_)
    )
}

/// Order admission candidates by their inflight count, least first, ties in
/// configuration order (so with one request at a time the first configured
/// endpoint serves them all, SPEC §34). The count is the endpoint's held
/// admission permits, which a serving admission takes under the admission
/// turn, so an admission decided after it reads the new count. RPCs start
/// and finish on other tasks meanwhile, so each count is read once and the
/// sort compares that snapshot: a key read again on every comparison is no
/// total order, and the standard sort panics on detecting that in a slice
/// of more than 20 endpoints.
fn least_inflight_first(candidates: &mut [Arc<Endpoint>]) {
    candidates.sort_by_cached_key(|e| e.inflight());
}

/// Snapshot of one endpoint's admission state, read in one walk over the
/// endpoints (each field of one endpoint is still read on its own).
#[derive(Debug, Clone, PartialEq)]
pub struct EndpointStatus {
    pub name: String,
    pub circuit: CircuitState,
    /// How many times the circuit has opened since the set was built.
    pub circuit_opened_total: u64,
    pub validated: bool,
    pub rejected: bool,
    pub inflight: u32,
    /// Retry-budget tokens available (SPEC §40 `maki_retry_budget_tokens`).
    pub retry_budget_tokens: f64,
    /// The last failure charged to the endpoint, kept after it recovers.
    pub last_failure: Option<EndpointFailure>,
}

pub struct EndpointSet {
    endpoints: Vec<Arc<Endpoint>>,
    global: Arc<RpcBudget>,
    admission_gate: AsyncMutex<()>,
    capacity_changed: Arc<Notify>,
    policy: RetryPolicy,
    clock: Arc<dyn Clock>,
    config: DispatchConfig,
    metrics: DispatchMetrics,
    validator: Option<EndpointValidator>,
    /// Validation belongs to the serving set, rather than to the caller
    /// that happened to discover a quarantined peer.
    validation_tasks: parking_lot::Mutex<Vec<tokio::task::JoinHandle<()>>>,
    caps: OnceCell<CryptoCapabilities>,
    /// The provider plaintext unit selected by this volume, including any
    /// prefix added before dispatch. A bound set serves, and reports, that
    /// size only. Unbound sets conservatively use the largest common size
    /// when splitting decrypt calls.
    plaintext_size: Option<u32>,
}

/// A count and byte budget of RPCs in flight: the set's global one and each
/// endpoint's own. Serving and validation RPCs reserve both dimensions
/// together and never wait on the budget itself: the admission waiters use
/// `capacity_changed` to await a release.
struct RpcBudget {
    max_batches: u64,
    max_bytes: u64,
    inflight: parking_lot::Mutex<(u64, u64)>,
}

impl RpcBudget {
    fn new(max_batches: u32, max_bytes: u64) -> Self {
        let (max_batches, max_bytes) = semaphore_limits(max_batches, max_bytes);
        Self {
            max_batches: max_batches as u64,
            max_bytes,
            inflight: Default::default(),
        }
    }

    fn try_acquire(self: &Arc<Self>, bytes: u64) -> Option<RpcPermit> {
        let mut usage = self.inflight.lock();
        if usage.0 >= self.max_batches || bytes > self.max_bytes - usage.1 {
            return None;
        }
        usage.0 += 1;
        usage.1 += bytes;
        Some(RpcPermit {
            budget: self.clone(),
            bytes,
        })
    }

    /// RPCs and bytes holding a permit, read together.
    fn inflight(&self) -> (u64, u64) {
        *self.inflight.lock()
    }
}

/// The most bytes one RPC can carry through both budgets, or `None` when
/// either admits no RPC at all: whether a request can ever be admitted,
/// whatever is in flight.
fn rpc_capacity(global: &RpcBudget, endpoint: &RpcBudget) -> Option<u64> {
    (global.max_batches > 0 && endpoint.max_batches > 0)
        .then(|| global.max_bytes.min(endpoint.max_bytes))
}

struct RpcPermit {
    budget: Arc<RpcBudget>,
    bytes: u64,
}

impl Drop for RpcPermit {
    fn drop(&mut self) {
        let mut usage = self.budget.inflight.lock();
        usage.0 -= 1;
        usage.1 -= self.bytes;
    }
}

/// Both budgets are acquired without waiting, then retained only for the RPC.
/// Release capacity before notifying the FIFO admission waiter.
struct EndpointAdmission {
    endpoint: Arc<Endpoint>,
    global: Option<RpcPermit>,
    local: Option<RpcPermit>,
    changed: Arc<Notify>,
}

impl Drop for EndpointAdmission {
    fn drop(&mut self) {
        drop(self.global.take());
        drop(self.local.take());
        self.changed.notify_waiters();
    }
}

impl Drop for EndpointSet {
    fn drop(&mut self) {
        for task in self.validation_tasks.get_mut().drain(..) {
            task.abort();
        }
    }
}

struct ValidationGuard {
    endpoint: Arc<Endpoint>,
    changed: Arc<Notify>,
}

impl Drop for ValidationGuard {
    fn drop(&mut self) {
        self.endpoint.validating.store(false, Ordering::SeqCst);
        self.changed.notify_waiters();
    }
}

/// One validation RPC owns exactly the same count and resident-byte permits
/// as a serving RPC. A self-test never retains one peer's permit while it
/// calls the other peer, including when global capacity is just one RPC.
struct ValidationProvider {
    endpoint: Arc<Endpoint>,
    global: Arc<RpcBudget>,
    changed: Arc<Notify>,
    reference: bool,
}

impl ValidationProvider {
    async fn raw_capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        let _admission = self.admit(0).await?;
        self.endpoint
            .provider
            .capabilities()
            .await
            .map_err(|error| self.failure("capabilities", error))
    }

    /// What a failed validation RPC is evidence of. The self-test and the
    /// cross-endpoint check serve attach, where an endpoint that answers a
    /// negative probe, or the decrypt of its peer's ciphertext, with
    /// anything but a transport failure is refused: they fold such a reply
    /// into a `ProviderFatal` verdict. In background validation a verdict
    /// excludes the candidate for the life of the set, so a failure that
    /// proves nothing about it is relabelled retryable here, before those
    /// checks see it; they return it unchanged and the validation is tried
    /// again later:
    ///
    /// - from either peer, a request refused without an integrity verdict
    ///   (`NonRetryableRequest`: a generic HTTP 4xx, a WebSocket
    ///   `bad-request`, a gRPC `InvalidArgument`, a local admission limit)
    ///   and a fatal error of the peer's own provider (`ProviderFatal`: a
    ///   backend or transport that reports itself misconfigured or unable
    ///   to serve). Either says that this request was not served, not that
    ///   the peer holds another key or lacks a capability it claims;
    /// - from the validated reference, every other failure the checks
    ///   would read as a verdict on the candidate. Each endpoint already
    ///   wraps its peer in `CheckedProvider`, so a malformed reply of the
    ///   reference arrives as `Contract`; a broken reference is
    ///   inconclusive for the candidate and must not reject it (BUG-068).
    ///
    /// `Integrity` is kept from both peers: it is the definitive refusal a
    /// negative probe must get, and, for a decrypt of the other peer's
    /// ciphertext, the evidence of another key. The candidate's own
    /// `Contract` is already inconclusive, and its `UnsupportedContext`, an
    /// explicit refusal of the context it was sent, is a verdict.
    fn failure(&self, operation: &str, error: CryptoError) -> CryptoError {
        let inconclusive = match &error {
            CryptoError::NonRetryableRequest(_) | CryptoError::ProviderFatal(_) => true,
            CryptoError::Contract(_) | CryptoError::UnsupportedContext(_) => self.reference,
            _ => false,
        };
        if !inconclusive {
            return error;
        }
        let role = if self.reference {
            "reference"
        } else {
            "candidate"
        };
        CryptoError::Retryable(format!(
            "validation {role} {:?} {operation} failed: {error}",
            self.endpoint.name
        ))
    }

    async fn admit(&self, bytes: u64) -> Result<EndpointAdmission, CryptoError> {
        if rpc_capacity(&self.global, &self.endpoint.capacity).is_none_or(|max| bytes > max) {
            // The set's own limit refused the RPC before it was sent.
            return Err(self.failure(
                "admission",
                CryptoError::NonRetryableRequest(
                    "validation RPC exceeds global or endpoint admission capacity".into(),
                ),
            ));
        }
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            // Never wait with either permit retained. A fixed validation
            // target cannot block serving admission's FIFO candidate search.
            if let Some(local) = self.endpoint.capacity.try_acquire(bytes) {
                if let Some(global) = self.global.try_acquire(bytes) {
                    return Ok(EndpointAdmission {
                        endpoint: self.endpoint.clone(),
                        global: Some(global),
                        local: Some(local),
                        changed: self.changed.clone(),
                    });
                }
            }
            changed.await;
        }
    }
}

#[async_trait]
impl CryptoProvider for ValidationProvider {
    fn max_operation_time(&self) -> Option<Duration> {
        self.endpoint.provider.max_operation_time()
    }

    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        let mut caps = self.raw_capabilities().await?;
        // Split self-test probes to fit both logical batch limits and the
        // worst-case resident ciphertext budget of this validation endpoint.
        let byte_budget = self.global.max_bytes.min(self.endpoint.capacity.max_bytes);
        let largest_plaintext = caps
            .supported_plaintext_sizes
            .iter()
            .copied()
            .max()
            .unwrap_or(1);
        let unit_budget = u64::from(largest_plaintext.max(caps.max_ciphertext_size).max(1));
        caps.batch.max_items = caps
            .batch
            .effective_max_items()
            .min((byte_budget / unit_budget).max(1).min(u64::from(u32::MAX)) as u32);
        caps.batch.max_bytes = caps.batch.max_bytes.min(byte_budget);
        Ok(caps)
    }

    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        let bytes = items.iter().map(|item| item.data.len() as u64).sum();
        let _admission = self.admit(bytes).await?;
        self.endpoint
            .provider
            .encrypt_batch(context, items)
            .await
            .map_err(|error| self.failure("encrypt", error))
    }

    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        let bytes = items.iter().map(|item| item.data.len() as u64).sum();
        let _admission = self.admit(bytes).await?;
        self.endpoint
            .provider
            .decrypt_batch(context, items)
            .await
            .map_err(|error| self.failure("decrypt", error))
    }
}

type BatchFuture<'a, T> = Pin<Box<dyn Future<Output = Result<Vec<T>, CryptoError>> + Send + 'a>>;

/// One direction of a batch call: the units an endpoint is sent, what it
/// returns for them and the checks that result must pass before dispatch
/// charges a successful verdict.
trait Direction: Sync + Sized {
    type Output: Send;

    fn data_len(&self) -> usize;

    fn send<'a>(
        provider: &'a dyn CryptoProvider,
        context: &'a CryptoContext,
        items: &'a [Self],
    ) -> BatchFuture<'a, Self::Output>;

    /// Check `output` against the common contract `caps` and, for a set
    /// bound to one, the selected plaintext size.
    fn check(
        provider: &dyn CryptoProvider,
        items: &[Self],
        output: Vec<Self::Output>,
        caps: &CryptoCapabilities,
        plaintext_size: Option<u32>,
    ) -> Result<Vec<Self::Output>, CryptoError>;
}

impl Direction for PlaintextUnit {
    type Output = CiphertextUnit;

    fn data_len(&self) -> usize {
        self.data.len()
    }

    fn send<'a>(
        provider: &'a dyn CryptoProvider,
        context: &'a CryptoContext,
        items: &'a [Self],
    ) -> BatchFuture<'a, CiphertextUnit> {
        provider.encrypt_batch(context, items)
    }

    fn check(
        provider: &dyn CryptoProvider,
        items: &[Self],
        output: Vec<CiphertextUnit>,
        caps: &CryptoCapabilities,
        _: Option<u32>,
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        validate_owned_encrypt_result(provider, items, output, caps)
    }
}

impl Direction for CiphertextUnit {
    type Output = PlaintextUnit;

    fn data_len(&self) -> usize {
        self.data.len()
    }

    fn send<'a>(
        provider: &'a dyn CryptoProvider,
        context: &'a CryptoContext,
        items: &'a [Self],
    ) -> BatchFuture<'a, PlaintextUnit> {
        provider.decrypt_batch(context, items)
    }

    fn check(
        _: &dyn CryptoProvider,
        items: &[Self],
        output: Vec<PlaintextUnit>,
        caps: &CryptoCapabilities,
        plaintext_size: Option<u32>,
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        validate_decrypt_result(items, &output, caps)?;
        if let Some(size) = plaintext_size {
            if let Some(unit) = output.iter().find(|unit| unit.data.len() != size as usize) {
                return Err(CryptoError::Contract(format!(
                    "decrypt of unit {} returned {} bytes, selected plaintext unit is {size}",
                    unit.unit_index,
                    unit.data.len()
                )));
            }
        }
        Ok(output)
    }
}

/// Count whole items that fit both limits without overflowing a byte sum.
fn rpc_chunk_len(sizes: impl Iterator<Item = usize>, max_items: usize, mut bytes: u64) -> usize {
    let mut count = 0;
    for size in sizes.take(max_items) {
        let Some(remaining) = bytes.checked_sub(size as u64) else {
            break;
        };
        bytes = remaining;
        count += 1;
    }
    count
}

/// Await `future`, or `None` once a poll of it panicked. The future is
/// never polled again after a panic and is dropped with this call.
async fn unless_panicked<F: Future>(future: F) -> Option<F::Output> {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(move |cx| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| future.as_mut().poll(cx))) {
            Ok(std::task::Poll::Ready(output)) => std::task::Poll::Ready(Some(output)),
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Err(_) => std::task::Poll::Ready(None),
        }
    })
    .await
}

const DEADLINE_MESSAGE: &str = "operation deadline exceeded";

pub(crate) fn deadline_error() -> CryptoError {
    CryptoError::Retryable(DEADLINE_MESSAGE.to_string())
}

/// The operation's own deadline passed before the awaited future finished.
/// [`EndpointSet::expire`] turns it into the operation's result.
struct Expired;

/// What the dispatcher serving one batch scheduler call had seen before the
/// caller's deadline.
#[derive(Default)]
pub(crate) struct DispatchReport {
    /// The last endpoint error of the request in progress, without the
    /// not-sent mark (the scheduler cannot tell whether a later attempt
    /// was sent, and dropping the mark is always safe).
    pub(crate) last_error: Option<CryptoError>,
    /// The dispatcher ended the call at its own deadline.
    pub(crate) deadline_expired: bool,
}

/// One scheduler caller's view of the dispatcher serving its request. The
/// caller's own budget usually runs out while the shared RPC still runs; it
/// then leaves with the error this dispatcher would have returned at the
/// caller's deadline (SPEC §35).
#[derive(Clone, Default)]
pub(crate) struct DispatchObserver(Arc<ObservedDispatch>);

#[derive(Default)]
struct ObservedDispatch {
    report: parking_lot::Mutex<DispatchReport>,
    /// The caller's deadline, on the caller's clock: the dispatcher's clock
    /// may count from another epoch (a scheduler and a set are built with
    /// independent clocks; only the daemon's attach shares one). The
    /// dispatcher can run past it before the caller's timer task runs; what
    /// it reports from then on (a failure, the start of the next RPC batch)
    /// came too late to be the caller's answer and is not recorded, so that
    /// answer does not depend on which task runs first. Its own deadline
    /// exit then changes nothing either: the caller's budget has run out
    /// and counts.
    deadline: Option<(Arc<dyn Clock>, Duration)>,
    // An outer checked call can time out while this scheduler call is
    // still pending. Its clock starts before the scheduler's, and may
    // even be different, so keep its observations independently.
    parent: Option<DispatchObserver>,
    wrapper: Option<WrapperBudget>,
}

struct WrapperBudget {
    start: tokio::time::Instant,
    limit: Duration,
    // The outer timer can cancel the scheduler before the latter gets a
    // chance to count the expiry. Only the first timer takes this counter.
    counter: parking_lot::Mutex<Option<Arc<AtomicU64>>>,
}

impl DispatchObserver {
    /// The observer of a caller whose budget ends at `deadline` on `clock`
    /// (`None`: no deadline).
    pub(crate) fn until(
        clock: Arc<dyn Clock>,
        deadline: Option<Duration>,
        counter: &Arc<AtomicU64>,
    ) -> Self {
        let parent = Self::active().filter(|outer| outer.0.wrapper.is_some());
        if let Some(budget) = parent.as_ref().and_then(|outer| outer.0.wrapper.as_ref()) {
            *budget.counter.lock() = Some(counter.clone());
        }
        Self(Arc::new(ObservedDispatch {
            report: parking_lot::Mutex::default(),
            deadline: deadline.map(|deadline| (clock, deadline)),
            parent,
            wrapper: None,
        }))
    }

    // Preserve an existing scheduler scope through prefix and checked
    // layers. A nested dispatcher hides that scope at the RPC boundary.
    pub(crate) fn wrapper(start: tokio::time::Instant, limit: Duration) -> Option<Self> {
        if Self::active().is_some() {
            return None;
        }
        Some(Self(Arc::new(ObservedDispatch {
            wrapper: Some(WrapperBudget {
                start,
                limit,
                counter: Default::default(),
            }),
            ..Default::default()
        })))
    }

    pub(crate) fn wrapper_expired(&self) -> CryptoError {
        if let Some(budget) = &self.0.wrapper {
            if let Some(counter) = budget.counter.lock().take() {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        }
        self.take().last_error.unwrap_or_else(deadline_error)
    }

    pub(crate) fn count_expiry(&self, counter: &AtomicU64) {
        if let Some(budget) = self.0.parent.as_ref().and_then(|p| p.0.wrapper.as_ref()) {
            budget.counter.lock().take();
        }
        counter.fetch_add(1, Ordering::SeqCst);
    }

    fn active() -> Option<Self> {
        DISPATCH_OBSERVERS
            .try_with(|observers| observers.as_ref().and_then(|all| all.first().cloned()))
            .ok()
            .flatten()
    }

    pub(crate) fn current() -> Self {
        Self::active().unwrap_or_default()
    }

    pub(crate) fn take(&self) -> DispatchReport {
        std::mem::take(&mut *self.0.report.lock())
    }

    /// The dispatcher request that served this caller has ended and the
    /// caller's next one has not started: no RPC batch of its request is in
    /// progress, so no endpoint error is its answer until one starts.
    pub(crate) fn request_ended(&self) {
        self.update(&|report| report.last_error = None);
    }

    fn update(&self, update: &dyn Fn(&mut DispatchReport)) {
        if self
            .0
            .wrapper
            .as_ref()
            .is_some_and(|budget| budget.start.elapsed() >= budget.limit)
        {
            return;
        }
        if let Some((clock, deadline)) = &self.0.deadline {
            if clock.now() >= *deadline {
                return;
            }
        }
        if let Some(parent) = &self.0.parent {
            parent.update(update);
        }
        update(&mut self.0.report.lock());
    }
}

tokio::task_local! {
    /// Set by the batch scheduler around a caller's operation (its queued
    /// group picks the observer up there) and around each provider call it
    /// makes, with the observers of every caller that call serves. A
    /// dispatcher hides them from its own endpoints with `None`: a nested
    /// set reports to the outer set through its result only.
    static DISPATCH_OBSERVERS: Option<Vec<DispatchObserver>>;
}

/// Run `call` so that the outermost dispatcher it reaches reports to
/// `observers`.
pub(crate) async fn observe_dispatch<F: Future>(
    observers: Vec<DispatchObserver>,
    call: F,
) -> F::Output {
    DISPATCH_OBSERVERS.scope(Some(observers), call).await
}

fn report_dispatch(update: impl Fn(&mut DispatchReport)) {
    // Outside any scope (no scheduler) there is nobody to tell.
    let _ = DISPATCH_OBSERVERS.try_with(|observers| {
        for observer in observers.iter().flatten() {
            observer.update(&update);
        }
    });
}

/// The latest endpoint failure of this request: what a deadline exit
/// returns.
fn record_failure(last_error: &mut Option<CryptoError>, err: CryptoError) {
    report_dispatch(|report| report.last_error = Some(err.duplicate().maybe_sent()));
    *last_error = Some(err);
}

impl EndpointSet {
    /// All endpoints validated (the caller ran the cross-endpoint self-test
    /// for every pair before building the set).
    pub fn new(
        endpoints: Vec<(String, Arc<dyn CryptoProvider>)>,
        config: DispatchConfig,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::with_quarantine(
            endpoints
                .into_iter()
                .map(|(name, provider)| (name, provider, true))
                .collect(),
            None,
            config,
            clock,
        )
    }

    /// Endpoints with an explicit validated flag; unvalidated ones are
    /// quarantined until `validator` succeeds for them. At least one
    /// endpoint must be validated.
    pub fn with_quarantine(
        endpoints: Vec<(String, Arc<dyn CryptoProvider>, bool)>,
        validator: Option<EndpointValidator>,
        config: DispatchConfig,
        clock: Arc<dyn Clock>,
    ) -> Self {
        assert!(!endpoints.is_empty(), "at least one endpoint required");
        assert!(
            endpoints.iter().any(|(_, _, validated)| *validated),
            "at least one validated endpoint required"
        );
        let endpoints = endpoints
            .into_iter()
            .enumerate()
            .map(|(index, (name, provider, validated))| {
                Arc::new(Endpoint {
                    index,
                    name,
                    // Validate each peer's own result contract inside the
                    // attempt, before dispatch charges a successful verdict.
                    provider: Arc::new(CheckedProvider::new(provider)),
                    breaker: CircuitBreaker::new(config.breaker.clone(), clock.clone()),
                    budget: RetryBudget::new(config.budget.clone(), clock.clone()),
                    capacity: Arc::new(RpcBudget::new(
                        config.per_endpoint_max_inflight,
                        config.per_endpoint_max_bytes,
                    )),
                    validated: AtomicBool::new(validated),
                    validated_through: AtomicU64::new(0),
                    rejected: AtomicBool::new(false),
                    contract_deferred: AtomicBool::new(false),
                    validating: AtomicBool::new(false),
                    revalidation: parking_lot::Mutex::new(Revalidation::new(&config)),
                    last_failure: parking_lot::Mutex::new(None),
                })
            })
            .collect();
        Self {
            endpoints,
            global: Arc::new(RpcBudget::new(
                config.global_max_inflight_batches,
                config.global_max_inflight_bytes,
            )),
            admission_gate: AsyncMutex::new(()),
            capacity_changed: Arc::new(Notify::new()),
            policy: config.retry.clone(),
            clock,
            config,
            metrics: DispatchMetrics::default(),
            validator,
            validation_tasks: parking_lot::Mutex::new(Vec::new()),
            caps: OnceCell::new(),
            plaintext_size: None,
        }
    }

    /// Bind a serving set to the volume's actual provider plaintext size.
    /// Ciphertext lengths cannot establish this logical size (BUG-058).
    /// Configure this before serving; capabilities and batch calls reject a
    /// size that no common peer can accept within its batch byte limit.
    /// A bound set refuses a unit of any other size, so its capabilities
    /// list this size alone, whatever else the endpoints have in common:
    /// a layer that admits by the reported sizes (the batch scheduler)
    /// then never hands it a unit that fails the whole call it is in.
    pub fn with_plaintext_size(mut self, plaintext_size: u32) -> Self {
        self.plaintext_size = Some(plaintext_size);
        self.caps = OnceCell::new();
        self
    }

    /// All serving endpoints have the same budget limits. Use the actual,
    /// platform-clamped budget shared by both directions.
    fn rpc_byte_limit(&self) -> u64 {
        rpc_capacity(&self.global, &self.endpoints[0].capacity).unwrap_or(0)
    }

    /// Freeze the contract across serving peers and the available contracts
    /// of quarantined peers. A peer discovered later must satisfy these limits.
    async fn common_caps(&self) -> Result<&CryptoCapabilities, CryptoError> {
        self.caps
            .get_or_try_init(|| async {
                let first = self
                    .endpoints
                    .iter()
                    .position(|e| e.validated.load(Ordering::SeqCst))
                    .expect("EndpointSet requires a validated endpoint");
                let mut common = self.endpoints[first].provider.capabilities().await?;
                // Preserve the validated endpoint's identity, while including
                // the limits of every compatible peer that might later serve.
                for index in std::iter::once(first)
                    .chain((0..self.endpoints.len()).filter(|index| *index != first))
                {
                    let endpoint = &self.endpoints[index];
                    let caps = if index == first {
                        common.clone()
                    } else if endpoint.validated.load(Ordering::SeqCst) {
                        endpoint.provider.capabilities().await?
                    } else {
                        // Static contracts from quarantined peers still constrain the set.
                        // A peer that cannot answer immediately must qualify against the
                        // frozen contract in the background before it can serve.
                        let caps = tokio::select! {
                            biased;
                            result = endpoint.provider.capabilities() => result.ok(),
                            _ = std::future::ready(()) => None,
                        };
                        endpoint
                            .contract_deferred
                            .store(caps.is_none(), Ordering::SeqCst);
                        let Some(caps) = caps else { continue };
                        caps
                    };
                    if caps.crypto_compatibility_id != common.crypto_compatibility_id {
                        if !endpoint.validated.load(Ordering::SeqCst) {
                            // A known incompatible peer cannot serve under
                            // this contract, even if its validator is lax.
                            endpoint.rejected.store(true, Ordering::SeqCst);
                            continue;
                        }
                        return Err(CryptoError::Contract(format!(
                            "endpoint {:?} reports compatibility id {:?}, the set requires {:?}",
                            endpoint.name,
                            caps.crypto_compatibility_id,
                            common.crypto_compatibility_id
                        )));
                    }
                    if caps.batch.max_items == 0
                        || caps.batch.max_bytes == 0
                        || caps.max_ciphertext_size == 0
                        || caps.supported_plaintext_sizes.is_empty()
                        || caps.supported_plaintext_sizes.contains(&0)
                    {
                        return Err(CryptoError::ProviderFatal(format!(
                            "endpoint {:?} advertises an empty crypto contract",
                            endpoint.name
                        )));
                    }
                    if index != first {
                        common = common.intersect(&caps);
                    }
                }
                common.retry_safe &= self.config.retry_safe;
                common.supported_plaintext_sizes.sort_unstable();
                common.supported_plaintext_sizes.dedup();
                common.batch.max_items = common.batch.effective_max_items();
                if let Some(size) = self.plaintext_size {
                    if !common.supported_plaintext_sizes.contains(&size)
                        || u64::from(size) > common.batch.max_bytes
                    {
                        return Err(CryptoError::NonRetryableRequest(
                            "selected plaintext unit exceeds the common endpoint contract".into(),
                        ));
                    }
                }
                Ok(common)
            })
            .await
    }

    async fn common_caps_with_deadline(
        &self,
        deadline: Option<Duration>,
    ) -> Result<&CryptoCapabilities, CryptoError> {
        // A frozen contract is answered at once: racing it against a timer
        // only allocates and registers one. With no time left the operation
        // still expires here.
        if let Some(caps) = self.caps.get() {
            if deadline.is_none_or(|deadline| self.clock.now() < deadline) {
                return Ok(caps);
            }
        }
        match self.until_deadline(deadline, self.common_caps()).await {
            Ok(caps) => caps,
            Err(Expired) => Err(self.expire(None)),
        }
    }

    /// [`deadline_race`] on the set's clock.
    async fn until_deadline<T>(
        &self,
        deadline: Option<Duration>,
        operation: impl std::future::Future<Output = T>,
    ) -> Result<T, Expired> {
        deadline_race(self.clock.as_ref(), deadline, operation)
            .await
            .ok_or(Expired)
    }

    /// Every deadline exit of an operation ends here, exactly once,
    /// wherever the deadline expired: before the first pass, at the top of
    /// a pass, right after a failed RPC, in admission or with an RPC in
    /// flight. The operation counts as a deadline whatever it returns, and
    /// returns the last endpoint error this request received before the
    /// deadline, with that error's own class, or the deadline error when no
    /// endpoint failed this request.
    fn expire(&self, last_error: Option<CryptoError>) -> CryptoError {
        self.metrics
            .deadline_exceeded
            .fetch_add(1, Ordering::SeqCst);
        report_dispatch(|report| report.deadline_expired = true);
        last_error.unwrap_or_else(deadline_error)
    }

    pub fn metrics(&self) -> &DispatchMetrics {
        &self.metrics
    }

    /// Each endpoint's circuit; [`Self::endpoint_status`] reads it with
    /// the rest of an endpoint's state.
    pub fn endpoint_states(&self) -> Vec<(String, CircuitState)> {
        self.endpoints
            .iter()
            .map(|e| (e.name.clone(), e.breaker.state()))
            .collect()
    }

    /// Each endpoint's RPCs in flight; also in [`Self::endpoint_status`].
    pub fn endpoint_inflight(&self) -> Vec<(String, u32)> {
        self.endpoints
            .iter()
            .map(|e| (e.name.clone(), e.inflight()))
            .collect()
    }

    /// Retry-budget tokens available per endpoint (SPEC §40
    /// `maki_retry_budget_tokens`); also in [`Self::endpoint_status`].
    pub fn endpoint_budget_tokens(&self) -> Vec<(String, f64)> {
        self.endpoints
            .iter()
            .map(|e| (e.name.clone(), e.budget.tokens()))
            .collect()
    }

    /// RPCs and bytes currently holding the set's global permits
    /// (`maki_crypto_inflight_batches`, `maki_crypto_inflight_bytes`).
    pub fn global_inflight(&self) -> (u64, u64) {
        self.global.inflight()
    }

    /// Every endpoint's state in one walk; the control plane builds both
    /// its status entries and its per-endpoint gauges from one call.
    pub fn endpoint_status(&self) -> Vec<EndpointStatus> {
        self.status_snapshot(Some(self.clock.now()))
    }

    /// Metrics need the same endpoint ordering and gauges as status,
    /// without locking or cloning the diagnostic messages. The returned
    /// entries always have `last_failure` set to `None`.
    pub fn endpoint_gauges(&self) -> Vec<EndpointStatus> {
        self.status_snapshot(None)
    }

    fn status_snapshot(&self, failure_time: Option<Duration>) -> Vec<EndpointStatus> {
        self.endpoints
            .iter()
            .map(|e| EndpointStatus {
                name: e.name.clone(),
                circuit: e.breaker.state(),
                circuit_opened_total: e.breaker.times_opened(),
                validated: self.serves(e),
                rejected: e.rejected.load(Ordering::SeqCst),
                inflight: e.inflight(),
                retry_budget_tokens: e.budget.tokens(),
                last_failure: failure_time.and_then(|now| {
                    e.last_failure
                        .lock()
                        .as_ref()
                        .map(|(class, message, at)| EndpointFailure {
                            class: *class,
                            message: message.clone(),
                            age: now.saturating_sub(*at),
                        })
                }),
            })
            .collect()
    }

    /// Whether the endpoint may take volume requests: validated, not
    /// excluded and, in a set with a validator, its circuit has not opened
    /// since that validation started. An endpoint whose circuit opened may
    /// come back from its outage as another backend (redeployed with
    /// another key, a load balancer pointing elsewhere), so it serves again
    /// only after the validator has passed it anew.
    fn serves(&self, endpoint: &Endpoint) -> bool {
        endpoint.validated.load(Ordering::SeqCst)
            && !endpoint.rejected.load(Ordering::SeqCst)
            && (self.validator.is_none()
                || endpoint.breaker.times_opened()
                    == endpoint.validated_through.load(Ordering::SeqCst))
    }

    /// Start validating quarantined endpoints, and endpoints whose circuit
    /// opened since their validation (one run per endpoint at a time,
    /// spaced by the backoff of [`Revalidation`]) against a validated,
    /// admitting reference; one validated before is its own reference when
    /// there is none. The validator makes real RPCs to an
    /// endpoint that was unreachable at attach and may be so still, so it
    /// runs in a background task: awaiting it on the request path stalled
    /// every request behind that endpoint's transport timeout (C-03).
    fn promote_quarantined(&self, context: &CryptoContext, contract: &CryptoCapabilities) {
        let Some(validator) = &self.validator else {
            return;
        };
        let pending: Vec<Arc<Endpoint>> = self
            .endpoints
            .iter()
            .filter(|e| {
                !self.serves(e)
                    && !e.rejected.load(Ordering::SeqCst)
                    && !e.validating.load(Ordering::SeqCst)
                    && e.breaker.would_allow()
            })
            .cloned()
            .collect();
        if pending.is_empty() {
            return;
        }
        let now = self.clock.now();
        for endpoint in pending {
            let reference = {
                let mut retry = endpoint.revalidation.lock();
                // A completing validator publishes its verdict before
                // releasing the running flag. Read that flag first.
                if now < retry.not_before
                    || endpoint.validating.load(Ordering::SeqCst)
                    || self.serves(&endpoint)
                    || endpoint.rejected.load(Ordering::SeqCst)
                {
                    continue;
                }
                // A serving peer may fail only its validation RPCs, leaving
                // its circuit closed. Give the next eligible peer a turn.
                let peer = self
                    .endpoints
                    .iter()
                    .enumerate()
                    .cycle()
                    .skip(retry.next_reference)
                    .take(self.endpoints.len())
                    .find(|(_, peer)| self.serves(peer) && peer.breaker.would_allow());
                let reference = match peer {
                    Some((index, reference)) => {
                        retry.next_reference = (index + 1) % self.endpoints.len();
                        reference.clone()
                    }
                    // Validated before, then its circuit opened, with no
                    // peer to compare it with: the checks that need none
                    // still tell another key.
                    None if endpoint.validated.load(Ordering::SeqCst) => endpoint.clone(),
                    // A quarantined endpoint is proven only against a peer.
                    None => continue,
                };
                endpoint.validating.store(true, Ordering::SeqCst);
                reference
            };
            // The validation covers the circuit as it is now: one that
            // opens while it runs needs another.
            let opened = endpoint.breaker.times_opened();
            // The validator is *invoked* here (its attempt is accounted
            // synchronously); only the resulting future runs in the
            // background.
            let bounded = |endpoint, reference| {
                Arc::new(ValidationProvider {
                    endpoint,
                    global: self.global.clone(),
                    changed: self.capacity_changed.clone(),
                    reference,
                })
            };
            let candidate = bounded(endpoint.clone(), false);
            let attempt = validator(bounded(reference, true), candidate.clone(), context.clone());
            let changed = self.capacity_changed.clone();
            let clock = self.clock.clone();
            let interval = self.config.validation_interval;
            let cap = self.config.breaker.open_max.max(interval);
            // Retaining the handle bounds task ownership to this set. The
            // guard also restores the endpoint's state on task cancellation.
            let guard = ValidationGuard {
                endpoint: endpoint.clone(),
                changed: changed.clone(),
            };
            let frozen = endpoint.contract_deferred.load(Ordering::SeqCst).then(|| {
                let mut required = contract.clone();
                if let Some(bound) = self.plaintext_size {
                    required
                        .supported_plaintext_sizes
                        .retain(|&size| size == bound);
                }
                required
            });
            let deadline = self
                .config
                .max_operation_time
                .map(|limit| clock.now().saturating_add(limit));
            let task = tokio::spawn(async move {
                let _guard = guard;
                let validate = async {
                    if let Some(frozen) = frozen {
                        let advertised = candidate.raw_capabilities().await.map_err(|error| {
                            CryptoError::Retryable(format!(
                                "quarantined endpoint contract is unavailable: {error}"
                            ))
                        })?;
                        if frozen.crypto_compatibility_id != advertised.crypto_compatibility_id
                            || advertised.max_ciphertext_size == 0
                            || advertised.supported_plaintext_sizes.contains(&0)
                            || frozen.clone().intersect(&advertised) != frozen
                        {
                            return Err(CryptoError::ProviderFatal(
                                "quarantined endpoint cannot serve the frozen contract".into(),
                            ));
                        }
                    }
                    attempt.await
                };
                let result = if let Some(deadline) = deadline {
                    let timed_out =
                        || CryptoError::Retryable("endpoint revalidation timed out".into());
                    tokio::select! {
                        biased;
                        _ = clock.sleep(deadline.saturating_sub(clock.now())) => Err(timed_out()),
                        outcome = validate => if clock.now() >= deadline { Err(timed_out()) } else { outcome },
                    }
                } else {
                    validate.await
                };
                match result {
                    Ok(()) => {
                        endpoint.revalidation.lock().delay = interval;
                        endpoint.validated_through.store(opened, Ordering::SeqCst);
                        endpoint.validated.store(true, Ordering::SeqCst);
                        changed.notify_waiters();
                        tracing::info!("endpoint {:?} validated and admitted", endpoint.name);
                    }
                    Err(e) if proves_another_contract(&e) => {
                        endpoint.rejected.store(true, Ordering::SeqCst);
                        tracing::error!(
                            "endpoint {:?} is not interchangeable and stays excluded: {e}",
                            endpoint.name
                        );
                    }
                    Err(e) => {
                        // Inconclusive: an exchange failed, on either side.
                        // Leave the breakers to real traffic and try again
                        // after the backoff.
                        let delay = endpoint.revalidation.lock().defer(clock.now(), cap);
                        tracing::warn!(
                            "endpoint {:?} validation deferred for {delay:?} (inconclusive): {e}",
                            endpoint.name
                        );
                    }
                }
            });
            let mut tasks = self.validation_tasks.lock();
            tasks.retain(|task| !task.is_finished());
            tasks.push(task);
        }
    }

    /// Serialize capacity admission, not RPC execution. A queued caller owns
    /// no global/local permit and recomputes the least-inflight candidates
    /// after releases, promotion and the next open-circuit probe deadline.
    /// Tokio's FIFO mutex prevents new callers bypassing
    /// the oldest capacity waiter; cancellation releases its place.
    ///
    /// A caller whose candidates exclude a validated endpoint (a failover
    /// within a pass, or one leaving a peer that broke the contract) waits
    /// for capacity without its turn and queues again when capacity changes:
    /// holding the turn would stall every caller behind it that the excluded
    /// endpoint could serve, while that endpoint is idle.
    async fn admit_endpoint(
        &self,
        attempts: &[AttemptState],
        bytes: u64,
        deadline: Option<Duration>,
        first_rpc: bool,
    ) -> Result<Option<EndpointAdmission>, Expired> {
        let admit = async {
            let mut turn = None;
            loop {
                if turn.is_none() {
                    turn = Some(self.admission_gate.lock().await);
                }
                let changed = self.capacity_changed.notified();
                tokio::pin!(changed);
                // Register before inspecting permits to avoid a release
                // between the failed try-acquire and awaiting notification.
                changed.as_mut().enable();
                let now = self.clock.now();
                let mut next_ready: Option<Duration> = None;
                let mut has_eligible_endpoint = false;
                let mut narrowed = false;
                let mut candidates: Vec<_> = self
                    .endpoints
                    .iter()
                    .filter_map(|endpoint| {
                        if !self.serves(endpoint) {
                            return None;
                        }
                        if attempts[endpoint.index].excluded {
                            narrowed = true;
                            return None;
                        }
                        has_eligible_endpoint = true;
                        match endpoint.breaker.next_admission_time() {
                            Some(ready) if ready <= now => Some(endpoint.clone()),
                            Some(ready) => {
                                next_ready = Some(next_ready.map_or(ready, |next| next.min(ready)));
                                None
                            }
                            None => None,
                        }
                    })
                    .collect();
                least_inflight_first(&mut candidates);
                if candidates.is_empty() && (!first_rpc || !has_eligible_endpoint) {
                    return None;
                }
                for endpoint in candidates {
                    let Some(local) = endpoint.capacity.try_acquire(bytes) else {
                        continue;
                    };
                    let Some(global) = self.global.try_acquire(bytes) else {
                        continue;
                    };
                    // Recheck the breaker just before dispatch; its probe
                    // permit is acquired by the caller without another await.
                    if !endpoint.breaker.would_allow() {
                        continue;
                    }
                    return Some(EndpointAdmission {
                        endpoint,
                        global: Some(global),
                        local: Some(local),
                        changed: self.capacity_changed.clone(),
                    });
                }
                // Before the first RPC, a cooling circuit or an occupied
                // probe window is admission wait, not a failed retry pass.
                // Stay in the FIFO and wake at readiness or capacity return.
                // After an actual failed RPC, an exhausted pass still returns
                // above and follows the configured retry backoff.
                //
                // A caller that excludes a validated endpoint cannot use
                // capacity that callers behind it can: wait without the turn
                // (the notification is already registered, so no release is
                // missed) and queue again at the tail.
                if narrowed {
                    turn = None;
                }
                match next_ready {
                    Some(ready) => {
                        tokio::select! {
                            _ = changed => {},
                            _ = self.clock.sleep(ready.saturating_sub(self.clock.now())) => {},
                        }
                    }
                    None => changed.await,
                }
            }
        };
        self.until_deadline(deadline, admit).await
    }

    /// Wait for the first RPC without spending a retry pass on validation.
    /// Arm before checking to avoid missing a concurrent completion.
    async fn wait_for_validation(&self) {
        let changed = self.capacity_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let mut serving_left = false;
        let mut earliest = None;
        for endpoint in &self.endpoints {
            if self.serves(endpoint) {
                return;
            }
            if !endpoint.validated.load(Ordering::SeqCst)
                || endpoint.rejected.load(Ordering::SeqCst)
            {
                continue;
            }
            serving_left = true;
            if endpoint.validating.load(Ordering::SeqCst) {
                continue;
            }
            if let Some(ready) = endpoint.breaker.next_admission_time() {
                let at = ready.max(endpoint.revalidation.lock().not_before);
                earliest = Some(earliest.map_or(at, |prev: Duration| prev.min(at)));
            }
        }
        if !serving_left {
            return;
        }
        if let Some(when) = earliest {
            let remaining = when.saturating_sub(self.clock.now());
            if !remaining.is_zero() {
                tokio::select! {
                    _ = changed => {},
                    _ = self.clock.sleep(remaining) => {},
                }
            }
        } else {
            changed.await;
        }
    }

    /// Record a failed attempt as this request's latest endpoint error.
    /// Once the deadline has passed, that ends the operation: the error is
    /// what [`Self::expire`] returns.
    fn fail_attempt(
        &self,
        last_error: &mut Option<CryptoError>,
        err: CryptoError,
        deadline: Option<Duration>,
    ) -> Result<(), CryptoError> {
        record_failure(last_error, err);
        if deadline.is_some_and(|deadline| self.clock.now() >= deadline) {
            return Err(self.expire(last_error.take()));
        }
        Ok(())
    }

    /// The deadline of an operation that starts now.
    fn operation_deadline(&self) -> Option<Duration> {
        self.config
            .max_operation_time
            .map(|limit| self.clock.now().saturating_add(limit))
    }

    /// Send `items` in order, as requests of whole items of at most
    /// `max_items` items and `max_bytes` bytes each. The caller has checked
    /// that every item fits one request.
    async fn dispatch_chunks<D: Direction>(
        &self,
        context: &CryptoContext,
        items: &[D],
        max_items: usize,
        max_bytes: u64,
        deadline: Option<Duration>,
        caps: &CryptoCapabilities,
    ) -> Result<Vec<D::Output>, CryptoError> {
        let mut out = Vec::new();
        let mut start = 0;
        while start < items.len() {
            let end =
                start + rpc_chunk_len(items[start..].iter().map(D::data_len), max_items, max_bytes);
            let mut result = self
                .dispatch(context, &items[start..end], deadline, caps.retry_safe, caps)
                .await
                // Earlier chunks of this call were sent.
                .map_err(|error| if start > 0 { error.maybe_sent() } else { error })?;
            if start == 0 {
                if end == items.len() {
                    return Ok(result);
                }
                out.reserve_exact(items.len());
            }
            out.append(&mut result);
            start = end;
        }
        Ok(out)
    }

    async fn call_endpoint<D: Direction>(
        &self,
        endpoint: &Endpoint,
        context: &CryptoContext,
        items: &[D],
        caps: &CryptoCapabilities,
    ) -> Result<Vec<D::Output>, CryptoError> {
        // The dispatcher already holds both permits for this RPC.
        let started = self.clock.now();
        let call = async { D::send(endpoint.provider.as_ref(), context, items).await };
        // A panic of this endpoint's call is this endpoint's failure: it
        // charges the breaker and a retry-safe request fails over, rather
        // than unwinding out of the dispatch with the permit dropped without
        // a verdict. The call may have reached the provider, so the error is
        // not marked unsent; it carries no panic payload.
        let result = unless_panicked(call).await.unwrap_or_else(|| {
            Err(CryptoError::Retryable(
                "crypto endpoint call panicked".to_string(),
            ))
        });
        // A peer may support sizes that are outside the common contract.
        // Validate that contract in the same attempt as the transport and
        // per-peer checks, so an invalid Ok response charges its breaker and
        // follows the existing retry-safe failover path (BUG-056).
        let result = result.and_then(|output| {
            D::check(
                endpoint.provider.as_ref(),
                items,
                output,
                caps,
                self.plaintext_size,
            )
        });
        let elapsed = self.clock.now().saturating_sub(started);
        let mut rpc = self.metrics.rpc.lock();
        rpc.count = rpc.count.saturating_add(1);
        rpc.total = rpc.total.saturating_add(elapsed);
        result
    }

    async fn dispatch<D: Direction>(
        &self,
        context: &CryptoContext,
        items: &[D],
        deadline: Option<Duration>,
        retry_safe: bool,
        caps: &CryptoCapabilities,
    ) -> Result<Vec<D::Output>, CryptoError> {
        let mut sent = false;
        let result = self
            .dispatch_attempts(context, items, deadline, retry_safe, caps, &mut sent)
            .await;
        // The not-sent mark describes the whole operation: once any attempt
        // may have reached a provider, its error no longer proves that.
        result.map_err(|error| if sent { error.maybe_sent() } else { error })
    }

    /// `sent` becomes true once an attempt may have reached a provider:
    /// every attempt except one whose error the transport marked not sent.
    async fn dispatch_attempts<D: Direction>(
        &self,
        context: &CryptoContext,
        items: &[D],
        deadline: Option<Duration>,
        retry_safe: bool,
        caps: &CryptoCapabilities,
        sent: &mut bool,
    ) -> Result<Vec<D::Output>, CryptoError> {
        let bytes = items.iter().map(|item| item.data_len() as u64).sum();
        if rpc_capacity(&self.global, &self.endpoints[0].capacity).is_none_or(|max| bytes > max) {
            return Err(CryptoError::NonRetryableRequest(
                "request exceeds global or endpoint admission capacity".into(),
            ));
        }
        let mut attempted = false;
        let mut pass = 0u32;
        let mut last_error: Option<CryptoError> = None;
        // A scheduler caller leaving at its own deadline reports what this
        // request has seen (another request's failures are not its cause).
        report_dispatch(|report| report.last_error = None);
        // The previous actual RPC survives retry-pass boundaries. A newly
        // recovered endpoint is still a failover from the last peer called.
        let mut last_endpoint: Option<Arc<Endpoint>> = None;
        // Stable ordinals keep failover, per-peer retry charging and
        // permanent contract exclusions (R5-005) in a single table.
        let mut attempts = vec![AttemptState::default(); self.endpoints.len()];

        loop {
            if let Some(max) = self.config.max_attempts {
                if pass >= max {
                    return Err(last_error.unwrap_or_else(|| {
                        CryptoError::Retryable("attempts exhausted".to_string())
                    }));
                }
            }
            if let Some(dl) = deadline {
                if self.clock.now() >= dl {
                    return Err(self.expire(last_error));
                }
            }

            self.promote_quarantined(context, caps);
            // Validation excluded every endpoint validated before that has
            // not broken the contract for this operation. A quarantined one
            // is proven only against such a peer, so nothing is left that
            // could serve this request, however long it waited.
            let serving_left = self.endpoints.iter().any(|e| {
                e.validated.load(Ordering::SeqCst)
                    && !e.rejected.load(Ordering::SeqCst)
                    && !attempts[e.index].contract_failed
            });
            if !serving_left {
                return Err(CryptoError::ProviderFatal(
                    "no endpoint is left to serve the volume's contract".into(),
                ));
            }

            // One pass: try each admissible endpoint once, failing over
            // between them. Endpoints that broke the contract for this
            // operation stay excluded.
            for state in &mut attempts {
                state.excluded = state.contract_failed;
            }
            loop {
                let admission = match self
                    .admit_endpoint(&attempts, bytes, deadline, !attempted)
                    .await
                {
                    Ok(Some(admission)) => admission,
                    Ok(None) => break,
                    // The deadline expired while waiting for admission.
                    Err(Expired) => return Err(self.expire(last_error)),
                };
                let endpoint = admission.endpoint.clone();
                let through = self
                    .validator
                    .as_ref()
                    .map(|_| endpoint.validated_through.load(Ordering::SeqCst));
                let Some(probe) = endpoint.breaker.acquire_validated(through) else {
                    // Readiness can change on another worker after admission.
                    // No RPC was attempted, so keep this peer eligible.
                    continue;
                };
                attempts[endpoint.index].excluded = true;
                let mut retry_admission = None;
                if attempted {
                    // Another attempt. A request that may already have
                    // reached a provider is never re-sent unless retry-safe;
                    // one every earlier attempt proved unsent may go out.
                    // The exits after a failed attempt enforce this: one
                    // that is not retry-safe ends at a failure that may have
                    // been sent and at any contract failure.
                    debug_assert!(
                        retry_safe || !*sent,
                        "a request that may have been sent reached another attempt"
                    );
                    let repeat = attempts[endpoint.index].tried;
                    if repeat {
                        // Endpoint-local retry budget (SPEC §32).
                        retry_admission = endpoint.budget.admit_retry();
                        if retry_admission.is_none() {
                            continue;
                        }
                    } else {
                        endpoint.budget.note_request();
                    }
                    self.metrics.retries.fetch_add(1, Ordering::SeqCst);
                    if last_endpoint
                        .as_ref()
                        .is_some_and(|last| !Arc::ptr_eq(last, &endpoint))
                    {
                        self.metrics.failovers.fetch_add(1, Ordering::SeqCst);
                    }
                } else {
                    endpoint.budget.note_request();
                }
                attempts[endpoint.index].tried = true;
                last_endpoint = Some(endpoint.clone());
                attempted = true;
                // A nested set reports to this one through its result only.
                let call = DISPATCH_OBSERVERS
                    .scope(None, self.call_endpoint(&endpoint, context, items, caps));
                match self.until_deadline(deadline, call).await {
                    Err(Expired) => {
                        // Our timer canceled the RPC. Its delivery is unknown;
                        // dropping the probe returns its slot without a verdict.
                        *sent = true;
                        return Err(self.expire(last_error));
                    }
                    Ok(Ok(response)) => {
                        endpoint.served(probe.on_success(), retry_admission);
                        return Ok(response);
                    }
                    Ok(Err(err)) => {
                        // Only a transport's proof keeps the request unsent.
                        let unsent = err.is_not_sent();
                        *sent |= !unsent;
                        match err.class() {
                            class @ (ErrorClass::Retryable
                            | ErrorClass::Throttled
                            | ErrorClass::EndpointFatal) => {
                                let transition = if class == ErrorClass::EndpointFatal {
                                    // Unusable, not unlucky: open now so
                                    // later requests go to a peer (BUG-094).
                                    probe.on_endpoint_fatal()
                                } else {
                                    probe.on_failure()
                                };
                                endpoint.charge(self.clock.now(), &err, transition);
                                self.fail_attempt(&mut last_error, err, deadline)?;
                                if !retry_safe && !unsent {
                                    // The request may have reached the
                                    // provider: never send it again. An
                                    // unsent one fails over like any other.
                                    self.metrics
                                        .retries_refused_unsafe
                                        .fetch_add(1, Ordering::SeqCst);
                                    return Err(last_error.unwrap());
                                }
                                // fall through to the next endpoint
                            }
                            ErrorClass::ProviderFatal
                                if matches!(err, CryptoError::Contract(_)) =>
                            {
                                // The response broke the provider contract
                                // (malformed body, wrong items, bad
                                // encoding): the endpoint that sent it is at
                                // fault. Charge its breaker so routing stops
                                // preferring it, and never send this
                                // operation to it again (R5-005).
                                endpoint.charge(self.clock.now(), &err, probe.on_failure());
                                if !retry_safe {
                                    self.metrics
                                        .retries_refused_unsafe
                                        .fetch_add(1, Ordering::SeqCst);
                                    return Err(err);
                                }
                                attempts[endpoint.index].contract_failed = true;
                                // Final only once every validated endpoint
                                // has broken the contract for this operation
                                // (a single endpoint included); quarantined
                                // ones do not count, nor do ones excluded for
                                // good. A peer that failed transiently, whose
                                // circuit is cooling or that awaits its
                                // validation after its circuit opened can
                                // still serve, so the operation stays in the
                                // backoff loop under the availability policy,
                                // whatever order routing tried them in. Only
                                // this branch grows `contract_failed`, and a
                                // pass that finds no endpoint left to serve
                                // ends the operation, so no later pass needs
                                // to check again.
                                let peer_left = self.endpoints.iter().any(|e| {
                                    e.validated.load(Ordering::SeqCst)
                                        && !e.rejected.load(Ordering::SeqCst)
                                        && !attempts[e.index].contract_failed
                                });
                                if !peer_left {
                                    return Err(err);
                                }
                                self.fail_attempt(&mut last_error, err, deadline)?;
                            }
                            ErrorClass::NonRetryableRequest | ErrorClass::ProviderFatal => {
                                // Not the endpoint's fault (or fatal for the
                                // whole provider): never retried into.
                                return Err(err);
                            }
                        }
                    }
                }
            }

            // Backoff only separates permitted passes. Once the final pass
            // failed (or had nothing admissible), its result is already final.
            if !attempted && self.validator.is_some() {
                if self
                    .until_deadline(deadline, self.wait_for_validation())
                    .await
                    .is_err()
                {
                    return Err(self.expire(last_error));
                }
                continue;
            }

            if self
                .config
                .max_attempts
                .is_some_and(|max| pass.saturating_add(1) >= max)
            {
                return Err(last_error
                    .unwrap_or_else(|| CryptoError::Retryable("attempts exhausted".to_string())));
            }

            // Whole pass failed (or nothing admissible): back off with full
            // jitter — no permits are held here (SPEC §31) — never past
            // the deadline.
            let mut delay = {
                let mut rng = rand::rng();
                full_jitter_delay(&self.policy, pass, &mut rng)
            };
            if let Some(dl) = deadline {
                delay = delay.min(dl.saturating_sub(self.clock.now()));
            }
            self.clock.sleep(delay).await;
            pass = pass.saturating_add(1);
        }
    }
}

#[async_trait]
impl CryptoProvider for EndpointSet {
    fn checks_plaintext_echo(&self, _: ValidationCaller) -> bool {
        // Every endpoint is checked before dispatch accepts its result.
        // Concatenating whole chunks preserves each input/output pair.
        true
    }

    fn max_operation_time(&self) -> Option<Duration> {
        self.config.max_operation_time
    }

    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        let deadline = self.operation_deadline();
        let mut caps = self.common_caps_with_deadline(deadline).await?.clone();
        let budget = self.rpc_byte_limit();
        // Callers may plan either direction. Account for the largest ciphertext
        // they could have to submit, as well as the plaintext byte limit.
        caps.batch.max_bytes = caps.batch.max_bytes.min(budget);
        caps.batch.max_items = u64::from(caps.batch.max_items)
            .min(budget / u64::from(caps.max_ciphertext_size))
            as u32;
        if caps.batch.max_items == 0
            || caps
                .supported_plaintext_sizes
                .first()
                .is_some_and(|&size| u64::from(size) > budget)
            || self
                .plaintext_size
                .is_some_and(|size| u64::from(size) > budget)
        {
            return Err(CryptoError::NonRetryableRequest(
                "one endpoint unit exceeds RPC admission capacity".into(),
            ));
        }
        caps.supported_plaintext_sizes
            .retain(|&size| u64::from(size) <= budget);
        // The reported contract is what this set serves: the common
        // contract of its endpoints (R3-004), less what its own limits and
        // binding refuse. `common_caps` has checked that the bound size is
        // a common one.
        if let Some(bound) = self.plaintext_size {
            caps.supported_plaintext_sizes.retain(|&size| size == bound);
        }
        Ok(caps)
    }

    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        let deadline = self.operation_deadline();
        let caps = self.common_caps_with_deadline(deadline).await?;
        let max_bytes = caps.batch.max_bytes.min(self.rpc_byte_limit());
        // Validate the entire input before sending even the first chunk.
        if items.iter().any(|item| {
            !caps.accepts_plaintext_size(item.data.len())
                || item.data.len() as u64 > max_bytes
                || self
                    .plaintext_size
                    .is_some_and(|size| item.data.len() != size as usize)
        }) {
            return Err(CryptoError::NonRetryableRequest(
                "plaintext unit exceeds the common endpoint contract".into(),
            ));
        }
        self.dispatch_chunks(
            context,
            items,
            caps.batch.max_items as usize,
            max_bytes,
            deadline,
            caps,
        )
        .await
    }

    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        let deadline = self.operation_deadline();
        let caps = self.common_caps_with_deadline(deadline).await?;
        let budget = self.rpc_byte_limit();
        if items.iter().any(|item| {
            item.data.is_empty()
                || item.data.len() as u64 > budget.min(u64::from(caps.max_ciphertext_size))
        }) {
            return Err(CryptoError::NonRetryableRequest(
                "ciphertext unit exceeds the common endpoint contract".into(),
            ));
        }
        // Ciphertext length is not plaintext length. Without a pinned volume
        // size, reserve the largest common plaintext size for every item.
        let logical_size = u64::from(
            self.plaintext_size
                .or_else(|| caps.supported_plaintext_sizes.last().copied())
                .ok_or_else(|| {
                    CryptoError::NonRetryableRequest(
                        "endpoints have no common plaintext unit size".into(),
                    )
                })?,
        );
        let chunk_size =
            (caps.batch.max_bytes / logical_size).min(u64::from(caps.batch.max_items)) as usize;
        if chunk_size == 0 {
            return Err(CryptoError::NonRetryableRequest(
                "plaintext unit exceeds the common endpoint batch byte limit".into(),
            ));
        }
        self.dispatch_chunks(context, items, chunk_size, budget, deadline, caps)
            .await
    }
}

#[cfg(test)]
mod admission_order_tests {
    use super::*;
    use crate::clock::SystemClock;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::atomic::AtomicUsize;

    struct Unused;

    #[async_trait]
    impl CryptoProvider for Unused {
        async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
            Err(CryptoError::ProviderFatal("unused".into()))
        }

        async fn encrypt_batch(
            &self,
            _: &CryptoContext,
            _: &[PlaintextUnit],
        ) -> Result<Vec<CiphertextUnit>, CryptoError> {
            Err(CryptoError::ProviderFatal("unused".into()))
        }

        async fn decrypt_batch(
            &self,
            _: &CryptoContext,
            _: &[CiphertextUnit],
        ) -> Result<Vec<PlaintextUnit>, CryptoError> {
            Err(CryptoError::ProviderFatal("unused".into()))
        }
    }

    fn set_of(count: usize) -> EndpointSet {
        let endpoints = (0..count)
            .map(|i| {
                let provider: Arc<dyn CryptoProvider> = Arc::new(Unused);
                (format!("e{i}"), provider)
            })
            .collect();
        let config = DispatchConfig {
            retry: RetryPolicy {
                initial_delay: Duration::from_millis(50),
                max_delay: Duration::from_secs(1),
            },
            budget: RetryBudgetConfig {
                retry_ratio: 1.0,
                burst: 16,
                min_probe_per_sec: 1.0,
            },
            breaker: BreakerConfig {
                failure_threshold: 3,
                open_initial: Duration::from_secs(1),
                open_max: Duration::from_secs(30),
                half_open_max_requests: 2,
                success_threshold: 2,
            },
            global_max_inflight_batches: 64,
            global_max_inflight_bytes: 1 << 20,
            per_endpoint_max_inflight: 8,
            per_endpoint_max_bytes: 1 << 20,
            max_attempts: None,
            max_operation_time: None,
            retry_safe: true,
            validation_interval: Duration::from_secs(1),
        };
        EndpointSet::new(endpoints, config, Arc::new(SystemClock::new()))
    }

    fn names(candidates: &[Arc<Endpoint>]) -> Vec<&str> {
        candidates.iter().map(|e| e.name.as_str()).collect()
    }

    #[test]
    fn a_stale_admission_cannot_probe_a_new_circuit_before_validation() {
        let config = BreakerConfig {
            open_initial: Duration::ZERO,
            ..Default::default()
        };
        let breaker = CircuitBreaker::new(config, Arc::new(SystemClock::new()));
        let before = breaker.times_opened();
        breaker.acquire().unwrap().on_endpoint_fatal();
        assert!(breaker.would_allow());
        assert!(breaker.acquire_validated(Some(before)).is_none());
        assert_eq!(breaker.state(), CircuitState::Open);
        assert!(breaker
            .acquire_validated(Some(breaker.times_opened()))
            .is_some());
    }

    #[test]
    fn candidates_are_ordered_least_inflight_first_ties_in_configuration_order() {
        let set = set_of(5);
        let mut held = Vec::new();
        for (endpoint, admitted) in set.endpoints.iter().zip([2, 0, 1, 0, 2]) {
            for _ in 0..admitted {
                held.push(endpoint.capacity.try_acquire(0).expect("a free permit"));
            }
        }
        let mut candidates = set.endpoints.clone();
        least_inflight_first(&mut candidates);
        assert_eq!(names(&candidates), ["e1", "e3", "e2", "e0", "e4"]);
    }

    async fn admitted(set: &EndpointSet) -> EndpointAdmission {
        match set
            .admit_endpoint(
                &vec![AttemptState::default(); set.endpoints.len()],
                1,
                None,
                true,
            )
            .await
        {
            Ok(Some(admission)) => admission,
            _ => panic!("no endpoint admitted the request"),
        }
    }

    /// A request counts against its endpoint from its admission, under the
    /// admission turn, not only once its RPC starts after the turn is
    /// released: an admission decided in between prefers an idle peer
    /// instead of reading the earlier endpoint's old count.
    #[tokio::test]
    async fn an_admitted_request_counts_before_its_rpc_starts() {
        let set = set_of(2);
        let first = admitted(&set).await;
        assert_eq!(first.endpoint.name, "e0");
        let second = admitted(&set).await;
        assert_eq!(
            second.endpoint.name, "e1",
            "the admission read a stale count"
        );
        drop(first);
        let third = admitted(&set).await;
        assert_eq!(
            third.endpoint.name, "e0",
            "a released admission no longer counts"
        );
    }

    /// RPCs start and finish on other tasks while admission orders the
    /// candidates: the comparisons of one sort must not see the counts
    /// change, or the standard sort (which checks for a total order on
    /// slices longer than 20) panics and fails the whole batch.
    #[test]
    fn ordering_survives_inflight_counts_changing_during_the_sort() {
        const ENDPOINTS: usize = 32;
        const TOGGLES_PER_THREAD: usize = 2_000_000;
        let set = set_of(ENDPOINTS);
        let running = AtomicUsize::new(3);
        let mut sorts = 0u64;
        let outcome = std::thread::scope(|scope| {
            for thread in 0..3usize {
                let endpoints = &set.endpoints;
                let running = &running;
                scope.spawn(move || {
                    for i in 0..TOGGLES_PER_THREAD {
                        let endpoint = &endpoints[(i * 7 + thread * 11) % ENDPOINTS];
                        drop(endpoint.capacity.try_acquire(0).expect("a free permit"));
                    }
                    running.fetch_sub(1, Ordering::SeqCst);
                });
            }
            while running.load(Ordering::SeqCst) > 0 {
                let mut candidates = set.endpoints.clone();
                let sorted = catch_unwind(AssertUnwindSafe(|| {
                    least_inflight_first(&mut candidates);
                }));
                sorts += 1;
                if sorted.is_err() {
                    return Err(sorts);
                }
                let mut seen = names(&candidates);
                seen.sort_unstable();
                seen.dedup();
                assert_eq!(seen.len(), ENDPOINTS, "the order lost an endpoint");
            }
            Ok(sorts)
        });
        assert!(
            outcome.is_ok(),
            "sort {} of the candidates panicked while counts changed",
            outcome.unwrap_err()
        );
    }
}
