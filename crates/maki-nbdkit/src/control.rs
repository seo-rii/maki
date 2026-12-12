//! Engine-backed control backend (SPEC §7): status, metrics snapshot,
//! graceful checkpoint, hot reloads.
//!
//! Reload sections that the engine cannot apply at runtime return an
//! explicit error (review M-005): a silent `Ok` for an unapplied change is
//! more dangerous than a refusal.

use async_trait::async_trait;
use serde_json::{json, Value};

use std::sync::Arc;

use maki_control::server::ControlBackend;
use maki_core::engine::{Engine, EngineState};
use maki_crypto::breaker::CircuitState;
use maki_crypto::endpoint::{EndpointFailure, EndpointSet, EndpointStatus};
use maki_crypto::scheduler::SchedulerStats;
use maki_crypto::ErrorClass;

pub struct EngineControlBackend {
    engine: Engine,
    admission: Arc<crate::drain::DrainGate>,
    volume_name: String,
    nbd_socket: Option<String>,
    crypto_stats: Option<Arc<SchedulerStats>>,
    endpoints: Option<Arc<EndpointSet>>,
}

impl EngineControlBackend {
    /// A backend with an admission gate of its own: its `drain` stops the
    /// control verbs that enter that gate (checkpoint, reload) and nothing
    /// else, so the engine's other callers keep writing after a drain it
    /// acknowledged. For a backend whose drain stops an adapter's NBD I/O,
    /// use [`crate::adapter::NbdAdapter::control_backend`].
    pub fn new(engine: Engine, volume_name: impl Into<String>) -> Self {
        Self {
            engine,
            admission: Arc::default(),
            volume_name: volume_name.into(),
            nbd_socket: None,
            crypto_stats: None,
            endpoints: None,
        }
    }

    pub(crate) fn with_admission(mut self, admission: Arc<crate::drain::DrainGate>) -> Self {
        self.admission = admission;
        self
    }

    #[cfg(unix)]
    pub(crate) fn with_nbd_socket(mut self, socket: Option<String>) -> Self {
        self.nbd_socket = socket;
        self
    }

    /// Attach the batch scheduler's counters (remote providers).
    pub fn with_crypto_stats(mut self, stats: Option<Arc<SchedulerStats>>) -> Self {
        self.crypto_stats = stats;
        self
    }

    /// Attach the endpoint dispatcher (remote providers) for the per-endpoint
    /// and retry metrics SPEC §40 requires.
    pub fn with_endpoints(mut self, endpoints: Option<Arc<EndpointSet>>) -> Self {
        self.endpoints = endpoints;
        self
    }

    fn crypto_json(&self) -> Value {
        let mut crypto = match &self.crypto_stats {
            None => json!({ "batched": false }),
            Some(s) => {
                let (pending_items, pending_bytes) = s.pending();
                json!({
                    "batched": true,
                    "pending_items": pending_items,
                    "pending_bytes": pending_bytes,
                    "inflight_batches": s.inflight_batches(),
                    "batches_total": s.batches_total(),
                    "batched_items_total": s.batched_items_total(),
                    "coalesced_batches_total": s.coalesced_batches_total(),
                })
            }
        };
        crypto["endpoints"] = self.endpoints_json();
        crypto
    }

    /// One entry per endpoint: circuit, validation, inflight, budget and
    /// the last failure charged to it.
    fn endpoints_json(&self) -> Value {
        let Some(set) = &self.endpoints else {
            return json!([]);
        };
        Value::Array(
            set.endpoint_status()
                .into_iter()
                .map(|e| {
                    let mut entry = json!({
                        "circuit": circuit_label(e.circuit),
                        "circuit_opened_total": e.circuit_opened_total,
                        "validated": e.validated,
                        "rejected": e.rejected,
                        "inflight": e.inflight,
                        "retry_budget_tokens": e.retry_budget_tokens,
                    });
                    entry["name"] = Value::String(e.name);
                    entry["last_failure"] =
                        e.last_failure.as_ref().map_or(Value::Null, failure_json);
                    entry
                })
                .collect(),
        )
    }
}

/// Per-endpoint gauges keyed by endpoint name (a bounded label set), all
/// read in the one walk that `statuses` came from.
fn per_endpoint(
    statuses: Option<&[EndpointStatus]>,
    value: impl Fn(&EndpointStatus) -> Value,
) -> Value {
    Value::Object(
        statuses
            .unwrap_or_default()
            .iter()
            .map(|status| (status.name.clone(), value(status)))
            .collect(),
    )
}

/// The longest JSON encoding of a failure's text in a status entry. The
/// control response holds every endpoint's entry within a budget that
/// configuration validation checks against the endpoint names
/// (`maki_format::endpoint_limits`), and an error's text is not bounded.
const FAILURE_MESSAGE_BYTES: usize = 96;

fn failure_json(failure: &EndpointFailure) -> Value {
    json!({
        "class": class_label(failure.class),
        "message": bounded_message(&failure.message),
        "age_ms": failure.age.as_millis().min(u64::MAX as u128) as u64,
    })
}

/// `message` cut so that its JSON encoding takes at most
/// [`FAILURE_MESSAGE_BYTES`], with an ellipsis where it was cut.
fn bounded_message(message: &str) -> String {
    fn encoded(c: char) -> usize {
        match c {
            '"' | '\\' | '\u{8}' | '\u{c}' | '\n' | '\r' | '\t' => 2,
            '\0'..='\u{1f}' => 6,
            _ => c.len_utf8(),
        }
    }
    if message
        .chars()
        .map(encoded)
        .try_fold(0, |sum, size| {
            (sum + size <= FAILURE_MESSAGE_BYTES).then_some(sum + size)
        })
        .is_some()
    {
        return message.to_string();
    }
    let ellipsis = '…';
    let mut used = ellipsis.len_utf8();
    let mut bounded = String::new();
    for c in message.chars() {
        used += encoded(c);
        if used > FAILURE_MESSAGE_BYTES {
            break;
        }
        bounded.push(c);
    }
    bounded.push(ellipsis);
    bounded
}

fn class_label(class: ErrorClass) -> &'static str {
    match class {
        ErrorClass::Retryable => "retryable",
        ErrorClass::Throttled => "throttled",
        ErrorClass::NonRetryableRequest => "non-retryable-request",
        ErrorClass::EndpointFatal => "endpoint-fatal",
        ErrorClass::ProviderFatal => "provider-fatal",
    }
}

fn circuit_label(state: CircuitState) -> &'static str {
    match state {
        CircuitState::Closed => "closed",
        CircuitState::Open => "open",
        CircuitState::HalfOpen => "half-open",
    }
}

/// `maki_circuit_state` code: 0 closed, 1 open, 2 half-open.
fn circuit_code(state: CircuitState) -> u64 {
    match state {
        CircuitState::Closed => 0,
        CircuitState::Open => 1,
        CircuitState::HalfOpen => 2,
    }
}

fn state_label(state: &EngineState) -> (&'static str, u64, Option<String>) {
    match state {
        EngineState::Ready => ("ready", 1, None),
        EngineState::Degraded { reason } => ("degraded", 2, Some(reason.clone())),
    }
}

#[async_trait]
impl ControlBackend for EngineControlBackend {
    async fn status(&self) -> Value {
        let observation = self.engine.monitoring_snapshot();
        let stats = &observation.stats;
        let (label, _, reason) = state_label(&stats.state);
        let (io_state, drain_error, io_active_callbacks) = self.admission.status();
        let mut status = json!({
            // The build of the running daemon: packages restart no service
            // on upgrade, so it can differ from the installed one.
            "version": env!("CARGO_PKG_VERSION"),
            "state": if observation.volume_busy { "busy" } else { label },
            "last_observed_state": label,
            "observability": {
                "volume_snapshot": if observation.volume_busy { "cached" } else { "current" },
                "volume_snapshot_age_ms": observation.volume_snapshot_age.as_millis().min(u64::MAX as u128) as u64,
                "backing_space": if observation.backing_space_age.is_some() { "cached" } else { "unavailable" },
                "backing_space_age_ms": observation.backing_space_age.map(|age| age.as_millis().min(u64::MAX as u128) as u64),
                "cache_snapshot": if observation.cache.is_some() { "current" } else { "unavailable" },
            },
            "io_state": io_state,
            "drain_error": drain_error,
            "io_active_callbacks": io_active_callbacks,
            "degraded_reason": reason,
            "volume": self.volume_name,
            "nbd_socket": self.nbd_socket,
            "size": self.engine.size(),
            "durable_sequence": stats.durable_sequence,
            "appended_sequence": stats.appended_sequence,
            "checkpoint_sequence": stats.checkpoint_sequence,
            "journal_bytes": stats.journal_total_bytes,
            "journal_pending_bytes": stats.journal_pending_bytes,
            "journal_sync_failures_total": stats.journal_sync_failures_total,
            "journal_writeback_uncertain": stats.journal_writeback_uncertain,
            "backing_free_bytes": stats.backing_free_bytes,
            "backing_free_space_error": stats.backing_free_space_error,
            "checkpoints_total": stats.checkpoints_total,
            "checkpoint_failures_total": stats.checkpoint_failures_total,
            // Physical release of discarded slots (space hints: none of
            // these makes the volume degraded).
            "reclamation": {
                "pending": stats.reclamation_pending,
                "deferred": stats.reclamation_deferred,
                "failures_total": stats.reclamation_failures_total,
                "hole_punch_unsupported": stats.hole_punch_unsupported,
            },
            // Panics caught at the plugin's boundaries (engine calls, nbdkit
            // callbacks): each failed one request or callback with EIO.
            "panics_caught_total": crate::panic_report::caught_total(),
        });
        status["security"] = crate::security::posture_json();
        status["crypto"] = self.crypto_json();
        status
    }

    async fn metrics(&self) -> Value {
        let observation = self.engine.monitoring_snapshot();
        let stats = &observation.stats;
        let (_, state_code, _) = state_label(&stats.state);
        let dispatch = self.endpoints.as_ref().map(|set| set.metrics());
        let (rpc_count, rpc_seconds) = dispatch.map(|m| m.rpc_latency()).unwrap_or_default();
        let (pending_items, pending_bytes, ciphertext_bytes) = self
            .crypto_stats
            .as_ref()
            .map(|s| s.pending_with_ciphertext())
            .unwrap_or_default();
        let (inflight_rpcs, inflight_bytes) = self
            .endpoints
            .as_ref()
            .map(|set| set.global_inflight())
            .unwrap_or((0, 0));
        let statuses = self.endpoints.as_ref().map(|set| set.endpoint_gauges());
        let statuses = statuses.as_deref();
        // SPEC §40 required gauges and counters (built as its own document:
        // one `json!` with every key exceeds the macro recursion limit).
        let spec = json!({
            "maki_active_callbacks": stats.active_callbacks,
            "maki_plaintext_bytes": stats.plaintext_bytes_in_flight,
            // Ciphertext queued in the scheduler's decrypt lane, which
            // `limits.max_ciphertext_bytes` bounds. The overlay's ciphertext
            // is `maki_overlay_bytes`, bounded by `limits.max_overlay_bytes`.
            "maki_ciphertext_bytes": ciphertext_bytes,
            // Aliases of `maki_crypto_pending_items`/`_bytes`: the scheduler
            // is the submission queue.
            "maki_submission_queue_items": pending_items,
            "maki_submission_queue_bytes": pending_bytes,
            "maki_crypto_inflight_batches": self.crypto_stats.as_ref().map(|s| s.inflight_batches()).unwrap_or(inflight_rpcs),
            "maki_crypto_inflight_bytes": inflight_bytes,
            "maki_crypto_latency_seconds_sum": rpc_seconds,
            "maki_crypto_latency_seconds_count": rpc_count,
            "maki_crypto_retries_total": dispatch.map(|m| m.retries_total()).unwrap_or(0),
            "maki_crypto_retries_refused_unsafe_total": dispatch.map(|m| m.retries_refused_unsafe_total()).unwrap_or(0),
            // The scheduler owns caller outcomes, including queue expiry.
            // Adding the dispatcher count would count some deadlines twice.
            "maki_crypto_deadline_exceeded_total": self.crypto_stats.as_ref()
                .map(|s| s.deadline_exceeded_total())
                .unwrap_or_else(|| dispatch.map(|m| m.deadline_exceeded_total()).unwrap_or(0)),
            "maki_endpoint_failover_total": dispatch.map(|m| m.failovers_total()).unwrap_or(0),
            "maki_flush_seconds_sum": stats.flush_latency.seconds_sum,
            "maki_flush_seconds_count": stats.flush_latency.count,
            "maki_flush_seconds_max": stats.flush_latency.seconds_max,
            "maki_fua_seconds_sum": stats.fua_latency.seconds_sum,
            "maki_fua_seconds_count": stats.fua_latency.count,
            "maki_fua_seconds_max": stats.fua_latency.seconds_max,
        });
        let mut doc = json!({
            "maki_volume_state": (!observation.volume_busy).then_some(state_code),
            "maki_volume_busy": u8::from(observation.volume_busy),
            "maki_volume_snapshot_age_seconds": observation.volume_snapshot_age.as_secs_f64(),
            "maki_backing_space_sample_age_seconds": observation.backing_space_age.map(|age| age.as_secs_f64()),
            "maki_cache_stats_available": u8::from(observation.cache.is_some()),
            "maki_journal_appended_sequence": stats.appended_sequence,
            "maki_journal_durable_sequence": stats.durable_sequence,
            "maki_checkpoint_sequence": stats.checkpoint_sequence,
            "maki_journal_segments": stats.journal_segments,
            "maki_journal_bytes": stats.journal_total_bytes,
            "maki_journal_pending_bytes": stats.journal_pending_bytes,
            "maki_journal_sync_failures_total": stats.journal_sync_failures_total,
            "maki_journal_writeback_uncertain": u8::from(stats.journal_writeback_uncertain),
            "maki_checkpoint_lag_bytes": stats.checkpoint_lag_bytes,
            "maki_checkpoints_total": stats.checkpoints_total,
            "maki_checkpoint_failures_total": stats.checkpoint_failures_total,
            "maki_write_refusals_reserve_total": stats.write_refusals_reserve_total,
            "maki_write_refusals_space_unknown_total": stats.write_refusals_space_unknown_total,
            "maki_write_refusals_journal_limit_total": stats.write_refusals_journal_limit_total,
            "maki_write_refusals_overlay_limit_total": stats.write_refusals_overlay_limit_total,
            "maki_inline_reclaims_total": stats.inline_reclaims_total,
            "maki_reclaim_queue_waits_total": stats.reclaim_queue_waits_total,
            "maki_reclamation_pending": u8::from(stats.reclamation_pending),
            "maki_reclamation_deferred": u8::from(stats.reclamation_deferred),
            "maki_reclamation_failures_total": stats.reclamation_failures_total,
            "maki_hole_punch_unsupported": u8::from(stats.hole_punch_unsupported),
            "maki_backing_free_bytes": stats.backing_free_bytes,
            "maki_overlay_units": stats.overlay_units,
            "maki_overlay_bytes": stats.overlay_bytes,
            "maki_cache_hits_total": observation.cache.map(|cache| cache.hits),
            "maki_cache_misses_total": observation.cache.map(|cache| cache.misses),
            "maki_cache_bytes": observation.cache.map(|cache| cache.bytes),
            "maki_cache_entries": observation.cache.map(|cache| cache.entries),
            "maki_crypto_pending_items": pending_items,
            "maki_crypto_pending_bytes": pending_bytes,
            "maki_crypto_batches_total": self.crypto_stats.as_ref().map(|s| s.batches_total()).unwrap_or(0),
            "maki_crypto_coalesced_batches_total": self.crypto_stats.as_ref().map(|s| s.coalesced_batches_total()).unwrap_or(0),
            "maki_secret_buffer_lock_failures_total": maki_crypto::secret::page_lock_failures(),
            "maki_panics_caught_total": crate::panic_report::caught_total(),
        });
        if let (Some(into), Value::Object(from)) = (doc.as_object_mut(), spec) {
            into.extend(from);
            into.insert(
                "maki_endpoint_inflight".into(),
                per_endpoint(statuses, |e| json!(e.inflight)),
            );
            into.insert(
                "maki_retry_budget_tokens".into(),
                per_endpoint(statuses, |e| json!(e.retry_budget_tokens)),
            );
            into.insert(
                "maki_circuit_state".into(),
                per_endpoint(statuses, |e| json!(circuit_code(e.circuit))),
            );
            into.insert(
                "maki_circuit_opened_total".into(),
                per_endpoint(statuses, |e| json!(e.circuit_opened_total)),
            );
        }
        if let Some(into) = doc.as_object_mut() {
            into.insert("maki_active_requests".into(), json!(stats.active_requests));
            into.insert("maki_admission_slots".into(), json!(stats.admission_slots));
            into.insert(
                "maki_requests_success_total".into(),
                json!(stats.requests_success_total),
            );
            into.insert(
                "maki_requests_error_total".into(),
                json!(stats.requests_error_total),
            );
            into.insert(
                "maki_requests_cancelled_total".into(),
                json!(stats.requests_cancelled_total),
            );
            for (name, latency) in [
                ("maki_request_seconds", stats.request_latency),
                ("maki_read_request_seconds", stats.read_request_latency),
                ("maki_write_request_seconds", stats.write_request_latency),
                ("maki_trim_request_seconds", stats.trim_request_latency),
                ("maki_flush_request_seconds", stats.flush_request_latency),
                ("maki_fua_request_seconds", stats.fua_request_latency),
                ("maki_journal_sync_seconds", stats.journal_sync_latency),
            ] {
                into.insert(format!("{name}_sum"), json!(latency.seconds_sum));
                into.insert(format!("{name}_count"), json!(latency.count));
                into.insert(format!("{name}_max"), json!(latency.seconds_max));
            }
        }
        doc
    }

    async fn checkpoint(&self) -> Result<u64, String> {
        let _callback = self.admission.enter().map_err(str::to_owned)?;
        // The error goes to the client, and a failed checkpoint leaves the
        // volume degraded: the daemon's log says so too, as the worker's
        // does for its own passes. One line per failed request, without a
        // rate limit: only those who may connect to the control socket can
        // send requests, though back to back in one session.
        self.engine.checkpoint().await.map_err(|error| {
            tracing::warn!("requested checkpoint failed: {error}");
            error.to_string()
        })
    }

    async fn drain(&self) -> Result<u64, String> {
        self.admission.drain(&self.engine).await
    }

    async fn reload(&self, section: &str, payload: &Value) -> Result<(), String> {
        let callback = self.admission.enter().map_err(str::to_owned)?;
        match section {
            // Hot-reloadable and actually applied (SPEC §20).
            "cache" => {
                let fields = payload.as_object().ok_or_else(|| {
                    "reload cache: payload must be an object; the change was NOT applied"
                        .to_string()
                })?;
                if let Some(field) = fields
                    .keys()
                    .find(|field| !matches!(field.as_str(), "max_bytes" | "ttl"))
                {
                    return Err(format!(
                        "reload cache: unknown field {field:?}; the change was NOT applied"
                    ));
                }
                if fields.is_empty() {
                    return Err("reload cache: give max_bytes, ttl or both \
                                (`maki reload <config> cache [--max-bytes N] [--ttl D]`); \
                                the change was NOT applied"
                        .to_string());
                }
                // Omitted, the current size stays: a TTL change need not
                // restate it.
                let max_bytes = fields
                    .get("max_bytes")
                    .map(|value| {
                        value.as_u64().ok_or_else(|| {
                            "reload cache: max_bytes must be an integer; the change was NOT \
                             applied"
                                .to_string()
                        })
                    })
                    .transpose()?;
                if let Some(max_bytes) = max_bytes {
                    let unit = self.engine.geometry().crypto_unit_size;
                    if max_bytes < u64::from(unit) {
                        return Err(format!(
                        "reload cache: max_bytes ({max_bytes}) must be at least the crypto unit \
                         size ({unit}), or the cache holds no unit; the change was NOT applied"
                    ));
                    }
                    if max_bytes > self.engine.size() {
                        return Err(format!(
                        "reload cache: max_bytes ({max_bytes}) must not exceed the device size \
                         {} bytes; the change was NOT applied",
                        self.engine.size()
                    ));
                    }
                }
                // Parse and validate every requested setting before mutation.
                // A malformed TTL must not shrink or evict from the cache.
                let ttl = fields.get("ttl").map(|value| {
                    serde_json::from_value::<maki_format::config::MakiDuration>(value.clone())
                        .map_err(|error| format!("reload cache: invalid ttl: {error}; the change was NOT applied"))
                        .and_then(|ttl| {
                            if ttl.0.is_zero() {
                                Err("reload cache: ttl must be positive; the change was NOT applied".to_string())
                            } else {
                                Ok(ttl.0)
                            }
                        })
                }).transpose()?;
                let engine = self.engine.clone();
                // Shrinking can evict and zeroize the entire cache. Keep the
                // drain guard with that work even if the session is cancelled.
                let applied = tokio::task::spawn_blocking(move || {
                    let _callback = callback;
                    engine.configure_cache(max_bytes, ttl)
                })
                .await
                .map_err(|error| format!("cache reload task failed: {error}"))?;
                if !applied {
                    return Err(
                        "reload cache: this daemon runs with cache.mode = off, so there is no \
                         cache to resize; the change was NOT applied (restart with cache.mode = read)"
                            .to_string(),
                    );
                }
                Ok(())
            }
            // SPEC §20: these sections require a daemon restart (and a
            // self-test); refuse explicitly instead of pretending.
            "retry" | "circuit-breaker" | "batch" | "limits" | "timeouts" | "semaphores" => {
                Err(format!(
                    "section {section:?} is not applied at runtime by this build: \
                     the change was NOT applied; restart the daemon to pick it up"
                ))
            }
            "endpoints" | "credentials" => Err(format!(
                "section {section:?} reload is not applied at runtime by this build: \
                 the change was NOT applied; restart the daemon to pick it up"
            )),
            other => Err(format!(
                "section {other:?} is not hot-reloadable (SPEC §20)"
            )),
        }
    }
}
