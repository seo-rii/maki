//! Request accounting and the engine's observations for status and
//! metrics (SPEC §40): latency series, request outcomes, admission
//! counters, and the volume snapshots that keep monitoring usable while
//! storage stalls.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use super::{storage_task, Engine, EngineInner, EngineState, FreeSpaceSample};
use crate::error::CoreError;
use crate::volume::Volume;

/// How long statistics may reuse a free-space reading. Write admission
/// always asks the backing again while holding the exclusive volume lock.
const FREE_SPACE_CACHE_TTL: Duration = Duration::from_secs(1);

#[derive(Clone, Copy)]
pub(super) enum RequestKind {
    Read,
    Write,
    Trim,
    Flush,
}

enum RequestOutcome {
    Success,
    Error,
    Cancelled,
}

/// Every started callback records one outcome and one complete latency,
/// even if its future is dropped while waiting for admission or storage.
struct RequestGuard<'a> {
    inner: &'a EngineInner,
    kind: RequestKind,
    fua: bool,
    started: Duration,
    outcome: RequestOutcome,
}

impl Drop for RequestGuard<'_> {
    fn drop(&mut self) {
        let elapsed = self.inner.clock.now().saturating_sub(self.started);
        self.inner.request_latency.record(elapsed);
        match self.kind {
            RequestKind::Read => &self.inner.read_request_latency,
            RequestKind::Write => &self.inner.write_request_latency,
            RequestKind::Trim => &self.inner.trim_request_latency,
            RequestKind::Flush => &self.inner.flush_request_latency,
        }
        .record(elapsed);
        if self.fua {
            self.inner.fua_request_latency.record(elapsed);
        }
        let counter = match self.outcome {
            RequestOutcome::Success => &self.inner.requests_success_total,
            RequestOutcome::Error => &self.inner.requests_error_total,
            RequestOutcome::Cancelled if std::thread::panicking() => {
                &self.inner.requests_error_total
            }
            RequestOutcome::Cancelled => &self.inner.requests_cancelled_total,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        self.inner.active_requests.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Sum, count and maximum of a latency series, in nanoseconds.
#[derive(Default)]
pub(super) struct LatencyStats(parking_lot::Mutex<LatencyTotals>);

#[derive(Default, Clone, Copy)]
struct LatencyTotals {
    nanos_sum: u128,
    count: u64,
    nanos_max: u64,
}

impl LatencyStats {
    pub(super) fn record(&self, elapsed: Duration) {
        let nanos = elapsed.as_nanos().min(u64::MAX as u128) as u64;
        let mut totals = self.0.lock();
        totals.nanos_sum += u128::from(nanos);
        totals.count += 1;
        totals.nanos_max = totals.nanos_max.max(nanos);
    }

    fn snapshot(&self) -> LatencySnapshot {
        let totals = *self.0.lock();
        LatencySnapshot {
            seconds_sum: totals.nanos_sum as f64 / 1e9,
            count: totals.count,
            seconds_max: totals.nanos_max as f64 / 1e9,
        }
    }
}

/// A latency series as reported in [`EngineStats`].
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct LatencySnapshot {
    pub seconds_sum: f64,
    pub count: u64,
    pub seconds_max: f64,
}

/// Last coherent volume metadata observation. No backing operations occur
/// while constructing or publishing it.
#[derive(Clone)]
pub(super) struct VolumeSnapshot {
    at: Duration,
    state: EngineState,
    durable_sequence: u64,
    appended_sequence: u64,
    checkpoint_sequence: u64,
    checkpoint_lag_bytes: u64,
    journal_segments: usize,
    journal_pending_bytes: u64,
    journal_total_bytes: u64,
    journal_sync_failures_total: u64,
    journal_writeback_uncertain: bool,
    overlay_units: usize,
    overlay_bytes: u64,
    reclamation_pending: bool,
    reclamation_deferred: bool,
    reclamation_failures_total: u64,
    hole_punch_unsupported: bool,
}

impl VolumeSnapshot {
    pub(super) fn new(volume: &Volume, state: EngineState, at: Duration) -> Self {
        Self {
            at,
            state,
            durable_sequence: volume.journal_durable_sequence(),
            appended_sequence: volume.journal_appended_sequence(),
            checkpoint_sequence: volume.checkpoint_sequence(),
            checkpoint_lag_bytes: volume.checkpoint_lag_bytes(),
            journal_segments: volume.journal_segment_count(),
            journal_pending_bytes: volume.journal_pending_bytes(),
            journal_total_bytes: volume.journal_total_bytes(),
            journal_sync_failures_total: volume.journal_sync_failures(),
            journal_writeback_uncertain: volume.journal_writeback_uncertain(),
            overlay_units: volume.overlay_len(),
            overlay_bytes: volume.overlay_bytes(),
            reclamation_pending: volume.has_pending_reclamation(),
            reclamation_deferred: volume.has_deferred_reclamation(),
            reclamation_failures_total: volume.reclamation_failures(),
            hole_punch_unsupported: volume.hole_punch_unsupported(),
        }
    }
}

/// Instantaneous occupancy used by the benchmark's resource sampler.
#[derive(Debug, Clone, Copy)]
pub struct ResourceUsage {
    pub active_callbacks: u64,
    pub plaintext_bytes_in_flight: u64,
    pub overlay_bytes: u64,
    pub journal_pending_bytes: u64,
}

/// An observation for status/metrics, which must remain usable during stalls.
#[derive(Debug, Clone)]
pub struct MonitoringSnapshot {
    /// Volume fields use the observation described by `volume_busy` and
    /// `volume_snapshot_age`; admission and latency counters are sampled now.
    /// Use `cache` for cache fields: `stats` has placeholders if unavailable.
    pub stats: EngineStats,
    pub volume_busy: bool,
    pub volume_snapshot_age: Duration,
    /// `None` while a cache insertion, eviction or resize owns its lock.
    pub cache: Option<maki_cache::CacheStats>,
    /// `None` before a storage operation has completed a free-space query.
    /// An available sample can still report unknown free bytes.
    pub backing_space_age: Option<Duration>,
}

#[derive(Debug, Clone, Default)]
pub struct EngineStats {
    /// Occupied admission slots, including extra parallel batches and
    /// storage retaining its permit after callback cancellation (legacy
    /// SPEC §40 `maki_active_callbacks`).
    pub active_callbacks: u64,
    /// Same resource count as `active_callbacks`, named explicitly.
    pub admission_slots: u64,
    /// Public callbacks still waiting or executing, before admission as
    /// well as after it. Internal batches/chunks do not increment this.
    pub active_requests: u64,
    pub requests_success_total: u64,
    pub requests_error_total: u64,
    pub requests_cancelled_total: u64,
    /// Plaintext bytes currently charged against the admission budget
    /// (`maki_plaintext_bytes`).
    pub plaintext_bytes_in_flight: u64,
    /// Successful FLUSH barriers (`maki_flush_seconds`).
    pub flush_latency: LatencySnapshot,
    /// Successful FUA syncs (`maki_fua_seconds`).
    pub fua_latency: LatencySnapshot,
    /// Full callback latencies, including validation and resource waits;
    /// successful, failed and cancelled callbacks all contribute.
    pub request_latency: LatencySnapshot,
    pub read_request_latency: LatencySnapshot,
    pub write_request_latency: LatencySnapshot,
    pub trim_request_latency: LatencySnapshot,
    pub flush_request_latency: LatencySnapshot,
    /// Complete write/trim callbacks submitted with FUA, regardless of
    /// outcome. Separate from successful storage-only `fua_latency`.
    pub fua_request_latency: LatencySnapshot,
    /// Explicit journal FLUSH/FUA/admission barriers, including failures;
    /// automatic segment-roll syncs are inside the broader request latency.
    pub journal_sync_latency: LatencySnapshot,
    pub durable_sequence: u64,
    pub appended_sequence: u64,
    pub checkpoint_sequence: u64,
    /// Durable journal record bytes newer than the published checkpoint.
    pub checkpoint_lag_bytes: u64,
    pub journal_segments: usize,
    /// Appended but not yet fdatasync'd bytes.
    pub journal_pending_bytes: u64,
    /// Every journal segment on disk.
    pub journal_total_bytes: u64,
    /// Journal barriers that failed since attach (F01), at any step: tail
    /// truncation, rewrite, sync or proof publication.
    pub journal_sync_failures_total: u64,
    /// A failed journal barrier (or a torn tail that could not be truncated)
    /// has not been followed by a successful barrier yet: FLUSH and FUA are
    /// failing until it is.
    pub journal_writeback_uncertain: bool,
    pub overlay_units: usize,
    pub overlay_bytes: u64,
    /// A physical reclamation scan (after attach, or after a TRIM behind a
    /// running scan) has discarded slots left to visit.
    pub reclamation_pending: bool,
    /// Releasing discarded slots failed and the scan waits out its backoff
    /// (one checkpoint interval) before it tries again.
    pub reclamation_deferred: bool,
    /// Reclamation attempts (a checkpoint's own punch, or a scan batch)
    /// whose punch or data sync failed since attach; an `Unsupported`
    /// answer is not a failure.
    pub reclamation_failures_total: u64,
    /// The backing answered a hole punch with "unsupported" since attach:
    /// discards complete logically but release no backing space.
    pub hole_punch_unsupported: bool,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cache_bytes: u64,
    pub cache_entries: usize,
    /// `None` when the backing cannot report free space.
    pub backing_free_bytes: Option<u64>,
    pub checkpoints_total: u64,
    pub checkpoint_failures_total: u64,
    /// The error of the last free-space query, `None` once a query answers.
    pub backing_free_space_error: Option<String>,
    /// Writes and trims refused with ENOSPC because free space does not
    /// cover the emergency reserve, checkpoint headroom and append (or that
    /// sum overflows).
    pub write_refusals_reserve_total: u64,
    /// ... because the emergency reserve is enabled and free space is
    /// unknown (no reading, or a failed query).
    pub write_refusals_space_unknown_total: u64,
    /// ... because the journal hard limit cannot be reclaimed below.
    pub write_refusals_journal_limit_total: u64,
    /// ... because the overlay bound cannot be reclaimed below.
    pub write_refusals_overlay_limit_total: u64,
    /// Checkpoints a write or trim ran inline at the journal or overlay
    /// bound before appending.
    pub inline_reclaims_total: u64,
    /// Times a write or trim waited behind another one's inline reclaim.
    pub reclaim_queue_waits_total: u64,
    pub state: EngineState,
}

/// Admission counters behind [`EngineStats`]'s refusal and reclaim totals.
#[derive(Debug, Default)]
pub(super) struct AdmissionCounters {
    pub(super) reserve: AtomicU64,
    pub(super) space_unknown: AtomicU64,
    pub(super) journal_limit: AtomicU64,
    pub(super) overlay_limit: AtomicU64,
    pub(super) inline_reclaims: AtomicU64,
    pub(super) reclaim_queue_waits: AtomicU64,
}

impl Engine {
    /// Observe only public callbacks. Internal batches, trim chunks and an
    /// internal trim barrier share their caller's guard instead of counting
    /// as extra requests. The guard is live before validation/admission.
    pub(super) async fn observe_request<T>(
        &self,
        kind: RequestKind,
        fua: bool,
        operation: impl std::future::Future<Output = Result<T, CoreError>>,
    ) -> Result<T, CoreError> {
        self.inner.active_requests.fetch_add(1, Ordering::Relaxed);
        let mut request = RequestGuard {
            inner: &self.inner,
            kind,
            fua,
            started: self.inner.clock.now(),
            outcome: RequestOutcome::Cancelled,
        };
        let result = match self.inner.check_running() {
            Ok(()) => operation.await,
            Err(stopped) => Err(stopped),
        };
        request.outcome = if result.is_ok() {
            RequestOutcome::Success
        } else {
            RequestOutcome::Error
        };
        result
    }

    /// Journal/checkpoint/cache observability (metrics inputs, SPEC §40).
    pub async fn stats(&self) -> EngineStats {
        let cache = self
            .inner
            .cache
            .as_ref()
            .map(|c| c.stats())
            .unwrap_or_default();
        let free_space = match self.inner.cached_free_space(FREE_SPACE_CACHE_TTL) {
            Some(sample) => Some(sample),
            None => {
                let inner = self.inner.clone();
                storage_task(move || inner.sample_free_space(FREE_SPACE_CACHE_TTL))
                    .await
                    .ok()
            }
        };
        let volume = self.inner.volume.read().await;
        let snapshot = VolumeSnapshot::new(&volume, self.state(), self.inner.clock.now());
        self.stats_from_snapshot(&snapshot, cache, free_space)
    }

    /// Sample admission and storage occupancy without collecting latency histograms.
    /// A busy volume supplies its most recent completed storage observation.
    pub fn resource_usage(&self) -> ResourceUsage {
        let (overlay_bytes, journal_pending_bytes) = match self.inner.volume.try_read() {
            Ok(volume) => (volume.overlay_bytes(), volume.journal_pending_bytes()),
            Err(_) => {
                let volume = self.inner.observed_volume.lock();
                (volume.overlay_bytes, volume.journal_pending_bytes)
            }
        };
        self.resource_usage_from(overlay_bytes, journal_pending_bytes)
    }

    fn resource_usage_from(&self, overlay_bytes: u64, journal_pending_bytes: u64) -> ResourceUsage {
        let admission = &self.inner.admission;
        ResourceUsage {
            active_callbacks: (admission.max_items() - admission.available_items()) as u64,
            plaintext_bytes_in_flight: admission.max_bytes() - admission.available_bytes(),
            overlay_bytes,
            journal_pending_bytes,
        }
    }

    /// Monitoring never acquires the storage lock or refreshes free space.
    /// A busy volume uses its last completed observation, with age and busy
    /// flags; cache contention is explicitly unavailable. The snapshot is
    /// observational and cannot authorize writes, drain or workload startup.
    pub fn monitoring_snapshot(&self) -> MonitoringSnapshot {
        let now = self.inner.clock.now();
        let (volume, volume_busy) = match self.inner.volume.try_read() {
            Ok(volume) => (VolumeSnapshot::new(&volume, self.state(), now), false),
            Err(_) => {
                // The metadata is the last published observation, but the
                // state needs no volume lock: a session, engine or worker
                // that stopped meanwhile is reported now, with its reason.
                let mut volume = self.inner.observed_volume.lock().clone();
                volume.state = self.state();
                (volume, true)
            }
        };
        let cache = self
            .inner
            .cache
            .as_ref()
            .map(|cache| cache.try_stats())
            .unwrap_or(Some(maki_cache::CacheStats::default()));
        let free_space = self.inner.observed_free_space.lock().clone();
        let backing_space_age = free_space
            .as_ref()
            .map(|sample| now.saturating_sub(sample.at));
        MonitoringSnapshot {
            stats: self.stats_from_snapshot(&volume, cache.unwrap_or_default(), free_space),
            volume_busy,
            volume_snapshot_age: now.saturating_sub(volume.at),
            cache,
            backing_space_age,
        }
    }

    fn stats_from_snapshot(
        &self,
        volume: &VolumeSnapshot,
        cache: maki_cache::CacheStats,
        free_space: Option<FreeSpaceSample>,
    ) -> EngineStats {
        let (backing_free_bytes, backing_free_space_error) = match free_space.map(|s| s.result) {
            Some(Ok(bytes)) => (bytes, None),
            Some(Err(error)) => (None, Some(error)),
            None => (None, None),
        };
        let resources =
            self.resource_usage_from(volume.overlay_bytes, volume.journal_pending_bytes);
        let refusals = &self.inner.refusals;
        EngineStats {
            active_callbacks: resources.active_callbacks,
            admission_slots: resources.active_callbacks,
            active_requests: self.inner.active_requests.load(Ordering::Relaxed),
            requests_success_total: self.inner.requests_success_total.load(Ordering::Relaxed),
            requests_error_total: self.inner.requests_error_total.load(Ordering::Relaxed),
            requests_cancelled_total: self.inner.requests_cancelled_total.load(Ordering::Relaxed),
            plaintext_bytes_in_flight: resources.plaintext_bytes_in_flight,
            flush_latency: self.inner.flush_latency.snapshot(),
            fua_latency: self.inner.fua_latency.snapshot(),
            request_latency: self.inner.request_latency.snapshot(),
            read_request_latency: self.inner.read_request_latency.snapshot(),
            write_request_latency: self.inner.write_request_latency.snapshot(),
            trim_request_latency: self.inner.trim_request_latency.snapshot(),
            flush_request_latency: self.inner.flush_request_latency.snapshot(),
            fua_request_latency: self.inner.fua_request_latency.snapshot(),
            journal_sync_latency: self.inner.journal_sync_latency.snapshot(),
            durable_sequence: volume.durable_sequence,
            appended_sequence: volume.appended_sequence,
            checkpoint_sequence: volume.checkpoint_sequence,
            checkpoint_lag_bytes: volume.checkpoint_lag_bytes,
            journal_segments: volume.journal_segments,
            journal_pending_bytes: resources.journal_pending_bytes,
            journal_total_bytes: volume.journal_total_bytes,
            journal_sync_failures_total: volume.journal_sync_failures_total,
            journal_writeback_uncertain: volume.journal_writeback_uncertain,
            overlay_units: volume.overlay_units,
            overlay_bytes: resources.overlay_bytes,
            reclamation_pending: volume.reclamation_pending,
            reclamation_deferred: volume.reclamation_deferred,
            reclamation_failures_total: volume.reclamation_failures_total,
            hole_punch_unsupported: volume.hole_punch_unsupported,
            cache_hits: cache.hits,
            cache_misses: cache.misses,
            cache_bytes: cache.bytes,
            cache_entries: cache.entries,
            backing_free_bytes,
            checkpoints_total: self.inner.checkpoints_total.load(Ordering::Relaxed),
            checkpoint_failures_total: self.inner.checkpoint_failures_total.load(Ordering::Relaxed),
            backing_free_space_error,
            write_refusals_reserve_total: refusals.reserve.load(Ordering::Relaxed),
            write_refusals_space_unknown_total: refusals.space_unknown.load(Ordering::Relaxed),
            write_refusals_journal_limit_total: refusals.journal_limit.load(Ordering::Relaxed),
            write_refusals_overlay_limit_total: refusals.overlay_limit.load(Ordering::Relaxed),
            inline_reclaims_total: refusals.inline_reclaims.load(Ordering::Relaxed),
            reclaim_queue_waits_total: refusals.reclaim_queue_waits.load(Ordering::Relaxed),
            state: volume.state.clone(),
        }
    }
}

#[cfg(test)]
mod latency_tests {
    use super::*;
    #[test]
    fn concurrent_snapshots_describe_one_set_of_observations() {
        let series = LatencyStats::default();
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                start.wait();
                for _ in 0..100_000 {
                    series.record(Duration::from_millis(1));
                }
            });
            start.wait();
            loop {
                let sample = series.snapshot();
                assert_eq!((sample.seconds_sum * 1000.).round() as u64, sample.count);
                if sample.count > 0 {
                    assert_eq!(sample.seconds_max, 0.001);
                }
                if writer.is_finished() {
                    break;
                }
            }
            writer.join().unwrap();
        });
        assert_eq!(series.snapshot().count, 100_000);
    }
}
