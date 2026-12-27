//! The background checkpoint worker (SPEC §26) and the checkpoint it runs,
//! which inline reclaim and administrative requests run too.
//!
//! The worker's scheduling state lives in one [`CheckpointScheduler`]. A
//! pass decides in two pure steps over what it observed
//! ([`PassSnapshot::open`] before any I/O, [`PassSnapshot::plan`] once the
//! free space and the clock are read), so the trigger and back-off rules are
//! tested on their own below; [`EngineInner::worker_pass`] only gathers the
//! observations, syncs and checkpoints.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::sync::{Mutex as AsyncMutex, Notify};

use maki_crypto::Clock;

use super::{storage_task, CheckpointPolicy, Engine, EngineInner, EngineState};
use crate::error::CoreError;
use crate::volume::Volume;

impl Engine {
    pub async fn checkpoint(&self) -> Result<u64, CoreError> {
        self.inner.checkpoint(true).await
    }

    /// Stop the background checkpoint worker and wait for any storage work it
    /// already dispatched. Repeated and concurrent callers return only after
    /// the same worker has exited.
    pub async fn stop_checkpoint_worker(&self) {
        let scheduler = &self.inner.scheduler;
        scheduler.stop();
        let mut worker = scheduler.worker.lock().await;
        if let Some(handle) = worker.as_mut() {
            let _ = handle.await;
            worker.take();
        }
    }
}

/// When the background worker checkpoints: its wake-up signal, its stop
/// flag and task, and the deadlines and requests its passes decide by.
/// Write admission and the checkpoint itself report here; only the worker
/// decides from it.
pub(super) struct CheckpointScheduler {
    /// Wakes the worker early (watermark crossed, refused write, shutdown).
    notify: Arc<Notify>,
    stop: AtomicBool,
    worker: AsyncMutex<Option<tokio::task::JoinHandle<()>>>,
    /// Write admission refused a write for free space since the worker's
    /// last pass (BUG-106): the next pass checkpoints to give space back.
    space_refused: AtomicBool,
    /// When the last checkpoint that advanced the horizon was published.
    last_checkpoint_at: parking_lot::Mutex<Duration>,
    /// Clock time before which the worker does not retry after a failed
    /// pass (BUG-101); `None` after a success.
    checkpoint_retry_at: parking_lot::Mutex<Option<Duration>>,
    /// A completed reclamation sweep left failed ranges. Its own backoff
    /// must not postpone checkpoints needed by unrelated journal writes.
    reclamation_retry_at: parking_lot::Mutex<Option<Duration>>,
}

impl CheckpointScheduler {
    /// A scheduler whose interval starts at `now` (the attach).
    pub(super) fn new(now: Duration) -> Self {
        Self {
            notify: Arc::new(Notify::new()),
            stop: AtomicBool::new(false),
            worker: AsyncMutex::new(None),
            space_refused: AtomicBool::new(false),
            last_checkpoint_at: parking_lot::Mutex::new(now),
            checkpoint_retry_at: parking_lot::Mutex::new(None),
            reclamation_retry_at: parking_lot::Mutex::new(None),
        }
    }

    /// Wake the worker for a pass now instead of at its next deadline.
    pub(super) fn wake(&self) {
        self.notify.notify_one();
    }

    /// Write admission refused a write for free space: the next pass
    /// checkpoints, which may delete covered segments and punch pending
    /// trims, and the worker is woken for it now (BUG-106).
    pub(super) fn space_refused(&self) {
        self.space_refused.store(true, Ordering::SeqCst);
        self.wake();
    }

    /// Ask the worker to exit, and wake it if it sleeps.
    pub(super) fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.wake();
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// What a pass reads of the scheduler before it decides to go on.
    fn view(&self, now: Duration) -> SchedulerView {
        SchedulerView {
            now,
            checkpoint_retry_at: *self.checkpoint_retry_at.lock(),
            reclamation_retry_at: *self.reclamation_retry_at.lock(),
            space_refused: self.space_refused.load(Ordering::SeqCst),
        }
    }

    /// Consume the refused-write request.
    fn take_space_refused(&self) -> bool {
        self.space_refused.swap(false, Ordering::SeqCst)
    }

    /// The interval has elapsed since the last checkpoint that advanced the
    /// horizon.
    fn interval_elapsed(&self, now: Duration, interval: Duration) -> bool {
        now.saturating_sub(*self.last_checkpoint_at.lock()) >= interval
    }

    /// Postpone the worker's next attempt until `deadline` (BUG-101).
    fn defer_retry(&self, deadline: Duration) {
        *self.checkpoint_retry_at.lock() = Some(deadline);
    }

    fn clear_retry(&self) {
        *self.checkpoint_retry_at.lock() = None;
    }

    /// Deferred reclamation is not in its backoff at `now`.
    fn reclamation_due(&self, now: Duration) -> bool {
        self.reclamation_retry_at
            .lock()
            .is_none_or(|deadline| now >= deadline)
    }

    /// How long the worker sleeps before its next pass unless it is woken:
    /// until the retry deadline of a failed pass, else until that of a
    /// deferred reclamation sweep, else the remaining regular interval. A write above a
    /// watermark can wake the worker during a backoff; parking again keeps
    /// the original deadline. A deadline that has passed is consumed, since
    /// an independent checkpoint may already have cleared the work, instead
    /// of spinning on it.
    fn next_pass_in(&self, now: Duration, interval: Duration) -> Duration {
        // A failed checkpoint blocks all worker passes. Otherwise, keep a
        // deferred sweep's original deadline across write wakeups.
        let elapsed = now.saturating_sub(*self.last_checkpoint_at.lock());
        let regular = if elapsed < interval {
            interval - elapsed
        } else {
            interval
        };
        for (timer, maximum) in [
            (&self.checkpoint_retry_at, interval),
            (&self.reclamation_retry_at, regular),
        ] {
            let mut retry = timer.lock();
            if let Some(deadline) = *retry {
                let delay = deadline.saturating_sub(now);
                if delay.is_zero() {
                    *retry = None;
                }
                return delay.min(maximum);
            }
        }
        // Once the regular deadline has passed, an idle worker parks for
        // another interval instead of repeatedly waking at the same time.
        regular
    }
}

/// The latest representable clock reading is also the latest retry deadline.
fn retry_deadline(now: Duration, interval: Duration) -> Duration {
    now.saturating_add(interval)
}

impl EngineInner {
    /// A caller may stop waiting, but the owner keeps the gate until data I/O
    /// and metadata publication finish. New writes keep their live overlay
    /// versions while the immutable checkpoint snapshot is applied.
    pub(super) async fn checkpoint(
        self: &Arc<Self>,
        force_reclamation: bool,
    ) -> Result<u64, CoreError> {
        // Waiting callers own only their cancellable future. Create a durable
        // owner only after admission, so aborting queued calls cannot leave
        // an unbounded set of detached checkpoint owners behind the gate.
        let checkpoint = self.checkpoint_gate.clone().lock_owned().await;
        let inner = self.clone();
        tokio::spawn(async move {
            let _checkpoint = checkpoint;
            let completed = async {
                let mut volume = inner.write_volume().await?;
                let prepared = storage_task(move || volume.prepare_checkpoint()).await??;
                storage_task(move || prepared.execute()).await?
            }
            .await;
            let mut volume = inner.write_volume().await?;
            let publishing = inner.clone();
            storage_task(move || {
                let scheduler = &publishing.scheduler;
                let checkpoint_before = volume.checkpoint_sequence();
                let retry_deferred =
                    force_reclamation || scheduler.reclamation_due(publishing.clock.now());
                let outcome =
                    completed.and_then(|plan| volume.finish_checkpoint(plan, retry_deferred));
                // Publish the counters and state under the same lock as the
                // new horizon, so a coherent stats snapshot includes both.
                match &outcome {
                    Ok(sequence) => {
                        {
                            // Foreground admission and the worker can both trigger a checkpoint.
                            // Publish the retry deadline while this checkpoint still owns the gate.
                            let mut retry_at = scheduler.reclamation_retry_at.lock();
                            if !volume.has_deferred_reclamation() {
                                *retry_at = None;
                            } else if retry_deferred {
                                *retry_at = Some(retry_deadline(
                                    publishing.clock.now(),
                                    publishing.policy.interval,
                                ));
                            }
                        }
                        publishing.checkpoints_total.fetch_add(1, Ordering::Relaxed);
                        // A no-op administrative checkpoint must not postpone
                        // the worker's deadline for syncing volatile records.
                        if *sequence > checkpoint_before {
                            *scheduler.last_checkpoint_at.lock() = publishing.clock.now();
                        }
                        *publishing.state.lock() = EngineState::Ready;
                    }
                    Err(e) => {
                        publishing
                            .checkpoint_failures_total
                            .fetch_add(1, Ordering::Relaxed);
                        *publishing.state.lock() = EngineState::Degraded {
                            reason: format!("checkpoint failed: {e}"),
                        };
                    }
                }
                publishing.note_journal(&volume);
                outcome
            })
            .await?
        })
        .await
        .map_err(|error| std::io::Error::other(format!("checkpoint task failed: {error}")))?
    }

    /// The journal has reached its watermark and a checkpoint could delete
    /// some of it (SPEC §26). A checkpoint deletes covered sealed segments,
    /// never the active one: counting a journal that is only its active
    /// segment let a watermark at or below the segment size wake the worker
    /// into a sync and a checkpoint on every write, reclaiming nothing.
    pub(super) fn journal_above_watermark(&self, volume: &Volume) -> bool {
        volume.journal_total_bytes() >= self.policy.journal_high_watermark_bytes
            && volume.journal_sealed_segment_count() > 0
    }

    /// The overlay has crossed half of a configured bound (R4-005): the
    /// worker should checkpoint before write admission has to do it inline.
    pub(super) fn overlay_above_watermark(&self, volume: &Volume) -> bool {
        let by_bytes = self.max_overlay_bytes > 0
            && volume
                .overlay_bytes()
                .max(volume.overlay_latest_bytes().saturating_mul(2))
                >= self.max_overlay_bytes.div_ceil(2);
        let by_entries = self.max_overlay_entries > 0
            && volume.overlay_len() as u64 >= self.max_overlay_entries.div_ceil(2);
        by_bytes || by_entries
    }

    /// One worker pass: checkpoint if the journal crossed its watermark,
    /// the overlay crossed half its bound, the backing is low on space, or
    /// the interval elapsed with work pending (unsynced records are synced
    /// first so they can be applied; when that sync fails, the records that
    /// are already durable are still checkpointed). The decision is
    /// [`PassSnapshot::open`] and [`PassSnapshot::plan`].
    async fn worker_pass(self: &Arc<Self>) {
        let pass = {
            let v = self.volume.read().await;
            self.pass_snapshot(&v)
        };
        let scheduler = &self.scheduler;
        let Opening::Proceed {
            retry_reclaim,
            query_space,
        } = pass.open(&scheduler.view(self.clock.now()), &self.policy)
        else {
            return;
        };
        let low_space = if query_space {
            let inner = self.clone();
            storage_task(move || inner.fresh_free_bytes().ok().flatten())
                .await
                .ok()
                .flatten()
                .is_some_and(|free| free < self.policy.low_space_checkpoint_bytes)
        } else {
            false
        };
        if scheduler.stopped() {
            return;
        }
        let triggers = PassTriggers {
            retry_reclaim,
            low_space,
            interval_elapsed: scheduler.interval_elapsed(self.clock.now(), self.policy.interval),
            // Consumed by this pass whether or not it checkpoints.
            space_refused: scheduler.take_space_refused(),
        };
        let Some(plan) = pass.plan(&triggers) else {
            return;
        };
        let mut sync_failed = false;
        if plan.sync_first {
            let Ok(mut volume) = self.write_volume().await else {
                return;
            };
            if scheduler.stopped() {
                return;
            }
            let inner = self.clone();
            let flushed = storage_task(move || {
                inner.sync_journal(&mut volume).map_err(|error| {
                    // What a checkpoint can still do without the records
                    // this sync was for, read under the same lock.
                    let durable_work = volume.journal_durable_sequence()
                        > volume.checkpoint_sequence()
                        || has_covered_work(&volume);
                    (error.to_string(), durable_work)
                })
            })
            .await
            .unwrap_or_else(|error| Err((error.to_string(), false)));
            if let Err((e, durable_work)) = flushed {
                tracing::warn!("checkpoint worker: journal sync failed: {e}");
                // The sync is retried only after an interval (BUG-101). A
                // failed sync does not advance the durable mark, so a
                // checkpoint still applies only records that were durable
                // before it, and deleting the sealed segments they cover
                // needs no sync. Whatever started the pass, it still
                // checkpoints what is durable: that applies those records,
                // shrinks the overlay and gives journal and backing space
                // back, so a journal whose syncs keep failing does not also
                // stop every checkpoint. With nothing durable to apply or
                // reclaim there is nothing to checkpoint until the retry.
                scheduler.defer_retry(retry_deadline(self.clock.now(), self.policy.interval));
                if !(durable_work || retry_reclaim) {
                    return;
                }
                sync_failed = true;
            }
        }
        if !scheduler.stopped() {
            // A refused write explicitly requests space. Consume that signal once,
            // even if a previous punch is in backoff; ordinary writes keep its deadline.
            match self.checkpoint(plan.force_reclamation).await {
                Err(e) => {
                    tracing::warn!("checkpoint worker: checkpoint failed: {e}");
                    scheduler.defer_retry(retry_deadline(self.clock.now(), self.policy.interval));
                }
                Ok(_) => {
                    // A checkpoint after a failed sync keeps that sync's
                    // deferral: the next pass waits out the interval.
                    if !sync_failed {
                        scheduler.clear_retry();
                    }
                    let volume = self.volume.read().await;
                    if !sync_failed && volume.has_pending_reclamation() {
                        // Continue this bounded sweep past failed ranges;
                        // retry those only after finishing the sweep and
                        // waiting out its independent interval.
                        scheduler.wake();
                    }
                }
            }
        }
    }

    /// What a pass of the checkpoint worker reads of the volume, under one
    /// read guard.
    fn pass_snapshot(&self, volume: &Volume) -> PassSnapshot {
        PassSnapshot {
            by_size: self.journal_above_watermark(volume),
            by_overlay: self.overlay_above_watermark(volume),
            appended: volume.journal_appended_sequence(),
            durable: volume.journal_durable_sequence(),
            checkpointed: volume.checkpoint_sequence(),
            covered_work: has_covered_work(volume),
            cleanup: volume.has_pending_checkpoint_cleanup(),
            reclaim: volume.has_pending_reclamation(),
            deferred_reclaim: volume.has_deferred_reclamation(),
        }
    }
}

/// The volume state one checkpoint-worker pass starts from
/// ([`EngineInner::pass_snapshot`]).
#[derive(Debug, Clone, Copy, Default)]
struct PassSnapshot {
    /// The journal is above its watermark with a sealed segment to delete.
    by_size: bool,
    /// The overlay is above its watermark.
    by_overlay: bool,
    appended: u64,
    durable: u64,
    checkpointed: u64,
    /// [`has_covered_work`].
    covered_work: bool,
    /// An earlier checkpoint's cleanup is unfinished.
    cleanup: bool,
    /// Reclamation is pending and not in backoff.
    reclaim: bool,
    /// Reclamation is pending but stalled until its retry interval.
    deferred_reclaim: bool,
}

/// What a pass reads of the [`CheckpointScheduler`] before it decides to
/// go on ([`CheckpointScheduler::view`]).
#[derive(Debug, Clone, Copy, Default)]
struct SchedulerView {
    now: Duration,
    /// A failed pass's retry deadline.
    checkpoint_retry_at: Option<Duration>,
    /// A deferred reclamation sweep's retry deadline.
    reclamation_retry_at: Option<Duration>,
    /// A write was refused for free space since the last pass (read, not
    /// consumed).
    space_refused: bool,
}

/// The first decision of a pass ([`PassSnapshot::open`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Opening {
    /// Nothing to apply and no independent reclamation trigger.
    Idle,
    /// An earlier pass failed and its retry interval has not elapsed.
    Backoff,
    /// Go on to read the remaining triggers.
    Proceed {
        /// Deferred reclamation is due again.
        retry_reclaim: bool,
        /// The low-space trigger needs a fresh free-space reading.
        query_space: bool,
    },
}

/// The triggers a pass reads once it goes on, besides the volume's own.
#[derive(Debug, Clone, Copy, Default)]
struct PassTriggers {
    /// Deferred reclamation is due again ([`Opening::Proceed`]).
    retry_reclaim: bool,
    /// The backing has less free space than `low_space_checkpoint_bytes`.
    low_space: bool,
    /// The interval elapsed since the last checkpoint that advanced the
    /// horizon.
    interval_elapsed: bool,
    /// A write was refused for free space (consumed by the pass).
    space_refused: bool,
}

/// What a pass that checkpoints does ([`PassSnapshot::plan`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PassPlan {
    /// Sync the journal first so the checkpoint applies the records the
    /// pass was woken for.
    sync_first: bool,
    /// Retry deferred reclamation now, whatever its backoff.
    force_reclamation: bool,
}

impl PassSnapshot {
    /// Whether a pass goes on, before any I/O. Physical-release failures have
    /// their own retry interval: an advanced checkpoint horizon does not prove
    /// that journal cleanup finished, and the remaining healthy ranges
    /// progress immediately.
    fn open(&self, view: &SchedulerView, policy: &CheckpointPolicy) -> Opening {
        let retry_reclaim = self.deferred_reclaim
            && view
                .reclamation_retry_at
                .is_none_or(|retry_at| view.now >= retry_at);
        if self.appended <= self.checkpointed
            && !self.covered_work
            && !retry_reclaim
            && !view.space_refused
        {
            return Opening::Idle;
        }
        // After a failed pass, wait out the regular interval. Every write
        // above the watermark wakes the worker, and rerunning a failing
        // checkpoint under the exclusive lock on each wake-up hammered a
        // degraded device and stalled foreground I/O (BUG-101). Writes that
        // reach the hard bound still checkpoint inline.
        if view
            .checkpoint_retry_at
            .is_some_and(|retry_at| view.now < retry_at)
        {
            return Opening::Backoff;
        }
        Opening::Proceed {
            retry_reclaim,
            query_space: !self.reclaim && policy.low_space_checkpoint_bytes > 0,
        }
    }

    /// Whether the pass checkpoints, and how; `None` when nothing triggers
    /// it.
    fn plan(&self, triggers: &PassTriggers) -> Option<PassPlan> {
        // Triggers that a checkpoint answers by applying records.
        let applies_records = self.by_size
            || triggers.low_space
            || triggers.interval_elapsed
            || self.by_overlay
            || triggers.space_refused;
        if !(applies_records || self.cleanup || self.reclaim || triggers.retry_reclaim) {
            return None;
        }
        Some(PassPlan {
            // A checkpoint applies only durable records: when the trigger is
            // the journal watermark, low free space, the elapsed interval,
            // the overlay bound or a refused write, sync first so the pass
            // actually shrinks what it was woken for. Without it a volatile
            // tail above the watermark made every write wake the worker into
            // a checkpoint that applied nothing. This is the FLUSH barrier
            // (durable proof included); it only makes acknowledged records
            // durable sooner. Cleanup and reclamation passes act on covered
            // state and need none.
            sync_first: applies_records && self.durable < self.appended,
            force_reclamation: triggers.space_refused,
        })
    }
}

/// Work a checkpoint can do without applying a record newer than the
/// checkpoint: delete covered journal segments, repair metadata, finish an
/// earlier checkpoint's cleanup, release space pending reclamation. The
/// worker's idle test and its fallback after a failed journal sync both
/// start from it, each adding its own sequence comparison (appended records
/// for the first, durable ones for the second), so a new kind of pending
/// work belongs here.
fn has_covered_work(volume: &Volume) -> bool {
    volume.journal_covered_segment_count() > 0
        || volume.has_pending_metadata_repairs()
        || volume.has_pending_checkpoint_cleanup()
        || volume.has_pending_reclamation()
}

/// Start the background checkpoint worker of a newly attached engine.
pub(super) async fn start_checkpoint_worker(inner: &Arc<EngineInner>) {
    let worker = spawn_checkpoint_worker(
        Arc::downgrade(inner),
        inner.scheduler.notify.clone(),
        inner.clock.clone(),
    );
    *inner.scheduler.worker.lock().await = Some(worker);
}

/// The background checkpoint worker. Holds only a weak reference so it
/// exits once the engine is dropped (the engine's drop wakes it). The
/// returned task waits for the worker's own and latches a panic that ends
/// it as a degraded engine (a panic under the volume write lock also stops
/// the engine, BUG-125); a worker that stopped silently would leave the
/// engine ready with no background checkpoints.
fn spawn_checkpoint_worker(
    weak: Weak<EngineInner>,
    notify: Arc<Notify>,
    clock: Arc<dyn Clock>,
) -> tokio::task::JoinHandle<()> {
    let supervisor = weak.clone();
    let worker = spawn_checkpoint_loop(weak, notify, clock);
    tokio::spawn(async move {
        let Err(error) = worker.await else {
            return;
        };
        if !error.is_panic() {
            return;
        }
        let panic = error.into_panic();
        let message = panic
            .downcast_ref::<&str>()
            .map(|message| message.to_string())
            .or_else(|| panic.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "a payload that is not text".to_string());
        match supervisor.upgrade() {
            Some(inner) => inner.worker_panicked(&message),
            None => tracing::error!("background checkpoint worker panicked: {message}"),
        }
    })
}

fn spawn_checkpoint_loop(
    weak: Weak<EngineInner>,
    notify: Arc<Notify>,
    clock: Arc<dyn Clock>,
) -> tokio::task::JoinHandle<()> {
    let interval = weak
        .upgrade()
        .map(|i| i.policy.interval)
        .unwrap_or(Duration::from_secs(30));
    tokio::spawn(async move {
        loop {
            // Hold the engine only while reading the scheduler: a sleeping
            // worker must not keep a dropped engine alive.
            let remaining = match weak.upgrade() {
                Some(inner) if !inner.scheduler.stopped() => {
                    inner.scheduler.next_pass_in(clock.now(), interval)
                }
                _ => return,
            };
            let sleep = clock.sleep(remaining);
            tokio::select! {
                _ = sleep => {}
                _ = notify.notified() => {}
            }
            let Some(inner) = weak.upgrade() else {
                return;
            };
            // A stopped engine has nothing safe to checkpoint (BUG-125).
            if inner.scheduler.stopped() || inner.failure.get().is_some() {
                return;
            }
            inner.worker_pass().await;
        }
    })
}

#[cfg(test)]
mod decision_tests {
    use super::*;

    const INTERVAL: Duration = Duration::from_secs(30);
    const NOW: Duration = Duration::from_secs(100);

    #[test]
    fn retry_deadlines_saturate_at_the_largest_clock_reading() {
        assert_eq!(retry_deadline(NOW, Duration::MAX), Duration::MAX);
        assert_eq!(retry_deadline(NOW, INTERVAL), NOW + INTERVAL);
    }

    fn policy(low_space_checkpoint_bytes: u64) -> CheckpointPolicy {
        CheckpointPolicy {
            low_space_checkpoint_bytes,
            interval: INTERVAL,
            ..Default::default()
        }
    }

    fn view() -> SchedulerView {
        SchedulerView {
            now: NOW,
            ..Default::default()
        }
    }

    /// Records appended past the checkpoint, none of them durable.
    fn volatile_tail() -> PassSnapshot {
        PassSnapshot {
            appended: 5,
            durable: 2,
            checkpointed: 2,
            ..Default::default()
        }
    }

    fn proceed(retry_reclaim: bool) -> Opening {
        Opening::Proceed {
            retry_reclaim,
            query_space: false,
        }
    }

    #[test]
    fn a_checkpointed_volume_is_idle_unless_a_write_was_refused() {
        let pass = PassSnapshot::default();
        assert_eq!(pass.open(&view(), &policy(0)), Opening::Idle);
        let refused = SchedulerView {
            space_refused: true,
            ..view()
        };
        assert_eq!(pass.open(&refused, &policy(0)), proceed(false));
    }

    #[test]
    fn appended_records_or_covered_work_open_a_pass() {
        assert_eq!(volatile_tail().open(&view(), &policy(0)), proceed(false));
        let covered = PassSnapshot {
            covered_work: true,
            ..Default::default()
        };
        assert_eq!(covered.open(&view(), &policy(0)), proceed(false));
    }

    #[test]
    fn deferred_reclamation_waits_for_its_own_deadline() {
        let pass = PassSnapshot {
            deferred_reclaim: true,
            ..Default::default()
        };
        let waiting = SchedulerView {
            reclamation_retry_at: Some(NOW + Duration::from_secs(1)),
            ..view()
        };
        assert_eq!(pass.open(&waiting, &policy(0)), Opening::Idle);
        let due = SchedulerView {
            reclamation_retry_at: Some(NOW),
            ..view()
        };
        assert_eq!(pass.open(&due, &policy(0)), proceed(true));
        // Without a deadline the sweep is due at once.
        assert_eq!(pass.open(&view(), &policy(0)), proceed(true));
    }

    /// BUG-101: a failed pass is not retried on every wake-up.
    #[test]
    fn a_failed_pass_backs_off_until_its_retry_deadline() {
        let backing_off = SchedulerView {
            checkpoint_retry_at: Some(NOW + Duration::from_secs(1)),
            space_refused: true,
            ..view()
        };
        assert_eq!(
            volatile_tail().open(&backing_off, &policy(0)),
            Opening::Backoff
        );
        let due = SchedulerView {
            checkpoint_retry_at: Some(NOW),
            ..view()
        };
        assert_eq!(volatile_tail().open(&due, &policy(0)), proceed(false));
    }

    #[test]
    fn free_space_is_read_only_for_the_low_space_trigger() {
        let pass = volatile_tail();
        assert_eq!(
            pass.open(&view(), &policy(1)),
            Opening::Proceed {
                retry_reclaim: false,
                query_space: true
            }
        );
        // A pending reclamation checkpoints anyway.
        let reclaiming = PassSnapshot {
            reclaim: true,
            ..pass
        };
        assert_eq!(reclaiming.open(&view(), &policy(1)), proceed(false));
    }

    #[test]
    fn pending_records_alone_do_not_checkpoint() {
        assert_eq!(volatile_tail().plan(&PassTriggers::default()), None);
    }

    #[test]
    fn triggers_that_apply_records_sync_the_volatile_tail_first() {
        let sync = Some(PassPlan {
            sync_first: true,
            force_reclamation: false,
        });
        let tail = volatile_tail();
        for pass in [
            PassSnapshot {
                by_size: true,
                ..tail
            },
            PassSnapshot {
                by_overlay: true,
                ..tail
            },
        ] {
            assert_eq!(pass.plan(&PassTriggers::default()), sync);
        }
        for triggers in [
            PassTriggers {
                low_space: true,
                ..Default::default()
            },
            PassTriggers {
                interval_elapsed: true,
                ..Default::default()
            },
        ] {
            assert_eq!(tail.plan(&triggers), sync);
        }
        // Everything appended is durable: nothing to sync.
        let durable = PassSnapshot { durable: 5, ..tail };
        let interval = PassTriggers {
            interval_elapsed: true,
            ..Default::default()
        };
        assert_eq!(
            durable.plan(&interval),
            Some(PassPlan {
                sync_first: false,
                force_reclamation: false,
            })
        );
    }

    /// BUG-106: a refused write checkpoints, syncs, and retries deferred
    /// reclamation whatever its backoff.
    #[test]
    fn a_refused_write_forces_reclamation() {
        let refused = PassTriggers {
            space_refused: true,
            ..Default::default()
        };
        assert_eq!(
            volatile_tail().plan(&refused),
            Some(PassPlan {
                sync_first: true,
                force_reclamation: true,
            })
        );
    }

    #[test]
    fn cleanup_and_reclamation_act_on_covered_state_without_a_sync() {
        let covered_only = PassPlan {
            sync_first: false,
            force_reclamation: false,
        };
        let tail = volatile_tail();
        for pass in [
            PassSnapshot {
                cleanup: true,
                ..tail
            },
            PassSnapshot {
                reclaim: true,
                ..tail
            },
        ] {
            assert_eq!(pass.plan(&PassTriggers::default()), Some(covered_only));
        }
        let retry = PassTriggers {
            retry_reclaim: true,
            ..Default::default()
        };
        assert_eq!(tail.plan(&retry), Some(covered_only));
    }

    #[test]
    fn a_passed_retry_deadline_is_consumed_and_a_pending_one_kept() {
        let scheduler = CheckpointScheduler::new(Duration::ZERO);
        assert_eq!(scheduler.next_pass_in(NOW, INTERVAL), INTERVAL);
        scheduler.defer_retry(NOW + Duration::from_secs(5));
        *scheduler.reclamation_retry_at.lock() = Some(NOW + Duration::from_secs(1));
        // The failed pass's deadline comes first, even when later.
        assert_eq!(
            scheduler.next_pass_in(NOW, INTERVAL),
            Duration::from_secs(5)
        );
        assert_eq!(
            scheduler.next_pass_in(NOW + Duration::from_secs(5), INTERVAL),
            Duration::ZERO
        );
        assert_eq!(*scheduler.checkpoint_retry_at.lock(), None);
        assert_eq!(
            scheduler.next_pass_in(NOW, INTERVAL),
            Duration::from_secs(1)
        );
        scheduler.defer_retry(NOW + 2 * INTERVAL);
        assert_eq!(scheduler.next_pass_in(NOW, INTERVAL), INTERVAL);
    }
}
