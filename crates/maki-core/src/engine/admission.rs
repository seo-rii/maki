//! Journal admission (SPEC §26, §30; review M-004): the emergency
//! free-space reserve, the journal and overlay bounds, and the FIFO reclaim
//! gate that keeps the space an inline reclaim frees for the write that
//! reclaimed it.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use tokio::sync::OwnedMutexGuard;

use maki_crypto::flow::DualPermit;

use super::{Engine, EngineInner, JournalBatch};
use crate::error::CoreError;
use crate::volume::Volume;

/// Inline reclaims one write may run before ENOSPC. A write reclaims only
/// while it holds the reclaim gate, so no other write appends between its
/// journal sync and its retry, and one checkpoint covers every appended
/// record; the bound only guarantees that the retry loop terminates.
const MAX_RECLAIM_ROUNDS: usize = 4;

fn enospc(msg: impl Into<String>) -> CoreError {
    CoreError::Io(std::io::Error::new(
        std::io::ErrorKind::StorageFull,
        msg.into(),
    ))
}

/// One journal-admission pass of a request, under the volume write lock.
pub(super) enum Admission {
    /// The request fits; [`Engine::journal_request`] returns it once the
    /// records are appended.
    Admit,
    /// A write over a bound holds or awaits the reclaim gate (or, for a write
    /// over a bound itself, anyone does): release the volume lock, wait for
    /// the gate ([`ReclaimTicket::wait`]), then retry.
    Queue,
    /// Over the journal or overlay bound while holding the reclaim gate, and
    /// the journal is synced: release the volume lock, checkpoint, retry.
    Reclaim,
}

/// A write's place in the inline-reclaim queue
/// ([`EngineInner::reclaim_gate`]). A write over a bound marks its ticket
/// reclaiming under the volume write lock, so every later admission sees it.
/// Dropping the ticket (the write appended, failed, or its task was dropped)
/// releases the gate and then leaves the reclaimer count.
pub(super) struct ReclaimTicket {
    inner: Arc<EngineInner>,
    gate: Option<OwnedMutexGuard<()>>,
    /// Counted in [`EngineInner::reclaimers`].
    reclaiming: bool,
}

impl ReclaimTicket {
    /// Join the queue; the caller holds the volume write lock.
    fn join(inner: &Arc<EngineInner>) -> Self {
        Self {
            inner: inner.clone(),
            gate: None,
            reclaiming: false,
        }
    }

    /// Count this write as one over a bound, so later writes queue behind
    /// it; the caller holds the volume write lock.
    fn mark_reclaiming(&mut self) {
        if !self.reclaiming {
            self.reclaiming = true;
            self.inner.reclaimers.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn holds_gate(&self) -> bool {
        self.gate.is_some()
    }

    /// Take the gate if it is free, without waiting. A free gate is never
    /// taken past a queued waiter: the async mutex hands a released gate to
    /// its oldest waiter directly.
    fn try_enter(&mut self) -> bool {
        if self.gate.is_none() {
            self.gate = self.inner.reclaim_gate.clone().try_lock_owned().ok();
        }
        self.holds_gate()
    }

    /// Wait for the gate in FIFO order. Never called with the volume lock
    /// held: the holder needs it to reclaim and append.
    pub(super) async fn wait(&mut self) {
        if self.gate.is_none() {
            self.gate = Some(self.inner.reclaim_gate.clone().lock_owned().await);
        }
    }
}

impl Drop for ReclaimTicket {
    fn drop(&mut self) {
        drop(self.gate.take());
        if self.reclaiming {
            self.inner.reclaimers.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl Engine {
    /// Admit a request charged `cost` plaintext bytes (SPEC §30). The permit
    /// is shared with the storage tasks that keep it past a cancelled caller.
    pub(super) async fn admit(&self, cost: u64) -> Result<Arc<DualPermit>, CoreError> {
        Ok(Arc::new(self.inner.admission.acquire(cost).await?))
    }

    /// Journal admission for one request (SPEC §30 "journal queue"; review
    /// M-004): emergency free-space reserve and the hard journal limit with
    /// inline reclaim. The pending-bytes barrier is enforced before each
    /// record in `journal_request`, including inside a multi-unit request.
    ///
    /// The unsynced tail never includes a roll's segment header (a roll
    /// syncs both the sealed segment and the new header immediately). The
    /// hard limit bounds the on-disk *total*, which counts those headers,
    /// so it is checked against the
    /// exact append footprint (records + any new segment headers), recomputed
    /// after reclaim because reclaim can change the active segment (R08).
    ///
    /// A request over the journal or overlay bound reclaims only while it
    /// holds the reclaim gate, and every other write queues behind the gate
    /// while a write over a bound holds or awaits it ([`Admission::Queue`]).
    /// Without the gate, writers that took the volume lock between a reclaim
    /// and its retry appended into the space it freed, and a write could
    /// exhaust its rounds with ENOSPC although the bound was reclaimable
    /// throughout. With it, nothing is appended between the holder's journal
    /// sync and its retry, so the checkpoint in between covers every
    /// appended record. Writes that only queued behind a reclaimer pass the
    /// gate in turn; a new write within its bounds does not queue behind
    /// them once no write over a bound remains.
    ///
    /// A request that still does not fit after its own reclaim is refused
    /// only when nothing more can be reclaimed, i.e. a checkpoint covers
    /// every appended record (`durable == appended` proves nothing, BUG-089).
    /// Should a reclaim ever leave newer records, a further round is taken,
    /// up to [`MAX_RECLAIM_ROUNDS`].
    pub(super) fn admit_journal(
        &self,
        volume: &mut Volume,
        batch: &JournalBatch,
        ticket: &mut Option<ReclaimTicket>,
        reclaims: usize,
    ) -> Result<Admission, CoreError> {
        // Appending while another write reclaims (or waits to) would take the
        // space its checkpoint frees: queue behind it instead.
        if !ticket.as_ref().is_some_and(ReclaimTicket::holds_gate)
            && self.inner.reclaimers.load(Ordering::SeqCst) > 0
            && !self.enter_reclaim_gate(ticket, false)
        {
            return Ok(Admission::Queue);
        }
        let policy = &self.inner.policy;
        // Both checks run under this volume lock. A pass after reclaim
        // computes a fresh projection against the new active segment.
        let append_footprint = volume.journal_append_footprint(
            batch
                .records()
                .map(|(_, len)| volume.journal_record_len(len)),
        );
        if policy.emergency_reserve_bytes > 0 {
            // A recent observation cannot authorize a new write: another
            // filesystem user or an earlier operation may have consumed the
            // space. This remains a threshold check, not a physical reservation.
            // Tombstones carry no payload and their checkpoint writes no slot
            // data, so they need no checkpoint headroom: discard is how the
            // workload gives space back and must work inside it (R5-011).
            let headroom = if matches!(batch, JournalBatch::Discards(_)) {
                0
            } else {
                policy.low_space_checkpoint_bytes
            };
            let refusals = &self.inner.refusals;
            let reserved = policy
                .emergency_reserve_bytes
                .checked_add(headroom)
                .ok_or_else(|| {
                    refusals.reserve.fetch_add(1, Ordering::Relaxed);
                    enospc(format!(
                        "emergency reserve {} plus checkpoint headroom {} exceeds free-space accounting range",
                        policy.emergency_reserve_bytes, policy.low_space_checkpoint_bytes
                    ))
                })?;
            let required = reserved.checked_add(append_footprint).ok_or_else(|| {
                refusals.reserve.fetch_add(1, Ordering::Relaxed);
                enospc(format!(
                    "reserves {reserved} plus journal append footprint {append_footprint} exceeds free-space accounting range"
                ))
            })?;
            let free = match self.inner.fresh_free_bytes() {
                Ok(Some(free)) => free,
                unknown => {
                    refusals.space_unknown.fetch_add(1, Ordering::Relaxed);
                    let why = match unknown {
                        Err(error) => format!("free-space query failed: {error}"),
                        Ok(_) => "the backing reports no free-space reading".to_string(),
                    };
                    return Err(enospc(format!(
                        "backing free space unavailable while emergency reserve is enabled: {why}"
                    )));
                }
            };
            if free < required {
                refusals.reserve.fetch_add(1, Ordering::Relaxed);
                // The refusal stays side-effect free, but a checkpoint may
                // delete covered segments and punch pending trims: wake the
                // worker instead of waiting for its interval, since its own
                // low-space trigger sits below this requirement (BUG-106).
                self.inner.scheduler.space_refused();
                return Err(enospc(format!(
                    "backing free space {free} below required {required} bytes (emergency reserve {} + checkpoint headroom {headroom} + journal append footprint {append_footprint})",
                    policy.emergency_reserve_bytes
                )));
            }
        }
        let over_overlay = self.inner.would_exceed_overlay_limit(volume, batch);
        let over_journal = volume
            .journal_total_bytes()
            .saturating_add(append_footprint)
            > policy.journal_max_bytes;
        if !over_overlay && !over_journal {
            return Ok(Admission::Admit);
        }
        // Counted before the gate is tried, under this volume lock: from here
        // until this write has appended, every other write queues.
        if !self.enter_reclaim_gate(ticket, true) {
            return Ok(Admission::Queue);
        }
        let exhausted = reclaims > 0
            && (reclaims >= MAX_RECLAIM_ROUNDS
                || volume.checkpoint_sequence() >= volume.journal_appended_sequence());
        if exhausted {
            let refusals = &self.inner.refusals;
            return Err(if over_overlay {
                refusals.overlay_limit.fetch_add(1, Ordering::Relaxed);
                enospc(format!(
                    "overlay at its limit ({} bytes / {} units held, limits {} bytes / {} \
                     units) and cannot be reclaimed",
                    volume.overlay_bytes(),
                    volume.overlay_len(),
                    self.inner.max_overlay_bytes,
                    self.inner.max_overlay_entries
                ))
            } else {
                refusals.journal_limit.fetch_add(1, Ordering::Relaxed);
                enospc(format!(
                    "journal at hard limit {} bytes and cannot be reclaimed",
                    policy.journal_max_bytes
                ))
            });
        }
        // Everything sealed becomes reclaimable once it is durable, and the
        // overlay retires what a checkpoint applies. The caller drops volume
        // before acquiring the checkpoint gate, then repeats admission
        // against current space and footprint.
        self.inner.sync_journal_unnoted(volume)?;
        Ok(Admission::Reclaim)
    }

    /// Join the reclaim queue (once; `reclaiming` for a write over a bound)
    /// and take its gate if that is possible without waiting; the caller
    /// holds the volume write lock. `false`: another write holds or awaits
    /// the gate, so this one must queue.
    fn enter_reclaim_gate(&self, ticket: &mut Option<ReclaimTicket>, reclaiming: bool) -> bool {
        let ticket = ticket.get_or_insert_with(|| ReclaimTicket::join(&self.inner));
        if reclaiming {
            ticket.mark_reclaiming();
        }
        ticket.try_enter()
    }
}

impl EngineInner {
    fn would_exceed_overlay_limit(&self, volume: &Volume, batch: &JournalBatch) -> bool {
        if self.max_overlay_entries == 0 && self.max_overlay_bytes == 0 {
            return false;
        }
        let entries = volume.overlay_len() as u64;
        let bytes = volume
            .overlay_bytes()
            .max(volume.overlay_latest_bytes().saturating_mul(2));
        // A journal sync (including a segment roll within the batch) can
        // promote each latest version to a second, durable charge.
        let exceeds = |new_entries: u64, growth: u64| {
            (self.max_overlay_entries > 0
                && entries.saturating_add(new_entries) > self.max_overlay_entries)
                || (self.max_overlay_bytes > 0
                    && bytes.saturating_add(growth.saturating_mul(2)) > self.max_overlay_bytes)
        };
        // Skip overlay lookups while even a wholly new batch would fit.
        let (records, payload) = batch
            .records()
            .fold((0, 0), |(n, sum), (_, len)| (n + 1, sum + len as u64));
        if !exceeds(records, payload) {
            return false;
        }
        let mut new_entries = 0;
        let mut growth = 0;
        for (unit, len) in batch.records() {
            let previous = volume.overlay_ciphertext_len(unit);
            new_entries += u64::from(previous.is_none());
            // Never spend space from a later shrinking overwrite. Every
            // prefix must fit even if an append fails partway through.
            growth += len.saturating_sub(previous.unwrap_or(0)) as u64;
        }
        exceeds(new_entries, growth)
    }
}

#[cfg(test)]
mod reclaim_gate_tests {
    use super::*;
    use crate::engine::{CheckpointPolicy, EngineLimits, EngineOptions, RECORD_SCANS};
    use maki_format::geometry::Geometry;
    use maki_format::{init, superblock::Superblock};
    use maki_test_support::{CrashableBacking, FakeCryptoProvider};
    use std::time::Duration;

    const UNIT: u64 = 1024;
    /// Bounds a hang, not a timing assertion: every awaited step finishes
    /// at once unless a write waits for a ticket the test holds.
    const HANG: Duration = Duration::from_secs(10);

    #[tokio::test]
    async fn perf_145_reserve_and_hard_limit_share_one_projection_per_pass() {
        // With both overlay bounds disabled only journal projection needs
        // the record iterator, even when both free-space checks run.
        let engine = engine_with_reserve(0, 1).await;
        let batches = [
            JournalBatch::Writes(
                (0..3)
                    .map(|unit| maki_crypto::CiphertextUnit {
                        unit_index: unit,
                        data: vec![1; 768],
                    })
                    .collect(),
            ),
            JournalBatch::discards(0, 3),
        ];
        for batch in batches {
            RECORD_SCANS.set(0);
            for pass in 1..=2 {
                let mut volume = engine.inner.write_volume().await.unwrap();
                assert!(matches!(
                    engine
                        .admit_journal(&mut volume, &batch, &mut None, pass - 1)
                        .unwrap(),
                    Admission::Admit
                ));
                assert_eq!(RECORD_SCANS.get(), pass);
            }
        }
    }

    #[tokio::test]
    async fn review_half_of_an_odd_overlay_limit_is_rounded_up() {
        let engine = engine(3).await;
        // The helper stops the worker so we can inspect its decision directly.
        engine.write(0, &[1; UNIT as usize], false).await.unwrap();
        let below = {
            let volume = engine.inner.volume.read().await;
            assert_eq!(volume.overlay_len(), 1);
            engine.inner.overlay_above_watermark(&volume)
        };
        engine
            .write(UNIT, &[2; UNIT as usize], false)
            .await
            .unwrap();
        let volume = engine.inner.volume.read().await;
        assert_eq!(volume.overlay_len(), 2);
        let above = engine.inner.overlay_above_watermark(&volume);
        assert_eq!((below, above), (false, true));
    }

    async fn engine(max_overlay_entries: u64) -> Engine {
        engine_with_reserve(max_overlay_entries, 0).await
    }

    async fn engine_with_reserve(max_overlay_entries: u64, emergency_reserve_bytes: u64) -> Engine {
        let backing = Arc::new(CrashableBacking::new());
        backing.set_free_bytes(Some(u64::MAX));
        init::create_volume(
            backing.as_ref(),
            Superblock {
                generation: 0,
                volume_uuid: uuid::Uuid::from_u128(0x6A7E),
                provider_type: "fake".into(),
                crypto_compatibility_id: "test-profile-v1".into(),
                key_identity: "k".into(),
                geometry: Geometry::compute(
                    512,
                    UNIT as u32,
                    512,
                    UNIT as u32 + 8,
                    64 * UNIT,
                    8 * UNIT,
                )
                .unwrap(),
                format_version: 1,
                created_unix: 0,
            },
        )
        .unwrap();
        let engine = Engine::attach(
            backing,
            Arc::new(FakeCryptoProvider::new(UNIT as u32)),
            EngineOptions {
                limits: EngineLimits {
                    max_active_callbacks: 64,
                    max_plaintext_bytes: 1 << 20,
                    max_request_bytes: 8 * UNIT,
                    max_overlay_bytes: 0,
                    max_overlay_entries,
                },
                checkpoint: CheckpointPolicy {
                    emergency_reserve_bytes,
                    low_space_checkpoint_bytes: 0,
                    interval: Duration::from_secs(3600),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();
        // Only inline reclaim may checkpoint.
        engine.stop_checkpoint_worker().await;
        engine
    }

    /// A ticket holding the gate, as a write has it between taking the gate
    /// and appending; the gate's waiters count from here.
    async fn hold_gate(engine: &Engine, reclaiming: bool) -> ReclaimTicket {
        let _volume = engine.inner.write_volume().await.unwrap();
        let mut ticket = ReclaimTicket::join(&engine.inner);
        if reclaiming {
            ticket.mark_reclaiming();
        }
        assert!(ticket.try_enter());
        ticket
    }

    /// Wait until one more write than the holder waits for the gate: its
    /// `lock_owned` future keeps a clone of the gate.
    async fn until_a_write_waits_for_the_gate(engine: &Engine) {
        tokio::time::timeout(HANG, async {
            while Arc::strong_count(&engine.inner.reclaim_gate) < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("no write waited for the gate");
    }

    /// A write that only queued behind a reclaim (a follower) and now holds
    /// the gate on its way to append reclaims nothing: a write within every
    /// bound appends without waiting for it, so the queue does not sustain
    /// itself among closed-loop writers after the reclaim ended.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_write_within_its_bounds_does_not_queue_behind_a_follower() {
        let engine = engine(0).await;
        let follower = hold_gate(&engine, false).await;
        tokio::time::timeout(HANG, engine.write(0, &[7; UNIT as usize], false))
            .await
            .expect("a write within its bounds queued behind a follower")
            .unwrap();
        drop(follower);
        assert_eq!(
            engine.read(0, UNIT as usize).await.unwrap(),
            vec![7; UNIT as usize]
        );
        assert_eq!(engine.inner.reclaimers.load(Ordering::SeqCst), 0);
    }

    /// The space a reclaim frees stays its own: while a write over a bound
    /// holds the gate, every other write queues behind it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_write_queues_behind_a_reclaiming_write() {
        let engine = engine(0).await;
        let reclaimer = hold_gate(&engine, true).await;
        let write = tokio::spawn({
            let engine = engine.clone();
            async move { engine.write(0, &[7; UNIT as usize], false).await }
        });
        until_a_write_waits_for_the_gate(&engine).await;
        assert!(!write.is_finished(), "a write appended past a reclaim");
        drop(reclaimer);
        tokio::time::timeout(HANG, write)
            .await
            .expect("the queued write did not resume")
            .unwrap()
            .unwrap();
        assert_eq!(engine.inner.reclaimers.load(Ordering::SeqCst), 0);
    }

    /// A write over a bound that finds the gate taken by a follower waits for
    /// it as a reclaimer, so later writes queue behind it, and leaves the
    /// count once it has reclaimed and appended.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_write_over_a_bound_waits_for_the_gate_as_a_reclaimer() {
        let engine = engine(2).await;
        engine
            .write(0, &[1; 2 * UNIT as usize], false)
            .await
            .unwrap();
        let follower = hold_gate(&engine, false).await;
        let over = tokio::spawn({
            let engine = engine.clone();
            async move { engine.write(2 * UNIT, &[3; UNIT as usize], false).await }
        });
        until_a_write_waits_for_the_gate(&engine).await;
        assert_eq!(engine.inner.reclaimers.load(Ordering::SeqCst), 1);
        let behind = tokio::spawn({
            let engine = engine.clone();
            async move { engine.write(0, &[2; UNIT as usize], false).await }
        });
        tokio::time::timeout(HANG, async {
            while Arc::strong_count(&engine.inner.reclaim_gate) < 4 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a write did not queue behind a waiting reclaimer");
        assert!(!behind.is_finished() && !over.is_finished());
        drop(follower);
        for write in [over, behind] {
            tokio::time::timeout(HANG, write)
                .await
                .expect("a queued write did not resume")
                .unwrap()
                .unwrap();
        }
        assert_eq!(engine.inner.reclaimers.load(Ordering::SeqCst), 0);
        assert_eq!(
            engine.read(0, 3 * UNIT as usize).await.unwrap(),
            [
                vec![2; UNIT as usize],
                vec![1; UNIT as usize],
                vec![3; UNIT as usize]
            ]
            .concat()
        );
    }
}
