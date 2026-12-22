//! The ciphertext-level volume: journal + overlay + slot store + checkpoint
//! (SPEC §23–§27). Phase 4's engine layers crypto, RMW, and per-unit
//! concurrency on top of this.
//!
//! Overlay/journal ordering rule: the overlay's durable boundary is advanced
//! (`promote`) after *every* journal operation that can move
//! `durable_sequence` — including an automatic segment roll inside `append`
//! — and always *before* a newer version of a unit is published. Publishing
//! first would supersede a version that just became durable, and a
//! checkpoint at that boundary would then delete its journal segment without
//! ever copying it into a slot.

use std::borrow::Cow;
use std::sync::Arc;

use maki_backing::{Backing, Barrier, VolumeLock};
use maki_format::ab::AbStore;
use maki_format::canary::KeyCanary;
use maki_format::checkpoint::{CheckpointState, CHECKPOINT_STATE_A, CHECKPOINT_STATE_B};
use maki_format::layout;
use maki_format::superblock::Superblock;

use crate::error::CoreError;
use crate::fp;
use crate::journal::{effective_segment_size, JournalWriter};
use crate::overlay::Overlay;
use crate::recovery::{recover_bounded, Recovered, RecoveryError, RecoveryProgress};
use crate::store::{CheckpointSlotPlan, SlotScan, SlotStore};

#[derive(Debug, Clone)]
pub struct VolumeOptions {
    pub journal_segment_size: u64,
}

impl Default for VolumeOptions {
    fn default() -> Self {
        Self {
            journal_segment_size: 256 << 20,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DiscardProbe {
    Unwritten,
    Written,
    Unreadable,
}

pub struct Volume {
    backing: Arc<dyn Backing>,
    _lock: Box<dyn VolumeLock>,
    superblock: Superblock,
    journal: JournalWriter,
    store: SlotStore,
    overlay: Overlay,
    /// Set while a [`PreparedCheckpoint`] of this volume exists. Its slot
    /// writes run without the volume lock and nothing undoes them, so a
    /// second plan prepared meanwhile could publish a newer version of a
    /// unit whose older bytes the first plan then writes over in place.
    /// The engine's checkpoint gate keeps plans apart; this flag makes
    /// `prepare_checkpoint` refuse an overlap instead of relying on it.
    checkpoint_plan: Arc<std::sync::atomic::AtomicBool>,
    /// Framed bytes appended above the published checkpoint, including pending records.
    uncheckpointed_record_bytes: u64,
    ck_ab: AbStore,
    ck_state: CheckpointState,
    /// Checkpoint state can be durable before journal deletion/fsync,
    /// overlay retirement and the last barrier finish. Keep retry work after
    /// its horizon advances.
    checkpoint_cleanup_pending: bool,
    /// The key canary this volume's attach made durable, both copies and
    /// their directory, once a check has restored or established it: a
    /// later check that loads this exact record (several endpoints, then
    /// the engine) has nothing left to restore. Endpoint revalidation
    /// observes the record even when the engine publishes it after the
    /// initial endpoint probes, without retaining the volume lock.
    key_canary_durable: Arc<parking_lot::Mutex<Option<Arc<KeyCanary>>>>,
    /// Physical reclamation attempts (a checkpoint's own punch or a scan
    /// batch) that failed since attach.
    reclamation_failures: u64,
    /// A reclamation attempt failed and the scan has not yet released
    /// every discarded slot since: further failures are logged at debug
    /// level, and the scan catching up is logged once.
    reclamation_failing: bool,
}

/// A fixed checkpoint horizon whose slot destinations have been captured
/// under the volume lock. Its fields are private so only `Volume` can finish
/// a plan it prepared.
pub(crate) struct PreparedCheckpoint {
    outstanding: OutstandingPlan,
    base_checkpoint: u64,
    horizon: u64,
    durable_record_bytes: u64,
    allow_discard: bool,
    items: Vec<(u64, Arc<crate::overlay::OverlayVersion>)>,
    slots: CheckpointSlotPlan,
    backing: Arc<dyn Backing>,
}

pub(crate) struct CompletedCheckpoint(PreparedCheckpoint);

/// Marks its volume's checkpoint plan outstanding until the plan is
/// dropped: finished, refused, failed in `execute` or abandoned alike.
struct OutstandingPlan(Arc<std::sync::atomic::AtomicBool>);

impl Drop for OutstandingPlan {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

impl PreparedCheckpoint {
    /// Write and sync only immutable slot data. Allocation metadata,
    /// checkpoint state, journal reclamation, and overlay retirement remain
    /// for `Volume::finish_checkpoint` under the volume lock.
    pub(crate) fn execute(self) -> Result<CompletedCheckpoint, CoreError> {
        // One barrier for all of them, and of their own: left to the one of
        // the metadata that names them, they would be written while nobody
        // can use the volume.
        let backing = self.backing.clone();
        let barrier = backing.begin_barrier();
        let mut slot_index = 0;
        for (_, version) in &self.items {
            if self.allow_discard && version.ciphertext.is_empty() {
                continue;
            }
            fp("checkpoint.slot_write")?;
            self.slots
                .write(slot_index, version.sequence, &version.ciphertext)?;
            slot_index += 1;
        }
        self.slots.sync_shards()?;
        barrier.finish()?;
        self.slots.validate_reservation_barriers()?;
        Ok(CompletedCheckpoint(self))
    }
}

impl Volume {
    /// Run recovery (SPEC §27) and return a ready volume.
    pub fn recover(
        backing: Arc<dyn Backing>,
        options: VolumeOptions,
    ) -> Result<Self, RecoveryError> {
        Self::recover_with_progress(backing, options, &|| {})
    }

    /// Like [`Self::recover`], observing completed recovery work. Progress is
    /// not a persistent replay cursor or evidence that the volume is ready;
    /// the observer must return promptly and is not retained after attach.
    pub fn recover_with_progress(
        backing: Arc<dyn Backing>,
        options: VolumeOptions,
        progress: &RecoveryProgress<'_>,
    ) -> Result<Self, RecoveryError> {
        let segment_size = effective_segment_size(options.journal_segment_size);
        // Everything recovery accepts and repairs is durable before anybody
        // has the volume.
        let own = backing.clone();
        let barrier = own.begin_barrier();
        let Recovered {
            lock,
            superblock,
            mut store,
            checkpoint_state,
            durable_sequence,
            durable_proof,
            next_segment_index,
            segments,
            replay,
        } = recover_bounded(&backing, segment_size, progress)?;

        let mut journal = JournalWriter::resume(
            backing.clone(),
            superblock.volume_uuid,
            segment_size,
            durable_sequence,
            next_segment_index,
            segments,
            durable_proof,
        );
        journal.allow_covered_holes_below(checkpoint_state.checkpoint_sequence);

        // Bounded recovery checkpoints every surviving record before it
        // returns, so attach normally receives an empty replay. Keep this
        // construction for the public/full-replay recovery contract and as
        // a defensive invariant if another recovery mode is added.
        store.schedule_reclamation();
        let mut volume = Self {
            backing,
            _lock: lock,
            superblock,
            journal,
            store,
            overlay: Overlay::new(),
            checkpoint_plan: Arc::default(),
            uncheckpointed_record_bytes: 0,
            ck_ab: AbStore::new(CHECKPOINT_STATE_A, CHECKPOINT_STATE_B),
            ck_state: checkpoint_state,
            checkpoint_cleanup_pending: false,
            key_canary_durable: Arc::default(),
            reclamation_failures: 0,
            reclamation_failing: false,
        };
        // Replayed records are durable already; the overlay learns the
        // boundary once, after all of them are published.
        for record in replay {
            volume.publish_unchecked(record.unit_index, record.sequence, record.payload);
        }
        volume.overlay.promote(durable_sequence);
        volume.sanitize();
        barrier.finish()?;
        Ok(volume)
    }

    /// Whether `canary` is the record a canary check of this volume has
    /// already made durable ([`Self::note_key_canary_durable`]).
    pub(crate) fn key_canary_is_durable(&self, canary: &KeyCanary) -> bool {
        self.key_canary_durable.lock().as_deref() == Some(canary)
    }

    /// Remember `canary`, whose copies and directory entries were just
    /// stored and synced.
    pub(crate) fn note_key_canary_durable(&self, canary: KeyCanary) {
        *self.key_canary_durable.lock() = Some(Arc::new(canary));
    }

    /// Observe the canary made durable by this attach, including a later
    /// publication by the engine after a deferred single-endpoint probe.
    /// The reader retains only the record, never the backing or its lock.
    pub fn durable_canary_reader(
        &self,
    ) -> impl Fn() -> Option<Arc<KeyCanary>> + Send + Sync + 'static {
        let current = self.key_canary_durable.clone();
        move || current.lock().clone()
    }

    pub fn backing(&self) -> &Arc<dyn Backing> {
        &self.backing
    }

    pub fn superblock(&self) -> &Superblock {
        &self.superblock
    }

    pub fn checkpoint_sequence(&self) -> u64 {
        self.ck_state.checkpoint_sequence
    }

    /// Durable journal record bytes above the published checkpoint. Each
    /// record includes its framing, including a header-only discard.
    pub fn checkpoint_lag_bytes(&self) -> u64 {
        self.uncheckpointed_record_bytes - self.journal.pending_bytes()
    }

    /// Append one record, then promote the overlay to whatever durable
    /// boundary the journal now reports, whether the append succeeded or
    /// not: an automatic roll inside it seals and syncs the previous
    /// segment first. A version published before that promotion supersedes
    /// a just-durable older version of its unit, and a checkpoint at the new
    /// boundary then deletes the only copy of an acknowledged write (M-002).
    /// Every journal append of the volume goes through here.
    fn append_record(&mut self, unit: u64, payload: &[u8]) -> Result<u64, CoreError> {
        let appended = self.journal.append(unit, payload);
        self.overlay.promote(self.journal.durable_sequence());
        appended
    }

    /// Publish a record the journal has just accepted. The overlay must
    /// already have been promoted to the journal's durable boundary (see
    /// [`Self::append_record`]); debug builds check it.
    fn publish_record(&mut self, unit: u64, sequence: u64, payload: Vec<u8>) {
        debug_assert!(
            self.overlay.durable_boundary() == self.journal.durable_sequence(),
            "volume sanitizer: publishing over durable boundary {} with the overlay promoted \
             only to {}",
            self.journal.durable_sequence(),
            self.overlay.durable_boundary()
        );
        self.publish_unchecked(unit, sequence, payload);
    }

    /// [`Self::publish_record`] without the boundary check, for recovery's
    /// replay, which promotes once after publishing every durable record.
    fn publish_unchecked(&mut self, unit: u64, sequence: u64, payload: Vec<u8>) {
        self.uncheckpointed_record_bytes += self.journal_record_len(payload.len());
        self.overlay.publish_after_barrier(unit, sequence, payload);
    }

    /// Append one record and publish it to the overlay; with `fua`, make it
    /// durable and verify that before returning (SPEC §24). The record is
    /// in the journal once the append succeeds, so it is published before
    /// the FUA sync: a later barrier (or recovery) would surface it anyway,
    /// and a sync failure must never leave the live view behind the on-disk
    /// journal. `what` prefixes the verification error.
    fn append_published(
        &mut self,
        unit: u64,
        payload: Vec<u8>,
        fua: bool,
        what: &str,
    ) -> Result<u64, CoreError> {
        // Promotes before the publication below (M-002).
        let sequence = self.append_record(unit, &payload)?;
        self.publish_record(unit, sequence, payload);
        self.overlay.promote(self.journal.durable_sequence());
        if fua {
            self.verify_fua(sequence, what)?;
        }
        Ok(sequence)
    }

    /// Sync the journal, then promote the overlay to whatever durable
    /// boundary the journal now reports, whether the sync succeeded or not,
    /// and return the sync's result.
    fn sync_and_promote(&mut self) -> Result<u64, CoreError> {
        let sync = self.journal.sync();
        self.overlay.promote(self.journal.durable_sequence());
        sync
    }

    /// The FUA barrier of a request whose record is `sequence`: sync and
    /// refuse unless the durable boundary now covers the record.
    fn verify_fua(&mut self, sequence: u64, what: &str) -> Result<(), CoreError> {
        let durable = self.sync_and_promote()?;
        if durable < sequence {
            return Err(CoreError::Durability(format!(
                "{what}FUA verify failed: durable {durable} < sequence {sequence}"
            )));
        }
        Ok(())
    }

    pub fn journal_durable_sequence(&self) -> u64 {
        self.journal.durable_sequence()
    }

    pub fn journal_appended_sequence(&self) -> u64 {
        self.journal.appended_sequence()
    }

    pub fn journal_pending_bytes(&self) -> u64 {
        self.journal.pending_bytes()
    }

    /// A journal barrier failed (its sync, or the tail truncation or rewrite
    /// before it) and no barrier has succeeded since: none can until the
    /// journal is repaired and synced (F01).
    pub fn journal_writeback_uncertain(&self) -> bool {
        self.journal.writeback_uncertain()
    }

    /// Journal barriers that failed since attach, at any step.
    pub fn journal_sync_failures(&self) -> u64 {
        self.journal.sync_failures()
    }

    /// Bytes of journal on disk (all segments).
    pub fn journal_total_bytes(&self) -> u64 {
        self.journal.total_bytes()
    }

    /// The physical record length this volume will append for a payload.
    pub fn journal_record_len(&self, payload_len: usize) -> u64 {
        self.journal.record_len(payload_len)
    }

    /// Exact bytes appending records of the given on-disk lengths would add
    /// to [`Self::journal_total_bytes`], including any new segment headers a roll
    /// creates (review R08). Journal admission uses this so the hard limit
    /// accounts for rolls, not only record payloads.
    pub fn journal_append_footprint(&self, record_lens: impl IntoIterator<Item = u64>) -> u64 {
        self.journal.append_footprint(record_lens)
    }

    pub fn journal_segment_count(&self) -> usize {
        self.journal.segment_count()
    }

    /// Sealed journal segments on disk: what a checkpoint can delete (the
    /// active segment is never deleted).
    pub fn journal_sealed_segment_count(&self) -> usize {
        self.journal.sealed_segment_count()
    }

    /// Sealed segments the checkpoint already covers but that are still on
    /// disk (reclaimable by any checkpoint, even one with nothing new).
    pub fn journal_covered_segment_count(&self) -> usize {
        self.journal
            .covered_segment_count(self.ck_state.checkpoint_sequence)
    }

    pub fn journal_active_segment_path(&self) -> Option<String> {
        self.journal
            .active_segment_index()
            .map(layout::journal_segment)
    }

    /// Path of the first segment holding records newer than the checkpoint.
    pub fn journal_first_uncheckpointed_segment_path(&self) -> Option<String> {
        self.journal
            .first_uncovered_segment_index(self.ck_state.checkpoint_sequence)
            .map(layout::journal_segment)
    }

    pub fn overlay_len(&self) -> usize {
        self.overlay.len()
    }

    pub fn overlay_bytes(&self) -> u64 {
        self.overlay.bytes()
    }

    /// Sum of the overlay's latest versions; `2 *` this is the overlay's
    /// eventual charge once every version has a durable copy (R4-005).
    pub fn overlay_latest_bytes(&self) -> u64 {
        self.overlay.latest_bytes()
    }

    pub(crate) fn overlay_ciphertext_len(&self, unit: u64) -> Option<usize> {
        self.overlay
            .get(unit)
            .map(|version| version.ciphertext.len())
    }

    pub fn supports_discard(&self) -> bool {
        self.store.supports_discard()
    }

    /// Refuse service when an independent freshness authority no longer
    /// names this backing session. This must also guard in-memory overlay and
    /// plaintext-cache paths, which otherwise perform no backing read.
    pub fn check_freshness(&self) -> Result<(), CoreError> {
        self.backing.check_freshness()?;
        Ok(())
    }

    /// A reclamation scan (after recovery, or after a TRIM behind a running
    /// scan) still has discarded slots to visit and runs with the next
    /// checkpoints.
    pub fn has_pending_reclamation(&self) -> bool {
        self.store.has_pending_reclamation()
    }

    /// A reclamation scan failed to release some discarded slots and waits
    /// out the backoff (one checkpoint interval) before it tries again.
    pub fn has_deferred_reclamation(&self) -> bool {
        self.store.has_deferred_reclamation()
    }

    /// Physical reclamation attempts that failed since attach.
    pub fn reclamation_failures(&self) -> u64 {
        self.reclamation_failures
    }

    /// The backing answered a hole punch with "unsupported" since attach:
    /// discards complete logically but release no space.
    pub fn hole_punch_unsupported(&self) -> bool {
        self.store.punch_unsupported()
    }

    /// Count and log the outcome of a reclamation attempt. A punch that
    /// keeps failing fails every pass that holds a discarded slot: warn when
    /// failures start, log the rest at debug level, and log once when the
    /// scan has caught up again, so the log shows changes, not repetitions.
    fn note_reclamation(&mut self, result: Result<(), CoreError>) {
        match result {
            Err(error) => {
                self.reclamation_failures += 1;
                if self.reclamation_failing {
                    tracing::debug!("checkpoint: slot reclamation deferred: {error}");
                } else {
                    self.reclamation_failing = true;
                    tracing::warn!("checkpoint: slot reclamation deferred: {error}");
                }
            }
            Ok(()) => {
                if self.reclamation_failing
                    && !self.store.has_pending_reclamation()
                    && !self.store.has_deferred_reclamation()
                {
                    self.reclamation_failing = false;
                    tracing::info!(
                        "checkpoint: slot reclamation caught up after {} failed attempts since \
                         attach",
                        self.reclamation_failures
                    );
                }
            }
        }
    }

    pub(crate) fn has_pending_metadata_repairs(&self) -> bool {
        self.store.has_pending_repairs()
    }

    pub(crate) fn has_pending_checkpoint_cleanup(&self) -> bool {
        self.checkpoint_cleanup_pending
    }

    /// True when no write has ever been acknowledged or applied: no
    /// checkpoint, no journal records, no shard. Used by the attach layer to
    /// decide whether binding a crypto identity to the volume is safe.
    pub fn is_pristine(&self) -> bool {
        self.ck_state.checkpoint_sequence == 0
            && self.journal.durable_sequence() == 0
            && self.journal.appended_sequence() == 0
            && self.overlay.is_empty()
            && self.store.shard_count() == 0
    }

    /// Some unit that currently holds ciphertext (overlay first, then the
    /// slots), for key probing on volumes without a canary.
    pub fn first_ciphertext_unit(&self) -> Result<Option<(u64, Vec<u8>)>, CoreError> {
        let overlay_unit = if self.supports_discard() {
            self.overlay.first_nonempty_unit()
        } else {
            self.overlay.first_unit()
        };
        if let Some(unit) = overlay_unit {
            return Ok(self.read_ct(unit)?.map(|(_, data)| (unit, data)));
        }
        // A live overlay tombstone can hide the first stored allocation.
        // Keep searching without checkpointing or changing the volume.
        // If both valid allocation maps lag behind the slot data, the normal
        // read path can still serve an unlisted slot. Probe those last.
        // A damaged slot (`Corrupt`: an invalid or foreign header, a CRC
        // mismatch, a slot beyond the end of a truncated file) is no probe
        // unit: it reads EIO either way, and any authenticated decrypt of
        // another unit proves the key just as well. I/O and freshness
        // errors still end the search.
        let mut scan = SlotScan::default();
        let mut skipped = 0u64;
        let mut found = None;
        for unit in self
            .store
            .allocated_units()
            .chain(self.store.unlisted_units())
        {
            self.check_freshness()?;
            // Any remaining overlay entry is a tombstone hiding the slot.
            if self.overlay.get(unit).is_some() {
                continue;
            }
            let read = self
                .store
                .scan_slot_header(unit, &mut scan)
                .and_then(|header| {
                    header
                        .map(|header| self.store.read_ciphertext(&header))
                        .transpose()
                });
            match read {
                Ok(Some(data)) => {
                    found = Some((unit, data));
                    break;
                }
                Ok(None) => {}
                Err(CoreError::Corrupt(_)) => skipped += 1,
                Err(error) => return Err(error),
            }
        }
        if skipped > 0 {
            tracing::warn!(
                skipped,
                probe_unit = found.as_ref().map(|(unit, _)| *unit),
                "key probe skipped damaged slots while searching for stored ciphertext"
            );
        }
        Ok(found)
    }

    /// Journal a ciphertext write; publish to the overlay on success.
    /// With `fua`, the record is made durable and verified before returning
    /// (SPEC §24).
    pub fn write_ct(&mut self, unit: u64, ciphertext: &[u8], fua: bool) -> Result<u64, CoreError> {
        self.write_ciphertext(unit, Cow::Borrowed(ciphertext), fua)
    }

    /// Reserve the checkpoint destinations of a request's writes, given as
    /// `(unit, ciphertext length)` in append order, before the first of
    /// them is appended: one allocation per run of new slots and one
    /// barrier per touched shard file, where [`Self::write_ct`] alone takes
    /// one barrier per first-touched slot. The checks that precede a
    /// reservation in `write_ct` (freshness, the journal counters for every
    /// append including the rolls they would take, the ciphertext bound)
    /// run for the whole request first, so a request they refuse touches no
    /// storage. Each append still checks and reserves its own slot, which
    /// then finds it reserved; a failure here leaves nothing appended.
    pub fn reserve_writes(&mut self, writes: &[(u64, usize)]) -> Result<(), CoreError> {
        self.reserve_write_records(writes.iter().copied())
    }

    /// Replay the same borrowed batch for each preflight check. Finish all
    /// checks before passing any slots to the reservation barrier.
    pub(crate) fn reserve_write_records(
        &mut self,
        writes: impl ExactSizeIterator<Item = (u64, usize)> + Clone,
    ) -> Result<(), CoreError> {
        self.check_freshness()?;
        if writes.clone().any(|(_, len)| len == 0) {
            self.refuse_empty_ciphertext()?;
        }
        let max = self.superblock.geometry.max_ciphertext_size;
        if let Some((_, len)) = writes.clone().find(|&(_, len)| len > max as usize) {
            return Err(CoreError::Corrupt(format!(
                "ciphertext {len} exceeds max {max}"
            )));
        }
        self.journal
            .check_appends(writes.clone().map(|(_, len)| len))?;
        self.store.reserve_slot_iter(writes.map(|(unit, _)| unit))?;
        self.sanitize();
        Ok(())
    }

    pub(crate) fn write_ciphertext(
        &mut self,
        unit: u64,
        ciphertext: Cow<'_, [u8]>,
        fua: bool,
    ) -> Result<u64, CoreError> {
        self.check_freshness()?;
        if ciphertext.is_empty() {
            self.refuse_empty_ciphertext()?;
        }
        // Counter refusal must precede physical reservation and its barrier,
        // including an exhausted segment index when this append would roll.
        self.journal.check_append(ciphertext.len())?;
        if ciphertext.len() > self.superblock.geometry.max_ciphertext_size as usize {
            return Err(CoreError::Corrupt(format!(
                "ciphertext {} exceeds max {}",
                ciphertext.len(),
                self.superblock.geometry.max_ciphertext_size
            )));
        }
        // Reserve the checkpoint destination before the journal makes this
        // version visible or durable. This closes the free-space sample race
        // for slot data: an admitted record always has physical completion
        // space even if another filesystem user consumes every free byte.
        self.store.reserve_slot(unit)?;
        // Chargeable overlay storage is the ciphertext length. Do not retain
        // extra capacity a provider may have reserved for temporary work.
        let data = ciphertext.into_owned().into_boxed_slice().into_vec();
        let sequence = self.append_published(unit, data, fua, "")?;
        self.sanitize();
        Ok(sequence)
    }

    /// On a discard-enabled volume every reader takes a zero-length record
    /// for a discard, so a write of one would reserve a slot (creating its
    /// shard) only to journal what [`Self::discard_ct`] journals without
    /// either. Refuse it there; a v2 volume keeps its empty slot (AUD-062).
    fn refuse_empty_ciphertext(&self) -> Result<(), CoreError> {
        if self.supports_discard() {
            return Err(CoreError::Invalid(
                "an empty ciphertext on a discard-enabled volume is a discard: \
                 use discard_ct"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Journal a v3 logical discard without creating or reserving storage for
    /// a unit that is already zero.
    pub fn discard_ct(&mut self, unit: u64, fua: bool) -> Result<u64, CoreError> {
        self.check_freshness()?;
        if !self.supports_discard() {
            return Err(CoreError::Invalid(
                "discard requires a v3 discard-enabled volume".into(),
            ));
        }
        // The engine refuses a request beyond the device (EINVAL) before it
        // reaches the volume; here, as for a write or a read of such a unit
        // (the slot store's check), it is an inconsistency.
        if unit >= self.superblock.geometry.num_units() {
            return Err(CoreError::Corrupt(format!(
                "unit {unit} beyond the device ({} units)",
                self.superblock.geometry.num_units()
            )));
        }
        if let Some(version) = self.overlay.get(unit) {
            if version.ciphertext.is_empty() {
                let sequence = version.sequence;
                if fua {
                    self.verify_fua(sequence, "discard ")?;
                }
                self.sanitize();
                return Ok(sequence);
            }
        } else if self.reclaim_unwritten(unit, &mut SlotScan::default())? == DiscardProbe::Unwritten
        {
            // A session can expire while the probe reads the slot. There
            // is no append on this path to check it again.
            self.check_freshness()?;
            // Only a slot proving the unit unwritten skips the tombstone;
            // a damaged slot is retired by one rather than refused (R5-012).
            // There is no new record. A FUA result must not acknowledge
            // another unit's unsynced append as a durable discard.
            return Ok(if fua {
                self.journal.durable_sequence()
            } else {
                self.journal.appended_sequence()
            });
        }
        self.append_discard(unit, fua)
    }

    /// Journal a tombstone for a v3 unit already checked for reclamation.
    /// The caller must check freshness and hold the same exclusive volume
    /// lock from classification through append.
    pub(crate) fn append_discard(&mut self, unit: u64, fua: bool) -> Result<u64, CoreError> {
        if self.journal.next_sequence() == u64::MAX {
            return Err(CoreError::Corrupt("journal sequence exhausted".into()));
        }
        let sequence = self.append_published(unit, Vec::new(), fua, "discard ")?;
        self.sanitize();
        Ok(sequence)
    }

    /// Skip a zero-only TRIM's journal record while retaining its physical
    /// release hint. A volatile overlay tombstone must not expose the older
    /// durable write's reservation to reclamation. Header errors still take
    /// the normal tombstone path so damaged units can be retired (R5-012).
    ///
    /// The probe does not check freshness itself: an overlay version or an
    /// absent shard involves no backing operation, and a check per unit is
    /// a witness round trip per unit on a remote rollback backing. The
    /// caller checks under the same exclusive lock, before it classifies
    /// and, when the classification leaves nothing to journal, again before
    /// the trim is answered ([`Self::discard_ct`], the engine's batch).
    pub(crate) fn reclaim_unwritten(
        &mut self,
        unit: u64,
        scan: &mut SlotScan,
    ) -> Result<DiscardProbe, CoreError> {
        if let Some(version) = self.overlay.get(unit) {
            return Ok(if version.ciphertext.is_empty() {
                DiscardProbe::Unwritten
            } else {
                DiscardProbe::Written
            });
        }
        match self.store.scan_slot_header(unit, scan) {
            Ok(Some(_)) => Ok(DiscardProbe::Written),
            Err(_) => Ok(DiscardProbe::Unreadable),
            Ok(None) => {
                self.store.reclaim_unwritten(unit)?;
                Ok(DiscardProbe::Unwritten)
            }
        }
    }

    /// FLUSH barrier (SPEC §25): everything appended becomes durable.
    pub fn flush(&mut self) -> Result<(), CoreError> {
        self.check_freshness()?;
        self.sync_and_promote()?;
        self.sanitize();
        Ok(())
    }

    /// Under one volume read guard, an absent shard with no overlay record is
    /// a known hole. Materialized shards still need their normal slot checks.
    pub(crate) fn is_unmaterialized(&self, unit: u64) -> bool {
        !self.store.has_shard_for_unit(unit) && self.overlay.get(unit).is_none()
    }

    /// First shard of `first..end` with a data file or an overlay record
    /// in the requested range. Clip both ends to the request. A gap before
    /// the next file takes one overlay seek regardless of its shard count.
    pub(crate) fn next_materialized_shard(&self, first: u64, end: u64) -> Option<(u64, u64)> {
        if first >= end {
            return None;
        }
        let per_shard = self.superblock.geometry.units_per_shard();
        let mut start = self
            .store
            .first_shard_from(first / per_shard)
            .map_or(end, |shard| (shard * per_shard).clamp(first, end));
        if first < start {
            if let Some(unit) = self.overlay.first_unit_in(first..start) {
                start = (unit / per_shard * per_shard).max(first);
            }
        }
        if start == end {
            return None;
        }
        let stop = (start / per_shard)
            .saturating_add(1)
            .saturating_mul(per_shard)
            .min(end);
        Some((start, stop))
    }

    /// Read one unit's ciphertext: overlay first, then slots.
    /// `None` = unwritten zeros.
    pub fn read_ct(&self, unit: u64) -> Result<Option<(u64, Vec<u8>)>, CoreError> {
        self.read_ct_if(unit, &mut SlotScan::default(), |_| Ok(true))
    }

    /// Read a present unit only if its version needs a payload. A skipped
    /// payload and an unwritten unit both return None to the caller. Reuse
    /// the shard length only while holding this volume's read guard.
    pub(crate) fn read_ct_if(
        &self,
        unit: u64,
        scan: &mut SlotScan,
        needs_payload: impl FnOnce(u64) -> Result<bool, CoreError>,
    ) -> Result<Option<(u64, Vec<u8>)>, CoreError> {
        self.check_freshness()?;
        if let Some(v) = self.overlay.get(unit) {
            if (self.supports_discard() && v.ciphertext.is_empty()) || !needs_payload(v.sequence)? {
                return Ok(None);
            }
            return Ok(Some((v.sequence, v.ciphertext.clone())));
        }
        let Some(header) = self.store.scan_slot_header(unit, scan)? else {
            return Ok(None);
        };
        if !needs_payload(header.write_sequence)? {
            return Ok(None);
        }
        Ok(Some((
            header.write_sequence,
            self.store.read_ciphertext(&header)?,
        )))
    }

    /// Delete the journal segments the checkpoint at `checkpoint` covers
    /// and, while a cleanup is pending (always, once a checkpoint has just
    /// been published), sync the journal directory and only then retire the
    /// overlay versions the checkpoint covers. A failure keeps the cleanup
    /// pending for the next checkpoint.
    fn finish_journal_cleanup(&mut self, checkpoint: u64) -> Result<(), CoreError> {
        self.journal.delete_covered(checkpoint)?;
        if self.checkpoint_cleanup_pending {
            fp("checkpoint.dirsync")?;
            self.backing.sync_dir(layout::JOURNAL_DIR)?;
            // A published checkpoint can leave covered versions behind
            // only while its journal cleanup is pending.
            self.overlay.retire(checkpoint);
            self.checkpoint_cleanup_pending = false;
        }
        Ok(())
    }

    /// Make a checkpoint durable whose steps are all made. After a failure
    /// nothing is left to apply, so the pending cleanup is what brings the
    /// worker back to try again.
    fn finish_barrier(&mut self, barrier: Box<dyn Barrier + '_>) -> Result<(), CoreError> {
        let finished = fp("checkpoint.barrier").and_then(|()| barrier.finish());
        self.checkpoint_cleanup_pending |= finished.is_err();
        Ok(finished?)
    }

    fn retry_reclamation(&mut self, retry_deferred: bool) {
        if self.store.has_deferred_reclamation() && !retry_deferred {
            return;
        }
        let result = self
            .store
            .retry_reclamation(|unit| self.overlay.get(unit).is_none());
        self.note_reclamation(result);
    }

    /// Checkpoint (SPEC §26). Consumes only durable journal records;
    /// `checkpoint_sequence <= durable_sequence` always.
    pub fn checkpoint(&mut self) -> Result<u64, CoreError> {
        let prepared = self.prepare_checkpoint()?;
        let completed = prepared.execute()?;
        self.finish_checkpoint(completed, true)
    }

    /// Capture a fixed durable horizon and immutable slot-I/O targets. The
    /// caller may execute the returned plan without holding the volume lock;
    /// publication is deferred until `finish_checkpoint`. Refused while an
    /// earlier plan still exists: its slot writes may still be running.
    pub(crate) fn prepare_checkpoint(&mut self) -> Result<PreparedCheckpoint, CoreError> {
        if self
            .checkpoint_plan
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return Err(CoreError::Durability(
                "a checkpoint plan is still outstanding; plans must not overlap".into(),
            ));
        }
        let outstanding = OutstandingPlan(self.checkpoint_plan.clone());
        let durable = self.journal.durable_sequence();
        // Never rely on callers having promoted after the last boundary
        // move: the checkpointable set is derived here, from the journal's
        // own durable boundary.
        self.overlay.promote(durable);
        let base_checkpoint = self.ck_state.checkpoint_sequence;
        let allow_discard = self.supports_discard();
        // Versions at or below the published checkpoint linger only while
        // its journal cleanup is pending. The plan that published it wrote
        // their slots and metadata, and recovery replays nothing at or
        // below it, so their slots are the only copy: never rewrite them in
        // place. They are retired with the cleanup this plan finishes.
        let items = if durable <= base_checkpoint {
            Vec::new()
        } else {
            let mut items = self.overlay.collect_durable_shared(durable);
            items.retain(|(_, version)| version.sequence > base_checkpoint);
            items
        };
        let slots =
            self.store
                .checkpoint_slot_plan(items.iter().filter_map(|(unit, version)| {
                    (!allow_discard || !version.ciphertext.is_empty()).then_some(*unit)
                }))?;
        Ok(PreparedCheckpoint {
            outstanding,
            base_checkpoint,
            horizon: durable.max(base_checkpoint),
            durable_record_bytes: self.checkpoint_lag_bytes(),
            allow_discard,
            items,
            slots,
            backing: self.backing.clone(),
        })
    }

    /// Publish a completed fixed-horizon slot plan. Plans never overlap:
    /// `prepare_checkpoint` refuses while one exists, and the engine's
    /// checkpoint gate serializes its callers. The base check refuses a
    /// stale plan's publication only; it cannot undo slot writes already
    /// made, which is why overlapping plans are refused up front.
    pub(crate) fn finish_checkpoint(
        &mut self,
        completed: CompletedCheckpoint,
        retry_deferred_reclamation: bool,
    ) -> Result<u64, CoreError> {
        // A foreground reservation may have failed fsync while the plan's
        // slot writes ran without this lock, clearing their dirty bits.
        // Recheck under the volume lock before publishing any metadata.
        completed.0.slots.validate_reservation_barriers()?;
        let PreparedCheckpoint {
            outstanding: _outstanding,
            base_checkpoint,
            horizon,
            durable_record_bytes,
            allow_discard,
            items,
            slots: _,
            backing,
        } = completed.0;
        // Each step below is there before the next one. The checkpoint is
        // reported once all of them are durable, whichever attempt made
        // them.
        let barrier = backing.begin_barrier();
        if self.ck_state.checkpoint_sequence != base_checkpoint {
            return Err(CoreError::Durability(format!(
                "stale checkpoint plan based at {base_checkpoint}, current checkpoint is {}",
                self.ck_state.checkpoint_sequence
            )));
        }
        if horizon <= base_checkpoint {
            // An idle plan can finish without touching the backing, but for
            // what its barrier still finds to make durable. Check the
            // session before reporting success or clearing a degraded state.
            self.check_freshness()?;
            // Nothing new is durable; still retire anything a previously
            // interrupted checkpoint applied but could not clean up, and
            // persist metadata the store repaired at open (an adopted shard
            // or an allocation map rebuilt from slot headers).
            if self.store.has_pending_repairs() {
                self.store.publish_metadata([], &|| {})?;
            }
            // Segments the checkpoint already covers can still be on disk:
            // their deletion failed (state was stored first) or was lost in
            // a crash. Reclaim them, or the journal stays at its limit and
            // every write fails with ENOSPC while nothing is "new" (K-02).
            if self.journal_covered_segment_count() > 0 {
                self.checkpoint_cleanup_pending = true;
            }
            self.finish_journal_cleanup(base_checkpoint)?;
            // Physical reclamation is a space hint (R5-008): a window that
            // cannot be punched (ENOSPC splitting an extent, EIO) is logged
            // and retried by a later checkpoint, never failed here, or
            // `maki drain` and a clean shutdown could never succeed while it
            // keeps failing (BUG-123).
            self.retry_reclamation(retry_deferred_reclamation);
            self.sanitize();
            self.finish_barrier(barrier)?;
            return Ok(base_checkpoint);
        }
        // 3. update + sync allocation and discard metadata: both complete
        //    discard copies and their directory entries are durable before
        //    the state store below, and a slot is punched only after it.
        self.store.publish_metadata(
            items
                .iter()
                .map(|(unit, version)| (*unit, version.ciphertext.is_empty())),
            &|| {},
        )?;
        // Slots this checkpoint retires, punched only once its state is
        // durable: until then recovery replays from the older checkpoint and
        // may rewrite an older durable write of the unit into its slot
        // before the tombstone, which needs the reservation (R5-008).
        let punchable: Vec<u64> = if allow_discard {
            items
                .iter()
                .filter_map(|(unit, version)| {
                    (version.ciphertext.is_empty()
                        && self
                            .overlay
                            .get(*unit)
                            .is_none_or(|latest| latest.sequence <= version.sequence))
                    .then_some(*unit)
                })
                .collect()
        } else {
            Vec::new()
        };
        // 4. sync checkpoint metadata (in-memory state only advances after
        //    the store succeeds; where the barrier puts its syncs off, the
        //    state is what the backing holds and will make durable next)
        fp("checkpoint.state_store")?;
        let mut new_state = self.ck_state.clone();
        new_state.checkpoint_sequence = horizon;
        self.ck_ab.store(self.backing.as_ref(), &mut new_state)?;
        self.backing.sync_dir(layout::CHECKPOINT_DIR)?;
        self.ck_state = new_state;
        // Newer appends may have arrived while slot writes ran unlocked.
        self.uncheckpointed_record_bytes -= durable_record_bytes;
        self.checkpoint_cleanup_pending = true;
        // Physical reclamation. The checkpoint is published from here on: a
        // failure only leaves space unreclaimed (the discard map is durable
        // and reads return zeros), so it never fails this call; the
        // reclamation scan retries it (R5-008).
        let mut reclamation_failed = false;
        if let Some(first) = punchable.iter().min().copied() {
            let result = self.store.punch_slots(punchable);
            if result.is_err() {
                self.store.defer_reclamation(first);
                reclamation_failed = true;
            }
            self.note_reclamation(result);
        }
        // 5. delete completed journal segments, 6. fsync journal directory
        self.finish_journal_cleanup(horizon)?;
        // Not straight after a failed punch (the same units would fail
        // again). A scan failure is remembered for the next sweep while
        // other ranges continue; deferred sweeps use the worker's backoff.
        if !reclamation_failed {
            self.retry_reclamation(retry_deferred_reclamation);
        }
        self.sanitize();
        self.finish_barrier(barrier)?;
        Ok(horizon)
    }

    /// Cross-component invariants (SPEC §12, §26): the checkpoint never
    /// leads the durable boundary, the overlay holds nothing at or below
    /// the checkpoint, and both sub-structures pass their own audits.
    /// Panics on violation; debug builds run it after every volume
    /// mutation.
    pub fn check_invariants(&self) {
        let checkpoint = self.ck_state.checkpoint_sequence;
        let durable = self.journal.durable_sequence();
        assert!(
            checkpoint <= durable,
            "volume sanitizer: checkpoint {checkpoint} > durable {durable}"
        );
        self.journal.check_invariants();
        // The overlay audit is O(units); skip it on very large overlays so
        // debug stress tests stay linear (the overlay samples on its own).
        if self.overlay.len() <= 4096 {
            self.overlay.check_invariants();
            if let Some((_, newest)) = self.overlay.sequence_bounds() {
                // Versions at or below the checkpoint may linger after an
                // interrupted checkpoint (retired by the next one); versions
                // above the journal's appended sequence never exist.
                assert!(
                    newest <= self.journal.appended_sequence(),
                    "volume sanitizer: overlay version {newest} beyond appended {}",
                    self.journal.appended_sequence()
                );
            }
        }
    }

    #[cfg(debug_assertions)]
    fn sanitize(&self) {
        self.check_invariants();
    }

    #[cfg(not(debug_assertions))]
    #[inline(always)]
    fn sanitize(&self) {}
}

#[cfg(test)]
mod discard_tests {
    use std::io;
    use std::sync::{Arc, Mutex};

    use maki_format::geometry::Geometry;
    use maki_format::init::create_volume_with_discard;
    use maki_format::superblock::Superblock;
    use maki_test_support::crash_backing::FaultOp;
    use maki_test_support::CrashableBacking;

    use super::{Volume, VolumeOptions};

    // Failed checkpoint punches share a tracing callsite. Hold this lock during
    // failing checkpoints so another test cannot register it without the scoped
    // subscriber while the warning is being captured.
    static FAILED_PUNCH_LOG: Mutex<()> = Mutex::new(());

    #[test]
    fn reopened_reclamation_finishes_at_the_end_of_a_partial_shard() {
        let backing = Arc::new(CrashableBacking::new());
        create_volume_with_discard(
            backing.as_ref(),
            Superblock {
                generation: 0,
                volume_uuid: uuid::Uuid::from_u128(0xdec1),
                provider_type: "fake".into(),
                crypto_compatibility_id: "trim-tail".into(),
                key_identity: "key".into(),
                geometry: Geometry::compute(512, 512, 512, 520, 512, 8 << 20).unwrap(),
                format_version: 1,
                created_unix: 0,
            },
        )
        .unwrap();
        let mut volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
        volume.write_ct(0, &[0x41; 520], true).unwrap();
        volume.checkpoint().unwrap();
        volume.discard_ct(0, true).unwrap();
        volume.checkpoint().unwrap();
        drop(volume);

        let mut reopened = Volume::recover(backing, VolumeOptions::default()).unwrap();
        assert!(reopened.has_pending_reclamation());
        reopened.checkpoint().unwrap();
        assert!(!reopened.has_pending_reclamation());
        assert!(reopened.read_ct(0).unwrap().is_none());
    }

    #[test]
    fn zero_trim_registered_during_checkpoint_preserves_its_durable_write() {
        let backing = Arc::new(CrashableBacking::new());
        create_volume_with_discard(
            backing.as_ref(),
            Superblock {
                generation: 0,
                volume_uuid: uuid::Uuid::from_u128(0x134c1),
                provider_type: "fake".into(),
                crypto_compatibility_id: "zero-trim-checkpoint".into(),
                key_identity: "key".into(),
                geometry: Geometry::compute(512, 512, 512, 520, 4096, 4096).unwrap(),
                format_version: 1,
                created_unix: 0,
            },
        )
        .unwrap();
        let mut volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
        volume.write_ct(0, &[0x41; 520], true).unwrap();
        let prepared = volume.prepare_checkpoint().unwrap();
        backing.set_fault_hook(Some(Arc::new(|operation| {
            matches!(operation, FaultOp::WriteAt { path, .. } if path.starts_with("journal/seg-"))
                .then(|| io::Error::new(io::ErrorKind::StorageFull, "rejected new reservation"))
        })));
        assert!(volume.write_ct(1, &[0x42; 520], false).is_err());
        backing.set_fault_hook(None);
        volume.discard_ct(1, false).unwrap();
        let completed = prepared.execute().unwrap();
        assert_eq!(volume.finish_checkpoint(completed, true).unwrap(), 1);
        drop(volume);
        backing.crash_all_lost();
        let recovered = Volume::recover(backing, VolumeOptions::default()).unwrap();
        assert_eq!(recovered.read_ct(0).unwrap().unwrap().1, vec![0x41; 520]);
        assert!(recovered.read_ct(1).unwrap().is_none());
    }

    #[test]
    fn newer_tombstone_cannot_hide_an_intermediate_write_reservation_from_punch() {
        let backing = Arc::new(CrashableBacking::new());
        let geometry = Geometry::compute(512, 1024, 512, 1032, 16 * 1024, 8 * 1024).unwrap();
        let slot_size = geometry.slot_size as usize;
        create_volume_with_discard(
            backing.as_ref(),
            Superblock {
                generation: 0,
                volume_uuid: uuid::Uuid::from_u128(0x007a_1234),
                provider_type: "fake".into(),
                crypto_compatibility_id: "discard-reservation-v1".into(),
                key_identity: "k".into(),
                geometry,
                format_version: 1,
                created_unix: 0,
            },
        )
        .unwrap();
        let mut volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
        volume.write_ct(1, &[0x11; 1032], true).unwrap();
        volume.checkpoint().unwrap();

        volume.discard_ct(1, true).unwrap(); // snapshot tombstone 2
        let prepared = volume.prepare_checkpoint().unwrap();
        let completed = prepared.execute().unwrap();
        volume.write_ct(1, &[0x13; 1032], true).unwrap(); // durable reservation 3
        volume.discard_ct(1, false).unwrap(); // volatile latest tombstone 4
        let header = maki_format::journal::RECORD_HEADER_SIZE as u64;
        assert_eq!(volume.checkpoint_lag_bytes(), header + (header + 1032));

        backing.set_fault_hook(Some(Arc::new(move |operation| match operation {
            FaultOp::WriteAt { path, len, .. } if path.ends_with(".dat") && *len == slot_size => {
                Some(io::Error::other("checkpoint punched a newer reservation"))
            }
            _ => None,
        })));
        assert_eq!(volume.finish_checkpoint(completed, true).unwrap(), 2);
        assert_eq!(volume.checkpoint_lag_bytes(), header + 1032);
        backing.set_fault_hook(None);
        volume.flush().unwrap();
        assert_eq!(volume.checkpoint_lag_bytes(), header + 1032 + header);
        volume.checkpoint().unwrap();
        assert_eq!(volume.checkpoint_lag_bytes(), 0);
    }

    /// Two shards of 16,384 units each, with discard enabled.
    fn two_shard_volume() -> (Arc<CrashableBacking>, Volume, Geometry) {
        let backing = Arc::new(CrashableBacking::new());
        let geometry = Geometry::compute(512, 1024, 512, 1032, 32 << 20, 16 << 20).unwrap();
        create_volume_with_discard(
            backing.as_ref(),
            Superblock {
                generation: 0,
                volume_uuid: uuid::Uuid::from_u128(0x5eeb),
                provider_type: "fake".into(),
                crypto_compatibility_id: "reclaim-sweep".into(),
                key_identity: "key".into(),
                geometry: geometry.clone(),
                format_version: 1,
                created_unix: 0,
            },
        )
        .unwrap();
        let volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
        (backing, volume, geometry)
    }

    /// Discard `units` and reopen, leaving their slots to the sweep.
    fn reopened_with_discards(units: &[u64]) -> (Arc<CrashableBacking>, Volume, Geometry) {
        let (backing, mut volume, geometry) = two_shard_volume();
        for unit in units {
            volume.write_ct(*unit, &[0x51; 1032], false).unwrap();
        }
        volume.flush().unwrap();
        volume.checkpoint().unwrap();
        for unit in units {
            volume.discard_ct(*unit, false).unwrap();
        }
        volume.flush().unwrap();
        drop(volume);
        let reopened = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
        assert!(reopened.has_pending_reclamation());
        (backing, reopened, geometry)
    }

    fn slot_is_zero(backing: &CrashableBacking, geometry: &Geometry, unit: u64) -> bool {
        use maki_backing::Backing;
        let (shard, in_shard) = geometry.shard_of_unit(unit);
        let mut bytes = vec![0; geometry.slot_size as usize];
        backing
            .open(&maki_format::layout::shard_data(shard), false)
            .unwrap()
            .read_at(geometry.slot_offset(in_shard), &mut bytes)
            .unwrap();
        bytes.iter().all(|b| *b == 0)
    }

    /// A zero-only TRIM behind a running sweep restarts the sweep from its
    /// unit once the sweep ends. Nothing failed, so it is pending work, not
    /// a failed sweep that waits out the reclamation backoff.
    #[test]
    fn a_trim_hint_behind_the_sweep_is_not_deferred_as_a_failure() {
        let units: Vec<u64> = (0..=4097).map(|n| n * 2).collect();
        let (backing, mut volume, geometry) = reopened_with_discards(&units);
        volume.checkpoint().unwrap();
        assert!(slot_is_zero(&backing, &geometry, units[4095]));
        assert!(!slot_is_zero(&backing, &geometry, units[4096]));
        assert!(volume.has_pending_reclamation());
        // Unit 0 is discarded and released: a TRIM of it only queues a hint.
        volume.discard_ct(0, false).unwrap();
        volume.checkpoint().unwrap();
        assert!(slot_is_zero(&backing, &geometry, units[4097]));
        assert!(
            volume.has_pending_reclamation() && !volume.has_deferred_reclamation(),
            "a hint was deferred like a failed window"
        );
        for _ in 0..2 {
            volume.checkpoint().unwrap();
        }
        assert!(!volume.has_pending_reclamation());
        assert!(!volume.has_deferred_reclamation());
    }

    /// A punch that fails in a checkpoint is retried from its own slot after
    /// the backoff, not by an immediate sweep from the first shard that
    /// punches every released slot before it again.
    #[test]
    fn a_failed_checkpoint_punch_is_retried_from_its_own_slot_after_the_backoff() {
        let (backing, mut volume, geometry) = reopened_with_discards(&[1]);
        for _ in 0..16 {
            volume.checkpoint().unwrap();
        }
        assert!(slot_is_zero(&backing, &geometry, 1));
        assert!(!volume.has_pending_reclamation());
        let unit = 16_384 + 5;
        volume.write_ct(unit, &[0x52; 1032], true).unwrap();
        volume.checkpoint().unwrap();
        volume.discard_ct(unit, true).unwrap();
        let shard_1 = maki_format::layout::shard_data(1);
        backing.set_fault_hook(Some(Arc::new(move |operation| match operation {
            FaultOp::WriteAt { path, .. } if *path == shard_1 => {
                Some(io::Error::other("punch failed"))
            }
            _ => None,
        })));
        {
            let _turn = FAILED_PUNCH_LOG.lock().unwrap();
            volume.checkpoint().unwrap();
        }
        assert!(!slot_is_zero(&backing, &geometry, unit));
        assert!(!volume.has_pending_reclamation(), "retried without backoff");
        assert!(volume.has_deferred_reclamation());

        let shard_0 = maki_format::layout::shard_data(0);
        let touched = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = touched.clone();
        backing.set_fault_hook(Some(Arc::new(move |operation| {
            if matches!(operation, FaultOp::WriteAt { path, .. } if *path == shard_0) {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            None
        })));
        volume.checkpoint().unwrap();
        backing.set_fault_hook(None);
        assert!(slot_is_zero(&backing, &geometry, unit));
        assert_eq!(
            touched.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the retry punched shard 0 again"
        );
        assert!(!volume.has_pending_reclamation());
        assert!(!volume.has_deferred_reclamation());
    }

    /// A punch that keeps failing logs one warning when failures start, not
    /// one per failing pass or sweep; the others are logged at debug level.
    #[test]
    fn a_failing_sweep_warns_once() {
        let units: Vec<u64> = (0..=4096).map(|n| n * 2).collect();
        let (backing, mut volume, _) = reopened_with_discards(&units);
        backing.set_fault_hook(Some(Arc::new(|operation| match operation {
            FaultOp::WriteAt { path, .. } if path.ends_with(".dat") => {
                Some(io::Error::other("punch failed"))
            }
            _ => None,
        })));
        struct Log(Arc<Mutex<Vec<u8>>>);
        impl io::Write for Log {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let log = Arc::new(Mutex::new(Vec::<u8>::new()));
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(move || Log(writer.clone()))
            .finish();
        let count = |level: &str| {
            let text = String::from_utf8(log.lock().unwrap().clone()).unwrap();
            text.lines()
                .filter(|line| line.contains(level) && line.contains("slot reclamation deferred"))
                .count()
        };
        let _turn = FAILED_PUNCH_LOG.lock().unwrap();
        tracing::subscriber::with_default(subscriber, || {
            // Two failing passes make one sweep, which then waits as deferred.
            volume.checkpoint().unwrap();
            volume.checkpoint().unwrap();
            assert!(volume.has_deferred_reclamation());
            assert_eq!(count("WARN"), 1);
            assert_eq!(count("DEBUG"), 1);
            // The deferred sweep fails again: still the same state.
            volume.checkpoint().unwrap();
            assert_eq!(count("WARN"), 1);
            assert_eq!(count("DEBUG"), 2);
            assert_eq!(volume.reclamation_failures(), 3);
        });
        backing.set_fault_hook(None);
    }
}

#[cfg(test)]
mod reservation_barrier_tests {
    use super::{CompletedCheckpoint, Volume, VolumeOptions};
    use maki_backing::{Backing, MemBacking};
    use maki_format::{geometry::Geometry, init, superblock::Superblock};
    use maki_test_support::crash_backing::FaultOp;
    use maki_test_support::intercept::{FileOp, InterceptBacking};
    use maki_test_support::CrashableBacking;
    use std::io;
    use std::sync::Arc;

    #[test]
    fn review_f09_concurrent_reservation_sync_failure_cannot_publish_checkpoint() {
        let backing = Arc::new(CrashableBacking::new());
        init::create_volume(
            backing.as_ref(),
            Superblock {
                generation: 0,
                volume_uuid: uuid::Uuid::from_u128(0xf0902),
                provider_type: "fake".into(),
                crypto_compatibility_id: "reservation-checkpoint".into(),
                key_identity: "key".into(),
                geometry: Geometry::compute(512, 512, 512, 512, 4096, 4096).unwrap(),
                format_version: 1,
                created_unix: 0,
            },
        )
        .unwrap();
        let mut volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
        volume.write_ct(0, &[0x86; 512], true).unwrap();
        let prepared = volume.prepare_checkpoint().unwrap();
        // Deterministically interleave the exact slot-write and shard-sync
        // steps execute() runs without the volume lock. A foreground write
        // is allowed to reserve another unit between these two steps.
        prepared.slots.write(0, 1, &[0x86; 512]).unwrap();
        backing.set_fault_hook(Some(Arc::new(|op| match op {
            FaultOp::SyncData { path } if path.ends_with(".dat") => Some(io::Error::other(
                "reservation sync lost checkpoint dirty bits",
            )),
            _ => None,
        })));
        assert!(volume.write_ct(1, &[0x97; 512], false).is_err());
        backing.set_fault_hook(None);
        // Linux-style failed writeback left the checkpoint bytes readable
        // but clean and not durable. This later sync succeeds with no writes.
        prepared.slots.sync_shards().unwrap();
        assert!(
            volume
                .finish_checkpoint(CompletedCheckpoint(prepared), true)
                .is_err(),
            "checkpoint published after another fsync discarded its dirty writes"
        );
        assert_eq!(volume.checkpoint_sequence(), 0);
        assert_eq!(
            volume.checkpoint_lag_bytes(),
            maki_format::journal::RECORD_HEADER_SIZE as u64 + 512
        );
        volume.checkpoint().unwrap(); // rewrite all slots from the kept journal
        drop(volume);
        backing.crash_all_lost();
        let recovered = Volume::recover(backing, VolumeOptions::default()).unwrap();
        assert_eq!(recovered.read_ct(0).unwrap().unwrap().1, vec![0x86; 512]);
    }

    fn reservation_block(discard: bool) -> (Arc<CrashableBacking>, Volume) {
        let backing = Arc::new(CrashableBacking::new());
        let volume = reservation_volume(backing.process(), discard);
        (backing, volume)
    }

    fn reservation_volume(backing: Arc<dyn Backing>, discard: bool) -> Volume {
        let superblock = Superblock {
            generation: 0,
            volume_uuid: uuid::Uuid::from_u128(0xf0903),
            provider_type: "fake".into(),
            crypto_compatibility_id: "reservation-empty-plan".into(),
            key_identity: "key".into(),
            geometry: Geometry::compute(512, 512, 512, 520, 8192, 4096).unwrap(),
            format_version: 1,
            created_unix: 0,
        };
        if discard {
            init::create_volume_with_discard(backing.as_ref(), superblock).unwrap();
        } else {
            init::create_volume(backing.as_ref(), superblock).unwrap();
        }
        Volume::recover(backing, VolumeOptions::default()).unwrap()
    }

    /// A first-touch reservation of unit 1 whose shard sync fails, as a
    /// foreground write queued behind the checkpoint's prepare runs it.
    fn fail_a_reservation(backing: &CrashableBacking, volume: &mut Volume) {
        backing.set_fault_hook(Some(Arc::new(|op| match op {
            FaultOp::SyncData { path } if path.ends_with(".dat") => {
                Some(io::Error::other("reservation sync failed"))
            }
            _ => None,
        })));
        assert!(volume.write_ct(1, &[0x97; 520], false).is_err());
        backing.set_fault_hook(None);
    }

    #[test]
    fn a_reservation_failure_on_another_shard_preserves_a_completed_checkpoint() {
        let (backing, mut volume) = reservation_block(false);
        // Materialize both shards, leaving only a new write in shard 1 to checkpoint.
        volume.write_ct(0, &[0x41; 520], true).unwrap();
        volume.checkpoint().unwrap();
        let sequence = volume.write_ct(8, &[0x52; 520], true).unwrap();
        let completed = volume.prepare_checkpoint().unwrap().execute().unwrap();
        fail_a_reservation(&backing, &mut volume); // unit 1, in shard 0
        assert_eq!(volume.finish_checkpoint(completed, true).unwrap(), sequence);
        drop(volume);
        backing.crash_all_lost();
        let recovered = Volume::recover(backing.process(), VolumeOptions::default()).unwrap();
        assert_eq!(
            recovered.read_ct(8).unwrap().unwrap(),
            (sequence, vec![0x52; 520])
        );
    }

    #[test]
    fn a_shared_sync_domain_retains_the_journal_after_a_failure_on_another_shard() {
        let backing = Arc::new(InterceptBacking::<MemBacking>::default());
        let mut volume = reservation_volume(backing.clone(), false);
        volume.write_ct(0, &[0x41; 520], true).unwrap();
        volume.checkpoint().unwrap();
        let sequence = volume.write_ct(8, &[0x52; 520], true).unwrap();
        let completed = volume.prepare_checkpoint().unwrap().execute().unwrap();
        backing.set_file_hook(Some(Arc::new(|op| match op {
            FileOp::SyncAll { path } if path.ends_with(".dat") => {
                Err(io::Error::other("shared sync failed"))
            }
            _ => Ok(()),
        })));
        assert!(volume.write_ct(1, &[0x97; 520], false).is_err());
        backing.set_file_hook(None);
        assert!(volume.finish_checkpoint(completed, true).is_err());
        assert!(volume.checkpoint_sequence() < sequence);
        assert_eq!(volume.checkpoint().unwrap(), sequence);
    }

    #[test]
    fn an_idle_plan_is_not_failed_by_an_unrelated_reservation_sync_failure() {
        let (backing, mut volume) = reservation_block(false);
        volume.write_ct(0, &[0x86; 520], true).unwrap();
        assert_eq!(volume.checkpoint().unwrap(), 1);
        let prepared = volume.prepare_checkpoint().unwrap();
        fail_a_reservation(&backing, &mut volume);
        let completed = prepared
            .execute()
            .expect("an idle plan wrote no slot a failed sync could lose");
        assert_eq!(volume.finish_checkpoint(completed, true).unwrap(), 1);
        drop(volume);
        backing.crash_all_lost();
        let recovered = Volume::recover(backing.process(), VolumeOptions::default()).unwrap();
        assert_eq!(recovered.read_ct(0).unwrap().unwrap().1, vec![0x86; 520]);
    }

    #[test]
    fn a_tombstone_only_plan_is_not_failed_by_an_unrelated_reservation_sync_failure() {
        let (backing, mut volume) = reservation_block(true);
        volume.write_ct(0, &[0x86; 520], true).unwrap();
        assert_eq!(volume.checkpoint().unwrap(), 1);
        let tombstone = volume.discard_ct(0, true).unwrap();
        let prepared = volume.prepare_checkpoint().unwrap();
        fail_a_reservation(&backing, &mut volume);
        let completed = prepared
            .execute()
            .expect("a tombstone-only plan wrote no slot a failed sync could lose");
        assert_eq!(
            volume.finish_checkpoint(completed, true).unwrap(),
            tombstone
        );
        assert_eq!(volume.checkpoint_sequence(), tombstone);
        drop(volume);
        backing.crash_all_lost();
        let recovered = Volume::recover(backing.process(), VolumeOptions::default()).unwrap();
        assert_eq!(recovered.checkpoint_sequence(), tombstone);
        assert!(recovered.read_ct(0).unwrap().is_none());
    }

    /// A plan writes its slots in place without the volume lock, and
    /// nothing undoes them when its publication is refused as stale. A
    /// second checkpoint run meanwhile could publish a newer version of a
    /// unit and retire it from the overlay, and the first plan's older
    /// bytes would then land on that slot and be served. The volume refuses
    /// a second plan while one exists, finished, failed or dropped alike.
    #[test]
    fn a_checkpoint_is_refused_while_another_plan_is_outstanding() {
        let (backing, mut volume) = reservation_block(false);
        let older = volume.write_ct(0, &[0x51; 520], true).unwrap();
        let first = volume.prepare_checkpoint().unwrap();
        let newer = volume.write_ct(0, &[0x52; 520], true).unwrap();
        assert!(volume.prepare_checkpoint().is_err());
        let error = volume.checkpoint().unwrap_err();
        assert!(error.to_string().contains("outstanding"), "{error}");
        assert_eq!(volume.checkpoint_sequence(), 0);

        let completed = first.execute().unwrap();
        assert_eq!(volume.finish_checkpoint(completed, true).unwrap(), older);
        assert_eq!(volume.checkpoint().unwrap(), newer);

        // A plan dropped unfinished (its execute failed) lets the next run.
        let later = volume.write_ct(1, &[0x53; 520], true).unwrap();
        drop(volume.prepare_checkpoint().unwrap());
        assert_eq!(volume.checkpoint().unwrap(), later);
        drop(volume);
        backing.crash_all_lost();
        let recovered = Volume::recover(backing.process(), VolumeOptions::default()).unwrap();
        assert_eq!(
            recovered.read_ct(0).unwrap().unwrap(),
            (newer, vec![0x52; 520])
        );
        assert_eq!(
            recovered.read_ct(1).unwrap().unwrap(),
            (later, vec![0x53; 520])
        );
    }
}

#[cfg(test)]
mod volume_tests {
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use maki_backing::{Backing, BackingFile, MemBacking, VolumeLock};
    use maki_format::{geometry::Geometry, init, superblock::Superblock};

    use super::{DiscardProbe, SlotScan, Volume, VolumeOptions};

    #[derive(Default)]
    struct FreshnessGate {
        inner: MemBacking,
        revoked: AtomicBool,
    }

    impl Backing for FreshnessGate {
        fn check_freshness(&self) -> io::Result<()> {
            if self.revoked.load(Ordering::SeqCst) {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "test writer revoked",
                ))
            } else {
                Ok(())
            }
        }

        fn open(&self, path: &str, create: bool) -> io::Result<Arc<dyn BackingFile>> {
            self.inner.open(path, create)
        }

        fn exists(&self, path: &str) -> io::Result<bool> {
            self.inner.exists(path)
        }

        fn remove(&self, path: &str) -> io::Result<()> {
            self.inner.remove(path)
        }

        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.inner.rename(from, to)
        }

        fn create_dir_all(&self, path: &str) -> io::Result<()> {
            self.inner.create_dir_all(path)
        }

        fn list(&self, dir: &str) -> io::Result<Vec<String>> {
            self.inner.list(dir)
        }

        fn sync_dir(&self, dir: &str) -> io::Result<()> {
            self.inner.sync_dir(dir)
        }

        fn try_lock(&self, path: &str) -> io::Result<Box<dyn VolumeLock>> {
            self.inner.try_lock(path)
        }
    }

    fn open_volume() -> (Arc<FreshnessGate>, Volume) {
        open_volume_with_shards(1)
    }

    fn open_volume_with_shards(shards: u64) -> (Arc<FreshnessGate>, Volume) {
        let backing = Arc::new(FreshnessGate::default());
        init::create_volume_with_discard(
            backing.as_ref(),
            Superblock {
                generation: 0,
                volume_uuid: uuid::Uuid::from_u128(0x134f1),
                provider_type: "fake".into(),
                crypto_compatibility_id: "zero-trim-freshness".into(),
                key_identity: "key".into(),
                geometry: Geometry::compute(512, 512, 512, 520, 4096 * shards, 4096).unwrap(),
                format_version: 1,
                created_unix: 0,
            },
        )
        .unwrap();
        let volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
        (backing, volume)
    }

    #[test]
    fn trim_seeks_across_empty_shards_and_includes_only_in_range_records() {
        let (_backing, mut volume) = open_volume_with_shards(4096);
        let end = 4096 * 8;
        assert_eq!(volume.next_materialized_shard(0, end), None);

        // Eight units per shard. The first two hits have only an overlay
        // record, including a tombstone. The last shard has a data file.
        volume.overlay.publish(10, 1, vec![1]);
        volume.overlay.publish(25, 2, Vec::new());
        volume.store.write_slot(end - 1, 3, &[3]).unwrap();
        assert_eq!(volume.next_materialized_shard(0, end), Some((8, 16)));
        assert_eq!(volume.next_materialized_shard(9, 12), Some((9, 12)));
        assert_eq!(volume.next_materialized_shard(11, 25), None);
        assert_eq!(volume.next_materialized_shard(11, 26), Some((24, 26)));
        assert_eq!(
            volume.next_materialized_shard(32, end),
            Some((end - 8, end))
        );
        assert_eq!(
            volume.next_materialized_shard(end - 5, end - 2),
            Some((end - 5, end - 2))
        );
        assert_eq!(volume.next_materialized_shard(32, end - 8), None);
    }

    #[test]
    fn owned_ciphertext_moves_to_the_overlay_without_retaining_spare_capacity() {
        let (_backing, mut volume) = open_volume();
        let payload = vec![0xab; 520];
        let address = payload.as_ptr();
        volume.write_ciphertext(0, payload.into(), false).unwrap();
        let stored = &volume.overlay.get(0).unwrap().ciphertext;
        assert_eq!(stored.as_ptr(), address);

        let mut oversized = Vec::with_capacity(65536);
        oversized.extend_from_slice(&[0xcd; 520]);
        volume.write_ciphertext(0, oversized.into(), true).unwrap();
        let stored = &volume.overlay.get(0).unwrap().ciphertext;
        assert_eq!(stored.capacity(), stored.len());
        assert_eq!(stored, &[0xcd; 520]);
        volume.checkpoint().unwrap();
        assert_eq!(volume.read_ct(0).unwrap().unwrap().1, vec![0xcd; 520]);
    }

    #[test]
    fn idle_checkpoint_requires_a_current_session() {
        let (backing, mut volume) = open_volume();
        assert_eq!(volume.checkpoint().unwrap(), 0);

        // The engine releases its volume lock between preparation and publication.
        let prepared = volume.prepare_checkpoint().unwrap();
        backing.revoked.store(true, Ordering::SeqCst);
        let completed = prepared.execute().unwrap();
        let error = volume.finish_checkpoint(completed, true).unwrap_err();
        assert!(error.to_string().contains("test writer revoked"));
        assert!(volume.checkpoint().is_err());

        backing.revoked.store(false, Ordering::SeqCst);
        assert_eq!(volume.checkpoint().unwrap(), 0);
    }

    #[test]
    fn zero_trim_prefilter_rechecks_freshness_before_skipping_overlay_tombstone() {
        let (backing, mut volume) = open_volume();
        volume.write_ct(0, &[0x41; 520], true).unwrap();
        volume.discard_ct(0, false).unwrap();
        assert_eq!(
            volume
                .reclaim_unwritten(0, &mut SlotScan::default())
                .unwrap(),
            DiscardProbe::Unwritten
        );

        // The engine's initial guard may pass before a request waits for its
        // unit locks. The zero-only publication path must check again even
        // when an overlay tombstone lets it skip all storage and journaling.
        // The probe itself is pure (its callers check once per batch, the
        // engine's in `review_trim_probe_cost.rs`); `discard_ct` checks.
        backing.revoked.store(true, Ordering::SeqCst);
        assert!(volume.check_freshness().is_err());
        assert_eq!(
            volume
                .reclaim_unwritten(0, &mut SlotScan::default())
                .unwrap(),
            DiscardProbe::Unwritten
        );
        for unit in [0, 1] {
            let error = volume
                .discard_ct(unit, false)
                .expect_err("a revoked session must not accept a zero-only TRIM");
            assert!(error.to_string().contains("test writer revoked"));
        }
    }
}

/// The overlay must learn every durable boundary the journal reaches before
/// a version is published over it (M-002): an automatic roll inside `append`
/// seals the previous segment, and a publication that has not promoted to
/// it drops a now-durable older version of the unit from what a checkpoint
/// would store. The debug sanitizer catches a caller that forgets.
#[cfg(all(test, debug_assertions))]
mod durable_boundary_tests {
    use std::sync::Arc;

    use maki_backing::MemBacking;
    use maki_format::{geometry::Geometry, init, superblock::Superblock};

    use super::{Volume, VolumeOptions};

    const CT_LEN: usize = 540;
    /// Records are 32 + CT_LEN bytes after a 48-byte header in a 4096-byte
    /// segment; the next append after these rolls.
    const RECORDS_PER_SEGMENT: u64 = (4096 - 48) / (32 + CT_LEN as u64);

    fn volume() -> Volume {
        let backing = Arc::new(MemBacking::default());
        init::create_volume_with_discard(
            backing.as_ref(),
            Superblock {
                generation: 0,
                volume_uuid: uuid::Uuid::from_u128(0xB0B0),
                provider_type: "fake".into(),
                crypto_compatibility_id: "durable-boundary".into(),
                key_identity: "key".into(),
                geometry: Geometry::compute(512, 512, 512, 544, 512 * 1024, 512 * 64).unwrap(),
                format_version: 1,
                created_unix: 0,
            },
        )
        .unwrap();
        Volume::recover(
            backing,
            VolumeOptions {
                journal_segment_size: 4096,
            },
        )
        .unwrap()
    }

    #[test]
    fn a_write_that_rolls_keeps_the_overlay_at_the_durable_boundary() {
        let mut volume = volume();
        for stamp in 0..=RECORDS_PER_SEGMENT as u8 {
            volume.write_ct(0, &[stamp; CT_LEN], false).unwrap();
        }
        assert_eq!(volume.journal_durable_sequence(), RECORDS_PER_SEGMENT);
        assert_eq!(volume.overlay.durable_boundary(), RECORDS_PER_SEGMENT);
    }

    #[test]
    fn a_discard_that_rolls_keeps_the_overlay_at_the_durable_boundary() {
        let mut volume = volume();
        for stamp in 1..RECORDS_PER_SEGMENT as u8 {
            volume.write_ct(0, &[stamp; CT_LEN], false).unwrap();
        }
        volume.write_ct(1, &[0xEE; CT_LEN], false).unwrap();
        // One 32-byte tombstone still fits; the next one rolls.
        volume.discard_ct(1, false).unwrap();
        assert_eq!(volume.journal_durable_sequence(), 0);
        volume.discard_ct(0, false).unwrap();
        assert_eq!(volume.journal_durable_sequence(), RECORDS_PER_SEGMENT + 1);
        assert_eq!(volume.overlay.durable_boundary(), RECORDS_PER_SEGMENT + 1);
    }

    #[test]
    #[should_panic(expected = "volume sanitizer: publishing over durable boundary")]
    fn publishing_after_a_roll_without_promoting_panics() {
        let mut volume = volume();
        for stamp in 0..RECORDS_PER_SEGMENT as u8 {
            volume.write_ct(0, &[stamp; CT_LEN], false).unwrap();
        }
        // A caller that appends directly and skips the promotion.
        let sequence = volume.journal.append(0, &[0xEE; CT_LEN]).unwrap();
        assert_eq!(volume.journal.durable_sequence(), RECORDS_PER_SEGMENT);
        volume.publish_record(0, sequence, vec![0xEE; CT_LEN]);
    }
}
