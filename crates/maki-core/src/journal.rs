//! Ordered ciphertext journal writer (SPEC §23–§25).
//!
//! One writer per volume. Tracks `next_sequence`, `appended_sequence`,
//! `durable_sequence`, and the active segment. Segment-creation protocol
//! (create → header → fdatasync → dir fsync) completes before any record in
//! the segment can be acknowledged, so a durable record can never live in a
//! file whose dirent might vanish. The file is not extended before its
//! header is written, so a torn header write leaves a file shorter than a
//! header or an all-zero one (creation crashes recovery discards), never a
//! complete header that fails its checksum (durable damage, which recovery
//! refuses unless the durable proof and mark show that a header-only final
//! segment cannot hold an acknowledged record).
//!
//! Durability boundary contract: `durable_sequence` only advances after a
//! successful data sync and (for v2 volumes) mirrored proof publication.
//! A failed seal keeps the active segment (its
//! records stay pending) so a later barrier still syncs them. Callers must
//! treat *every* return from [`JournalWriter::append`] — including errors —
//! as a point where `durable_sequence` may have moved (an automatic roll
//! seals the previous segment); the volume appends only through
//! `Volume::append_record`, which promotes its overlay after every return.
//!
//! Persistence errors are never "retried" by repeating the syscall:
//! - A failed `fdatasync` leaves the dirty pages *clean and unpersisted* on
//!   Linux, so a second `fdatasync` succeeds without writing them. The
//!   writer fingerprints every record it accepts after the last successful
//!   sync and, after a sync failure, re-reads and rewrites that range in
//!   bounded chunks, verifies the fingerprint, and only then syncs again;
//!   bytes that changed or were lost from the cache refuse the barrier
//!   instead of being acknowledged (third review F01, BUG-021).
//! - A failed `write_at` may have persisted a prefix, leaving the file
//!   longer than the writer's logical end. The tail is truncated back to
//!   the logical end before anything is appended or the segment is sealed,
//!   and a seal waits for an fdatasync that covers the truncation. Until a
//!   complete record replaces the torn tail, `needs_tail_cleanup` tracks
//!   it; after that, the record's own pending sync does (`unsynced`, and
//!   `needs_redirty`, which reasserts the length, if that sync fails). While
//!   the truncation fails, appends and seals fail (F03, BUG-020).
//!
//! V2 volumes require two synced durable-proof copies before ACK or
//! checkpoint eligibility. Failure keeps the journal range pending for a
//! verified rewrite and proof retry. The old advisory mark remains an
//! additional lower bound, never the sole v2 evidence.
//!
//! After every successful durability barrier the writer records the synced
//! prefix in the durable mark (`journal/durable-mark`, see
//! `maki_format::journal::DurableMark`) with a plain, un-synced write. The
//! mark lets recovery tell durable-body corruption from a torn tail; it is
//! only ever a lower bound, so a failed mark write is logged, not fatal.

use std::collections::hash_map::DefaultHasher;
use std::hash::Hasher;
use std::ops::Range;
use std::sync::Arc;

use uuid::Uuid;

use maki_backing::{Backing, BackingFile};
use maki_format::durable_proof::{DurableProof, DurableProofSession, DurableProofStore};
use maki_format::journal::{
    checked_append_footprint, encode_record_parts, DurableMark, SegmentHeader, RECORD_HEADER_SIZE,
    SEGMENT_HEADER_SIZE,
};
use maki_format::layout;

use crate::error::CoreError;
use crate::fp;

#[derive(Debug, Clone)]
pub struct SegmentInfo {
    pub index: u64,
    pub base_sequence: u64,
    pub record_count: u64,
    pub size: u64,
}

impl SegmentInfo {
    /// Sequence of the last record in this segment, or of the last record
    /// before it if the segment is empty.
    pub fn last_sequence(&self) -> u64 {
        if self.record_count > 0 {
            self.base_sequence + self.record_count - 1
        } else {
            self.base_sequence.saturating_sub(1)
        }
    }
}

struct ActiveSegment {
    info: SegmentInfo,
    file: Arc<dyn BackingFile>,
    write_offset: u64,
    /// File offset up to which this segment has been fdatasync'd.
    synced_offset: u64,
    unsynced: bool,
    /// The visible file may extend beyond the last accepted record after a
    /// failed allocation/write. A complete retry removes the visible tail;
    /// a sync error separately requires reasserting the length below.
    needs_tail_cleanup: bool,
    /// Linux may clear dirty page-cache bits after writeback EIO, including
    /// a pending truncation. Reassert the accepted length and rewrite the
    /// accepted bytes before retrying sync; either alone is insufficient.
    needs_redirty: bool,
    /// Fingerprint of exactly the records accepted after synced_offset.
    /// Ephemeral state only: CRC32 cannot fingerprint self-checksummed
    /// record headers, which all have the same CRC residue.
    pending_fingerprint: StreamFingerprint,
}

/// The writer is constructed by volume recovery after validating required
/// evidence and acquiring the volume lock. Its resume hook is not a public
/// way to create a writer without those checks.
///
/// ```compile_fail
/// let _constructor = maki_core::journal::JournalWriter::resume;
/// ```
pub struct JournalWriter {
    backing: Arc<dyn Backing>,
    volume_uuid: Uuid,
    segment_size: u64,
    next_sequence: u64,
    appended_sequence: u64,
    durable_sequence: u64,
    sealed: Vec<SegmentInfo>,
    sealed_bytes: u64,
    active: Option<ActiveSegment>,
    next_segment_index: u64,
    /// A failed creation can leave a durable partial header even after its
    /// visible unlink. Keep its absence pending until the journal directory
    /// is synced, including when no active segment exists (BUG-060).
    creation_cleanup: Option<u64>,
    /// `journal/durable-mark`, opened lazily on the first successful sync.
    mark: Option<Arc<dyn BackingFile>>,
    /// Required v2 evidence, validated before the writer can be constructed.
    proof: DurableProof,
    /// The proof copies this writer's last publication wrote and synced.
    /// Starts empty on resume, so the first barrier preserves whatever
    /// recovery or an earlier process left; a failed publication empties it.
    proof_session: DurableProofSession,
    /// Sealed segments whose records are all at or below this sequence may
    /// be non-contiguous: they are checkpoint-covered survivors whose
    /// neighbours' deletion persisted (recovery accepts such holes, K-07)
    /// and the next checkpoint deletes them.
    holes_allowed_below: u64,
    /// Barriers on the active segment that failed since the writer resumed,
    /// at any step: tail truncation, rewrite, sync or proof publication
    /// (observability).
    sync_failures: u64,
    /// The last barrier on the active segment failed, or an append could not
    /// truncate a torn tail, and no barrier has succeeded since. Reported as
    /// uncertain writeback until a barrier succeeds (observability only).
    barrier_failed: bool,
    /// The last attempt to open or write the durable mark failed. Its
    /// failures are logged when they start and end, not once per barrier.
    mark_failing: bool,
}

impl JournalWriter {
    /// Resume after recovery. All `sealed` segments are fully durable;
    /// appends start a fresh segment.
    pub(crate) fn resume(
        backing: Arc<dyn Backing>,
        volume_uuid: Uuid,
        segment_size: u64,
        durable_sequence: u64,
        next_segment_index: u64,
        sealed: Vec<SegmentInfo>,
        proof: DurableProof,
    ) -> Self {
        Self {
            backing,
            volume_uuid,
            segment_size: effective_segment_size(segment_size),
            next_sequence: durable_sequence + 1,
            appended_sequence: durable_sequence,
            durable_sequence,
            sealed_bytes: sealed.iter().map(|segment| segment.size).sum(),
            sealed,
            active: None,
            next_segment_index,
            creation_cleanup: None,
            mark: None,
            proof,
            proof_session: DurableProofSession::default(),
            holes_allowed_below: 0,
            sync_failures: 0,
            barrier_failed: false,
            mark_failing: false,
        }
    }

    /// Whether accepted bytes, a torn tail's truncation or a failed
    /// creation's cleanup await a durable retry. No barrier succeeds until
    /// these obligations are completed.
    pub fn writeback_uncertain(&self) -> bool {
        self.barrier_failed
            || self.creation_cleanup.is_some()
            || self
                .active
                .as_ref()
                .map(|a| a.needs_redirty)
                .unwrap_or(false)
    }

    /// Barriers that failed since the writer resumed, at any step.
    pub fn sync_failures(&self) -> u64 {
        self.sync_failures
    }

    /// Declare that sealed segments covered by `checkpoint_sequence` need
    /// not be contiguous (see `holes_allowed_below`).
    pub fn allow_covered_holes_below(&mut self, checkpoint_sequence: u64) {
        self.holes_allowed_below = checkpoint_sequence;
        self.sanitize();
    }

    pub fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    pub fn appended_sequence(&self) -> u64 {
        self.appended_sequence
    }

    pub fn durable_sequence(&self) -> u64 {
        self.durable_sequence
    }

    pub fn segment_count(&self) -> usize {
        self.sealed.len() + usize::from(self.active.is_some())
    }

    /// Sealed segments on disk. Every one is durable (a seal syncs it), so
    /// a checkpoint can cover and delete it; the active segment never is.
    pub fn sealed_segment_count(&self) -> usize {
        self.sealed.len()
    }

    pub fn active_segment_index(&self) -> Option<u64> {
        self.active.as_ref().map(|a| a.info.index)
    }

    /// Index of the first segment holding a record newer than
    /// `checkpoint_sequence` (sealed first, then the active one).
    pub fn first_uncovered_segment_index(&self, checkpoint_sequence: u64) -> Option<u64> {
        self.sealed
            .iter()
            .chain(self.active.as_ref().map(|a| &a.info))
            .find(|s| s.record_count > 0 && s.last_sequence() > checkpoint_sequence)
            .map(|s| s.index)
    }

    /// Sealed segments whose every record is at or below
    /// `checkpoint_sequence` (deletable).
    pub fn covered_segment_count(&self, checkpoint_sequence: u64) -> usize {
        // The rule `delete_covered` deletes by.
        self.sealed
            .iter()
            .filter(|segment| segment.last_sequence() <= checkpoint_sequence)
            .count()
    }

    /// Bytes appended but not yet durable (admission control input).
    pub fn pending_bytes(&self) -> u64 {
        self.active
            .as_ref()
            .filter(|a| a.unsynced)
            .map(|a| a.write_offset.saturating_sub(a.synced_offset))
            .unwrap_or(0)
    }

    /// Total bytes of every journal segment on disk (sealed + active): the
    /// quantity a journal size limit bounds.
    pub fn total_bytes(&self) -> u64 {
        self.sealed_bytes + self.active.as_ref().map(|a| a.info.size).unwrap_or(0)
    }

    /// Exact bytes appending records of the given on-disk lengths would add
    /// to [`Self::total_bytes`], **including any new 48-byte segment headers an
    /// automatic roll creates**. Journal admission bounds against this, not
    /// the record payloads alone: at the hard limit a roll's header would
    /// otherwise push the on-disk total past a limit that record-only
    /// accounting reported as exact equality (review R08, 2026-09-07). The
    /// projection mirrors [`Self::append`]/`roll` step by step; `record_len` is
    /// the encoded record size (`RECORD_HEADER_SIZE + payload`), the same
    /// quantity those methods advance `write_offset` by.
    pub fn append_footprint(&self, record_lens: impl IntoIterator<Item = u64>) -> u64 {
        let active = self
            .active
            .as_ref()
            .map(|a| (a.write_offset, a.info.record_count));
        checked_append_footprint(
            self.segment_size,
            active,
            record_lens.into_iter().map(|len| (len, 1)),
        )
        .unwrap_or(u64::MAX)
    }

    /// fdatasync the active segment's pending records and publish the
    /// durable mark. On success `durable_sequence` covers every appended
    /// record. A failure at any step is counted and reported as a failed
    /// barrier until one succeeds.
    fn sync_active(&mut self) -> Result<(), CoreError> {
        let result = self.sync_active_steps();
        self.barrier_failed = result.is_err();
        if result.is_err() {
            self.sync_failures += 1;
        }
        result
    }

    fn sync_active_steps(&mut self) -> Result<(), CoreError> {
        let Some(active) = self.active.as_mut() else {
            return Ok(());
        };
        if !active.unsynced && !active.needs_tail_cleanup {
            return Ok(());
        }
        if active.needs_tail_cleanup || active.needs_redirty {
            // Even a segment with no new accepted records can have a torn
            // append. Its removal must be durable before a roll makes this
            // segment non-final, where recovery rejects every damaged byte.
            // A failed sync can also lose an earlier truncation while the
            // page cache still reports the accepted length (BUG-020).
            fp("journal.tail.truncate")?;
            active.file.set_len(active.write_offset)?;
        }
        if active.needs_redirty {
            // The earlier sync failed; on Linux the pages are clean and a
            // plain retry writes nothing. Rewrite the accepted range so the
            // sync below has something to persist (F01), refusing bytes
            // that no longer match what was accepted.
            fp("journal.rewrite")?;
            rewrite_verified_range(
                active.file.as_ref(),
                active.synced_offset..active.write_offset,
                active.pending_fingerprint.finish(),
            )?;
        }
        fp("journal.sync")?;
        if let Err(error) = active.file.sync_data() {
            active.needs_redirty = true;
            self.sanitize();
            return Err(error.into());
        }
        // Data sync alone cannot make a record checkpoint-eligible or ACKed.
        // Keep the old offset and fingerprint until both proof copies are
        // durable. A metadata failure leaves this full range retryable even
        // when no more journal bytes are appended.
        if self.appended_sequence > self.proof.durable_sequence && active.info.record_count > 0 {
            let mut candidate = self.proof.clone();
            candidate.durable_sequence = self.appended_sequence;
            candidate.segment_index = active.info.index;
            candidate.durable_size = active.write_offset;
            if let Err(error) = DurableProofStore::advance_in(
                self.backing.as_ref(),
                &mut candidate,
                &mut self.proof_session,
            ) {
                active.needs_redirty = true;
                self.sanitize();
                return Err(match error {
                    maki_format::FormatError::Io(error) => CoreError::Io(error),
                    error => CoreError::Format(error),
                });
            }
            self.proof = candidate;
        }
        active.unsynced = false;
        active.needs_tail_cleanup = false;
        active.needs_redirty = false;
        active.pending_fingerprint = StreamFingerprint::new();
        active.synced_offset = active.write_offset;
        self.durable_sequence = self.appended_sequence;
        let mark = DurableMark {
            segment_index: active.info.index,
            durable_size: active.write_offset,
        };
        self.write_mark(mark);
        self.sanitize();
        Ok(())
    }

    /// Best-effort, never fsync'd (see module docs): a mark can only make
    /// recovery *stricter* about bytes that are provably durable. It is
    /// written after every barrier, so a persistent fault on its file is
    /// logged when it starts and when the mark is written again, not on
    /// every barrier.
    fn write_mark(&mut self, mark: DurableMark) {
        match self.store_mark(&mark) {
            Err((what, error)) if !self.mark_failing => {
                self.mark_failing = true;
                tracing::warn!(
                    segment = mark.segment_index,
                    "journal durable mark {what}: {error}; recovery may have an older mark \
                     or no mark for this segment"
                );
            }
            Ok(()) if self.mark_failing => {
                self.mark_failing = false;
                tracing::info!(
                    segment = mark.segment_index,
                    "journal durable mark written again"
                );
            }
            _ => {}
        }
    }

    fn store_mark(&mut self, mark: &DurableMark) -> Result<(), (&'static str, std::io::Error)> {
        let file = match &self.mark {
            Some(file) => file,
            None => self.mark.insert(
                self.backing
                    .open(layout::JOURNAL_DURABLE_MARK, true)
                    .map_err(|error| ("unavailable", error))?,
            ),
        };
        file.write_at(0, &mark.encode())
            .map_err(|error| ("write failed", error))
    }

    /// Sync the active segment (if it has pending records) and retire it to
    /// the sealed list. On a sync failure the segment stays active and
    /// unsynced so a later barrier still covers its records.
    fn seal_active(&mut self) -> Result<(), CoreError> {
        self.sync_active()?;
        if let Some(active) = self.active.take() {
            self.sealed_bytes += active.info.size;
            self.sealed.push(active.info);
        }
        self.sanitize();
        Ok(())
    }

    /// Make a failed creation's removal durable before a barrier or index
    /// reuse. A prior attempt may already have removed the visible file but
    /// failed its directory sync; absence alone does not complete cleanup.
    fn cleanup_failed_creation(&mut self) -> Result<(), CoreError> {
        let Some(index) = self.creation_cleanup else {
            return Ok(());
        };
        match self.backing.remove(&layout::journal_segment(index)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        self.backing.sync_dir(layout::JOURNAL_DIR)?;
        self.creation_cleanup = None;
        Ok(())
    }

    fn roll(&mut self) -> Result<(), CoreError> {
        let index = self.next_segment_index;
        // Refuse exhaustion before syncing the previous segment or creating
        // a header whose index could not advance without wrapping/reuse.
        let next_segment_index = index
            .checked_add(1)
            .ok_or_else(|| CoreError::Corrupt("journal segment index exhausted".into()))?;
        self.cleanup_failed_creation()?;
        let path = layout::journal_segment(index);
        // Indexes are never reused (S-03), and a failed creation's file is
        // gone once its cleanup above completed, so nothing this writer
        // made can be under the new name. Whatever is there (a numbering
        // fault, a copied segment) may hold acknowledged records: refuse
        // before anything changes instead of truncating it. The volume lock
        // keeps every other writer out between this check and the open.
        if self.backing.exists(&path)? {
            let name = path.rsplit('/').next().unwrap_or(&path);
            return Err(CoreError::Corrupt(format!(
                "journal segment {name} already exists although the writer's next segment \
                 index is {index}; refusing to overwrite it"
            )));
        }
        self.seal_active()?;
        let base_sequence = self.next_sequence;

        let result: Result<Arc<dyn BackingFile>, CoreError> = (|| {
            fp("journal.segment.create")?;
            let file = self.backing.open(&path, true)?;
            // Never extend the file before its header is written. A header
            // write that persists only a prefix must leave a file shorter
            // than a header, which recovery discards as an unfinished
            // creation; a file preallocated to the full header length would
            // instead show a complete header with a bad checksum, which
            // recovery treats as durable damage unless the durable proof and
            // mark rule out a record there (a header-only final segment above
            // every segment they name, the state older writers that
            // preallocated left). The header's blocks are allocated by its
            // write and made durable by the sync below, before any record
            // (with its own exact-range reservation) can follow.
            let header = SegmentHeader {
                segment_index: index,
                volume_uuid: self.volume_uuid,
                base_sequence,
            };
            file.write_at(0, &header.encode())?;
            fp("journal.segment.header_sync")?;
            file.sync_data()?;
            fp("journal.segment.dirsync")?;
            self.backing.sync_dir(layout::JOURNAL_DIR)?;
            Ok(file)
        })();

        match result {
            Ok(file) => {
                self.next_segment_index = next_segment_index;
                self.active = Some(ActiveSegment {
                    info: SegmentInfo {
                        index,
                        base_sequence,
                        record_count: 0,
                        size: SEGMENT_HEADER_SIZE as u64,
                    },
                    file,
                    write_offset: SEGMENT_HEADER_SIZE as u64,
                    synced_offset: SEGMENT_HEADER_SIZE as u64,
                    unsynced: false,
                    needs_tail_cleanup: false,
                    needs_redirty: false,
                    pending_fingerprint: StreamFingerprint::new(),
                });
                // Point the mark at the new segment (header only) so it
                // names the newest segment index even before the first
                // sync; recovery continues numbering above it.
                self.write_mark(DurableMark {
                    segment_index: index,
                    durable_size: SEGMENT_HEADER_SIZE as u64,
                });
                self.sanitize();
                Ok(())
            }
            Err(e) => {
                // Background writeback may already have persisted a partial
                // header and its inode. Preserve the original creation error,
                // but retain any cleanup failure for FLUSH/FUA and index reuse.
                self.creation_cleanup = Some(index);
                if let Err(error) = self.cleanup_failed_creation() {
                    tracing::warn!("journal failed-creation cleanup deferred: {error}");
                }
                self.sanitize();
                Err(e)
            }
        }
    }

    /// Validate counters and choose whether an append must roll before any
    /// caller reserves or synchronizes storage on its behalf.
    pub(crate) fn check_append(&self, payload_len: usize) -> Result<(u64, bool), CoreError> {
        // MAX is a next-value sentinel, not a writable sequence.
        let next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or_else(|| CoreError::Corrupt("journal sequence exhausted".into()))?;
        let active = self
            .active
            .as_ref()
            .map(|a| (a.info.record_count, a.write_offset));
        let needs_roll = self.needs_roll(active, payload_len);
        if needs_roll && self.next_segment_index == u64::MAX {
            return Err(CoreError::Corrupt("journal segment index exhausted".into()));
        }
        Ok((next_sequence, needs_roll))
    }

    /// [`Self::check_append`] for consecutive appends of these payload
    /// lengths, so that a caller reserving storage for a whole request
    /// refuses on the counters before it reserves anything. The segment
    /// rolls the appends would take are simulated as `append` takes them.
    pub(crate) fn check_appends(
        &self,
        payload_lens: impl IntoIterator<Item = usize>,
    ) -> Result<(), CoreError> {
        let mut next_sequence = self.next_sequence;
        let mut next_segment_index = self.next_segment_index;
        let mut active = self
            .active
            .as_ref()
            .map(|a| (a.info.record_count, a.write_offset));
        for payload_len in payload_lens {
            next_sequence = next_sequence
                .checked_add(1)
                .ok_or_else(|| CoreError::Corrupt("journal sequence exhausted".into()))?;
            if self.needs_roll(active, payload_len) {
                if next_segment_index == u64::MAX {
                    return Err(CoreError::Corrupt("journal segment index exhausted".into()));
                }
                next_segment_index += 1;
                active = Some((0, SEGMENT_HEADER_SIZE as u64));
            }
            let (record_count, write_offset) = active.as_mut().expect("active after roll");
            *record_count += 1;
            *write_offset =
                write_offset.saturating_add(RECORD_HEADER_SIZE as u64 + payload_len as u64);
        }
        Ok(())
    }

    /// Whether an append of `payload_len` to a segment holding
    /// `(record_count, write_offset)`, or to none, must roll first.
    fn needs_roll(&self, active: Option<(u64, u64)>, payload_len: usize) -> bool {
        let record_len = RECORD_HEADER_SIZE as u64 + payload_len as u64;
        match active {
            None => true,
            Some((record_count, write_offset)) => {
                record_count > 0 && write_offset + record_len > self.segment_size
            }
        }
    }

    /// Append one ciphertext record. Returns its sequence. On error, no
    /// sequence is consumed and the journal remains consistent — but
    /// `durable_sequence` may still have advanced (an automatic roll seals
    /// the previous segment before the failure).
    pub fn append(&mut self, unit_index: u64, payload: &[u8]) -> Result<u64, CoreError> {
        let (next_sequence, needs_roll) = self.check_append(payload.len())?;
        let sequence = self.next_sequence;
        let bytes = encode_record_parts(sequence, unit_index, payload)?;
        if needs_roll {
            self.roll()?;
        }
        let active = self.active.as_mut().expect("active segment after roll");
        if active.needs_tail_cleanup {
            // A shorter retry cannot overwrite the whole failed prefix.
            // A complete record removes the visible tail below. If its
            // later sync fails, needs_redirty also reasserts this length.
            let truncated =
                fp("journal.tail.truncate").and_then(|()| active.file.set_len(active.write_offset));
            if let Err(error) = truncated {
                // Every barrier fails too until the tail is truncated.
                self.barrier_failed = true;
                return Err(error.into());
            }
        }
        // The accepted logical end must never outrun physical filesystem
        // allocation. Keep cleanup armed while allocation/write may have
        // extended the file; only a fully written record clears it.
        active.needs_tail_cleanup = true;
        active
            .file
            .allocate_range(active.write_offset, bytes.len() as u64)?;
        fp("journal.append.write")?;
        if let Err(error) = active.file.write_at(active.write_offset, &bytes) {
            // The write may have persisted a prefix: the file can now be
            // longer than the logical end, holding a torn record that a
            // shorter successor would not cover (F03).
            active.needs_tail_cleanup = true;
            self.sanitize();
            return Err(error.into());
        }
        active.pending_fingerprint.write(&bytes);
        active.write_offset += bytes.len() as u64;
        active.info.record_count += 1;
        active.info.size = active.write_offset;
        active.unsynced = true;
        active.needs_tail_cleanup = false;
        self.next_sequence = next_sequence;
        self.appended_sequence = sequence;
        self.sanitize();
        Ok(sequence)
    }

    /// Make all appended records durable (FLUSH barrier / FUA tail).
    pub fn sync(&mut self) -> Result<u64, CoreError> {
        self.cleanup_failed_creation()?;
        // Every sealed segment was synced before it was sealed (a failed
        // seal keeps the segment active), so the active segment is the only
        // possible holder of pending records: its sync advances
        // `durable_sequence`, and with nothing pending the two are equal.
        self.sync_active()?;
        self.sanitize();
        Ok(self.durable_sequence)
    }

    /// Structural invariants of the writer (SPEC §23–§25). Panics on
    /// violation; debug builds run it after every mutation.
    ///
    /// * `durable_sequence <= appended_sequence < next_sequence` and the
    ///   two differ by exactly one.
    /// * Sealed segments carry strictly increasing indexes and contiguous
    ///   base sequences of at least 1 (a checkpoint-covered prefix may skip
    ///   sequences where deletions were lost, never repeat them); the
    ///   active segment (if any) follows them and its records end exactly
    ///   at `appended_sequence`.
    /// * The active segment's synced prefix never exceeds its size, an
    ///   unsynced segment has bytes past the synced prefix, and a synced one
    ///   has none.
    /// * The file is exactly as long as the logical end unless a torn tail
    ///   is known and its cleanup still awaits a sync.
    /// * Every sealed segment is fully durable: its last record is at or
    ///   below `durable_sequence`.
    /// * `next_segment_index` is above every segment index in use.
    pub fn check_invariants(&self) {
        if let Some(index) = self.creation_cleanup {
            assert!(
                self.active.is_none() && index == self.next_segment_index,
                "journal sanitizer: failed creation cleanup does not name the inactive next index"
            );
        }
        assert!(
            self.durable_sequence <= self.appended_sequence,
            "journal sanitizer: durable {} > appended {}",
            self.durable_sequence,
            self.appended_sequence
        );
        assert_eq!(
            self.next_sequence,
            self.appended_sequence + 1,
            "journal sanitizer: next sequence not appended + 1"
        );
        let mut sealed_bytes = 0;
        let mut prev_index: Option<u64> = None;
        let mut expected_base: Option<u64> = None;
        let all = self
            .sealed
            .iter()
            .map(|s| (s, false))
            .chain(self.active.as_ref().map(|a| (&a.info, true)));
        for (seg, is_active) in all {
            if !is_active {
                sealed_bytes += seg.size;
            }
            if let Some(p) = prev_index {
                assert!(
                    seg.index > p,
                    "journal sanitizer: segment {} after {}",
                    seg.index,
                    p
                );
            }
            prev_index = Some(seg.index);
            assert!(
                seg.index < self.next_segment_index,
                "journal sanitizer: segment {} >= next index {}",
                seg.index,
                self.next_segment_index
            );
            assert!(
                seg.base_sequence >= 1,
                "journal sanitizer: segment {} has base sequence 0",
                seg.index
            );
            if let Some(base) = expected_base {
                // A covered hole skips sequences; it never repeats them.
                let hole_is_covered = base <= self.holes_allowed_below + 1
                    && seg.base_sequence > base
                    && seg.base_sequence <= self.holes_allowed_below + 1;
                assert!(
                    seg.base_sequence == base || hole_is_covered,
                    "journal sanitizer: segment {} base {} not contiguous (expected {base})",
                    seg.index,
                    seg.base_sequence
                );
            }
            expected_base = Some(seg.base_sequence + seg.record_count);
            assert!(
                seg.size >= SEGMENT_HEADER_SIZE as u64,
                "journal sanitizer: segment {} smaller than its header",
                seg.index
            );
            if !is_active && seg.record_count > 0 {
                assert!(
                    seg.last_sequence() <= self.durable_sequence,
                    "journal sanitizer: sealed segment {} ends at {} past durable {}",
                    seg.index,
                    seg.last_sequence(),
                    self.durable_sequence
                );
            }
        }
        assert_eq!(self.sealed_bytes, sealed_bytes, "sealed journal byte count");
        if let Some(a) = &self.active {
            assert_eq!(
                a.info.base_sequence + a.info.record_count,
                self.next_sequence,
                "journal sanitizer: active segment does not end at next sequence"
            );
            assert_eq!(
                a.write_offset, a.info.size,
                "journal sanitizer: size != offset"
            );
            assert!(
                a.synced_offset <= a.write_offset,
                "journal sanitizer: synced past written"
            );
            if !a.needs_tail_cleanup {
                // The physical file must end exactly at the logical end;
                // a longer file is a torn record the seal would carry into
                // a non-final segment (F03). Unreadable length = skip.
                if let Ok(len) = a.file.len() {
                    assert_eq!(
                        len, a.write_offset,
                        "journal sanitizer: segment {} file length != logical end",
                        a.info.index
                    );
                }
            }
            if a.unsynced {
                assert!(
                    a.synced_offset < a.write_offset,
                    "journal sanitizer: unsynced segment with nothing pending"
                );
            } else {
                assert_eq!(
                    a.synced_offset, a.write_offset,
                    "journal sanitizer: synced segment with pending bytes"
                );
                assert_eq!(
                    self.durable_sequence, self.appended_sequence,
                    "journal sanitizer: fully synced but durable lags appended"
                );
            }
        } else {
            assert_eq!(
                self.durable_sequence, self.appended_sequence,
                "journal sanitizer: no active segment but durable lags appended"
            );
        }
    }

    #[cfg(debug_assertions)]
    fn sanitize(&self) {
        self.check_invariants();
    }

    #[cfg(not(debug_assertions))]
    #[inline(always)]
    fn sanitize(&self) {}

    /// Delete sealed segments fully covered by `checkpoint_sequence`.
    /// Returns how many were deleted. The caller fsyncs the journal dir.
    pub fn delete_covered(&mut self, checkpoint_sequence: u64) -> Result<usize, CoreError> {
        self.cleanup_failed_creation()?;
        let mut kept = Vec::new();
        let mut deleted = 0usize;
        let mut error: Option<CoreError> = None;
        for seg in self.sealed.drain(..) {
            let covered = seg.last_sequence() <= checkpoint_sequence;
            if covered && error.is_none() {
                let step: Result<(), CoreError> = (|| {
                    fp("checkpoint.segment_delete")?;
                    // A covered segment already gone (removed by hand, an
                    // unlink whose reply was lost) is the state this step
                    // wants; failing at it on every checkpoint would keep
                    // the later covered segments and the overlay forever.
                    // The caller's directory sync still follows.
                    match self.backing.remove(&layout::journal_segment(seg.index)) {
                        Ok(()) => Ok(()),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            tracing::warn!(
                                segment = seg.index,
                                "journal checkpoint: covered segment was already gone"
                            );
                            Ok(())
                        }
                        Err(error) => Err(error.into()),
                    }
                })();
                match step {
                    Ok(()) => {
                        self.sealed_bytes -= seg.size;
                        deleted += 1;
                    }
                    Err(e) => {
                        error = Some(e);
                        kept.push(seg);
                    }
                }
            } else {
                kept.push(seg);
            }
        }
        self.sealed = kept;
        self.sanitize();
        match error {
            Some(e) => Err(e),
            None => Ok(deleted),
        }
    }
}

/// An ephemeral content fingerprint whose value depends only on the bytes
/// fed to it, never on how a caller splits them into [`Self::write`] calls:
/// the writer feeds one call per record, recovery one per header and
/// payload chunk, and [`rewrite_verified_range`] one per read chunk.
///
/// The [`Hasher`] trait does not promise that adjacent `write` calls hash
/// like one, and `DefaultHasher`'s algorithm is unspecified, so the bytes
/// reach the hasher in fixed blocks: the same byte stream always makes the
/// same sequence of hasher calls, whatever the toolchain's hasher does
/// with them. Never written to disk.
#[derive(Clone)]
pub(crate) struct StreamFingerprint<H = DefaultHasher> {
    hasher: H,
    block: [u8; FINGERPRINT_BLOCK],
    filled: usize,
}

const FINGERPRINT_BLOCK: usize = 64;

impl StreamFingerprint {
    pub(crate) fn new() -> Self {
        Self::with_hasher(DefaultHasher::new())
    }
}

impl<H: Hasher + Clone> StreamFingerprint<H> {
    fn with_hasher(hasher: H) -> Self {
        Self {
            hasher,
            block: [0; FINGERPRINT_BLOCK],
            filled: 0,
        }
    }

    pub(crate) fn write(&mut self, mut bytes: &[u8]) {
        if self.filled > 0 {
            let take = (FINGERPRINT_BLOCK - self.filled).min(bytes.len());
            self.block[self.filled..self.filled + take].copy_from_slice(&bytes[..take]);
            self.filled += take;
            bytes = &bytes[take..];
            if self.filled < FINGERPRINT_BLOCK {
                return;
            }
            self.hasher.write(&self.block);
            self.filled = 0;
        }
        let mut blocks = bytes.chunks_exact(FINGERPRINT_BLOCK);
        for block in &mut blocks {
            self.hasher.write(block);
        }
        let rest = blocks.remainder();
        self.block[..rest.len()].copy_from_slice(rest);
        self.filled = rest.len();
    }

    pub(crate) fn finish(&self) -> u64 {
        let mut hasher = self.hasher.clone();
        hasher.write(&self.block[..self.filled]);
        hasher.finish()
    }
}

/// Redirty the accepted journal image using bounded scratch space, and
/// verify that re-read bytes still match the original in-memory fingerprint.
/// No successful durability boundary may follow a changed or lost cache
/// image. Callers fdatasync only after this verification succeeds.
pub(crate) fn rewrite_verified_range(
    file: &dyn BackingFile,
    range: Range<u64>,
    expected_fingerprint: u64,
) -> Result<(), CoreError> {
    rewrite_verified_range_with_progress(file, range, expected_fingerprint, &|| {})
}

pub(crate) fn rewrite_verified_range_with_progress(
    file: &dyn BackingFile,
    range: Range<u64>,
    expected_fingerprint: u64,
    progress: &crate::recovery::RecoveryProgress<'_>,
) -> Result<(), CoreError> {
    let mut buffer = [0u8; 64 * 1024];
    let mut fingerprint = StreamFingerprint::new();
    let mut offset = range.start;
    while offset < range.end {
        let len = (range.end - offset).min(buffer.len() as u64) as usize;
        let chunk = &mut buffer[..len];
        file.read_at(offset, chunk)?;
        fingerprint.write(chunk);
        file.write_at(offset, chunk)?;
        offset += len as u64;
        progress();
    }
    if fingerprint.finish() != expected_fingerprint {
        return Err(CoreError::Corrupt(
            "journal bytes changed after validation; refusing a durability acknowledgement".into(),
        ));
    }
    Ok(())
}

/// The segment size the writer actually rolls at for a configured value
/// (a floor keeps the header plus one small record possible).
pub fn effective_segment_size(configured: u64) -> u64 {
    configured.max(SEGMENT_HEADER_SIZE as u64 + 64)
}

#[cfg(test)]
mod fingerprint_tests {
    use std::hash::Hasher;

    use super::StreamFingerprint;

    fn fingerprint(bytes: &[u8], chunk: usize) -> u64 {
        let mut fingerprint = StreamFingerprint::new();
        for piece in bytes.chunks(chunk) {
            fingerprint.write(piece);
        }
        fingerprint.write(&[]);
        fingerprint.finish()
    }

    /// The writer, recovery's scanner and the verified rewrite each split
    /// the same bytes differently; their fingerprints must still agree.
    #[test]
    fn the_fingerprint_does_not_depend_on_write_boundaries() {
        let bytes: Vec<u8> = (0..70_000u32).map(|i| (i * 31 % 251) as u8).collect();
        for len in [0, 1, 63, 64, 65, 127, 128, 4_096, 70_000] {
            let bytes = &bytes[..len];
            let whole = fingerprint(bytes, len.max(1));
            for chunk in [1, 7, 32, 37, 48, 63, 64, 65, 4_096, 64 * 1024] {
                assert_eq!(fingerprint(bytes, chunk), whole, "{len} bytes in {chunk}");
            }
        }
    }

    /// A hasher that, unlike std's SipHash today, does not merge adjacent
    /// `write` calls: each call's length is part of the hash.
    #[derive(Clone, Default)]
    struct Unmerged(Vec<u8>);

    impl Hasher for Unmerged {
        fn write(&mut self, bytes: &[u8]) {
            self.0
                .extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            self.0.extend_from_slice(bytes);
        }
        fn finish(&self) -> u64 {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            hasher.write(&self.0);
            hasher.finish()
        }
    }

    /// The agreement holds for a hasher whose value depends on its `write`
    /// boundaries, which the `Hasher` trait allows: the fingerprint makes
    /// the same hasher calls however the bytes were split.
    #[test]
    fn the_fingerprint_does_not_rely_on_the_hasher_merging_writes() {
        let bytes: Vec<u8> = (0..5_000u32).map(|i| (i * 17 % 253) as u8).collect();
        let unmerged = |chunk: usize| {
            let mut fingerprint = StreamFingerprint::with_hasher(Unmerged::default());
            for piece in bytes.chunks(chunk) {
                fingerprint.write(piece);
            }
            fingerprint.finish()
        };
        let whole = unmerged(bytes.len());
        for chunk in [1, 7, 32, 48, 63, 64, 65, 1_000] {
            assert_eq!(unmerged(chunk), whole, "chunks of {chunk}");
        }
    }

    #[test]
    fn the_fingerprint_binds_content_and_length() {
        let bytes = vec![0x5a; 200];
        let whole = fingerprint(&bytes, 200);
        let mut changed = bytes.clone();
        changed[130] ^= 1;
        assert_ne!(fingerprint(&changed, 200), whole);
        assert_ne!(fingerprint(&bytes[..199], 199), whole);
        let mut longer = bytes.clone();
        longer.push(0x5a);
        assert_ne!(fingerprint(&longer, 201), whole);
        // A clone continues the same stream (recovery forks per record).
        let mut fork = StreamFingerprint::new();
        fork.write(&bytes[..100]);
        let mut clone = fork.clone();
        clone.write(&bytes[100..]);
        assert_eq!(clone.finish(), whole);
    }
}
