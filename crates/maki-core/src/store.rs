//! Slot store: shard data files, allocation maps, shard catalog (SPEC §22).
//!
//! Read classification (SPEC §22):
//! - shard absent from catalog → unwritten zero
//! - allocation bit 0 → the slot decides: a slot with no written byte is
//!   unwritten zero, a valid header for the unit is served, anything else is
//!   EIO (see below)
//! - bit 1, slot invalid/missing → EIO (never fabricated data)
//! - bit 1, slot valid → ciphertext
//!
//! Shard creation protocol: data file + both allocation maps are created, synced,
//! and their dirents made durable *before* the catalog commits the shard —
//! a crash in between leaves harmless orphans, never a cataloged shard with
//! missing metadata. Every catalog commit publishes the whole in-memory
//! catalog, so a shard adopted at open (see below) gets its map stored
//! before *any* commit — the one in `persist_allocations` and the one made
//! by another shard's creation alike (K-03). The loaded catalog copy is not
//! trusted as durable either: after a failed sync and a plain restart it can
//! exist only in the page cache (K-01), so a catalog that names a shard is
//! stored again before the first record for a loaded shard is accepted.
//!
//! Allocation persistence: a shard's dirty flag is cleared only after the
//! data-directory fsync that makes the fresh A/B copy's dirent durable has
//! succeeded. Clearing it earlier lets a retried checkpoint skip the step,
//! after which a crash can drop the never-dir-synced copy and reclassify
//! written slots as unwritten zeros.
//!
//! Slot headers are authoritative; the catalog and the allocation maps are
//! accelerators. An A/B record can legitimately fall back to its older side
//! (a torn write during a crash, or later damage to the newer copy), and the
//! older side does not know about the newest shard or the most recently
//! allocated slots. Treating "bit 0" as unwritten would then return zeros
//! for checkpointed data. So a data file the catalog does not list is
//! adopted at open, and a slot whose bit is 0 is probed: a header that
//! decodes for that unit is served (or, if its body is damaged, reported as
//! EIO), and only a slot with no written byte reads as zeros — a hole is
//! never partly written, so any other undecodable header is damage (EIO),
//! and so is an all-zero header over ciphertext bytes that are not all zero
//! (a zeroed header sector). The bytes a slot write can reach are its header
//! and its ciphertext area (`slot_extent`); the alignment padding after them
//! is never written.
//!
//! A data file is created at its physical size and synced before the shard
//! is used, so a shorter file was truncated (media damage), unless the shard
//! was never written into (uncataloged, empty allocation map, no written slot
//! byte below the end of the file: creation never finished, and after a failed
//! sync plus a restart even a full-size page-cache view proves nothing — the
//! size is re-established before the shard is written to or cataloged). A truncated file's cleared slots
//! beyond the end are marked allocated at open, because the next slot write
//! past the end would zero-fill them and turn the evidence into holes; they
//! read as EIO until rewritten (`ShortFile`, `prove_data_file`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use maki_backing::{Backing, BackingFile};
use maki_format::ab::{AbRecord, AbStore};
use maki_format::allocation::AllocationMap;
use maki_format::catalog::ShardCatalog;
use maki_format::geometry::Geometry;
use maki_format::layout;
use maki_format::slot::{SlotHeader, SLOT_HEADER_SIZE};
use maki_format::superblock::{load_volume_superblock, VolumeSuperblock};

use crate::error::CoreError;
use crate::fp;

/// The result of [`SlotStore::read_slot`], the tests' whole-slot read.
/// The volume reads a slot as a header and then, only when it needs the
/// payload, its ciphertext (`scan_slot_header` and `read_ciphertext`).
pub enum SlotRead {
    /// Unwritten: reads as zeros.
    Zero,
    /// Valid ciphertext with its write sequence.
    Ciphertext { write_sequence: u64, data: Vec<u8> },
}

/// Why a shard's data file was shorter than its physical size
/// (`units_per_shard × slot_size`) at open. The file is created at that size
/// and synced before its first allocation copy is stored (`ensure_shard`), so
/// it never legitimately ends before a slot once the shard is in use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ShortFile {
    /// Not named by the loaded catalog copy, with an empty allocation map
    /// and no slot below the end of the file that shows a write (a written
    /// byte; for a file of full length, a written header byte, see `open`):
    /// nothing ever wrote into the shard, so its creation never finished and nothing
    /// proves the file's size durable — the `set_len`
    /// was lost with the crash (short file), or its sync failed before a
    /// plain restart and the page cache still shows the full size (K-01).
    /// No slot holds data, so its holes are holes; the size is
    /// re-established before the shard is written to or cataloged.
    Unproven,
    /// Truncated after creation: media damage. Every cleared slot beyond the
    /// end was marked allocated at open so it reads as allocated-but-invalid
    /// (EIO) rather than as a hole once the file grows back.
    Truncated,
}

struct Shard {
    /// Failed reservation syncs can clear checkpoint writes to this data file.
    reservation_failures: Arc<AtomicU64>,
    alloc: AllocationMap,
    /// Complete slot extents reserved and synced in this open session.
    /// Logical allocation bits and loaded slot headers do not prove physical
    /// extent durability after a failed barrier, so this starts empty on open.
    /// Clear a range before attempting to punch it, including failed punches.
    reserved: AllocationMap,
    alloc_ab: AbStore,
    data: Arc<dyn BackingFile>,
    dirty_alloc: bool,
    /// Both allocation copies are proven durable in this store session.
    /// Loaded copies may be cache-only after a failed sync and a restart:
    /// first reservation or metadata persistence reestablishes both copies
    /// and their dirents before this flag is set.
    map_stored: bool,
    /// The data file's physical size is not proven durable (short at open,
    /// or never written into). `prove_data_file` re-establishes and
    /// syncs it before the first slot write into the shard and before the
    /// shard is cataloged, after persisting the damage marks the extension
    /// would otherwise erase; a restart before then re-derives the same
    /// marks from the still-short file.
    short: Option<ShortFile>,
    discard: Option<AllocationMap>,
    discard_ab: Option<AbStore>,
    dirty_discard: bool,
}

pub(crate) struct CheckpointSlotTarget {
    unit: u64,
    offset: u64,
    data: Arc<dyn BackingFile>,
}

struct CheckpointShard {
    data: Arc<dyn BackingFile>,
    reservation_failures: Arc<AtomicU64>,
    prepared_reservation_failures: u64,
}

pub(crate) struct CheckpointSlotPlan {
    targets: Vec<CheckpointSlotTarget>,
    shards: Vec<CheckpointShard>,
    max_ciphertext_size: usize,
}

/// The header of a slot holding `ciphertext` as `unit`'s version
/// `write_sequence`, refusing a write no reader would accept: a sequence of
/// 0 (`SlotHeader::decode` rejects it) or a ciphertext above the volume's
/// maximum. The one encoder of both slot writers, the live checkpoint's
/// [`CheckpointSlotPlan::write`] and recovery replay's
/// [`SlotStore::write_slot`].
fn encode_slot_header(
    unit: u64,
    write_sequence: u64,
    ciphertext: &[u8],
    max_ciphertext_size: usize,
) -> Result<[u8; SLOT_HEADER_SIZE as usize], CoreError> {
    if write_sequence == 0 {
        return Err(CoreError::Corrupt(
            "slot write sequence must be positive".into(),
        ));
    }
    if ciphertext.len() > max_ciphertext_size {
        return Err(CoreError::Corrupt(format!(
            "ciphertext {} exceeds max {max_ciphertext_size}",
            ciphertext.len()
        )));
    }
    let header = SlotHeader {
        unit_index: unit,
        write_sequence,
        ciphertext_len: ciphertext.len() as u32,
        flags: 0,
        ciphertext_crc: crc32fast::hash(ciphertext),
    };
    Ok(header.try_encode()?)
}

/// Write a slot at `offset`: its header, then the ciphertext after it.
/// Header and payload are journal-protected until the shard barrier;
/// writing them separately avoids a second ciphertext-sized allocation.
fn write_slot_at(
    data: &dyn BackingFile,
    offset: u64,
    header: &[u8; SLOT_HEADER_SIZE as usize],
    ciphertext: &[u8],
) -> Result<(), CoreError> {
    SlotHeader::write_at(data, offset, header)?;
    data.write_at(offset + u64::from(SLOT_HEADER_SIZE), ciphertext)?;
    Ok(())
}

impl CheckpointSlotPlan {
    /// Refuse publication when a reservation's shard sync failed after this
    /// plan was prepared: that failed fsync may have cleared the dirty bits
    /// of the slot data this plan wrote without the volume lock. A plan
    /// with no targets (idle, or v3 tombstones only) wrote no slot data,
    /// so an unrelated reservation failure cannot cost it anything.
    pub(crate) fn validate_reservation_barriers(&self) -> Result<(), CoreError> {
        if self.shards.iter().any(|shard| {
            let failures = shard.reservation_failures.load(Ordering::Acquire);
            failures == u64::MAX || failures != shard.prepared_reservation_failures
        }) {
            return Err(CoreError::Durability(
                "reservation sync failed during checkpoint; retain journal and rewrite slots"
                    .into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn write(
        &self,
        index: usize,
        write_sequence: u64,
        ciphertext: &[u8],
    ) -> Result<(), CoreError> {
        let target = self.targets.get(index).ok_or_else(|| {
            CoreError::Corrupt("checkpoint slot plan does not match its snapshot".into())
        })?;
        let header = encode_slot_header(
            target.unit,
            write_sequence,
            ciphertext,
            self.max_ciphertext_size,
        )?;
        write_slot_at(target.data.as_ref(), target.offset, &header, ciphertext)
    }

    pub(crate) fn sync_shards(&self) -> Result<(), CoreError> {
        for shard in &self.shards {
            fp("checkpoint.shard_sync")?;
            shard.data.sync_data()?;
        }
        Ok(())
    }
}

pub struct SlotStore {
    /// Used by every shard unless the backing guarantees independent file
    /// syncs. A failed sync on a shared arena may discard another shard's writes.
    shared_reservation_failures: Option<Arc<AtomicU64>>,
    backing: Arc<dyn Backing>,
    geometry: Geometry,
    catalog: ShardCatalog,
    catalog_ab: AbStore,
    /// The in-memory catalog is not proven durable in this store session:
    /// it names shards adopted from the data directory that the loaded copy
    /// did not list, or the loaded copy itself may be cache-only after a
    /// failed sync and a plain restart (K-01). Stored by the next
    /// allocation persist, which every reservation of a loaded shard runs
    /// first, so no write record is accepted while a shard's entry is
    /// volatile. A v3 discard tombstone is appended without a reservation;
    /// it needs no slot, and replay applies it to the shard in memory,
    /// cataloged or adopted, so a volatile entry puts nothing at risk.
    catalog_dirty: bool,
    // Counts of shards that still need the corresponding metadata barrier.
    // A failed barrier keeps its count until directory durability is proven.
    pending_allocations: usize,
    pending_discards: usize,
    /// Ordered by shard index, which is the order every pass over the
    /// shards takes. Which shard's metadata is written first decides
    /// nothing (the shards are independent and the commit points follow
    /// the whole pass), but a fault injected at the n-th backing operation,
    /// or a power loss that keeps the first n, must meet the same operation
    /// every time, or a failing seed cannot be run again (a hash map's
    /// order differs from one process to the next).
    shards: BTreeMap<u64, Shard>,
    /// How many units had their bit repaired from slot headers at open.
    /// A count, not a list: only the number is reported, and a list grew
    /// with the damage (8 bytes per unit, 134 MiB for a 64 GiB shard of
    /// 4 KiB units) for the whole session.
    repaired_units: u64,
    /// How many units were marked allocated at open because their slot lay
    /// beyond the end of a truncated data file (`ShortFile::Truncated`).
    damaged_units: u64,
    /// Units the read path served from a slot whose bit is clear although
    /// the loaded allocation copy decoded (with both copies valid the
    /// open-time audit does not run). Each is recorded, and logged, once;
    /// the next allocation persist sets the bit of each slot that still
    /// holds a header for its unit, as the audit would (`list_served_unlisted`).
    /// At most `SERVED_UNLISTED_LIMIT` units wait: a unit read while the set
    /// is full is served unrecorded and recorded by a read after that persist.
    served_unlisted: Mutex<BTreeSet<u64>>,
    discard_enabled: bool,
    /// A bounded post-recovery scan retries physical release of persisted
    /// tombstones. The scan retains no per-unit bitmap or payload history.
    reclaim_cursor: Option<(u64, u64)>,
    /// Earliest failed window in this sweep. Remember one cursor, not a
    /// per-slot queue; later healthy ranges still make bounded progress.
    reclaim_retry_from: Option<(u64, u64)>,
    /// Earliest release hint queued behind the running cursor. Nothing
    /// failed there: the next sweep starts from it without the backoff.
    reclaim_hint_from: Option<(u64, u64)>,
    /// A sweep containing failures finished. Defer its next sweep so an
    /// always-failing hole punch cannot cause an immediate worker loop.
    reclaim_stalled: bool,
    /// A punch answered `Unsupported` since this store was opened: the
    /// backing keeps discarded slots allocated (they still read as zeros).
    /// Reported in status and metrics; warned once per attach.
    punch_unsupported: bool,
}

/// A/B store of one shard's allocation or discard map. A valid copy has
/// exactly the size the geometry implies; a longer one is invalid by its
/// length and never read into memory (R5-025).
fn map_store(a: String, b: String, geometry: &Geometry) -> AbStore {
    AbStore::new(a, b).with_max_len(AllocationMap::encoded_len(geometry.units_per_shard()))
}

fn check_map_generations(
    backing: &dyn Backing,
    idx: u64,
    allocation: &AbStore,
    discard: Option<&AbStore>,
) -> Result<(), CoreError> {
    use crate::recovery::check_generation_pair;

    check_generation_pair(
        format_args!("shard {idx} allocation map"),
        allocation.raw_generations::<AllocationMap>(backing)?,
    )?;
    if let Some(discard) = discard {
        check_generation_pair(
            format_args!("shard {idx} discard map"),
            discard.raw_generations::<AllocationMap>(backing)?,
        )?;
    }
    Ok(())
}

/// The shard catalog's A/B store, bounded by the volume's shard count.
fn catalog_store(geometry: &Geometry) -> AbStore {
    AbStore::new(layout::SHARD_CATALOG_A, layout::SHARD_CATALOG_B)
        .with_max_len(ShardCatalog::max_encoded_len(geometry.num_shards()))
}

/// What the slot of a unit whose allocation bit is clear holds.
enum Probe {
    /// No written byte below the end of the file (or, in a shard never
    /// written into, a slot beyond the end of the file): never written.
    Unwritten,
    /// A header for this unit: the allocation copy is behind the slot.
    Header(SlotHeader),
    /// Bytes that are neither all zero nor a header for this unit, as the
    /// error names them. A hole is never partly written, so this slot was
    /// written and then damaged — along with the allocation copy that
    /// listed it (SPEC §22). Reading it as zeros would turn checkpointed
    /// data into a hole.
    Damaged(&'static str),
}

/// A short slot is damage, but other read failures do not establish what
/// bytes are stored there. Preserve their kind and errno for live callers
/// and for the offline check, which must not diagnose unread data as corrupt.
fn slot_read_error(unit: u64, part: &str, error: std::io::Error) -> CoreError {
    if error.kind() == std::io::ErrorKind::UnexpectedEof {
        CoreError::Corrupt(format!("unit {unit}: {part} read failed: {error}"))
    } else {
        CoreError::Io(error)
    }
}

/// The bytes of a slot that a slot write can reach: the header and the
/// largest ciphertext. The alignment padding after them is never written.
fn slot_extent(geometry: &Geometry) -> u64 {
    u64::from(SLOT_HEADER_SIZE) + u64::from(geometry.max_ciphertext_size)
}

/// Per-pass state for probing slots under one volume lock. A retry after
/// releasing the lock must observe the file length afresh.
#[derive(Default)]
pub(crate) struct SlotScan {
    previous: Option<(u64, u64)>,
    scratch: Vec<u8>,
}

/// Bytes of one slot read at once while it is checked for written bytes.
const PROBE_CHUNK: u64 = 64 * 1024;

/// Whether every byte is zero. The fold has no early exit, so it vectorizes;
/// the 4 KiB pieces keep the answer for a written slot prompt.
fn all_zero(bytes: &[u8]) -> bool {
    bytes
        .chunks(4096)
        .all(|piece| piece.iter().fold(0u8, |acc, byte| acc | byte) == 0)
}

/// Whether the bytes of a unit's slot in `from..to` are all zero, read in
/// pieces of at most `buffer.len()` bytes.
fn zero_range(
    data: &dyn BackingFile,
    unit: u64,
    from: u64,
    to: u64,
    buffer: &mut [u8],
) -> Result<bool, CoreError> {
    let capacity = buffer.len() as u64;
    let mut position = from;
    while position < to {
        let piece = &mut buffer[..(to - position).min(capacity) as usize];
        data.read_at(position, piece)
            .map_err(|error| slot_read_error(unit, "slot", error))?;
        if !all_zero(piece) {
            return Ok(false);
        }
        position += piece.len() as u64;
    }
    Ok(true)
}

/// Probe the slot of a unit whose allocation bit is clear (SPEC §22). A
/// non-zero header is decoded; an all-zero header is a hole only if the rest
/// of the slot holds no written byte either. One read covers the header and
/// a ciphertext area of up to 64 KiB.
fn probe_slot(
    geometry: &Geometry,
    shard: &Shard,
    unit: u64,
    in_shard: u64,
    file_len: u64,
    scratch: &mut Vec<u8>,
) -> Result<Probe, CoreError> {
    let offset = geometry.slot_offset(in_shard);
    if offset + u64::from(SLOT_HEADER_SIZE) > file_len {
        // A shard data file is created at its full sparse size and synced
        // before it is ever used (`ensure_shard`), so a file that ends
        // before this slot was truncated: damage, not a hole. The one
        // exception is a shard whose creation never finished (no slot of
        // it was ever written). Truncated shards normally never get here:
        // `open` marks their cleared slots beyond the end allocated.
        return Ok(if shard.short == Some(ShortFile::Unproven) {
            Probe::Unwritten
        } else {
            Probe::Damaged(DAMAGED_HEADER)
        });
    }
    // Bytes the end of the file cuts off are not read: a truncated file's
    // slots whose header lies beyond the end are marked allocated at open.
    let end = (offset + slot_extent(geometry)).min(file_len);
    let len = (end - offset).min(PROBE_CHUNK) as usize;
    if scratch.len() < len {
        scratch.resize(len, 0);
    }
    let buffer = &mut scratch[..len];
    shard
        .data
        .read_at(offset, buffer)
        .map_err(|error| slot_read_error(unit, "slot", error))?;
    let (header, body) = buffer.split_at(SLOT_HEADER_SIZE as usize);
    if !all_zero(header) {
        return Ok(SlotHeader::decode_at(shard.data.as_ref(), offset, header)
            .ok()
            .filter(|h| h.unit_index == unit)
            .map_or(Probe::Damaged(DAMAGED_HEADER), Probe::Header));
    }
    let rest = offset + buffer.len() as u64;
    if !all_zero(body) || !zero_range(shard.data.as_ref(), unit, rest, end, buffer)? {
        return Ok(Probe::Damaged(ZEROED_HEADER));
    }
    Ok(Probe::Unwritten)
}

const DAMAGED_HEADER: &str =
    "holds a damaged header (written, then damaged along with its allocation copy)";
const ZEROED_HEADER: &str = "holds written bytes under an all-zero header (written, then \
     damaged along with its allocation copy; a hole is never partly written)";

/// The header a cleared slot holds for its unit, if any: the one thing the
/// open-time audit marks. One 64-byte read; a slot beyond the end of the
/// file holds none.
fn unit_header(
    geometry: &Geometry,
    shard: &Shard,
    unit: u64,
    in_shard: u64,
    file_len: u64,
) -> Result<Option<SlotHeader>, CoreError> {
    let offset = geometry.slot_offset(in_shard);
    if offset + u64::from(SLOT_HEADER_SIZE) > file_len {
        return Ok(None);
    }
    let mut header = [0u8; SLOT_HEADER_SIZE as usize];
    match shard.data.read_at(offset, &mut header) {
        Ok(()) => {}
        // Inside the file, so the backing found its bytes damaged.
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(slot_read_error(unit, "slot", error)),
    }
    Ok(SlotHeader::decode_at(shard.data.as_ref(), offset, &header)
        .ok()
        .filter(|h| h.unit_index == unit))
}

/// Whether a slot of a shard data file, at a position of the device, holds
/// a written byte below the end of the file within its first `scope` bytes
/// (a slot the end of the file cuts counts with the part that remains).
/// Only a slot write puts bytes there, and the data file's size is proven
/// durable before the first slot write into a shard (`prove_data_file`, or
/// the synced creation in `ensure_shard`): such a file is not one whose
/// creation never finished, whatever its catalog and allocation copies say.
/// `open` passes the header size for a file of full length and the whole
/// reachable extent for a short one (see there). One read per slot (in
/// pieces of at most 64 KiB), stopping at the first written one.
fn holds_written_slot(
    geometry: &Geometry,
    data: &dyn BackingFile,
    shard: u64,
    in_device: u64,
    len: u64,
    scope: u64,
    progress: &crate::progress::RecoveryProgress<'_>,
) -> Result<bool, CoreError> {
    let mut buffer = vec![0u8; scope.min(PROBE_CHUNK) as usize];
    for in_shard in 0..in_device {
        if in_shard > 0 && in_shard.is_multiple_of(256) {
            progress();
        }
        let offset = geometry.slot_offset(in_shard);
        if offset >= len {
            break;
        }
        let unit = shard * geometry.units_per_shard() + in_shard;
        if !zero_range(data, unit, offset, (offset + scope).min(len), &mut buffer)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Discarded slots one reclamation pass releases at most.
const RECLAIM_BATCH_SLOTS: usize = 4096;

/// Discard map positions one reclamation pass scans at most: 8 MiB of
/// bitmap, read a word at a time, so an empty stretch or shard costs a
/// bounded scan under the volume lock rather than a pass of its own.
const RECLAIM_SCAN_UNITS: u64 = 1 << 26;

/// Units served from unlisted slots that wait for the next allocation
/// persist at most (`SlotStore::served_unlisted`): 1,024 × 8 bytes plus the
/// set's nodes, however many such slots are read.
const SERVED_UNLISTED_LIMIT: usize = 1024;

/// Only these slots belong to the export; the on-disk maps use full shard geometry.
fn addressable_units(geometry: &Geometry, shard: u64) -> u64 {
    let per_shard = geometry.units_per_shard();
    per_shard.min(geometry.num_units().saturating_sub(shard * per_shard))
}

/// Set the bit of every unit of `shard` whose bit is clear but whose slot
/// holds a header for it, and return how many were set. One header read per
/// cleared slot: a slot without such a header is left unmarked, whether it
/// is a hole or damage.
fn probe_shard(
    geometry: &Geometry,
    shard: &mut Shard,
    shard_idx: u64,
    in_device: u64,
    progress: &crate::progress::RecoveryProgress<'_>,
) -> Result<u64, CoreError> {
    let len = shard.data.len()?;
    let per_shard = geometry.units_per_shard();
    let mut repaired = 0u64;
    for in_shard in 0..in_device {
        if in_shard > 0 && in_shard.is_multiple_of(256) {
            progress();
        }
        if shard
            .discard
            .as_ref()
            .is_some_and(|discard| discard.get(in_shard))
        {
            continue;
        }
        if shard.alloc.get(in_shard) {
            continue;
        }
        let unit = shard_idx * per_shard + in_shard;
        // A damaged slot is not marked: its data is unreadable either way,
        // and a torn first write of a still-journaled unit (the common,
        // benign cause) is served from the overlay and rewritten by the
        // next checkpoint. `read_slot` reports it as EIO, never zeros.
        if unit_header(geometry, shard, unit, in_shard, len)?.is_some() {
            shard.alloc.set(in_shard, true);
            repaired += 1;
        }
        progress();
    }
    Ok(repaired)
}

impl SlotStore {
    /// Capture immutable positional-I/O targets for already reserved units.
    /// A journal record is never published before `reserve_slot`, so a
    /// missing shard here is an internal/on-disk contradiction rather than
    /// an opportunity to create metadata outside the volume lock.
    ///
    /// The plan's writes bypass `write_slot`, so the data file of every
    /// targeted shard is proven here (see `ShortFile`): a slot write past
    /// the end of a truncated file would otherwise zero-fill the damaged
    /// slots before their marks are on disk. Reservation already proved it,
    /// so this is a no-op on the live path.
    pub(crate) fn checkpoint_slot_plan(
        &mut self,
        units: impl IntoIterator<Item = u64>,
    ) -> Result<CheckpointSlotPlan, CoreError> {
        let mut targets = Vec::new();
        let mut shard_files = BTreeMap::new();
        for unit in units {
            let (shard_idx, in_shard) = self.geometry.shard_of_unit(unit);
            if !self.shards.contains_key(&shard_idx) {
                return Err(CoreError::Corrupt(format!(
                    "checkpoint unit {unit} has no reserved shard {shard_idx}"
                )));
            }
            self.prove_data_file(shard_idx)?;
            let shard = &self.shards[&shard_idx];
            targets.push(CheckpointSlotTarget {
                unit,
                offset: self.geometry.slot_offset(in_shard),
                data: shard.data.clone(),
            });
            shard_files
                .entry(shard_idx)
                .or_insert_with(|| CheckpointShard {
                    data: shard.data.clone(),
                    reservation_failures: shard.reservation_failures.clone(),
                    prepared_reservation_failures: shard
                        .reservation_failures
                        .load(Ordering::Acquire),
                });
        }
        Ok(CheckpointSlotPlan {
            targets,
            shards: shard_files.into_values().collect(),
            max_ciphertext_size: self.geometry.max_ciphertext_size as usize,
        })
    }

    /// Open the store, loading catalog and validating every cataloged
    /// shard's allocation metadata (SPEC §27 "validate allocation metadata").
    /// Data files the catalog copy does not list are adopted (see module
    /// docs); a missing allocation map for such a shard is an empty one.
    ///
    /// The tests' entry point: it loads the superblock itself. Recovery and
    /// the deep check open the store through `open_from_superblock` with
    /// the superblock they have already selected (recovery also passes its
    /// progress callback).
    pub fn open(backing: Arc<dyn Backing>, geometry: Geometry) -> Result<Self, CoreError> {
        Self::open_with_progress(backing, geometry, &|| {})
    }

    pub(crate) fn open_with_progress(
        backing: Arc<dyn Backing>,
        geometry: Geometry,
        progress: &crate::progress::RecoveryProgress<'_>,
    ) -> Result<Self, CoreError> {
        let envelope = load_volume_superblock(backing.as_ref())?;
        if geometry != envelope.superblock.geometry {
            return Err(CoreError::Invalid(
                "slot store geometry differs from the volume superblock".into(),
            ));
        }
        Self::open_from_superblock(backing, &envelope, progress)
    }

    pub(crate) fn open_from_superblock(
        backing: Arc<dyn Backing>,
        envelope: &VolumeSuperblock,
        progress: &crate::progress::RecoveryProgress<'_>,
    ) -> Result<Self, CoreError> {
        let geometry = envelope.superblock.geometry.clone();
        let discard_enabled = envelope.metadata_envelope.has_discard_maps();
        let catalog_ab = catalog_store(&geometry);
        let mut catalog = catalog_ab
            .load::<ShardCatalog>(backing.as_ref())?
            .ok_or_else(|| CoreError::Corrupt("no valid shard catalog".to_string()))?;

        // A catalog copy that names a shard is no more proven durable than
        // the allocation copies loaded below: after a failed sync and a plain
        // restart the page cache still shows it (K-01). Store it again
        // (preserve-first) before a record for any shard it names is
        // accepted (SPEC §14), as the allocation maps are. The empty
        // catalog of a new volume names nothing and is left as created.
        let mut catalog_dirty = !catalog.is_empty();
        let mut orphans: Vec<u64> = Vec::new();
        // A failed creation can leave either kind of map without a data file.
        let mut mapped: BTreeSet<u64> = BTreeSet::new();
        // Only shard file names matter here, and they are ASCII: any other
        // entry, one whose name is not UTF-8 included, is ignored.
        let data_entries = backing
            .list_skipping_non_utf8(layout::DATA_DIR)
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => CoreError::Corrupt(format!(
                    "required {} directory is missing",
                    layout::DATA_DIR
                )),
                _ => CoreError::Io(e),
            })?;
        for name in data_entries {
            if let Some(idx) = layout::parse_shard_data(&name) {
                if !catalog.contains(idx) && idx < geometry.num_shards() {
                    orphans.push(idx);
                }
            } else if let Some(idx) = layout::parse_shard_alloc(&name) {
                mapped.insert(idx);
            } else if discard_enabled {
                if let Some(idx) = layout::parse_shard_discard(&name) {
                    mapped.insert(idx);
                }
            }
        }
        orphans.sort_unstable();
        for idx in &orphans {
            tracing::warn!(
                shard = idx,
                "shard data file not listed by the loaded catalog copy; adopting it"
            );
            catalog.insert(*idx);
            catalog_dirty = true;
        }
        let adopted: BTreeSet<u64> = orphans.into_iter().collect();
        // A shard the loaded catalog copy does not name and that has no data
        // file is found by its allocation map. A map that lists a slot was
        // stored by a checkpoint (or by open marking a truncated file's
        // slots), and a checkpoint writes into a shard only after its
        // creation made the data file and its dirent durable: the shard's
        // data is lost, and attach refuses, as for a cataloged shard whose
        // data file is missing. A map that lists nothing is what an
        // interrupted creation leaves (its maps are stored before the data
        // directory sync that publishes the data file): never written into,
        // so its units read as zeros and the next write creates the shard.
        for idx in mapped {
            if catalog.contains(idx) || idx >= geometry.num_shards() {
                continue;
            }
            let alloc_ab = map_store(
                layout::shard_alloc_a(idx),
                layout::shard_alloc_b(idx),
                &geometry,
            );
            // No loaded shard will check these pairs later. A retry of
            // creation advances even a CRC-valid but undecodable side.
            let discard_ab = discard_enabled.then(|| {
                map_store(
                    layout::shard_discard_a(idx),
                    layout::shard_discard_b(idx),
                    &geometry,
                )
            });
            check_map_generations(backing.as_ref(), idx, &alloc_ab, discard_ab.as_ref())?;
            let Some(alloc) = alloc_ab.load::<AllocationMap>(backing.as_ref())? else {
                continue;
            };
            if alloc.units() != geometry.units_per_shard() {
                return Err(CoreError::Corrupt(format!(
                    "shard {idx}: allocation map size mismatch"
                )));
            }
            if alloc.any_set(addressable_units(&geometry, idx)) {
                return Err(CoreError::Corrupt(format!(
                    "shard {idx}: data file missing: the loaded catalog copy does not name the \
                     shard, but its allocation map lists written slots"
                )));
            }
        }
        progress();

        let shared_reservation_failures =
            (!backing.has_independent_file_syncs()).then(Arc::<AtomicU64>::default);
        let mut shards = BTreeMap::new();
        let mut repaired_units = 0u64;
        let mut damaged_units = 0u64;
        for shard_idx in catalog.shard_indices() {
            if shard_idx >= geometry.num_shards() {
                return Err(CoreError::Corrupt(format!(
                    "catalog shard {shard_idx} out of range"
                )));
            }
            let alloc_ab = map_store(
                layout::shard_alloc_a(shard_idx),
                layout::shard_alloc_b(shard_idx),
                &geometry,
            );
            let (alloc, valid_copies) = alloc_ab
                .load_counting_usable::<AllocationMap>(backing.as_ref(), |map| {
                    map.units() == geometry.units_per_shard()
                })?;
            let (alloc, dirty_alloc, map_stored) = match alloc {
                // Even a cataloged shard's valid copies may be cache-only
                // after sync failure and a plain restart (K-01). Defer
                // persistence until reservation or checkpoint, then
                // establish both copies before accepting a new record.
                Some(alloc) => (alloc, false, false),
                // A shard the catalog never committed may have died before
                // its (empty) map was stored: start it empty.
                None if adopted.contains(&shard_idx) => {
                    (AllocationMap::new(geometry.units_per_shard()), true, false)
                }
                // SPEC §27: a cataloged shard with no valid copy refuses
                // attach rather than guess (offline repair territory).
                None => {
                    return Err(CoreError::Corrupt(format!(
                        "shard {shard_idx}: no valid allocation map copy"
                    )))
                }
            };
            if alloc.units() != geometry.units_per_shard() {
                return Err(CoreError::Corrupt(format!(
                    "shard {shard_idx}: allocation map size mismatch"
                )));
            }
            // A missing or invalid shard path is a structural error, as in
            // the fast checker. Resource and device failures retain their errno.
            let data = backing
                .open(&layout::shard_data(shard_idx), false)
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::NotFound => {
                        CoreError::Corrupt(format!("shard {shard_idx}: data file missing: {e}"))
                    }
                    std::io::ErrorKind::IsADirectory | std::io::ErrorKind::InvalidInput => {
                        CoreError::Corrupt(format!("shard {shard_idx}: invalid data file: {e}"))
                    }
                    _ => CoreError::Io(e),
                })?;
            // A data file shorter than its physical size (see `ShortFile`).
            let mut alloc = alloc;
            let mut dirty_alloc = dirty_alloc;
            let len = data.len()?;
            let physical = geometry.units_per_shard() * geometry.slot_size;
            // Positions below this name a unit of the device; a partial last
            // shard's positions past the device's last unit never hold data
            // (R5-027).
            let in_device = addressable_units(&geometry, shard_idx);
            // Creation finished ⇔ the shard was ever written into: the
            // catalog names it (its commit follows the synced full-size
            // file), an allocation copy lists a slot (a checkpoint wrote
            // into it, and the size had been proven before that write), or
            // a slot holds a written byte (only a slot write puts bytes
            // there, and every slot write follows `prove_data_file`). The
            // catalog and the allocation maps are accelerators that can both
            // fall back to a generation from before the first checkpoint
            // into the shard; the slot bytes below the end of the file
            // cannot. A leftover empty allocation copy alone proves nothing
            // — an earlier attempt can leave one behind after its
            // never-dir-synced data file vanished in the crash. Nor does the
            // observed length:
            // after a failed sync and a plain restart the page cache shows
            // the full size that the disk does not have (K-01). Only a bit
            // at an in-device position lists a slot.
            //
            // A header can read back as zeros over a written slot (SPEC §22),
            // so for a short file every byte a slot write can reach counts:
            // there the answer decides whether the slots past the end are
            // holes or damage. For a file of full length no slot lies past
            // the end; the answer decides only whether the size is proven
            // again, which costs one more `set_len` and sync for a written
            // shard taken for an unfinished one, and each cleared slot is
            // still probed in full when read. There the header bytes
            // suffice, and the scan of an unfinished creation's file (the
            // common case) reads 64 bytes per slot.
            let scope = if len < physical {
                slot_extent(&geometry)
            } else {
                u64::from(SLOT_HEADER_SIZE)
            };
            let never_written = adopted.contains(&shard_idx)
                && !alloc.any_set(in_device)
                && !holds_written_slot(
                    &geometry,
                    data.as_ref(),
                    shard_idx,
                    in_device,
                    len,
                    scope,
                    progress,
                )?;
            let short = if never_written {
                if len < physical {
                    tracing::warn!(
                        shard = shard_idx,
                        len,
                        physical,
                        "uncataloged shard with an empty allocation map and a short data \
                         file: its creation never finished"
                    );
                }
                Some(ShortFile::Unproven)
            } else if len >= physical {
                None
            } else {
                // Truncated. A cleared slot beyond the end is indistinguishable
                // from a checkpointed slot the truncation removed, and the
                // evidence is about to vanish: the next slot write past the
                // end grows the file with zeros, after which such a slot is
                // all zero and would read as an unwritten hole.
                // Record the damage in the one place that persists — the
                // allocation map: marked allocated, the slot reads as
                // allocated-but-invalid (EIO) until it is rewritten.
                // Positions past the device's last unit (a partial last
                // shard) never held data and are never marked (R5-027).
                let mut marked = 0u64;
                for in_shard in 0..in_device {
                    if !alloc.get(in_shard)
                        && geometry.slot_offset(in_shard) + u64::from(SLOT_HEADER_SIZE) > len
                    {
                        alloc.set(in_shard, true);
                        marked += 1;
                    }
                    if in_shard.is_multiple_of(256) {
                        progress();
                    }
                }
                dirty_alloc |= marked > 0;
                damaged_units += marked;
                tracing::warn!(
                    shard = shard_idx,
                    len,
                    physical,
                    marked,
                    uncataloged = adopted.contains(&shard_idx),
                    "shard data file truncated below its physical size; unlisted slots \
                     beyond its end are marked allocated and read as EIO until rewritten"
                );
                Some(ShortFile::Truncated)
            };
            let mut shard = Shard {
                reservation_failures: shared_reservation_failures.clone().unwrap_or_default(),
                alloc,
                reserved: AllocationMap::new(geometry.units_per_shard()),
                alloc_ab,
                data,
                dirty_alloc,
                map_stored,
                short,
                discard: None,
                discard_ab: None,
                dirty_discard: false,
            };
            if discard_enabled {
                let discard_ab = map_store(
                    layout::shard_discard_a(shard_idx),
                    layout::shard_discard_b(shard_idx),
                    &geometry,
                )
                .require_matching_ties();
                let discard = discard_ab
                    .load::<AllocationMap>(backing.as_ref())?
                    .ok_or_else(|| {
                        CoreError::Corrupt(format!("shard {shard_idx}: no valid discard map copy"))
                    })?;
                if discard.units() != geometry.units_per_shard() {
                    return Err(CoreError::Corrupt(format!(
                        "shard {shard_idx}: discard map size mismatch"
                    )));
                }
                shard.discard = Some(discard);
                shard.discard_ab = Some(discard_ab);
                // Both sides may decode yet diverge after an interrupted
                // two-copy publication. Always rewrite the selected logical
                // state into both copies before journal reclamation/punching.
                shard.dirty_discard = true;
            }
            // With one copy invalid or absent the loaded copy may be the
            // older generation, which does not list the newest slots: audit
            // the shard's headers and repair the map in memory (persisted
            // by the next allocation persist). Healthy shards (both copies
            // valid) skip this, and so does a shard proven never written:
            // the scan above found no written byte in any slot header below
            // the end of its file, and an all-zero header lists no unit.
            if valid_copies < 2 && !never_written {
                let found = probe_shard(&geometry, &mut shard, shard_idx, in_device, progress)?;
                if found > 0 {
                    tracing::warn!(
                        shard = shard_idx,
                        slots = found,
                        "allocation map copy behind the slots; repaired from slot headers"
                    );
                    shard.dirty_alloc = true;
                    repaired_units += found;
                }
            }
            shards.insert(shard_idx, shard);
            progress();
        }

        Ok(Self {
            shared_reservation_failures,
            backing,
            geometry,
            catalog,
            catalog_ab,
            catalog_dirty,
            pending_allocations: shards
                .values()
                .filter(|s| s.dirty_alloc || !s.map_stored)
                .count(),
            pending_discards: shards.values().filter(|s| s.dirty_discard).count(),
            shards,
            repaired_units,
            damaged_units,
            served_unlisted: Mutex::new(BTreeSet::new()),
            discard_enabled,
            reclaim_cursor: None,
            reclaim_retry_from: None,
            reclaim_hint_from: None,
            reclaim_stalled: false,
            punch_unsupported: false,
        })
    }

    /// How many units' slots lay beyond the end of a truncated shard data
    /// file at open and were marked allocated so they read as EIO, never as
    /// zeros (see `ShortFile::Truncated`). Zero on a healthy volume.
    pub fn damaged_allocations(&self) -> u64 {
        self.damaged_units
    }

    /// How many units had their allocation bit set from their slot header at
    /// open because the loaded allocation copy did not list them (see module
    /// docs). Zero on a healthy volume; the next allocation persist writes
    /// the repaired map.
    pub fn repaired_allocations(&self) -> u64 {
        self.repaired_units
    }

    /// True when a checkpoint should persist metadata even with nothing new
    /// to apply: an adopted shard, repaired map, loaded pair awaiting
    /// durability proof in this store session, or a slot the read path
    /// served although its allocation copy does not list it is pending.
    pub fn has_pending_repairs(&self) -> bool {
        self.catalog_dirty
            || self.pending_allocations != 0
            || self.pending_discards != 0
            || !self
                .served_unlisted
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
    }

    /// Record a unit the read path served from a slot its allocation copy
    /// does not list, and log it the first time.
    fn note_served_unlisted(&self, shard: u64, unit: u64) {
        let mut units = self
            .served_unlisted
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if units.len() >= SERVED_UNLISTED_LIMIT || !units.insert(unit) {
            return;
        }
        let full = units.len() == SERVED_UNLISTED_LIMIT;
        drop(units);
        tracing::warn!(
            shard,
            unit,
            "slot holds data its allocation map copy does not list; serving it, and the \
             next checkpoint lists it"
        );
        if full {
            tracing::warn!(
                limit = SERVED_UNLISTED_LIMIT,
                "further slots their allocation map copies do not list are served without \
                 being recorded until the next checkpoint lists the recorded ones"
            );
        }
    }

    /// Set the bit of every unit `note_served_unlisted` recorded whose slot
    /// still holds a header for it, the one thing the open-time audit marks,
    /// and leave the store of the map to the caller's allocation persist.
    /// A unit listed meanwhile, discarded, or whose slot no longer holds
    /// such a header or cannot be read is dropped: a later read records it
    /// again if it is still served unlisted.
    fn list_served_unlisted(&mut self) {
        let units = std::mem::take(
            self.served_unlisted
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner),
        );
        let mut listed = 0u64;
        let mut file_len: Option<(u64, u64)> = None;
        for unit in units {
            let (shard_idx, in_shard) = self.geometry.shard_of_unit(unit);
            let Some(shard) = self.shards.get_mut(&shard_idx) else {
                continue;
            };
            if shard.alloc.get(in_shard)
                || shard
                    .discard
                    .as_ref()
                    .is_some_and(|discard| discard.get(in_shard))
            {
                continue;
            }
            let len = match file_len {
                Some((idx, len)) if idx == shard_idx => len,
                _ => match shard.data.len() {
                    Ok(len) => {
                        file_len = Some((shard_idx, len));
                        len
                    }
                    Err(_) => continue,
                },
            };
            if !matches!(
                unit_header(&self.geometry, shard, unit, in_shard, len),
                Ok(Some(_))
            ) {
                continue;
            }
            shard.alloc.set(in_shard, true);
            if !shard.dirty_alloc && shard.map_stored {
                self.pending_allocations += 1;
            }
            shard.dirty_alloc = true;
            listed += 1;
        }
        if listed > 0 {
            tracing::warn!(
                slots = listed,
                "allocation map copies behind slots served while attached; repaired from slot \
                 headers"
            );
        }
    }

    pub(crate) fn supports_discard(&self) -> bool {
        self.discard_enabled
    }

    pub(crate) fn has_pending_reclamation(&self) -> bool {
        self.reclaim_cursor.is_some() && !self.reclaim_stalled
    }

    pub(crate) fn has_deferred_reclamation(&self) -> bool {
        self.reclaim_cursor.is_some() && self.reclaim_stalled
    }

    /// Whether a hole punch answered `Unsupported` since open.
    pub(crate) fn punch_unsupported(&self) -> bool {
        self.punch_unsupported
    }

    /// Call only after bounded replay has applied every surviving record.
    /// A tombstone seen halfway through replay may precede a reserved write.
    pub(crate) fn schedule_reclamation(&mut self) {
        let first = self
            .catalog
            .shard_indices()
            .find(|idx| {
                self.shards
                    .get(idx)
                    .and_then(|shard| shard.discard.as_ref())
                    .is_some_and(|map| map.any_set(u64::MAX))
            })
            .map(|idx| (idx, 0));
        if let Some(first) = first {
            self.queue_reclamation(first);
        }
    }

    /// An earlier new hint belongs to a later sweep; resetting a running
    /// cursor on every hint could starve all later shards again.
    fn queue_reclamation(&mut self, cursor: (u64, u64)) {
        match self.reclaim_cursor {
            None => {
                self.reclaim_cursor = Some(cursor);
                self.reclaim_stalled = false;
            }
            Some(current) if cursor < current => {
                self.reclaim_hint_from =
                    Some(self.reclaim_hint_from.map_or(cursor, |old| old.min(cursor)));
            }
            Some(_) => {}
        }
    }

    /// Releasing `unit` failed outside the sweep (a checkpoint's own punch).
    /// Retry it from its own slot after the backoff: a running sweep that
    /// has not passed it yet retries it on its way and remembers a failure
    /// there; an earlier one restarts from it as a deferred sweep.
    pub(crate) fn defer_reclamation(&mut self, unit: u64) {
        let failed = self.geometry.shard_of_unit(unit);
        match self.reclaim_cursor {
            Some(current) if !self.reclaim_stalled => {
                if failed < current {
                    self.reclaim_retry_from = Some(
                        self.reclaim_retry_from
                            .map_or(failed, |old| old.min(failed)),
                    );
                }
            }
            current => {
                self.reclaim_cursor = Some(current.map_or(failed, |old| old.min(failed)));
                self.reclaim_stalled = true;
            }
        }
    }

    /// An existing, logically unwritten slot may still own a reservation
    /// from a rejected append. Its caller has excluded live overlay versions
    /// and verified that the slot reads as zero. Queue it through the ordinary durable
    /// discard metadata path; never punch it in the foreground or create a
    /// shard merely to discard a hole.
    pub(crate) fn reclaim_unwritten(&mut self, unit: u64) -> Result<(), CoreError> {
        let (shard_idx, in_shard) = self.geometry.shard_of_unit(unit);
        if !self.shards.contains_key(&shard_idx) {
            return Ok(());
        }
        self.set_discarded(unit, true)?;
        let cursor = (shard_idx, in_shard);
        self.queue_reclamation(cursor);
        // Preserve a failed punch's backoff policy. A later checkpoint can
        // retry the cursor; new trim hints must not spin on the same failure.
        Ok(())
    }

    pub fn geometry(&self) -> &Geometry {
        &self.geometry
    }

    pub(crate) fn has_shard_for_unit(&self, unit: u64) -> bool {
        self.shards
            .contains_key(&self.geometry.shard_of_unit(unit).0)
    }

    /// The next loaded data file, including a shard adopted at open.
    pub(crate) fn first_shard_from(&self, shard: u64) -> Option<u64> {
        self.shards.range(shard..).next().map(|(&index, _)| index)
    }

    /// Number of loaded shards: those the catalog names and those adopted
    /// at open, whose data file no durable catalog copy lists yet.
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// Check the highest raw generation, as an A/B store ranks it, of every pair
    /// this store writes: the shard catalog and each loaded shard's
    /// allocation and discard maps. Read-only; pairs with no CRC-valid side
    /// are left out.
    pub(crate) fn check_metadata_generations(&self) -> Result<(), crate::recovery::RecoveryError> {
        let backing = self.backing.as_ref();
        use crate::recovery::check_generation_pair;

        check_generation_pair(
            format_args!("shard catalog"),
            self.catalog_ab.raw_generations::<ShardCatalog>(backing)?,
        )?;
        for (idx, shard) in &self.shards {
            check_map_generations(backing, *idx, &shard.alloc_ab, shard.discard_ab.as_ref())?;
        }
        Ok(())
    }

    fn validate_unit(&self, unit: u64) -> Result<(), CoreError> {
        if unit >= self.geometry.num_units() {
            return Err(CoreError::Corrupt(format!(
                "unit {unit} beyond the device ({} units)",
                self.geometry.num_units()
            )));
        }
        Ok(())
    }

    /// Make the complete on-disk slot range available before its journal
    /// record can be accepted. A successful Linux reservation uses
    /// `posix_fallocate`, so a later checkpoint cannot lose its completion
    /// space to an unrelated filesystem consumer. A full file barrier makes
    /// unwritten allocation metadata durable before the record is published.
    /// Successful reservations are reused within this open session until a
    /// punch is attempted. Reopening starts with no remembered reservations;
    /// the first subsequent write to each slot establishes its space again.
    ///
    /// The reservation can extend a data file, so the file's size is proven
    /// first (see `ShortFile`): for a truncated file the damage marks made
    /// at open reach disk before the extension zero-fills the slots they
    /// stand for.
    pub fn reserve_slot(&mut self, unit: u64) -> Result<(), CoreError> {
        self.validate_unit(unit)?;
        let (shard_idx, in_shard) = self.geometry.shard_of_unit(unit);
        self.reserve_in_shard(shard_idx, std::iter::once(in_shard))
    }

    /// [`Self::reserve_slot`] for every unit of a request at once: each
    /// contiguous run of slots not yet reserved is allocated in one call,
    /// and each touched shard file takes one barrier, not one per slot.
    /// Shards are reserved in ascending order; a shard's slots count as
    /// reserved only once its barrier succeeded, so a failure leaves the
    /// slots of that shard and of every later one to be reserved again.
    pub fn reserve_slots(&mut self, units: &[u64]) -> Result<(), CoreError> {
        self.reserve_slot_iter(units.iter().copied())
    }

    pub(crate) fn reserve_slot_iter(
        &mut self,
        units: impl ExactSizeIterator<Item = u64>,
    ) -> Result<(), CoreError> {
        let mut slots = Vec::with_capacity(units.len());
        for unit in units {
            self.validate_unit(unit)?;
            slots.push(self.geometry.shard_of_unit(unit));
        }
        slots.sort_unstable();
        slots.dedup();
        let mut slots = slots.as_slice();
        while let Some(&(shard_idx, _)) = slots.first() {
            let len = slots.partition_point(|&(shard, _)| shard == shard_idx);
            self.reserve_in_shard(shard_idx, slots[..len].iter().map(|&(_, slot)| slot))?;
            slots = &slots[len..];
        }
        Ok(())
    }

    /// Reserve `in_shard` (ascending, without duplicates) in one shard.
    fn reserve_in_shard(
        &mut self,
        shard_idx: u64,
        in_shard: impl Iterator<Item = u64> + Clone,
    ) -> Result<(), CoreError> {
        // The journal record that depends on the space comes after all of
        // this, so it need not wait where the backing keeps that order.
        let backing = self.backing.clone();
        let _order = backing.begin_barrier();
        // A metadata store's I/O failure arrives as `CoreError::Io` (the
        // `From<FormatError>` conversion), so this live write boundary
        // reports the storage error class (ENOSPC/EIO), not a format verdict.
        self.ensure_shard(shard_idx)?;
        self.prove_data_file(shard_idx)?;
        let slot_size = self.geometry.slot_size;
        let shard = self.shards.get_mut(&shard_idx).unwrap();
        // Allocate each run of consecutive slots not yet reserved together.
        let mut run: Option<(u64, u64)> = None;
        for slot in in_shard.clone() {
            if shard.reserved.get(slot) {
                continue;
            }
            match &mut run {
                Some((first, count)) if *first + *count == slot => *count += 1,
                _ => {
                    if let Some((first, count)) = run.replace((slot, 1)) {
                        shard
                            .data
                            .allocate_range(self.geometry.slot_offset(first), count * slot_size)?;
                    }
                }
            }
        }
        // Nothing new to reserve: every slot is covered by an earlier barrier.
        let Some((first, count)) = run else {
            return Ok(());
        };
        shard
            .data
            .allocate_range(self.geometry.slot_offset(first), count * slot_size)?;
        // EOF may already be durable while the unwritten extent reservation
        // is still volatile. Persist allocation metadata before any journal
        // append can publish/acknowledge work that depends on this space,
        // including an implicit barrier inside an automatic journal roll.
        if let Err(error) = shard.data.sync_all() {
            // The volume lock serializes counter writers, while immutable
            // checkpoint I/O proceeds independently. Saturation permanently
            // refuses publication rather than wrapping to an old generation.
            let failures = shard.reservation_failures.load(Ordering::Relaxed);
            shard
                .reservation_failures
                .store(failures.saturating_add(1), Ordering::Release);
            return Err(error.into());
        }
        for slot in in_shard {
            shard.reserved.set(slot, true);
        }
        Ok(())
    }

    /// Every allocated unit, in ascending order (offline check input).
    ///
    /// Allocation maps stay borrowed while unit IDs are streamed, shard by
    /// shard in index order, so traversal needs no auxiliary memory for
    /// the allocated units.
    pub fn allocated_units(&self) -> impl Iterator<Item = u64> + '_ {
        let per_shard = self.geometry.units_per_shard();
        self.shards.iter().flat_map(move |(&shard_idx, shard)| {
            let base = shard_idx * per_shard;
            shard
                .alloc
                .set_units(addressable_units(&self.geometry, shard_idx))
                .filter(move |&in_shard| {
                    !shard
                        .discard
                        .as_ref()
                        .is_some_and(|discard| discard.get(in_shard))
                })
                .map(move |in_shard| base + in_shard)
        })
    }

    /// Units of the loaded shards whose allocation bit is clear and that are
    /// not discarded, in ascending order: the slots the read path probes
    /// (a non-zero, undecodable header there is damage, S-01 residual).
    /// The offline deep check reads them like [`allocated_units`](Self::allocated_units).
    pub fn unlisted_units(&self) -> impl Iterator<Item = u64> + '_ {
        let per_shard = self.geometry.units_per_shard();
        self.shards.iter().flat_map(move |(&shard_idx, shard)| {
            let base = shard_idx * per_shard;
            (0..addressable_units(&self.geometry, shard_idx)).filter_map(move |in_shard| {
                (!shard.alloc.get(in_shard)
                    && !shard
                        .discard
                        .as_ref()
                        .is_some_and(|discard| discard.get(in_shard)))
                .then_some(base + in_shard)
            })
        })
    }

    fn ensure_shard(&mut self, shard_idx: u64) -> Result<(), CoreError> {
        if self.shards.contains_key(&shard_idx) {
            if !self.shards[&shard_idx].map_stored || self.catalog_dirty {
                // The catalog publishes every adopted shard together: each
                // pair must be prepared, including shards this write skips.
                self.commit_adopted_maps()?;
                self.persist_allocations_with_progress(&|| {})?;
            }
            return Ok(());
        }
        // A v3 data-file orphan cannot be interpreted safely without its
        // discard history: an older catalog copy may have omitted a real,
        // previously trimmed shard. Stabilize both empty maps before the
        // first creation of the data file. A crash may leave maps alone;
        // they are harmless and a retry rewrites the same empty state.
        let (discard, discard_ab) = if self.discard_enabled {
            let discard_ab = map_store(
                layout::shard_discard_a(shard_idx),
                layout::shard_discard_b(shard_idx),
                &self.geometry,
            );
            let mut discard = AllocationMap::new(self.geometry.units_per_shard());
            discard_ab.store(self.backing.as_ref(), &mut discard)?;
            discard_ab.store(self.backing.as_ref(), &mut discard)?;
            fp("store.shard_dirsync")?;
            self.backing.sync_dir(layout::DATA_DIR)?;
            (Some(discard), Some(discard_ab))
        } else {
            (None, None)
        };

        // 1. data file, full sparse size, synced
        fp("store.shard_create")?;
        let data_path = layout::shard_data(shard_idx);
        let data = self.backing.open(&data_path, true)?;
        let physical = self.geometry.units_per_shard() * self.geometry.slot_size;
        data.set_len(physical)?;
        data.sync_data()?;
        // 2. Both empty allocation-map copies, synced. Checkpoint alternates
        // between them, so publishing a journal record before the second
        // file exists would leave checkpoint completion exposed to ENOSPC.
        let alloc_ab = map_store(
            layout::shard_alloc_a(shard_idx),
            layout::shard_alloc_b(shard_idx),
            &self.geometry,
        );
        let mut alloc = AllocationMap::new(self.geometry.units_per_shard());
        alloc_ab.store(self.backing.as_ref(), &mut alloc)?;
        alloc_ab.store(self.backing.as_ref(), &mut alloc)?;
        // 3. dirents durable before the catalog names the shard. The commit
        //    below publishes the whole in-memory catalog, so a shard adopted
        //    at open needs its map on disk first as well (K-03 residual: an
        //    interrupted checkpoint after this commit, then a power loss,
        //    otherwise leaves a cataloged shard with no allocation copy,
        //    which every later attach refuses), and every shard's size must
        //    be proven, an adopted shard whose maps are stored included.
        self.commit_adopted_maps()?;
        self.prove_unproven_data_files(&|| {})?;
        self.persist_discards()?;
        fp("store.shard_dirsync")?;
        self.backing.sync_dir(layout::DATA_DIR)?;
        // 4. catalog commit
        // The in-memory catalog names the shard only once the commit is
        // durable: a failed store or sync must not leave it listing a shard
        // that is not open (R5-009).
        fp("store.catalog_store")?;
        let generation = self.catalog.generation();
        let inserted = self.catalog.insert(shard_idx);
        if let Err(error) = self.publish_catalog() {
            if inserted {
                self.catalog.remove(shard_idx);
            }
            self.catalog.set_generation(generation);
            return Err(error);
        }

        self.shards.insert(
            shard_idx,
            Shard {
                reservation_failures: self.shared_reservation_failures.clone().unwrap_or_default(),
                alloc,
                reserved: AllocationMap::new(self.geometry.units_per_shard()),
                alloc_ab,
                data,
                dirty_alloc: false,
                map_stored: true,
                short: None,
                discard,
                discard_ab,
                dirty_discard: false,
            },
        );
        Ok(())
    }

    fn publish_catalog(&mut self) -> Result<(), CoreError> {
        self.catalog_ab
            .store(self.backing.as_ref(), &mut self.catalog)?;
        self.backing.sync_dir("")?;
        self.catalog_dirty = false;
        Ok(())
    }

    /// Make a data file's physical size durable (see `ShortFile`) before
    /// the first slot write grows it and before the shard is cataloged. The
    /// `set_len` is issued even when the page cache already shows the full
    /// size: a failed earlier sync may have dropped it (K-01), and only a
    /// fresh size change followed by a successful sync proves it. For a
    /// truncated file the damage marks made at open are stored and
    /// dir-synced first: the extension zero-fills the slots they stand for,
    /// and a crash between the two steps would otherwise leave zeroed slots
    /// that read as holes.
    fn prove_data_file(&mut self, shard_idx: u64) -> Result<(), CoreError> {
        let physical = self.geometry.units_per_shard() * self.geometry.slot_size;
        let backing = self.backing.clone();
        let shard = self.shards.get_mut(&shard_idx).unwrap();
        let Some(short) = shard.short else {
            return Ok(());
        };
        if short == ShortFile::Truncated {
            fp("store.damage_marks_store")?;
            shard.alloc_ab.store(backing.as_ref(), &mut shard.alloc)?;
            backing.sync_dir(layout::DATA_DIR)?;
        }
        fp("store.data_size_sync")?;
        shard.data.set_len(physical)?;
        shard.data.sync_data()?;
        shard.short = None;
        Ok(())
    }

    /// Prove the size of every loaded shard's data file that is not proven
    /// yet (`short` is set), in shard order. Both catalog commits run this
    /// first: a commit publishes the whole in-memory catalog, and a
    /// cataloged shard's short file is truncation damage, so a shard whose
    /// size was never proven must not be named. The map state does not tell
    /// which shards need it: an adopted shard's maps can be stored while
    /// the size proof that followed failed.
    fn prove_unproven_data_files(
        &mut self,
        progress: &crate::progress::RecoveryProgress<'_>,
    ) -> Result<(), CoreError> {
        let unproven: Vec<u64> = self
            .shards
            .iter()
            .filter(|(_, s)| s.short.is_some())
            .map(|(idx, _)| *idx)
            .collect();
        for idx in unproven {
            self.prove_data_file(idx)?;
            progress();
        }
        Ok(())
    }

    /// Establish both allocation copies of every loaded shard awaiting proof
    /// in this store session, then make the data-directory dirents durable.
    /// A whole-catalog publication must not name any incomplete pair.
    /// Their in-memory maps hold only what open proved from maps and slots.
    fn commit_adopted_maps(&mut self) -> Result<(), CoreError> {
        let pending: Vec<u64> = self
            .shards
            .iter()
            .filter(|(_, s)| !s.map_stored)
            .map(|(idx, _)| *idx)
            .collect();
        if pending.is_empty() {
            return Ok(());
        }
        for idx in &pending {
            // The catalog commit that follows also asserts the data file's
            // size (a cataloged shard's short file is truncation damage).
            self.prove_data_file(*idx)?;
            fp("store.adopted_alloc_store")?;
            let shard = self.shards.get_mut(idx).unwrap();
            shard
                .alloc_ab
                .store(self.backing.as_ref(), &mut shard.alloc)?;
            shard
                .alloc_ab
                .store(self.backing.as_ref(), &mut shard.alloc)?;
        }
        self.backing.sync_dir(layout::DATA_DIR)?;
        for idx in &pending {
            let shard = self.shards.get_mut(idx).unwrap();
            shard.map_stored = true;
            shard.dirty_alloc = false;
            self.pending_allocations -= 1;
        }
        Ok(())
    }

    /// Write a slot for recovery's journal replay (the live checkpoint
    /// writes through `CheckpointSlotPlan::write`). Durability comes from
    /// `sync_shard_data` + `persist_allocations`.
    pub fn write_slot(
        &mut self,
        unit: u64,
        write_sequence: u64,
        ciphertext: &[u8],
    ) -> Result<(), CoreError> {
        self.validate_unit(unit)?;
        // Validated before the shard is created or touched.
        let header = encode_slot_header(
            unit,
            write_sequence,
            ciphertext,
            self.geometry.max_ciphertext_size as usize,
        )?;
        let (shard_idx, in_shard) = self.geometry.shard_of_unit(unit);
        self.ensure_shard(shard_idx)?;
        self.prove_data_file(shard_idx)?;
        let shard = &self.shards[&shard_idx];
        let offset = self.geometry.slot_offset(in_shard);
        write_slot_at(shard.data.as_ref(), offset, &header, ciphertext)?;
        if self.discard_enabled {
            self.set_discarded(unit, false)?;
        }
        Ok(())
    }

    pub fn mark_allocated(&mut self, unit: u64) -> Result<(), CoreError> {
        self.validate_unit(unit)?;
        let (shard_idx, in_shard) = self.geometry.shard_of_unit(unit);
        self.ensure_shard(shard_idx)?;
        let shard = self.shards.get_mut(&shard_idx).unwrap();
        if !shard.alloc.get(in_shard) {
            shard.alloc.set(in_shard, true);
            if !shard.dirty_alloc && shard.map_stored {
                self.pending_allocations += 1;
            }
            shard.dirty_alloc = true;
        }
        Ok(())
    }

    pub fn sync_shard_data(&mut self, shard_idx: u64) -> Result<(), CoreError> {
        if let Some(shard) = self.shards.get(&shard_idx) {
            shard.data.sync_data()?;
        }
        Ok(())
    }

    /// Persist all dirty allocation maps (A/B), make any new metadata file
    /// dirents durable, and only then clear the dirty flags. A failure at
    /// any step leaves every affected shard dirty so a retry redoes the
    /// whole step.
    pub fn persist_allocations(&mut self) -> Result<(), CoreError> {
        // A direct slot rewrite can also make a previously discarded unit visible.
        // Its data has been synced by the caller before this metadata commit.
        if self.pending_discards != 0 {
            self.persist_discards()?;
        }
        self.persist_allocations_with_progress(&|| {})
    }

    pub(crate) fn persist_allocations_with_progress(
        &mut self,
        progress: &crate::progress::RecoveryProgress<'_>,
    ) -> Result<(), CoreError> {
        self.list_served_unlisted();
        // Loaded pairs awaiting proof are stored here too, before the catalog
        // commit below can name an adopted shard (K-03 / BUG-043).
        let dirty: Vec<u64> = self
            .shards
            .iter()
            .filter(|(_, s)| s.dirty_alloc || !s.map_stored)
            .map(|(idx, _)| *idx)
            .collect();
        if !dirty.is_empty() {
            for idx in &dirty {
                fp("checkpoint.alloc_store")?;
                let shard = self.shards.get_mut(idx).unwrap();
                shard
                    .alloc_ab
                    .store(self.backing.as_ref(), &mut shard.alloc)?;
                if !shard.map_stored {
                    shard
                        .alloc_ab
                        .store(self.backing.as_ref(), &mut shard.alloc)?;
                }
                progress();
            }
            fp("checkpoint.alloc_dirsync")?;
            self.backing.sync_dir(layout::DATA_DIR)?;
            for idx in &dirty {
                let shard = self.shards.get_mut(idx).unwrap();
                shard.dirty_alloc = false;
                shard.map_stored = true;
                self.pending_allocations -= 1;
            }
        }
        // The catalog commits an adopted shard only *after* its allocation
        // map exists on disk (same order as `ensure_shard`): a failure or
        // crash in between must leave an orphan, never a cataloged shard
        // with no allocation copy, which no later attach could open (K-03).
        // The commit also asserts every named shard's data-file size (a
        // cataloged shard's short file is truncation damage), so an adopted
        // shard's size is proven first, as `ensure_shard` does before its
        // commit: a zero-length orphan cataloged as is would read as damage
        // (EIO) after the next power loss.
        if self.catalog_dirty {
            self.prove_unproven_data_files(progress)?;
            fp("store.catalog_store")?;
            self.publish_catalog()?;
            progress();
        }
        Ok(())
    }

    /// Publish the allocation and discard metadata of applied records, given
    /// as `(unit, is_discard)` in sequence order, before the caller stores
    /// the checkpoint state that covers them. Shared by the checkpoint and
    /// by recovery's replay, the one place their order is kept: every write
    /// is marked allocated (which also creates its shard), then each unit's
    /// discard bit is set, the discard maps are stored, and the allocation
    /// maps and the shard catalog are stored last. Both complete discard
    /// copies and their directory entries are durable before the caller may
    /// store the state and only then punch a slot (R5-008); an adopted
    /// shard's map is stored before any catalog commit (K-03). Without
    /// discard support every record counts as a write. With no records it
    /// persists whatever the store repaired at open.
    pub(crate) fn publish_metadata<I>(
        &mut self,
        records: I,
        progress: &crate::progress::RecoveryProgress<'_>,
    ) -> Result<(), CoreError>
    where
        I: IntoIterator<Item = (u64, bool)>,
        I::IntoIter: Clone,
    {
        let records = records.into_iter();
        for (unit, is_discard) in records.clone() {
            if !self.discard_enabled || !is_discard {
                self.mark_allocated(unit)?;
                progress();
            }
        }
        if self.discard_enabled {
            for (unit, is_discard) in records {
                self.set_discarded(unit, is_discard)?;
                progress();
            }
            self.persist_discards_with_progress(progress)?;
        }
        self.persist_allocations_with_progress(progress)
    }

    pub(crate) fn set_discarded(&mut self, unit: u64, discarded: bool) -> Result<(), CoreError> {
        if !self.discard_enabled {
            return Err(CoreError::Invalid(
                "discard is not enabled for this volume".into(),
            ));
        }
        let (shard_idx, in_shard) = self.geometry.shard_of_unit(unit);
        let shard = self.shards.get_mut(&shard_idx).ok_or_else(|| {
            CoreError::Corrupt(format!("discard unit {unit} has no existing shard"))
        })?;
        let map = shard.discard.as_mut().ok_or_else(|| {
            CoreError::Corrupt(format!("shard {shard_idx}: discard map unavailable"))
        })?;
        if map.get(in_shard) != discarded {
            map.set(in_shard, discarded);
            if !shard.dirty_discard {
                self.pending_discards += 1;
            }
            shard.dirty_discard = true;
        }
        Ok(())
    }

    pub(crate) fn persist_discards(&mut self) -> Result<(), CoreError> {
        self.persist_discards_with_progress(&|| {})
    }

    pub(crate) fn persist_discards_with_progress(
        &mut self,
        progress: &crate::progress::RecoveryProgress<'_>,
    ) -> Result<(), CoreError> {
        let dirty: Vec<u64> = self
            .shards
            .iter()
            .filter(|(_, shard)| shard.dirty_discard)
            .map(|(idx, _)| *idx)
            .collect();
        if dirty.is_empty() {
            return Ok(());
        }
        for idx in &dirty {
            let shard = self.shards.get_mut(idx).unwrap();
            let ab = shard.discard_ab.as_ref().ok_or_else(|| {
                CoreError::Corrupt(format!("shard {idx}: discard map store unavailable"))
            })?;
            let map = shard.discard.as_mut().unwrap();
            fp("discard.store")?;
            ab.store(self.backing.as_ref(), map)?;
            progress();
            fp("discard.store")?;
            ab.store(self.backing.as_ref(), map)?;
        }
        fp("discard.dirsync")?;
        self.backing.sync_dir(layout::DATA_DIR)?;
        for idx in dirty {
            self.shards.get_mut(&idx).unwrap().dirty_discard = false;
            self.pending_discards -= 1;
        }
        Ok(())
    }

    /// Release at most [`RECLAIM_BATCH_SLOTS`] discarded slots of one shard
    /// per checkpoint, after scanning at most [`RECLAIM_SCAN_UNITS`] discard
    /// map positions, crossing into later shards while it finds none. The
    /// caller stabilizes discard metadata and excludes newer overlay
    /// reservations. Failed windows are retried in a later sweep, allowing
    /// other ranges to progress without an unbounded failure queue.
    pub(crate) fn retry_reclamation(
        &mut self,
        can_punch: impl Fn(u64) -> bool,
    ) -> Result<(), CoreError> {
        let Some((mut idx, mut start)) = self.reclaim_cursor else {
            return Ok(());
        };
        let mut budget = RECLAIM_SCAN_UNITS;
        let (result, next) = loop {
            let shard = &self.shards[&idx];
            let map = shard
                .discard
                .as_ref()
                .expect("reclaim cursor requires v3 map");
            let logical_end = addressable_units(&self.geometry, idx);
            let scan_end = start.saturating_add(budget).min(logical_end);
            let mut found = Vec::new();
            let mut stop = scan_end;
            let mut from = start;
            while let Some(in_shard) = map.next_set(from, scan_end) {
                if found.len() == RECLAIM_BATCH_SLOTS {
                    stop = in_shard;
                    break;
                }
                found.push(in_shard);
                from = in_shard + 1;
            }
            budget = budget.saturating_sub(stop.saturating_sub(start));
            let rest_of_shard = (stop < logical_end).then_some((idx, stop));
            if !found.is_empty() {
                let result = if shard.dirty_discard {
                    Err(CoreError::Durability(
                        "reclamation requires durable discard metadata".into(),
                    ))
                } else {
                    let base = idx * self.geometry.units_per_shard();
                    let units: Vec<u64> = found
                        .into_iter()
                        .map(|in_shard| base + in_shard)
                        .filter(|unit| can_punch(*unit))
                        .collect();
                    self.punch_slots(units)
                };
                if result.is_err() {
                    let failed = (idx, start);
                    self.reclaim_retry_from = Some(
                        self.reclaim_retry_from
                            .map_or(failed, |old| old.min(failed)),
                    );
                }
                break (
                    result,
                    rest_of_shard.or_else(|| self.next_reclaim_shard(idx)),
                );
            }
            if rest_of_shard.is_some() {
                // The scan budget ran out in an empty stretch.
                break (Ok(()), rest_of_shard);
            }
            match self.next_reclaim_shard(idx) {
                Some((next, _)) if budget > 0 => {
                    idx = next;
                    start = 0;
                }
                next => break (Ok(()), next),
            }
        };
        self.reclaim_cursor = next;
        self.reclaim_stalled = false;
        if self.reclaim_cursor.is_none() {
            // A sweep restarts from its earliest failure, or from an earlier
            // hint; only a failure that comes first waits out the backoff.
            let failed = self.reclaim_retry_from.take();
            let hint = self.reclaim_hint_from.take();
            self.reclaim_cursor = match (failed, hint) {
                (Some(failed), Some(hint)) => Some(failed.min(hint)),
                (failed, hint) => failed.or(hint),
            };
            self.reclaim_stalled =
                failed.is_some_and(|failed| hint.is_none_or(|hint| failed <= hint));
        }
        result
    }

    /// The next cataloged shard after `idx` with a discard map.
    fn next_reclaim_shard(&self, idx: u64) -> Option<(u64, u64)> {
        self.catalog
            .shard_indices()
            .find(|next| {
                *next > idx
                    && self
                        .shards
                        .get(next)
                        .is_some_and(|shard| shard.discard.is_some())
            })
            .map(|next| (next, 0))
    }

    pub(crate) fn punch_slots(
        &mut self,
        units: impl IntoIterator<Item = u64>,
    ) -> Result<(), CoreError> {
        let mut by_shard: std::collections::BTreeMap<u64, Vec<u64>> = Default::default();
        for unit in units {
            let (shard_idx, in_shard) = self.geometry.shard_of_unit(unit);
            by_shard.entry(shard_idx).or_default().push(in_shard);
        }
        let mut first_error = None;
        for (shard_idx, mut slots) in by_shard {
            let shard = self.shards.get_mut(&shard_idx).ok_or_else(|| {
                CoreError::Corrupt(format!("discard shard {shard_idx} does not exist"))
            })?;
            slots.sort_unstable();
            slots.dedup();
            let mut punched = false;
            let mut start = 0;
            while start < slots.len() {
                let mut end = start + 1;
                while end < slots.len() && slots[end] == slots[end - 1] + 1 {
                    end += 1;
                }
                let first = slots[start];
                let count = (end - start) as u64;
                let len = self.geometry.slot_size.checked_mul(count).ok_or_else(|| {
                    CoreError::Corrupt("discard punch range length overflow".into())
                })?;
                fp("discard.punch")?;
                // Every unit punched here has its discard bit set in both
                // durable map copies (the callers persist the discard map
                // first), and the bit is cleared only once a rewrite of the
                // slot is synced: a partly released slot is answered by its
                // discard bit and never probed as a hole (SPEC §22).
                // A failed punch may already have released part of the range.
                // A later write must reserve and sync it again even if the
                // punch or its subsequent data barrier reports failure.
                for in_shard in &slots[start..end] {
                    shard.reserved.set(*in_shard, false);
                }
                match shard.data.punch_hole(self.geometry.slot_offset(first), len) {
                    Ok(()) => punched = true,
                    Err(error) if error.kind() == std::io::ErrorKind::Unsupported => {
                        // The discard is complete logically; only the space
                        // stays allocated. Say so once per attach, not per
                        // punch: every later one answers the same.
                        if !self.punch_unsupported {
                            self.punch_unsupported = true;
                            tracing::warn!(
                                "backing cannot punch holes ({error}): discarded slots read as \
                                 zeros but their space is not released while attached"
                            );
                        }
                    }
                    Err(error) => {
                        // A separate run can still be released. Keep the failure
                        // for retry after syncing the successful punches.
                        first_error.get_or_insert(CoreError::Io(error));
                    }
                }
                start = end;
            }
            if punched {
                shard.data.sync_data()?;
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// The write sequence of the version a slot currently holds, without
    /// reading or verifying its payload: `None` for an unwritten (or v3
    /// discarded) unit. Every header-level refusal of [`Self::read_slot`] applies
    /// here too, so a caller that finds a plaintext cache entry for
    /// `(unit, sequence)` may serve it without the payload read (R4-006).
    /// A slot whose allocation bit is clear is read with its ciphertext area,
    /// unverified, to tell a hole from damage (SPEC §22).
    pub fn slot_sequence(&self, unit: u64) -> Result<Option<u64>, CoreError> {
        Ok(self.slot_header(unit)?.map(|header| header.write_sequence))
    }

    /// Compare slot metadata with the last surviving journal record for a
    /// unit when no later record can account for a different value. The
    /// deep check separately reads and verifies ciphertext.
    pub(crate) fn verify_covered_slot(
        &self,
        unit: u64,
        sequence: u64,
        payload_len: u32,
        payload_crc: u32,
    ) -> Result<(), CoreError> {
        self.validate_unit(unit)?;
        if self.discard_enabled && payload_len == 0 {
            let (shard_idx, in_shard) = self.geometry.shard_of_unit(unit);
            let discarded = self
                .shards
                .get(&shard_idx)
                .and_then(|shard| shard.discard.as_ref())
                .is_some_and(|map| map.get(in_shard));
            return if discarded {
                Ok(())
            } else {
                Err(CoreError::Corrupt(format!(
                    "unit {unit}: covered journal discard at sequence {sequence} is missing from the discard map"
                )))
            };
        }
        let header = match self.slot_header(unit) {
            Ok(header) => header,
            // A damaged header already reads as EIO and is reported by the
            // deep check. This comparison detects valid but stale state.
            Err(CoreError::Corrupt(_)) => return Ok(()),
            Err(error) => return Err(error),
        };
        let Some(header) = header else {
            return Err(CoreError::Corrupt(format!(
                "unit {unit}: covered journal write at sequence {sequence} has no visible slot"
            )));
        };
        if header.write_sequence != sequence {
            return Err(CoreError::Corrupt(format!(
                "unit {unit}: slot sequence {} does not match covered journal sequence {sequence}",
                header.write_sequence
            )));
        }
        if header.ciphertext_len != payload_len || header.ciphertext_crc != payload_crc {
            return Err(CoreError::Corrupt(format!(
                "unit {unit}: slot metadata does not match covered journal payload at sequence {sequence}"
            )));
        }
        Ok(())
    }

    /// SPEC §22 read classification, header part: which version the slot
    /// holds, or `None` for zeros. Refuses undecodable, foreign-unit and
    /// oversized headers and damaged unlisted slots exactly as a full read
    /// would.
    pub(crate) fn slot_header(&self, unit: u64) -> Result<Option<SlotHeader>, CoreError> {
        self.scan_slot_header(unit, &mut SlotScan::default())
    }

    /// Share the last observed shard length and probe buffer across this scan.
    pub(crate) fn scan_slot_header(
        &self,
        unit: u64,
        scan: &mut SlotScan,
    ) -> Result<Option<SlotHeader>, CoreError> {
        self.validate_unit(unit)?;
        let (shard_idx, in_shard) = self.geometry.shard_of_unit(unit);
        let Some(shard) = self.shards.get(&shard_idx) else {
            return Ok(None);
        };
        if shard
            .discard
            .as_ref()
            .is_some_and(|discard| discard.get(in_shard))
        {
            return Ok(None);
        }
        let offset = self.geometry.slot_offset(in_shard);
        let header = if shard.alloc.get(in_shard) {
            let mut header_bytes = [0u8; SLOT_HEADER_SIZE as usize];
            shard
                .data
                .read_at(offset, &mut header_bytes)
                .map_err(|error| slot_read_error(unit, "slot", error))?;
            let header = SlotHeader::decode_at(shard.data.as_ref(), offset, &header_bytes)
                .map_err(|e| {
                    CoreError::Corrupt(format!(
                        "unit {unit}: allocated but slot header invalid: {e}"
                    ))
                })?;
            if header.unit_index != unit {
                return Err(CoreError::Corrupt(format!(
                    "unit {unit}: slot header claims unit {}",
                    header.unit_index
                )));
            }
            header
        } else {
            // Bit clear: unwritten unless the slot itself says otherwise
            // (allocation copy behind the data, see module docs).
            let len = match scan.previous {
                Some((last_shard, len)) if last_shard == shard_idx => len,
                _ => {
                    let len = shard.data.len()?;
                    scan.previous = Some((shard_idx, len));
                    len
                }
            };
            match probe_slot(
                &self.geometry,
                shard,
                unit,
                in_shard,
                len,
                &mut scan.scratch,
            )? {
                Probe::Unwritten => return Ok(None),
                Probe::Damaged(what) => {
                    return Err(CoreError::Corrupt(format!(
                        "unit {unit}: unlisted slot {what}"
                    )))
                }
                Probe::Header(header) => {
                    self.note_served_unlisted(shard_idx, unit);
                    header
                }
            }
        };
        if header.ciphertext_len > self.geometry.max_ciphertext_size {
            return Err(CoreError::Corrupt(format!(
                "unit {unit}: ciphertext_len {} exceeds max",
                header.ciphertext_len
            )));
        }
        Ok(Some(header))
    }

    /// SPEC §22 read classification: header, then the payload verified
    /// against the header's CRC.
    ///
    /// For tests only. The volume's reads go through `scan_slot_header`,
    /// which reuses one observed shard length, and read the payload with
    /// `read_ciphertext` only when the version needs it; both share this
    /// function's header and payload checks.
    pub fn read_slot(&self, unit: u64) -> Result<SlotRead, CoreError> {
        let Some(header) = self.slot_header(unit)? else {
            return Ok(SlotRead::Zero);
        };
        Ok(SlotRead::Ciphertext {
            write_sequence: header.write_sequence,
            data: self.read_ciphertext(&header)?,
        })
    }

    /// The offline caller holds the volume lock. Unlisted units arrive in
    /// shard order so one observed length covers their whole header scan.
    /// The result is true when the slot contains verified ciphertext.
    pub(crate) fn checked_slots(
        &self,
    ) -> impl Iterator<Item = (u64, bool, Result<bool, CoreError>)> + '_ {
        let listed = self.allocated_units().map(|unit| (unit, true));
        let unlisted = self.unlisted_units().map(|unit| (unit, false));
        // The header owns its fields. The same scratch space can probe
        // the next unlisted slot or stream a ciphertext through its CRC.
        let mut scan = SlotScan::default();
        listed.chain(unlisted).map(move |(unit, allocated)| {
            let header = self.scan_slot_header(unit, &mut scan);
            let verified = header.and_then(|header| {
                let Some(header) = header else {
                    return Ok(false);
                };
                scan.scratch.resize(PROBE_CHUNK as usize, 0);
                self.read_and_verify_ciphertext(&header, &mut scan.scratch)?;
                Ok(true)
            });
            (unit, allocated, verified)
        })
    }

    /// Read the body corresponding to an already validated slot header.
    pub(crate) fn read_ciphertext(&self, header: &SlotHeader) -> Result<Vec<u8>, CoreError> {
        let mut data = vec![0; header.ciphertext_len as usize];
        self.read_and_verify_ciphertext(header, &mut data)?;
        Ok(data)
    }

    /// A full-size buffer retains the body. Offline verification reuses a
    /// smaller buffer and feeds each consecutive chunk into the same CRC.
    fn read_and_verify_ciphertext(
        &self,
        header: &SlotHeader,
        buffer: &mut [u8],
    ) -> Result<(), CoreError> {
        let unit = header.unit_index;
        let (shard_idx, in_shard) = self.geometry.shard_of_unit(unit);
        let shard = self
            .shards
            .get(&shard_idx)
            .expect("slot_header found the shard");
        let offset = self.geometry.slot_offset(in_shard);
        let len = header.ciphertext_len as usize;
        let mut crc = crc32fast::Hasher::new();
        let mut read = 0;
        loop {
            let chunk_len = (len - read).min(buffer.len());
            let chunk = &mut buffer[..chunk_len];
            shard
                .data
                .read_at(offset + u64::from(SLOT_HEADER_SIZE) + read as u64, chunk)
                .map_err(|error| slot_read_error(unit, "ciphertext", error))?;
            crc.update(chunk);
            read += chunk_len;
            if read == len {
                break;
            }
        }
        if crc.finalize() != header.ciphertext_crc {
            return Err(CoreError::Corrupt(format!(
                "unit {unit}: ciphertext CRC mismatch"
            )));
        }
        Ok(())
    }

    /// Shards touched by the given unit list (for checkpoint fdatasync).
    pub fn shards_of_units<'a>(&self, units: impl Iterator<Item = &'a u64>) -> BTreeSet<u64> {
        units.map(|u| self.geometry.shard_of_unit(*u).0).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maki_backing::MemBacking;
    use maki_format::{init, superblock::Superblock};

    fn open_store(geometry: Geometry) -> (Arc<MemBacking>, SlotStore) {
        let backing = Arc::new(MemBacking::new());
        init::create_volume(
            backing.as_ref(),
            Superblock {
                generation: 0,
                volume_uuid: uuid::Uuid::from_u128(1),
                provider_type: "fake".into(),
                crypto_compatibility_id: "test".into(),
                key_identity: "test".into(),
                geometry: geometry.clone(),
                format_version: 1,
                created_unix: 0,
            },
        )
        .unwrap();
        let store = SlotStore::open(backing.clone(), geometry).unwrap();
        (backing, store)
    }

    #[test]
    fn a_sparse_slot_scan_reuses_its_probe_buffer_across_holes() {
        let bytes = 4096 * 512;
        let geometry = Geometry::compute(512, 512, 512, 520, bytes, bytes).unwrap();
        let (backing, mut store) = open_store(geometry);
        store.write_slot(4095, 1, b"ciphertext").unwrap();
        store.mark_allocated(4095).unwrap();

        let mut scan = SlotScan::default();
        assert!(store.scan_slot_header(0, &mut scan).unwrap().is_none());
        assert!(!scan.scratch.is_empty());
        let buffer = scan.scratch.as_ptr();
        // A new probe must read the entire area even when it reuses storage.
        scan.scratch.fill(0xab);
        for unit in 1..4095 {
            assert!(store.scan_slot_header(unit, &mut scan).unwrap().is_none());
            assert_eq!(scan.scratch.as_ptr(), buffer);
        }
        assert!(scan.scratch.iter().all(|&byte| byte == 0));
        assert_eq!(
            store
                .scan_slot_header(4095, &mut scan)
                .unwrap()
                .unwrap()
                .unit_index,
            4095
        );

        // A damaged unlisted slot remains distinguishable from a hole.
        backing
            .open(&layout::shard_data(0), false)
            .unwrap()
            .write_at(u64::from(SLOT_HEADER_SIZE), &[1])
            .unwrap();
        let mut scan = SlotScan::default();
        assert!(store.scan_slot_header(1, &mut scan).unwrap().is_none());
        assert!(matches!(
            store.scan_slot_header(0, &mut scan),
            Err(CoreError::Corrupt(_))
        ));
    }

    #[test]
    fn offline_slot_checks_verify_the_last_chunk_of_a_large_payload() {
        let len = 128 * 1024 + 1;
        let geometry = Geometry::compute(512, 512, 512, len, 512, 512).unwrap();
        let (backing, mut store) = open_store(geometry);
        let payload = vec![7; len as usize];
        store.write_slot(0, 1, &payload).unwrap();
        store.mark_allocated(0).unwrap();
        assert!(store.checked_slots().next().unwrap().2.unwrap());

        backing
            .open(&layout::shard_data(0), false)
            .unwrap()
            .write_at(u64::from(SLOT_HEADER_SIZE) + u64::from(len) - 1, &[4])
            .unwrap();
        assert!(matches!(
            store.checked_slots().next().unwrap().2,
            Err(CoreError::Corrupt(reason)) if reason.contains("ciphertext CRC mismatch")
        ));
    }

    #[test]
    fn covered_slot_requires_matching_write_metadata() {
        let geometry = Geometry::compute(512, 512, 512, 520, 512 * 64, 512 * 64).unwrap();
        let (_, mut store) = open_store(geometry);
        let payload = b"ciphertext";
        let len = payload.len() as u32;
        let crc = crc32fast::hash(payload);
        store.write_slot(0, 1, payload).unwrap();
        store.sync_shard_data(0).unwrap();
        store.mark_allocated(0).unwrap();
        store.persist_allocations().unwrap();

        store.verify_covered_slot(0, 1, len, crc).unwrap();
        for (unit, sequence, len, crc) in [
            (0, 2, len, crc),
            (0, 1, len + 1, crc),
            (0, 1, len, crc ^ 1),
            (1, 1, len, crc),
        ] {
            assert!(matches!(
                store.verify_covered_slot(unit, sequence, len, crc),
                Err(CoreError::Corrupt(_))
            ));
        }
    }
}
