//! Deep offline check (`maki check --deep`, `maki-check --deep`; review
//! M-018).
//!
//! The fast checker in `maki-format` looks at the superblock, the shard
//! catalog, allocation-map sizes and file presence. That is not enough to
//! justify "check passed" for a volume that holds data: it says nothing
//! about checkpoint contents, the journal, or the slots themselves. The deep
//! check reuses the *real* recovery scanner and the *real* slot reader, so
//! anything that would refuse attach or return EIO at runtime is reported
//! here, and nothing the runtime accepts is reported as an error.
//!
//! The volume lock is taken for the duration: a check must never race a
//! live daemon.
//!
//! Through a backing that only reads ([`Backing::is_read_only`]: `maki
//! check` and `maki-check` choose one for a root this process may not
//! write) the check changes nothing. It takes the volume lock shared, never
//! creating the lock file, and claims no more than reading proves: what it
//! reads may exist only in the page cache, and the rewrites, syncs and
//! repairs recovery makes before a writer resumes cannot be made, so the
//! verdict is `unproven` rather than `clean` or `recoverable`, and what
//! recovery would change (records to replay, journal repairs) is a warning.

use std::sync::Arc;

use maki_backing::Backing;
use maki_format::ab::AbStore;
use maki_format::canary::{key_canary_store, KeyCanary, CANARY_UNIT_INDEX};
use maki_format::checker::{CheckReport, DeepVerdict};
use maki_format::checkpoint::{CheckpointState, CHECKPOINT_STATE_A, CHECKPOINT_STATE_B};
use maki_format::layout;
use maki_format::superblock::load_volume_superblock_with_fallback;
use maki_format::FormatError;

use crate::error::CoreError;
use crate::journal::effective_segment_size;
use crate::recovery::{
    acquire_lock, check_metadata_generations, load_checkpoint_state, summarize_journal,
    JournalRepair, RecoveryError,
};
use crate::store::SlotStore;

/// Cap on individually reported slot errors (the count is always exact).
const MAX_SLOT_ERRORS: usize = 64;

/// Run the fast checks, then verify checkpoint state, the key canary, the
/// durable mark, the whole journal (read-only, with the recovery scanner),
/// and every allocated slot. I/O failures make the check inconclusive and
/// return an error; they do not establish corruption in the report.
pub fn deep_check(backing: Arc<dyn Backing>, segment_size: u64) -> Result<CheckReport, CoreError> {
    // Only test for a volume before locking. Never create volume.lock in
    // an unrelated directory (BUG-110) or diagnose a live writer's files.
    let mut report = CheckReport::default();
    report.info.push("deep check: enabled".to_string());
    if !backing.exists(layout::SUPERBLOCK_A)? && !backing.exists(layout::SUPERBLOCK_B)? {
        report
            .errors
            .push("no valid superblock: neither copy exists".into());
        return Ok(report);
    }

    // A writable check takes the lock exclusively, as attach does, and
    // creates a lock file that is missing. A read-only one takes it shared
    // through a read-only descriptor, which excludes a writer just as well,
    // and cannot create the file: without it nothing excludes a writer, so
    // the check does not run.
    let read_only = backing.is_read_only();
    let lock = if read_only {
        backing
            .try_lock_shared_existing(layout::VOLUME_LOCK)
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::WouldBlock => RecoveryError::AlreadyAttached,
                _ => RecoveryError::Io(error),
            })
    } else {
        acquire_lock(&backing)
    };
    let _lock = match lock {
        Ok(lock) => lock,
        Err(RecoveryError::AlreadyAttached) => {
            report.errors.push(
                "volume lock is held (daemon attached); detach before running a deep check"
                    .to_string(),
            );
            return Ok(report);
        }
        Err(RecoveryError::Io(e)) if read_only && e.kind() == std::io::ErrorKind::NotFound => {
            report.errors.push(format!(
                "volume lock: {} is missing, and a read-only check cannot create it: without the \
                 lock it cannot exclude a writer, so the deep check did not run (a writable \
                 check or attach recreates the file)",
                layout::VOLUME_LOCK
            ));
            return Ok(report);
        }
        Err(RecoveryError::Io(e)) => return Err(CoreError::Io(e)),
        Err(e) => {
            report.errors.push(e.to_string());
            return Ok(report);
        }
    };

    let mut metadata = maki_format::checker::inspect_metadata(backing.as_ref())?;
    metadata.report.info.extend(report.info);
    let report = &mut metadata.report;

    // The fast check loaded the superblock a moment ago. A failure now
    // means the check cannot run (I/O) or the copy changed since; neither
    // may end in a report without errors, which would claim a pass for a
    // journal and slots nobody examined (BUG-090).
    let (envelope, invalid_copy) = match load_volume_superblock_with_fallback(backing.as_ref()) {
        Ok(copies) => copies,
        Err(FormatError::Io(e)) => return Err(CoreError::Io(e)),
        Err(e) => {
            report.errors.push(format!("superblock: {e}"));
            return Ok(metadata.finish(|_, _| false));
        }
    };

    let superblock = &envelope.superblock;

    // Checkpoint state: both copies inspected, at least one required. The
    // fast check above already warned about a copy that does not decode.
    let ck_ab = AbStore::new(CHECKPOINT_STATE_A, CHECKPOINT_STATE_B);
    match ck_ab.side_generations::<CheckpointState>(backing.as_ref()) {
        Ok((a, b)) => {
            report.info.push(format!(
                "checkpoint state: copy a {}, copy b {}",
                describe_side(a),
                describe_side(b)
            ));
        }
        Err(FormatError::Io(e)) => return Err(CoreError::Io(e)),
        Err(e) => report.errors.push(format!("checkpoint state: {e}")),
    }
    let checkpoint_sequence = match load_checkpoint_state(&backing) {
        Ok(state) => {
            report.info.push(format!(
                "checkpoint sequence: {}",
                state.checkpoint_sequence
            ));
            state.checkpoint_sequence
        }
        Err(RecoveryError::Io(e)) => return Err(CoreError::Io(e)),
        Err(e) => {
            report.errors.push(e.to_string());
            return Ok(metadata.finish(|_, _| false));
        }
    };

    // Key canary. Attach binds a missing one when it can, so whether its
    // loss stops the next attach depends on what the volume holds; that is
    // decided once the journal and the slots have been read.
    let canary_ab = key_canary_store(&superblock.geometry);
    let mut missing_canary = None;
    match canary_ab.load::<KeyCanary>(backing.as_ref()) {
        Ok(Some(canary)) if canary.volume_uuid != superblock.volume_uuid => report
            .errors
            .push("key canary belongs to a different volume".to_string()),
        // Attach refuses a canary at any other index (SPEC §27).
        Ok(Some(canary)) if canary.unit_index != CANARY_UNIT_INDEX => report.errors.push(format!(
            "key canary names unit index {:#x}, not the reserved unit index \
             {CANARY_UNIT_INDEX:#x}",
            canary.unit_index
        )),
        Ok(Some(_)) => report.info.push("key canary: present".to_string()),
        // A copy that fails validation loads exactly like a missing one.
        Ok(None) => {
            let damaged =
                backing.exists(layout::KEY_CANARY_A)? || backing.exists(layout::KEY_CANARY_B)?;
            missing_canary = Some(if damaged {
                "key canary: copies exist but no copy validates"
            } else {
                "key canary: absent"
            });
        }
        Err(FormatError::Io(e)) => return Err(CoreError::Io(e)),
        Err(e) => report.errors.push(format!("key canary: {e}")),
    }

    // Apply recovery's validation and repair policy without retaining the
    // replay payloads: this report needs counts, repair decisions and the
    // set of units a replay would rewrite.
    let store = SlotStore::open_from_superblock(backing.clone(), &envelope, &|| {});
    let mut latest = std::collections::BTreeMap::new();
    let mut journal_durable = None;
    match summarize_journal(
        &backing,
        &envelope,
        checkpoint_sequence,
        effective_segment_size(segment_size),
        store.as_ref().ok(),
    ) {
        Ok(scan) => {
            report.info.push(describe_mark(scan.mark));
            report.info.push(format!(
                "journal: {} segment(s), {} record(s) newer than the checkpoint, durable sequence {}",
                scan.segment_count,
                scan.uncovered_records,
                scan.durable_sequence
            ));
            // Ordinary replay for the attach that follows a writable check;
            // a change nobody can make through a read-only backing.
            if read_only && scan.uncovered_records > 0 {
                report.warnings.push(format!(
                    "journal: {} record(s) newer than the checkpoint: recovery would replay them \
                     into their slots and advance the checkpoint, which a read-only check cannot \
                     do",
                    scan.uncovered_records
                ));
            }
            for repair in &scan.repairs {
                let repair = match repair {
                    JournalRepair::Discard { path } => format!(
                        "journal: {path} never completed creation; recovery would discard it"
                    ),
                    JournalRepair::Truncate { path, len } => format!(
                        "journal: {path} has a torn tail; recovery would truncate it to {len} bytes"
                    ),
                };
                if read_only {
                    report.warnings.push(repair);
                } else {
                    report.info.push(repair);
                }
            }
            latest = scan.latest;
            journal_durable = Some(scan.durable_sequence);
        }
        Err(RecoveryError::Io(e)) => return Err(CoreError::Io(e)),
        Err(e) => report.errors.push(format!("journal: {e}")),
    }

    // Count only addressable units, including a slot cut partway through.
    // With no validated journal, latest is empty and truncation stays fatal.
    let geometry = &superblock.geometry;
    let mut repaired_length = false;
    let mut report = metadata.finish(|shard, len| {
        let base = shard * geometry.units_per_shard();
        let first = base + len / geometry.slot_size;
        let end = (base + geometry.units_per_shard()).min(geometry.num_units());
        let covered =
            store.is_ok() && first < end && latest.range(first..end).count() as u64 == end - first;
        repaired_length |= covered;
        covered
    });

    // Every allocated slot must read back exactly as the engine would read
    // it: valid header, matching unit, intact ciphertext CRC. A slot that
    // fails but whose unit has a validated journal record newer than the
    // checkpoint is *recoverable*: recovery rewrites (or discards) it from
    // that record before the volume is exposed, so the raw damage is a
    // warning, not a data-loss error (R4-004). Damage with no such record
    // is unrecoverable and stays an error. Slots whose allocation bit is
    // clear are probed as the read path probes them: a non-zero header that
    // does not decode there is damage (EIO), never a hole, and so is an
    // all-zero header over written ciphertext bytes (SPEC §22).
    let mut recoverable = 0u64;
    let mut unrecoverable = 0u64;
    // What attach would find to probe for a missing key canary: a stored
    // unit that replay neither rewrites nor discards first.
    let mut stored_ciphertext = false;
    let mut shard_count = None;
    match store {
        Ok(store) => {
            shard_count = Some(store.shard_count());
            // The A/B generations recovery checks before its first write.
            let known_generation = invalid_copy.is_none().then_some(superblock.generation);
            match check_metadata_generations(&backing, &store, known_generation) {
                Ok(()) => {}
                Err(RecoveryError::Io(e)) => return Err(CoreError::Io(e)),
                Err(e) => report.errors.push(e.to_string()),
            }
            let mut checked = 0u64;
            let mut probed = 0u64;
            for (unit, allocated, read) in store.checked_slots() {
                if allocated {
                    checked += 1;
                } else {
                    probed += 1;
                }
                let replayed = latest.contains_key(&unit);
                if !replayed && matches!(read, Ok(true)) {
                    stored_ciphertext = true;
                }
                if let Err(e) = read {
                    // An unavailable read did not validate the slot's bytes.
                    // Keep this check inconclusive, even with a replay source;
                    // only proven slot damage contributes to either verdict.
                    let e = match e {
                        CoreError::Io(error) => return Err(CoreError::Io(error)),
                        error => error,
                    };
                    if replayed {
                        recoverable += 1;
                        if recoverable as usize <= MAX_SLOT_ERRORS {
                            report.warnings.push(format!(
                                "slot: recoverable: {e} (a validated journal record for unit \
                                 {unit} is newer than the checkpoint; recovery rewrites the slot, \
                                 or discards the unit when that record is a trim)"
                            ));
                        }
                    } else {
                        unrecoverable += 1;
                        if unrecoverable as usize <= MAX_SLOT_ERRORS {
                            report.errors.push(format!("slot: {e}"));
                        }
                    }
                }
            }
            if recoverable as usize > MAX_SLOT_ERRORS {
                report.warnings.push(format!(
                    "slot: {} more recoverable slot(s) not listed",
                    recoverable - MAX_SLOT_ERRORS as u64
                ));
            }
            if unrecoverable as usize > MAX_SLOT_ERRORS {
                report.errors.push(format!(
                    "slot: {} more invalid slot(s) not listed",
                    unrecoverable - MAX_SLOT_ERRORS as u64
                ));
            }
            report.info.push(format!(
                "slots: {checked} allocated, {} invalid ({recoverable} recoverable by journal \
                 replay, {unrecoverable} unrecoverable); {probed} unlisted slot(s) probed",
                recoverable + unrecoverable
            ));
            // Slots the loaded allocation copy did not list but that hold
            // a header for their unit: the store repaired them at open and
            // the next checkpoint persists the map, but it means a copy of
            // the allocation metadata was lost.
            let repaired = store.repaired_allocations();
            if repaired != 0 {
                report.warnings.push(format!(
                    "slots: {repaired} unit(s) hold data their newest valid allocation map copy \
                     does not list (repaired from slot headers; the next checkpoint persists the \
                     map)"
                ));
            }
            // Slots beyond the end of a truncated shard data file: counted
            // above as invalid (they are marked allocated), explained here.
            let damaged = store.damaged_allocations();
            if damaged != 0 {
                report.warnings.push(format!(
                    "slots: {damaged} unit(s) lie beyond the end of a truncated shard data file \
                     (marked allocated; they read as EIO until rewritten)"
                ));
            }
        }
        Err(error @ CoreError::Io(_)) => return Err(error),
        Err(e) => report.errors.push(format!("slot store: {e}")),
    }

    // A missing or invalid canary: a pristine volume binds a new one at the
    // next attach. A volume with history first needs an integrity-capable
    // provider to decrypt existing ciphertext, and with no ciphertext left
    // to probe every attach refuses, whatever the provider (`MissingCanary`):
    // that is the only case certain to refuse, so the only error. The
    // offline check does not know the provider's integrity capability.
    if let Some(what) = missing_canary {
        let history = journal_durable
            .zip(shard_count)
            .map(|(durable, shards)| checkpoint_sequence > 0 || durable > 0 || shards > 0);
        let ciphertext = stored_ciphertext || latest.values().any(|&written| written);
        match history {
            Some(false) => report.warnings.push(format!(
                "{what} (the volume holds no data; the next attach binds a new canary)"
            )),
            Some(true) if ciphertext => report.warnings.push(format!(
                "{what}; the volume holds data, so attach binds a new canary only after an \
                 integrity-capable provider decrypts existing ciphertext, and refuses without one"
            )),
            Some(true) => report.errors.push(format!(
                "{what}; the volume has history but no ciphertext left to probe, so every \
                 attach refuses, whatever the provider"
            )),
            None => report.warnings.push(format!(
                "{what} (whether attach can bind a new canary is undetermined; see the errors)"
            )),
        }
    }

    // One word for the operator: what the next attach will do with this
    // volume. `clean` needs no repair beyond ordinary replay; `recoverable`
    // has damage that a validated journal record repairs; `unrecoverable`
    // has damage (or metadata failure) nothing on this volume can repair.
    // A volume in the legacy envelope v1 is refused by every attach of
    // this build until it has been migrated, however intact it reads (the
    // fast check's warning says so): `legacy`, writable or not. Through a
    // read-only backing no attach follows and nothing read is shown to be
    // on disk: `unproven` is all the check can say without an error,
    // whatever its warnings list.
    let legacy = !envelope.metadata_envelope.requires_durable_proof();
    let verdict = if !report.errors.is_empty() {
        DeepVerdict::Unrecoverable
    } else if legacy {
        DeepVerdict::Legacy
    } else if read_only {
        DeepVerdict::Unproven
    } else if recoverable > 0 || repaired_length {
        DeepVerdict::Recoverable
    } else {
        DeepVerdict::Clean
    };
    backing.check_freshness()?;
    report.info.push(format!("deep check verdict: {verdict}"));
    report.deep_verdict = Some(verdict);

    Ok(report)
}

/// Report the advisory mark used by this scan (M-007, S-04).
fn describe_mark(mark: Option<maki_format::journal::DurableMark>) -> String {
    match mark {
        Some(mark) => format!(
            "durable mark: segment {} durable to byte {}",
            mark.segment_index, mark.durable_size
        ),
        None => "durable mark: absent (advisory; recovery proves the final segment as far as the \
             durable proof names it, otherwise only its header, and treats a damaged record \
             after that as a torn tail)"
            .to_string(),
    }
}

fn describe_side(generation: Option<u64>) -> String {
    match generation {
        Some(g) => format!("valid (generation {g})"),
        None => "invalid or absent".to_string(),
    }
}
