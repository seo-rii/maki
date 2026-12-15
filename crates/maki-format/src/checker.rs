//! Fast format checker (`maki check` / `maki-check`, and the first step of
//! `--deep`): offline consistency verification of a volume's metadata
//! (SPEC §43). It looks at the superblock, the required durable proof, the
//! checkpoint state copies, the shard catalog, the allocation and discard
//! maps and the presence and size of the data files, and applies recovery's
//! rules for shards the loaded catalog copy does not list (SPEC §22). It
//! reads no slot and no journal: those, and the checkpoint contents, are
//! checked by `maki_core::check::deep_check` (`--deep`).

use std::io::ErrorKind;

use maki_backing::{Backing, BackingFile};

use crate::ab::{read_copy, AbRecord, AbStore};
use crate::allocation::AllocationMap;
use crate::catalog::ShardCatalog;
use crate::checkpoint::{CheckpointState, CHECKPOINT_STATE_A, CHECKPOINT_STATE_B};
use crate::durable_proof::DurableProofStore;
use crate::error::FormatError;
use crate::layout;
use crate::superblock::load_volume_superblock_with_fallback;

#[derive(Debug, Default)]
pub struct CheckReport {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub info: Vec<String>,
    /// What the next attach will do with the volume, set by a deep check
    /// that ran to its end (`None` for the fast check and for a deep check
    /// that stopped early). The deep check also states it as the
    /// `deep check verdict: <word>` line of `info`, which is what the
    /// commands print.
    pub deep_verdict: Option<DeepVerdict>,
}

/// The deep check's one word for an operator (docs/operations.md, "Check a
/// volume"); [`Display`](std::fmt::Display) prints that word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeepVerdict {
    /// Every allocated slot reads back; ordinary journal replay is all the
    /// next attach does.
    Clean,
    /// Slot damage that a validated journal record newer than the
    /// checkpoint repairs at the next attach.
    Recoverable,
    /// A check through a backing that only reads found nothing that attach
    /// refuses, but none of what it read is shown to be on disk.
    Unproven,
    /// The volume is in the legacy superblock envelope v1: this build
    /// attaches it only after an explicit migration
    /// (docs/durable-recovery.md), whatever the rest of the check found.
    Legacy,
    /// Damage or metadata failure that nothing on the volume repairs: the
    /// report holds errors.
    Unrecoverable,
}

impl DeepVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            DeepVerdict::Clean => "clean",
            DeepVerdict::Recoverable => "recoverable",
            DeepVerdict::Unproven => "unproven",
            DeepVerdict::Legacy => "legacy",
            DeepVerdict::Unrecoverable => "unrecoverable",
        }
    }
}

impl std::fmt::Display for DeepVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl CheckReport {
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }

    /// The verdict word of the report's last line: `passed` or `FAILED`.
    pub fn verdict(&self) -> &'static str {
        if self.ok() {
            "passed"
        } else {
            "FAILED"
        }
    }

    /// The report as `maki check` and `maki-check` print it: one `info:`,
    /// `warning:` or `ERROR:` line per entry, in that order, then
    /// `check passed` or `check FAILED`. Operators and scripts read these
    /// lines, so both commands print this text and nothing else.
    pub fn render(&self) -> String {
        use std::fmt::Write;

        let groups = [
            ("info", &self.info),
            ("warning", &self.warnings),
            ("ERROR", &self.errors),
        ];
        let verdict = self.verdict();
        let lines: usize = groups
            .iter()
            .map(|(label, messages)| {
                (label.len() + ": \n".len()) * messages.len()
                    + messages.iter().map(String::len).sum::<usize>()
            })
            .sum();
        let mut text = String::with_capacity(lines + "check \n".len() + verdict.len());
        for (label, messages) in groups {
            for message in messages {
                writeln!(text, "{label}: {message}").unwrap();
            }
        }
        writeln!(text, "check {verdict}").unwrap();
        text
    }
}

/// The warning of a check through a backing that only reads
/// ([`Backing::is_read_only`]): what it read proves less than the same bytes
/// read by a check whose next step can be a recovery. Recovery rewrites and
/// syncs everything it accepts, and repairs what it must, before a writer
/// resumes (SPEC §27); through a read-only backing none of that can happen,
/// and bytes that a failed writeback or a process that stopped before its
/// sync left only in the page cache read like durable ones.
pub const READ_ONLY_CHECK: &str = "read-only check: the backing was opened read-only, so \
     nothing was written, synced or repaired. What was read may exist only in the page cache \
     (a failed writeback, or a process that stopped before its sync, leaves such bytes): this \
     check cannot show that the disk holds it, nor make the rewrites and repairs recovery makes \
     before a writer resumes, so a deep check through this backing is never `clean`";

/// Cataloged short files are errors unless a deep inspection can prove
/// that replay covers every affected unit. Preserve observed lengths
/// separately from the verdict until that evidence is available.
#[derive(Default)]
pub struct MetadataCheck {
    /// Interim diagnostics only. Call [`Self::finish`] to include truncated
    /// files in the result before inspecting the verdict.
    pub report: CheckReport,
    truncated: Vec<TruncatedShard>,
}

struct TruncatedShard {
    shard: u64,
    len: u64,
    expected: u64,
}

impl MetadataCheck {
    /// Finish the report with a replay decision for each (shard, file length).
    pub fn finish(mut self, mut covered: impl FnMut(u64, u64) -> bool) -> CheckReport {
        for TruncatedShard {
            shard,
            len,
            expected,
        } in self.truncated
        {
            let message =
                format!("shard {shard}: data file is truncated ({len} bytes, expected {expected})");
            if covered(shard, len) {
                self.report.warnings.push(format!(
                    "{message}; journal replay covers the affected slots"
                ));
            } else {
                self.report.errors.push(message);
            }
        }
        self.report
    }
}

pub fn check_volume(backing: &dyn Backing) -> Result<CheckReport, FormatError> {
    Ok(inspect_metadata(backing)?.finish(|_, _| false))
}

/// Inspect the same metadata as the fast check. The deep checker holds the
/// volume lock throughout inspection and the subsequent replay decision.
pub fn inspect_metadata(backing: &dyn Backing) -> Result<MetadataCheck, FormatError> {
    let mut check = MetadataCheck::default();
    let report = &mut check.report;
    if backing.is_read_only() {
        report.warnings.push(READ_ONLY_CHECK.to_string());
    }

    let (envelope, invalid_copy) = match load_volume_superblock_with_fallback(backing) {
        Ok(envelope) => envelope,
        Err(error @ FormatError::Io(_)) => return Err(error),
        Err(error) => {
            report
                .errors
                .push(format!("no valid superblock policy: {error}"));
            return Ok(check);
        }
    };
    if let Some(path) = invalid_copy {
        report.warnings.push(format!(
            "superblock: {path} is missing or invalid (A/B fallback in use)"
        ));
    }
    let superblock = envelope.superblock;
    if envelope.metadata_envelope.requires_durable_proof() {
        match DurableProofStore::load(backing, superblock.volume_uuid) {
            Ok(proof) => report.info.push(format!(
                "required durable proof: sequence {}",
                proof.durable_sequence
            )),
            Err(error @ FormatError::Io(_)) => return Err(error),
            Err(error) => report
                .errors
                .push(format!("required durable proof: {error}")),
        }
    } else {
        report.warnings.push("legacy v1 volume: writable recovery requires explicit migration; tail inspection cannot establish a missing durable horizon".into());
    }
    report.info.push(format!(
        "superblock: volume {} generation {} slot_size {}",
        superblock.volume_uuid, superblock.generation, superblock.geometry.slot_size
    ));

    // Recovery loads the newest valid checkpoint state copy and refuses to
    // attach without one, so each copy is decoded here as `AbStore::load`
    // reads it (32 bytes at most). The deep check reports the selected
    // checkpoint sequence and compares it with the journal.
    let mut has_checkpoint_file = false;
    let mut valid_checkpoint_copies = 0;
    for path in [CHECKPOINT_STATE_A, CHECKPOINT_STATE_B] {
        match backing.open(path, false) {
            Ok(file) => {
                has_checkpoint_file = true;
                if checkpoint_copy_is_valid(file.as_ref())? {
                    valid_checkpoint_copies += 1;
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) if matches!(e.kind(), ErrorKind::IsADirectory | ErrorKind::InvalidInput) => {
                report
                    .errors
                    .push(format!("invalid checkpoint state file {path}: {e}"));
            }
            Err(e) => return Err(e.into()),
        }
    }
    if !has_checkpoint_file {
        report
            .errors
            .push("no checkpoint state file is present".into());
    } else if valid_checkpoint_copies == 0 {
        report.errors.push(
            "no valid checkpoint state copy: no checkpoint state file decodes, and attach \
             refuses the volume"
                .into(),
        );
    } else if valid_checkpoint_copies == 1 {
        report
            .warnings
            .push("checkpoint state: one copy is invalid (A/B fallback in use)".into());
    }

    // Valid sizes follow from the geometry; longer copies are never read
    // (R5-025).
    let cat_ab = AbStore::new(layout::SHARD_CATALOG_A, layout::SHARD_CATALOG_B).with_max_len(
        ShardCatalog::max_encoded_len(superblock.geometry.num_shards()),
    );
    let shard_limit = superblock.geometry.num_shards();
    let (catalog, copies) = cat_ab.load_with_copy_count_by::<ShardCatalog, _>(
        backing,
        |bytes| {
            let catalog = ShardCatalog::decode(bytes)?;
            Ok((catalog.generation(), catalog))
        },
        |catalog| {
            catalog
                .shard_indices()
                .next_back()
                .is_none_or(|last| last < shard_limit)
        },
    )?;
    let catalog = match catalog {
        Some(c) => c,
        None => {
            report.errors.push("no valid shard catalog".to_string());
            return Ok(check);
        }
    };
    // Creation intentionally publishes the empty generation-one catalog once.
    if copies == 1 && catalog.generation() > 1 {
        report
            .warnings
            .push("shard catalog has one valid copy".into());
    }
    report
        .info
        .push(format!("catalog: {} shard(s)", catalog.len()));

    let geometry = &superblock.geometry;
    for shard in catalog.shard_indices() {
        if shard >= geometry.num_shards() {
            report
                .errors
                .push(format!("catalog shard {shard} out of range"));
            continue;
        }
        check_allocation_map(backing, shard, geometry.units_per_shard(), true, report)?;
        if envelope.metadata_envelope.has_discard_maps() {
            check_discard_map(backing, shard, geometry.units_per_shard(), report)?;
        }

        // A cataloged shard always has a data file: shard creation makes the
        // data file's dirent durable *before* the catalog names the shard, so
        // a missing one is not a pending state ("not yet created") but
        // corruption that recovery refuses to attach — SlotStore::open opens
        // every cataloged shard's data file unconditionally, whatever its
        // allocation map says. Report it as an error, matching recovery,
        // rather than a benign warning that lets `maki check` pass on a
        // volume `maki attach` would reject.
        check_data_file(
            backing,
            shard,
            Some(geometry.units_per_shard() * geometry.slot_size),
            report,
            &mut check.truncated,
        )?;
    }

    // A shard data file the loaded catalog copy does not list results from a
    // crash between file creation and the catalog update, or from a fallback
    // to an older catalog copy. Recovery adopts it and serves its slots
    // (S-01); one beyond the geometry is never read. Only the canonical
    // (ASCII) spelling is a shard file, exactly as recovery parses it, so a
    // name that is not UTF-8 is skipped like any other.
    let entries = match backing.list_skipping_non_utf8(layout::DATA_DIR) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            report
                .errors
                .push("required data directory is missing".into());
            return Ok(check);
        }
        Err(error) => return Err(error.into()),
    };
    let mut data_files = std::collections::BTreeSet::new();
    let mut mapped = std::collections::BTreeSet::new();
    for name in &entries {
        if let Some(idx) = layout::parse_shard_data(name) {
            data_files.insert(idx);
        } else if let Some(idx) = layout::parse_shard_alloc(name) {
            mapped.insert(idx);
        }
    }
    for name in entries {
        let Some(idx) = layout::parse_shard_data(&name) else {
            continue;
        };
        if catalog.contains(idx) {
            continue;
        }
        let warning = if idx < geometry.num_shards() {
            if !check_data_file(backing, idx, None, report, &mut check.truncated)? {
                continue;
            }
            let allocation_ok =
                check_allocation_map(backing, idx, geometry.units_per_shard(), false, report)?;
            let discard_ok = !envelope.metadata_envelope.has_discard_maps()
                || check_discard_map(backing, idx, geometry.units_per_shard(), report)?;
            format!(
                "shard data file {name} (index {idx}) is not in the catalog; {}",
                match (allocation_ok, discard_ok) {
                    (false, _) => "invalid allocation metadata prevents recovery from adopting it",
                    (_, false) => "invalid discard metadata prevents recovery from adopting it",
                    (true, true) => "recovery adopts it",
                }
            )
        } else {
            format!(
                "shard data file {name} (index {idx}) lies beyond the volume \
                     geometry and is ignored"
            )
        };
        report.warnings.push(warning);
    }

    // A shard with neither a catalog entry nor a data file: recovery finds
    // it by its allocation map. A map that lists a slot belongs to a shard a
    // checkpoint wrote into, whose data file is lost, and recovery refuses
    // it; one that lists nothing is what an interrupted creation leaves.
    for idx in mapped {
        if catalog.contains(idx) || data_files.contains(&idx) || idx >= geometry.num_shards() {
            continue;
        }
        let units = geometry.units_per_shard();
        let store = AbStore::new(layout::shard_alloc_a(idx), layout::shard_alloc_b(idx))
            .with_max_len(AllocationMap::encoded_len(units));
        let Some(map) = store.load::<AllocationMap>(backing)? else {
            continue;
        };
        let in_device = units.min(geometry.num_units().saturating_sub(idx * units));
        if map.units() != units {
            report.errors.push(format!(
                "shard {idx}: allocation map covers {} units, geometry says {units}",
                map.units()
            ));
        } else if map.any_set(in_device) {
            report.errors.push(format!(
                "shard {idx}: data file is missing: the loaded catalog copy does not name the \
                 shard, but its allocation map lists written slots; recovery refuses the volume"
            ));
        }
    }

    Ok(check)
}

/// Recovery can start an uncataloged shard with an empty map if neither side
/// decodes. Any map it actually selects must match the stored geometry.
fn check_allocation_map(
    backing: &dyn Backing,
    shard: u64,
    units: u64,
    cataloged: bool,
    report: &mut CheckReport,
) -> Result<bool, FormatError> {
    let store = AbStore::new(layout::shard_alloc_a(shard), layout::shard_alloc_b(shard))
        .with_max_len(AllocationMap::encoded_len(units));
    let (map_units, copies) = store.load_with_copy_count_by::<AllocationMap, _>(
        backing,
        AllocationMap::decode_geometry,
        |&found| found == units,
    )?;
    match map_units {
        Some(found) if found != units => report.errors.push(format!(
            "shard {shard}: allocation map covers {found} units, geometry says {units}"
        )),
        Some(_) if copies == 1 => {
            report.warnings.push(format!(
                "shard {shard}: allocation map has one valid copy; using fallback"
            ));
            return Ok(true);
        }
        None if cataloged => report
            .errors
            .push(format!("shard {shard}: no valid allocation map")),
        _ => return Ok(true),
    }
    Ok(false)
}

/// Whether one checkpoint state copy decodes, read as `AbStore::load` reads
/// it: an empty, over-long or torn copy is invalid; any other read failure
/// is an I/O error, which leaves the check inconclusive.
fn checkpoint_copy_is_valid(file: &dyn BackingFile) -> Result<bool, FormatError> {
    Ok(read_copy(file, CheckpointState::MAX_ENCODED_LEN)?
        .is_some_and(|bytes| CheckpointState::decode(&bytes).is_ok()))
}

/// Recovery opens each cataloged or adoptable shard as a data file.
fn check_data_file(
    backing: &dyn Backing,
    shard: u64,
    cataloged_size: Option<u64>,
    report: &mut CheckReport,
    truncated: &mut Vec<TruncatedShard>,
) -> Result<bool, FormatError> {
    match backing.open(&layout::shard_data(shard), false) {
        Ok(file) => {
            // An interrupted, uncataloged creation can still have a short file.
            // Publishing a catalog entry requires its full size to be durable.
            if let Some(expected) = cataloged_size {
                let len = file.len()?;
                if len < expected {
                    truncated.push(TruncatedShard {
                        shard,
                        len,
                        expected,
                    });
                    return Ok(false);
                }
            }
            Ok(true)
        }
        Err(error) => {
            let reason = match error.kind() {
                ErrorKind::NotFound => "data file is missing",
                ErrorKind::IsADirectory | ErrorKind::InvalidInput => "invalid data file",
                _ => return Err(error.into()),
            };
            report
                .errors
                .push(format!("shard {shard}: {reason}: {error}"));
            Ok(false)
        }
    }
}

/// V3 adoption needs the same discard evidence as a cataloged shard. Keep
/// both fast-check paths consistent; actual I/O errors remain inconclusive.
fn check_discard_map(
    backing: &dyn Backing,
    shard: u64,
    units: u64,
    report: &mut CheckReport,
) -> Result<bool, FormatError> {
    let discard_ab = AbStore::new(
        layout::shard_discard_a(shard),
        layout::shard_discard_b(shard),
    )
    .with_max_len(AllocationMap::encoded_len(units))
    .require_matching_ties();
    let (map_units, copies) = match discard_ab.load_with_copy_count_by::<AllocationMap, _>(
        backing,
        AllocationMap::decode_geometry,
        |&found| found == units,
    ) {
        Ok(result) => result,
        Err(FormatError::Invalid(reason)) => {
            report
                .errors
                .push(format!("shard {shard}: conflicting discard maps: {reason}"));
            return Ok(false);
        }
        Err(error) => return Err(error),
    };
    let Some(found) = map_units else {
        report
            .errors
            .push(format!("shard {shard}: no valid discard map"));
        return Ok(false);
    };
    if found != units {
        report.errors.push(format!(
            "shard {shard}: discard map covers {found} units, geometry says {units}"
        ));
        return Ok(false);
    }
    if copies == 1 {
        report.warnings.push(format!(
            "shard {shard}: discard map has one valid copy; using fallback"
        ));
    }
    Ok(true)
}
