//! The fuzz harness's way into the journal segment scanner recovery uses
//! (`fuzz/harness`, target `journal_scan`). Built only with the `fuzzing`
//! feature, which only the harness enables: nothing here is part of a
//! volume.
//!
//! Recovery, attach replay and the deep check read every journal segment
//! body with one streaming scanner (`recovery/scan.rs`), not with
//! `maki_format::journal::scan_segment_bounded`: it reads each record's
//! header, then its payload in chunks of up to 64 KiB, checks a valid record
//! against the volume's geometry and against the record boundary the
//! durable proof requires, and keeps the payloads replay needs (those above
//! the checkpoint). [`scan_segment`] runs that scanner over one segment held
//! in memory, with the arguments recovery passes it for a segment, and
//! nothing of what recovery does with the result.

use maki_format::geometry::Geometry;
use maki_format::journal::{JournalRecord, ScanOutcome};

use crate::recovery::RecoveryError;

/// One segment and what recovery knows about it.
pub struct Segment<'a> {
    /// The segment's body: everything after its header.
    pub body: &'a [u8],
    /// The header's base sequence: the first record's sequence.
    pub first_sequence: u64,
    /// How many bytes of the body the durable proof or mark covers. Recovery
    /// refuses a segment shorter than that before it scans it, so this is
    /// at most `body.len()`.
    pub durable_len: u64,
    /// The record (its sequence) that must end at this body offset, when the
    /// durable proof names this segment.
    pub required_boundary: Option<(u64, u64)>,
    /// The checkpoint's sequence: records at or below it are checked but not
    /// kept.
    pub checkpoint_sequence: u64,
    pub geometry: &'a Geometry,
}

/// What the scanner returned for a segment.
#[derive(Debug)]
pub struct Scanned {
    /// The records it accepted, covered ones included.
    pub record_count: u64,
    /// The body bytes those records occupy, from its start.
    pub valid_body_bytes: u64,
    pub outcome: ScanOutcome,
    /// The records above the checkpoint, as replay receives them.
    pub replay: Vec<JournalRecord>,
}

/// Scan `segment` as recovery scans a segment. The scanner is read-only:
/// the file it reads panics on a write, a truncation or a sync, and on a
/// read past the end of the segment.
pub fn scan_segment(segment: &Segment<'_>) -> Result<Scanned, RecoveryError> {
    crate::recovery::fuzzing::scan_segment(segment)
}
