//! The `journal_scan` target: the journal segment scanner recovery uses,
//! checked against the format crate's scanner.
//!
//! Recovery, attach replay and the deep check read every segment body with
//! `maki-core`'s streaming scanner (`recovery_scan.rs`, reached through
//! `maki_core::fuzzing`). It reads a record's header and then its payload
//! in chunks of [`SCANNER_READ_CHUNK`] bytes, checks a valid record against
//! the volume's geometry and against the record boundary the durable proof
//! requires, and keeps the payloads above the checkpoint.
//! `maki_format::journal::scan_segment_bounded` decides the same
//! clean / torn tail / corrupt question over a slice and serves as the
//! oracle: the two must agree on the classification, the place and reason
//! of a refusal, the records accepted and the bytes they occupy, and the
//! streaming scanner must add exactly its own rules on top (geometry, the
//! required boundary, and leaving a record at `u64::MAX` to its caller).
//!
//! An input is [`INPUT_HEADER`] bytes that say what recovery knows about the
//! segment, then the segment's body (see [`Input`]). Before the scan the
//! first [`Input::repair`] records get matching header and payload CRCs, so
//! a run reaches what lies behind them.

use maki_core::fuzzing::{scan_segment, Scanned, Segment};
use maki_core::recovery::RecoveryError;
use maki_format::geometry::Geometry;
use maki_format::journal::{
    scan_segment_bounded, JournalRecord, ScanOutcome, MAX_PAYLOAD, RECORD_HEADER_SIZE, RECORD_MAGIC,
};

/// The bytes before the segment body.
pub const INPUT_HEADER: usize = 18;

/// The streaming scanner's read size (`READ_CHUNK` in `maki-core`'s
/// `recovery_scan.rs`): a payload longer than this is read in more than one
/// piece, so `scripts/fuzz_campaign.py` gives the target a `-max_len` above
/// [`INPUT_HEADER`] plus one record of `SCANNER_READ_CHUNK + 1` bytes.
pub const SCANNER_READ_CHUNK: usize = 64 * 1024;

/// The volume's maximum ciphertext size, by the low two bits of
/// [`Input::flags`]: a unit's smallest, the documented 4 KiB unit's, one
/// beyond two read chunks, and the journal's payload cap.
pub const CIPHERTEXT_SIZES: [u32; 4] = [512, 4384, 2 * SCANNER_READ_CHUNK as u32, MAX_PAYLOAD];

/// [`Input::flags`]: the durable proof requires a record to end at a body
/// offset in this segment.
pub const REQUIRED_BOUNDARY: u8 = 0x04;

/// [`Input::repair`]: repair every record.
pub const REPAIR_ALL: u8 = u8::MAX;

/// The reason the format scanner gives for a complete record at `u64::MAX`,
/// which the streaming scanner accepts and leaves to recovery (which
/// refuses a segment whose sequence range has no successor).
const NO_SUCCESSOR: &str = "journal sequence has no representable successor";

/// One input of the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    /// The segment header's base sequence (bytes 0..8, little-endian).
    pub first_sequence: u64,
    /// The body bytes the durable proof and mark cover (bytes 8..12): at most
    /// the body, which a larger value covers whole. Recovery refuses a
    /// segment shorter than its durable evidence before it scans it.
    pub durable: u32,
    /// Byte 12: the geometry's maximum ciphertext size ([`CIPHERTEXT_SIZES`])
    /// and [`REQUIRED_BOUNDARY`].
    pub flags: u8,
    /// Byte 13: the volume has `units + 1` units.
    pub units: u8,
    /// Byte 14: the checkpoint's sequence, `first_sequence - 1` moved by this
    /// signed offset (saturating).
    pub checkpoint: i8,
    /// Byte 15: the required record's sequence, `first_sequence` plus this.
    pub boundary_record: u8,
    /// Byte 16: the required record ends this many bytes before the end of
    /// the durable prefix, as a proof older than the mark does.
    pub boundary_back: u8,
    /// Byte 17: how many records get matching CRCs ([`REPAIR_ALL`]: all).
    pub repair: u8,
    pub body: Vec<u8>,
}

impl Input {
    /// An input whose segment holds `body` and that says nothing else:
    /// nothing durable, nothing checkpointed, no required boundary, 256 units
    /// of 4 KiB with 4,384 bytes of ciphertext, nothing repaired.
    pub fn new(first_sequence: u64, body: Vec<u8>) -> Self {
        Self {
            first_sequence,
            durable: 0,
            flags: 1,
            units: u8::MAX,
            checkpoint: 0,
            boundary_record: 0,
            boundary_back: 0,
            repair: 0,
            body,
        }
    }

    pub fn parse(data: &[u8]) -> Option<Self> {
        let (header, body) = data.split_at_checked(INPUT_HEADER)?;
        Some(Self {
            first_sequence: u64::from_le_bytes(header[0..8].try_into().ok()?),
            durable: u32::from_le_bytes(header[8..12].try_into().ok()?),
            flags: header[12],
            units: header[13],
            checkpoint: header[14] as i8,
            boundary_record: header[15],
            boundary_back: header[16],
            repair: header[17],
            body: body.to_vec(),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(INPUT_HEADER + self.body.len());
        data.extend_from_slice(&self.first_sequence.to_le_bytes());
        data.extend_from_slice(&self.durable.to_le_bytes());
        data.extend_from_slice(&[
            self.flags,
            self.units,
            self.checkpoint as u8,
            self.boundary_record,
            self.boundary_back,
            self.repair,
        ]);
        data.extend_from_slice(&self.body);
        data
    }

    /// The segment the input describes, its records repaired.
    pub fn case(&self) -> Case {
        let mut body = self.body.clone();
        repair_records(&mut body, self.repair);
        let durable_len = u64::from(self.durable).min(body.len() as u64);
        let units = u64::from(self.units) + 1;
        let geometry = Geometry::compute(
            512,
            512,
            512,
            CIPHERTEXT_SIZES[usize::from(self.flags & 3)],
            units * 512,
            units * 512,
        )
        .expect("every geometry the target selects is valid");
        let required_boundary = (self.flags & REQUIRED_BOUNDARY != 0).then(|| {
            (
                self.first_sequence
                    .saturating_add(u64::from(self.boundary_record)),
                durable_len.saturating_sub(u64::from(self.boundary_back)),
            )
        });
        Case {
            body,
            first_sequence: self.first_sequence,
            durable_len,
            required_boundary,
            checkpoint_sequence: self
                .first_sequence
                .saturating_sub(1)
                .saturating_add_signed(i64::from(self.checkpoint)),
            geometry,
        }
    }
}

/// Give the first `count` records of `body` matching CRCs: the payload's
/// where the payload lies within the body, then the header's. Stops at the
/// first record without the record magic.
pub fn repair_records(body: &mut [u8], count: u8) {
    let mut at = 0usize;
    let mut repaired = 0u8;
    while count == REPAIR_ALL || repaired < count {
        let Some(header) = body.get(at..at + RECORD_HEADER_SIZE) else {
            return;
        };
        if &header[..4] != RECORD_MAGIC {
            return;
        }
        let payload_len = u32::from_le_bytes(header[20..24].try_into().unwrap()) as usize;
        let start = at + RECORD_HEADER_SIZE;
        let end = start.checked_add(payload_len);
        if let Some(payload) = end.and_then(|end| body.get(start..end)) {
            let crc = crc32fast::hash(payload);
            body[at + 24..at + 28].copy_from_slice(&crc.to_le_bytes());
        }
        let crc = crc32fast::hash(&body[at..at + 28]);
        body[at + 28..start].copy_from_slice(&crc.to_le_bytes());
        match end {
            Some(end) if end <= body.len() => at = end,
            _ => return,
        }
        repaired = repaired.saturating_add(1);
    }
}

/// A segment and what recovery knows about it, as the scanner receives it.
#[derive(Clone, Debug)]
pub struct Case {
    pub body: Vec<u8>,
    pub first_sequence: u64,
    pub durable_len: u64,
    pub required_boundary: Option<(u64, u64)>,
    pub checkpoint_sequence: u64,
    pub geometry: Geometry,
}

impl Case {
    pub fn segment(&self) -> Segment<'_> {
        Segment {
            body: &self.body,
            first_sequence: self.first_sequence,
            durable_len: self.durable_len,
            required_boundary: self.required_boundary,
            checkpoint_sequence: self.checkpoint_sequence,
            geometry: &self.geometry,
        }
    }
}

/// What the streaming scanner must return for a case.
#[derive(Debug, PartialEq, Eq)]
pub enum Expected {
    Scanned {
        record_count: u64,
        valid_body_bytes: u64,
        outcome: ScanOutcome,
        replay: Vec<JournalRecord>,
    },
    /// A `RecoveryError::Corrupt` whose message contains this.
    Refused(String),
}

/// The streaming scanner's result for `case`, derived from the format
/// scanner's and the streaming scanner's own rules.
pub fn expected(case: &Case) -> Expected {
    let body = &case.body;
    let durable = usize::try_from(case.durable_len).expect("a durable length within the body");
    let (mut records, outcome) = scan_segment_bounded(body, case.first_sequence, Some(durable));
    let mut ends = Vec::with_capacity(records.len() + 1);
    let mut end = 0usize;
    for record in &records {
        end += RECORD_HEADER_SIZE + record.payload.len();
        ends.push(end);
    }
    let outcome = match outcome {
        // The format scanner refuses a complete, intact record at u64::MAX
        // for its successor. The streaming scanner checks and accepts it,
        // and goes on to the next header: what follows is classified as
        // anywhere else, and only a header that decodes and passes the
        // payload cap is refused, for its sequence.
        ScanOutcome::Corrupt { at, reason } if reason == NO_SUCCESSOR => {
            let header = &body[at..at + RECORD_HEADER_SIZE];
            let payload_len = u32::from_le_bytes(header[20..24].try_into().unwrap()) as usize;
            let end = at + RECORD_HEADER_SIZE + payload_len;
            records.push(JournalRecord {
                sequence: u64::from_le_bytes(header[4..12].try_into().unwrap()),
                unit_index: u64::from_le_bytes(header[12..20].try_into().unwrap()),
                payload: body[at + RECORD_HEADER_SIZE..end].to_vec(),
            });
            ends.push(end);
            after_the_last_sequence(body, end, durable)
        }
        outcome => Ok(outcome),
    };
    let mut boundary_seen = false;
    for (record, end) in records.iter().zip(&ends) {
        if record.unit_index >= case.geometry.num_units() {
            return Expected::Refused(format!(
                "record {} names unit {} beyond the device",
                record.sequence, record.unit_index
            ));
        }
        if record.payload.len() > case.geometry.max_ciphertext_size as usize {
            return Expected::Refused(format!(
                "record {} payload of {} bytes exceeds the volume's maximum ciphertext size",
                record.sequence,
                record.payload.len()
            ));
        }
        if let Some((sequence, required_end)) = case.required_boundary {
            if record.sequence == sequence {
                if *end as u64 != required_end {
                    return Expected::Refused(format!(
                        "required durable record {sequence} ends at body byte {end}, proof \
                         requires {required_end}"
                    ));
                }
                boundary_seen = true;
            }
        }
    }
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(reason) => return Expected::Refused(reason),
    };
    if let Some((sequence, end)) = case.required_boundary.filter(|_| !boundary_seen) {
        return Expected::Refused(format!(
            "required durable record {sequence} ending at body byte {end} was not found"
        ));
    }
    Expected::Scanned {
        record_count: records.len() as u64,
        valid_body_bytes: ends.last().copied().unwrap_or(0) as u64,
        outcome,
        replay: records
            .into_iter()
            .filter(|record| record.sequence > case.checkpoint_sequence)
            .collect(),
    }
}

/// The streaming scanner's verdict on the bytes after a record at
/// `u64::MAX` that ends at `end`, which the format scanner never reads.
fn after_the_last_sequence(body: &[u8], end: usize, durable: usize) -> Result<ScanOutcome, String> {
    let rest = &body[end..];
    if rest.is_empty() {
        return Ok(ScanOutcome::Clean);
    }
    let in_durable = end < durable;
    let header = rest
        .get(..RECORD_HEADER_SIZE)
        .filter(|header| &header[..4] == RECORD_MAGIC)
        .filter(|header| {
            crc32fast::hash(&header[..28]) == u32::from_le_bytes(header[28..].try_into().unwrap())
        });
    let Some(header) = header else {
        let zero = rest.iter().all(|byte| *byte == 0);
        return Ok(match (in_durable, zero) {
            (true, true) => ScanOutcome::Corrupt {
                at: end,
                reason: "zeroed record inside durable prefix".into(),
            },
            (true, false) => ScanOutcome::Corrupt {
                at: end,
                reason: "record header damaged inside durable prefix".into(),
            },
            (false, true) => ScanOutcome::Clean,
            (false, false) => ScanOutcome::TornTail { at: end },
        });
    };
    let payload_len = u32::from_le_bytes(header[20..24].try_into().unwrap());
    if payload_len > MAX_PAYLOAD {
        return Ok(ScanOutcome::Corrupt {
            at: end,
            reason: format!("payload_len {payload_len} exceeds cap"),
        });
    }
    Err("journal record sequence overflow".to_string())
}

/// How the scanner's result for `case` differs from what it must return,
/// or `None` where it does not.
pub fn disagreement(case: &Case, actual: &Result<Scanned, RecoveryError>) -> Option<String> {
    let expected = expected(case);
    let agrees = match (&expected, actual) {
        (Expected::Refused(reason), Err(RecoveryError::Corrupt(error))) => error.contains(reason),
        (
            Expected::Scanned {
                record_count,
                valid_body_bytes,
                outcome,
                replay,
            },
            Ok(scanned),
        ) => {
            scanned.record_count == *record_count
                && scanned.valid_body_bytes == *valid_body_bytes
                && scanned.outcome == *outcome
                && scanned.replay == *replay
        }
        _ => false,
    };
    (!agrees).then(|| {
        format!(
            "expected {}, the scanner returned {}",
            describe_expected(&expected),
            describe_actual(actual)
        )
    })
}

fn describe_expected(expected: &Expected) -> String {
    match expected {
        Expected::Scanned {
            record_count,
            valid_body_bytes,
            outcome,
            replay,
        } => describe(*record_count, *valid_body_bytes, outcome, replay),
        Expected::Refused(reason) => format!("a refusal naming {reason:?}"),
    }
}

fn describe_actual(actual: &Result<Scanned, RecoveryError>) -> String {
    match actual {
        Ok(scanned) => describe(
            scanned.record_count,
            scanned.valid_body_bytes,
            &scanned.outcome,
            &scanned.replay,
        ),
        Err(error) => format!("the error {error:?}"),
    }
}

/// A scan without the payloads, which can be long.
fn describe(
    record_count: u64,
    valid_body_bytes: u64,
    outcome: &ScanOutcome,
    replay: &[JournalRecord],
) -> String {
    let replay: Vec<_> = replay
        .iter()
        .map(|record| {
            (
                record.sequence,
                record.unit_index,
                record.payload.len(),
                crc32fast::hash(&record.payload),
            )
        })
        .collect();
    format!(
        "{outcome:?} after {record_count} records in {valid_body_bytes} bytes, replaying \
         (sequence, unit, length, crc) {replay:?}"
    )
}

/// The target. Panics where the streaming scanner disagrees with
/// [`expected`], and where the format scanner calls a segment shorter than
/// its durable prefix anything but corrupt. Accepts an input when the
/// segment scans clean and its sequence range leaves a successor, as
/// recovery requires of a segment.
pub fn scan(data: &[u8]) -> bool {
    let Some(input) = Input::parse(data) else {
        return false;
    };
    let case = input.case();
    if u64::from(input.durable) > case.body.len() as u64 {
        // Recovery refuses this before it scans; the format scanner must
        // still call it corrupt, whatever the body holds.
        let (_, outcome) = scan_segment_bounded(
            &case.body,
            case.first_sequence,
            Some(input.durable as usize),
        );
        assert!(
            matches!(outcome, ScanOutcome::Corrupt { .. }),
            "a body shorter than its durable prefix scanned as {outcome:?}"
        );
    }
    let actual = scan_segment(&case.segment());
    if let Some(disagreement) = disagreement(&case, &actual) {
        panic!("journal scanners disagree: {disagreement}");
    }
    matches!(
        actual,
        Ok(Scanned { outcome: ScanOutcome::Clean, record_count, .. })
            if case.first_sequence.checked_add(record_count).is_some()
    )
}
