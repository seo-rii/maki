//! Ciphertext journal record framing and segment scanning (SPEC §23, §43).
//!
//! Record: `MJR1 | sequence u64 | unit_index u64 | payload_len u32 |`
//! `payload_crc u32 | header_crc u32 | payload…` (header = 32 bytes).
//!
//! Scanning distinguishes:
//! - `Clean` — segment ends exactly after the last record (or in zeros),
//! - `TornTail` — an incomplete/invalid tail record: normal after crash,
//!   recovery truncates it,
//! - `Corrupt` — damage in the durable body (or a sequence gap): must fail
//!   recovery loudly, never silently drop acknowledged records.
//!
//! Damage-vs-tail decision. Bytes that were covered by an fdatasync cannot
//! be lost or torn by a crash, so any damage there is corruption. Bytes
//! after the last fdatasync may persist in *any* order (a later record can
//! survive while an earlier one is lost), so damage there is a torn tail
//! and everything from the damage on is dropped — those records were never
//! acknowledged durable. The writer records the fdatasync'd prefix in the
//! [`DurableMark`] (`journal/durable-mark`) after every sync.
//!
//! This module provides the record and segment codecs, the durable mark and
//! two in-memory scanners used by tests, fuzzing and differential checks:
//! [`scan_segment_bounded`] classifies against a known durable prefix, and
//! [`scan_segment`] (no prefix) uses a heuristic: a failed payload CRC
//! immediately followed by a valid successor record is treated as
//! corruption. Recovery uses neither. It streams segments through its own
//! scanner (`maki-core`'s `recovery_scan`), takes the durable prefix from the
//! durable proof and mark, and never falls back to the heuristic: without
//! either for the final segment only its header is proven, so damage after
//! it is a torn tail (M-007, S-04).

use uuid::Uuid;

use crate::codec::{strip_verify_crc, Reader, Writer};
use crate::error::FormatError;

pub const RECORD_MAGIC: &[u8; 4] = b"MJR1";
pub const RECORD_HEADER_SIZE: usize = 32;
/// Byte budget for one largest framed record, excluding the synced segment header.
pub fn max_record_len(max_payload_size: u32) -> u64 {
    RECORD_HEADER_SIZE as u64 + u64::from(max_payload_size)
}

/// Sanity cap on a single record payload (a crypto unit's ciphertext).
pub const MAX_PAYLOAD: u32 = 16 << 20;

pub const SEGMENT_MAGIC: &[u8; 8] = b"MAKIJSG1";
pub const SEGMENT_VERSION: u32 = 1;
pub const SEGMENT_HEADER_SIZE: usize = 48;

pub const DURABLE_MARK_MAGIC: &[u8; 8] = b"MAKIJDM1";
pub const DURABLE_MARK_VERSION: u32 = 1;
pub const DURABLE_MARK_SIZE: usize = 32;

/// Largest `backing.journal_segment_size` a configuration may use.
pub const MAX_JOURNAL_SEGMENT_SIZE: u64 = 1 << 30;

/// Checked additional bytes for appending groups of equally sized records.
/// Each group is `(framed_record_length, record_count)`. Grouping lets
/// configuration validation project even a very large request in constant
/// time; the runtime writer supplies one-record groups of actual lengths.
/// `active` is the current `(write_offset, record_count)`, or `None` before
/// the first segment. An empty segment accepts one oversized record, exactly
/// as the writer does. Every new segment contributes its header.
pub fn checked_append_footprint(
    segment_size: u64,
    active: Option<(u64, u64)>,
    record_groups: impl IntoIterator<Item = (u64, u64)>,
) -> Option<u64> {
    let header = SEGMENT_HEADER_SIZE as u64;
    let mut projected = active;
    let mut added = 0u64;
    for (record_len, count) in record_groups {
        if count == 0 {
            continue;
        }
        if record_len == 0 {
            return None;
        }
        // Fill the existing segment first. Its first record may exceed the
        // segment size; subsequent records require a roll at that boundary.
        let fitting = match projected {
            None => 0,
            Some((offset, records)) => {
                let fit = segment_size.saturating_sub(offset) / record_len;
                if records == 0 {
                    fit.max(1)
                } else {
                    fit
                }
            }
        }
        .min(count);
        if fitting > 0 {
            let (offset, records) = projected?;
            let bytes = record_len.checked_mul(fitting)?;
            added = added.checked_add(bytes)?;
            projected = Some((offset.checked_add(bytes)?, records.checked_add(fitting)?));
        }
        let remaining = count - fitting;
        if remaining > 0 {
            let per_segment = (segment_size.saturating_sub(header) / record_len).max(1);
            let segments = remaining.div_ceil(per_segment);
            added = added
                .checked_add(record_len.checked_mul(remaining)?)?
                .checked_add(header.checked_mul(segments)?)?;
            let last_count = (remaining - 1) % per_segment + 1;
            projected = Some((
                header.checked_add(record_len.checked_mul(last_count)?)?,
                last_count,
            ));
        }
    }
    Some(added)
}

/// Hard limit that lets a largest request make progress after reclaim.
/// Reclaim keeps the active segment, which may hold one oversized record.
/// Start its append projection at the largest retained length so the first
/// record rolls; all subsequent roll headers are included too. Preserve the
/// existing conservative two-segments-plus-records configuration floor.
pub fn minimum_journal_limit(
    segment_size: u64,
    max_record_len: u64,
    records_per_request: u64,
) -> Option<u64> {
    let retained = segment_size.max((SEGMENT_HEADER_SIZE as u64).checked_add(max_record_len)?);
    let append = checked_append_footprint(
        segment_size,
        Some((retained, 1)),
        [(max_record_len, records_per_request)],
    )?;
    let legacy_floor = segment_size
        .checked_mul(2)?
        .checked_add(max_record_len.checked_mul(records_per_request)?)?;
    Some(legacy_floor.max(retained.checked_add(append)?))
}

/// Largest segment file any configuration's writer can produce. Recovery
/// bounds segment files by this, not by the currently configured size: a
/// checkpoint never deletes the active segment, so after a clean stop a
/// segment of an earlier, larger size remains, and lowering the setting must
/// not turn it into "corruption" (R5-033).
pub fn max_journal_segment_file_size() -> u64 {
    max_segment_file_size(MAX_JOURNAL_SEGMENT_SIZE)
}

/// Largest segment file the writer can produce for a configured segment
/// size: a segment only exceeds its size by the single record that would
/// not fit an empty segment. The generous multiple tolerates a segment size
/// that was lowered in configuration after older segments were written.
pub fn max_segment_file_size(segment_size: u64) -> u64 {
    segment_size
        .saturating_mul(4)
        .saturating_add(SEGMENT_HEADER_SIZE as u64 + RECORD_HEADER_SIZE as u64 + MAX_PAYLOAD as u64)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalRecord {
    pub sequence: u64,
    pub unit_index: u64,
    /// Ciphertext. Plaintext is never journaled (SPEC §12).
    pub payload: Vec<u8>,
}

/// Encode a record whose payload fits the journal format.
pub fn encode_record(rec: &JournalRecord) -> Result<Vec<u8>, FormatError> {
    encode_record_parts(rec.sequence, rec.unit_index, &rec.payload)
}

/// Encode an append directly from the caller's ciphertext slice.
pub fn encode_record_parts(
    sequence: u64,
    unit_index: u64,
    payload: &[u8],
) -> Result<Vec<u8>, FormatError> {
    if sequence == u64::MAX {
        return Err(FormatError::Invalid(
            "journal sequence has no representable successor".into(),
        ));
    }
    if payload.len() > MAX_PAYLOAD as usize {
        return Err(FormatError::Invalid(format!(
            "journal payload length {} exceeds maximum {MAX_PAYLOAD}",
            payload.len()
        )));
    }
    let mut header = Writer::with_capacity(RECORD_HEADER_SIZE + payload.len());
    header
        .bytes(RECORD_MAGIC)
        .u64(sequence)
        .u64(unit_index)
        .u32(payload.len() as u32)
        .u32(crc32fast::hash(payload));
    let mut out = header.finish_with_crc();
    debug_assert_eq!(out.len(), RECORD_HEADER_SIZE);
    out.extend_from_slice(payload);
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanOutcome {
    /// All bytes consumed by valid records (possibly followed by zeros).
    Clean,
    /// Valid records up to `at`; the rest is a torn tail to truncate.
    TornTail { at: usize },
    /// Damage in the durable body of the journal.
    Corrupt { at: usize, reason: String },
}

struct ParsedHeader {
    sequence: u64,
    unit_index: u64,
    payload_len: u32,
    payload_crc: u32,
}

/// Parse a record header if its magic+CRC are intact.
fn parse_header(buf: &[u8]) -> Option<ParsedHeader> {
    if buf.len() < RECORD_HEADER_SIZE {
        return None;
    }
    let hdr = &buf[..RECORD_HEADER_SIZE];
    if &hdr[0..4] != RECORD_MAGIC {
        return None;
    }
    let payload = strip_verify_crc(hdr, "journal record header").ok()?;
    let mut r = Reader::new(payload);
    r.take(4).ok()?;
    Some(ParsedHeader {
        sequence: r.u64().ok()?,
        unit_index: r.u64().ok()?,
        payload_len: r.u32().ok()?,
        payload_crc: r.u32().ok()?,
    })
}

/// Scan a segment body (after the segment header) expecting sequences to
/// start at `first_sequence` and increase by one per record, with no
/// knowledge of the durable prefix (heuristic mode — see module docs).
pub fn scan_segment(buf: &[u8], first_sequence: u64) -> (Vec<JournalRecord>, ScanOutcome) {
    scan_segment_bounded(buf, first_sequence, None)
}

/// Scan a segment body whose first `durable_len` bytes are known to have
/// been fdatasync'd: damage inside that prefix is corruption, damage after
/// it is a torn tail. `None` selects the heuristic mode of
/// [`scan_segment`].
pub fn scan_segment_bounded(
    buf: &[u8],
    first_sequence: u64,
    durable_len: Option<usize>,
) -> (Vec<JournalRecord>, ScanOutcome) {
    let mut records = Vec::new();
    let mut pos = 0usize;
    let mut expected = first_sequence;
    let in_durable = |pos: usize| durable_len.map(|d| pos < d).unwrap_or(false);

    loop {
        if pos == buf.len() {
            let outcome = if in_durable(pos) {
                ScanOutcome::Corrupt {
                    at: pos,
                    reason: "segment ends before durable prefix".to_string(),
                }
            } else {
                ScanOutcome::Clean
            };
            return (records, outcome);
        }
        let rem = &buf[pos..];

        let header = match parse_header(rem) {
            Some(h) => h,
            None => {
                if rem.iter().all(|b| *b == 0) {
                    // Preallocated-zeros tail — unless the durable prefix
                    // says a record should be here.
                    return if in_durable(pos) {
                        (
                            records,
                            ScanOutcome::Corrupt {
                                at: pos,
                                reason: "zeroed record inside durable prefix".to_string(),
                            },
                        )
                    } else {
                        (records, ScanOutcome::Clean)
                    };
                }
                return if in_durable(pos) {
                    (
                        records,
                        ScanOutcome::Corrupt {
                            at: pos,
                            reason: "record header damaged inside durable prefix".to_string(),
                        },
                    )
                } else {
                    (records, ScanOutcome::TornTail { at: pos })
                };
            }
        };

        if header.payload_len > MAX_PAYLOAD {
            return (
                records,
                ScanOutcome::Corrupt {
                    at: pos,
                    reason: format!("payload_len {} exceeds cap", header.payload_len),
                },
            );
        }
        if header.sequence != expected {
            return (
                records,
                ScanOutcome::Corrupt {
                    at: pos,
                    reason: format!("sequence {} where {} expected", header.sequence, expected),
                },
            );
        }

        let payload_end = pos + RECORD_HEADER_SIZE + header.payload_len as usize;
        if payload_end > buf.len() {
            return if in_durable(pos) {
                (
                    records,
                    ScanOutcome::Corrupt {
                        at: pos,
                        reason: "record truncated inside durable prefix".to_string(),
                    },
                )
            } else {
                (records, ScanOutcome::TornTail { at: pos })
            };
        }
        let payload = &buf[pos + RECORD_HEADER_SIZE..payload_end];
        if crc32fast::hash(payload) != header.payload_crc {
            let corrupt = match durable_len {
                Some(_) => in_durable(pos),
                // Heuristic: a torn payload at the tail is normal; a valid
                // record *after* the damaged one suggests durable damage.
                None => parse_header(&buf[payload_end..])
                    .map(|h| match expected.checked_add(1) {
                        Some(next) => h.sequence == next,
                        // MAX has no legitimate successor; a following
                        // valid header must never be accepted via wraparound.
                        None => true,
                    })
                    .unwrap_or(false),
            };
            return if corrupt {
                (
                    records,
                    ScanOutcome::Corrupt {
                        at: pos,
                        reason: "payload CRC failure in durable body".to_string(),
                    },
                )
            } else {
                (records, ScanOutcome::TornTail { at: pos })
            };
        }

        // Keep the existing torn-payload decisions above, but never accept
        // a complete record whose successor cannot be represented. Reject
        // before copying its payload into the returned valid prefix.
        let Some(next_expected) = expected.checked_add(1) else {
            return (
                records,
                ScanOutcome::Corrupt {
                    at: pos,
                    reason: "journal sequence has no representable successor".into(),
                },
            );
        };
        records.push(JournalRecord {
            sequence: header.sequence,
            unit_index: header.unit_index,
            payload: payload.to_vec(),
        });
        expected = next_expected;
        pos = payload_end;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentHeader {
    pub segment_index: u64,
    pub volume_uuid: Uuid,
    /// Sequence of the first record in this segment.
    pub base_sequence: u64,
}

impl SegmentHeader {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(SEGMENT_MAGIC)
            .u32(SEGMENT_VERSION)
            .u64(self.segment_index)
            .uuid(&self.volume_uuid)
            .u64(self.base_sequence);
        let out = w.finish_with_crc();
        debug_assert_eq!(out.len(), SEGMENT_HEADER_SIZE);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, FormatError> {
        if data.len() < SEGMENT_HEADER_SIZE {
            return Err(FormatError::Truncated(format!(
                "segment header: {} < {SEGMENT_HEADER_SIZE}",
                data.len()
            )));
        }
        let data = &data[..SEGMENT_HEADER_SIZE];
        if &data[0..8] != SEGMENT_MAGIC {
            return Err(FormatError::BadMagic("journal segment".to_string()));
        }
        let payload = strip_verify_crc(data, "journal segment header")?;
        let mut r = Reader::new(payload);
        let _magic = r.take(8)?;
        let version = r.u32()?;
        if version != SEGMENT_VERSION {
            return Err(FormatError::Unsupported(format!(
                "journal segment version {version}"
            )));
        }
        Ok(Self {
            segment_index: r.u64()?,
            volume_uuid: r.uuid()?,
            base_sequence: r.u64()?,
        })
    }
}

/// The writer's record of the fdatasync'd prefix of one segment: bytes
/// `[0, durable_size)` of segment `segment_index` are durable.
///
/// Written (never fsync'd) after every successful segment fdatasync. It is
/// always a *lower bound*: a mark can only persist after the sync it
/// describes completed, and a lost or torn mark merely leaves an older
/// bound (or none) behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurableMark {
    pub segment_index: u64,
    pub durable_size: u64,
}

impl DurableMark {
    pub fn encode(&self) -> [u8; DURABLE_MARK_SIZE] {
        let mut bytes = [0; DURABLE_MARK_SIZE];
        bytes[..8].copy_from_slice(DURABLE_MARK_MAGIC);
        bytes[8..12].copy_from_slice(&DURABLE_MARK_VERSION.to_le_bytes());
        bytes[12..20].copy_from_slice(&self.segment_index.to_le_bytes());
        bytes[20..28].copy_from_slice(&self.durable_size.to_le_bytes());
        let crc = crc32fast::hash(&bytes[..28]);
        bytes[28..].copy_from_slice(&crc.to_le_bytes());
        bytes
    }

    pub fn decode(data: &[u8]) -> Result<Self, FormatError> {
        if data.len() < DURABLE_MARK_SIZE {
            return Err(FormatError::Truncated(format!(
                "durable mark: {} < {DURABLE_MARK_SIZE}",
                data.len()
            )));
        }
        let data = &data[..DURABLE_MARK_SIZE];
        if &data[0..8] != DURABLE_MARK_MAGIC {
            return Err(FormatError::BadMagic("durable mark".to_string()));
        }
        let payload = strip_verify_crc(data, "durable mark")?;
        let mut r = Reader::new(payload);
        let _magic = r.take(8)?;
        let version = r.u32()?;
        if version != DURABLE_MARK_VERSION {
            return Err(FormatError::Unsupported(format!(
                "durable mark version {version}"
            )));
        }
        Ok(Self {
            segment_index: r.u64()?,
            durable_size: r.u64()?,
        })
    }
}
