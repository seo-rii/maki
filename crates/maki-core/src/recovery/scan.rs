//! Streaming counterpart of the format scanner's durable-prefix policy.
//! Differential regressions and the `journal_scan` fuzz target keep its
//! clean/torn/corrupt outcomes aligned.

use std::ops::Range;

use maki_backing::{BackingFile, MetadataCipher};
use maki_format::geometry::Geometry;
pub(super) use maki_format::journal::RecordHeader;
use maki_format::journal::{
    record_header_size, JournalRecord, ScanOutcome, MAX_PAYLOAD, SEGMENT_HEADER_SIZE,
};

use super::{RecoveryError, RecoveryProgress};
use crate::fingerprint::Fingerprint;

const READ_CHUNK: usize = 64 * 1024;

/// A read (or the part of one the read buffer does not hold) at least this
/// long goes to the file directly instead of through the scanner's read
/// buffer, which would only copy it once more.
const DIRECT_READ: usize = 16 * 1024;

/// A zero-filled creation/tail artifact must be zero throughout its range,
/// including bytes beyond the first read buffer.
pub(super) fn range_is_zero(
    file: &dyn BackingFile,
    range: Range<u64>,
    progress: &RecoveryProgress<'_>,
) -> std::io::Result<bool> {
    let mut buffer = [0u8; READ_CHUNK];
    let mut offset = range.start;
    let mut zero = true;
    while offset < range.end {
        let count = (range.end - offset).min(buffer.len() as u64) as usize;
        file.read_at(offset, &mut buffer[..count])?;
        if buffer[..count].iter().any(|byte| *byte != 0) {
            zero = false;
        }
        offset += count as u64;
        progress();
    }
    Ok(zero)
}

pub(super) struct SegmentBodyScan {
    pub record_count: u64,
    pub valid_body_bytes: u64,
    pub outcome: ScanOutcome,
    /// Binds the segment header and every accepted record, payloads
    /// included: the verified rewrite checks the bytes it rewrites with it.
    pub fingerprint: u64,
    /// Binds the segment header and every accepted record header, which is
    /// all a header scan reads (`scan_headers`).
    pub header_fingerprint: u64,
}

/// What a header scan reports: no payload byte was read, so there is no
/// content fingerprint.
pub(super) struct SegmentHeaderScan {
    pub record_count: u64,
    pub valid_body_bytes: u64,
    pub outcome: ScanOutcome,
    pub header_fingerprint: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Payloads {
    /// Read, check and hash every payload; hand uncovered ones to the
    /// observer when asked to.
    Read { retain_uncovered: bool },
    /// Skip every payload: only for a prefix an earlier full scan accepted.
    Skip,
}

/// Serves the scanner's reads (record headers, payloads) from one read of up
/// to `READ_CHUNK` bytes, so a segment of bare 32-byte records (discard
/// tombstones) is not read one syscall per record. A read that begins in the
/// buffer and runs past it takes the buffered bytes and reads only the rest.
///
/// A read ahead that fails is not an error: the scanner may never need the
/// bytes that failed (it stops at corruption without reading the rest), so
/// the read is repeated as exactly the one the scanner asked for, which
/// fails exactly when an unbuffered scan would have.
struct BodyReader<'a> {
    file: &'a dyn BackingFile,
    /// File offset one past the last byte the scan may read.
    end: u64,
    buffer: Vec<u8>,
    start: u64,
    len: usize,
}

impl<'a> BodyReader<'a> {
    fn new(file: &'a dyn BackingFile, end: u64) -> Self {
        Self {
            file,
            end,
            buffer: vec![0; READ_CHUNK],
            start: 0,
            len: 0,
        }
    }

    fn read(&mut self, mut offset: u64, mut out: &mut [u8]) -> std::io::Result<()> {
        // Serve what the buffer already holds of the request's start, so a
        // payload that begins in the buffer is not read twice; the rest is
        // read as a request of its own.
        if offset >= self.start && offset - self.start < self.len as u64 {
            let at = (offset - self.start) as usize;
            let have = (self.len - at).min(out.len());
            let (served, rest) = std::mem::take(&mut out).split_at_mut(have);
            served.copy_from_slice(&self.buffer[at..at + have]);
            if rest.is_empty() {
                return Ok(());
            }
            offset += have as u64;
            out = rest;
        }
        let want = out.len();
        let fill = self.end.saturating_sub(offset).min(READ_CHUNK as u64) as usize;
        if want >= DIRECT_READ || fill < want {
            return self.file.read_at(offset, out);
        }
        self.len = 0;
        if self.file.read_at(offset, &mut self.buffer[..fill]).is_err() {
            return self.file.read_at(offset, out);
        }
        self.start = offset;
        self.len = fill;
        out.copy_from_slice(&self.buffer[..want]);
        Ok(())
    }
}

pub(super) struct SegmentScanner<'a> {
    /// Volume cipher and canonical path of a sealed segment.
    pub sealed: Option<(&'a dyn MetadataCipher, &'a str)>,
    pub file: &'a dyn BackingFile,
    pub header: &'a [u8; SEGMENT_HEADER_SIZE],
    pub body_len: u64,
    pub first_sequence: u64,
    pub durable_len: u64,
    /// A durable proof requires this CRC/geometry-valid sequence to end at
    /// exactly this body-relative byte offset (excluding the segment header).
    pub required_boundary: Option<(u64, u64)>,
    pub geometry: &'a Geometry,
    pub checkpoint_sequence: u64,
    pub name: &'a str,
    pub progress: &'a RecoveryProgress<'a>,
}

impl SegmentScanner<'_> {
    /// Only a damaged header follows the durable/torn-tail policy.
    /// Operational failures must stop the scan even after the last sync.
    fn decode_header(
        &self,
        offset: u64,
        bytes: &[u8],
    ) -> Result<Option<RecordHeader>, RecoveryError> {
        let opened;
        let header = if let Some((cipher, path)) = self.sealed {
            opened = match cipher.unseal(path, offset, bytes) {
                Ok(header) => header,
                Err(error) if error.kind() == std::io::ErrorKind::InvalidData => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            &opened[..]
        } else {
            bytes
        };
        let header = header.try_into().map_err(|_| {
            RecoveryError::Corrupt("unexpected journal record header length".into())
        })?;
        Ok(RecordHeader::decode(header))
    }

    /// Only uncovered, CRC-valid, geometry-valid payloads are retained. A
    /// covered record or an invalid geometry candidate uses fixed scratch;
    /// the caller controls whether superseded records remain in memory.
    pub fn scan(
        self,
        mut accept: impl FnMut(JournalRecord) -> Result<(), RecoveryError>,
    ) -> Result<SegmentBodyScan, RecoveryError> {
        self.scan_observing(true, |header, payload| {
            if let Some(payload) = payload {
                accept(JournalRecord {
                    sequence: header.sequence,
                    unit_index: header.unit_index,
                    payload,
                })?;
            }
            Ok(())
        })
    }

    /// Report compact metadata for every validated record, including those
    /// already covered by the checkpoint. Only callers that replay records
    /// request payloads, and only uncovered records can supply one.
    pub(super) fn scan_observing(
        self,
        retain_uncovered_payloads: bool,
        observe: impl FnMut(RecordHeader, Option<Vec<u8>>) -> Result<(), RecoveryError>,
    ) -> Result<SegmentBodyScan, RecoveryError> {
        self.scan_records(
            Payloads::Read {
                retain_uncovered: retain_uncovered_payloads,
            },
            observe,
        )
    }

    /// Re-read a prefix that a full scan of this file already accepted,
    /// reading and checking record headers only. It proves the headers are
    /// unchanged (`header_fingerprint`), not the payloads: the caller must
    /// still hold the full scan's content fingerprint for anything that
    /// depends on them, as recovery's verified rewrite does.
    pub(super) fn scan_headers(
        self,
        mut observe: impl FnMut(RecordHeader) -> Result<(), RecoveryError>,
    ) -> Result<SegmentHeaderScan, RecoveryError> {
        let scan = self.scan_records(Payloads::Skip, |header, _| observe(header))?;
        Ok(SegmentHeaderScan {
            record_count: scan.record_count,
            valid_body_bytes: scan.valid_body_bytes,
            outcome: scan.outcome,
            header_fingerprint: scan.header_fingerprint,
        })
    }

    fn scan_records(
        self,
        payloads: Payloads,
        mut observe: impl FnMut(RecordHeader, Option<Vec<u8>>) -> Result<(), RecoveryError>,
    ) -> Result<SegmentBodyScan, RecoveryError> {
        let retain_uncovered_payloads = payloads
            == Payloads::Read {
                retain_uncovered: true,
            };
        let mut fingerprint = Fingerprint::new();
        fingerprint.update(self.header);
        let mut header_fingerprint = Fingerprint::new();
        header_fingerprint.update(self.header);
        let mut reader = BodyReader::new(
            self.file,
            (SEGMENT_HEADER_SIZE as u64).saturating_add(self.body_len),
        );
        let mut scratch = [0u8; READ_CHUNK];
        // After a skipped payload too long for the read buffer, the next
        // header is read on its own rather than with a buffer's worth of
        // payload bytes nobody looks at.
        let mut header_alone = false;
        let mut position = 0u64;
        let mut record_count = 0u64;
        let mut read_end = 0u64;
        let mut required_boundary_seen = false;
        let width = record_header_size(self.sealed.is_some());

        let outcome = loop {
            if position == self.body_len {
                break ScanOutcome::Clean;
            }
            let at = usize::try_from(position).map_err(|_| {
                RecoveryError::Corrupt(
                    "journal body offset exceeds the platform index range".into(),
                )
            })?;
            let in_durable = position < self.durable_len;
            let mut frame = [0u8; record_header_size(true)];
            let header_len = (self.body_len - position).min(width as u64) as usize;
            let bytes = &mut frame[..header_len];
            let header_at = SEGMENT_HEADER_SIZE as u64 + position;
            if header_alone {
                self.file.read_at(header_at, bytes)?;
            } else {
                reader.read(header_at, bytes)?;
            }
            read_end = position + header_len as u64;
            let decoded = if header_len == width {
                self.decode_header(header_at, bytes)?
            } else {
                None
            };
            let Some(header) = decoded else {
                let zero = range_is_zero(
                    self.file,
                    SEGMENT_HEADER_SIZE as u64 + position
                        ..SEGMENT_HEADER_SIZE as u64 + self.body_len,
                    self.progress,
                )?;
                read_end = self.body_len;
                break if in_durable {
                    ScanOutcome::Corrupt {
                        at,
                        reason: if zero {
                            "zeroed record inside durable prefix"
                        } else {
                            "record header damaged inside durable prefix"
                        }
                        .into(),
                    }
                } else if zero {
                    ScanOutcome::Clean
                } else {
                    ScanOutcome::TornTail { at }
                };
            };

            // Match the format scanner's order: an impossible framing length
            // or sequence is corruption even outside the durable prefix.
            if header.payload_len > MAX_PAYLOAD {
                break ScanOutcome::Corrupt {
                    at,
                    reason: format!("payload_len {} exceeds cap", header.payload_len),
                };
            }
            let expected = self
                .first_sequence
                .checked_add(record_count)
                .ok_or_else(|| RecoveryError::Corrupt("journal record sequence overflow".into()))?;
            if header.sequence != expected {
                break ScanOutcome::Corrupt {
                    at,
                    reason: format!("sequence {} where {} expected", header.sequence, expected),
                };
            }
            let record_len = width as u64 + u64::from(header.payload_len);
            if record_len > self.body_len - position {
                break if in_durable {
                    ScanOutcome::Corrupt {
                        at,
                        reason: "record truncated inside durable prefix".into(),
                    }
                } else {
                    ScanOutcome::TornTail { at }
                };
            }

            let valid_geometry = header.unit_index < self.geometry.num_units()
                && header.payload_len <= self.geometry.max_ciphertext_size;
            // Refuse to allocate geometry-invalid lengths. Their CRC still
            // determines whether they were a record at all: an unsynced torn
            // payload retains its torn-tail classification.
            let mut payload = (retain_uncovered_payloads
                && valid_geometry
                && header.sequence > self.checkpoint_sequence)
                .then(|| vec![0u8; header.payload_len as usize]);
            let mut crc = crc32fast::Hasher::new();
            let mut candidate_fingerprint = fingerprint.clone();
            candidate_fingerprint.update(bytes);
            let mut candidate_header_fingerprint = header_fingerprint.clone();
            candidate_header_fingerprint.update(bytes);
            let mut read = 0usize;
            if payloads == Payloads::Skip {
                // An earlier full scan read and checked these bytes.
                read_end += u64::from(header.payload_len);
                header_alone = header.payload_len as usize >= READ_CHUNK / 2;
            }
            while payloads != Payloads::Skip && read < header.payload_len as usize {
                let count = (header.payload_len as usize - read).min(READ_CHUNK);
                let chunk = match payload.as_deref_mut() {
                    Some(payload) => &mut payload[read..read + count],
                    None => &mut scratch[..count],
                };
                reader.read(header_at + width as u64 + read as u64, chunk)?;
                read_end += count as u64;
                crc.update(chunk);
                candidate_fingerprint.update(chunk);
                read += count;
                (self.progress)();
            }
            if payloads != Payloads::Skip && crc.finalize() != header.payload_crc {
                break if in_durable {
                    ScanOutcome::Corrupt {
                        at,
                        reason: "payload CRC failure in durable body".into(),
                    }
                } else {
                    ScanOutcome::TornTail { at }
                };
            }

            // Geometry is a semantic check on a valid record, exactly as in
            // the old scanner. Covered records are checked just as strictly.
            if header.unit_index >= self.geometry.num_units() {
                return Err(RecoveryError::Corrupt(format!(
                    "journal segment {}: record {} names unit {} beyond the device ({} units)",
                    self.name,
                    header.sequence,
                    header.unit_index,
                    self.geometry.num_units(),
                )));
            }
            if header.payload_len > self.geometry.max_ciphertext_size {
                return Err(RecoveryError::Corrupt(format!(
                    "journal segment {}: record {} payload of {} bytes exceeds the volume's \
                     maximum ciphertext size {}",
                    self.name,
                    header.sequence,
                    header.payload_len,
                    self.geometry.max_ciphertext_size,
                )));
            }
            if let Some((sequence, end)) = self.required_boundary {
                if header.sequence == sequence {
                    let actual_end = position + record_len;
                    if actual_end != end {
                        return Err(RecoveryError::Corrupt(format!(
                            "journal segment {}: required durable record {sequence} ends at body \
                             byte {actual_end}, proof requires {end}",
                            self.name,
                        )));
                    }
                    required_boundary_seen = true;
                }
            }
            observe(header, payload)?;
            // Commit only the accepted record. Invalid/zero/torn tails must
            // not enter the prefix later redirtied and acknowledged durable.
            fingerprint = candidate_fingerprint;
            header_fingerprint = candidate_header_fingerprint;
            position += record_len;
            record_count += 1;
            (self.progress)();
        };

        // The old whole-image read surfaced I/O errors anywhere in a file
        // before deciding to truncate it. Consume a truncated/CRC-invalid
        // tail's unread suffix too; a torn-tail decision must not hide EIO.
        if !matches!(outcome, ScanOutcome::Corrupt { .. }) && read_end < self.body_len {
            range_is_zero(
                self.file,
                SEGMENT_HEADER_SIZE as u64 + read_end..SEGMENT_HEADER_SIZE as u64 + self.body_len,
                self.progress,
            )?;
        }
        if let Some((sequence, end)) = self.required_boundary.filter(|_| !required_boundary_seen) {
            return Err(RecoveryError::Corrupt(format!(
                "journal segment {}: required durable record {sequence} ending at body byte \
                 {end} was not found",
                self.name,
            )));
        }

        Ok(SegmentBodyScan {
            record_count,
            valid_body_bytes: position,
            outcome,
            fingerprint: fingerprint.finish(),
            header_fingerprint: header_fingerprint.finish(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use maki_backing::{Backing, MemBacking};
    use maki_format::journal::{encode_record, SegmentHeader, RECORD_HEADER_SIZE};
    use uuid::Uuid;

    struct UnreadableTail {
        bytes: Vec<u8>,
    }

    impl BackingFile for UnreadableTail {
        fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
            let start = offset as usize;
            let end = start + out.len();
            if end == self.bytes.len() {
                return Err(io::Error::other("unreadable final sector"));
            }
            out.copy_from_slice(
                self.bytes
                    .get(start..end)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "read past end"))?,
            );
            Ok(())
        }

        fn write_at(&self, _: u64, _: &[u8]) -> io::Result<()> {
            panic!("read-only scanner attempted a write")
        }

        fn set_len(&self, _: u64) -> io::Result<()> {
            panic!("read-only scanner attempted a truncation")
        }

        fn len(&self) -> io::Result<u64> {
            Ok(self.bytes.len() as u64)
        }

        fn sync_data(&self) -> io::Result<()> {
            panic!("read-only scanner attempted a sync")
        }
    }

    #[test]
    fn nonzero_tail_does_not_hide_a_later_read_error() {
        let file = UnreadableTail {
            bytes: vec![1; READ_CHUNK * 2 + 17],
        };
        assert!(
            range_is_zero(&file, 0..file.bytes.len() as u64, &|| {}).is_err(),
            "the old whole-image read would report the final-sector EIO"
        );
    }

    #[test]
    fn a_torn_payload_does_not_hide_a_later_read_error() {
        let header: [u8; SEGMENT_HEADER_SIZE] = SegmentHeader {
            segment_index: 0,
            volume_uuid: Uuid::nil(),
            base_sequence: 1,
        }
        .encode()
        .try_into()
        .unwrap();
        let mut body = encode_record(&JournalRecord {
            sequence: 1,
            unit_index: 0,
            payload: vec![7; 512],
        })
        .unwrap();
        body[RECORD_HEADER_SIZE] ^= 1;
        body.resize(READ_CHUNK * 2 + 17, 1);
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(&body);
        let file = UnreadableTail { bytes };
        let geometry = Geometry::compute(512, 512, 512, 512, 1 << 20, 1 << 16).unwrap();
        let result = SegmentScanner {
            sealed: None,
            file: &file,
            header: &header,
            body_len: body.len() as u64,
            first_sequence: 1,
            durable_len: 0,
            required_boundary: None,
            geometry: &geometry,
            checkpoint_sequence: 0,
            name: "seg-0000000000000000",
            progress: &|| {},
        }
        .scan(|_| Ok(()));
        assert!(
            matches!(result, Err(RecoveryError::Io(_))),
            "a torn-tail decision must not bypass unreadable remaining bytes"
        );
    }

    fn boundary_record(sequence: u64) -> Vec<u8> {
        encode_record(&JournalRecord {
            sequence,
            unit_index: sequence - 1,
            payload: vec![sequence as u8; 512],
        })
        .unwrap()
    }

    fn scan_required_boundary(
        body: &[u8],
        required_boundary: Option<(u64, u64)>,
    ) -> Result<SegmentBodyScan, RecoveryError> {
        let header: [u8; SEGMENT_HEADER_SIZE] = SegmentHeader {
            segment_index: 0,
            volume_uuid: Uuid::nil(),
            base_sequence: 1,
        }
        .encode()
        .try_into()
        .unwrap();
        let backing = MemBacking::new();
        let file = backing.open("segment", true).unwrap();
        file.write_at(0, &header).unwrap();
        file.write_at(SEGMENT_HEADER_SIZE as u64, body).unwrap();
        let geometry = Geometry::compute(512, 512, 512, 512, 1 << 20, 1 << 16).unwrap();
        SegmentScanner {
            sealed: None,
            file: file.as_ref(),
            header: &header,
            body_len: body.len() as u64,
            first_sequence: 1,
            durable_len: 0,
            required_boundary,
            geometry: &geometry,
            checkpoint_sequence: 0,
            name: "seg-0000000000000000",
            progress: &|| {},
        }
        .scan(|_| Ok(()))
    }

    #[test]
    fn required_boundary_accepts_the_exact_valid_record_end() {
        let body: Vec<u8> = (1..=2).flat_map(boundary_record).collect();
        let scan = scan_required_boundary(&body, Some((2, body.len() as u64))).unwrap();
        assert_eq!(scan.outcome, ScanOutcome::Clean);
        assert_eq!(scan.record_count, 2);
        assert_eq!(scan.valid_body_bytes, body.len() as u64);
    }

    #[test]
    fn required_boundary_rejects_a_valid_record_at_the_wrong_offset() {
        let body: Vec<u8> = (1..=2).flat_map(boundary_record).collect();
        for offset in [
            0,
            boundary_record(1).len() as u64,
            body.len() as u64 - 1,
            body.len() as u64 + 1,
        ] {
            assert!(
                matches!(
                    scan_required_boundary(&body, Some((2, offset))),
                    Err(RecoveryError::Corrupt(_))
                ),
                "CRC-valid sequence 2 must end at the required body byte {offset}"
            );
        }
    }

    #[test]
    fn required_boundary_rejects_truncation_at_a_previous_record_boundary() {
        let first = boundary_record(1);
        assert!(
            matches!(
                scan_required_boundary(&first, Some((2, (first.len() * 2) as u64))),
                Err(RecoveryError::Corrupt(_))
            ),
            "a clean older prefix cannot satisfy a required newer durable record"
        );
    }

    #[test]
    fn required_boundary_rejects_a_missing_sequence_even_with_a_clean_file_end() {
        let body: Vec<u8> = (1..=2).flat_map(boundary_record).collect();
        assert!(
            matches!(
                scan_required_boundary(&body, Some((3, body.len() as u64))),
                Err(RecoveryError::Corrupt(_))
            ),
            "an exact byte count does not prove that sequence 3 exists"
        );
    }

    #[test]
    fn required_boundary_rejects_a_torn_zeroed_or_crc_invalid_required_record() {
        let original: Vec<u8> = (1..=2).flat_map(boundary_record).collect();
        let record_len = boundary_record(1).len();
        for kind in ["truncated", "zeroed", "crc"] {
            let mut body = original.clone();
            match kind {
                "truncated" => body.truncate(record_len + RECORD_HEADER_SIZE + 7),
                "zeroed" => body[record_len..].fill(0),
                _ => body[record_len + RECORD_HEADER_SIZE] ^= 1,
            }
            assert!(
                matches!(
                    scan_required_boundary(&body, Some((2, original.len() as u64))),
                    Err(RecoveryError::Corrupt(_))
                ),
                "{kind} must not erase the required durable record"
            );
        }
    }

    #[test]
    fn required_boundary_still_checks_the_required_records_geometry() {
        let mut body = boundary_record(1);
        body.extend(
            encode_record(&JournalRecord {
                sequence: 2,
                unit_index: u64::MAX,
                payload: vec![2; 512],
            })
            .unwrap(),
        );
        assert!(matches!(
            scan_required_boundary(&body, Some((2, body.len() as u64))),
            Err(RecoveryError::Corrupt(_))
        ));
    }

    #[test]
    fn required_boundary_allows_an_unacknowledged_torn_suffix_after_its_record() {
        let mut body = boundary_record(1);
        let end = body.len() as u64;
        body.extend_from_slice(&boundary_record(2)[..43]);
        let scan = scan_required_boundary(&body, Some((1, end))).unwrap();
        assert_eq!(scan.outcome, ScanOutcome::TornTail { at: end as usize });
        assert_eq!(scan.record_count, 1);
        let unbounded = scan_required_boundary(&body, None).unwrap();
        assert_eq!(scan.outcome, unbounded.outcome);
        assert_eq!(scan.fingerprint, unbounded.fingerprint);
    }

    /// Counts the reads and bytes a scan asks of its file.
    struct CountingFile {
        bytes: Vec<u8>,
        reads: AtomicU64,
        read_bytes: AtomicU64,
    }

    impl CountingFile {
        fn new(bytes: Vec<u8>) -> Self {
            Self {
                bytes,
                reads: Default::default(),
                read_bytes: Default::default(),
            }
        }
    }

    impl BackingFile for CountingFile {
        fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.read_bytes
                .fetch_add(out.len() as u64, Ordering::Relaxed);
            let start = offset as usize;
            out.copy_from_slice(
                self.bytes
                    .get(start..start + out.len())
                    .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "read past end"))?,
            );
            Ok(())
        }

        fn write_at(&self, _: u64, _: &[u8]) -> io::Result<()> {
            panic!("read-only scanner attempted a write")
        }

        fn set_len(&self, _: u64) -> io::Result<()> {
            panic!("read-only scanner attempted a truncation")
        }

        fn len(&self) -> io::Result<u64> {
            Ok(self.bytes.len() as u64)
        }

        fn sync_data(&self) -> io::Result<()> {
            panic!("read-only scanner attempted a sync")
        }
    }

    fn segment_header() -> [u8; SEGMENT_HEADER_SIZE] {
        SegmentHeader {
            segment_index: 0,
            volume_uuid: Uuid::nil(),
            base_sequence: 1,
        }
        .encode()
        .try_into()
        .unwrap()
    }

    /// A segment of `count` records whose payloads are `payload_len` bytes;
    /// an empty payload is a v3 discard tombstone.
    fn segment_file(count: u64, payload_len: usize) -> (CountingFile, u64) {
        let mut bytes = segment_header().to_vec();
        for sequence in 1..=count {
            bytes.extend(
                encode_record(&JournalRecord {
                    sequence,
                    unit_index: sequence - 1,
                    payload: vec![sequence as u8; payload_len],
                })
                .unwrap(),
            );
        }
        let body_len = (bytes.len() - SEGMENT_HEADER_SIZE) as u64;
        (CountingFile::new(bytes), body_len)
    }

    fn scanner<'a>(
        file: &'a dyn BackingFile,
        header: &'a [u8; SEGMENT_HEADER_SIZE],
        body_len: u64,
        durable_len: u64,
        geometry: &'a Geometry,
    ) -> SegmentScanner<'a> {
        SegmentScanner {
            sealed: None,
            file,
            header,
            body_len,
            first_sequence: 1,
            durable_len,
            required_boundary: None,
            geometry,
            checkpoint_sequence: 0,
            name: "seg-0000000000000000",
            progress: &|| {},
        }
    }

    #[test]
    fn a_segment_of_discard_tombstones_is_read_in_large_chunks() {
        // 8,192 bare 32-byte records: one read per record header made a
        // tombstone-dense segment cost a syscall per 32 bytes.
        let (file, body_len) = segment_file(8192, 0);
        let header = segment_header();
        let geometry = Geometry::compute(512, 512, 512, 512, 1 << 24, 1 << 22).unwrap();
        let scan = scanner(&file, &header, body_len, body_len, &geometry)
            .scan(|_| Ok(()))
            .unwrap();
        assert_eq!(scan.outcome, ScanOutcome::Clean);
        assert_eq!(scan.record_count, 8192);
        let chunks = body_len.div_ceil(READ_CHUNK as u64);
        assert!(
            file.reads.load(Ordering::Relaxed) <= chunks + 1,
            "{} reads for {chunks} chunks of records",
            file.reads.load(Ordering::Relaxed)
        );
    }

    #[test]
    fn small_payloads_share_the_records_read_chunks() {
        let (file, body_len) = segment_file(256, 1024);
        let header = segment_header();
        let geometry = Geometry::compute(512, 1024, 512, 1024, 1 << 24, 1 << 22).unwrap();
        let mut payloads = 0;
        let scan = scanner(&file, &header, body_len, body_len, &geometry)
            .scan(|record| {
                assert_eq!(record.payload, vec![record.sequence as u8; 1024]);
                payloads += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            (scan.outcome, scan.record_count, payloads),
            (ScanOutcome::Clean, 256, 256)
        );
        let chunks = body_len.div_ceil(READ_CHUNK as u64);
        assert!(
            file.reads.load(Ordering::Relaxed) <= chunks + 1,
            "{} reads for {chunks} chunks of records",
            file.reads.load(Ordering::Relaxed)
        );
    }

    #[test]
    fn a_payload_that_starts_in_the_read_buffer_is_not_read_again() {
        // Payloads too long for the buffer's remainder (and 64 KiB units'
        // ciphertext, longer than the buffer) begin in the bytes read with
        // their header: those are served from the buffer, not read twice.
        for payload_len in [20 * 1024, READ_CHUNK + 16] {
            let (file, body_len) = segment_file(24, payload_len);
            let header = segment_header();
            let geometry = Geometry::compute(
                512,
                READ_CHUNK as u32,
                512,
                READ_CHUNK as u32 + 64,
                1 << 28,
                1 << 24,
            )
            .unwrap();
            let scan = scanner(&file, &header, body_len, body_len, &geometry)
                .scan(|record| {
                    assert_eq!(record.payload, vec![record.sequence as u8; payload_len]);
                    Ok(())
                })
                .unwrap();
            assert_eq!((scan.outcome, scan.record_count), (ScanOutcome::Clean, 24));
            let read = file.read_bytes.load(Ordering::Relaxed);
            assert!(
                read <= body_len + RECORD_HEADER_SIZE as u64,
                "{payload_len}-byte payloads: read {read} bytes of a {body_len}-byte body"
            );
        }
    }

    #[test]
    fn an_unreadable_byte_beyond_a_corrupt_record_keeps_the_corruption_verdict() {
        // The scan stops at damage inside the durable prefix and never
        // needed the final sector; reading ahead must not turn the
        // corruption verdict into an I/O error.
        let header = segment_header();
        let mut body: Vec<u8> = (1..=3).flat_map(boundary_record).collect();
        let first = boundary_record(1).len();
        body[first + RECORD_HEADER_SIZE] ^= 1;
        let body_len = body.len() as u64;
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(&body);
        let file = UnreadableTail { bytes };
        let geometry = Geometry::compute(512, 512, 512, 512, 1 << 20, 1 << 16).unwrap();
        let scan = scanner(&file, &header, body_len, body_len, &geometry)
            .scan(|_| Ok(()))
            .unwrap();
        assert!(
            matches!(scan.outcome, ScanOutcome::Corrupt { at, .. } if at == first),
            "{:?}",
            scan.outcome
        );
        assert_eq!(scan.record_count, 1);
    }

    #[test]
    fn a_header_scan_skips_the_payloads_and_matches_the_full_scan() {
        let payload_len = READ_CHUNK + 16;
        let (file, body_len) = segment_file(32, payload_len);
        let header = segment_header();
        let geometry = Geometry::compute(
            512,
            READ_CHUNK as u32,
            512,
            payload_len as u32 + 64,
            1 << 28,
            1 << 24,
        )
        .unwrap();
        let full = scanner(&file, &header, body_len, body_len, &geometry)
            .scan(|_| Ok(()))
            .unwrap();
        assert!(file.read_bytes.load(Ordering::Relaxed) >= body_len);

        let headers = CountingFile::new(file.bytes.clone());
        let mut seen = Vec::new();
        let scan = scanner(&headers, &header, body_len, body_len, &geometry)
            .scan_headers(|record| {
                seen.push((record.sequence, record.unit_index, record.payload_len));
                Ok(())
            })
            .unwrap();
        assert_eq!(scan.outcome, ScanOutcome::Clean);
        assert_eq!(
            (
                scan.record_count,
                scan.valid_body_bytes,
                scan.header_fingerprint
            ),
            (
                full.record_count,
                full.valid_body_bytes,
                full.header_fingerprint
            )
        );
        let expected: Vec<_> = (1..=32)
            .map(|seq| (seq, seq - 1, payload_len as u32))
            .collect();
        assert_eq!(seen, expected);
        let read = headers.read_bytes.load(Ordering::Relaxed);
        assert!(
            read <= (READ_CHUNK + 32 * RECORD_HEADER_SIZE) as u64,
            "a header scan read {read} of {body_len} body bytes"
        );
    }

    #[test]
    fn the_header_fingerprint_binds_every_record_header() {
        let (file, body_len) = segment_file(64, 0);
        let header = segment_header();
        let geometry = Geometry::compute(512, 512, 512, 512, 1 << 24, 1 << 22).unwrap();
        let before = scanner(&file, &header, body_len, body_len, &geometry)
            .scan_headers(|_| Ok(()))
            .unwrap();
        // Rewrite record 40 to name another unit, with a valid header CRC.
        let mut bytes = file.bytes.clone();
        let at = SEGMENT_HEADER_SIZE + 39 * RECORD_HEADER_SIZE;
        bytes[at..at + RECORD_HEADER_SIZE].copy_from_slice(
            &encode_record(&JournalRecord {
                sequence: 40,
                unit_index: 1000,
                payload: Vec::new(),
            })
            .unwrap(),
        );
        let changed = CountingFile::new(bytes);
        let after = scanner(&changed, &header, body_len, body_len, &geometry)
            .scan_headers(|_| Ok(()))
            .unwrap();
        assert_eq!(after.outcome, ScanOutcome::Clean);
        assert_eq!(after.record_count, before.record_count);
        assert_ne!(after.header_fingerprint, before.header_fingerprint);
    }
}
