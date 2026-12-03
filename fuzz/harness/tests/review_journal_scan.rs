//! `journal_scan` fuzzes the segment scanner recovery runs, not only the
//! format crate's slice scanner, which no daemon, check or recovery path
//! calls. Recovery reads segments with `maki-core`'s streaming scanner
//! (chunked payload reads, geometry, the durable proof's record boundary);
//! the target runs it and holds it to the format scanner's verdict plus
//! those rules. These tests show that the target reaches what only the
//! streaming scanner refuses, that the oracle reports a scanner that
//! disagrees (a classifier that never fires would pass every replay), and
//! run a seeded sweep of changed segments through both on the stable
//! toolchain.

use maki_core::fuzzing::{scan_segment, Scanned};
use maki_core::recovery::RecoveryError;
use maki_format::journal::{
    encode_record, scan_segment_bounded, JournalRecord, ScanOutcome, MAX_PAYLOAD,
};
use maki_fuzz_harness::journal::{
    disagreement, expected, repair_records, Expected, Input, REPAIR_ALL, REQUIRED_BOUNDARY,
};
use maki_fuzz_harness::journal_scan;

/// Records `first..first + count`, each naming unit `sequence % 8` and
/// carrying `20 + sequence % 5` bytes. `encode_record` refuses `u64::MAX`,
/// which a segment can still hold, so that one is written by hand.
fn records(first: u64, count: u64) -> (Vec<u8>, Vec<usize>) {
    let mut body = Vec::new();
    let mut ends = Vec::new();
    for sequence in (0..count).map(|index| first + index) {
        let mut record = encode_record(&JournalRecord {
            sequence: sequence.min(u64::MAX - 1),
            unit_index: sequence % 8,
            payload: vec![sequence as u8; 20 + (sequence % 5) as usize],
        })
        .unwrap();
        record[4..12].copy_from_slice(&sequence.to_le_bytes());
        repair_records(&mut record, REPAIR_ALL);
        body.extend(record);
        ends.push(body.len());
    }
    (body, ends)
}

fn refusal(input: &Input) -> String {
    match scan_segment(&input.case().segment()) {
        Err(RecoveryError::Corrupt(error)) => error,
        other => panic!("the streaming scanner accepted the segment: {other:?}"),
    }
}

#[test]
fn the_target_refuses_what_only_the_scanner_recovery_uses_refuses() {
    let (body, ends) = records(1, 3);
    let cases = [
        (
            Input {
                units: 2,
                ..Input::new(1, body.clone())
            },
            "record 3 names unit 3 beyond the device (3 units)",
        ),
        (
            Input {
                durable: ends[2] as u32,
                flags: 1 | REQUIRED_BOUNDARY,
                boundary_record: 1,
                ..Input::new(1, body.clone())
            },
            "required durable record 2 ends at body byte",
        ),
    ];
    for (index, (input, reason)) in cases.iter().enumerate() {
        let case = input.case();
        let (accepted, outcome) = scan_segment_bounded(
            &case.body,
            case.first_sequence,
            Some(case.durable_len as usize),
        );
        assert_eq!(
            (accepted.len(), outcome),
            (3, ScanOutcome::Clean),
            "case {index}: the format scanner accepts the segment"
        );
        let error = refusal(input);
        assert!(error.contains(reason), "case {index}: {error}");
        assert!(!journal_scan(&input.encode()), "case {index}");
    }

    // A payload longer than the volume's maximum ciphertext size.
    let mut oversized = body.clone();
    oversized.extend(
        encode_record(&JournalRecord {
            sequence: 4,
            unit_index: 0,
            payload: vec![4; 513],
        })
        .unwrap(),
    );
    let input = Input {
        flags: 0,
        ..Input::new(1, oversized)
    };
    let (accepted, outcome) = scan_segment_bounded(&input.body, 1, Some(0));
    assert_eq!((accepted.len(), outcome), (4, ScanOutcome::Clean));
    assert!(refusal(&input).contains("payload of 513 bytes exceeds the volume's maximum"));
    assert!(!journal_scan(&input.encode()));
}

#[test]
fn the_oracle_reports_a_scanner_that_disagrees() {
    let (body, ends) = records(5, 3);
    let input = Input {
        durable: u32::MAX,
        checkpoint: 1,
        ..Input::new(5, body.clone())
    };
    let case = input.case();
    let actual = scan_segment(&case.segment());
    assert_eq!(disagreement(&case, &actual), None);
    let Ok(scanned) = actual else {
        panic!("the segment scans")
    };
    assert_eq!(
        (scanned.record_count, scanned.outcome.clone()),
        (3, ScanOutcome::Clean)
    );
    // The checkpoint covers sequence 5.
    assert_eq!(scanned.replay.len(), 2);

    let wrong = |change: &dyn Fn(&mut Scanned)| {
        let mut scanned = scan_segment(&case.segment()).unwrap();
        change(&mut scanned);
        disagreement(&case, &Ok(scanned))
    };
    assert!(wrong(&|s| s.outcome = ScanOutcome::TornTail { at: ends[1] }).is_some());
    assert!(wrong(&|s| s.record_count -= 1).is_some());
    assert!(wrong(&|s| s.valid_body_bytes += 1).is_some());
    assert!(wrong(&|s| {
        s.replay.remove(0);
    })
    .is_some());
    assert!(wrong(&|s| s.replay[0].payload[0] ^= 1).is_some());
    assert!(disagreement(&case, &Err(RecoveryError::Corrupt("damage".into()))).is_some());

    // A scanner that accepts what the geometry refuses.
    let refused = Input {
        units: 4,
        ..input.clone()
    }
    .case();
    assert!(matches!(expected(&refused), Expected::Refused(_)));
    let accepted = scan_segment(&case.segment());
    assert!(disagreement(&refused, &accepted).is_some());
    let actual = scan_segment(&refused.segment());
    assert_eq!(disagreement(&refused, &actual), None);
    let Err(RecoveryError::Corrupt(error)) = actual else {
        panic!("the geometry refuses unit 5")
    };
    // ... and one that refuses it for another reason.
    let other = error.replace("names unit", "mentions unit");
    assert!(disagreement(&refused, &Err(RecoveryError::Corrupt(other))).is_some());
}

#[test]
fn a_record_at_the_last_sequence_is_left_to_recovery() {
    let mut record = encode_record(&JournalRecord {
        sequence: 0,
        unit_index: 1,
        payload: vec![9; 40],
    })
    .unwrap();
    record[4..12].copy_from_slice(&u64::MAX.to_le_bytes());
    repair_records(&mut record, REPAIR_ALL);
    let (_, outcome) = scan_segment_bounded(&record, u64::MAX, Some(0));
    assert!(
        matches!(outcome, ScanOutcome::Corrupt { ref reason, .. } if reason.contains("successor"))
    );

    // The streaming scanner accepts the record; recovery refuses the
    // segment, whose sequence range has no successor, and so does the
    // target.
    let input = Input::new(u64::MAX, record.clone());
    let scanned = scan_segment(&input.case().segment()).unwrap();
    assert_eq!(
        (scanned.record_count, scanned.outcome),
        (1, ScanOutcome::Clean)
    );
    assert!(!journal_scan(&input.encode()));

    // A record after it is refused by its sequence.
    let input = Input::new(u64::MAX, [record.clone(), record].concat());
    assert!(refusal(&input).contains("journal record sequence overflow"));
    assert!(!journal_scan(&input.encode()));
}

/// After a record at `u64::MAX` the streaming scanner reads the next
/// header before it looks for a sequence: a zero tail, a torn tail and a
/// header beyond the payload cap are classified as anywhere else, and only
/// a header that decodes is refused for its sequence. The format scanner
/// stops at the record, so the oracle must not take its verdict for the
/// rest of the segment.
#[test]
fn what_follows_a_record_at_the_last_sequence_is_classified_as_anywhere() {
    let mut record = encode_record(&JournalRecord {
        sequence: 0,
        unit_index: 1,
        payload: vec![9; 40],
    })
    .unwrap();
    record[4..12].copy_from_slice(&u64::MAX.to_le_bytes());
    repair_records(&mut record, REPAIR_ALL);
    let end = record.len();
    let mut capped = record.clone();
    capped[20..24].copy_from_slice(&(MAX_PAYLOAD + 1).to_le_bytes());
    repair_records(&mut capped, REPAIR_ALL);
    let zeros = vec![0u8; 32];
    let garbage = vec![0x5a; 32];
    let cases: [(&[u8], u32, Expected); 5] = [
        (&zeros, 0, outcome(ScanOutcome::Clean)),
        (
            &zeros,
            u32::MAX,
            outcome(ScanOutcome::Corrupt {
                at: end,
                reason: "zeroed record inside durable prefix".into(),
            }),
        ),
        (&garbage, 0, outcome(ScanOutcome::TornTail { at: end })),
        (
            &capped,
            0,
            outcome(ScanOutcome::Corrupt {
                at: end,
                reason: format!("payload_len {} exceeds cap", MAX_PAYLOAD + 1),
            }),
        ),
        (
            &record,
            0,
            Expected::Refused("journal record sequence overflow".into()),
        ),
    ];
    for (index, (tail, durable, want)) in cases.into_iter().enumerate() {
        let input = Input {
            durable,
            ..Input::new(u64::MAX, [record.as_slice(), tail].concat())
        };
        let case = input.case();
        // The record is accepted and replayed whatever follows it.
        let want = match want {
            Expected::Scanned { outcome, .. } => Expected::Scanned {
                record_count: 1,
                valid_body_bytes: end as u64,
                outcome,
                replay: vec![JournalRecord {
                    sequence: u64::MAX,
                    unit_index: 1,
                    payload: vec![9; 40],
                }],
            },
            refused => refused,
        };
        assert_eq!(expected(&case), want, "case {index}");
        let actual = scan_segment(&case.segment());
        assert_eq!(disagreement(&case, &actual), None, "case {index}");
        assert!(!journal_scan(&input.encode()), "case {index}");
    }
}

/// An expected scan by its outcome; the test fills in the rest.
fn outcome(outcome: ScanOutcome) -> Expected {
    Expected::Scanned {
        record_count: 0,
        valid_body_bytes: 0,
        outcome,
        replay: Vec::new(),
    }
}

#[test]
fn repaired_records_are_intact() {
    let (mut body, _) = records(1, 4);
    for at in [24, 28 + 52, 100, body.len() - 1] {
        body[at] ^= 0x10;
    }
    let mut repaired = body.clone();
    repair_records(&mut repaired, REPAIR_ALL);
    let (accepted, outcome) = scan_segment_bounded(&repaired, 1, None);
    assert_eq!((accepted.len(), outcome), (4, ScanOutcome::Clean));
    let mut first = body.clone();
    repair_records(&mut first, 1);
    let (accepted, _) = scan_segment_bounded(&first, 1, None);
    assert_eq!(accepted.len(), 1);
    let mut none = body;
    repair_records(&mut none, 0);
    assert_eq!(scan_segment_bounded(&none, 1, None).0.len(), 0);
}

/// A small deterministic generator (xorshift).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound.max(1) as u64) as usize
    }
}

/// Changed segments, each with changed knowledge about it, through the
/// target, which panics where the scanners disagree. Every verdict must be
/// reached, or the sweep tests less than it claims.
#[test]
fn changed_segments_agree_with_the_format_scanner() {
    sweep(Rng(0x6a09_e667_f3bc_c909), 100);
}

/// The same for a segment whose last record is at `u64::MAX`, where the
/// format scanner stops at that record and the streaming scanner reads on.
#[test]
fn changed_segments_ending_at_the_last_sequence_agree_with_the_format_scanner() {
    sweep(Rng(0xbb67_ae85_84ca_a73b), u64::MAX - 5);
}

fn sweep(mut rng: Rng, first: u64) {
    let (body, ends) = records(first, 6);
    let mut verdicts = [0usize; 4];
    for _ in 0..6000 {
        let mut changed = body.clone();
        match rng.below(6) {
            0 => changed.truncate(rng.below(body.len() + 1)),
            1 => changed.resize(body.len() + rng.below(200), 0),
            2 => {
                for _ in 0..1 + rng.below(3) {
                    let at = rng.below(changed.len());
                    changed[at] ^= 1 << rng.below(8);
                }
            }
            3 => {
                // A header field: sequence, unit or payload length.
                let record = rng.below(ends.len());
                let start = if record == 0 { 0 } else { ends[record - 1] };
                let at = start + 4 + rng.below(20);
                changed[at] = rng.next() as u8;
            }
            4 => {
                // A record that decodes, out of sequence.
                changed.extend_from_slice(&body[..ends[0]]);
            }
            _ => {}
        }
        let durable = match rng.below(3) {
            0 => 0,
            1 => u32::MAX,
            _ => rng.below(changed.len() + 1) as u32,
        };
        let boundary_record = rng.below(8) as u8;
        let input = Input {
            durable,
            flags: rng.below(2) as u8
                | if rng.below(4) == 0 {
                    REQUIRED_BOUNDARY
                } else {
                    0
                },
            units: [5, 255][rng.below(2)],
            checkpoint: rng.below(9) as i8 - 2,
            boundary_record,
            boundary_back: [0, (ends[1] - ends[0]) as u8][rng.below(2)],
            repair: [0, REPAIR_ALL, rng.below(6) as u8][rng.below(3)],
            ..Input::new(first, changed)
        };
        let accepted = journal_scan(&input.encode());
        let expected = expected(&input.case());
        let successor = match &expected {
            Expected::Scanned { record_count, .. } => first.checked_add(*record_count).is_some(),
            Expected::Refused(_) => false,
        };
        let verdict = match expected {
            Expected::Scanned {
                outcome: ScanOutcome::Clean,
                ..
            } => 0,
            Expected::Scanned {
                outcome: ScanOutcome::TornTail { .. },
                ..
            } => 1,
            Expected::Scanned {
                outcome: ScanOutcome::Corrupt { .. },
                ..
            } => 2,
            Expected::Refused(_) => 3,
        };
        assert_eq!(accepted, verdict == 0 && successor);
        verdicts[verdict] += 1;
    }
    assert!(
        verdicts.iter().all(|count| *count > 100),
        "clean, torn, corrupt, refused: {verdicts:?}"
    );
}
