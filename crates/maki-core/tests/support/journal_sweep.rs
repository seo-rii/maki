//! Scaffolding shared by the randomized power-loss sweeps
//! (`review_r3b_durability.rs` and `review_trim_power_loss.rs`): the journal
//! segment each seed runs with, the journal coverage a sweep is held to, the
//! sync-fault hook and the unit images. The oracle itself is
//! `maki_test_support::ReferenceBlockModel`.
//!
//! Each sweep keeps the geometry, the superblock and the attach options of
//! its own; what is here takes the unit size where it depends on it.

use std::io;
use std::sync::Arc;

use parking_lot::Mutex;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use maki_backing::Backing;
use maki_core::volume::VolumeOptions;
use maki_format::journal::{RECORD_HEADER_SIZE, SEGMENT_HEADER_SIZE};
use maki_format::layout;
use maki_test_support::crash_backing::{FaultHook, FaultOp};
use maki_test_support::CrashableBacking;

/// A journal segment that holds `records` records of a `unit`-sized write.
pub fn segment_bytes(unit: u32, records: u64) -> u64 {
    let record = RECORD_HEADER_SIZE as u64 + unit as u64 + 8;
    SEGMENT_HEADER_SIZE as u64 + records * record
}

/// The journal segment a seed's workloads run with.
///
/// A small segment makes a workload roll the journal constantly, not only
/// when a checkpoint is asked for. But a roll seals and syncs the segment it
/// leaves, so with a segment of three records no more than three are ever
/// appended and not yet synced. The default segment is never filled here:
/// its workloads never roll, and their unsynced tail grows to tens of
/// records, which is what a power loss has to cut and what a restart hands
/// to recovery from the page cache alone. A sweep needs both, so the seeds
/// take turns: no rolls and long tails, constant rolls and short tails, and
/// a segment of sixteen records that gives some of each.
pub fn segment_for(seed: u64, unit: u32) -> u64 {
    match seed % 3 {
        0 => VolumeOptions::default().journal_segment_size,
        1 => segment_bytes(unit, 3),
        _ => segment_bytes(unit, 16),
    }
}

/// Whether `segment_for` gives the seed a segment its workloads fill.
pub fn rolls_expected(seed: u64) -> bool {
    !seed.is_multiple_of(3)
}

/// A tail of more records than this, appended and not yet synced when the
/// workload ends, is a long one: more than the smallest segment can leave.
pub const LONG_TAIL: u64 = 3;

/// What a sweep's workloads did to the journal. A sweep that stops doing
/// either still passes, and proves much less, so the tests that run the
/// committed seeds hold their sweep to both.
#[derive(Clone, Copy, Debug, Default)]
pub struct JournalCoverage {
    /// Automatic rolls.
    pub rolls: u64,
    /// Workloads that ended in a power loss with a long unsynced tail.
    pub long_tail_power_losses: u64,
    /// Workloads that ended in a restart with a long unsynced tail.
    pub long_tail_restarts: u64,
    /// The longest unsynced tail a workload ended with, in records.
    pub longest_tail: u64,
}

impl JournalCoverage {
    /// Record how a workload ended: `tail` records appended and not synced.
    pub fn ended(&mut self, tail: u64, power_loss: bool) {
        if tail > LONG_TAIL {
            if power_loss {
                self.long_tail_power_losses += 1;
            } else {
                self.long_tail_restarts += 1;
            }
        }
        self.longest_tail = self.longest_tail.max(tail);
    }

    /// The sweep rolled the journal and ended workloads with long tails at
    /// least this often.
    pub fn assert_at_least(&self, rolls: u64, power_losses: u64, restarts: u64) {
        assert!(
            self.rolls >= rolls
                && self.long_tail_power_losses >= power_losses
                && self.long_tail_restarts >= restarts,
            "the sweep no longer covers what it is meant to: {self:?}; expected at least {rolls} \
             rolls, {power_losses} power losses and {restarts} restarts with more than \
             {LONG_TAIL} unsynced records"
        );
    }
}

impl std::ops::AddAssign for JournalCoverage {
    fn add_assign(&mut self, other: Self) {
        self.rolls += other.rolls;
        self.long_tail_power_losses += other.long_tail_power_losses;
        self.long_tail_restarts += other.long_tail_restarts;
        self.longest_tail = self.longest_tail.max(other.longest_tail);
    }
}

/// The highest journal segment index on the backing: the active segment's,
/// once a session has appended. A session numbers the segments it creates
/// consecutively and a checkpoint never deletes the active one, so the
/// difference between two readings within a session is the number of
/// automatic rolls in between.
pub fn newest_segment(backing: &CrashableBacking) -> Option<u64> {
    backing
        .list(layout::JOURNAL_DIR)
        .unwrap_or_default()
        .iter()
        .filter_map(|name| layout::parse_journal_segment(name))
        .max()
}

/// Fails `permille` of the data and directory syncs, drawn from `seed`, and
/// logs each injection in `faults` as `INJECTED <op>`. With `verbose`, also
/// logs every operation whose text contains it, or names a catalog or an
/// allocation map.
pub fn sync_fault_hook(
    seed: u64,
    permille: u32,
    faults: Arc<Mutex<Vec<String>>>,
    verbose: Option<&'static str>,
) -> FaultHook {
    let fault_rng = Mutex::new(StdRng::seed_from_u64(seed));
    Arc::new(move |op| {
        if let Some(needle) = verbose {
            let text = format!("{op:?}");
            if text.contains(needle) || text.contains("catalog") || text.contains("alloc") {
                faults.lock().push(format!("  op {text}"));
            }
        }
        match op {
            FaultOp::SyncData { .. } | FaultOp::SyncDir { .. }
                if fault_rng.lock().random_range(0..1000) < permille =>
            {
                faults.lock().push(format!("INJECTED {op:?}"));
                Some(io::Error::other("injected sync failure"))
            }
            _ => None,
        }
    })
}

/// `unit_bytes` of content unique to (unit, stamp), so a foreign or torn
/// value is distinguishable from any legitimate one.
pub fn image(unit_bytes: u32, unit: u64, stamp: u32) -> Vec<u8> {
    let mut v = vec![0u8; unit_bytes as usize];
    let seed = (unit as u32).wrapping_mul(0x9E37_79B1) ^ stamp.wrapping_mul(0x85EB_CA6B);
    // Repeat the complete identity in each 24-byte span. Use bits 1..=4
    // so the trim sweep can set bit 0 without losing any part of it.
    let mut identity = [0u8; 12];
    identity[..8].copy_from_slice(&unit.to_le_bytes());
    identity[8..].copy_from_slice(&stamp.to_le_bytes());
    for (i, b) in v.iter_mut().enumerate() {
        let byte = identity[(i / 2) % identity.len()];
        let nibble = (byte >> (4 * (i % 2))) & 0xf;
        let pattern = (seed.wrapping_add(i as u32).wrapping_mul(0x2545_F491) >> 24) as u8;
        *b = (pattern & 0xe1) | (nibble << 1);
    }
    v
}
