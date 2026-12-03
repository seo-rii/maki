//! Ciphertext overlay: journal records not yet checkpointed (SPEC §23).
//!
//! Per unit we keep the *latest* version (serves reads) and, separately, the
//! latest *durable* version (what a checkpoint may apply). Keeping the
//! durable version is what makes `checkpoint_sequence = durable_sequence` safe
//! when a newer, still-volatile overwrite of the same unit exists: without
//! it, deleting the journal segment holding the durable version would lose
//! the only crash-safe copy of that unit. An unchanged latest/durable pair
//! shares its immutable ciphertext, as do internal checkpoint snapshots.

use std::collections::{btree_map::Entry, BTreeMap};
use std::sync::Arc;

#[derive(Debug, Clone, Default)]
pub struct OverlayVersion {
    pub sequence: u64,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug)]
struct UnitOverlay {
    latest: Arc<OverlayVersion>,
    durable: Option<Arc<OverlayVersion>>,
}

#[derive(Default)]
pub struct Overlay {
    units: BTreeMap<u64, UnitOverlay>,
    /// sequence -> unit, promoted (moved into `durable`) once the journal
    /// reports the sequence durable. Processed strictly in sequence order.
    // An overwritten version remains here only if it might still become durable.
    pending_promotion: BTreeMap<u64, (u64, Option<Arc<OverlayVersion>>)>,
    bytes: u64,
    /// Sum of every unit's *latest* version length. Every unit eventually
    /// holds a durable copy equal to its latest version, so `2 * latest_bytes`
    /// is the overlay's eventual charge; admission bounds that projection
    /// (R4-005) so promotions cannot carry `bytes` past the limit.
    latest_bytes: u64,
    /// Highest durable boundary ever promoted to (debug sanitizer input).
    durable_boundary: u64,
    /// Pending versions dropped by [`Self::publish_after_barrier`]: sequence
    /// -> (unit, the sequence that replaced it). Such a version must never
    /// become durable without its successor (debug sanitizer input).
    #[cfg(debug_assertions)]
    dropped: BTreeMap<u64, (u64, u64)>,
    #[cfg(debug_assertions)]
    sanitizer_ticks: u64,
}

impl Overlay {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.units.len()
    }

    pub fn is_empty(&self) -> bool {
        self.units.is_empty()
    }

    /// Logical ciphertext charge (latest, durable and retained intermediate versions), counting a shared
    /// version twice. This preserves conservative admission accounting;
    /// it is not a measurement of physical allocations or process RSS.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Sum of the latest versions' ciphertext lengths (see `latest_bytes`).
    pub fn latest_bytes(&self) -> u64 {
        self.latest_bytes
    }

    /// Highest durable sequence promoted to so far.
    pub(crate) fn durable_boundary(&self) -> u64 {
        self.durable_boundary
    }

    /// Lowest unit currently held in the overlay.
    pub fn first_unit(&self) -> Option<u64> {
        self.units.keys().next().copied()
    }

    /// Lowest unit whose latest version carries ciphertext rather than a v3
    /// discard tombstone.
    pub(crate) fn first_nonempty_unit(&self) -> Option<u64> {
        self.units
            .iter()
            .find_map(|(unit, entry)| (!entry.latest.ciphertext.is_empty()).then_some(*unit))
    }

    /// (oldest, newest) latest-version sequence across all units. O(units).
    pub fn sequence_bounds(&self) -> Option<(u64, u64)> {
        self.units
            .values()
            .map(|e| e.latest.sequence)
            .fold(None, |acc, s| match acc {
                None => Some((s, s)),
                Some((lo, hi)) => Some((lo.min(s), hi.max(s))),
            })
    }

    /// Publish a freshly journaled version (after successful append).
    pub fn publish(&mut self, unit: u64, sequence: u64, ciphertext: Vec<u8>) {
        self.publish_version(unit, sequence, ciphertext, true);
    }

    /// The journal has already promoted every older write that can become durable
    /// without the new one. An overwritten volatile version can be dropped.
    /// Debug builds check at every promotion that no dropped version
    /// becomes durable without the version that replaced it.
    pub(crate) fn publish_after_barrier(&mut self, unit: u64, sequence: u64, ciphertext: Vec<u8>) {
        self.publish_version(unit, sequence, ciphertext, false);
    }

    fn publish_version(&mut self, unit: u64, sequence: u64, ciphertext: Vec<u8>, retain: bool) {
        self.bytes += ciphertext.len() as u64;
        self.latest_bytes += ciphertext.len() as u64;
        let latest = Arc::new(OverlayVersion {
            sequence,
            ciphertext,
        });
        match self.units.entry(unit) {
            Entry::Vacant(entry) => {
                entry.insert(UnitOverlay {
                    latest,
                    durable: None,
                });
            }
            Entry::Occupied(mut entry) => {
                let entry = entry.get_mut();
                let old_len = entry.latest.ciphertext.len() as u64;
                self.latest_bytes -= old_len;
                let old = std::mem::replace(&mut entry.latest, latest);
                if let Some((_, version)) = self
                    .pending_promotion
                    .get_mut(&old.sequence)
                    .filter(|_| retain)
                {
                    *version = Some(old);
                } else {
                    let _dropped = self.pending_promotion.remove(&old.sequence);
                    #[cfg(debug_assertions)]
                    if _dropped.is_some() {
                        self.dropped.insert(old.sequence, (unit, sequence));
                    }
                    self.bytes -= old_len;
                }
            }
        }
        self.pending_promotion.insert(sequence, (unit, None));
        self.sanitize();
    }

    /// Latest version for reads.
    pub fn get(&self, unit: u64) -> Option<&OverlayVersion> {
        self.units.get(&unit).map(|e| e.latest.as_ref())
    }

    /// Whether any unit of `units` has a version, a tombstone included.
    pub fn holds_any(&self, units: std::ops::Range<u64>) -> bool {
        self.units.range(units).next().is_some()
    }

    /// Advance the durable boundary: versions with sequence <=
    /// `durable_sequence` become checkpointable.
    pub fn promote(&mut self, durable_sequence: u64) {
        self.check_dropped(durable_sequence);
        self.durable_boundary = self.durable_boundary.max(durable_sequence);
        while let Some(entry) = self.pending_promotion.first_entry() {
            if *entry.key() > durable_sequence {
                break;
            }
            let (_, (unit, superseded)) = entry.remove_entry();
            let entry = self.units.get_mut(&unit).expect("pending unit exists");
            let version = if let Some(version) = superseded {
                // Transfer the existing charge from pending to durable.
                version
            } else {
                self.bytes += entry.latest.ciphertext.len() as u64;
                Arc::clone(&entry.latest)
            };
            if let Some(old) = entry.durable.replace(version) {
                self.bytes -= old.ciphertext.len() as u64;
            }
        }
        self.sanitize();
    }

    /// A version dropped unpromoted (see [`Self::publish_after_barrier`]) is
    /// lost if the boundary covers it but not the version that replaced it:
    /// it was the unit's only checkpointable copy of a durable write (M-002).
    /// Following each dropped version to its successor checks a chain of
    /// them link by link.
    #[cfg(debug_assertions)]
    fn check_dropped(&mut self, durable_sequence: u64) {
        while let Some(entry) = self.dropped.first_entry() {
            if *entry.key() > durable_sequence {
                break;
            }
            let (sequence, (unit, successor)) = entry.remove_entry();
            assert!(
                successor <= durable_sequence,
                "overlay sanitizer: unit {unit} version {sequence} was dropped for version \
                 {successor}, but the durable boundary {durable_sequence} covers it and not its \
                 successor"
            );
        }
    }

    #[cfg(not(debug_assertions))]
    #[inline(always)]
    fn check_dropped(&mut self, _durable_sequence: u64) {}

    /// Independently owned durable versions eligible for a checkpoint at
    /// `durable_sequence`. Mutating these copies cannot change the overlay.
    pub fn collect_durable(&self, durable_sequence: u64) -> Vec<(u64, OverlayVersion)> {
        self.units
            .iter()
            .filter_map(|(unit, e)| {
                e.durable
                    .as_ref()
                    .filter(|d| d.sequence <= durable_sequence)
                    .map(|d| (*unit, d.as_ref().clone()))
            })
            .collect()
    }

    /// Keep checkpoint inputs alive across overlay changes without copying
    /// ciphertext. Publication replaces versions; it never mutates them.
    pub(crate) fn collect_durable_shared(
        &self,
        durable_sequence: u64,
    ) -> Vec<(u64, Arc<OverlayVersion>)> {
        self.units
            .iter()
            .filter_map(|(unit, e)| {
                e.durable
                    .as_ref()
                    .filter(|d| d.sequence <= durable_sequence)
                    .map(|d| (*unit, Arc::clone(d)))
            })
            .collect()
    }

    /// Retire state covered by a completed checkpoint.
    pub fn retire(&mut self, checkpoint_sequence: u64) {
        let mut remove = Vec::new();
        for (unit, entry) in self.units.iter_mut() {
            if entry
                .durable
                .as_ref()
                .map(|d| d.sequence <= checkpoint_sequence)
                .unwrap_or(false)
            {
                if let Some(d) = entry.durable.take() {
                    self.bytes = self.bytes.saturating_sub(d.ciphertext.len() as u64);
                }
            }
            if entry.latest.sequence <= checkpoint_sequence {
                self.bytes = self
                    .bytes
                    .saturating_sub(entry.latest.ciphertext.len() as u64);
                self.latest_bytes = self
                    .latest_bytes
                    .saturating_sub(entry.latest.ciphertext.len() as u64);
                remove.push(*unit);
            }
        }
        for unit in remove {
            self.units.remove(&unit);
        }
        self.pending_promotion.retain(|seq, (_, superseded)| {
            if *seq > checkpoint_sequence {
                return true;
            }
            if let Some(version) = superseded {
                self.bytes -= version.ciphertext.len() as u64;
            }
            false
        });
        self.sanitize();
    }

    /// Debug-build sanitizer, run after every mutation. Cheap invariants
    /// always; the full O(n) audit on small overlays and periodically on
    /// large ones so debug stress tests stay quadratic-free.
    #[cfg(debug_assertions)]
    fn sanitize(&mut self) {
        self.sanitizer_ticks += 1;
        if self.units.len() > 4096 && !self.sanitizer_ticks.is_multiple_of(256) {
            return;
        }
        self.check_invariants();
    }

    #[cfg(not(debug_assertions))]
    #[inline(always)]
    fn sanitize(&mut self) {}

    /// Structural invariants of the overlay (SPEC §23). Panics on violation.
    ///
    /// * `bytes` equals the size of every live version (latest, durable and retained intermediate versions).
    /// * A unit's durable version never leads its latest version, and an
    ///   equal sequence means identical bytes.
    /// * Every latest version at or below the promoted boundary has been promoted:
    ///   a latest version below the boundary *is* the durable version.
    /// * Durable versions never exceed the boundary.
    /// * Pending promotions are all above the boundary and name a unit
    ///   whose latest sequence is at least the pending one.
    pub fn check_invariants(&self) {
        let mut expected = 0u64;
        let mut expected_latest = 0u64;
        for (unit, e) in &self.units {
            assert!(
                e.latest.sequence != 0,
                "overlay sanitizer: unit {unit} has no latest version"
            );
            expected += e.latest.ciphertext.len() as u64;
            expected_latest += e.latest.ciphertext.len() as u64;
            if let Some(d) = &e.durable {
                expected += d.ciphertext.len() as u64;
                assert!(
                    d.sequence <= e.latest.sequence,
                    "overlay sanitizer: unit {unit} durable {} > latest {}",
                    d.sequence,
                    e.latest.sequence
                );
                assert!(
                    d.sequence <= self.durable_boundary,
                    "overlay sanitizer: unit {unit} durable {} above boundary {}",
                    d.sequence,
                    self.durable_boundary
                );
                if d.sequence == e.latest.sequence {
                    assert!(
                        d.ciphertext == e.latest.ciphertext,
                        "overlay sanitizer: unit {unit} same sequence, different bytes"
                    );
                }
            }
            if e.latest.sequence <= self.durable_boundary {
                assert!(
                    e.durable
                        .as_ref()
                        .map(|d| d.sequence == e.latest.sequence)
                        .unwrap_or(false),
                    "overlay sanitizer: unit {unit} latest {} <= boundary {} but not promoted",
                    e.latest.sequence,
                    self.durable_boundary
                );
            }
        }
        assert_eq!(
            self.latest_bytes, expected_latest,
            "overlay sanitizer: latest-byte accounting drifted"
        );
        for (seq, (unit, superseded)) in &self.pending_promotion {
            if let Some(version) = superseded {
                assert_eq!(*seq, version.sequence);
                expected += version.ciphertext.len() as u64;
            }
            assert!(
                *seq > self.durable_boundary,
                "overlay sanitizer: pending {seq} at or below boundary {}",
                self.durable_boundary
            );
            let latest = self
                .units
                .get(unit)
                .map(|e| e.latest.sequence)
                .unwrap_or_else(|| {
                    panic!("overlay sanitizer: pending {seq} names missing unit {unit}")
                });
            assert!(
                latest >= *seq,
                "overlay sanitizer: pending {seq} newer than unit {unit} latest {latest}"
            );
        }
        assert_eq!(
            self.bytes, expected,
            "overlay sanitizer: byte accounting drifted"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::Overlay;
    use std::sync::Arc;

    #[test]
    fn delayed_promotion_preserves_each_intermediate_boundary() {
        let mut overlay = Overlay::new();
        for sequence in 1..=3 {
            overlay.publish(0, sequence, vec![sequence as u8]);
        }
        assert_eq!(overlay.bytes(), 3);
        for sequence in 1..=3 {
            overlay.promote(sequence);
            let durable = overlay.collect_durable(sequence);
            assert_eq!(durable[0].1.ciphertext, [sequence as u8]);
            assert_eq!(overlay.get(0).unwrap().ciphertext, [3]);
            overlay.retire(sequence);
        }
        assert_eq!(overlay.bytes(), 0);
    }

    #[test]
    fn shared_checkpoint_snapshot_survives_overwrite_promotion_and_retirement() {
        let mut overlay = Overlay::new();
        overlay.publish(4, 1, vec![0xa1; 512]);
        overlay.promote(1);
        let old = overlay.collect_durable_shared(1);
        assert!(Arc::ptr_eq(&old[0].1, &overlay.units[&4].latest));
        overlay.publish(4, 2, vec![0xb2; 512]);
        assert!(!Arc::ptr_eq(&old[0].1, &overlay.units[&4].latest));
        assert!(Arc::ptr_eq(
            &old[0].1,
            &overlay.collect_durable_shared(1)[0].1
        ));
        overlay.promote(2);
        assert!(overlay.collect_durable_shared(1).is_empty());
        let latest = overlay.collect_durable_shared(2);
        assert!(Arc::ptr_eq(&latest[0].1, &overlay.units[&4].latest));
        assert!(!Arc::ptr_eq(&old[0].1, &latest[0].1));
        overlay.retire(2);
        assert!(overlay.is_empty());
        assert_eq!(old[0].1.sequence, 1);
        assert_eq!(old[0].1.ciphertext, vec![0xa1; 512]);
        assert_eq!(latest[0].1.sequence, 2);
        assert_eq!(latest[0].1.ciphertext, vec![0xb2; 512]);
    }

    /// A version published over an unpromoted one without retaining it may
    /// only be dropped if it never becomes durable without its successor:
    /// a boundary that lands between the two leaves no checkpointable copy
    /// of a durable write (M-002). Debug builds catch it in the overlay.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "overlay sanitizer: unit 0 version 5 was dropped")]
    fn a_boundary_between_a_dropped_version_and_its_successor_panics() {
        let mut overlay = Overlay::new();
        overlay.publish_after_barrier(0, 5, vec![5; 8]);
        overlay.publish_after_barrier(0, 6, vec![6; 8]);
        overlay.promote(5);
    }

    /// The same chain through an intermediate dropped version.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "overlay sanitizer: unit 2 version 6 was dropped")]
    fn a_dropped_chain_is_checked_link_by_link() {
        let mut overlay = Overlay::new();
        overlay.publish_after_barrier(2, 5, vec![5; 8]);
        overlay.publish_after_barrier(2, 6, vec![6; 8]);
        overlay.publish_after_barrier(2, 7, vec![7; 8]);
        overlay.promote(6);
    }

    #[test]
    fn a_dropped_version_whose_successor_becomes_durable_with_it_is_fine() {
        let mut overlay = Overlay::new();
        overlay.publish_after_barrier(0, 5, vec![5; 8]);
        overlay.publish_after_barrier(0, 6, vec![6; 8]);
        overlay.publish_after_barrier(1, 7, vec![7; 8]);
        overlay.promote(6);
        let durable = overlay.collect_durable(6);
        assert_eq!(durable.len(), 1);
        assert_eq!(durable[0].0, 0);
        assert_eq!(durable[0].1.sequence, 6);
        // A lower boundary than one already promoted to changes nothing.
        let bytes = overlay.bytes();
        overlay.promote(3);
        assert_eq!(overlay.durable_boundary(), 6);
        assert_eq!(overlay.bytes(), bytes);
        assert_eq!(overlay.collect_durable(6).len(), 1);
        overlay.promote(7);
        overlay.retire(7);
        assert!(overlay.is_empty());
        assert_eq!(overlay.bytes(), 0);
    }

    #[test]
    fn first_nonempty_skips_an_earlier_tombstone() {
        let mut overlay = Overlay::new();
        overlay.publish(1, 1, Vec::new());
        overlay.publish(3, 2, vec![7; 8]);
        assert_eq!(overlay.first_nonempty_unit(), Some(3));
    }
}
