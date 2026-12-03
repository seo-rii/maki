//! `ReferenceBlockModel` — the durability oracle (SPEC §42).
//!
//! The model captures the *weakest allowed contract* of a crash-consistent
//! block store at crypto-unit granularity:
//!
//! - a unit never read/written is zeros,
//! - an acknowledged (non-FUA, non-flushed) write may, after a crash, surface
//!   as the new value, any earlier acknowledged-unflushed value, or the last
//!   durable value,
//! - after a successful FLUSH, everything acknowledged before it is durable,
//! - a FUA-successful write is durable,
//! - a write that returned an error may have landed: a live read may show it
//!   until a newer write to the unit is acknowledged, and a crash may surface
//!   it until a newer write to the unit is durable (TEST-005),
//! - nothing else may ever appear (no torn units, no fabricated data).
//!
//! A crash is declared with [`ReferenceBlockModel::crash`], which turns
//! every value a unit could hold into its possible durable state; each
//! observation is then settled with [`ReferenceBlockModel::crash_adopt`]. A
//! unit that is not adopted (it read as EIO, say) keeps all of them, so a
//! later FLUSH never promotes a write recovery may have dropped.

use std::collections::{HashMap, HashSet};

/// Returned when observed post-crash content is not in the allowed set.
#[derive(Debug, thiserror::Error)]
#[error("durability oracle violation at unit {unit}: {detail}")]
pub struct OracleViolation {
    pub unit: u64,
    pub detail: String,
}

pub struct ReferenceBlockModel {
    unit_size: usize,
    num_units: u64,
    /// Values a unit may durably hold; absent = zeros. More than one only
    /// for a unit not adopted after a crash and not written durably since.
    durable: HashMap<u64, Vec<Vec<u8>>>,
    /// Acknowledged-but-unflushed versions per unit, oldest first.
    pending: HashMap<u64, Vec<Vec<u8>>>,
    /// Failed writes a live read may show instead of the acknowledged
    /// value: those newer than the unit's last acknowledged write.
    failed_live: HashMap<u64, Vec<Vec<u8>>>,
    /// Failed writes a crash may surface: until a newer acknowledged write
    /// to the unit is durable.
    failed_crash: HashMap<u64, Vec<Vec<u8>>>,
    /// Units acknowledged after their last failed write but not yet
    /// durable: the next FLUSH retires their `failed_crash` values.
    superseded: HashSet<u64>,
    /// `crash` was declared and nothing was written or flushed since.
    crashed: bool,
}

impl ReferenceBlockModel {
    pub fn new(unit_size: usize, num_units: u64) -> Self {
        Self {
            unit_size,
            num_units,
            durable: HashMap::new(),
            pending: HashMap::new(),
            failed_live: HashMap::new(),
            failed_crash: HashMap::new(),
            superseded: HashSet::new(),
            crashed: false,
        }
    }

    pub fn unit_size(&self) -> usize {
        self.unit_size
    }

    pub fn num_units(&self) -> u64 {
        self.num_units
    }

    fn check_unit(&self, unit: u64, data: &[u8]) {
        assert!(unit < self.num_units, "unit {unit} out of range");
        assert_eq!(data.len(), self.unit_size, "unit-sized data required");
    }

    fn zeros(&self) -> Vec<u8> {
        vec![0u8; self.unit_size]
    }

    /// A write to `unit` was acknowledged: no failed write before it may
    /// show live any more, and once it is durable none may after a crash.
    fn acknowledged(&mut self, unit: u64, fua: bool) {
        self.crashed = false;
        self.failed_live.remove(&unit);
        if fua {
            self.failed_crash.remove(&unit);
            self.superseded.remove(&unit);
        } else if self.failed_crash.contains_key(&unit) {
            self.superseded.insert(unit);
        }
    }

    /// Acknowledge a normal write (volatile until FLUSH).
    pub fn write(&mut self, unit: u64, data: &[u8]) {
        self.check_unit(unit, data);
        self.pending.entry(unit).or_default().push(data.to_vec());
        self.acknowledged(unit, false);
    }

    /// Acknowledge a FUA write: durable immediately.
    pub fn write_fua(&mut self, unit: u64, data: &[u8]) {
        self.check_unit(unit, data);
        self.durable.insert(unit, vec![data.to_vec()]);
        self.pending.remove(&unit);
        self.acknowledged(unit, true);
    }

    /// A write (or trim, as the zeros it reads as) of `unit` returned an
    /// error. It may have been journaled and published, so it may surface,
    /// but only until a newer write supersedes it (TEST-005).
    pub fn write_failed(&mut self, unit: u64, data: &[u8]) {
        self.check_unit(unit, data);
        self.crashed = false;
        for set in [&mut self.failed_live, &mut self.failed_crash] {
            let set = set.entry(unit).or_default();
            if !set.iter().any(|value| value == data) {
                set.push(data.to_vec());
            }
        }
        self.superseded.remove(&unit);
    }

    /// Acknowledge a FLUSH: every acknowledged write becomes durable.
    pub fn flush(&mut self) {
        self.crashed = false;
        for (unit, versions) in self.pending.drain() {
            if let Some(last) = versions.into_iter().last() {
                self.durable.insert(unit, vec![last]);
            }
        }
        for unit in std::mem::take(&mut self.superseded) {
            self.failed_crash.remove(&unit);
        }
    }

    /// Current (pre-crash) view of a unit.
    ///
    /// Panics for a unit that was not adopted after the last crash and not
    /// written since: the model cannot tell which of its values it holds.
    pub fn read(&self, unit: u64) -> Vec<u8> {
        assert!(unit < self.num_units);
        if let Some(last) = self.pending.get(&unit).and_then(|versions| versions.last()) {
            return last.clone();
        }
        match self.durable.get(&unit).map(Vec::as_slice) {
            None => self.zeros(),
            Some([only]) => only.clone(),
            Some(_) => panic!(
                "unit {unit} was not adopted after the last crash: the model cannot tell its value"
            ),
        }
    }

    /// Whether a live read of `unit` may show `value`: the newest
    /// acknowledged write, or a failed write newer than it.
    pub fn live_may_show(&self, unit: u64, value: &[u8]) -> bool {
        self.read(unit) == value
            || self
                .failed_live
                .get(&unit)
                .is_some_and(|set| set.iter().any(|failed| failed == value))
    }

    /// Check a live read of `unit`. A failed write it shows behaves from
    /// then on like an acknowledged write that the next FLUSH makes durable.
    pub fn observe_live(&mut self, unit: u64, actual: &[u8]) -> Result<(), OracleViolation> {
        if unit >= self.num_units {
            return Err(OracleViolation {
                unit,
                detail: format!("unit outside volume of {} units", self.num_units),
            });
        }
        if self.read(unit) == actual {
            return Ok(());
        }
        if !self.live_may_show(unit, actual) {
            return Err(OracleViolation {
                unit,
                detail: format!(
                    "live read shows {}, neither the acknowledged value nor a failed write \
                     newer than it; observed-prefix={:02x?}",
                    summarize(actual),
                    &actual[..actual.len().min(8)]
                ),
            });
        }
        self.write(unit, actual);
        Ok(())
    }

    /// All values this unit may legally hold immediately after a crash.
    pub fn allowed_after_crash(&self, unit: u64) -> Vec<Vec<u8>> {
        if unit >= self.num_units {
            return Vec::new();
        }
        let mut out = self
            .durable
            .get(&unit)
            .cloned()
            .unwrap_or_else(|| vec![self.zeros()]);
        let later = [&self.pending, &self.failed_crash]
            .into_iter()
            .filter_map(|map| map.get(&unit))
            .flatten();
        for v in later {
            if !out.contains(v) {
                out.push(v.clone());
            }
        }
        out
    }

    /// Declare a crash (power loss or restart). Every value a unit may hold
    /// becomes one of its possible durable values, until `crash_adopt`
    /// settles it or a durable write replaces it. Call it before adopting
    /// the units' observations.
    pub fn crash(&mut self) {
        let units: HashSet<u64> = self
            .pending
            .keys()
            .chain(self.failed_crash.keys())
            .copied()
            .collect();
        for unit in units {
            let possible = self.allowed_after_crash(unit);
            self.durable.insert(unit, possible);
        }
        self.pending.clear();
        self.failed_live.clear();
        self.failed_crash.clear();
        self.superseded.clear();
        self.crashed = true;
    }

    /// Check the observed post-crash content of `unit` against the allowed
    /// set, then adopt it as the new durable state. On a violation nothing
    /// changes. Panics unless `crash` was declared and nothing was written
    /// or flushed since.
    pub fn crash_adopt(&mut self, unit: u64, actual: &[u8]) -> Result<(), OracleViolation> {
        if unit >= self.num_units {
            return Err(OracleViolation {
                unit,
                detail: format!("unit outside volume of {} units", self.num_units),
            });
        }
        self.require_crash();
        let allowed = match self.durable.get(&unit) {
            Some(possible) => possible.iter().any(|value| value == actual),
            None => actual.len() == self.unit_size && actual.iter().all(|&byte| byte == 0),
        };
        if !allowed {
            return Err(OracleViolation {
                unit,
                detail: format!(
                    "observed {} matches no durable, pending or failed value; \
                     observed-prefix={:02x?}",
                    summarize(actual),
                    &actual[..actual.len().min(8)]
                ),
            });
        }
        self.durable.insert(unit, vec![actual.to_vec()]);
        Ok(())
    }

    /// Adopt an observation that `crash_adopt` rejected, for a caller that
    /// explains it by damage it injected itself. Panics like `crash_adopt`.
    pub fn crash_adopt_explained(&mut self, unit: u64, actual: &[u8]) {
        self.check_unit(unit, actual);
        self.require_crash();
        self.durable.insert(unit, vec![actual.to_vec()]);
    }

    fn require_crash(&self) {
        assert!(
            self.crashed,
            "adopt post-crash content only after crash() and before the next write or flush"
        );
    }
}

fn summarize(v: &[u8]) -> String {
    format!("[{} bytes, first={:?}]", v.len(), v.first())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observations_outside_the_volume_are_never_legal() {
        for count in [0, 1] {
            let mut model = ReferenceBlockModel::new(4, count);
            model.crash();
            for invalid in [count, u64::MAX] {
                assert!(model.allowed_after_crash(invalid).is_empty());
                assert_eq!(
                    model.crash_adopt(invalid, &[0; 4]).unwrap_err().unit,
                    invalid
                );
                assert!(!model.durable.contains_key(&invalid));
            }
        }
    }

    /// TEST-005: a failed write stops being an acceptable outcome once a
    /// newer write to the unit is acknowledged (live) or durable (after a
    /// crash), and stays one while no newer write is.
    #[test]
    fn a_superseded_failed_write_is_no_longer_an_acceptable_outcome() {
        let (failed, newer, acked) = ([1u8; 4], [2u8; 4], [3u8; 4]);

        let mut model = ReferenceBlockModel::new(4, 8);
        model.write_failed(7, &failed);
        assert!(model.live_may_show(7, &failed));
        assert!(model.allowed_after_crash(7).contains(&failed.to_vec()));
        model.write(7, &acked);
        assert!(
            !model.live_may_show(7, &failed),
            "live view showed a stale write"
        );
        assert!(
            model.allowed_after_crash(7).contains(&failed.to_vec()),
            "the newer write is not durable yet"
        );
        model.flush();
        assert!(
            !model.allowed_after_crash(7).contains(&failed.to_vec()),
            "a FLUSH made the newer write durable"
        );

        let mut model = ReferenceBlockModel::new(4, 8);
        model.write_failed(7, &failed);
        model.write_fua(7, &acked);
        assert!(
            !model.allowed_after_crash(7).contains(&failed.to_vec()),
            "a FUA write is durable at once"
        );

        let mut model = ReferenceBlockModel::new(4, 8);
        model.write_failed(7, &failed);
        model.write(7, &acked);
        model.write_failed(7, &newer);
        model.flush();
        let allowed = model.allowed_after_crash(7);
        assert!(
            allowed.contains(&failed.to_vec()) && allowed.contains(&newer.to_vec()),
            "a failed write after the acknowledged one keeps both possible"
        );

        // A failed write that is not superseded survives a FLUSH and is
        // adopted like any other allowed value.
        let mut model = ReferenceBlockModel::new(4, 8);
        model.write(7, &acked);
        model.flush();
        model.write_failed(7, &failed);
        model.flush();
        model.crash();
        model.crash_adopt(7, &failed).unwrap();
        assert_eq!(model.read(7), failed);
        assert_eq!(model.allowed_after_crash(7), vec![failed.to_vec()]);
    }

    /// A live read may show a failed write newer than the acknowledged
    /// value; from then on it is an acknowledged (unflushed) write.
    #[test]
    fn a_live_failed_write_is_adopted_as_acknowledged() {
        let (old, failed) = ([1u8; 4], [2u8; 4]);
        let mut model = ReferenceBlockModel::new(4, 1);
        model.write_fua(0, &old);
        assert!(model.observe_live(0, &failed).is_err());
        model.write_failed(0, &failed);
        model.observe_live(0, &old).unwrap();
        model.observe_live(0, &failed).unwrap();
        assert_eq!(model.read(0), failed);
        assert_eq!(
            model.allowed_after_crash(0),
            vec![old.to_vec(), failed.to_vec()]
        );
        model.flush();
        assert_eq!(model.allowed_after_crash(0), vec![failed.to_vec()]);
    }

    /// A unit not adopted after a crash (it read as EIO, say) keeps every
    /// value it could hold: a later FLUSH must not promote its pre-crash
    /// unflushed write, which recovery may have dropped, to the durable one.
    #[test]
    fn a_flush_after_a_crash_does_not_promote_an_unadopted_units_old_writes() {
        let (durable, pending) = ([1u8; 4], [2u8; 4]);
        let mut model = ReferenceBlockModel::new(4, 2);
        model.write_fua(0, &durable);
        model.write(0, &pending);
        model.crash();
        model.crash_adopt(1, &[0; 4]).unwrap();
        model.flush();
        model.crash();
        model.crash_adopt(0, &durable).unwrap();

        let mut model = ReferenceBlockModel::new(4, 1);
        model.write_fua(0, &durable);
        model.write_failed(0, &pending);
        model.crash();
        model.flush();
        model.crash();
        assert_eq!(
            model.allowed_after_crash(0),
            vec![durable.to_vec(), pending.to_vec()]
        );
        // Its value is unknown until it is adopted or written again.
        let newer = [3u8; 4];
        model.write(0, &newer);
        assert_eq!(model.read(0), newer);
        model.flush();
        assert_eq!(model.allowed_after_crash(0), vec![newer.to_vec()]);
    }

    #[test]
    #[should_panic(expected = "not adopted after the last crash")]
    fn an_unadopted_unit_has_no_known_value() {
        let mut model = ReferenceBlockModel::new(4, 1);
        model.write(0, &[1; 4]);
        model.crash();
        model.read(0);
    }

    #[test]
    #[should_panic(expected = "crash()")]
    fn adoption_requires_a_declared_crash() {
        let mut model = ReferenceBlockModel::new(4, 1);
        model.write(0, &[1; 4]);
        let _ = model.crash_adopt(0, &[1; 4]);
    }

    #[test]
    #[should_panic(expected = "crash()")]
    fn a_mutation_ends_the_crash_boundary() {
        let mut model = ReferenceBlockModel::new(4, 1);
        model.crash();
        model.write(0, &[1; 4]);
        let _ = model.crash_adopt(0, &[1; 4]);
    }

    /// An observation the oracle rejected can be adopted when the caller
    /// explains it (damage it injected itself); the rejection kept history.
    #[test]
    fn an_explained_observation_is_adopted() {
        let mut model = ReferenceBlockModel::new(4, 1);
        model.write_fua(0, &[1; 4]);
        model.crash();
        assert!(model.crash_adopt(0, &[9; 4]).is_err());
        model.crash_adopt_explained(0, &[9; 4]);
        assert_eq!(model.read(0), vec![9; 4]);
    }

    #[test]
    fn adoption_checks_borrowed_history_and_preserves_it_on_rejection() {
        let mut model = ReferenceBlockModel::new(4, 1);
        model.crash();
        assert!(model.crash_adopt(0, &[0; 3]).is_err());
        model.crash_adopt(0, &[0; 4]).unwrap();
        model.write_fua(0, &[1; 4]);
        for byte in [2, 2, 3] {
            model.write(0, &[byte; 4]);
        }
        model.crash();
        assert!(model.crash_adopt(0, &[0; 4]).is_err());
        model.crash_adopt(0, &[2; 4]).unwrap();
        assert_eq!(model.allowed_after_crash(0), vec![vec![2; 4]]);
    }
}
