//! The seeds a randomized release gate runs.
//!
//! A gate runs a fixed number of seeds from a base, which is 0 unless
//! `MAKI_SWEEP_SEED_BASE` names another. The default keeps pull requests and
//! the measured coverage floors on the committed seeds; the scheduled
//! `nightly-gates` run sets a base of its own, so that each night explores
//! seeds no earlier run has. A failing seed is printed whole: setting the
//! base to it runs that seed first.

use std::ffi::OsStr;
use std::ops::Range;

/// The environment variable that moves every gate's seeds.
pub const BASE_VAR: &str = "MAKI_SWEEP_SEED_BASE";

/// The base `value` names: 0 when unset or empty, otherwise a decimal `u64`.
pub fn parse_base(value: Option<&OsStr>) -> Result<u64, String> {
    let Some(value) = value else {
        return Ok(0);
    };
    let text = value
        .to_str()
        .ok_or_else(|| format!("{BASE_VAR} is not valid UTF-8: {value:?}"))?
        .trim();
    if text.is_empty() {
        return Ok(0);
    }
    text.parse::<u64>()
        .map_err(|error| format!("{BASE_VAR}={text:?} is not a seed: {error}"))
}

/// `count` seeds from `base`.
pub fn range(base: u64, count: u64) -> Result<Range<u64>, String> {
    let end = base
        .checked_add(count)
        .ok_or_else(|| format!("{BASE_VAR}={base} leaves no room for {count} seeds"))?;
    Ok(base..end)
}

/// The base this process runs its gates from. An unusable value fails the
/// test rather than falling back to the committed seeds unnoticed.
pub fn base() -> u64 {
    parse_base(std::env::var_os(BASE_VAR).as_deref()).unwrap_or_else(|error| panic!("{error}"))
}

/// The `count` seeds a gate runs. The range is printed to the test's
/// captured output, which libtest shows when the test fails, and so is the
/// seed that was running when the test panicked, also in an `unwrap` whose
/// message does not name it.
pub fn gate(count: u64) -> Seeds {
    let seeds = range(base(), count).unwrap_or_else(|error| panic!("{error}"));
    eprintln!("{BASE_VAR}={}: seeds {seeds:?}", seeds.start);
    Seeds {
        seeds,
        current: None,
    }
}

/// The seeds of a gate, in order. Dropped while its thread panics, as a
/// `for` loop drops it when its body panics, it prints the seed it yielded
/// last.
#[derive(Debug)]
pub struct Seeds {
    seeds: Range<u64>,
    current: Option<u64>,
}

impl Seeds {
    /// The first seed.
    pub fn start(&self) -> u64 {
        self.seeds.start
    }

    /// The seed yielded last, while the range is not exhausted.
    pub fn current(&self) -> Option<u64> {
        self.current
    }
}

impl Iterator for Seeds {
    type Item = u64;

    fn next(&mut self) -> Option<u64> {
        self.current = self.seeds.next();
        self.current
    }
}

impl Drop for Seeds {
    fn drop(&mut self) {
        match self.current {
            Some(seed) if std::thread::panicking() => {
                eprintln!("seed {seed} failed (the base that runs it first: {BASE_VAR}={seed})");
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unset_or_empty_base_is_the_committed_seeds() {
        assert_eq!(parse_base(None), Ok(0));
        assert_eq!(parse_base(Some(OsStr::new(""))), Ok(0));
        assert_eq!(parse_base(Some(OsStr::new("  "))), Ok(0));
    }

    #[test]
    fn a_base_is_a_decimal_seed() {
        assert_eq!(parse_base(Some(OsStr::new("26838"))), Ok(26838));
        assert_eq!(parse_base(Some(OsStr::new(" 7000000\n"))), Ok(7_000_000));
        assert_eq!(
            parse_base(Some(OsStr::new("18446744073709551615"))),
            Ok(u64::MAX)
        );
    }

    #[test]
    fn an_unusable_base_is_refused_not_read_as_zero() {
        for value in ["-1", "0x10", "1e6", "seed", "18446744073709551616"] {
            let error = parse_base(Some(OsStr::new(value))).unwrap_err();
            assert!(error.contains(BASE_VAR), "{value}: {error}");
        }
    }

    #[test]
    fn a_gate_runs_its_count_of_seeds_from_the_base() {
        assert_eq!(range(0, 1500), Ok(0..1500));
        assert_eq!(range(26_000, 800), Ok(26_000..26_800));
        assert_eq!(range(u64::MAX - 4, 4), Ok(u64::MAX - 4..u64::MAX));
        assert!(range(u64::MAX - 4, 5).unwrap_err().contains(BASE_VAR));
    }

    #[test]
    fn a_gate_remembers_the_seed_it_is_running() {
        let mut seeds = Seeds {
            seeds: 7..9,
            current: None,
        };
        assert_eq!(seeds.start(), 7);
        assert_eq!(seeds.current(), None);
        assert_eq!(seeds.next(), Some(7));
        assert_eq!(seeds.current(), Some(7));
        assert_eq!(seeds.next(), Some(8));
        assert_eq!(seeds.current(), Some(8));
        assert_eq!(seeds.next(), None);
        assert_eq!(seeds.current(), None);
    }

    #[test]
    fn a_gate_dropped_by_a_panic_does_not_panic_again() {
        let caught = std::panic::catch_unwind(|| {
            for seed in (Seeds {
                seeds: 3..6,
                current: None,
            }) {
                assert!(seed < 4, "seed {seed}");
            }
        });
        let payload = caught.unwrap_err();
        assert_eq!(
            payload.downcast_ref::<String>().map(String::as_str),
            Some("seed 4")
        );
    }
}
