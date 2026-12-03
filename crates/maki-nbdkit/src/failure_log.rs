//! The rate limit of the plugin's and the adapter's diagnostic lines.

use std::time::{Duration, Instant};

use parking_lot::Mutex;

/// Rate limit for diagnostic lines: at most one per second for each key,
/// each reporting how many lines of that key were suppressed since the
/// previous one. A key has its own window, so a flood of one failure never
/// hides another (a read of a corrupt slot among writes refused for space).
/// Keys come from fixed sets (operation, errno, cause), so the table stays
/// small.
pub(crate) struct FailureLog<K> {
    state: Mutex<Vec<(K, Instant, u64)>>,
}

impl<K: PartialEq> FailureLog<K> {
    pub(crate) const fn new() -> Self {
        Self {
            state: Mutex::new(Vec::new()),
        }
    }

    /// `Some(suppressed)` when a line for `key` may be written at `now`.
    pub(crate) fn admit(&self, key: K, now: Instant) -> Option<u64> {
        let mut state = self.state.lock();
        match state.iter_mut().find(|(known, _, _)| *known == key) {
            Some((_, last, suppressed))
                if now.saturating_duration_since(*last) < Duration::from_secs(1) =>
            {
                *suppressed += 1;
                None
            }
            Some((_, last, suppressed)) => {
                *last = now;
                Some(std::mem::take(suppressed))
            }
            None => {
                state.push((key, now, 0));
                Some(0)
            }
        }
    }
}
