//! Per-endpoint circuit breaker (SPEC §33):
//! `CLOSED → OPEN → HALF_OPEN → CLOSED/OPEN`, open interval doubling up to
//! `open_max`.

use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;

use crate::clock::Clock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug, Clone)]
pub struct BreakerConfig {
    pub failure_threshold: u32,
    pub open_initial: Duration,
    pub open_max: Duration,
    pub half_open_max_requests: u32,
    pub success_threshold: u32,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 8,
            open_initial: Duration::from_secs(1),
            open_max: Duration::from_secs(30),
            half_open_max_requests: 2,
            success_threshold: 2,
        }
    }
}

struct Inner {
    state: CircuitState,
    consecutive_failures: u32,
    open_until: Duration,
    open_duration: Duration,
    generation: u64,
    half_open_inflight: u32,
    half_open_successes: u32,
    legacy_admission: Option<u64>,
    /// How many times the circuit has opened.
    opened: u64,
}

pub struct CircuitBreaker {
    config: BreakerConfig,
    clock: Arc<dyn Clock>,
    inner: Mutex<Inner>,
}

/// The verdict an admission reports when its operation completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Success,
    /// One failure towards `failure_threshold`.
    Failure,
    /// The endpoint itself is unusable (`ErrorClass::EndpointFatal`): open
    /// the circuit now rather than after `failure_threshold` attempts.
    EndpointFatal,
}

/// A change of state that an admission's verdict caused, for the caller to
/// report: the breaker does not know the endpoint or the error behind it.
/// Opening is rate-limited by the open interval, so each one can be logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitTransition {
    /// The circuit opened and refuses requests for `open_for`. `reopened`
    /// is a failed half-open probe; otherwise the circuit was closed.
    Opened { open_for: Duration, reopened: bool },
    /// Enough half-open probes succeeded: the circuit closed.
    Closed,
}

/// Owns an admission until its outcome is known or its operation is dropped.
/// A stale admission must never release a newer half-open window's slot.
/// Dropping an unfinished permit cancels it and releases its probe slot.
#[must_use = "keep the permit until the operation completes"]
pub struct BreakerPermit<'a> {
    breaker: &'a CircuitBreaker,
    generation: u64,
    finished: bool,
}

impl BreakerPermit<'_> {
    /// Record success for the window that admitted this request; returns
    /// the transition it caused, if any.
    pub fn on_success(self) -> Option<CircuitTransition> {
        self.complete(Verdict::Success)
    }

    /// Record failure for the window that admitted this request; returns
    /// the transition it caused, if any.
    pub fn on_failure(self) -> Option<CircuitTransition> {
        self.complete(Verdict::Failure)
    }

    /// The endpoint answered that it cannot serve at all (BUG-094).
    pub(crate) fn on_endpoint_fatal(self) -> Option<CircuitTransition> {
        self.complete(Verdict::EndpointFatal)
    }

    fn complete(mut self, verdict: Verdict) -> Option<CircuitTransition> {
        self.finished = true;
        self.breaker.finish(self.generation, Some(verdict))
    }
}

impl Drop for BreakerPermit<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.breaker.finish(self.generation, None);
        }
    }
}

impl CircuitBreaker {
    /// A zero half-open limit supplied directly uses one recovery slot.
    pub fn new(mut config: BreakerConfig, clock: Arc<dyn Clock>) -> Self {
        config.half_open_max_requests = config.half_open_max_requests.max(1);
        let open_duration = config.open_initial;
        Self {
            config,
            clock,
            inner: Mutex::new(Inner {
                state: CircuitState::Closed,
                consecutive_failures: 0,
                open_until: Duration::ZERO,
                open_duration,
                generation: 0,
                half_open_inflight: 0,
                half_open_successes: 0,
                legacy_admission: None,
                opened: 0,
            }),
        }
    }

    pub fn state(&self) -> CircuitState {
        self.inner.lock().state
    }

    /// How many times the circuit has opened since it was created. An
    /// endpoint set compares it with the count its last validation of the
    /// endpoint covered.
    pub(crate) fn times_opened(&self) -> u64 {
        self.inner.lock().opened
    }

    /// Would a request be admitted, without consuming a half-open slot?
    /// `half_open_max_requests` bounds probes *in flight*; a completed
    /// probe returns its slot (C-07: `success_threshold` above the slot
    /// count used to wedge the circuit half-open forever).
    pub fn would_allow(&self) -> bool {
        self.next_admission_time()
            .is_some_and(|ready| self.clock.now() >= ready)
    }

    /// Ready now is zero; an open circuit has an absolute probe deadline.
    /// A full half-open window needs a permit release, not a timer. This
    /// snapshot lets capacity waiters schedule a wakeup without consuming
    /// a probe or missing a deadline that expires while selecting peers.
    pub(crate) fn next_admission_time(&self) -> Option<Duration> {
        let inner = self.inner.lock();
        match inner.state {
            CircuitState::Closed => Some(Duration::ZERO),
            CircuitState::Open => Some(inner.open_until),
            CircuitState::HalfOpen => (inner.half_open_inflight
                < self.config.half_open_max_requests)
                .then_some(Duration::ZERO),
        }
    }

    /// Compatibility API for a single serial caller. Only one outstanding
    /// boolean admission can be identified by the argument-free completion
    /// methods. Callers requiring concurrency or cancellation use `acquire`.
    #[deprecated(note = "keep the permit from acquire() to report the outcome")]
    pub fn allow(&self) -> bool {
        let mut inner = self.inner.lock();
        if inner.legacy_admission.is_some() || !self.admit(&mut inner) {
            return false;
        }
        inner.legacy_admission = Some(inner.generation);
        true
    }

    #[deprecated(note = "report success on the permit returned by acquire()")]
    pub fn on_success(&self) {
        self.finish_legacy(Verdict::Success);
    }

    #[deprecated(note = "report failure on the permit returned by acquire()")]
    pub fn on_failure(&self) {
        self.finish_legacy(Verdict::Failure);
    }

    fn finish_legacy(&self, verdict: Verdict) {
        let generation = self.inner.lock().legacy_admission.take();
        if let Some(generation) = generation {
            self.finish(generation, Some(verdict));
        }
    }

    /// Admit one request and bind its eventual verdict to this circuit window.
    /// Use the returned permit's completion methods even if the circuit has
    /// changed state while the operation was in flight.
    pub fn acquire(&self) -> Option<BreakerPermit<'_>> {
        let mut inner = self.inner.lock();
        if self.admit(&mut inner) {
            Some(BreakerPermit {
                breaker: self,
                generation: inner.generation,
                finished: false,
            })
        } else {
            None
        }
    }

    fn admit(&self, inner: &mut Inner) -> bool {
        match inner.state {
            CircuitState::Closed => true,
            CircuitState::Open => {
                if self.clock.now() >= inner.open_until {
                    inner.state = CircuitState::HalfOpen;
                    inner.generation += 1;
                    inner.half_open_inflight = 1;
                    inner.half_open_successes = 0;
                    true
                } else {
                    false
                }
            }
            CircuitState::HalfOpen => {
                if inner.half_open_inflight < self.config.half_open_max_requests {
                    inner.half_open_inflight += 1;
                    true
                } else {
                    false
                }
            }
        }
    }

    fn finish(&self, generation: u64, outcome: Option<Verdict>) -> Option<CircuitTransition> {
        let mut inner = self.inner.lock();
        if generation != inner.generation {
            return None;
        }
        if inner.state == CircuitState::HalfOpen {
            inner.half_open_inflight = inner.half_open_inflight.saturating_sub(1);
        }
        let now = self.clock.now();
        match (inner.state, outcome) {
            (CircuitState::Closed, Some(Verdict::Success)) => inner.consecutive_failures = 0,
            (CircuitState::HalfOpen, Some(Verdict::Success)) => {
                inner.half_open_successes += 1;
                if inner.half_open_successes >= self.config.success_threshold {
                    inner.state = CircuitState::Closed;
                    inner.generation += 1;
                    inner.consecutive_failures = 0;
                    inner.open_duration = self.config.open_initial;
                    return Some(CircuitTransition::Closed);
                }
            }
            (CircuitState::Closed, Some(failure)) => {
                inner.consecutive_failures += 1;
                if failure == Verdict::EndpointFatal
                    || inner.consecutive_failures >= self.config.failure_threshold
                {
                    inner.state = CircuitState::Open;
                    inner.generation += 1;
                    inner.opened += 1;
                    // Configured durations have no upper bound: saturate
                    // rather than panic (R5-013).
                    inner.open_until = now.saturating_add(inner.open_duration);
                    return Some(CircuitTransition::Opened {
                        open_for: inner.open_duration,
                        reopened: false,
                    });
                }
            }
            (CircuitState::HalfOpen, Some(Verdict::Failure | Verdict::EndpointFatal)) => {
                inner.open_duration = inner
                    .open_duration
                    .saturating_mul(2)
                    .min(self.config.open_max);
                inner.state = CircuitState::Open;
                inner.generation += 1;
                inner.opened += 1;
                inner.open_until = now.saturating_add(inner.open_duration);
                inner.half_open_inflight = 0;
                return Some(CircuitTransition::Opened {
                    open_for: inner.open_duration,
                    reopened: true,
                });
            }
            (_, None) | (CircuitState::Open, _) => {}
        }
        None
    }
}
