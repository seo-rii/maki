//! Shared admission and acknowledged drain for NBD callbacks and administration.

use std::sync::Arc;

use maki_core::engine::Engine;
use parking_lot::Mutex;
use tokio::sync::Notify;

#[derive(Default)]
enum Phase {
    #[default]
    Running,
    Draining,
    Failed(String),
    Drained(u64),
}

#[derive(Default)]
struct State {
    phase: Phase,
    active: usize,
}

/// How often a drain that still waits for admitted callbacks says so.
pub(crate) const DRAIN_WAIT_REPORT: std::time::Duration = std::time::Duration::from_secs(10);

pub(crate) struct DrainGate {
    state: Mutex<State>,
    idle: Notify,
    drain: tokio::sync::Mutex<()>,
    clock: Arc<dyn maki_crypto::clock::Clock>,
}

impl Default for DrainGate {
    fn default() -> Self {
        Self::with_clock(Arc::new(maki_crypto::clock::SystemClock::new()))
    }
}

impl DrainGate {
    /// A gate whose drain measures its wait for callbacks on `clock`.
    pub(crate) fn with_clock(clock: Arc<dyn maki_crypto::clock::Clock>) -> Self {
        Self {
            state: Mutex::default(),
            idle: Notify::new(),
            drain: tokio::sync::Mutex::new(()),
            clock,
        }
    }

    pub(crate) fn enter(self: &Arc<Self>) -> Result<Callback, &'static str> {
        let mut state = self.state.lock();
        if !matches!(state.phase, Phase::Running) {
            return Err("volume admission is closed for drain");
        }
        state.active += 1;
        Ok(Callback(self.clone()))
    }

    /// The phase, the error of a failed drain, and how many admitted I/O
    /// or control operations have not finished.
    pub(crate) fn status(&self) -> (&'static str, Option<String>, usize) {
        let state = self.state.lock();
        let (phase, error) = match &state.phase {
            Phase::Running => ("running", None),
            Phase::Draining => ("draining", None),
            Phase::Failed(error) => ("failed", Some(error.clone())),
            Phase::Drained(_) => ("drained", None),
        };
        (phase, error, state.active)
    }

    /// Cancellation leaves admission closed; a later caller retries the barrier.
    ///
    /// The wait for admitted callbacks has no bound: one stuck in the
    /// provider (`availability_policy = "stall"`) or in storage keeps the
    /// drain waiting. It is not silent: the drain logs how many callbacks it
    /// waits for when it starts waiting, then every [`DRAIN_WAIT_REPORT`],
    /// and status reports the count.
    pub(crate) async fn drain(&self, engine: &Engine) -> Result<u64, String> {
        let _drain = self.drain.lock().await;
        {
            let mut state = self.state.lock();
            if let Phase::Drained(sequence) = state.phase {
                return Ok(sequence);
            }
            state.phase = Phase::Draining;
        }
        let started = self.clock.now();
        let mut report = None;
        loop {
            // Register before inspecting active callbacks to avoid losing the
            // final callback's notification between the check and the await.
            let idle = self.idle.notified();
            tokio::pin!(idle);
            idle.as_mut().enable();
            let active = self.state.lock().active;
            if active == 0 {
                break;
            }
            let next = match report {
                Some(next) => next,
                None => {
                    tracing::info!(
                        "drain waiting for {active} admitted operation(s) to finish before \
                         its flush and checkpoint"
                    );
                    started + DRAIN_WAIT_REPORT
                }
            };
            report = Some(next);
            let wait = next.saturating_sub(self.clock.now());
            tokio::select! {
                biased;
                () = &mut idle => {}
                () = self.clock.sleep(wait) => {
                    let active = self.state.lock().active;
                    if active > 0 {
                        let waited = self.clock.now().saturating_sub(started).as_secs();
                        tracing::warn!(
                            "drain still waiting for {active} admitted operation(s) after \
                             {waited} s; an operation blocked in the provider or in storage \
                             keeps it waiting"
                        );
                    }
                    report = Some(self.clock.now() + DRAIN_WAIT_REPORT);
                }
            }
        }
        let result = async {
            engine.flush().await?;
            engine.checkpoint().await
        }
        .await
        .map_err(|e: maki_core::CoreError| e.to_string());
        if let Err(error) = &result {
            tracing::warn!(
                "drain failed: {error}; I/O admission stays closed until a drain succeeds"
            );
        }
        self.state.lock().phase = match &result {
            Ok(sequence) => Phase::Drained(*sequence),
            Err(error) => Phase::Failed(error.clone()),
        };
        result
    }
}

pub(crate) struct Callback(Arc<DrainGate>);

impl Drop for Callback {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        state.active -= 1;
        if state.active == 0 {
            self.0.idle.notify_one();
        }
    }
}

/// The wait for admitted callbacks is unbounded by contract, but not
/// silent: one callback stuck in the provider or in storage kept `maki
/// drain` and `systemctl stop` waiting with nothing in the log until the
/// stop timeout killed the daemon, and status did not say how many
/// callbacks were outstanding.
#[cfg(all(test, feature = "fake-provider"))]
mod tests {
    use super::*;
    use maki_core::engine::{CheckpointPolicy, EngineOptions};
    use maki_format::{geometry::Geometry, init, superblock::Superblock};
    use maki_test_support::{CrashableBacking, FakeCryptoProvider, ManualClock};
    use std::time::Duration;

    /// Every event logged on this thread while the guard lives, as its
    /// level and fields.
    #[derive(Clone, Default)]
    struct Events(Arc<Mutex<Vec<String>>>);

    impl Events {
        fn capture(&self) -> tracing::subscriber::DefaultGuard {
            use std::fmt::Write;
            use tracing::field::{Field, Visit};
            use tracing::span;

            struct Line(String);
            impl Visit for Line {
                fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                    write!(self.0, " {}={value:?}", field.name()).unwrap();
                }
            }
            struct Capture(Events);
            impl tracing::Subscriber for Capture {
                fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
                    true
                }
                fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
                    span::Id::from_u64(1)
                }
                fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
                fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
                fn event(&self, event: &tracing::Event<'_>) {
                    let mut line = Line(event.metadata().level().to_string());
                    event.record(&mut line);
                    (self.0).0.lock().push(line.0);
                }
                fn enter(&self, _: &span::Id) {}
                fn exit(&self, _: &span::Id) {}
            }
            tracing::subscriber::set_default(Capture(self.clone()))
        }

        /// The lines about the wait for callbacks.
        fn waiting(&self) -> Vec<String> {
            self.0
                .lock()
                .iter()
                .filter(|line| line.contains("drain") && line.contains("waiting for"))
                .cloned()
                .collect()
        }
    }

    async fn engine() -> Engine {
        let backing = Arc::new(CrashableBacking::new());
        init::create_volume(
            backing.as_ref(),
            Superblock {
                generation: 0,
                volume_uuid: uuid::Uuid::new_v4(),
                provider_type: "fake".into(),
                crypto_compatibility_id: "test-profile-v1".into(),
                key_identity: "k".into(),
                geometry: Geometry::compute(512, 4096, 512, 4104, 2 << 20, 256 << 10).unwrap(),
                format_version: 1,
                created_unix: 0,
            },
        )
        .unwrap();
        Engine::attach(
            backing,
            Arc::new(FakeCryptoProvider::new(4096)),
            EngineOptions {
                checkpoint: CheckpointPolicy {
                    emergency_reserve_bytes: 0,
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap()
    }

    /// Let every task that can run do so; the clock only moves by hand.
    async fn settle() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn a_drain_that_waits_for_callbacks_logs_their_count_until_they_finish() {
        let events = Events::default();
        let _capture = events.capture();
        let clock = ManualClock::new();
        let gate = Arc::new(DrainGate::with_clock(Arc::new(clock.clone())));
        let engine = engine().await;
        let first = gate.enter().unwrap();
        let second = gate.enter().unwrap();
        assert_eq!(gate.status(), ("running", None, 2));

        let draining = tokio::spawn({
            let gate = gate.clone();
            let engine = engine.clone();
            async move { gate.drain(&engine).await }
        });
        settle().await;
        assert_eq!(gate.status(), ("draining", None, 2));
        let waiting = events.waiting();
        assert_eq!(waiting.len(), 1, "{waiting:#?}");
        assert!(
            waiting[0].starts_with("INFO") && waiting[0].contains("waiting for 2 admitted"),
            "{waiting:#?}"
        );

        clock.advance(DRAIN_WAIT_REPORT - Duration::from_millis(1));
        settle().await;
        assert_eq!(events.waiting().len(), 1, "reported before the interval");
        clock.advance(Duration::from_millis(1));
        settle().await;
        let waiting = events.waiting();
        assert_eq!(waiting.len(), 2, "{waiting:#?}");
        assert!(
            waiting[1].starts_with("WARN")
                && waiting[1].contains("still waiting for 2 admitted")
                && waiting[1].contains("10 s"),
            "{waiting:#?}"
        );

        drop(first);
        settle().await;
        assert_eq!(gate.status(), ("draining", None, 1));
        // A worker resuming after a long stall reports once at the current
        // elapsed time rather than replaying every missed interval.
        clock.advance(DRAIN_WAIT_REPORT * 12);
        settle().await;
        let waiting = events.waiting();
        assert_eq!(waiting.len(), 3, "{waiting:#?}");
        assert!(
            waiting[2].contains("still waiting for 1 admitted operation")
                && waiting[2].contains("130 s"),
            "{waiting:#?}"
        );
        assert!(!draining.is_finished(), "the wait stays unbounded");

        drop(second);
        draining.await.unwrap().unwrap();
        assert_eq!(gate.status(), ("drained", None, 0));
        assert_eq!(events.waiting().len(), 3);
    }

    #[tokio::test]
    async fn a_drain_with_no_callback_admitted_logs_no_wait() {
        let events = Events::default();
        let _capture = events.capture();
        let gate = Arc::new(DrainGate::with_clock(Arc::new(ManualClock::new())));
        let engine = engine().await;
        drop(gate.enter().unwrap());
        gate.drain(&engine).await.unwrap();
        assert_eq!(gate.status(), ("drained", None, 0));
        assert_eq!(events.waiting(), Vec::<String>::new());
    }
}
