//! `maki-test-support` — the executable specification (SPEC §42).
//!
//! Phase 0 deliverables:
//! - [`model::ReferenceBlockModel`] — the durability oracle every phase is
//!   verified against,
//! - [`crash_backing::CrashableBacking`] — a `maki_backing::Backing` with
//!   explicit crash semantics (unsynced writes may be lost or torn,
//!   namespace history is dependency ordered, unreachable subtrees disappear;
//!   see the module's documented rename persistence assumption),
//! - [`fake_provider::FakeCryptoProvider`] — deterministic, integrity-checking
//!   crypto fake with fault/misbehavior injection,
//! - [`fake_container_keys::FakeContainerKeys`] — container page encryption
//!   that is fast in debug builds,
//! - [`intercept::InterceptBacking`] — a backing that forwards every method
//!   to the one it wraps and runs a test's hook before each file operation
//!   (gates, delays, read faults the crash model's fault hook cannot give),
//! - [`clock::ManualClock`] — manually advanced `Clock`, and
//!   [`clock::ObservedClock`], which also tells when maki-core's checkpoint
//!   worker has finished a pass and parked,
//! - [`sched::DeterministicScheduler`] — seeded single-thread interleaving
//!   executor,
//! - [`failpoints`] — named failpoints injected at persistence boundaries,
//! - [`paused_time`] — polling loopback I/O under paused time without
//!   letting the runtime advance the clock,
//! - [`net::ClosedPort`] — a loopback endpoint that refuses connections and
//!   keeps its port for the whole test,
//! - [`seeds`] — the seeds a randomized release gate runs
//!   (`MAKI_SWEEP_SEED_BASE`).

pub mod clock;
pub mod crash_backing;
pub mod failpoints;
pub mod fake_container_keys;
pub mod fake_provider;
pub mod http_chaos;
pub mod intercept;
pub mod model;
pub mod net;
pub mod oracle;
pub mod paused_time;
pub mod sched;
pub mod seeds;

pub use clock::{ManualClock, ObservedClock};
pub use crash_backing::CrashableBacking;
pub use fake_container_keys::FakeContainerKeys;
pub use fake_provider::FakeCryptoProvider;
pub use model::{OracleViolation, ReferenceBlockModel};
pub use sched::DeterministicScheduler;
