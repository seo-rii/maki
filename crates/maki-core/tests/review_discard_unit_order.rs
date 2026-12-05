//! A discard and a write of the same unit are ordered whole: the request
//! that takes the unit second sees the first finished, and its result is
//! what reads and recovery return. `review_discard_engine.rs` races the two
//! with `tokio::join!`, which leaves the order to the scheduler and accepts
//! either outcome; these tests hold each request in turn inside the unit
//! until the other has arrived at the unit lock, so each order runs on every
//! run and has one expected result.
#![allow(clippy::await_holding_lock)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use maki_core::engine::{CheckpointPolicy, Engine, EngineOptions};
use maki_format::{geometry::Geometry, init, superblock::Superblock};
use maki_test_support::{failpoints, CrashableBacking, FakeCryptoProvider, ManualClock};
use rand::SeedableRng;

/// How long a paused request may wait for the test to let it go: a clear
/// failure instead of a hung test, never reached on a passing run.
const PAUSE_LIMIT: Duration = Duration::from_secs(30);

fn options() -> EngineOptions {
    EngineOptions {
        checkpoint: CheckpointPolicy {
            journal_high_watermark_bytes: u64::MAX,
            emergency_reserve_bytes: 0,
            low_space_checkpoint_bytes: 0,
            interval: Duration::from_secs(3600),
            ..Default::default()
        },
        ..Default::default()
    }
}

async fn attach(backing: &Arc<CrashableBacking>, provider: Arc<FakeCryptoProvider>) -> Engine {
    Engine::attach(backing.process(), provider, options())
        .await
        .unwrap()
}

/// A discard-enabled volume whose unit 0 holds 0x31, durable, with no
/// background checkpoint worker: the only journal appends are the test's.
async fn fixture() -> (Arc<CrashableBacking>, Engine, Arc<FakeCryptoProvider>) {
    let backing = Arc::new(CrashableBacking::new().with_tearing(512));
    init::create_volume_with_discard(
        backing.as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: uuid::Uuid::from_u128(0xd15c0de),
            provider_type: "fake".into(),
            crypto_compatibility_id: "test-profile-v1".into(),
            key_identity: "k".into(),
            geometry: Geometry::compute(512, 1024, 512, 1032, 16 * 1024, 8 * 1024).unwrap(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    let provider = Arc::new(FakeCryptoProvider::new(1024));
    let engine = attach(&backing, provider.clone()).await;
    engine.stop_checkpoint_worker().await;
    engine.write(0, &[0x31; 1024], true).await.unwrap();
    (backing, engine, provider)
}

/// The result is what the engine reads now, and what it reads after a
/// checkpoint and a power loss.
async fn assert_settled(backing: &Arc<CrashableBacking>, engine: Engine, expected: &[u8]) {
    assert_eq!(engine.read(0, 1024).await.unwrap(), expected);
    engine.checkpoint().await.unwrap();
    assert_eq!(engine.read(0, 1024).await.unwrap(), expected);
    drop(engine);
    backing.crash(&mut rand::rngs::StdRng::seed_from_u64(0xd15c0de));
    let recovered = attach(backing, Arc::new(FakeCryptoProvider::new(1024))).await;
    assert_eq!(recovered.read(0, 1024).await.unwrap(), expected);
}

/// Wait, on the test's current-thread runtime, until `condition` holds. A
/// spawned request runs whenever the test yields, so once a failpoint it
/// passes has counted it, the poll that passed it has also ended: a request
/// counted at `engine.unit_lock` is waiting for its unit locks or holds them.
async fn until(what: &str, condition: impl Fn() -> bool) {
    tokio::time::timeout(PAUSE_LIMIT, async {
        while !condition() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what} never happened"));
}

/// The write holds unit 0 while its ciphertext is produced, which happens
/// under the unit lock and outside the volume lock, and the trim arrives at
/// the unit lock meanwhile: only the unit lock keeps it from journaling its
/// tombstone first. The write is then older, and the unit reads as zeros.
#[tokio::test]
async fn a_trim_waits_for_a_write_holding_the_unit() {
    let _serial = failpoints::test_lock();
    let (backing, engine, provider) = fixture().await;
    let hooks = Hooks::arm(false);
    let clock = ManualClock::new();
    provider.set_latency(Arc::new(clock.clone()), Duration::from_secs(1));

    let write_engine = engine.clone();
    let write = tokio::spawn(async move { write_engine.write(0, &[0x77; 1024], true).await });
    until("the write's encryption", || clock.sleeper_count() == 1).await;
    // Only this encryption waits for the clock: a later read that has to
    // decrypt the unit must fail the comparison below, not hang.
    provider.set_latency(Arc::new(clock.clone()), Duration::ZERO);
    assert_eq!(hooks.at_unit_lock(), 1);
    let trim_engine = engine.clone();
    let trim = tokio::spawn(async move { trim_engine.trim(0, 1024, true).await });
    until("the trim's arrival at the unit lock", || {
        hooks.at_unit_lock() == 2
    })
    .await;
    assert!(
        !trim.is_finished(),
        "the trim of a unit a write holds completed"
    );
    assert!(!write.is_finished());
    assert_eq!(hooks.appends(), 0);

    clock.advance(Duration::from_secs(1));
    write.await.unwrap().unwrap();
    trim.await.unwrap().unwrap();
    assert_eq!(hooks.appends(), 2, "one append each");
    assert_settled(&backing, engine, &[0; 1024]).await;
}

/// The trim holds unit 0 while its tombstone is appended, and the write
/// arrives at the unit lock meanwhile; it journals after the trim, and the
/// unit reads as the write.
#[tokio::test]
async fn a_write_waits_for_a_trim_holding_the_unit() {
    let _serial = failpoints::test_lock();
    let (backing, engine, _provider) = fixture().await;
    let hooks = Hooks::arm(true);

    let trim_engine = engine.clone();
    let trim = tokio::spawn(async move { trim_engine.trim(0, 1024, true).await });
    hooks.entered.notified().await;
    assert_eq!(hooks.at_unit_lock(), 1);
    let write_engine = engine.clone();
    let write = tokio::spawn(async move { write_engine.write(0, &[0x77; 1024], true).await });
    until("the write's arrival at the unit lock", || {
        hooks.at_unit_lock() == 2
    })
    .await;
    assert!(
        !write.is_finished(),
        "the write of a unit a trim holds completed"
    );
    assert!(!trim.is_finished());

    hooks.release();
    trim.await.unwrap().unwrap();
    write.await.unwrap().unwrap();
    assert_eq!(hooks.appends(), 2, "one append each");
    assert_settled(&backing, engine, &[0x77; 1024]).await;
}

/// Counts the requests that arrive at their unit locks and the journal
/// appends; with `pause`, holds the first append in `journal.append.write`
/// until [`Hooks::release`].
struct Hooks {
    state: Arc<HookState>,
    _unit_lock: failpoints::FailpointGuard,
    _append: failpoints::FailpointGuard,
}

#[derive(Default)]
struct HookState {
    at_unit_lock: AtomicUsize,
    appends: AtomicUsize,
    pause: AtomicBool,
    entered: tokio::sync::Notify,
    released: Mutex<bool>,
    wake: Condvar,
}

impl std::ops::Deref for Hooks {
    type Target = HookState;

    fn deref(&self) -> &HookState {
        &self.state
    }
}

impl Hooks {
    fn arm(pause: bool) -> Self {
        let state = Arc::new(HookState {
            pause: AtomicBool::new(pause),
            ..Default::default()
        });
        let counted = state.clone();
        let unit_lock = failpoints::set(
            "engine.unit_lock",
            failpoints::FailpointAction::Callback(Arc::new(move || {
                counted.at_unit_lock.fetch_add(1, Ordering::SeqCst);
                None
            })),
        );
        let paused = state.clone();
        let append = failpoints::set(
            "journal.append.write",
            failpoints::FailpointAction::Callback(Arc::new(move || {
                paused.appends.fetch_add(1, Ordering::SeqCst);
                if !paused.pause.swap(false, Ordering::SeqCst) {
                    return None;
                }
                paused.entered.notify_one();
                let released = paused.released.lock().unwrap();
                let (_released, timeout) = paused
                    .wake
                    .wait_timeout_while(released, PAUSE_LIMIT, |r| !*r)
                    .unwrap();
                assert!(!timeout.timed_out(), "the paused append was never released");
                None
            })),
        );
        Self {
            state,
            _unit_lock: unit_lock,
            _append: append,
        }
    }

    fn at_unit_lock(&self) -> usize {
        self.at_unit_lock.load(Ordering::SeqCst)
    }

    fn appends(&self) -> usize {
        self.appends.load(Ordering::SeqCst)
    }

    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.wake.notify_all();
    }
}
