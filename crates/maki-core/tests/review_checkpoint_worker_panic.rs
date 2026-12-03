//! The background checkpoint worker is one task for the engine's whole
//! life. If it panicked, background checkpoints stopped for good while the
//! engine kept reporting `ready`: writes then checkpointed only inline, at
//! the hard journal or overlay bound, and nothing but the panic hook's line
//! on stderr told why. A worker that ends by a panic now degrades the
//! engine with a reason that says so; requests keep being served.

use maki_backing::Backing;
use maki_core::engine::{CheckpointPolicy, Engine, EngineOptions, EngineState};
use maki_crypto::{clock::SleepFuture, Clock};
use maki_format::{geometry::Geometry, init, superblock::Superblock};
use maki_test_support::{fake_provider::FakeCryptoProvider, CrashableBacking, ManualClock};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

const UNIT: u32 = 1024;
const INTERVAL: Duration = Duration::from_secs(30);

fn block() -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: Uuid::from_u128(0x0b5e_55ed),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: Geometry::compute(
            512,
            UNIT,
            512,
            UNIT + 8,
            256 * UNIT as u64,
            32 * UNIT as u64,
        )
        .unwrap(),
        format_version: 1,
        created_unix: 0,
    }
}

/// A clock whose `sleep` panics once armed. In the engine only the
/// checkpoint worker's loop sleeps on the clock, so arming it makes that
/// loop panic in its own code, outside any storage task.
struct PanickingClock {
    inner: ManualClock,
    armed: AtomicBool,
}

impl Clock for PanickingClock {
    fn now(&self) -> Duration {
        self.inner.now()
    }
    fn sleep(&self, d: Duration) -> SleepFuture {
        if self.armed.load(Ordering::SeqCst) {
            panic!("injected checkpoint worker panic");
        }
        self.inner.sleep(d)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_checkpoint_worker_that_panics_degrades_the_engine_and_says_why() {
    let clock = Arc::new(PanickingClock {
        inner: ManualClock::new(),
        armed: AtomicBool::new(false),
    });
    let backing = Arc::new(CrashableBacking::new());
    init::create_volume(backing.as_ref(), block()).unwrap();
    let engine = Engine::attach(
        backing as Arc<dyn Backing>,
        Arc::new(FakeCryptoProvider::new(UNIT)),
        EngineOptions {
            checkpoint: CheckpointPolicy {
                emergency_reserve_bytes: 0,
                interval: INTERVAL,
                ..Default::default()
            },
            clock: Some(clock.clone() as Arc<dyn Clock>),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    engine.write(0, &[0x11; UNIT as usize], true).await.unwrap();
    tokio::time::timeout(Duration::from_secs(15), async {
        while clock.inner.sleeper_count() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the checkpoint worker did not park");
    assert_eq!(engine.state(), EngineState::Ready);

    // The worker wakes, checkpoints, and panics when it parks again.
    clock.armed.store(true, Ordering::SeqCst);
    clock.inner.advance(INTERVAL);
    let reason = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let EngineState::Degraded { reason } = engine.state() {
                return reason;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("a panicked checkpoint worker left the engine ready");
    assert!(
        reason.contains("checkpoint worker") && reason.contains("injected checkpoint worker panic"),
        "{reason}"
    );
    assert!(
        reason.contains("attach"),
        "the reason says what to do: {reason}"
    );
    assert!(matches!(
        engine.monitoring_snapshot().stats.state,
        EngineState::Degraded { .. }
    ));

    // Requests are still served, and a successful checkpoint does not make
    // a volume without its worker ready again.
    engine
        .write(UNIT as u64, &[0x22; UNIT as usize], true)
        .await
        .unwrap();
    assert_eq!(
        engine.read(0, UNIT as usize).await.unwrap(),
        vec![0x11; UNIT as usize]
    );
    engine.checkpoint().await.unwrap();
    assert_eq!(engine.state(), EngineState::Degraded { reason });
    engine.stop_checkpoint_worker().await;
}
