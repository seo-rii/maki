//! Physical reclamation must be visible to an operator. A backing that
//! cannot punch holes keeps the logical zero state but releases nothing,
//! and a punch that keeps failing defers the release: both are logged when
//! they start (not on every pass) and reported in the engine's stats, which
//! `maki status` and `maki metrics` publish.

use std::io;
use std::sync::{Arc, Mutex};

use maki_core::engine::{CheckpointPolicy, Engine, EngineOptions, EngineState};
use maki_core::volume::{Volume, VolumeOptions};
use maki_format::{geometry::Geometry, init, superblock::Superblock};
use maki_test_support::crash_backing::FaultOp;
use maki_test_support::{CrashableBacking, FakeCryptoProvider};

fn geometry() -> Geometry {
    Geometry::compute(512, 1024, 512, 1032, 16 * 1024, 8 * 1024).unwrap()
}

fn discard_backing() -> Arc<CrashableBacking> {
    let backing = Arc::new(CrashableBacking::new().with_tearing(512));
    init::create_volume_with_discard(
        backing.as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: uuid::Uuid::from_u128(0x7ec1a1),
            provider_type: "fake".into(),
            crypto_compatibility_id: "test-profile-v1".into(),
            key_identity: "key".into(),
            geometry: geometry(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    backing
}

/// Every hole punch of a shard data file fails with `error`; slot writes
/// (also `WriteAt`, but shorter than a slot) pass.
fn fail_punches(backing: &CrashableBacking, error: fn() -> io::Error) {
    let slot = geometry().slot_size as usize;
    backing.set_fault_hook(Some(Arc::new(move |operation| match operation {
        FaultOp::WriteAt { path, len, .. } if path.ends_with(".dat") && *len >= slot => {
            Some(error())
        }
        _ => None,
    })));
}

fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "no hole punching")
}

fn failed() -> io::Error {
    io::Error::other("punch failed")
}

struct Log(Arc<Mutex<Vec<u8>>>);

impl io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Run `body` with a DEBUG subscriber on this thread; return its log.
fn logged(body: impl FnOnce()) -> String {
    let log = Arc::new(Mutex::new(Vec::<u8>::new()));
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(move || Log(writer.clone()))
        .finish();
    tracing::subscriber::with_default(subscriber, body);
    let text = String::from_utf8(log.lock().unwrap().clone()).unwrap();
    text
}

fn count(log: &str, level: &str, text: &str) -> usize {
    log.lines()
        .filter(|line| line.contains(level) && line.contains(text))
        .count()
}

fn written_volume(backing: &Arc<CrashableBacking>) -> Volume {
    let mut volume = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
    for unit in 0..4 {
        volume.write_ct(unit, &[0x61; 1032], true).unwrap();
    }
    volume.checkpoint().unwrap();
    volume
}

#[test]
fn unsupported_hole_punching_is_remembered_and_warned_once_per_attach() {
    let backing = discard_backing();
    let mut volume = written_volume(&backing);
    assert!(!volume.hole_punch_unsupported());
    fail_punches(&backing, unsupported);
    let log = logged(|| {
        for unit in 0..3 {
            volume.discard_ct(unit, true).unwrap();
            volume.checkpoint().unwrap();
        }
    });
    backing.set_fault_hook(None);
    assert!(volume.hole_punch_unsupported());
    assert_eq!(
        volume.reclamation_failures(),
        0,
        "unsupported is no failure"
    );
    assert!(!volume.has_pending_reclamation());
    assert!(!volume.has_deferred_reclamation());
    assert_eq!(count(&log, "WARN", "cannot punch holes"), 1, "{log}");
    assert_eq!(count(&log, "WARN", "slot reclamation deferred"), 0, "{log}");
    for unit in 0..3 {
        assert!(volume.read_ct(unit).unwrap().is_none());
    }

    // The next attach asks the backing again.
    drop(volume);
    let reopened = Volume::recover(backing.clone(), VolumeOptions::default()).unwrap();
    assert!(!reopened.hole_punch_unsupported());
}

#[test]
fn a_failing_punch_warns_when_it_starts_and_logs_when_release_catches_up() {
    let backing = discard_backing();
    let mut volume = written_volume(&backing);
    fail_punches(&backing, failed);
    let log = logged(|| {
        volume.discard_ct(1, true).unwrap();
        for _ in 0..4 {
            volume.checkpoint().unwrap();
            assert!(volume.has_deferred_reclamation());
        }
    });
    assert_eq!(volume.reclamation_failures(), 4);
    assert!(!volume.hole_punch_unsupported());
    assert_eq!(count(&log, "WARN", "slot reclamation deferred"), 1, "{log}");
    assert_eq!(
        count(&log, "DEBUG", "slot reclamation deferred"),
        3,
        "{log}"
    );

    backing.set_fault_hook(None);
    let log = logged(|| {
        volume.checkpoint().unwrap();
        // Released and nothing failed since: no further line.
        volume.checkpoint().unwrap();
    });
    assert!(!volume.has_deferred_reclamation());
    assert!(!volume.has_pending_reclamation());
    assert_eq!(volume.reclamation_failures(), 4);
    assert_eq!(
        count(&log, "INFO", "slot reclamation caught up"),
        1,
        "{log}"
    );

    // A new failure after the recovery is a new state: it warns again.
    fail_punches(&backing, failed);
    let log = logged(|| {
        volume.discard_ct(2, true).unwrap();
        volume.checkpoint().unwrap();
    });
    backing.set_fault_hook(None);
    assert_eq!(count(&log, "WARN", "slot reclamation deferred"), 1, "{log}");
    assert_eq!(volume.reclamation_failures(), 5);
}

async fn engine(backing: &Arc<CrashableBacking>) -> Engine {
    let engine = Engine::attach(
        backing.clone(),
        Arc::new(FakeCryptoProvider::new(1024)),
        EngineOptions {
            checkpoint: CheckpointPolicy {
                emergency_reserve_bytes: 0,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap();
    engine.stop_checkpoint_worker().await;
    for unit in 0..4 {
        engine
            .write(unit * 1024, &[0x73; 1024], true)
            .await
            .unwrap();
    }
    engine.checkpoint().await.unwrap();
    engine
}

#[tokio::test]
async fn engine_stats_report_unsupported_hole_punching() {
    let backing = discard_backing();
    let engine = engine(&backing).await;
    let stats = engine.stats().await;
    assert!(!stats.hole_punch_unsupported);
    assert!(!stats.reclamation_pending);
    assert!(!stats.reclamation_deferred);
    assert_eq!(stats.reclamation_failures_total, 0);

    fail_punches(&backing, unsupported);
    engine.trim(1024, 1024, true).await.unwrap();
    engine.checkpoint().await.unwrap();
    backing.set_fault_hook(None);
    let stats = engine.stats().await;
    assert!(stats.hole_punch_unsupported);
    assert_eq!(stats.reclamation_failures_total, 0);
    assert!(!stats.reclamation_deferred);
    // The monitoring view, which `status` and `metrics` read, agrees.
    assert!(engine.monitoring_snapshot().stats.hole_punch_unsupported);
    assert_eq!(engine.state(), EngineState::Ready);
}

#[tokio::test]
async fn engine_stats_report_failed_and_deferred_reclamation() {
    let backing = discard_backing();
    let engine = engine(&backing).await;
    fail_punches(&backing, failed);
    engine.trim(1024, 1024, true).await.unwrap();
    engine.checkpoint().await.unwrap();
    let stats = engine.monitoring_snapshot().stats;
    assert!(stats.reclamation_deferred);
    assert!(!stats.reclamation_pending);
    assert_eq!(stats.reclamation_failures_total, 1);
    assert!(!stats.hole_punch_unsupported);
    // Reclamation is a space hint: the volume stays ready.
    assert_eq!(stats.state, EngineState::Ready);

    backing.set_fault_hook(None);
    engine.checkpoint().await.unwrap();
    let stats = engine.stats().await;
    assert!(!stats.reclamation_deferred);
    assert!(!stats.reclamation_pending);
    assert_eq!(stats.reclamation_failures_total, 1);
}
