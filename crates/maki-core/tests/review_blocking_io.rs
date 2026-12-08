//! Slow synchronous storage must not monopolize a Tokio worker. Cancellation
//! must retain admission and write ordering until the detached I/O completes.
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use maki_backing::{Backing, BackingFile, FileBacking, MemBacking, VolumeLock};
use maki_core::engine::{CheckpointPolicy, Engine, EngineOptions};
use maki_format::{geometry::Geometry, init, superblock::Superblock};
use maki_test_support::crash_backing::CrashableBacking;
use maki_test_support::fake_provider::FakeCryptoProvider;
use maki_test_support::intercept::{FileOp, InterceptBacking};

const READ: usize = 1;
const WRITE: usize = 2;
const SYNC: usize = 3;
const SPACE: usize = 4;
const OPEN: usize = 5;
const DIRSYNC: usize = 6;
const FRESHNESS: usize = 7;

#[derive(Default)]
struct Gate {
    operation: AtomicUsize,
    entered: tokio::sync::Notify,
    released: Mutex<bool>,
    wake: Condvar,
    stalled: AtomicBool,
}

impl Gate {
    fn block(&self, operation: usize) {
        if self
            .operation
            .compare_exchange(operation, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        self.entered.notify_one();
        let released = self.released.lock().unwrap();
        let (_released, timeout) = self
            .wake
            .wait_timeout_while(released, Duration::from_secs(2), |r| !*r)
            .unwrap();
        self.stalled.store(timeout.timed_out(), Ordering::SeqCst);
    }

    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.wake.notify_all();
    }
}

struct SlowBacking {
    /// Holds file reads, writes and syncs at the gate and forwards every
    /// file method, so only the gate differs from a `MemBacking`.
    inner: InterceptBacking<MemBacking>,
    gate: Arc<Gate>,
    freshness_calls: AtomicUsize,
    /// Declares no freshness authority while it still counts the calls.
    without_authority: AtomicBool,
}

impl Default for SlowBacking {
    fn default() -> Self {
        let inner = InterceptBacking::<MemBacking>::default();
        let gate = Arc::<Gate>::default();
        let hold = gate.clone();
        inner.set_file_hook(Some(Arc::new(move |op| {
            match op {
                FileOp::ReadAt { .. } => hold.block(READ),
                FileOp::WriteAt { .. } => hold.block(WRITE),
                FileOp::SyncData { .. } | FileOp::SyncAll { .. } => hold.block(SYNC),
                _ => {}
            }
            Ok(())
        })));
        Self {
            inner,
            gate,
            freshness_calls: AtomicUsize::default(),
            without_authority: AtomicBool::default(),
        }
    }
}

impl Backing for SlowBacking {
    fn check_freshness(&self) -> io::Result<()> {
        self.freshness_calls.fetch_add(1, Ordering::SeqCst);
        self.gate.block(FRESHNESS);
        Ok(())
    }
    fn has_freshness_authority(&self) -> bool {
        !self.without_authority.load(Ordering::SeqCst)
    }

    fn open(&self, path: &str, create: bool) -> io::Result<Arc<dyn BackingFile>> {
        self.gate.block(OPEN);
        self.inner.open(path, create)
    }
    fn exists(&self, path: &str) -> io::Result<bool> {
        self.inner.exists(path)
    }
    fn remove(&self, path: &str) -> io::Result<()> {
        self.inner.remove(path)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }
    fn create_dir_all(&self, path: &str) -> io::Result<()> {
        self.inner.create_dir_all(path)
    }
    fn list(&self, path: &str) -> io::Result<Vec<String>> {
        self.inner.list(path)
    }
    fn sync_dir(&self, path: &str) -> io::Result<()> {
        self.gate.block(DIRSYNC);
        self.inner.sync_dir(path)
    }
    fn try_lock(&self, path: &str) -> io::Result<Box<dyn VolumeLock>> {
        self.inner.try_lock(path)
    }
    fn free_bytes(&self) -> io::Result<Option<u64>> {
        self.gate.block(SPACE);
        Ok(Some(1 << 30))
    }
}

fn options() -> EngineOptions {
    EngineOptions {
        checkpoint: CheckpointPolicy {
            emergency_reserve_bytes: 0,
            low_space_checkpoint_bytes: 0,
            interval: Duration::from_secs(3600),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// The second write seals a one-record segment above the watermark, which
/// wakes the worker into a pass that queries free space.
fn low_space_options() -> EngineOptions {
    let mut options = options();
    options.checkpoint.low_space_checkpoint_bytes = 2 << 30;
    options.checkpoint.journal_high_watermark_bytes = 1;
    options.volume.journal_segment_size = 1024;
    options
}

fn backing() -> Arc<SlowBacking> {
    let backing = Arc::new(SlowBacking::default());
    init::create_volume(
        backing.as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: uuid::Uuid::from_u128(0xb10c),
            provider_type: "fake".into(),
            crypto_compatibility_id: "test-profile-v1".into(),
            key_identity: "k".into(),
            geometry: Geometry::compute(512, 1024, 512, 1032, 16 * 1024, 8 * 1024).unwrap(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    backing
}

async fn fixture() -> (Arc<SlowBacking>, Engine) {
    let backing = backing();
    let engine = Engine::attach(
        backing.clone(),
        Arc::new(FakeCryptoProvider::new(1024)),
        options(),
    )
    .await
    .unwrap();
    engine.write(0, &[0x31; 1024], true).await.unwrap();
    engine.checkpoint().await.unwrap();
    (backing, engine)
}

async fn responsive(
    gate: &Arc<Gate>,
    operation: usize,
    work: impl std::future::Future<Output = ()>,
) {
    gate.operation.store(operation, Ordering::SeqCst);
    tokio::join!(work, async {
        gate.entered.notified().await;
        gate.release();
    });
    assert!(
        !gate.stalled.load(Ordering::SeqCst),
        "synchronous storage blocked the async observer"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn slow_read_keeps_runtime_responsive() {
    let (backing, engine) = fixture().await;
    responsive(&backing.gate, READ, async {
        assert_eq!(engine.read(0, 1024).await.unwrap(), vec![0x31; 1024]);
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn slow_write_keeps_runtime_responsive() {
    let (backing, engine) = fixture().await;
    responsive(&backing.gate, WRITE, async {
        engine.write(0, &[0x32; 1024], true).await.unwrap();
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn slow_flush_keeps_runtime_responsive() {
    let (backing, engine) = fixture().await;
    engine.write(0, &[0x32; 1024], false).await.unwrap();
    let before = backing.freshness_calls.load(Ordering::SeqCst);
    responsive(&backing.gate, SYNC, async {
        engine.flush().await.unwrap();
    })
    .await;
    assert_eq!(backing.freshness_calls.load(Ordering::SeqCst) - before, 1);
    engine.flush().await.unwrap();
    assert_eq!(backing.freshness_calls.load(Ordering::SeqCst) - before, 2);
}

#[tokio::test(flavor = "current_thread")]
async fn slow_checkpoint_keeps_runtime_responsive() {
    let (backing, engine) = fixture().await;
    engine.write(0, &[0x32; 1024], true).await.unwrap();
    responsive(&backing.gate, WRITE, async {
        engine.checkpoint().await.unwrap();
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn slow_space_query_keeps_runtime_responsive() {
    let (backing, engine) = fixture().await;
    responsive(&backing.gate, SPACE, async {
        engine.stats().await;
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn slow_recovery_keeps_runtime_responsive() {
    let backing = backing();
    responsive(&backing.gate, OPEN, async {
        Engine::attach(
            backing.clone(),
            Arc::new(FakeCryptoProvider::new(1024)),
            options(),
        )
        .await
        .unwrap();
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_write_retains_admission_and_orders_later_write() {
    let (backing, engine) = fixture().await;
    backing.gate.operation.store(WRITE, Ordering::SeqCst);
    let first_engine = engine.clone();
    let first = tokio::spawn(async move { first_engine.write(0, &[0x42; 1024], true).await });
    backing.gate.entered.notified().await;
    first.abort();
    let _ = first.await;
    let active = engine.monitoring_snapshot().stats.active_callbacks;
    let second_engine = engine.clone();
    let second = tokio::spawn(async move { second_engine.write(0, &[0x43; 1024], true).await });
    tokio::task::yield_now().await;
    let overtook = second.is_finished();
    backing.gate.release();
    second.await.unwrap().unwrap();
    assert_eq!(
        active, 1,
        "cancelled caller released in-flight I/O admission"
    );
    assert!(!overtook, "a later write overtook the detached write");
    assert!(!backing.gate.stalled.load(Ordering::SeqCst));
    assert_eq!(engine.read(0, 1024).await.unwrap(), vec![0x43; 1024]);
    assert_eq!(engine.monitoring_snapshot().stats.active_callbacks, 0);
}

#[tokio::test(flavor = "current_thread")]
async fn stopping_checkpoint_worker_waits_for_dispatched_space_query() {
    let backing = backing();
    let engine = Engine::attach(
        backing.clone(),
        Arc::new(FakeCryptoProvider::new(1024)),
        low_space_options(),
    )
    .await
    .unwrap();

    backing.gate.operation.store(SPACE, Ordering::SeqCst);
    engine.write(0, &[0x51; 1024], false).await.unwrap();
    engine.write(1024, &[0x51; 1024], false).await.unwrap();
    backing.gate.entered.notified().await;

    let stopping_engine = engine.clone();
    let stopping = tokio::spawn(async move {
        stopping_engine.stop_checkpoint_worker().await;
    });
    let peer_engine = engine.clone();
    let peer = tokio::spawn(async move {
        peer_engine.stop_checkpoint_worker().await;
    });
    tokio::task::yield_now().await;
    assert!(
        !stopping.is_finished(),
        "worker stop returned while dispatched storage was still running"
    );
    assert!(
        !peer.is_finished(),
        "concurrent worker stop returned before the worker exited"
    );

    backing.gate.release();
    stopping.await.unwrap();
    peer.await.unwrap();
    engine.stop_checkpoint_worker().await;
    assert!(!backing.gate.stalled.load(Ordering::SeqCst));
    assert_eq!(
        engine.stats().await.checkpoints_total,
        0,
        "a stopped worker dispatched checkpoint work after its space query"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_worker_stop_does_not_detach_the_worker() {
    let backing = backing();
    let engine = Engine::attach(
        backing.clone(),
        Arc::new(FakeCryptoProvider::new(1024)),
        low_space_options(),
    )
    .await
    .unwrap();

    backing.gate.operation.store(SPACE, Ordering::SeqCst);
    engine.write(0, &[0x61; 1024], false).await.unwrap();
    engine.write(1024, &[0x61; 1024], false).await.unwrap();
    backing.gate.entered.notified().await;

    let first_engine = engine.clone();
    let first = tokio::spawn(async move {
        first_engine.stop_checkpoint_worker().await;
    });
    tokio::task::yield_now().await;
    assert!(!first.is_finished());
    first.abort();
    let _ = first.await;

    let second_engine = engine.clone();
    let second = tokio::spawn(async move {
        second_engine.stop_checkpoint_worker().await;
    });
    tokio::task::yield_now().await;
    assert!(
        !second.is_finished(),
        "cancelling the first stop waiter detached the running worker"
    );

    backing.gate.release();
    second.await.unwrap();
    assert!(!backing.gate.stalled.load(Ordering::SeqCst));
}

async fn canary_fixture(
    existing: bool,
    legacy: bool,
) -> (Arc<SlowBacking>, Arc<maki_core::volume::Volume>) {
    let backing = if existing || legacy {
        let (backing, engine) = fixture().await;
        engine.stop_checkpoint_worker().await;
        drop(engine);
        if legacy {
            backing.remove(maki_format::layout::KEY_CANARY_A).unwrap();
            backing.remove(maki_format::layout::KEY_CANARY_B).unwrap();
        }
        backing
    } else {
        backing()
    };
    let volume = maki_core::volume::Volume::recover(backing.clone(), Default::default()).unwrap();
    (backing, Arc::new(volume))
}

async fn verify(volume: Arc<maki_core::volume::Volume>) {
    let superblock = volume.superblock();
    let context = maki_crypto::CryptoContext {
        volume_uuid: superblock.volume_uuid,
        format_version: superblock.format_version,
        crypto_compatibility_id: superblock.crypto_compatibility_id.clone(),
    };
    let provider = maki_crypto::checked::CheckedProvider::pinned(
        Arc::new(FakeCryptoProvider::new(1024)),
        1024,
    );
    maki_core::engine::verify_key_canary(volume, &provider, &context, true)
        .await
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn canary_storage_keeps_current_thread_runtime_responsive() {
    // Existing canary load/repair, first publication, and legacy ciphertext
    // probing all execute the real public verification API.
    for (existing, legacy, operation) in [
        (true, false, READ),
        (true, false, WRITE),
        (true, false, SYNC),
        (true, false, DIRSYNC),
        (false, false, OPEN),
        (false, false, WRITE),
        (false, false, SYNC),
        (false, false, DIRSYNC),
        (false, true, READ),
    ] {
        let (backing, volume) = canary_fixture(existing, legacy).await;
        responsive(&backing.gate, operation, verify(volume)).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_canary_publication_retains_volume_lock_until_storage_finishes() {
    let (backing, volume) = canary_fixture(false, false).await;
    backing.gate.operation.store(WRITE, Ordering::SeqCst);
    let verification = tokio::spawn(verify(volume));
    backing.gate.entered.notified().await;
    verification.abort();
    assert!(verification.await.unwrap_err().is_cancelled());
    assert!(backing.try_lock(maki_format::layout::VOLUME_LOCK).is_err());
    backing.gate.release();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(lock) = backing.try_lock(maki_format::layout::VOLUME_LOCK) {
                drop(lock);
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("cancelled canary storage retained the lock after completion");
    assert!(!backing.gate.stalled.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_freshness_work_retains_admission_before_other_callbacks() {
    let backing = backing();
    let mut options = options();
    options.limits.max_active_callbacks = 1;
    options.limits.max_plaintext_bytes = 1024;
    let engine = Engine::attach(
        backing.clone(),
        Arc::new(FakeCryptoProvider::new(1024)),
        options,
    )
    .await
    .unwrap();
    engine.stop_checkpoint_worker().await;
    backing.freshness_calls.store(0, Ordering::SeqCst);
    backing.gate.operation.store(FRESHNESS, Ordering::SeqCst);
    let first_engine = engine.clone();
    let first = tokio::spawn(async move { first_engine.read(0, 1024).await });
    backing.gate.entered.notified().await;
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let stats = engine.stats().await;
    let occupied = (stats.admission_slots, stats.plaintext_bytes_in_flight);

    for _ in 0..128 {
        let read = engine.read(0, 1024);
        tokio::pin!(read);
        assert!(futures_util::poll!(&mut read).is_pending());
        let write = engine.write(0, &[0x55; 1024], false);
        tokio::pin!(write);
        assert!(futures_util::poll!(&mut write).is_pending());
        let zero = engine.write_zeroes(0, 1024, false);
        tokio::pin!(zero);
        assert!(futures_util::poll!(&mut zero).is_pending());
        let flush = engine.flush();
        tokio::pin!(flush);
        assert!(futures_util::poll!(&mut flush).is_pending());
    }
    let freshness_calls = backing.freshness_calls.load(Ordering::SeqCst);
    backing.gate.release();
    assert_eq!(
        occupied,
        (1, 1024),
        "cancelled blocking freshness lost its admission permit"
    );
    assert_eq!(
        freshness_calls, 1,
        "queued callbacks dispatched freshness before admission"
    );
    tokio::time::timeout(Duration::from_secs(2), engine.write_zeroes(512, 512, true))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(engine.read(0, 1024).await.unwrap(), vec![0; 1024]);
    assert_eq!(engine.stats().await.admission_slots, 0);
}

/// A backing without a freshness authority answers every check with Ok, so
/// a request does not pay a blocking-pool round trip to ask it before its
/// storage work; one with an authority is still asked first. The checks
/// inside the storage work are made either way.
#[tokio::test]
async fn requests_ask_only_a_freshness_authority_before_their_storage_work() {
    let (backing, engine) = fixture().await;
    engine.stop_checkpoint_worker().await;
    let calls = |without_authority: bool| {
        let backing = backing.clone();
        let engine = engine.clone();
        async move {
            backing
                .without_authority
                .store(without_authority, Ordering::SeqCst);
            let mut counts = Vec::new();
            for request in 0..4 {
                let before = backing.freshness_calls.load(Ordering::SeqCst);
                match request {
                    0 => assert_eq!(engine.read(0, 1024).await.unwrap(), vec![0x31; 1024]),
                    1 => engine.write(1024, &[0x33; 1024], false).await.unwrap(),
                    2 => engine.write(2048 + 512, &[0x34; 512], false).await.unwrap(),
                    _ => engine.write_zeroes(1024, 1024, false).await.unwrap(),
                }
                counts.push(backing.freshness_calls.load(Ordering::SeqCst) - before);
            }
            counts
        }
    };
    let with = calls(false).await;
    let without = calls(true).await;
    let skipped: Vec<usize> = with.iter().zip(&without).map(|(a, b)| a - b).collect();
    assert_eq!(
        skipped,
        vec![1; 4],
        "with authority {with:?}, without {without:?}"
    );
}

/// Only the backings whose freshness check is the default `Ok(())` declare
/// no authority; any other backing is asked unless it says otherwise, so one
/// that overrides the check alone keeps the engine's early check.
#[test]
fn only_backings_without_a_freshness_check_skip_its_dispatch() {
    let dir = tempfile::tempdir().unwrap();
    assert!(!MemBacking::new().has_freshness_authority());
    assert!(!FileBacking::new(dir.path())
        .unwrap()
        .has_freshness_authority());
    assert!(CrashableBacking::new().has_freshness_authority());
}

#[tokio::test]
async fn sparse_reads_check_the_snapshot_independently_of_its_length() {
    let backing = backing();
    let engine = Engine::attach(
        backing.clone(),
        Arc::new(FakeCryptoProvider::new(1024)),
        options(),
    )
    .await
    .unwrap();
    engine.stop_checkpoint_worker().await;
    for len in [1024, 4096, 16384] {
        backing.freshness_calls.store(0, Ordering::SeqCst);
        assert_eq!(engine.read(0, len).await.unwrap(), vec![0; len]);
        assert_eq!(backing.freshness_calls.load(Ordering::SeqCst), 2);
    }
}
