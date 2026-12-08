//! A failed free-space query was logged at DEBUG only, so at the default
//! level an operator saw every write refused with ENOSPC and never the
//! query's error. The first failure after a query that answered is now a
//! WARN naming the error; repeats stay at DEBUG, and a query that answers
//! again re-arms the warning.
//!
//! One test in its own binary: the engine queries on blocking-pool threads,
//! so the log is captured with a process-wide subscriber.

use std::cell::Cell;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use maki_backing::{Backing, BackingFile, VolumeLock};
use maki_core::engine::{CheckpointPolicy, Engine, EngineOptions};
use maki_core::volume::VolumeOptions;
use maki_crypto::clock::{Clock, SleepFuture};
use maki_format::{geometry::Geometry, init, superblock::Superblock};
use maki_test_support::fake_provider::FakeCryptoProvider;
use maki_test_support::{CrashableBacking, ManualClock};

const UNIT: u32 = 1024;

// Stop a selected query after the backing has answered, at the moment the
// engine reads its publication timestamp. Other threads keep reading the clock.
thread_local! { static PAUSE_QUERY_TIMESTAMP: Cell<bool> = const { Cell::new(false) }; }

struct SampleClock {
    inner: ManualClock,
    entered: mpsc::Sender<()>,
    resume: Mutex<mpsc::Receiver<()>>,
}

impl Clock for SampleClock {
    fn now(&self) -> Duration {
        if PAUSE_QUERY_TIMESTAMP.with(|flag| flag.replace(false)) {
            self.entered.send(()).unwrap();
            self.resume
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
        }
        self.inner.now()
    }

    fn sleep(&self, duration: Duration) -> SleepFuture {
        self.inner.sleep(duration)
    }
}

#[derive(Default)]
struct SpaceBacking {
    storage: CrashableBacking,
    fail_query: AtomicBool,
    pause_next_query: AtomicBool,
}

impl Backing for SpaceBacking {
    fn open(&self, path: &str, create: bool) -> io::Result<Arc<dyn BackingFile>> {
        self.storage.open(path, create)
    }
    fn exists(&self, path: &str) -> io::Result<bool> {
        self.storage.exists(path)
    }
    fn remove(&self, path: &str) -> io::Result<()> {
        self.storage.remove(path)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.storage.rename(from, to)
    }
    fn create_dir_all(&self, path: &str) -> io::Result<()> {
        self.storage.create_dir_all(path)
    }
    fn list(&self, dir: &str) -> io::Result<Vec<String>> {
        self.storage.list(dir)
    }
    fn sync_dir(&self, dir: &str) -> io::Result<()> {
        self.storage.sync_dir(dir)
    }
    fn try_lock(&self, path: &str) -> io::Result<Box<dyn VolumeLock>> {
        self.storage.try_lock(path)
    }
    fn free_bytes(&self) -> io::Result<Option<u64>> {
        if self.fail_query.load(Ordering::SeqCst) {
            if self.pause_next_query.swap(false, Ordering::SeqCst) {
                PAUSE_QUERY_TIMESTAMP.with(|flag| flag.set(true));
            }
            Err(io::Error::from_raw_os_error(116))
        } else {
            self.storage.free_bytes()
        }
    }
}

#[derive(Clone)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn query_lines(buffer: &Lines) -> Vec<String> {
    String::from_utf8(buffer.0.lock().unwrap().clone())
        .unwrap()
        .lines()
        .filter(|line| line.contains("free-space query failed"))
        .map(str::to_string)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_failed_free_space_query_is_a_warning() {
    let buffer = Lines(Arc::new(Mutex::new(Vec::new())));
    let writer = buffer.clone();
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .finish(),
    )
    .unwrap();

    let backing = Arc::new(SpaceBacking::default());
    backing.storage.set_free_bytes(Some(u64::MAX / 2));
    init::create_volume(
        backing.as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: uuid::Uuid::from_u128(0xF5_0E77),
            provider_type: "fake".into(),
            crypto_compatibility_id: "test-profile-v1".into(),
            key_identity: "k".into(),
            geometry: Geometry::compute(
                512,
                UNIT,
                512,
                UNIT + 8,
                16 * UNIT as u64,
                8 * UNIT as u64,
            )
            .unwrap(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    let (entered, at_timestamp) = mpsc::channel();
    let (publish, resume) = mpsc::channel();
    let engine = Engine::attach(
        backing.clone() as Arc<dyn Backing>,
        Arc::new(FakeCryptoProvider::new(UNIT)),
        EngineOptions {
            volume: VolumeOptions {
                journal_segment_size: 8192,
            },
            checkpoint: CheckpointPolicy {
                journal_high_watermark_bytes: u64::MAX,
                journal_max_bytes: u64::MAX,
                max_pending_bytes: u64::MAX,
                emergency_reserve_bytes: 1 << 20,
                low_space_checkpoint_bytes: 0,
                interval: Duration::from_secs(3600),
            },
            clock: Some(Arc::new(SampleClock {
                inner: ManualClock::new(),
                entered,
                resume: Mutex::new(resume),
            })),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    engine.stop_checkpoint_worker().await;

    let refused = |text: String| {
        assert!(text.contains("free-space query failed"), "{text}");
        assert!(text.contains("os error 116"), "{text}");
    };
    backing.fail_query.store(true, Ordering::SeqCst);
    for _ in 0..3 {
        refused(
            engine
                .write(0, &[1; UNIT as usize], true)
                .await
                .unwrap_err()
                .to_string(),
        );
    }
    let failed = engine.monitoring_snapshot();
    assert_eq!(failed.stats.backing_free_bytes, None);
    assert!(failed
        .stats
        .backing_free_space_error
        .unwrap()
        .contains("os error 116"));
    assert_eq!(failed.backing_space_age, Some(Duration::ZERO));
    let lines = query_lines(&buffer);
    assert_eq!(lines.len(), 3, "{lines:#?}");
    assert!(
        lines[0].contains(" WARN ") && lines[0].contains("os error 116"),
        "{lines:#?}"
    );
    assert!(
        lines[1..].iter().all(|line| line.contains(" DEBUG ")),
        "{lines:#?}"
    );

    // A query that answers re-arms the warning.
    backing.fail_query.store(false, Ordering::SeqCst);
    engine.write(0, &[2; UNIT as usize], true).await.unwrap();
    let answered = engine.stats().await;
    assert_eq!(answered.backing_free_bytes, Some(u64::MAX / 2));
    assert_eq!(answered.backing_free_space_error, None);
    backing.fail_query.store(true, Ordering::SeqCst);
    backing.pause_next_query.store(true, Ordering::SeqCst);
    let writer = engine.clone();
    let pending = tokio::spawn(async move { writer.write(0, &[3; UNIT as usize], true).await });
    at_timestamp.recv_timeout(Duration::from_secs(10)).unwrap();
    let during = engine.monitoring_snapshot();
    publish.send(()).unwrap();
    refused(pending.await.unwrap().unwrap_err().to_string());
    assert_eq!(during.stats.backing_free_bytes, Some(u64::MAX / 2));
    assert_eq!(during.stats.backing_free_space_error, None);
    let lines = query_lines(&buffer);
    assert_eq!(lines.len(), 4, "{lines:#?}");
    assert!(lines[3].contains(" WARN "), "{lines:#?}");
}
