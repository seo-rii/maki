use super::*;
use async_trait::async_trait;
use maki_core::engine::{CheckpointPolicy, EngineOptions};
use maki_crypto::{
    CiphertextUnit, CryptoCapabilities, CryptoContext, CryptoError, CryptoProvider, PlaintextUnit,
    SecretBuffer,
};
use maki_format::{geometry::Geometry, init, superblock::Superblock};
use maki_test_support::{CrashableBacking, FakeCryptoProvider};
use std::sync::atomic::AtomicBool;

struct ReplayProvider {
    inner: FakeCryptoProvider,
    stale: AtomicBool,
    writes: Mutex<Vec<Vec<u8>>>,
}

#[async_trait]
impl CryptoProvider for ReplayProvider {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        self.inner.capabilities().await
    }

    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        tokio::task::yield_now().await;
        let encrypted = self.inner.encrypt_batch(context, items).await?;
        for item in items.iter().filter(|item| item.unit_index == 0) {
            self.writes
                .lock()
                .unwrap()
                .push(item.data.expose().to_vec());
        }
        Ok(encrypted)
    }

    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        let mut plaintext = self.inner.decrypt_batch(context, items).await?;
        if self.stale.load(Ordering::Acquire) {
            let writes = self.writes.lock().unwrap();
            for item in plaintext.iter_mut().filter(|item| item.unit_index == 0) {
                item.data = SecretBuffer::from_slice(&writes[writes.len() - 2]);
            }
        }
        Ok(plaintext)
    }
}

async fn fixture() -> (Engine, Arc<ReplayProvider>) {
    let provider = Arc::new(ReplayProvider {
        inner: FakeCryptoProvider::new(4096),
        stale: AtomicBool::new(false),
        writes: Mutex::new(Vec::new()),
    });
    let engine = attach_provider(provider.clone()).await;
    provider.writes.lock().unwrap().clear();
    (engine, provider)
}

async fn attach_provider(provider: Arc<dyn CryptoProvider>) -> Engine {
    attach_with_backing(provider, Arc::new(CrashableBacking::new())).await
}

async fn attach_with_backing(
    provider: Arc<dyn CryptoProvider>,
    backing: Arc<CrashableBacking>,
) -> Engine {
    init::create_volume(
        backing.as_ref(),
        Superblock {
            generation: 0,
            volume_uuid: "00000000-0000-0000-0000-000000000046".parse().unwrap(),
            provider_type: "fake".into(),
            crypto_compatibility_id: "test-profile-v1".into(),
            key_identity: "k".into(),
            geometry: Geometry::compute(512, 4096, 512, 4104, 128 * 4096, 16 * 4096).unwrap(),
            format_version: 1,
            created_unix: 0,
        },
    )
    .unwrap();
    Engine::attach(
        backing,
        provider,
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

/// Retain each setup ciphertext, then acknowledge selected encrypt calls with
/// that old value. The real Engine completes writes successfully, while a later
/// read sees the setup bytes. No production fault switch is needed.
struct AckWithoutDataProvider {
    inner: FakeCryptoProvider,
    armed: AtomicBool,
    discard_unit: Option<u64>,
    setup_ciphertexts: Mutex<HashMap<u64, Vec<u8>>>,
    discarded: AtomicU64,
}

#[async_trait]
impl CryptoProvider for AckWithoutDataProvider {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        self.inner.capabilities().await
    }

    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        let mut encrypted = self.inner.encrypt_batch(context, items).await?;
        if self.armed.load(Ordering::Acquire) {
            let mut setup = self.setup_ciphertexts.lock().unwrap();
            for item in &mut encrypted {
                if let Some(old) = setup.get(&item.unit_index) {
                    if self.discard_unit.is_none_or(|unit| unit == item.unit_index) {
                        item.data.clone_from(old);
                        self.discarded.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    setup.insert(item.unit_index, item.data.clone());
                }
            }
        }
        Ok(encrypted)
    }

    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        self.inner.decrypt_batch(context, items).await
    }
}

async fn faulty_fixture(discard_unit: Option<u64>) -> (Engine, Arc<AckWithoutDataProvider>) {
    let provider = Arc::new(AckWithoutDataProvider {
        inner: FakeCryptoProvider::new(4096),
        armed: AtomicBool::new(false),
        discard_unit,
        setup_ciphertexts: Mutex::new(HashMap::new()),
        discarded: AtomicU64::new(0),
    });
    let engine = attach_provider(provider.clone()).await;
    provider.armed.store(true, Ordering::Release);
    (engine, provider)
}

#[tokio::test]
async fn mixed_final_verification_rejects_acknowledged_but_discarded_writes() {
    // The wrapped 50% plan and the no-wrap default-sized working set both read
    // only setup slots during measurement. Each must fail on final readback.
    for (slots, ops, read_percent) in [(100, 1000, 50), (32, 32, 70)] {
        let (engine, provider) = faulty_fixture(None).await;
        let mut options = options();
        options.ops = ops;
        options.read_percent = Some(read_percent);
        let result = run(engine, &options, slots * 4096).await;
        let error = result
            .err()
            .expect("discarded measured writes passed the benchmark");
        assert!(
            error.starts_with("final verification failed at offset 0"),
            "{error}"
        );
        assert_eq!(
            provider.discarded.load(Ordering::Relaxed),
            ops - ops * read_percent / 100
        );
    }
}

#[tokio::test]
async fn mixed_final_verification_checks_the_last_write_without_a_later_measured_read() {
    // Index 6 is the last measured operation, a write to unit 6. All earlier
    // writes and every measured read are correct; only final readback can fail.
    let (engine, provider) = faulty_fixture(Some(6)).await;
    let mut options = options();
    options.ops = 7;
    options.read_percent = Some(50);
    let result = run(engine, &options, 8 * 4096).await;
    let error = result
        .err()
        .expect("the last discarded write passed the benchmark");
    assert_eq!(
        error,
        "final verification failed at offset 24576 (expected generation 1)"
    );
    assert_eq!(provider.discarded.load(Ordering::Relaxed), 1);
}

fn options() -> Options {
    Options {
        config_path: Default::default(),
        destroy_data: false,
        json: true,
        fua: false,
        ops: 16,
        io_size: 4096,
        concurrency: 8,
        random: false,
        read_percent: None,
        working_set: Some(4096),
        flush_every: None,
        concurrent_flush_every: None,
        seed: 1,
    }
}

#[tokio::test]
async fn sampled_resource_usage_matches_the_full_snapshot() {
    let (engine, _) = fixture().await;
    engine.write(0, &[0x21; 4096], false).await.unwrap();
    let usage = engine.resource_usage();
    let full = engine.monitoring_snapshot().stats;
    assert_eq!(usage.active_callbacks, full.active_callbacks);
    assert_eq!(
        usage.plaintext_bytes_in_flight,
        full.plaintext_bytes_in_flight
    );
    assert_eq!(usage.overlay_bytes, full.overlay_bytes);
    assert_eq!(usage.journal_pending_bytes, full.journal_pending_bytes);
}

fn samples() -> Samples {
    Samples {
        writes: Latencies::new(),
        reads: Latencies::new(),
        flushes: Latencies::new(),
        concurrent_flushes: Some(Latencies::new()),
        writes_during_flush: Latencies::new(),
        writes_without_flush: Latencies::new(),
        reads_during_flush: Latencies::new(),
        reads_without_flush: Latencies::new(),
    }
}

#[tokio::test]
async fn queued_workers_do_not_count_as_pending_engine_calls() {
    let (engine, _) = fixture().await;
    let options = options();
    let slots = options.ops;
    let oracle = Arc::new(Oracle::new(slots, &options).unwrap());
    let pending = Arc::new(Pending::default());
    let mut samples = samples();
    let mut writes = std::pin::pin!(phase(
        &engine,
        &options,
        slots,
        Kind::Write,
        &oracle,
        &pending,
        &mut samples,
    ));

    // On this current-thread runtime, the first poll queues a distinct-slot
    // cohort and waits for a result before any worker can run.
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(writes.as_mut().poll(&mut cx).is_pending());
    assert_eq!(pending.current.load(Ordering::SeqCst), 0);
    assert_eq!(pending.peak.load(Ordering::SeqCst), 0);

    writes.await.unwrap();
    assert!(pending.peak.load(Ordering::SeqCst) > 0);
    assert_eq!(pending.current.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn same_address_previous_generation_fails_the_real_read_phase() {
    let (engine, provider) = fixture().await;
    let options = options();
    let oracle = Arc::new(Oracle::new(1, &options).unwrap());
    let pending = Arc::new(Pending::default());
    let mut samples = samples();
    phase(
        &engine,
        &options,
        1,
        Kind::Write,
        &oracle,
        &pending,
        &mut samples,
    )
    .await
    .unwrap();
    let generations: Vec<_> = provider
        .writes
        .lock()
        .unwrap()
        .iter()
        .map(|bytes| u64::from_le_bytes(bytes[8..16].try_into().unwrap()))
        .collect();
    assert_eq!(generations, (1..=16).collect::<Vec<_>>());
    provider.stale.store(true, Ordering::Release);
    let error = phase(
        &engine,
        &options,
        1,
        Kind::Read,
        &oracle,
        &pending,
        &mut samples,
    )
    .await
    .unwrap_err();
    assert_eq!(
        error,
        "read verification failed at offset 0 (expected generation 16)"
    );
    assert_eq!(samples.reads.report().samples, 0);
    assert_eq!(oracle.generations[0].load(Ordering::Acquire), 16);
    provider.stale.store(false, Ordering::Release);
    phase(
        &engine,
        &options,
        1,
        Kind::Read,
        &oracle,
        &pending,
        &mut samples,
    )
    .await
    .unwrap();
    assert_eq!(samples.reads.report().samples, 16);
}

#[tokio::test]
async fn hot_address_mixed_reads_follow_successful_writes_in_submission_order() {
    let (engine, provider) = fixture().await;
    let mut options = options();
    options.ops = 32;
    options.read_percent = Some(50);
    options.random = true;
    let result = run(engine, &options, 4096).await.unwrap();
    assert_eq!(result.reads.report().samples, 16);
    assert_eq!(result.writes.report().samples, 16);
    assert_eq!(result.resources.oracle_generation_bytes, 8);
    assert_eq!(result.resources.pending_operations_at_exit, 0);
    assert_eq!(result.verification.written_slots, 1);
    assert_eq!(result.verification.read_after_write_verified_slots, 1);
    assert_eq!(result.verification.final_sweep_verified_slots, 1);
    let generations: Vec<_> = provider
        .writes
        .lock()
        .unwrap()
        .iter()
        .map(|bytes| u64::from_le_bytes(bytes[8..16].try_into().unwrap()))
        .collect();
    assert_eq!(generations, (0..=16).collect::<Vec<_>>());
}

#[tokio::test]
async fn measured_read_coverage_survives_a_later_unread_overwrite() {
    let (engine, _) = fixture().await;
    let mut options = options();
    options.ops = 1;
    let oracle = Arc::new(Oracle::new(1, &options).unwrap());
    let pending = Arc::new(Pending::default());
    let mut samples = samples();
    for kind in [Kind::Write, Kind::Read, Kind::Write] {
        phase(&engine, &options, 1, kind, &oracle, &pending, &mut samples)
            .await
            .unwrap();
    }
    assert_eq!(
        oracle.state(0).load(Ordering::Acquire) & !READ_AFTER_WRITE_FLAG,
        2
    );
    assert_eq!(samples.reads.report().samples, 1);
    let verification = verify_final(&engine, &options, &oracle).await.unwrap();
    assert_eq!(verification.written_slots, 1);
    assert_eq!(verification.read_after_write_verified_slots, 1);
    assert_eq!(verification.final_sweep_verified_slots, 1);
    assert_eq!(samples.reads.report().samples, 1);
}

#[tokio::test]
async fn rejected_write_does_not_advance_expected_generation() {
    let (engine, provider) = fixture().await;
    let mut options = options();
    options.ops = 1;
    let oracle = Arc::new(Oracle::new(1, &options).unwrap());
    provider
        .inner
        .fail_next([CryptoError::NonRetryableRequest("injected".into())]);
    let result = phase(
        &engine,
        &options,
        1,
        Kind::Write,
        &oracle,
        &Arc::new(Pending::default()),
        &mut samples(),
    )
    .await;
    assert!(result.unwrap_err().contains("write at offset 0 failed"));
    assert_eq!(oracle.generations[0].load(Ordering::Acquire), 0);
    assert!(provider.writes.lock().unwrap().is_empty());
}

#[test]
fn oracle_tracks_the_initialized_address_range() {
    let mut options = options();
    for (ops, expected) in [(1, 1), (32, 32), (48, 32)] {
        options.ops = ops;
        assert_eq!(
            Oracle::new(32, &options).unwrap().generations.len(),
            expected
        );
    }
    options.ops = 1;
    options.random = true;
    let sparse = Oracle::new(32, &options).unwrap();
    assert_eq!(sparse.generations.len(), 1);
    assert_eq!(sparse.slot_index, [random_slot(0, options.seed, 32)]);
    options.ops = 16;
    let dense = Oracle::new(32, &options).unwrap();
    assert_eq!(dense.generations.len(), 32);
    assert!(dense.slot_index.is_empty());
    options.random = false;
    options.read_percent = Some(100);
    assert_eq!(Oracle::new(32, &options).unwrap().generations.len(), 32);
}

#[test]
fn oracle_capacity_has_an_explicit_byte_bound() {
    let max_slots = MAX_ORACLE_BYTES / std::mem::size_of::<AtomicU64>() as u64;
    assert!(validate_oracle_capacity(max_slots).is_ok());
    assert!(validate_oracle_capacity(max_slots + 1).is_err());
    assert!(validate_oracle_capacity(u64::MAX).is_err());
    let oracle = Oracle::new(
        512,
        &Options {
            read_percent: Some(100),
            ..options()
        },
    )
    .unwrap();
    assert_eq!(oracle.generations.len(), 512);
}

#[tokio::test]
async fn benchmark_reports_writer_release_failure() {
    use maki_test_support::crash_backing::FaultOp;

    let backing = Arc::new(CrashableBacking::new());
    let engine =
        attach_with_backing(Arc::new(FakeCryptoProvider::new(4096)), backing.clone()).await;
    backing.set_fault_hook(Some(Arc::new(|op| {
        matches!(op, FaultOp::ReleaseWriter).then(|| std::io::Error::other("witness unavailable"))
    })));
    let error = run(engine, &options(), 4096)
        .await
        .err()
        .expect("benchmark reported success after failed release");
    assert!(error.contains("writer release failed"), "{error}");
    assert!(error.contains("witness unavailable"), "{error}");
}

#[tokio::test]
async fn repeated_benchmark_rejects_prior_run_data() {
    let (engine, _) = faulty_fixture(None).await;
    let mut options = options();
    options.ops = 1;
    run(engine.clone(), &options, 4096).await.unwrap();
    let error = run(engine, &options, 4096)
        .await
        .err()
        .expect("old write passed verification");
    assert!(error.contains("read verification failed"), "{error}");
}

#[test]
fn payload_distinguishes_every_crypto_unit_in_a_large_request() {
    let bytes = data_for(uuid::Uuid::new_v4(), 0, 1, 16 * 1024);
    let units = bytes
        .as_chunks::<4096>()
        .0
        .iter()
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(units.len(), 4);
}

#[tokio::test]
async fn the_threshold_requests_a_flush_only_after_polling_the_engine() {
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    let requests = FlushRequests {
        sender,
        submitted: AtomicU64::new(1),
        every: 2,
    };
    let pending = Pending::default();
    let mut polls = 0;
    let engine_call = std::future::poll_fn(|_| {
        polls += 1;
        if polls == 1 {
            assert!(
                receiver.try_recv().is_err(),
                "FLUSH preceded the engine call"
            );
            std::task::Poll::Pending
        } else {
            assert_eq!(receiver.try_recv(), Ok(()));
            std::task::Poll::Ready(())
        }
    });
    let mut tracked = std::pin::pin!(pending.track(engine_call, Some(&requests)));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(tracked.as_mut().poll(&mut cx).is_pending());
    assert!(tracked.as_mut().poll(&mut cx).is_ready());
    assert_eq!(requests.submitted.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn cohorts_without_a_threshold_do_not_start_a_flush_worker() {
    async fn tasks_added(every: Option<u64>) -> usize {
        let (engine, _) = fixture().await;
        let mut options = options();
        options.concurrency = 1;
        options.ops = 1;
        options.concurrent_flush_every = every;
        let oracle = Arc::new(Oracle::new(1, &options).unwrap());
        let pending = Arc::new(Pending::default());
        let mut samples = samples();
        let mut writes = std::pin::pin!(phase(
            &engine,
            &options,
            1,
            Kind::Write,
            &oracle,
            &pending,
            &mut samples,
        ));
        // The current-thread runtime cannot schedule spawned tasks during this poll.
        let metrics = tokio::runtime::Handle::current().metrics();
        let before = metrics.num_alive_tasks();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(writes.as_mut().poll(&mut cx).is_pending());
        let added = metrics.num_alive_tasks() - before;
        writes.await.unwrap();
        added
    }
    let baseline = tasks_added(None).await;
    assert_eq!(tasks_added(Some(2)).await, baseline);
    assert_eq!(tasks_added(Some(1)).await, baseline + 1);
}

#[tokio::test]
async fn only_an_active_flusher_takes_the_accumulated_histogram() {
    let (engine, _) = fixture().await;
    let pending = Arc::new(Pending::default());
    let mut histogram = Some(Latencies::new());
    assert!(ConcurrentFlusher::for_cohort(&engine, &pending, &mut histogram, 2, 0, 1).is_none());
    histogram.as_mut().unwrap().record(Duration::ZERO);
    let worker = ConcurrentFlusher::for_cohort(&engine, &pending, &mut histogram, 2, 1, 2).unwrap();
    assert!(histogram.is_none());
    worker.requests.submitted();
    assert_eq!(worker.finish().await.unwrap().report().samples, 2);
}

#[tokio::test]
async fn flush_thresholds_continue_across_drained_cohorts() {
    let (engine, _) = fixture().await;
    let mut options = options();
    options.ops = 9;
    options.flush_every = Some(2);
    options.concurrent_flush_every = Some(3);
    let result = run(engine, &options, 4 * 4096).await.unwrap();
    assert_eq!(result.concurrent_flushes.report().samples, 3);
    assert_eq!(result.flushes.report().samples, 5);
}

#[tokio::test]
async fn a_serial_phase_polls_the_engine_in_its_first_poll() {
    let (engine, _) = fixture().await;
    let mut options = options();
    options.concurrency = 1;
    let oracle = Arc::new(Oracle::new(options.ops, &options).unwrap());
    let pending = Arc::new(Pending::default());
    let mut samples = samples();
    let mut writes = std::pin::pin!(phase(
        &engine,
        &options,
        options.ops,
        Kind::Write,
        &oracle,
        &pending,
        &mut samples
    ));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(writes.as_mut().poll(&mut cx).is_pending());
    assert_eq!(pending.peak.load(Ordering::SeqCst), 1);
    writes.await.unwrap();
    assert_eq!(pending.current.load(Ordering::SeqCst), 0);
}

/// Once armed, each encryption takes one permit of the gate (none at first)
/// or passes once it closes, so a measured write stays inside its engine call
/// for as long as the test needs.
struct GatedProvider {
    inner: FakeCryptoProvider,
    armed: AtomicBool,
    gate: tokio::sync::Semaphore,
}

#[async_trait]
impl CryptoProvider for GatedProvider {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        self.inner.capabilities().await
    }

    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        if self.armed.load(Ordering::Acquire) {
            if let Ok(permit) = self.gate.acquire().await {
                permit.forget();
            }
        }
        self.inner.encrypt_batch(context, items).await
    }

    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        self.inner.decrypt_batch(context, items).await
    }
}

#[tokio::test]
async fn a_concurrent_flush_runs_while_writes_are_in_flight_and_marks_them() {
    // The drained `--flush-every` barrier never overlaps a measured request,
    // so it cannot show what a FLUSH holding the volume's exclusive lock
    // costs the requests around it. This mode issues FLUSH from its own task
    // while the cohort runs and classifies each request by overlap.
    let provider = Arc::new(GatedProvider {
        inner: FakeCryptoProvider::new(4096),
        armed: AtomicBool::new(false),
        gate: tokio::sync::Semaphore::new(0),
    });
    let engine = attach_provider(provider.clone()).await;
    provider.armed.store(true, Ordering::Release);
    let mut options = options();
    // Writes 0 and 1 wait at the gate. One of them passes; its completion
    // submits write 2, the third operation, which requests the FLUSH.
    options.ops = 3;
    options.concurrency = 2;
    options.concurrent_flush_every = Some(3);
    let oracle = Arc::new(Oracle::new(3, &options).unwrap());
    let pending = Arc::new(Pending::default());
    let mut samples = samples();
    let writes = phase(
        &engine,
        &options,
        3,
        Kind::Write,
        &oracle,
        &pending,
        &mut samples,
    );
    // A backstop, not a timing assumption: a missing FLUSH fails the test
    // instead of leaving it spinning.
    let release = async {
        tokio::time::timeout(Duration::from_secs(60), async {
            while pending.current.load(Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("both writes wait at the gate");
        assert_eq!(pending.barriers_begun.load(Ordering::SeqCst), 0);
        provider.gate.add_permits(1);
        // The FLUSH begins after the first write ended and ends while the
        // other one still waits at the gate.
        tokio::time::timeout(Duration::from_secs(60), async {
            while pending.barriers_ended.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a concurrent FLUSH ends while a write waits");
        assert!(pending.current.load(Ordering::SeqCst) >= 1);
        provider.gate.close();
    };
    let (result, ()) = tokio::join!(writes, release);
    result.unwrap();
    assert_eq!(
        samples
            .concurrent_flushes
            .as_ref()
            .unwrap()
            .report()
            .samples,
        1
    );
    assert_eq!(pending.barriers_begun.load(Ordering::SeqCst), 1);
    assert_eq!(pending.barriers_ended.load(Ordering::SeqCst), 1);
    // The write that waited through the FLUSH overlapped it; the one that
    // ended before the FLUSH was requested did not. Write 2 may be either.
    let during = samples.writes_during_flush.report().samples;
    let without = samples.writes_without_flush.report().samples;
    assert!(
        (1..=2).contains(&during),
        "{during} writes during the FLUSH"
    );
    assert!((1..=2).contains(&without), "{without} writes without it");
    assert_eq!(during + without, 3);
    assert_eq!(samples.writes.report().samples, 3);
    // The cohort's drained FLUSH stays in its own histogram.
    assert_eq!(samples.flushes.report().samples, 1);
    assert_eq!(pending.current.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_request_overlaps_exactly_the_barriers_in_progress_during_its_call() {
    // A barrier is held open by a oneshot until the test lets it end.
    async fn barrier_open(
        pending: &Arc<Pending>,
    ) -> (tokio::sync::oneshot::Sender<()>, JoinSet<()>) {
        let (end, ended) = tokio::sync::oneshot::channel::<()>();
        let mut task = JoinSet::new();
        let held = pending.clone();
        task.spawn(async move {
            held.barrier(async {
                let _ = ended.await;
            })
            .await;
        });
        while pending.barriers_begun.load(Ordering::SeqCst)
            == pending.barriers_ended.load(Ordering::SeqCst)
        {
            tokio::task::yield_now().await;
        }
        (end, task)
    }
    async fn close(barrier: (tokio::sync::oneshot::Sender<()>, JoinSet<()>)) {
        let (end, mut task) = barrier;
        end.send(()).unwrap();
        task.join_next().await.unwrap().unwrap();
    }
    let pending = Arc::new(Pending::default());

    // No barrier at all.
    let mark = pending.barrier_mark();
    assert!(!pending.overlapped(mark));

    // A barrier that ended before the call began does not count.
    close(barrier_open(&pending).await).await;
    let mark = pending.barrier_mark();
    assert!(!pending.overlapped(mark));

    // In progress when the call begins, ended before it ends.
    let barrier = barrier_open(&pending).await;
    let mark = pending.barrier_mark();
    close(barrier).await;
    assert!(pending.overlapped(mark));

    // In progress when the call begins and still when it ends.
    let barrier = barrier_open(&pending).await;
    let mark = pending.barrier_mark();
    assert!(pending.overlapped(mark));
    close(barrier).await;

    // Begun and ended within the call.
    let mark = pending.barrier_mark();
    close(barrier_open(&pending).await).await;
    assert!(pending.overlapped(mark));

    // Begun during the call and still in progress when it ends.
    let mark = pending.barrier_mark();
    let barrier = barrier_open(&pending).await;
    assert!(pending.overlapped(mark));
    close(barrier).await;

    // A barrier whose future is dropped unfinished still ends.
    let barrier = barrier_open(&pending).await;
    let (_end, mut task) = barrier;
    task.abort_all();
    while task.join_next().await.is_some() {}
    let mark = pending.barrier_mark();
    assert!(!pending.overlapped(mark));
}

#[tokio::test]
async fn without_concurrent_flushes_no_request_overlaps_a_barrier() {
    let (engine, _) = fixture().await;
    let mut options = options();
    options.read_percent = Some(50);
    options.flush_every = Some(4);
    let result = run(engine, &options, 4 * 4096).await.unwrap();
    assert_eq!(result.concurrent_flushes.report().samples, 0);
    assert_eq!(result.flushes.report().samples, 4);
    assert_eq!(result.writes_during_flush.report().samples, 0);
    assert_eq!(result.reads_during_flush.report().samples, 0);
    assert_eq!(result.writes_without_flush.report().samples, 8);
    assert_eq!(result.reads_without_flush.report().samples, 8);
}

#[tokio::test]
async fn a_mixed_run_with_concurrent_flushes_verifies_and_accounts_every_request() {
    for concurrency in [1, 8] {
        let (engine, _) = fixture().await;
        let mut options = options();
        options.ops = 64;
        options.concurrency = concurrency;
        options.read_percent = Some(50);
        options.random = true;
        options.concurrent_flush_every = Some(4);
        let result = run(engine, &options, 8 * 4096).await.unwrap();
        let issued = result.concurrent_flushes.report().samples;
        assert!((1..=16).contains(&issued), "{issued} concurrent flushes");
        // One drained FLUSH ends the single cohort, as before.
        assert_eq!(result.flushes.report().samples, 1);
        assert_eq!(
            result.writes_during_flush.report().samples
                + result.writes_without_flush.report().samples,
            result.writes.report().samples
        );
        assert_eq!(
            result.reads_during_flush.report().samples
                + result.reads_without_flush.report().samples,
            result.reads.report().samples
        );
        assert_eq!(result.verification.final_sweep_verified_slots, 8);
    }
}

thread_local! {
    pub(super) static IO_TASKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static SEQUENCERS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static PATTERN_BUFFERS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[tokio::test]
async fn measured_reads_and_final_sweep_verify_without_building_write_buffers() {
    let (engine, _) = fixture().await;
    let mut options = options();
    options.ops = 1;
    options.concurrency = 1;
    let oracle = Arc::new(Oracle::new(1, &options).unwrap());
    let pending = Arc::new(Pending::default());
    let mut samples = samples();
    PATTERN_BUFFERS.set(0);
    phase(
        &engine,
        &options,
        1,
        Kind::Write,
        &oracle,
        &pending,
        &mut samples,
    )
    .await
    .unwrap();
    assert_eq!(PATTERN_BUFFERS.replace(0), 1);
    phase(
        &engine,
        &options,
        1,
        Kind::Read,
        &oracle,
        &pending,
        &mut samples,
    )
    .await
    .unwrap();
    let measured = PATTERN_BUFFERS.replace(0);
    let report = verify_final(&engine, &options, &oracle).await.unwrap();
    assert_eq!(report.final_sweep_verified_slots, 1);
    assert_eq!((measured, PATTERN_BUFFERS.get()), (0, 0));
}

#[test]
fn verification_checks_length_and_partial_pattern_blocks() {
    let id = uuid::Uuid::from_bytes([0x71; 16]);
    let offset = 512;
    let generation = 9;
    for size in [0, 1, 31, 32, 33, 65] {
        let mut data = data_for(id, offset, generation, size);
        assert!(matches_data(&data, id, offset, generation, size));
        assert!(!matches_data(&data, id, offset, generation, size + 1));
        if let Some(last) = data.last_mut() {
            *last ^= 1;
            assert!(!matches_data(&data, id, offset, generation, size));
        }
    }
    let data = data_for(id, offset, generation, 65);
    assert!(!matches_data(&data, id, offset, generation, 64));
    assert!(!matches_data(&data, id, offset + 1, generation, 65));
    assert!(!matches_data(&data, id, offset, generation + 1, 65));
    assert!(!matches_data(
        &data,
        uuid::Uuid::nil(),
        offset,
        generation,
        65
    ));
}

#[tokio::test]
async fn a_failed_run_still_releases_the_writer_and_reports_both_failures() {
    use maki_test_support::crash_backing::FaultOp;

    let provider = Arc::new(AckWithoutDataProvider {
        inner: FakeCryptoProvider::new(4096),
        armed: AtomicBool::new(false),
        discard_unit: None,
        setup_ciphertexts: Mutex::new(HashMap::new()),
        discarded: AtomicU64::new(0),
    });
    let backing = Arc::new(CrashableBacking::new());
    let engine = attach_with_backing(provider.clone(), backing.clone()).await;
    provider.armed.store(true, Ordering::Release);
    let released = Arc::new(AtomicU64::new(0));
    let attempts = released.clone();
    backing.set_fault_hook(Some(Arc::new(move |op| {
        matches!(op, FaultOp::ReleaseWriter).then(|| {
            attempts.fetch_add(1, Ordering::SeqCst);
            std::io::Error::other("witness unavailable")
        })
    })));
    let mut options = options();
    options.ops = 32;
    options.read_percent = Some(70);
    let error = run(engine, &options, 32 * 4096)
        .await
        .err()
        .expect("discarded measured writes passed the benchmark");
    assert_eq!(released.load(Ordering::SeqCst), 1);
    // The run's own failure comes first and is kept whole.
    assert!(
        error.starts_with("final verification failed at offset 0"),
        "{error}"
    );
    assert!(
        error.contains("the writer could not be released: witness unavailable"),
        "{error}"
    );
}

/// Unit 0's encryption fails at once; unit 1's waits for that failure, then
/// takes many polls to end and records that it did.
struct FailFirstProvider {
    inner: FakeCryptoProvider,
    armed: AtomicBool,
    failed: tokio::sync::Notify,
    slow_finished: AtomicBool,
}

#[async_trait]
impl CryptoProvider for FailFirstProvider {
    async fn capabilities(&self) -> Result<CryptoCapabilities, CryptoError> {
        self.inner.capabilities().await
    }

    async fn encrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[PlaintextUnit],
    ) -> Result<Vec<CiphertextUnit>, CryptoError> {
        if self.armed.load(Ordering::Acquire) {
            if items.iter().any(|item| item.unit_index == 0) {
                self.failed.notify_one();
                return Err(CryptoError::NonRetryableRequest("refused".into()));
            }
            self.failed.notified().await;
            for _ in 0..100 {
                tokio::task::yield_now().await;
            }
            let encrypted = self.inner.encrypt_batch(context, items).await;
            self.slow_finished.store(true, Ordering::Release);
            return encrypted;
        }
        self.inner.encrypt_batch(context, items).await
    }

    async fn decrypt_batch(
        &self,
        context: &CryptoContext,
        items: &[CiphertextUnit],
    ) -> Result<Vec<PlaintextUnit>, CryptoError> {
        self.inner.decrypt_batch(context, items).await
    }
}

#[tokio::test]
async fn a_failed_run_releases_the_writer_only_after_its_requests_end() {
    use maki_test_support::crash_backing::FaultOp;

    let provider = Arc::new(FailFirstProvider {
        inner: FakeCryptoProvider::new(4096),
        armed: AtomicBool::new(false),
        failed: tokio::sync::Notify::new(),
        slow_finished: AtomicBool::new(false),
    });
    let backing = Arc::new(CrashableBacking::new());
    let engine = attach_with_backing(provider.clone(), backing.clone()).await;
    provider.armed.store(true, Ordering::Release);
    // What the in-flight write had done when the writer was released.
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (observed, slow) = (seen.clone(), provider.clone());
    backing.set_fault_hook(Some(Arc::new(move |op| {
        if matches!(op, FaultOp::ReleaseWriter) {
            observed
                .lock()
                .unwrap()
                .push(slow.slow_finished.load(Ordering::Acquire));
        }
        None
    })));
    let mut options = options();
    options.ops = 2;
    options.concurrency = 2;
    let error = run(engine, &options, 2 * 4096)
        .await
        .err()
        .expect("a refused write passed the benchmark");
    assert!(error.starts_with("write at offset 0 failed"), "{error}");
    assert!(!error.contains("released"), "{error}");
    assert_eq!(*seen.lock().unwrap(), [true]);
}

#[tokio::test]
async fn only_cohorts_that_can_repeat_an_address_allocate_sequencers() {
    let mut options = options();
    options.ops = 13;
    let slots = 4;
    // Short cohorts can straddle the end of the working set. No address
    // recurs within the cohort until it exceeds a complete turn.
    for (every, random, needs_locks, tasks) in [
        (1, true, false, 0),
        (1, false, false, 0),
        (3, false, false, 12),
        (4, false, false, 12),
        (5, false, true, 13),
        (3, true, true, 12),
    ] {
        options.random = random;
        options.flush_every = Some(every);
        let (engine, _) = fixture().await;
        let oracle = Arc::new(Oracle::new(slots, &options).unwrap());
        let mut samples = samples();
        IO_TASKS.set(0);
        SEQUENCERS.set(0);
        phase(
            &engine,
            &options,
            slots,
            Kind::Write,
            &oracle,
            &Arc::new(Pending::default()),
            &mut samples,
        )
        .await
        .unwrap();
        // A last cohort of one runs inline even after parallel cohorts.
        assert_eq!(IO_TASKS.get(), tasks);
        assert_eq!(SEQUENCERS.get() > 0, needs_locks);
        assert_eq!(samples.writes.report().samples, options.ops);
        assert_eq!(
            samples.flushes.report().samples,
            options.ops.div_ceil(every)
        );
        let report = verify_final(&engine, &options, &oracle).await.unwrap();
        assert_eq!(report.final_sweep_verified_slots, report.written_slots);
    }
}

#[tokio::test]
async fn a_failed_concurrent_flush_is_joined_even_after_an_io_failure() {
    use maki_test_support::crash_backing::FaultOp;
    for initial in [None, Some("earlier request failed".to_owned())] {
        let backing = Arc::new(CrashableBacking::new());
        let engine =
            attach_with_backing(Arc::new(FakeCryptoProvider::new(4096)), backing.clone()).await;
        engine.write(0, &[42; 4096], false).await.unwrap();
        backing.set_fault_hook(Some(Arc::new(|op| {
            matches!(op, FaultOp::SyncData { path } if path.starts_with("journal/seg-"))
                .then(|| std::io::Error::other("concurrent sync refused"))
        })));
        let pending = Arc::new(Pending::default());
        let mut samples = samples();
        let worker = ConcurrentFlusher::for_cohort(
            &engine,
            &pending,
            &mut samples.concurrent_flushes,
            1,
            0,
            1,
        )
        .unwrap();
        worker.requests.submitted();
        let failure = samples
            .finish_cohort(JoinSet::new(), Some(worker), initial.clone())
            .await
            .unwrap_err();
        if let Some(first) = initial {
            assert_eq!(failure, first);
        } else {
            assert!(failure.starts_with("concurrent flush failed"), "{failure}");
        }
        assert_eq!(pending.barriers_ended.load(Ordering::SeqCst), 1);
        engine.stop_checkpoint_worker().await;
    }
}
