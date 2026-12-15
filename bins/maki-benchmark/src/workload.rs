use crate::{latency::Latencies, Options};
use maki_core::engine::Engine;
use serde::Serialize;
use std::collections::HashMap;
use std::future::{poll_fn, Future};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

#[derive(Serialize)]
pub struct Description {
    pub mode: &'static str,
    pub access: &'static str,
    pub read_percent: Option<u64>,
    pub working_set_bytes: u64,
    pub flush_every_operations: Option<u64>,
    pub concurrent_flush_every_operations: Option<u64>,
    pub seed: u64,
}
#[derive(Serialize)]
pub struct SetupReport {
    pub writes: u64,
    pub flushes: u64,
    pub elapsed_seconds: f64,
}
#[derive(Default, Serialize)]
pub struct VerificationReport {
    pub written_slots: u64,
    pub read_after_write_verified_slots: u64,
    pub final_sweep_verified_slots: u64,
    pub final_sweep_elapsed_seconds: f64,
}
#[derive(Default, Serialize)]
pub struct ResourceReport {
    pub oracle_generation_bytes: u64,
    pub oracle_slot_index_bytes: u64,
    pub peak_pending_operations: u64,
    pub pending_operations_at_exit: u64,
    pub observed_peak_active_callbacks: u64,
    pub observed_peak_plaintext_bytes: u64,
    pub observed_peak_overlay_bytes: u64,
    pub observed_peak_journal_pending_bytes: u64,
    pub monitor_samples: u64,
    pub monitor_interval_ms: u64,
    pub process_peak_rss_bytes: Option<u64>,
    pub rss_source: Option<&'static str>,
}
pub struct Measurements {
    pub writes: Latencies,
    pub reads: Latencies,
    pub flushes: Latencies,
    pub concurrent_flushes: Latencies,
    pub writes_during_flush: Latencies,
    pub writes_without_flush: Latencies,
    pub reads_during_flush: Latencies,
    pub reads_without_flush: Latencies,
    /// The write phase, or the whole workload in mixed mode. Every
    /// measured FLUSH falls in this interval: phased reads issue none.
    pub write_elapsed: Duration,
    pub read_elapsed: Duration,
    pub final_flush_us: f64,
    pub setup: SetupReport,
    pub verification: VerificationReport,
    pub resources: ResourceReport,
}
/// Engine calls in progress: measured reads and writes (`current`, `peak`)
/// and concurrent FLUSH barriers (`barriers_begun`, `barriers_ended`).
#[derive(Default)]
struct Pending {
    current: AtomicU64,
    peak: AtomicU64,
    barriers_begun: AtomicU64,
    barriers_ended: AtomicU64,
}
impl Pending {
    async fn track<F: Future>(
        &self,
        operation: F,
        mut flush_requests: Option<&FlushRequests>,
    ) -> (F::Output, Duration, bool) {
        let count = self.current.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(count, Ordering::SeqCst);
        let _guard = PendingGuard(self);
        let mark = self.barrier_mark();
        let began = Instant::now();
        let mut operation = std::pin::pin!(operation);
        poll_fn(|cx| {
            let polled = operation
                .as_mut()
                .poll(cx)
                .map(|output| (output, began.elapsed(), self.overlapped(mark)));
            // The first poll has submitted the operation to the engine. If
            // it already finished, its sample was recorded before this FLUSH.
            if let Some(requests) = flush_requests.take() {
                requests.submitted();
            }
            polled
        })
        .await
    }

    async fn barrier<F: Future>(&self, flush: F) -> F::Output {
        self.barriers_begun.fetch_add(1, Ordering::SeqCst);
        let _guard = BarrierGuard(self);
        flush.await
    }

    /// Taken before a request's engine call; pass it to `overlapped` after.
    fn barrier_mark(&self) -> u64 {
        self.barriers_ended.load(Ordering::SeqCst)
    }

    /// A barrier overlapped the call if it began before the call ended and
    /// had not ended when the call began: every barrier counted as begun now
    /// and not yet counted as ended at the mark.
    fn overlapped(&self, mark: u64) -> bool {
        self.barriers_begun.load(Ordering::SeqCst) > mark
    }
}
struct PendingGuard<'a>(&'a Pending);
impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.0.current.fetch_sub(1, Ordering::SeqCst);
    }
}
struct BarrierGuard<'a>(&'a Pending);
impl Drop for BarrierGuard<'_> {
    fn drop(&mut self) {
        self.0.barriers_ended.fetch_add(1, Ordering::SeqCst);
    }
}

struct Samples {
    writes: Latencies,
    reads: Latencies,
    flushes: Latencies,
    // An active concurrent FLUSH worker owns the accumulated histogram.
    concurrent_flushes: Option<Latencies>,
    writes_during_flush: Latencies,
    writes_without_flush: Latencies,
    reads_during_flush: Latencies,
    reads_without_flush: Latencies,
}

/// Issues FLUSH from a task of its own while a cohort's requests run. One
/// FLUSH runs at a time and at most one more waits: a request that arrives
/// while one waits joins it, as a database's group commit would.
struct ConcurrentFlusher {
    requests: Arc<FlushRequests>,
    task: JoinSet<Result<Latencies, String>>,
}

impl ConcurrentFlusher {
    fn for_cohort(
        engine: &Engine,
        pending: &Arc<Pending>,
        samples: &mut Option<Latencies>,
        every: u64,
        first: u64,
        end: u64,
    ) -> Option<Self> {
        // Completed operation counts in this cohort are (first, end].
        if first / every == end / every {
            return None;
        }
        let mut latencies = samples.take().expect("the previous cohort drained");
        let (sender, mut received) = tokio::sync::mpsc::channel(1);
        let engine = engine.clone();
        let pending = pending.clone();
        let mut task = JoinSet::new();
        task.spawn(async move {
            while received.recv().await.is_some() {
                let began = Instant::now();
                pending
                    .barrier(engine.flush())
                    .await
                    .map_err(|error| format!("concurrent flush failed: {error}"))?;
                latencies.record(began.elapsed());
            }
            Ok(latencies)
        });
        let requests = Arc::new(FlushRequests {
            sender,
            submitted: AtomicU64::new(first),
            every,
        });
        Some(Self { requests, task })
    }

    /// Wait for the requested FLUSHes and return their latencies.
    async fn finish(self) -> Result<Latencies, String> {
        let Self { requests, mut task } = self;
        drop(requests);
        task.join_next()
            .await
            .expect("one flusher task")
            .map_err(|error| format!("flush worker failed: {error}"))?
    }
}

struct FlushRequests {
    sender: tokio::sync::mpsc::Sender<()>,
    submitted: AtomicU64,
    every: u64,
}

impl FlushRequests {
    fn submitted(&self) {
        let submitted = self.submitted.fetch_add(1, Ordering::Relaxed) + 1;
        if submitted.is_multiple_of(self.every) {
            // A full queue already has a FLUSH pending. A closed queue's
            // worker error is returned by ConcurrentFlusher::finish.
            let _ = self.sender.try_send(());
        }
    }
}
#[derive(Clone, Copy)]
enum Kind {
    Write,
    Read,
    Mixed,
}

const MAX_ORACLE_BYTES: u64 = 64 * 1024 * 1024;
// At most MAX_OPERATIONS (< 2^63) successful writes can reach a slot. Keep
// measured read coverage in the spare bit without increasing the oracle's
// eight-byte-per-slot allocation. A later write retains this historical flag.
const READ_AFTER_WRITE_FLAG: u64 = 1 << 63;
const _: () = assert!(crate::MAX_OPERATIONS < READ_AFTER_WRITE_FLAG);

pub fn validate_oracle_capacity(slots: u64) -> Result<(), String> {
    if slots == 0 || slots > MAX_ORACLE_BYTES / std::mem::size_of::<AtomicU64>() as u64 {
        return Err("working-set needs more than the 64 MiB generation-oracle budget".into());
    }
    Ok(())
}

struct Oracle {
    run_id: uuid::Uuid,
    generations: Vec<AtomicU64>,
    // Sorted physical slots for a sparse phased random run. Dense oracles
    // use the slot number directly as their generation index.
    slot_index: Vec<u64>,
}

impl Oracle {
    fn new(slots: u64, options: &Options) -> Result<Self, String> {
        validate_oracle_capacity(slots)?;
        let mut slot_index = Vec::new();
        let tracked = if options.read_percent.is_some() {
            slots
        } else if !options.random {
            slots.min(options.ops)
        } else if options.ops <= slots / 4 {
            // Both phases use the same seeded addresses. Even with no
            // collisions, index + generations take at most half the dense budget.
            slot_index
                .try_reserve_exact(options.ops as usize)
                .map_err(|_| "cannot allocate the bounded oracle slot index")?;
            slot_index
                .extend((0..options.ops).map(|index| random_slot(index, options.seed, slots)));
            slot_index.sort_unstable();
            slot_index.dedup();
            slot_index.len() as u64
        } else {
            slots
        };

        let mut generations = Vec::new();
        generations
            .try_reserve_exact(tracked as usize)
            .map_err(|_| "cannot allocate the bounded generation oracle")?;
        generations.resize_with(tracked as usize, || AtomicU64::new(0));
        Ok(Self {
            run_id: uuid::Uuid::new_v4(),
            generations,
            slot_index,
        })
    }

    fn state(&self, slot: u64) -> &AtomicU64 {
        let index = if self.slot_index.is_empty() {
            slot as usize
        } else {
            self.slot_index
                .binary_search(&slot)
                .expect("phased address was indexed at setup")
        };
        &self.generations[index]
    }
}
fn random_slot(index: u64, seed: u64, slots: u64) -> u64 {
    // SplitMix64: reproducible independent address draws, without an address
    // vector proportional to the operation count or working-set size.
    let mut value = index.wrapping_add(seed).wrapping_add(0x9e3779b97f4a7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d049bb133111eb);
    (value ^ (value >> 31)) % slots
}

fn pattern_blocks(
    run_id: uuid::Uuid,
    offset: u64,
    generation: u64,
) -> impl Iterator<Item = [u8; 32]> {
    let mut pattern = [0; 32];
    pattern[8..16].copy_from_slice(&generation.to_le_bytes());
    pattern[16..].copy_from_slice(run_id.as_bytes());
    (0..).map(move |index: u64| {
        let position = offset + index * pattern.len() as u64;
        pattern[..8].copy_from_slice(&position.to_le_bytes());
        pattern
    })
}

fn data_for(run_id: uuid::Uuid, offset: u64, generation: u64, size: usize) -> Vec<u8> {
    #[cfg(test)]
    tests::PATTERN_BUFFERS.with(|count| count.set(count.get() + 1));
    let mut bytes = vec![0; size];
    for (chunk, pattern) in bytes
        .chunks_mut(32)
        .zip(pattern_blocks(run_id, offset, generation))
    {
        chunk.copy_from_slice(&pattern[..chunk.len()]);
    }
    bytes
}

fn matches_data(
    actual: &[u8],
    run_id: uuid::Uuid,
    offset: u64,
    generation: u64,
    size: usize,
) -> bool {
    actual.len() == size
        && actual
            .chunks(32)
            .zip(pattern_blocks(run_id, offset, generation))
            .all(|(chunk, pattern)| chunk == &pattern[..chunk.len()])
}

struct Operation {
    slot: u64,
    read: bool,
    size: usize,
    fua: bool,
}

struct Sample {
    slot: u64,
    read: bool,
    elapsed: Duration,
    overlapped: bool,
}

impl Operation {
    fn at(index: u64, slots: u64, options: &Options, kind: Kind) -> Self {
        let read = match kind {
            Kind::Read => true,
            Kind::Write => false,
            Kind::Mixed => {
                let percent = options.read_percent.expect("mixed has a ratio");
                (index + 1) * percent / 100 > index * percent / 100
            }
        };
        let slot = if options.random {
            random_slot(index, options.seed, slots)
        } else {
            index % slots
        };
        Self {
            slot,
            read,
            size: options.io_size,
            fua: options.fua,
        }
    }

    async fn run(
        self,
        engine: &Engine,
        oracle: &Oracle,
        pending: &Pending,
        flush_requests: Option<&FlushRequests>,
    ) -> Result<Sample, String> {
        let Self {
            slot,
            read,
            size,
            fua,
        } = self;
        let offset = slot * size as u64;
        let state = oracle.state(slot);
        let previous = state.load(Ordering::Acquire) & !READ_AFTER_WRITE_FLAG;
        let generation = if read { previous } else { previous + 1 };
        let elapsed;
        let overlapped;
        if read {
            let result;
            (result, elapsed, overlapped) = pending
                .track(engine.read(offset, size), flush_requests)
                .await;
            let actual =
                result.map_err(|error| format!("read at offset {offset} failed: {error}"))?;
            if !matches_data(&actual, oracle.run_id, offset, generation, size) {
                return Err(format!("read verification failed at offset {offset} (expected generation {generation})"));
            }
            if generation > 0 {
                state.fetch_or(READ_AFTER_WRITE_FLAG, Ordering::Release);
            }
        } else {
            let data = data_for(oracle.run_id, offset, generation, size);
            let result;
            (result, elapsed, overlapped) = pending
                .track(engine.write(offset, &data, fua), flush_requests)
                .await;
            result.map_err(|error| format!("write at offset {offset} failed: {error}"))?;
            // A rejected/cancelled write must not advance the
            // expected value used by a later read.
            state.fetch_add(1, Ordering::Release);
        }
        Ok(Sample {
            slot,
            read,
            elapsed,
            overlapped,
        })
    }
}

impl Samples {
    fn record(&mut self, sample: Sample) {
        let Sample {
            read,
            elapsed,
            overlapped,
            ..
        } = sample;
        let (all, split) = match (read, overlapped) {
            (true, true) => (&mut self.reads, &mut self.reads_during_flush),
            (true, false) => (&mut self.reads, &mut self.reads_without_flush),
            (false, true) => (&mut self.writes, &mut self.writes_during_flush),
            (false, false) => (&mut self.writes, &mut self.writes_without_flush),
        };
        all.record(elapsed);
        split.record(elapsed);
    }

    /// Even on error the writer must outlive every submitted request.
    /// Drain the requests before waiting for FLUSH because each can own
    /// a sender. Preserve the first I/O error if FLUSH also failed.
    async fn finish_cohort(
        &mut self,
        mut jobs: JoinSet<Result<Sample, String>>,
        flusher: Option<ConcurrentFlusher>,
        failure: Option<String>,
    ) -> Result<(), String> {
        if failure.is_some() {
            while jobs.join_next().await.is_some() {}
        }
        let flushed = match flusher {
            Some(worker) => Some(worker.finish().await),
            None => None,
        };
        if let Some(error) = failure {
            return Err(error);
        }
        if let Some(result) = flushed {
            self.concurrent_flushes = Some(result?);
        }
        Ok(())
    }
}

/// At most `concurrency` jobs/results exist. Completion order drives refill;
/// an occupied address delays submission until its preceding I/O ends.
async fn phase(
    engine: &Engine,
    options: &Options,
    slots: u64,
    kind: Kind,
    oracle: &Arc<Oracle>,
    pending: &Arc<Pending>,
    samples: &mut Samples,
) -> Result<f64, String> {
    let mut first = 0;
    let mut final_flush_us = 0.0;
    let flush = !matches!(kind, Kind::Read);
    let group = if flush {
        options.flush_every.unwrap_or(options.ops)
    } else {
        options.ops
    };
    while first < options.ops {
        let end = first.saturating_add(group).min(options.ops);
        let mut jobs = JoinSet::new();
        // Only addresses with an outstanding job/result need a sequencer.
        // The map therefore contains at most `concurrency` entries.
        // A single operation runs inline even if the requested concurrency
        // is higher. With several callers, a sequential
        // cohort of at most `slots` operations visits each address at
        // most once, even when index % slots wraps back to zero.
        let parallel = options.concurrency > 1 && end - first > 1;
        let mut sequencers =
            (parallel && (options.random || end - first > slots)).then(HashMap::new);
        let mut next = first;
        let mut failure = None;
        // A cohort's own FLUSHes end before its drained FLUSH below begins,
        // so that barrier keeps its meaning and its latency.
        let flusher = options
            .concurrent_flush_every
            .filter(|_| flush)
            .and_then(|every| {
                ConcurrentFlusher::for_cohort(
                    engine,
                    pending,
                    &mut samples.concurrent_flushes,
                    every,
                    first,
                    end,
                )
            });
        while next < end || !jobs.is_empty() {
            let result = if next < end && jobs.len() < options.concurrency {
                let request = Operation::at(next, slots, options, kind);
                next += 1;
                let slot = request.slot;
                let engine = engine.clone();
                // Acquire in submission order, before spawning. Keeping the
                // guard through I/O and the oracle update serializes an
                // address's reads/writes even if task scheduling reorders.
                let sequence = if let Some(sequencers) = &mut sequencers {
                    let (lock, outstanding) = sequencers.entry(slot).or_insert_with(|| {
                        #[cfg(test)]
                        tests::SEQUENCERS.with(|n| n.set(n.get() + 1));
                        (Arc::new(tokio::sync::Mutex::new(())), 0usize)
                    });
                    *outstanding += 1;
                    Some(lock.clone().lock_owned().await)
                } else {
                    None
                };
                let oracle = oracle.clone();
                let pending = pending.clone();
                let flush_requests = flusher.as_ref().map(|worker| worker.requests.clone());
                let operation = async move {
                    let _sequence = sequence;
                    request
                        .run(&engine, &oracle, &pending, flush_requests.as_deref())
                        .await
                };
                if parallel {
                    #[cfg(test)]
                    tests::IO_TASKS.with(|n| n.set(n.get() + 1));
                    jobs.spawn(operation);
                    continue;
                }
                operation.await
            } else {
                jobs.join_next()
                    .await
                    .expect("one pending job")
                    .map_err(|error| format!("I/O worker failed: {error}"))
                    .and_then(|done| done)
            };
            let sample = match result {
                Ok(done) => done,
                Err(error) => {
                    failure = Some(error);
                    break;
                }
            };
            // Earlier completed results can share their address with newer
            // tasks or results; retain their common lock until all are joined.
            if let Some(sequencers) = &mut sequencers {
                let outstanding = &mut sequencers
                    .get_mut(&sample.slot)
                    .expect("submitted address")
                    .1;
                *outstanding -= 1;
                if *outstanding == 0 {
                    sequencers.remove(&sample.slot);
                }
            }
            samples.record(sample);
        }
        samples.finish_cohort(jobs, flusher, failure).await?;
        if flush {
            // A periodic FLUSH follows a drained cohort, so its watermark is
            // defined independently of request completion/reordering.
            let began = Instant::now();
            engine
                .flush()
                .await
                .map_err(|error| format!("flush failed: {error}"))?;
            let elapsed = began.elapsed();
            samples.flushes.record(elapsed);
            final_flush_us = elapsed.as_secs_f64() * 1e6;
        }
        first = end;
    }
    Ok(final_flush_us)
}

/// Check the final expected value after measurement has drained. Sequential
/// mixed plans can read only setup slots, so measured reads are insufficient.
/// One request at a time keeps this independent sweep's memory bounded by I/O
/// size. Unwritten phased slots were never initialized and must be skipped.
async fn verify_final(
    engine: &Engine,
    options: &Options,
    oracle: &Oracle,
) -> Result<VerificationReport, String> {
    let began = Instant::now();
    let mut report = VerificationReport::default();
    for (index, state) in oracle.generations.iter().enumerate() {
        let slot = oracle
            .slot_index
            .get(index)
            .copied()
            .unwrap_or(index as u64);
        let state = state.load(Ordering::Acquire);
        let generation = state & !READ_AFTER_WRITE_FLAG;
        if generation > 0 {
            report.written_slots += 1;
        } else if options.read_percent.is_none() {
            continue;
        }
        if state & READ_AFTER_WRITE_FLAG != 0 {
            report.read_after_write_verified_slots += 1;
        }
        let offset = slot * options.io_size as u64;
        let actual = engine
            .read(offset, options.io_size)
            .await
            .map_err(|error| {
                format!("final verification read at offset {offset} failed: {error}")
            })?;
        if !matches_data(&actual, oracle.run_id, offset, generation, options.io_size) {
            return Err(format!(
                "final verification failed at offset {offset} (expected generation {generation})"
            ));
        }
        report.final_sweep_verified_slots += 1;
    }
    report.final_sweep_elapsed_seconds = began.elapsed().as_secs_f64();
    Ok(report)
}

fn observe(engine: &Engine, resources: &Mutex<ResourceReport>) {
    let stats = engine.resource_usage();
    let mut report = resources.lock().unwrap();
    report.monitor_samples += 1;
    report.observed_peak_active_callbacks = report
        .observed_peak_active_callbacks
        .max(stats.active_callbacks);
    report.observed_peak_plaintext_bytes = report
        .observed_peak_plaintext_bytes
        .max(stats.plaintext_bytes_in_flight);
    report.observed_peak_overlay_bytes =
        report.observed_peak_overlay_bytes.max(stats.overlay_bytes);
    report.observed_peak_journal_pending_bytes = report
        .observed_peak_journal_pending_bytes
        .max(stats.journal_pending_bytes);
}
fn peak_rss() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read("/proc/self/status")
            .ok()?
            .split(|&byte| byte == b'\n')
            .find_map(|line| {
                let value = std::str::from_utf8(line.strip_prefix(b"VmHWM:")?).ok()?;
                value
                    .split_ascii_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()?
                    .checked_mul(1024)
            })
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub async fn run(
    engine: Engine,
    options: &Options,
    working_set_bytes: u64,
) -> Result<Measurements, String> {
    let measured = measure(&engine, options, working_set_bytes).await;
    // Every request has ended, whether the run succeeded or not. Wait for
    // any background checkpoint before returning the writer to its
    // authority: an unreleased remote writer refuses the next run's claim
    // until a takeover, so a failed run releases it too and reports a
    // failed release after its own failure.
    engine.stop_checkpoint_worker().await;
    let released = engine.release_writer().await;
    match (measured, released) {
        (Ok(measurements), Ok(())) => Ok(measurements),
        (Ok(_), Err(error)) => Err(format!("writer release failed: {error}")),
        (Err(failure), Ok(())) => Err(failure),
        (Err(failure), Err(error)) => Err(format!(
            "{failure}; additionally the writer could not be released: {error}"
        )),
    }
}

async fn measure(
    engine: &Engine,
    options: &Options,
    working_set_bytes: u64,
) -> Result<Measurements, String> {
    let slots = working_set_bytes / options.io_size as u64;
    let oracle = Arc::new(Oracle::new(slots, options)?);
    let began = Instant::now();
    let mut setup = SetupReport {
        writes: 0,
        flushes: 0,
        elapsed_seconds: 0.0,
    };
    if options.read_percent.is_some() {
        // Reads may be scheduled before any measured write. Initialize the
        // complete working set at generation zero before measured writes
        // start advancing each address independently.
        for slot in 0..slots {
            let offset = slot * options.io_size as u64;
            engine
                .write(
                    offset,
                    &data_for(oracle.run_id, offset, 0, options.io_size),
                    false,
                )
                .await
                .map_err(|error| format!("setup write at offset {offset} failed: {error}"))?;
            setup.writes += 1;
        }
        engine
            .flush()
            .await
            .map_err(|error| format!("setup flush failed: {error}"))?;
        setup.flushes = 1;
    }
    setup.elapsed_seconds = began.elapsed().as_secs_f64();
    let pending = Arc::new(Pending::default());
    let observations = Arc::new(Mutex::new(ResourceReport::default()));
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let monitored_engine = engine.clone();
    let monitored = observations.clone();
    let monitor = tokio::spawn(async move {
        let start = tokio::time::Instant::now();
        let mut interval = tokio::time::interval_at(start, Duration::from_millis(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_sample_ms = None;
        tokio::pin!(stopped);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    // Tokio can still deliver catch-up ticks for short delays.
                    let sample_ms = start.elapsed().as_millis();
                    if last_sample_ms.replace(sample_ms) != Some(sample_ms) {
                        observe(&monitored_engine, &monitored);
                    }
                }
                _ = &mut stopped => break,
            }
        }
        observe(&monitored_engine, &monitored);
    });
    let mut samples = Samples {
        writes: Latencies::new(),
        reads: Latencies::new(),
        flushes: Latencies::new(),
        concurrent_flushes: Some(Latencies::new()),
        writes_during_flush: Latencies::new(),
        writes_without_flush: Latencies::new(),
        reads_during_flush: Latencies::new(),
        reads_without_flush: Latencies::new(),
    };
    let began = Instant::now();
    let result = async {
        if options.read_percent.is_some() {
            let final_flush_us = phase(
                engine,
                options,
                slots,
                Kind::Mixed,
                &oracle,
                &pending,
                &mut samples,
            )
            .await?;
            let elapsed = began.elapsed();
            Ok::<_, String>((elapsed, elapsed, final_flush_us))
        } else {
            let final_flush_us = phase(
                engine,
                options,
                slots,
                Kind::Write,
                &oracle,
                &pending,
                &mut samples,
            )
            .await?;
            let write_elapsed = began.elapsed();
            let reading = Instant::now();
            phase(
                engine,
                options,
                slots,
                Kind::Read,
                &oracle,
                &pending,
                &mut samples,
            )
            .await?;
            Ok((write_elapsed, reading.elapsed(), final_flush_us))
        }
    }
    .await;
    let _ = stop.send(());
    monitor
        .await
        .map_err(|error| format!("resource monitor failed: {error}"))?;
    let (write_elapsed, read_elapsed, final_flush_us) = result?;
    let mut resources = Arc::try_unwrap(observations)
        .map_err(|_| "resource monitor retained state")?
        .into_inner()
        .map_err(|_| "resource monitor state poisoned")?;
    resources.peak_pending_operations = pending.peak.load(Ordering::SeqCst);
    resources.oracle_generation_bytes =
        (oracle.generations.len() * std::mem::size_of::<AtomicU64>()) as u64;
    resources.oracle_slot_index_bytes =
        (oracle.slot_index.capacity() * std::mem::size_of::<u64>()) as u64;
    resources.pending_operations_at_exit = pending.current.load(Ordering::SeqCst);
    resources.monitor_interval_ms = 1;
    // Keep sweep I/O outside measured latency/throughput and sampled resources.
    // Lifetime RSS below includes all allocations through final verification.
    let verification = verify_final(engine, options, &oracle).await?;
    resources.process_peak_rss_bytes = peak_rss();
    resources.rss_source =
        if cfg!(target_os = "linux") && resources.process_peak_rss_bytes.is_some() {
            Some("linux-proc-self-status-VmHWM")
        } else {
            None
        };
    let Samples {
        writes,
        reads,
        flushes,
        concurrent_flushes,
        writes_during_flush,
        writes_without_flush,
        reads_during_flush,
        reads_without_flush,
    } = samples;
    Ok(Measurements {
        writes,
        reads,
        flushes,
        concurrent_flushes: concurrent_flushes.expect("the final cohort drained"),
        writes_during_flush,
        writes_without_flush,
        reads_during_flush,
        reads_without_flush,
        write_elapsed,
        read_elapsed,
        final_flush_us,
        setup,
        verification,
        resources,
    })
}

#[cfg(test)]
#[path = "workload_tests.rs"]
mod tests;
