//! Randomized engine stress with a per-unit oracle.
//!
//! Suite 1 drives concurrent writers and readers through a small-journal
//! engine (inline and background checkpoints firing constantly) while a
//! chaos task injects provider faults, then crashes the backing and
//! recovers. Reads must never return a torn unit or a stamp that was never
//! issued, nor zeros or an older stamp once a newer write to the unit was
//! acknowledged before the read began. Each writer keeps a
//! `ReferenceBlockModel` of its own units: once the writers are quiescent
//! the live view, and after the crash recovery, must obey it, so recovery
//! returns every FUA/flush-acknowledged stamp or a newer acknowledged one.
//! A failed write may show in the live view only while no newer write to
//! its unit is acknowledged, and after a crash only while no newer write is
//! durable.
//!
//! Suite 2 sweeps the persistence failpoints through the *engine*
//! (admission, background worker, degraded state) instead of the bare
//! volume: while a failpoint fails I/O, writes keep being issued; once it
//! clears, the engine must recover to `Ready`, acknowledge again, and after
//! a crash return exactly the acknowledged data. Each failpoint must fire
//! in its window. The sweep covers every failpoint a fresh volume reaches,
//! some only after a primer failure; `ARMED_ELSEWHERE` names the suites that
//! arm the rest, and a scan of maki-core's sources holds both lists to
//! every `fp("...")` there.
//!
//! In debug builds every mutation also runs the overlay, journal, and volume
//! sanitizers (`check_invariants`), so accounting drift surfaces here first.

#![allow(clippy::await_holding_lock)]

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use uuid::Uuid;

use maki_core::engine::{CheckpointPolicy, Engine, EngineCacheConfig, EngineOptions, EngineState};
use maki_core::error::CoreError;
use maki_core::volume::VolumeOptions;
use maki_crypto::{CryptoError, CryptoProvider};
use maki_format::geometry::Geometry;
use maki_format::superblock::Superblock;
use maki_format::{init, layout};
use maki_test_support::crash_backing::FaultOp;
use maki_test_support::failpoints;
use maki_test_support::fake_provider::FakeCryptoProvider;
use maki_test_support::{CrashableBacking, ReferenceBlockModel};

const BLOCK: u32 = 512;
const UNIT: u32 = 1024;
const UNITS: u64 = 256;
const DEVICE_SIZE: u64 = UNITS * UNIT as u64;
const SEGMENT: u64 = 16 << 10;
const WRITERS: u64 = 4;
const UNITS_PER_WRITER: u64 = UNITS / WRITERS;
const ROUNDS: u16 = 300;

fn geometry() -> Geometry {
    Geometry::compute(BLOCK, UNIT, 512, UNIT + 8, DEVICE_SIZE, 64 * UNIT as u64).unwrap()
}

fn superblock() -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: Uuid::from_u128(0x57E55),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: geometry(),
        format_version: 1,
        created_unix: 0,
    }
}

fn provider() -> Arc<FakeCryptoProvider> {
    Arc::new(FakeCryptoProvider::new(UNIT))
}

fn options() -> EngineOptions {
    EngineOptions {
        volume: VolumeOptions {
            journal_segment_size: SEGMENT,
        },
        cache: Some(EngineCacheConfig {
            max_bytes: 32 * UNIT as u64,
            ttl: Duration::from_secs(5),
            verify_on_hit: false,
        }),
        checkpoint: CheckpointPolicy {
            journal_high_watermark_bytes: 3 * SEGMENT,
            journal_max_bytes: 8 * SEGMENT,
            max_pending_bytes: SEGMENT / 2,
            emergency_reserve_bytes: 0,
            low_space_checkpoint_bytes: 0,
            interval: Duration::from_millis(15),
        },
        ..Default::default()
    }
}

fn fresh() -> Arc<CrashableBacking> {
    let backing = Arc::new(CrashableBacking::new().with_tearing(512));
    init::create_volume(backing.as_ref(), superblock()).unwrap();
    backing
}

async fn attach(backing: &Arc<CrashableBacking>, provider: Arc<dyn CryptoProvider>) -> Arc<Engine> {
    Arc::new(
        Engine::attach(backing.process(), provider, options())
            .await
            .expect("attach"),
    )
}

/// 16-bit stamp: writer in the top nibble, round in the low 12 bits, so
/// every write carries a value of its own.
fn stamp(writer: u64, round: u16) -> u16 {
    assert!(writer < 16 && round < 4096);
    ((writer as u16) << 12) | round
}

fn stamp_bytes(stamp: u16, units: usize) -> Vec<u8> {
    stamp
        .to_be_bytes()
        .iter()
        .copied()
        .cycle()
        .take(UNIT as usize * units)
        .collect()
}

/// Decode a unit; panics on a torn unit (mixed stamps).
fn decode_stamp(unit: u64, buf: &[u8]) -> u16 {
    assert_eq!(buf.len(), UNIT as usize);
    let first = u16::from_be_bytes([buf[0], buf[1]]);
    for pair in buf.chunks(2) {
        let s = u16::from_be_bytes([pair[0], pair[1]]);
        assert_eq!(
            s, first,
            "unit {unit}: torn read ({first:#06x} vs {s:#06x})"
        );
    }
    first
}

fn tolerated(e: &CoreError) -> bool {
    match e {
        CoreError::Crypto(c) => c.is_retryable(),
        CoreError::Io(io) => {
            io.kind() == io::ErrorKind::StorageFull || io.raw_os_error() == Some(28)
        }
        _ => false,
    }
}

/// Every stamp issued to each unit, for the readers that run beside the
/// writers: while a write is in flight a read may show it or not.
type Issued = Arc<Mutex<BTreeMap<u64, BTreeSet<u16>>>>;

/// The newest acknowledged stamp of each unit. A unit has one writer, whose
/// stamps share its nibble and grow with its rounds, so a later write has
/// the larger stamp; a read that begins after an acknowledgement must
/// return that stamp or a later one (a failed write may have applied, but
/// only ever with a newer stamp), never zeros or an older one.
type Acked = Arc<Mutex<BTreeMap<u64, u16>>>;

/// A unit's content, checked not to be torn.
async fn read_raw(engine: &Engine, unit: u64) -> Result<Vec<u8>, CoreError> {
    let buf = engine.read(unit * UNIT as u64, UNIT as usize).await?;
    decode_stamp(unit, &buf);
    Ok(buf)
}

async fn read_unit(engine: &Engine, unit: u64) -> Result<u16, CoreError> {
    Ok(decode_stamp(unit, &read_raw(engine, unit).await?))
}

async fn check_stats(engine: &Engine) {
    let s = engine.stats().await;
    assert!(
        s.checkpoint_sequence <= s.durable_sequence && s.durable_sequence <= s.appended_sequence,
        "sequence order violated: {s:?}"
    );
    let policy = options().checkpoint;
    assert!(
        s.journal_total_bytes <= policy.journal_max_bytes + SEGMENT,
        "journal exceeded its cap: {s:?}"
    );
    assert!(
        s.overlay_bytes <= 2 * (policy.journal_max_bytes + 2 * SEGMENT),
        "overlay unbounded: {s:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_engine_stress_with_faults_checkpoints_and_crash() {
    let _serial = failpoints::test_lock();
    let backing = fresh();
    let fake = provider();
    let engine = attach(&backing, fake.clone()).await;
    let issued: Issued = Arc::new(Mutex::new(BTreeMap::new()));
    let acked: Acked = Arc::new(Mutex::new(BTreeMap::new()));

    let stop = Arc::new(AtomicBool::new(false));
    let chaos = {
        let fake = fake.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            let mut rng = StdRng::seed_from_u64(0xC4A05);
            while !stop.load(Ordering::SeqCst) {
                if fake.queued_failures() < 2 {
                    let e = if rng.random_bool(0.7) {
                        CryptoError::Retryable("chaos".into())
                    } else {
                        CryptoError::Throttled("chaos".into())
                    };
                    fake.fail_next([e]);
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
    };

    let mut writers = Vec::new();
    // Each writer owns a range of units and keeps the oracle of them: a
    // unit has one sequential writer, so everything a writer acknowledged
    // before its FLUSH is what that FLUSH makes durable, whatever the other
    // writers do meanwhile.
    for w in 0..WRITERS {
        let engine = engine.clone();
        let issued = issued.clone();
        let acked = acked.clone();
        writers.push(tokio::spawn(async move {
            let mut rng = StdRng::seed_from_u64(0xA0 + w);
            let base = w * UNITS_PER_WRITER;
            let mut model = ReferenceBlockModel::new(UNIT as usize, UNITS_PER_WRITER);
            let (mut ok, mut failed, mut flushes) = (0u32, 0u32, 0u32);
            for round in 1..=ROUNDS {
                let n = if rng.random_bool(0.2) { 2 } else { 1 };
                let unit = base + rng.random_range(0..UNITS_PER_WRITER - n + 1);
                let s = stamp(w, round);
                {
                    let mut issued = issued.lock().unwrap();
                    for u in unit..unit + n {
                        issued.entry(u).or_default().insert(s);
                    }
                }
                let fua = rng.random_bool(0.3);
                let data = stamp_bytes(s, n as usize);
                let result = engine.write(unit * UNIT as u64, &data, fua).await;
                match &result {
                    Ok(()) => {
                        ok += 1;
                        let mut acked = acked.lock().unwrap();
                        for u in unit..unit + n {
                            acked.insert(u, s);
                        }
                    }
                    Err(e) => {
                        assert!(tolerated(e), "writer {w}: unexpected error {e}");
                        failed += 1;
                    }
                }
                for u in unit - base..unit - base + n {
                    match result {
                        Ok(()) if fua => model.write_fua(u, &stamp_bytes(s, 1)),
                        Ok(()) => model.write(u, &stamp_bytes(s, 1)),
                        // Not applied unless the error came after
                        // journaling, so it may surface (TEST-005).
                        Err(_) => model.write_failed(u, &stamp_bytes(s, 1)),
                    }
                }
                if rng.random_bool(0.05) {
                    match engine.flush().await {
                        Ok(()) => {
                            flushes += 1;
                            model.flush();
                        }
                        Err(e) => assert!(tolerated(&e), "writer {w}: flush error {e}"),
                    }
                }
                if rng.random_bool(0.1) {
                    tokio::task::yield_now().await;
                }
            }
            (ok, failed, flushes, model)
        }));
    }

    let writers_done = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for r in 0..2u64 {
        let engine = engine.clone();
        let issued = issued.clone();
        let acked = acked.clone();
        let done = writers_done.clone();
        readers.push(tokio::spawn(async move {
            let mut rng = StdRng::seed_from_u64(0xB0 + r);
            let mut reads = 0u32;
            while !done.load(Ordering::SeqCst) {
                let unit = rng.random_range(0..UNITS);
                let acked_before = acked.lock().unwrap().get(&unit).copied();
                match read_unit(&engine, unit).await {
                    Ok(s) if acked_before.is_some_and(|a| s < a) => panic!(
                        "unit {unit}: read {s:#06x} after {:#06x} was acknowledged",
                        acked_before.unwrap()
                    ),
                    Ok(0) => {}
                    Ok(s) => {
                        let issued = issued
                            .lock()
                            .unwrap()
                            .get(&unit)
                            .is_some_and(|stamps| stamps.contains(&s));
                        assert!(
                            issued,
                            "unit {unit}: read stamp {s:#06x} that was never issued"
                        );
                    }
                    Err(e) => assert!(tolerated(&e), "reader {r}: unexpected error {e}"),
                }
                reads += 1;
                if reads.is_multiple_of(32) {
                    check_stats(&engine).await;
                    tokio::task::yield_now().await;
                }
            }
            reads
        }));
    }

    let mut totals = (0u32, 0u32, 0u32);
    let mut models = Vec::new();
    for w in writers {
        let (ok, failed, flushes, model) = tokio::time::timeout(Duration::from_secs(120), w)
            .await
            .expect("writer hung")
            .unwrap();
        totals.0 += ok;
        totals.1 += failed;
        totals.2 += flushes;
        models.push(model);
    }
    writers_done.store(true, Ordering::SeqCst);
    for r in readers {
        tokio::time::timeout(Duration::from_secs(30), r)
            .await
            .expect("reader hung")
            .unwrap();
    }
    stop.store(true, Ordering::SeqCst);
    chaos.await.unwrap();
    assert!(
        totals.0 > 0 && totals.1 > 0,
        "faults never fired: {totals:?}"
    );

    // Live view obeys the oracle once writers are quiescent: the newest
    // acknowledged write, or a failed write newer than it.
    let mut rng = StdRng::seed_from_u64(0xF1A5);
    for unit in 0..UNITS {
        let actual = loop {
            match read_raw(&engine, unit).await {
                Ok(actual) => break actual,
                Err(e) => assert!(tolerated(&e), "{e}"),
            }
        };
        let model = &mut models[(unit / UNITS_PER_WRITER) as usize];
        if let Err(violation) = model.observe_live(unit % UNITS_PER_WRITER, &actual) {
            panic!(
                "unit {unit}: live {:#06x}: {violation}",
                decode_stamp(unit, &actual)
            );
        }
    }
    // The worker recovered from every transient fault. It runs on the real
    // clock, so give it far longer than it needs on a loaded host.
    let ready = tokio::time::timeout(Duration::from_secs(60), async {
        while engine.state() != EngineState::Ready {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .is_ok();
    let stats = engine.stats().await;
    assert!(ready, "engine stuck degraded: {stats:?}");
    assert!(
        stats.checkpoints_total > 0,
        "checkpoints never ran: {stats:?}"
    );
    check_stats(&engine).await;

    // Crash (independent survival per pending op) and recover. The engine
    // runs on `backing.process()`, so the crash also ends whatever its
    // worker was doing.
    drop(engine);
    backing.crash(&mut rng);
    let engine = attach(&backing, provider()).await;
    for model in &mut models {
        model.crash();
    }
    for unit in 0..UNITS {
        let actual = read_raw(&engine, unit).await.unwrap();
        let model = &mut models[(unit / UNITS_PER_WRITER) as usize];
        if let Err(violation) = model.crash_adopt(unit % UNITS_PER_WRITER, &actual) {
            panic!(
                "unit {unit}: recovered {:#06x}: {violation}",
                decode_stamp(unit, &actual)
            );
        }
    }
}

/// How the sweep reaches a failpoint's site.
#[derive(Clone, Copy, Debug)]
enum Primer {
    /// Writes, flushes and checkpoints reach it on their own.
    None,
    /// Only the path after a failure of this other failpoint reaches it:
    /// that failpoint fails once as the fault window opens.
    Failpoint(&'static str),
    /// Only the path after a failed fdatasync of a journal segment reaches
    /// it (the F01 rewrite): the first one in the fault window fails.
    JournalSyncFailure,
}

/// Every failpoint the engine sweep drives, with what leads to its site.
const FAILPOINTS: &[(&str, Primer)] = &[
    ("journal.append.write", Primer::None),
    ("journal.sync", Primer::None),
    ("journal.barrier", Primer::None),
    ("journal.segment.create", Primer::None),
    ("journal.segment.header_sync", Primer::None),
    ("journal.segment.dirsync", Primer::None),
    ("checkpoint.slot_write", Primer::None),
    ("checkpoint.shard_sync", Primer::None),
    ("checkpoint.alloc_store", Primer::None),
    ("checkpoint.alloc_dirsync", Primer::None),
    ("checkpoint.state_store", Primer::None),
    ("checkpoint.segment_delete", Primer::None),
    ("checkpoint.dirsync", Primer::None),
    ("checkpoint.barrier", Primer::None),
    ("store.shard_create", Primer::None),
    ("store.shard_dirsync", Primer::None),
    ("store.catalog_store", Primer::None),
    // A torn append is cut off before the next append or sync (F03).
    (
        "journal.tail.truncate",
        Primer::Failpoint("journal.append.write"),
    ),
    ("journal.rewrite", Primer::JournalSyncFailure),
];

/// Failpoints whose sites a fresh volume with ordinary writes never
/// reaches, with the suite that arms them there.
const ARMED_ELSEWHERE: &[(&str, &str)] = &[
    // A discard-capable volume and trims.
    ("discard.store", "review_discard_model.rs"),
    ("discard.dirsync", "review_discard_model.rs"),
    ("discard.punch", "review_discard_model.rs"),
    // A shard adopted at open (an orphan data file) or a truncated one.
    ("store.data_size_sync", "review_r3b_durability.rs"),
    ("store.adopted_alloc_store", "review_r3b_durability.rs"),
    ("store.damage_marks_store", "review_r3b_durability.rs"),
    // Not a persistence boundary: it shows a test a write or a trim
    // arriving at its unit locks.
    ("engine.unit_lock", "review_discard_unit_order.rs"),
];

/// Every `fp("...")` name in maki-core's sources, with the file it is in.
fn failpoint_sites() -> BTreeMap<String, String> {
    fn walk(dir: &std::path::Path, sites: &mut BTreeMap<String, String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, sites);
                continue;
            }
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for (at, _) in text.match_indices("fp(\"") {
                let ident = text[..at]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_');
                if ident {
                    continue;
                }
                let rest = &text[at + 4..];
                let name = &rest[..rest.find('"').unwrap()];
                sites.insert(name.to_string(), path.display().to_string());
            }
        }
    }
    let mut sites = BTreeMap::new();
    walk(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut sites,
    );
    sites
}

/// SPEC §45: failpoints cover every persistence boundary, so a failpoint
/// that no test arms is a boundary no test fails. Each one in the sources is
/// either driven by the engine sweep below or armed by the suite named for
/// it, and neither list names a failpoint the sources no longer have.
#[test]
fn every_failpoint_is_swept_or_armed_by_a_named_suite() {
    let sites = failpoint_sites();
    assert!(
        sites.contains_key("journal.sync") && sites.len() >= FAILPOINTS.len(),
        "the scan found too few failpoints: {sites:?}"
    );
    let tests = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    for (name, file) in &sites {
        let swept = FAILPOINTS.iter().any(|(n, _)| n == name);
        let elsewhere: Vec<&str> = ARMED_ELSEWHERE
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, suite)| *suite)
            .collect();
        assert!(
            swept == elsewhere.is_empty() && elsewhere.len() <= 1,
            "failpoint {name:?} ({file}) must be in exactly one of FAILPOINTS and \
             ARMED_ELSEWHERE"
        );
        for suite in elsewhere {
            let text = std::fs::read_to_string(tests.join(suite))
                .unwrap_or_else(|e| panic!("{suite}: {e}"));
            assert!(
                text.contains(&format!("\"{name}\"")),
                "failpoint {name:?} is listed as armed by {suite}, which never names it"
            );
        }
    }
    let primers = FAILPOINTS.iter().filter_map(|(_, primer)| match primer {
        Primer::Failpoint(name) => Some(*name),
        _ => None,
    });
    for name in FAILPOINTS
        .iter()
        .map(|(n, _)| *n)
        .chain(ARMED_ELSEWHERE.iter().map(|(n, _)| *n))
        .chain(primers)
    {
        assert!(
            sites.contains_key(name),
            "failpoint {name:?} is listed but no longer in maki-core's sources"
        );
    }
}

#[test]
fn engine_failpoint_sweep_preserves_acknowledged_data() {
    let _serial = failpoints::test_lock();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for (i, (name, primer)) in FAILPOINTS.iter().enumerate() {
        rt.block_on(sweep_one(name, *primer, i as u64));
    }
}

/// Fail the first `n` hits of failpoint `name`; the counter reports how
/// many failures it injected, so a sweep can prove it reached the site.
fn fail_counting(name: &str, n: usize) -> (failpoints::FailpointGuard, Arc<AtomicUsize>) {
    let fired = Arc::new(AtomicUsize::new(0));
    let count = fired.clone();
    let remaining = Mutex::new(n);
    let guard = failpoints::set(
        name,
        failpoints::FailpointAction::Callback(Arc::new(move || {
            let mut remaining = remaining.lock().unwrap();
            if *remaining == 0 {
                return None;
            }
            *remaining -= 1;
            count.fetch_add(1, Ordering::SeqCst);
            Some(io::Error::other("sweep"))
        })),
    );
    (guard, fired)
}

/// One random single-unit write to `units`; `true` when acknowledged.
/// Errors must be I/O or durability failures (the failpoint's), never
/// anything else.
async fn sweep_write(
    name: &str,
    engine: &Engine,
    rng: &mut StdRng,
    units: Range<u64>,
    round: u16,
    model: &mut ReferenceBlockModel,
) -> bool {
    let unit = rng.random_range(units);
    let fua = rng.random_bool(0.4);
    let s = stamp(1, round);
    match engine
        .write(unit * UNIT as u64, &stamp_bytes(s, 1), fua)
        .await
    {
        Ok(()) => {
            if fua {
                model.write_fua(unit, &stamp_bytes(s, 1));
            } else {
                model.write(unit, &stamp_bytes(s, 1));
            }
            true
        }
        Err(e) => {
            assert!(
                matches!(e, CoreError::Io(_) | CoreError::Durability(_)),
                "{name}: unexpected error class {e}"
            );
            model.write_failed(unit, &stamp_bytes(s, 1));
            false
        }
    }
}

async fn sweep_one(name: &str, primer: Primer, seed: u64) {
    let backing = fresh();
    let engine = attach(&backing, provider()).await;
    let mut rng = StdRng::seed_from_u64(0x5EED + seed);
    let mut model = ReferenceBlockModel::new(UNIT as usize, UNITS);
    let mut round: u16 = 0;

    // Healthy prologue, in the first shard only: the fault window must
    // create the others, or the shard-creation failpoints are never reached.
    let first_shard = 0..geometry().units_per_shard();
    assert!(first_shard.end < UNITS);
    for _ in 0..40 {
        round += 1;
        let ok = sweep_write(
            name,
            &engine,
            &mut rng,
            first_shard.clone(),
            round,
            &mut model,
        )
        .await;
        assert!(ok, "{name}: healthy write failed");
    }

    // Fault window: the failpoint fails its next three hits, after the
    // primer (if any) has sent the engine down the path that reaches it.
    let (target, fired) = fail_counting(name, 3);
    let (primer_guard, primed) = match primer {
        Primer::None => (None, Arc::new(AtomicUsize::new(0))),
        Primer::Failpoint(other) => {
            let (guard, primed) = fail_counting(other, 1);
            (Some(guard), primed)
        }
        Primer::JournalSyncFailure => {
            let primed = Arc::new(AtomicUsize::new(0));
            let count = primed.clone();
            backing.set_fault_hook(Some(Arc::new(move |op| match op {
                FaultOp::SyncData { path }
                    if path.starts_with(&format!("{}/seg-", layout::JOURNAL_DIR))
                        && count
                            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                            .is_ok() =>
                {
                    Some(io::Error::other("sweep primer"))
                }
                _ => None,
            })));
            (None, primed)
        }
    };
    {
        for _ in 0..60 {
            round += 1;
            // A write or flush may fail here or not, depending on where the
            // failpoint sits; the model keeps each outcome, and `fired`
            // below proves the window reached the failpoint.
            sweep_write(name, &engine, &mut rng, 0..UNITS, round, &mut model).await;
            if round.is_multiple_of(10) {
                match engine.flush().await {
                    Ok(()) => model.flush(),
                    Err(e) => {
                        assert!(matches!(e, CoreError::Io(_)), "{name}: flush error {e}");
                    }
                }
            }
            if round.is_multiple_of(25) {
                let _ = engine.checkpoint().await;
            }
        }
    }
    drop(target);
    drop(primer_guard);
    backing.set_fault_hook(None);
    assert!(
        matches!(primer, Primer::None) || primed.load(Ordering::SeqCst) == 1,
        "{name}: the primer {primer:?} never fired"
    );
    assert_eq!(
        fired.load(Ordering::SeqCst),
        3,
        "{name}: the fault window did not reach the failpoint three times"
    );

    // Recovery: everything must work again and the engine must be Ready.
    engine
        .flush()
        .await
        .unwrap_or_else(|e| panic!("{name}: flush after fault window failed: {e}"));
    model.flush();
    for _ in 0..20 {
        round += 1;
        let ok = sweep_write(name, &engine, &mut rng, 0..UNITS, round, &mut model).await;
        assert!(ok, "{name}: write after fault window failed");
    }
    engine
        .flush()
        .await
        .unwrap_or_else(|e| panic!("{name}: final flush failed: {e}"));
    model.flush();
    engine
        .checkpoint()
        .await
        .unwrap_or_else(|e| panic!("{name}: checkpoint after fault window failed: {e}"));
    assert_eq!(
        engine.state(),
        EngineState::Ready,
        "{name}: not ready after recovery"
    );
    let stats = engine.stats().await;
    assert!(
        stats.checkpoint_sequence <= stats.durable_sequence,
        "{name}: {stats:?}"
    );

    // Live view: the newest acknowledged write, or a failed write newer
    // than it.
    for unit in 0..UNITS {
        let actual = read_raw(&engine, unit).await.unwrap();
        if let Err(violation) = model.observe_live(unit, &actual) {
            panic!(
                "{name}: unit {unit} live {:#06x}: {violation}",
                decode_stamp(unit, &actual)
            );
        }
    }

    // Crash + recover: every durable stamp, a newer acknowledged one, or a
    // failed write no newer write has made impossible.
    drop(engine);
    backing.crash(&mut rng);
    let engine = attach(&backing, provider()).await;
    model.crash();
    for unit in 0..UNITS {
        let actual = read_raw(&engine, unit).await.unwrap();
        if let Err(violation) = model.crash_adopt(unit, &actual) {
            panic!(
                "{name}: unit {unit} recovered {:#06x}: {violation}",
                decode_stamp(unit, &actual)
            );
        }
    }
    assert_eq!(
        engine.state(),
        EngineState::Ready,
        "{name}: degraded after recovery"
    );
}
