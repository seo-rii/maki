//! FUA through the adapter's own request splitting, under the power-loss
//! model.
//!
//! The adapter turns one NBD request into several engine requests: a write
//! or a WRITE_ZEROES longer than the advertised maximum is served in chunks
//! (R5-036, R5-038), and a WRITE_ZEROES that may trim on a discard volume
//! becomes a write of zeros over a partial head, a trim of the whole units
//! and a write of zeros over a partial tail. It passes the request's FUA to
//! exactly one of them, the last, whose journal sync covers the others.
//! The tests that exercise these paths shut the adapter down cleanly before
//! reopening (a flush and a checkpoint), and a process kill keeps the page
//! cache, so neither would notice a FUA dropped or given to the wrong step.
//!
//! Each case here acknowledges one FUA request and loses power right after
//! it, with nothing in between (`crash_all_lost` drops every unsynced
//! write): the whole request must be there after recovery. The same request
//! without FUA must be lost whole, which shows that nothing but its FUA made
//! it durable.

use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;

use maki_core::engine::{CheckpointPolicy, Engine, EngineOptions};
use maki_format::geometry::Geometry;
use maki_format::init;
use maki_format::superblock::Superblock;
use maki_nbdkit::adapter::NbdAdapter;
use maki_test_support::fake_provider::FakeCryptoProvider;
use maki_test_support::CrashableBacking;

const BLOCK: u32 = 512;
const UNIT: usize = 4096;
const DEVICE_SIZE: u64 = 512 * UNIT as u64;
/// The adapter's maximum request: two units.
const MAXIMUM: usize = 2 * UNIT;
/// The bytes every case fills durably before its request.
const SPAN: usize = 12 * UNIT;

fn superblock() -> Superblock {
    Superblock {
        generation: 0,
        volume_uuid: Uuid::from_u128(0xf0a),
        provider_type: "fake".into(),
        crypto_compatibility_id: "test-profile-v1".into(),
        key_identity: "k".into(),
        geometry: Geometry::compute(
            BLOCK,
            UNIT as u32,
            512,
            UNIT as u32 + 8,
            DEVICE_SIZE,
            64 * UNIT as u64,
        )
        .unwrap(),
        format_version: 1,
        created_unix: 0,
    }
}

fn options() -> EngineOptions {
    let mut options = EngineOptions {
        checkpoint: CheckpointPolicy {
            emergency_reserve_bytes: 0,
            // No background checkpoint between the request and the crash:
            // it would sync what the request left unsynced.
            interval: Duration::from_secs(24 * 60 * 60),
            ..Default::default()
        },
        ..Default::default()
    };
    options.limits.max_request_bytes = MAXIMUM as u64;
    options
}

struct Volume {
    backing: Arc<CrashableBacking>,
}

impl Volume {
    fn new(discard: bool) -> Self {
        let backing = Arc::new(CrashableBacking::new().with_tearing(512));
        if discard {
            init::create_volume_with_discard(backing.as_ref(), superblock()).unwrap();
        } else {
            init::create_volume(backing.as_ref(), superblock()).unwrap();
        }
        Self { backing }
    }

    /// An adapter of a process started now.
    fn attach(&self) -> NbdAdapter {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let engine = runtime
            .block_on(Engine::attach(
                self.backing.process(),
                Arc::new(FakeCryptoProvider::new(UNIT as u32)),
                options(),
            ))
            .unwrap();
        let adapter = NbdAdapter::from_engine(engine, runtime);
        assert_eq!(adapter.block_sizes().2 as usize, MAXIMUM);
        adapter
    }
}

/// What every case writes and flushes first: no byte is zero.
fn filled() -> Vec<u8> {
    (0..SPAN).map(|i| (i % 251) as u8 + 1).collect()
}

fn read_span(adapter: &NbdAdapter) -> Vec<u8> {
    let mut data = vec![0xEE; SPAN];
    for (index, chunk) in data.chunks_mut(MAXIMUM).enumerate() {
        adapter.pread(chunk, (index * MAXIMUM) as u64).unwrap();
    }
    data
}

/// Fill the span durably, acknowledge `request` with and without FUA, each
/// time on a new volume, and lose power right after it. With FUA the span
/// must read as `expected`, without it as before the request.
fn survives_power_loss(
    case: &str,
    discard: bool,
    request: impl Fn(&NbdAdapter, bool),
    expected: &[u8],
) {
    let before = filled();
    assert_ne!(expected, before, "{case}: the request changes nothing");
    for fua in [true, false] {
        let volume = Volume::new(discard);
        let adapter = volume.attach();
        for (index, chunk) in before.chunks(MAXIMUM).enumerate() {
            adapter
                .pwrite(chunk, (index * MAXIMUM) as u64, false)
                .unwrap();
        }
        adapter.flush().unwrap();
        request(&adapter, fua);
        drop(adapter);
        volume.backing.crash_all_lost();

        let recovered = read_span(&volume.attach());
        let want = if fua { expected } else { &before[..] };
        if let Some(index) = (0..SPAN).find(|&i| recovered[i] != want[i]) {
            panic!(
                "{case}, fua {fua}: byte {index} (unit {}) reads {:#04x}, expected {:#04x}{}",
                index / UNIT,
                recovered[index],
                want[index],
                if fua {
                    ""
                } else {
                    " (the request without FUA was synced by something else, so the \
                     case proves nothing about FUA)"
                }
            );
        }
    }
}

/// `filled()` with `range` replaced by zeros.
fn zeroed(range: std::ops::Range<usize>) -> Vec<u8> {
    let mut data = filled();
    data[range].fill(0);
    data
}

/// A write of two and a half maximum-size chunks, from an offset inside a
/// unit, so the first and last chunks read, modify and write a unit each:
/// FUA on the last chunk must make all three durable.
#[test]
fn a_chunked_fua_write_survives_power_loss() {
    let (offset, len) = (UNIT + 1024, 2 * MAXIMUM + UNIT);
    let payload: Vec<u8> = (0..len).map(|i| (i % 241) as u8 ^ 0xA5).collect();
    let mut expected = filled();
    expected[offset..offset + len].copy_from_slice(&payload);
    survives_power_loss(
        "chunked write",
        false,
        |adapter, fua| adapter.pwrite(&payload, offset as u64, fua).unwrap(),
        &expected,
    );
}

/// A WRITE_ZEROES over nine units, written as zeros in five chunks: on a
/// volume without discard (where `may_trim` changes nothing), and on a
/// discard volume when the client does not allow a trim.
#[test]
fn a_long_zero_written_as_zeros_survives_power_loss() {
    let (start, end) = (UNIT + 1536, 10 * UNIT + 512);
    for (discard, may_trim) in [(false, true), (false, false), (true, false)] {
        survives_power_loss(
            &format!("zero written as zeros (discard {discard}, may_trim {may_trim})"),
            discard,
            |adapter, fua| {
                adapter
                    .zero(start as u64, end - start, may_trim, fua)
                    .unwrap()
            },
            &zeroed(start..end),
        );
    }
}

/// A WRITE_ZEROES that may trim on a discard volume: the whole units are
/// trimmed and only the partial edges written. FUA goes to the tail write
/// when there is a tail, else to the trim, and to the single write when
/// the range lies within one unit; every combination must be durable.
#[test]
fn a_trimming_zero_survives_power_loss_whichever_step_carries_fua() {
    for (case, start, end) in [
        ("head and tail", UNIT + 1536, 10 * UNIT + 512),
        ("head only", UNIT + 1536, 10 * UNIT),
        ("tail only", UNIT, 10 * UNIT + 512),
        ("whole units only", UNIT, 10 * UNIT),
        ("within one unit", 3 * UNIT + 512, 4 * UNIT - 512),
    ] {
        survives_power_loss(
            &format!("trimming zero, {case}"),
            true,
            |adapter, fua| adapter.zero(start as u64, end - start, true, fua).unwrap(),
            &zeroed(start..end),
        );
    }
}

/// A trim of eight units, four times the maximum request, on a discard
/// volume.
#[test]
fn a_long_trim_survives_power_loss() {
    let (start, end) = (UNIT, 9 * UNIT);
    survives_power_loss(
        "long trim",
        true,
        |adapter, fua| adapter.trim(start as u64, end - start, fua).unwrap(),
        &zeroed(start..end),
    );
}

#[test]
fn perf_142_unaligned_chunks_visit_each_crypto_unit_once_when_possible() {
    let volume = Volume::new(false);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let provider = Arc::new(FakeCryptoProvider::new(UNIT as u32).with_max_batch(1, UNIT as u64));
    let mut limits = options();
    limits.limits.max_request_bytes = UNIT as u64;
    let engine = runtime
        .block_on(Engine::attach(
            volume.backing.process(),
            provider.clone(),
            limits,
        ))
        .unwrap();
    let adapter = NbdAdapter::from_engine(engine.clone(), runtime);
    adapter.pwrite(&filled()[..2 * UNIT], 0, false).unwrap();
    let offset = BLOCK as usize;
    let payload = vec![0x39; 2 * UNIT - offset];
    for zero in [false, true] {
        let encrypt = provider.encrypt_calls();
        let decrypt = provider.decrypt_calls();
        let before = engine.monitoring_snapshot().stats;
        if zero {
            adapter
                .zero(offset as u64, payload.len(), false, true)
                .unwrap();
        } else {
            adapter.pwrite(&payload, offset as u64, true).unwrap();
        }
        let after = engine.monitoring_snapshot().stats;
        assert_eq!(provider.encrypt_calls() - encrypt, 2);
        assert_eq!(provider.decrypt_calls() - decrypt, 1);
        assert_eq!(after.appended_sequence - before.appended_sequence, 2);
        assert_eq!(after.fua_latency.count - before.fua_latency.count, 1);
        assert_eq!(after.durable_sequence, after.appended_sequence);
        let mut read = vec![0; payload.len()];
        adapter.pread(&mut read, offset as u64).unwrap();
        assert_eq!(provider.decrypt_calls() - decrypt, 3);
        assert_eq!(read, vec![if zero { 0 } else { 0x39 }; payload.len()]);
    }
}
