//! The block engine: byte-addressed encrypted device semantics over the
//! ciphertext volume (SPEC §23 write path, §28 per-unit concurrency, §46).
//!
//! - Reads take a consistent per-unit ciphertext snapshot (shared volume
//!   lock), decrypt in provider-sized batches run concurrently, and never
//!   require unit locks: a racing read sees a unit's old or new content,
//!   never a mix.
//! - Writes lock their units in ascending order (no deadlocks), perform
//!   read-modify-write for partial units, encrypt in provider-sized batches
//!   run concurrently *outside* the volume lock, then append + publish under
//!   the exclusive volume lock.
//! - FUA syncs after all of the request's records are appended (SPEC §24);
//!   FLUSH is the journal barrier (SPEC §25).
//! - Attach refuses crypto-profile mismatches and providers whose contract
//!   does not fit the volume geometry (SPEC §12, §27), and — through the key
//!   canary — a provider or key other than the one the volume was written
//!   with.
//! - The journal is bounded (SPEC §12 "all internal queues are bounded",
//!   review M-004): a background worker checkpoints on a size watermark, on
//!   low backing free space, and on a time interval; the write path forces a
//!   journal sync when unsynced bytes exceed their limit, checkpoints inline
//!   at the hard journal limit, and refuses writes (ENOSPC) when the backing
//!   cannot preserve its emergency reserve and configured checkpoint headroom
//!   after the exact next append or the journal cannot be reclaimed. A write
//!   that reclaims inline holds a FIFO reclaim gate until it has appended and
//!   other writes queue behind it, so the space its checkpoint frees is its
//!   own. A failed reclaim puts the engine in a `Degraded` state that the
//!   next successful checkpoint clears.
//!
//! This file holds attach and the data path. Its submodules hold what the
//! data path calls into: `admission` (journal admission and the reclaim
//! gate), `worker` (the checkpoint, the background worker and its
//! scheduling decisions), `metrics` (request accounting and the status and
//! metrics observations), `canary` (the key canary) and `unit_locks`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::sync::{
    Mutex as AsyncMutex, OwnedMutexGuard, OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock,
};

use maki_backing::Backing;
use maki_crypto::checked::CheckedProvider;
use maki_crypto::selftest::provider_self_test;
use maki_crypto::{
    CiphertextUnit, Clock, CryptoContext, CryptoError, CryptoProvider, PlaintextUnit, SecretBuffer,
    SystemClock,
};
use maki_format::canary::CANARY_UNIT_INDEX;
use maki_format::geometry::Geometry;
use maki_format::FormatError;

use crate::error::CoreError;
use crate::fp;
use crate::recovery::RecoveryError;
use crate::volume::{DiscardProbe, Volume, VolumeOptions};

mod admission;
mod canary;
mod metrics;
mod unit_locks;
mod worker;

pub use canary::{
    check_key_canary, decrypt_key_canary, verify_key_canary, KeyCanaryCheck, KeyCanaryDecrypt,
};
pub use metrics::{EngineStats, LatencySnapshot, MonitoringSnapshot, ResourceUsage};

use admission::{Admission, ReclaimTicket};
use metrics::{AdmissionCounters, LatencyStats, RequestKind, VolumeSnapshot};
use unit_locks::UnitLocks;
use worker::{start_checkpoint_worker, CheckpointScheduler};

#[derive(Debug, thiserror::Error)]
pub enum AttachError {
    #[error(transparent)]
    Recovery(#[from] RecoveryError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Format(#[from] FormatError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error("configuration: {0}")]
    Config(String),
    /// The configured provider type, key identity or compatibility id
    /// differs from what the superblock records (SPEC §20: immutable after
    /// creation). The engine compares the first two itself; the daemon
    /// compares all three before it builds the provider.
    #[error("crypto identity mismatch: {0}")]
    IdentityMismatch(String),
    /// The provider could not decrypt the volume's key canary back to its
    /// known plaintext: wrong key, wrong provider, or damaged canary.
    #[error("key canary verification failed: {0} — attach refused")]
    KeyMismatch(String),
    /// The volume holds data but no canary, and the provider offers no
    /// integrity with which to probe existing ciphertext instead.
    #[error("volume has data but no key canary: {0}")]
    MissingCanary(String),
}

/// A caller-owned write buffer or allocation-free zero request. Both are
/// materialized into unit buffers only while holding engine admission.
enum WriteInput<'a> {
    Borrowed(&'a [u8]),
    Zeroes(usize),
}

/// Admission limits at the block-core entry (SPEC §30): both request count
/// and byte count are bounded.
#[derive(Debug, Clone)]
pub struct EngineLimits {
    pub max_active_callbacks: u32,
    /// Plaintext-byte admission budget. A request is charged every crypto
    /// unit it touches in full (see [`Engine::admission_cost`]).
    pub max_plaintext_bytes: u64,
    /// Largest single read or write the engine accepts (`nbd.maximum_io`).
    /// Larger requests are refused as invalid; the NBD adapter splits
    /// kernel requests to fit, so the value is a real bound on the memory
    /// one request can pin (third review, F07). Must be a multiple of the
    /// device block size.
    pub max_request_bytes: u64,
    /// Bound on the ciphertext overlay (journaled, not yet checkpointed
    /// records held in memory), counting a unit's latest and durable copies
    /// (R4-005). A write that would exceed it syncs and checkpoints inline
    /// first, and fails with ENOSPC if that cannot make room; the worker
    /// checkpoints at half of it. `0` disables the bound. The daemon always
    /// sets it from `limits.max_overlay_bytes`; the disk-side
    /// `journal_max_bytes` is not a RAM budget.
    pub max_overlay_bytes: u64,
    /// Bound on the number of units the overlay holds (tombstones have no
    /// payload but still cost an entry). `0` disables the bound.
    pub max_overlay_entries: u64,
}

impl Default for EngineLimits {
    fn default() -> Self {
        Self {
            max_active_callbacks: 64,
            max_plaintext_bytes: 128 << 20,
            max_request_bytes: 1 << 20,
            max_overlay_bytes: 0,
            max_overlay_entries: 0,
        }
    }
}

/// Plaintext read-cache settings (SPEC §29). `None` = mode off.
#[derive(Debug, Clone)]
pub struct EngineCacheConfig {
    pub max_bytes: u64,
    pub ttl: std::time::Duration,
    /// Re-read and CRC-check the ciphertext payload on every hit, skipping
    /// only the provider call. Off: a hit reads just the slot header, and
    /// payload damage under a valid header is served from the cache until
    /// the entry is evicted (R4-006).
    pub verify_on_hit: bool,
}

/// What the configuration says the volume's crypto identity is; compared
/// against the superblock at attach (SPEC §20 immutable fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachIdentity {
    pub provider_type: String,
    pub key_identity: String,
}

/// How the journal is kept bounded (SPEC §26, §30; review M-004).
#[derive(Debug, Clone)]
pub struct CheckpointPolicy {
    /// Journal bytes on disk at which the background worker checkpoints,
    /// syncing unsynced records first so they can be applied. Only a journal
    /// with a sealed segment counts: a checkpoint never deletes the active
    /// segment, so a watermark at or below one segment does not make every
    /// write a sync and a checkpoint (the pass comes at the roll instead).
    pub journal_high_watermark_bytes: u64,
    /// Hard limit on journal bytes on disk. A write that would exceed it
    /// first syncs and checkpoints inline; if that cannot reclaim enough
    /// space the write fails with ENOSPC and the engine is degraded.
    pub journal_max_bytes: u64,
    /// Appended-but-unsynced journal bytes at which the write path forces a
    /// journal sync before appending more.
    pub max_pending_bytes: u64,
    /// Backing free space preserved after the next journal append. Writes
    /// are refused with ENOSPC unless known free space covers this reserve
    /// plus the exact append footprint (0 disables). Reads always continue.
    pub emergency_reserve_bytes: u64,
    /// Backing free space preserved as checkpoint headroom after the next
    /// journal append when emergency-reserve admission is enabled. The worker
    /// also checkpoints eagerly below this value, syncing unsynced records
    /// first (0 disables both behaviors).
    pub low_space_checkpoint_bytes: u64,
    /// The worker checkpoints at least this often while anything is
    /// pending; unsynced records are synced first so they can be applied.
    pub interval: Duration,
}

impl Default for CheckpointPolicy {
    fn default() -> Self {
        Self {
            journal_high_watermark_bytes: 2 << 30,
            journal_max_bytes: 4 << 30,
            max_pending_bytes: 64 << 20,
            emergency_reserve_bytes: 1 << 30,
            low_space_checkpoint_bytes: 4 << 30,
            interval: Duration::from_secs(30),
        }
    }
}

/// Operational state (SPEC §40 `maki_volume_state`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum EngineState {
    #[default]
    Ready,
    /// A journal reclaim (checkpoint) failed; writes may be refused until a
    /// later checkpoint succeeds. Reads are unaffected.
    Degraded { reason: String },
}

#[derive(Clone, Default)]
pub struct EngineOptions {
    pub volume: VolumeOptions,
    pub limits: EngineLimits,
    pub cache: Option<EngineCacheConfig>,
    /// `None` skips the identity string comparison (the canary still
    /// applies); the daemon always sets it from configuration.
    pub identity: Option<AttachIdentity>,
    pub checkpoint: CheckpointPolicy,
    /// Time source for the checkpoint worker and free-space cache
    /// (`None` = system clock; tests inject `ManualClock`).
    pub clock: Option<Arc<dyn Clock>>,
}

impl std::fmt::Debug for EngineOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineOptions")
            .field("volume", &self.volume)
            .field("limits", &self.limits)
            .field("cache", &self.cache)
            .field("identity", &self.identity)
            .field("checkpoint", &self.checkpoint)
            .field("clock", &self.clock.as_ref().map(|_| "custom"))
            .finish()
    }
}

struct EngineInner {
    volume: Arc<RwLock<Volume>>,
    backing: Arc<dyn Backing>,
    provider: CheckedProvider,
    context: CryptoContext,
    geometry: Geometry,
    supports_discard: bool,
    unit_locks: UnitLocks,
    /// Provider batch contract (SPEC §16): calls are chunked to fit.
    batch_max_items: usize,
    batch_max_bytes: u64,
    /// Request-count + plaintext-byte admission (SPEC §30).
    admission: maki_crypto::flow::DualSemaphore,
    /// Hard bound on one request's length (F07).
    max_request_bytes: u64,
    /// Overlay bounds (R4-005); 0 = unbounded.
    max_overlay_bytes: u64,
    max_overlay_entries: u64,
    /// Versioned plaintext read cache (SPEC §29). `None` = mode off.
    cache: Option<maki_cache::VersionedLruCache>,
    /// [`EngineCacheConfig::verify_on_hit`].
    cache_verify_on_hit: bool,
    policy: CheckpointPolicy,
    clock: Arc<dyn Clock>,
    /// When the background worker checkpoints.
    scheduler: CheckpointScheduler,
    /// Serializes snapshots through publication, including inline reclaim.
    checkpoint_gate: Arc<AsyncMutex<()>>,
    /// Inline-reclaim fairness (SPEC §26): a write over the journal or
    /// overlay bound holds this gate from its refusal until it has appended,
    /// and every other write queues behind it (FIFO) instead of appending, so
    /// the space its checkpoint frees is its own. Only admitted requests wait
    /// here, so the queue is bounded by `max_active_callbacks`.
    reclaim_gate: Arc<AsyncMutex<()>>,
    /// Writes over a bound that hold or await `reclaim_gate` (reclaiming
    /// [`ReclaimTicket`]s). Incremented only under the volume write lock,
    /// where admission reads it: zero there proves that no write is
    /// reclaiming or waiting to. Writes that only queued behind one
    /// (followers) are not counted: a new write queues behind a reclaimer,
    /// never behind a follower, so the queue drains once the reclaim ends
    /// instead of sustaining itself under concurrent writers.
    reclaimers: AtomicUsize,
    state: parking_lot::Mutex<EngineState>,
    checkpoints_total: AtomicU64,
    checkpoint_failures_total: AtomicU64,
    /// Writes and trims refused with ENOSPC, by cause, and the inline
    /// reclaims and reclaim-queue waits of admission (metrics only).
    refusals: AdmissionCounters,
    free_space_refresh: parking_lot::Mutex<()>,
    /// Published samples have their own memory-only locks: `free_space_refresh`
    /// may be held across a stalled statvfs, and `volume` across storage I/O.
    observed_free_space: parking_lot::Mutex<Option<(Option<u64>, Duration)>>,
    /// The error of the last free-space query, `None` once a query answers
    /// (with or without a reading). Kept for refusals and status; the first
    /// failure after an answer is logged at WARN, repeats at DEBUG.
    free_space_error: parking_lot::Mutex<Option<String>>,
    observed_volume: parking_lot::Mutex<VolumeSnapshot>,
    /// Mirrors `Volume::journal_writeback_uncertain` after every journal
    /// operation, so [`Engine::state`] can report it without the volume
    /// lock: a journal that cannot be synced is a degraded volume.
    journal_uncertain: AtomicBool,
    /// Set when a task panicked while it held the volume write lock
    /// ([`VolumeWriteGuard`]). The async lock does not poison, and the panic
    /// may have left the in-memory volume half updated: every later request
    /// fails until the volume is attached again (BUG-125).
    failure: OnceLock<String>,
    /// Set when the background checkpoint worker ended by a panic. Requests
    /// are still served, but checkpoints run only inline or on request
    /// until the volume is attached again, so the engine reports degraded.
    worker_failure: OnceLock<String>,
    /// FLUSH and FUA latency (SPEC §40 `maki_flush_seconds`,
    /// `maki_fua_seconds`), measured on the engine clock.
    flush_latency: LatencyStats,
    fua_latency: LatencyStats,
    /// Callback lifetime is independent of admission permits, which can be
    /// held by parallel batches or detached storage after cancellation.
    active_requests: AtomicU64,
    requests_success_total: AtomicU64,
    requests_error_total: AtomicU64,
    requests_cancelled_total: AtomicU64,
    request_latency: LatencyStats,
    read_request_latency: LatencyStats,
    write_request_latency: LatencyStats,
    trim_request_latency: LatencyStats,
    flush_request_latency: LatencyStats,
    fua_request_latency: LatencyStats,
    journal_sync_latency: LatencyStats,
}

impl Drop for EngineInner {
    fn drop(&mut self) {
        // Let a sleeping worker observe that the engine is gone.
        self.scheduler.stop();
    }
}

#[derive(Clone)]
pub struct Engine {
    inner: Arc<EngineInner>,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("size", &self.inner.geometry.max_virtual_size)
            .finish_non_exhaustive()
    }
}

/// Encoded on-disk size of one journal record with `payload_len` bytes of
/// ciphertext: the fixed record header plus its payload — the amount
/// `JournalWriter::append` advances the active segment by. Journal
/// admission's incoming-byte total and its append-footprint accounting must
/// agree on this, so both go through here.
fn record_len(payload_len: usize) -> u64 {
    maki_format::journal::RECORD_HEADER_SIZE as u64 + payload_len as u64
}

/// The records one request journals: writes or tombstones, never both.
enum JournalBatch {
    /// Encrypted units. None is empty: an empty ciphertext is refused
    /// before it gets here, by `CheckedProvider` and by the write path.
    Writes(Vec<CiphertextUnit>),
    /// Tombstones, each unit with its class from the last probe (see
    /// [`Engine::classify_tombstones`]); a unit never probed is
    /// [`DiscardProbe::Unreadable`], which is probed like an unreadable one.
    Discards(Vec<(u64, DiscardProbe)>),
}

impl JournalBatch {
    /// Tombstones for the whole units `first..end`, none probed yet.
    fn discards(first: u64, end: u64) -> Self {
        Self::Discards(
            (first..end)
                .map(|unit| (unit, DiscardProbe::Unreadable))
                .collect(),
        )
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Writes(cts) => cts.is_empty(),
            Self::Discards(units) => units.is_empty(),
        }
    }

    /// Each record's unit and payload length, in append order.
    fn records(&self) -> impl Iterator<Item = (u64, usize)> + '_ {
        let (writes, discards) = match self {
            Self::Writes(cts) => (
                Some(cts.iter().map(|ct| (ct.unit_index, ct.data.len()))),
                None,
            ),
            Self::Discards(units) => (None, Some(units.iter().map(|&(unit, _)| (unit, 0)))),
        };
        writes
            .into_iter()
            .flatten()
            .chain(discards.into_iter().flatten())
    }
}

/// The volume write lock, held by a request, the checkpoint or the worker.
/// The async lock does not poison, so a panic that unwinds through the guard's
/// owner latches the engine failed before the lock is released: no later
/// request may trust a volume the panic may have left half updated (BUG-125).
/// Every mutation runs in a storage task that owns the guard, which is what
/// makes `thread::panicking` observe it; keep it that way.
struct VolumeWriteGuard {
    volume: OwnedRwLockWriteGuard<Volume>,
    inner: Arc<EngineInner>,
}

impl std::ops::Deref for VolumeWriteGuard {
    type Target = Volume;

    fn deref(&self) -> &Volume {
        &self.volume
    }
}

impl std::ops::DerefMut for VolumeWriteGuard {
    fn deref_mut(&mut self) -> &mut Volume {
        &mut self.volume
    }
}

impl Drop for VolumeWriteGuard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.inner
                .fail("a task panicked while it held the volume write lock");
        }
    }
}

/// Acquire storage/admission guards before dispatch, and move them into this
/// closure: dropping an async caller cannot cancel a running disk operation.
async fn storage_task<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, std::io::Error> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| std::io::Error::other(format!("storage worker failed: {error}")))
}

impl Engine {
    /// Recover the volume, verify the provider (self-test + compatibility +
    /// geometry contract + identity + key canary), start the checkpoint
    /// worker, and return a ready engine.
    pub async fn attach(
        backing: Arc<dyn Backing>,
        provider: Arc<dyn CryptoProvider>,
        options: EngineOptions,
    ) -> Result<Self, AttachError> {
        let volume_options = options.volume.clone();
        let volume = storage_task(move || Volume::recover(backing, volume_options)).await??;
        Self::attach_recovered(volume, provider, options).await
    }

    /// Finish attaching an already recovered volume without releasing its
    /// exclusive lock while the daemon validates individual remote endpoints.
    pub async fn attach_recovered(
        volume: Volume,
        provider: Arc<dyn CryptoProvider>,
        options: EngineOptions,
    ) -> Result<Self, AttachError> {
        let backing = volume.backing().clone();
        let supports_discard = volume.supports_discard();
        let superblock = volume.superblock().clone();
        let geometry = superblock.geometry.clone();
        if options.limits.max_active_callbacks == 0 {
            return Err(AttachError::Config(
                "max_active_callbacks must allow at least one callback".into(),
            ));
        }
        if options.checkpoint.interval.is_zero() {
            return Err(AttachError::Config(
                "checkpoint interval must be positive".into(),
            ));
        }
        let required_pending = maki_format::journal::max_record_len(geometry.max_ciphertext_size);
        if options.checkpoint.max_pending_bytes < required_pending {
            return Err(AttachError::Config(format!(
                "max_pending_bytes {} must hold one maximum journal record ({required_pending} bytes)",
                options.checkpoint.max_pending_bytes
            )));
        }

        if let Some(identity) = &options.identity {
            if identity.provider_type != superblock.provider_type {
                return Err(AttachError::IdentityMismatch(format!(
                    "volume was created with provider {:?}, configuration says {:?}",
                    superblock.provider_type, identity.provider_type
                )));
            }
            if identity.key_identity != superblock.key_identity {
                return Err(AttachError::IdentityMismatch(format!(
                    "volume was created with key identity {:?}, configuration says {:?}",
                    superblock.key_identity, identity.key_identity
                )));
            }
        }
        if geometry.num_units() > CANARY_UNIT_INDEX {
            return Err(AttachError::Config(format!(
                "volume addresses {} units, which reaches the reserved canary unit index",
                geometry.num_units()
            )));
        }
        // Every request is charged whole crypto units, so a budget below one
        // unit could admit no request at all.
        if options.limits.max_plaintext_bytes < u64::from(geometry.crypto_unit_size) {
            return Err(AttachError::Config(
                "max_plaintext_bytes must hold at least one crypto unit".into(),
            ));
        }
        // The NBD adapter advertises and enforces this size, so a bound that is
        // not a block multiple would make every large request fail as
        // misaligned instead of being served.
        let block = geometry.device_block_size as u64;
        if options.limits.max_request_bytes == 0
            || !options.limits.max_request_bytes.is_multiple_of(block)
        {
            return Err(AttachError::Config(format!(
                "max_request_bytes {} must be a positive multiple of the device block size {block}",
                options.limits.max_request_bytes
            )));
        }

        let context = CryptoContext {
            volume_uuid: superblock.volume_uuid,
            format_version: superblock.format_version,
            crypto_compatibility_id: superblock.crypto_compatibility_id.clone(),
        };

        let caps = provider.capabilities().await?;
        if caps.max_ciphertext_size > geometry.max_ciphertext_size {
            return Err(AttachError::Config(format!(
                "provider max_ciphertext_size {} exceeds volume contract {}",
                caps.max_ciphertext_size, geometry.max_ciphertext_size
            )));
        }
        provider_self_test(
            provider.as_ref(),
            &context,
            geometry.crypto_unit_size as usize,
            &superblock.crypto_compatibility_id,
        )
        .await?;

        let provider =
            CheckedProvider::pinned(provider, volume.superblock().geometry.crypto_unit_size);
        let volume = Arc::new(volume);
        verify_key_canary(
            volume.clone(),
            &provider,
            &context,
            caps.integrity.present(),
        )
        .await?;
        let volume = Arc::try_unwrap(volume).map_err(|_| {
            AttachError::Config("canary verification retained the recovered volume".into())
        })?;

        // Without batching every call carries one item, which the item
        // limit alone enforces: the byte limit never splits a single item.
        let batch_max_items = caps.batch.effective_max_items().max(1) as usize;
        let batch_max_bytes = caps.batch.max_bytes.max(1);

        let clock: Arc<dyn Clock> = options
            .clock
            .unwrap_or_else(|| Arc::new(SystemClock::new()));
        let observed_volume = VolumeSnapshot::new(&volume, EngineState::Ready, clock.now());
        let inner = Arc::new(EngineInner {
            volume: Arc::new(RwLock::new(volume)),
            backing,
            provider,
            context,
            geometry,
            supports_discard,
            unit_locks: UnitLocks::new(),
            batch_max_items,
            batch_max_bytes,
            admission: maki_crypto::flow::DualSemaphore::new(
                options.limits.max_active_callbacks,
                options.limits.max_plaintext_bytes,
            ),
            max_request_bytes: options.limits.max_request_bytes,
            max_overlay_bytes: options.limits.max_overlay_bytes,
            max_overlay_entries: options.limits.max_overlay_entries,
            cache_verify_on_hit: options.cache.as_ref().is_some_and(|c| c.verify_on_hit),
            cache: options.cache.map(|c| {
                maki_cache::VersionedLruCache::new(
                    maki_cache::CacheConfig {
                        max_bytes: c.max_bytes,
                        ttl: c.ttl,
                        zeroize_on_evict: true,
                    },
                    // The engine's injectable clock, so TTLs follow it
                    // (R5-029).
                    clock.clone(),
                )
            }),
            policy: options.checkpoint,
            scheduler: CheckpointScheduler::new(clock.now()),
            clock,
            checkpoint_gate: Arc::new(AsyncMutex::new(())),
            reclaim_gate: Arc::new(AsyncMutex::new(())),
            reclaimers: AtomicUsize::new(0),
            state: parking_lot::Mutex::new(EngineState::Ready),
            checkpoints_total: AtomicU64::new(0),
            checkpoint_failures_total: AtomicU64::new(0),
            refusals: AdmissionCounters::default(),
            free_space_refresh: parking_lot::Mutex::new(()),
            observed_free_space: parking_lot::Mutex::new(None),
            free_space_error: parking_lot::Mutex::new(None),
            observed_volume: parking_lot::Mutex::new(observed_volume),
            journal_uncertain: AtomicBool::new(false),
            failure: OnceLock::new(),
            worker_failure: OnceLock::new(),
            flush_latency: LatencyStats::default(),
            fua_latency: LatencyStats::default(),
            active_requests: AtomicU64::new(0),
            requests_success_total: AtomicU64::new(0),
            requests_error_total: AtomicU64::new(0),
            requests_cancelled_total: AtomicU64::new(0),
            request_latency: LatencyStats::default(),
            read_request_latency: LatencyStats::default(),
            write_request_latency: LatencyStats::default(),
            trim_request_latency: LatencyStats::default(),
            flush_request_latency: LatencyStats::default(),
            fua_request_latency: LatencyStats::default(),
            journal_sync_latency: LatencyStats::default(),
        });
        start_checkpoint_worker(&inner).await;
        Ok(Self { inner })
    }

    /// Confirm release of a remote writer after admission and background work are drained.
    pub async fn release_writer(&self) -> Result<(), CoreError> {
        let backing = self.inner.backing.clone();
        storage_task(move || backing.release_writer()).await??;
        Ok(())
    }

    /// Split `count` items with `size_of(i)` bytes each into chunk ranges
    /// respecting the provider's batch limits (at least one item per chunk).
    fn batch_chunks(
        &self,
        count: usize,
        mut size_of: impl FnMut(usize) -> usize,
    ) -> Vec<std::ops::Range<usize>> {
        let mut chunks = Vec::new();
        let mut start = 0usize;
        let mut bytes = 0u64;
        for i in 0..count {
            let sz = size_of(i) as u64;
            let over_items = i - start >= self.inner.batch_max_items;
            let over_bytes = i > start && bytes + sz > self.inner.batch_max_bytes;
            if over_items || over_bytes {
                chunks.push(start..i);
                start = i;
                bytes = 0;
            }
            bytes += sz;
        }
        if start < count {
            chunks.push(start..count);
        }
        chunks
    }

    /// Run one request's provider batches concurrently. The request's own
    /// admission permit covers its first batch; each further batch may run
    /// at the same time under an idle callback slot taken without waiting,
    /// so `max_active_callbacks` still bounds provider concurrency (SPEC
    /// §30) and a request never waits on, or starves, another one's slots.
    /// Results keep the order of `ranges`; the first error cancels the rest
    /// (R5-039).
    async fn run_batches<T, F, Fut>(
        &self,
        ranges: Vec<std::ops::Range<usize>>,
        mut call: F,
    ) -> Result<Vec<T>, CoreError>
    where
        F: FnMut(std::ops::Range<usize>) -> Fut,
        Fut: std::future::Future<Output = Result<T, CryptoError>>,
    {
        use futures_util::stream::{self, StreamExt, TryStreamExt};
        let mut extra = Vec::new();
        while extra.len() + 1 < ranges.len() {
            match self.inner.admission.try_acquire(0) {
                Some(permit) => extra.push(permit),
                None => break,
            }
        }
        let width = extra.len() + 1;
        // Observe failures in completion order: an earlier stalled batch must
        // not hide a later permanent error. Index only the successful outputs
        // so callers still receive them in the original unit order.
        let mut results = stream::iter(ranges.into_iter().enumerate().map(|(index, range)| {
            let future = call(range);
            async move { future.await.map(|result| (index, result)) }
        }))
        .buffer_unordered(width)
        .try_collect::<Vec<_>>()
        .await?;
        drop(extra);
        results.sort_unstable_by_key(|(index, _)| *index);
        Ok(results.into_iter().map(|(_, result)| result).collect())
    }

    /// Virtual device size in bytes.
    pub fn size(&self) -> u64 {
        self.inner.geometry.max_virtual_size
    }

    pub fn geometry(&self) -> &Geometry {
        &self.inner.geometry
    }

    /// Discard is available only on explicitly created v3 volumes.
    pub fn can_trim(&self) -> bool {
        self.inner.supports_discard
    }

    /// Current operational state. A journal whose last sync failed and has
    /// not been rewritten and synced since counts as degraded (SPEC §26:
    /// a persistence failure must be visible), whatever the checkpoint
    /// state says, and so does a backing whose session stopped.
    pub fn state(&self) -> EngineState {
        let state = self.inner.state.lock().clone();
        self.inner.effective_state(state)
    }

    fn check_range(&self, offset: u64, len: usize) -> Result<(), CoreError> {
        self.check_extent(offset, len)?;
        if len as u64 > self.inner.max_request_bytes {
            return Err(CoreError::Invalid(format!(
                "request of {len} bytes exceeds the maximum I/O size {} (nbd.maximum_io)",
                self.inner.max_request_bytes
            )));
        }
        Ok(())
    }

    /// Alignment and bounds only. A trim carries no payload, so the NBD
    /// maximum block size does not apply to it (R5-010).
    fn check_extent(&self, offset: u64, len: usize) -> Result<(), CoreError> {
        let block = self.inner.geometry.device_block_size as u64;
        if len == 0
            || !offset.is_multiple_of(block)
            || !(len as u64).is_multiple_of(block)
            || offset.checked_add(len as u64).map(|end| end > self.size()) != Some(false)
        {
            return Err(CoreError::Invalid(format!(
                "bad request range: offset {offset}, len {len}"
            )));
        }
        Ok(())
    }

    /// Ask the backing's freshness authority before a request's storage
    /// work, on the blocking pool. A backing without one answers `Ok(())`,
    /// so the round trip is skipped; the checks inside the storage work
    /// still run either way.
    async fn check_freshness(
        &self,
        admission: Arc<maki_crypto::flow::DualPermit>,
    ) -> Result<(), CoreError> {
        if !self.inner.backing.has_freshness_authority() {
            return Ok(());
        }
        let backing = self.inner.backing.clone();
        storage_task(move || {
            // Cancellation cannot release capacity while the blocking
            // freshness RPC still owns its worker and backing resources.
            let _admission = admission;
            backing.check_freshness()
        })
        .await??;
        Ok(())
    }

    /// Maximum request size admissible at any device-block-aligned offset
    /// where it fits. A caller with stronger alignment can submit a larger
    /// request within the configured limit if its actual charge fits.
    pub fn max_request_bytes(&self) -> u64 {
        let unit = self.unit_size();
        let units = self.inner.admission.max_bytes() / unit;
        if units >= self.inner.geometry.num_units() {
            return self.inner.max_request_bytes;
        }
        // The worst starting position leaves one block in the first unit.
        let block = u64::from(self.inner.geometry.device_block_size);
        self.inner.max_request_bytes.min((units - 1) * unit + block)
    }

    /// Plaintext bytes a request charges against the admission budget:
    /// every crypto unit it touches, in full. A partial write reads,
    /// modifies and re-encrypts whole units and a read decrypts whole
    /// units, so the request length under-counts what is actually held in
    /// memory (F07).
    pub fn admission_cost(&self, offset: u64, len: usize) -> u64 {
        if len == 0 {
            return 0;
        }
        let unit = self.unit_size();
        // Only the offset within the first unit matters. If the span or its
        // rounded charge exceeds u64, the largest representable charge suffices.
        let span = (offset % unit).saturating_add(len as u64);
        span.div_ceil(unit).saturating_mul(unit)
    }

    fn unit_size(&self) -> u64 {
        self.inner.geometry.crypto_unit_size as u64
    }

    /// Decrypt a batch of ciphertext units into plaintext keyed by unit.
    async fn decrypt_units(
        &self,
        cts: Vec<CiphertextUnit>,
    ) -> Result<HashMap<u64, SecretBuffer>, CoreError> {
        if cts.is_empty() {
            return Ok(HashMap::new());
        }
        let unit_size = self.inner.geometry.crypto_unit_size as usize;
        // BatchCapability counts original plaintext bytes. The scheduler
        // separately charges the actual ciphertext bytes to its resident
        // budget, including variable-length encodings smaller than a unit.
        let ranges = self.batch_chunks(cts.len(), |_| unit_size);
        let batches = self
            .run_batches(ranges, |range| {
                self.inner
                    .provider
                    .decrypt_batch(&self.inner.context, &cts[range])
            })
            .await?;
        collect_plaintexts(&cts, batches, unit_size)
    }

    /// Read `len` bytes at `offset` into a zeroizing buffer (the data
    /// path; SPEC §36).
    pub async fn read_secret(&self, offset: u64, len: usize) -> Result<SecretBuffer, CoreError> {
        self.observe_request(
            RequestKind::Read,
            false,
            self.read_secret_inner(offset, len),
        )
        .await
    }

    async fn read_secret_inner(&self, offset: u64, len: usize) -> Result<SecretBuffer, CoreError> {
        self.check_range(offset, len)?;
        let admission = self.admit(self.admission_cost(offset, len)).await?;
        self.check_freshness(admission.clone()).await?;
        let unit_size = self.unit_size();
        let first = offset / unit_size;
        let last = (offset + len as u64 - 1) / unit_size;

        // Consistent per-unit ciphertext snapshot under the volume read
        // lock. With a cache, the unit's current write sequence is
        // established first (overlay entry or 64-byte slot header) and a hit
        // for `(unit, sequence)` (SPEC §29) is served without reading the
        // payload (R4-006); only misses read and decrypt the ciphertext.
        // Header-level damage still refuses the read, and a payload that was
        // verified when the entry was cached is not re-verified until the
        // entry is evicted — unless `verify_on_hit` is set, which reads and
        // CRC-checks the payload first and uses the cache only to skip the
        // provider call.
        let volume = self.inner.read_volume().await?;
        let inner = self.inner.clone();
        let io_admission = admission.clone();
        let (mut cached, cts, seqs, mark) = storage_task(move || {
            let _admission = io_admission;
            let mut cached = HashMap::new();
            let mut cts = Vec::new();
            let mut seqs = HashMap::new();
            // Writers invalidate under the volume write lock, so every
            // invalidation of a unit after this snapshot is after the mark:
            // a decryption that an overwrite or trim overtook is not cached.
            let mark = inner.cache.as_ref().map(|cache| cache.invalidation_mark());
            let cache = inner
                .cache
                .as_ref()
                .filter(|cache| cache.can_hold(unit_size));
            let mut shard_len = None;
            let mut read_holes = false;
            for unit in first..=last {
                if volume.is_unmaterialized(unit) {
                    read_holes = true;
                    continue;
                }
                if let Some((seq, data)) =
                    inner.read_unit(&volume, unit, &mut shard_len, cache, &mut cached)?
                {
                    // A configured cache may grow while decryption is in flight.
                    if inner.cache.is_some() {
                        seqs.insert(unit, seq);
                    }
                    cts.push(CiphertextUnit {
                        unit_index: unit,
                        data,
                    });
                }
            }
            // Confirm the snapshot of known zeros before releasing its guard.
            if read_holes {
                volume.check_freshness()?;
            }
            Ok::<_, CoreError>((cached, cts, seqs, mark))
        })
        .await??;
        let mut plain = self.decrypt_units(cts).await?;
        let cache = self
            .inner
            .cache
            .as_ref()
            .filter(|cache| !plain.is_empty() && cache.can_hold(unit_size));

        // A whole decrypted unit is already an owned, zeroizing result.
        if cache.is_none() && len as u64 == unit_size && first == last {
            if let Some(buf) = plain.remove(&first) {
                // Keep provider scratch capacity inside its original guard.
                // The caller only needs the requested length.
                return Ok(if buf.capacity() == len {
                    buf
                } else {
                    buf.duplicate()
                });
            }
        }

        let mut out = SecretBuffer::zeroed(len);
        let mut cursor = 0usize;
        for unit in first..=last {
            let unit_start = unit * unit_size;
            let from = (offset.max(unit_start) - unit_start) as usize;
            let to = ((offset + len as u64).min(unit_start + unit_size) - unit_start) as usize;
            let dst = &mut out.expose_mut()[cursor..cursor + (to - from)];
            if let Some(buf) = plain.remove(&unit) {
                dst.copy_from_slice(&buf.expose()[from..to]);
                if let (Some(cache), Some(mark)) = (cache, mark) {
                    cache.put_read_unit_since(unit, seqs[&unit], buf, mark);
                }
            } else if let Some(buf) = cached.remove(&unit) {
                dst.copy_from_slice(&buf.expose()[from..to]);
            }
            cursor += to - from;
        }
        Ok(out)
    }

    /// Read `len` bytes at `offset`. Convenience for tests and tools: the
    /// returned vector is not zeroized on drop; the daemon uses
    /// [`Engine::read_secret`].
    pub async fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>, CoreError> {
        self.read_secret(offset, len)
            .await
            .map(SecretBuffer::into_vec)
    }

    /// Write `data` at `offset`; with `fua`, all of the request's records are
    /// durable before returning.
    pub async fn write(&self, offset: u64, data: &[u8], fua: bool) -> Result<(), CoreError> {
        self.observe_request(RequestKind::Write, fua, self.write_inner(offset, data, fua))
            .await
    }

    async fn write_inner(&self, offset: u64, data: &[u8], fua: bool) -> Result<(), CoreError> {
        self.check_range(offset, data.len())?;
        let admission = self.admit(self.admission_cost(offset, data.len())).await?;
        self.write_admitted(offset, WriteInput::Borrowed(data), fua, admission)
            .await
    }

    /// Write zeroes without allocating a request-sized buffer before admission.
    pub async fn write_zeroes(&self, offset: u64, len: usize, fua: bool) -> Result<(), CoreError> {
        self.observe_request(RequestKind::Write, fua, async {
            self.check_range(offset, len)?;
            let admission = self.admit(self.admission_cost(offset, len)).await?;
            self.write_admitted(offset, WriteInput::Zeroes(len), fua, admission)
                .await
        })
        .await
    }

    async fn write_admitted(
        &self,
        offset: u64,
        data: WriteInput<'_>,
        fua: bool,
        admission: Arc<maki_crypto::flow::DualPermit>,
    ) -> Result<(), CoreError> {
        self.check_freshness(admission.clone()).await?;
        let data_len = match data {
            WriteInput::Borrowed(bytes) => bytes.len(),
            WriteInput::Zeroes(len) => len,
        };
        let unit_size = self.unit_size();
        let first = offset / unit_size;
        let end = offset + data_len as u64;
        let last = (end - 1) / unit_size;

        // Serialize against other writers/RMW of the same units (SPEC §28).
        // The failpoint lets a test see a request arrive at its unit locks.
        fp("engine.unit_lock")?;
        let guards = Arc::new(self.inner.unit_locks.lock_range(first, last).await);

        // Build plaintext for each touched unit (RMW for partial coverage).
        // A partial unit's current version comes from the plaintext cache
        // when it holds `(unit, sequence)`, exactly as on the read path
        // (R4-006, including `verify_on_hit`); the unit locks keep the
        // sequence stable meanwhile (R5-032).
        let head = (!offset.is_multiple_of(unit_size)).then_some(first);
        let tail = (!end.is_multiple_of(unit_size) && head != Some(last)).then_some(last);
        let mut existing = if head.is_some() || tail.is_some() {
            let volume = self.inner.read_volume().await?;
            let inner = self.inner.clone();
            let io_admission = admission.clone();
            let io_guards = guards.clone();
            let (rmw_cts, cached) = storage_task(move || {
                let (_admission, _guards) = (io_admission, io_guards);
                let mut rmw_cts = Vec::new();
                let mut cached = HashMap::new();
                let cache = inner
                    .cache
                    .as_ref()
                    .filter(|cache| cache.can_hold(unit_size));
                let mut shard_len = None;
                for unit in head.into_iter().chain(tail) {
                    if let Some((_, ct)) =
                        inner.read_unit(&volume, unit, &mut shard_len, cache, &mut cached)?
                    {
                        rmw_cts.push(CiphertextUnit {
                            unit_index: unit,
                            data: ct,
                        });
                    }
                }
                Ok::<_, CoreError>((rmw_cts, cached))
            })
            .await??;
            let mut existing = self.decrypt_units(rmw_cts).await?;
            for (unit, buf) in cached {
                existing.insert(unit, buf.duplicate());
            }
            existing
        } else {
            self.inner.check_running()?;
            HashMap::new()
        };

        let mut items = Vec::with_capacity((last - first + 1) as usize);
        for unit in first..=last {
            let unit_start = unit * unit_size;
            let mut buf = existing
                .remove(&unit)
                .unwrap_or_else(|| SecretBuffer::zeroed(unit_size as usize));
            let dst_from = offset.max(unit_start) - unit_start;
            let dst_to = end.min(unit_start + unit_size) - unit_start;
            let destination = &mut buf.expose_mut()[dst_from as usize..dst_to as usize];
            match data {
                WriteInput::Borrowed(bytes) => {
                    let src_from = (offset.max(unit_start) - offset) as usize;
                    destination.copy_from_slice(&bytes[src_from..src_from + destination.len()]);
                }
                WriteInput::Zeroes(_) => destination.fill(0),
            }
            items.push(PlaintextUnit {
                unit_index: unit,
                data: buf,
            });
        }

        // Encrypt outside the volume lock, chunked to the batch contract.
        let ranges = self.batch_chunks(items.len(), |i| items[i].data.len());
        let mut cts = Vec::with_capacity(items.len());
        for batch in self
            .run_batches(ranges, |range| {
                self.inner
                    .provider
                    .encrypt_batch(&self.inner.context, &items[range])
            })
            .await?
        {
            cts.extend(batch);
        }
        // The plaintext is not needed past encryption: zeroize and free it
        // now rather than hold it through the journal append, a FUA sync,
        // the reclaim queue and an inline checkpoint.
        drop(items);
        // A ciphertext the volume cannot hold must never reach the journal:
        // the slot store would refuse it at every checkpoint and recovery
        // classifies an oversized record as corruption (K-06/K-08).
        let max_ct = self.inner.geometry.max_ciphertext_size as usize;
        if let Some(bad) = cts
            .iter()
            .find(|c| c.data.is_empty() || c.data.len() > max_ct)
        {
            return Err(CoreError::Crypto(CryptoError::Contract(format!(
                "encrypt of unit {} returned {} bytes, volume maximum is {max_ct}",
                bad.unit_index,
                bad.data.len()
            ))));
        }
        self.publish_batch(JournalBatch::Writes(cts), fua, admission, guards)
            .await
    }

    /// Discard complete crypto units covered by the range. Partial edge
    /// units are left untouched, as permitted for the NBD discard hint.
    /// Logical zeroes become durable through the usual FLUSH/FUA protocol;
    /// physical space is reclaimed during a later checkpoint if supported.
    ///
    /// A trim may be longer than `nbd.maximum_io` (the kernel sends
    /// discards far beyond the advertised maximum block size); it is
    /// journaled in unit-aligned chunks of at most that size and at most the
    /// plaintext admission budget, each with its own admission and unit
    /// locks. FUA applies to the last chunk, whose journal sync also makes
    /// every earlier chunk durable (R5-010).
    ///
    /// Shards with no data file and no overlay record in the range hold
    /// only holes, which a trim leaves as they are: they are found under one
    /// volume read guard and skipped without unit locks, admission bytes or
    /// a journal pass, so a trim of a mostly empty volume takes one step per
    /// empty shard, not one per unit. When the range ends in such a shard,
    /// FUA syncs the journal on its own.
    pub async fn trim(&self, offset: u64, len: usize, fua: bool) -> Result<(), CoreError> {
        self.observe_request(RequestKind::Trim, fua, self.trim_inner(offset, len, fua))
            .await
    }

    async fn trim_inner(&self, offset: u64, len: usize, fua: bool) -> Result<(), CoreError> {
        self.check_extent(offset, len)?;
        if !self.can_trim() {
            return Err(CoreError::Invalid(
                "discard requires a volume created with --discard".into(),
            ));
        }
        let unit_size = self.unit_size();
        let first = offset.div_ceil(unit_size);
        let end = (offset + len as u64) / unit_size;
        if first >= end {
            return if fua {
                self.flush_inner(true).await
            } else {
                let admission = self.admit(0).await?;
                self.check_freshness(admission).await
            };
        }
        // Each chunk is admitted on its own and charged its units in full,
        // so it must fit the plaintext budget as well as the request bound
        // (attach guarantees the budget holds one unit).
        let chunk_bytes = self
            .inner
            .max_request_bytes
            .min(self.inner.admission.max_bytes());
        let per_chunk = (chunk_bytes / unit_size).max(1);
        let spans = self.trim_spans(first, end).await?;
        for &(span_first, span_end) in &spans {
            let mut start = span_first;
            while start < span_end {
                let stop = start.saturating_add(per_chunk).min(span_end);
                self.trim_units(start, stop, fua && stop == end).await?;
                start = stop;
            }
        }
        if fua && spans.last().is_none_or(|&(_, span_end)| span_end != end) {
            self.flush_inner(true).await?;
        }
        Ok(())
    }

    /// The ascending, disjoint spans of `first..end` a trim must classify
    /// unit by unit: the parts of shards that have a data file or an overlay
    /// record in the range. Every other unit reads as zeros and has nothing
    /// a trim could release (the per-unit probe of such a unit finds no slot
    /// and no record), as the read path's `is_unmaterialized` shortcut
    /// already relies on. The snapshot is confirmed fresh once before its
    /// guard is released; a write racing a skipped unit is a concurrent
    /// request, ordered after the trim.
    async fn trim_spans(&self, first: u64, end: u64) -> Result<Vec<(u64, u64)>, CoreError> {
        let admission = self.inner.admission.acquire(0).await?;
        let volume = self.inner.read_volume().await?;
        let per_shard = self.inner.geometry.units_per_shard();
        storage_task(move || {
            let _admission = admission;
            let mut spans: Vec<(u64, u64)> = Vec::new();
            let mut skipped = false;
            let mut start = first;
            while start < end {
                let stop = (start / per_shard)
                    .saturating_add(1)
                    .saturating_mul(per_shard)
                    .min(end);
                if volume.is_unmaterialized_span(start, stop) {
                    skipped = true;
                } else if let Some(span) = spans.last_mut().filter(|span| span.1 == start) {
                    span.1 = stop;
                } else {
                    spans.push((start, stop));
                }
                start = stop;
            }
            if skipped {
                volume.check_freshness()?;
            }
            Ok::<_, CoreError>(spans)
        })
        .await?
    }

    /// Journal tombstones for the whole units `first..end`.
    async fn trim_units(&self, first: u64, end: u64, fua: bool) -> Result<(), CoreError> {
        let unit_size = self.unit_size();
        let bytes = usize::try_from((end - first) * unit_size)
            .map_err(|_| CoreError::Invalid("discard chunk exceeds the address space".into()))?;
        let admission = self
            .admit(self.admission_cost(first * unit_size, bytes))
            .await?;
        self.check_freshness(admission.clone()).await?;
        fp("engine.unit_lock")?;
        let guards = Arc::new(self.inner.unit_locks.lock_range(first, end - 1).await);
        self.publish_batch(JournalBatch::discards(first, end), fua, admission, guards)
            .await
    }

    async fn publish_batch(
        &self,
        mut batch: JournalBatch,
        fua: bool,
        admission: Arc<maki_crypto::flow::DualPermit>,
        guards: Arc<Vec<OwnedMutexGuard<()>>>,
    ) -> Result<(), CoreError> {
        // Own the orchestration as well as each storage operation. Inline
        // reclaim releases the volume lock while applying checkpoint data;
        // cancelling the caller must not release its write/admission guards,
        // which the task holds until it ends. The orchestration also owns the
        // request's reclaim ticket: it leaves the queue when the task ends,
        // however the caller is cancelled.
        let engine = self.clone();
        tokio::spawn(async move {
            let mut ticket: Option<ReclaimTicket> = None;
            let mut reclaims = 0;
            loop {
                let mut volume = engine.inner.write_volume().await?;
                let io_engine = engine.clone();
                let io_admission = admission.clone();
                let io_guards = guards.clone();
                let mut io_ticket = ticket.take();
                let (outcome, next_batch, io_ticket) = storage_task(move || {
                    let (_admission, _guards) = (io_admission, io_guards);
                    let outcome = io_engine.journal_request(
                        &mut volume,
                        &mut batch,
                        fua,
                        &mut io_ticket,
                        reclaims,
                    );
                    io_engine.inner.note_journal(&volume);
                    if matches!(outcome, Ok(Admission::Admit))
                        && (io_engine.inner.journal_above_watermark(&volume)
                            || io_engine.inner.overlay_above_watermark(&volume)
                            || volume.has_pending_reclamation())
                    {
                        io_engine.inner.scheduler.wake();
                    }
                    (outcome, batch, io_ticket)
                })
                .await?;
                batch = next_batch;
                ticket = io_ticket;
                match outcome? {
                    Admission::Admit => return Ok(()),
                    Admission::Queue => {
                        engine
                            .inner
                            .refusals
                            .reclaim_queue_waits
                            .fetch_add(1, Ordering::Relaxed);
                        // A queued pass always leaves a ticket behind.
                        if let Some(ticket) = ticket.as_mut() {
                            ticket.wait().await;
                        }
                    }
                    Admission::Reclaim => {
                        engine
                            .inner
                            .refusals
                            .inline_reclaims
                            .fetch_add(1, Ordering::Relaxed);
                        // Never wait for the checkpoint gate while holding
                        // volume.
                        engine.inner.checkpoint(false).await?;
                        reclaims += 1;
                    }
                }
            }
        })
        .await
        .map_err(|error| std::io::Error::other(format!("journal task failed: {error}")))?
    }

    /// Admit, append and publish one request's records; with `fua`, sync
    /// them (SPEC §24) and account the FUA latency. Returns
    /// [`Admission::Admit`] once appended; otherwise nothing was appended.
    /// The caller notes the journal ([`EngineInner::note_journal`]) after
    /// every return, so the syncs of the pass do not.
    fn journal_request(
        &self,
        volume: &mut Volume,
        batch: &mut JournalBatch,
        fua: bool,
        ticket: &mut Option<ReclaimTicket>,
        reclaims: usize,
    ) -> Result<Admission, CoreError> {
        let recheck = match batch {
            JournalBatch::Discards(units) => Self::classify_tombstones(volume, units)?,
            JournalBatch::Writes(_) => false,
        };
        if !batch.is_empty() {
            match self.admit_journal(volume, batch, ticket, reclaims)? {
                Admission::Admit => {}
                refused => return Ok(refused),
            }
        }
        match batch {
            JournalBatch::Writes(cts) => {
                // Reserve every new slot of the request before its first
                // append, with one barrier per touched shard instead of one
                // per unit; each append below then finds its slot reserved.
                if !cts.is_empty() {
                    let writes: Vec<(u64, usize)> = cts
                        .iter()
                        .map(|ct| (ct.unit_index, ct.data.len()))
                        .collect();
                    volume.reserve_writes(&writes)?;
                }
                for ct in cts {
                    self.make_room_for_record(volume, ct.data.len())?;
                    // Admission has committed to this batch. The overlay can
                    // take the provider buffer after the journal append
                    // succeeds.
                    volume.write_ciphertext(
                        ct.unit_index,
                        std::mem::take(&mut ct.data).into(),
                        false,
                    )?;
                    self.invalidate_cached(ct.unit_index);
                }
            }
            JournalBatch::Discards(units) => {
                for &(unit, _) in units.iter() {
                    self.make_room_for_record(volume, 0)?;
                    if recheck {
                        volume.discard_ct(unit, false)?;
                    } else {
                        volume.check_freshness()?;
                        volume.append_discard(unit, false)?;
                    }
                    self.invalidate_cached(unit);
                }
            }
        }
        if fua {
            let started = self.inner.clock.now();
            self.inner.sync_journal_unnoted(volume)?;
            self.inner
                .fua_latency
                .record(self.inner.clock.now().saturating_sub(started));
        }
        Ok(Admission::Admit)
    }

    /// Sync the journal first if appending a record of `payload_len` bytes
    /// would take its unsynced tail past the pending-bytes bound.
    fn make_room_for_record(
        &self,
        volume: &mut Volume,
        payload_len: usize,
    ) -> Result<(), CoreError> {
        if volume
            .journal_pending_bytes()
            .saturating_add(record_len(payload_len))
            > self.inner.policy.max_pending_bytes
        {
            self.inner.sync_journal_unnoted(volume)?;
        }
        Ok(())
    }

    /// Any cached plaintext of an older version of `unit` is now dead. The
    /// version key alone already prevents stale reads; this frees the space
    /// eagerly, and keeps a read of the older version that is still
    /// decrypting from caching it afterwards.
    fn invalidate_cached(&self, unit: u64) {
        if let Some(cache) = &self.inner.cache {
            cache.invalidate(unit);
        }
    }

    /// Drop the units of a tombstone batch that are already zero: an
    /// already-zero trim hint must not reserve storage or consume journal
    /// capacity. Only a slot that proves the unit unwritten skips it: no
    /// payload is verified, and a damaged unit is retired by its tombstone
    /// instead of failing the discard with EIO (R5-012). Returns whether a
    /// kept unit could not be read, so its records re-probe at append.
    ///
    /// Each unit keeps its class in the batch, which lets a later pass of
    /// the same request (after [`Admission::Queue`] or
    /// [`Admission::Reclaim`]) skip the slot reads: the request holds its
    /// units' locks throughout, so no write can turn a hole into a written
    /// unit in between, and a checkpoint only moves a version into its slot
    /// or a tombstone onto its discard bit, which keeps each class. Only
    /// units that could not be read (or were never probed) are probed again.
    ///
    /// Freshness is checked once before the probes, which check none
    /// themselves, and once after them when every unit turned out to be
    /// unwritten: nothing is then appended (each append checks), and a
    /// session revoked while the probes ran must not see the trim answered.
    fn classify_tombstones(
        volume: &mut Volume,
        units: &mut Vec<(u64, DiscardProbe)>,
    ) -> Result<bool, CoreError> {
        let probing = units
            .iter()
            .any(|(_, class)| *class == DiscardProbe::Unreadable);
        if probing {
            volume.check_freshness()?;
        }
        for (unit, class) in units.iter_mut() {
            if *class == DiscardProbe::Unreadable {
                *class = volume.reclaim_unwritten(*unit)?;
            }
        }
        units.retain(|(_, class)| *class != DiscardProbe::Unwritten);
        if probing && units.is_empty() {
            volume.check_freshness()?;
        }
        Ok(units
            .iter()
            .any(|(_, class)| *class == DiscardProbe::Unreadable))
    }

    /// Hot-reconfigure the plaintext read cache (SPEC §20): apply an already
    /// validated size (0 disables) and TTL together; omitting either
    /// preserves its current value. Returns `false` when the engine runs
    /// without a cache (`cache.mode = off`): there is nothing to apply, and a
    /// caller must not report the change as applied (O-09).
    pub fn configure_cache(&self, max_bytes: Option<u64>, ttl: Option<Duration>) -> bool {
        match &self.inner.cache {
            Some(cache) => {
                match (max_bytes, ttl) {
                    (Some(max_bytes), ttl) => cache.reconfigure(max_bytes, ttl),
                    (None, Some(ttl)) => cache.set_ttl(ttl),
                    (None, None) => {}
                }
                true
            }
            None => false,
        }
    }

    /// FLUSH barrier: everything acknowledged before this call is durable
    /// when it returns.
    pub async fn flush(&self) -> Result<(), CoreError> {
        self.observe_request(RequestKind::Flush, false, self.flush_inner(false))
            .await
    }

    async fn flush_inner(&self, fua: bool) -> Result<(), CoreError> {
        let admission = self.inner.admission.acquire(0).await?;
        let mut volume = self.inner.write_volume().await?;
        let inner = self.inner.clone();
        storage_task(move || {
            let _admission = admission;
            let started = inner.clock.now();
            let outcome = inner.sync_journal(&mut volume);
            outcome?;
            let latency = if fua {
                &inner.fua_latency
            } else {
                &inner.flush_latency
            };
            latency.record(inner.clock.now().saturating_sub(started));
            Ok(())
        })
        .await?
    }
}

impl EngineInner {
    /// A fresh sample may itself report unknown free space.
    fn cached_free_bytes(&self, max_age: Duration) -> Option<Option<u64>> {
        self.observed_free_space
            .lock()
            .filter(|(_, at)| self.clock.now().saturating_sub(*at) < max_age)
            .map(|(value, _)| value)
    }

    /// Backing free space (`None` = unknown), allowing samples younger than
    /// `max_age`. A zero age forces a fresh sample for write admission; stats
    /// retain their cache and monitoring reads only the published observation.
    fn backing_free_bytes(&self, max_age: Duration) -> Option<u64> {
        let _refresh = self.free_space_refresh.lock();
        if let Some(value) = self.cached_free_bytes(max_age) {
            return value;
        }
        self.query_free_bytes().unwrap_or(None)
    }

    /// A fresh free-space sample for write admission: the reading, `None`
    /// when the backing has none, or the error of the failed query.
    fn fresh_free_bytes(&self) -> Result<Option<u64>, String> {
        let _refresh = self.free_space_refresh.lock();
        self.query_free_bytes()
    }

    /// Query the backing and publish the sample (a failed query publishes
    /// "unknown"); the caller holds `free_space_refresh`. The first failure
    /// after a query that answered is a warning: at the default level it is
    /// the only place the cause of the refusals that follow is logged. A
    /// backing whose session stopped refuses the query for that reason,
    /// which it logged once at WARN and the engine reports as its degraded
    /// state, so that failure is logged at DEBUG alone.
    fn query_free_bytes(&self) -> Result<Option<u64>, String> {
        let result = self.backing.free_bytes().map_err(|e| e.to_string());
        {
            let mut last_error = self.free_space_error.lock();
            match &result {
                Ok(_) => *last_error = None,
                Err(error) => {
                    if last_error.is_none() && self.backing.session_stopped().is_none() {
                        tracing::warn!("backing free-space query failed: {error}");
                    } else {
                        tracing::debug!("backing free-space query failed: {error}");
                    }
                    *last_error = Some(error.clone());
                }
            }
        }
        let now = self.clock.now();
        *self.observed_free_space.lock() = Some((result.clone().unwrap_or(None), now));
        result
    }

    /// Record a plaintext hit or return ciphertext to decrypt. The caller
    /// holds the same volume read guard across version lookup and payload I/O.
    fn read_unit(
        &self,
        volume: &Volume,
        unit: u64,
        shard_len: &mut Option<(u64, u64)>,
        cache: Option<&maki_cache::VersionedLruCache>,
        cached: &mut HashMap<u64, Arc<SecretBuffer>>,
    ) -> Result<Option<(u64, Vec<u8>)>, CoreError> {
        let Some(cache) = cache else {
            return volume.read_ct_if(unit, shard_len, |_| Ok(true));
        };
        let mut hit = |seq| {
            if let Some(buf) = cache.get(unit, seq) {
                cached.insert(unit, buf);
                true
            } else {
                false
            }
        };
        if self.cache_verify_on_hit {
            return Ok(volume
                .read_ct_if(unit, shard_len, |_| Ok(true))?
                .filter(|(seq, _)| !hit(*seq)));
        }
        volume.read_ct_if(unit, shard_len, |seq| {
            if hit(seq) {
                return Ok(false);
            }
            // Keep the freshness check between a cache miss and payload I/O.
            volume.check_freshness()?;
            Ok(true)
        })
    }

    /// Explicit journal barriers, including failed syncs. This excludes
    /// provider, volume-lock and blocking-pool wait; public callback guards
    /// measure those waits in the full request latency instead.
    fn sync_journal(&self, volume: &mut Volume) -> Result<(), CoreError> {
        let result = self.sync_journal_unnoted(volume);
        self.note_journal(volume);
        result
    }

    /// [`Self::sync_journal`] for a caller that calls [`Self::note_journal`]
    /// itself before it releases the volume lock, whatever the outcome: a
    /// request's journal pass, whose task notes the journal once after it.
    fn sync_journal_unnoted(&self, volume: &mut Volume) -> Result<(), CoreError> {
        let started = self.clock.now();
        let result = volume.flush();
        self.journal_sync_latency
            .record(self.clock.now().saturating_sub(started));
        result
    }

    /// Remember whether the journal has unsynced bytes a failed sync left
    /// in an unknown state (read under the volume lock the caller holds).
    fn note_journal(&self, volume: &Volume) {
        self.journal_uncertain
            .store(volume.journal_writeback_uncertain(), Ordering::SeqCst);
        let snapshot = VolumeSnapshot::new(
            volume,
            self.effective_state(self.state.lock().clone()),
            self.clock.now(),
        );
        *self.observed_volume.lock() = snapshot;
    }

    /// Latch the engine failed (first reason wins); see [`Self::failure`].
    fn fail(&self, reason: &str) {
        if self.failure.set(reason.to_string()).is_ok() {
            tracing::error!(
                "engine stopped: {reason}; every request fails until the volume is attached \
                 again and recovered from disk"
            );
        }
    }

    /// Latch the background checkpoint worker's panic (first one wins); see
    /// [`Self::worker_failure`].
    fn worker_panicked(&self, message: &str) {
        let reason = format!("checkpoint worker panicked: {message}");
        if self.worker_failure.set(reason).is_ok() {
            tracing::error!(
                "background checkpoint worker stopped: it panicked: {message}; checkpoints run \
                 only when a write reaches the journal or overlay bound or one is requested \
                 until the volume is attached again"
            );
        }
    }

    /// Refuse work once the engine has latched a failure.
    fn check_running(&self) -> Result<(), CoreError> {
        match self.failure.get() {
            Some(reason) => Err(CoreError::Durability(format!(
                "engine stopped: {reason}; attach the volume again to recover it from disk"
            ))),
            None => Ok(()),
        }
    }

    /// Take the volume write lock. The latch is checked after the lock is
    /// held: a panicking holder latches before it releases the lock, so a
    /// waiter queued behind it never sees the state it left.
    async fn write_volume(self: &Arc<Self>) -> Result<VolumeWriteGuard, CoreError> {
        let volume = self.volume.clone().write_owned().await;
        self.check_running()?;
        Ok(VolumeWriteGuard {
            volume,
            inner: self.clone(),
        })
    }

    /// Take the volume read lock for a request (see [`Self::write_volume`]).
    async fn read_volume(&self) -> Result<OwnedRwLockReadGuard<Volume>, CoreError> {
        let volume = self.volume.clone().read_owned().await;
        self.check_running()?;
        Ok(volume)
    }

    /// The reported state: a stopped engine reports why, and so does a
    /// backing whose session stopped (a rollback-protected one after a
    /// takeover, a witness change or an uncertain commit), since every
    /// later request fails until the volume is attached again; a
    /// checkpoint-degraded volume stays degraded; a ready one is degraded
    /// while its journal cannot be synced.
    fn effective_state(&self, state: EngineState) -> EngineState {
        if let Some(reason) = self.failure.get() {
            return EngineState::Degraded {
                reason: format!("engine stopped: {reason}; attach the volume again"),
            };
        }
        if let Some(stopped) = self.backing.session_stopped() {
            return EngineState::Degraded {
                reason: format!(
                    "{stopped}; every request fails until the volume is attached again; if \
                     another writer took it over, leave this daemon stopped"
                ),
            };
        }
        if let Some(reason) = self.worker_failure.get() {
            return EngineState::Degraded {
                reason: format!(
                    "{reason}; background checkpoints stopped and run only when a write \
                     reaches the journal or overlay bound or one is requested; attach the \
                     volume again"
                ),
            };
        }
        match state {
            EngineState::Ready if self.journal_uncertain.load(Ordering::SeqCst) => {
                EngineState::Degraded {
                    reason: "journal sync failed; FLUSH and FUA fail until the journal's torn \
                             tail is truncated and its unsynced records are rewritten and synced"
                        .to_string(),
                }
            }
            other => other,
        }
    }
}

/// Key a decryption's plaintexts by unit, checking the provider contract
/// the assembly of reads and partial writes relies on.
fn collect_plaintexts(
    cts: &[CiphertextUnit],
    batches: Vec<Vec<PlaintextUnit>>,
    unit_size: usize,
) -> Result<HashMap<u64, SecretBuffer>, CoreError> {
    let mut out = HashMap::with_capacity(cts.len());
    for pts in batches {
        for pt in pts {
            // The provider contract pins plaintext to *this volume's*
            // unit size, not merely to a size the provider supports:
            // anything else would be sliced out of range or silently
            // re-encrypted at the wrong length (K-08).
            if pt.data.len() != unit_size {
                return Err(CoreError::Crypto(CryptoError::Contract(format!(
                    "decrypt of unit {} returned {} bytes, volume unit size is {unit_size}",
                    pt.unit_index,
                    pt.data.len()
                ))));
            }
            if out.insert(pt.unit_index, pt.data).is_some() {
                return Err(CoreError::Crypto(CryptoError::Contract(format!(
                    "decrypt returned more than one plaintext for unit {}",
                    pt.unit_index
                ))));
            }
        }
    }
    // A unit absent from the result reads as zeros in the assembly, and a
    // partial write would re-encrypt those zeros over the rest of the unit;
    // a unit that was not submitted would take the place of a hole's zeros
    // or a cached plaintext. `CheckedProvider` checks count and unit indices
    // already; the assembly cannot tell either from a hole or a cache hit.
    if let Some(missing) = cts.iter().find(|ct| !out.contains_key(&ct.unit_index)) {
        return Err(CoreError::Crypto(CryptoError::Contract(format!(
            "decrypt returned no plaintext for unit {}",
            missing.unit_index
        ))));
    }
    // Every submitted unit (each submitted once) is present, so any further
    // key is a unit that was not submitted.
    if out.len() != cts.len() {
        return Err(CoreError::Crypto(CryptoError::Contract(format!(
            "decrypt returned plaintext for {} units, {} were submitted",
            out.len(),
            cts.len()
        ))));
    }
    Ok(out)
}

#[cfg(test)]
mod collect_plaintexts_tests {
    use super::*;

    fn ct(unit: u64) -> CiphertextUnit {
        CiphertextUnit {
            unit_index: unit,
            data: vec![1; 8],
        }
    }

    fn pt(unit: u64) -> PlaintextUnit {
        PlaintextUnit {
            unit_index: unit,
            data: SecretBuffer::zeroed(16),
        }
    }

    fn contract_violation(result: Result<HashMap<u64, SecretBuffer>, CoreError>) -> bool {
        matches!(result, Err(CoreError::Crypto(CryptoError::Contract(_))))
    }

    #[test]
    fn every_submitted_unit_comes_back() {
        let out = collect_plaintexts(&[ct(3), ct(4)], vec![vec![pt(3)], vec![pt(4)]], 16).unwrap();
        assert_eq!(out.len(), 2);
    }

    /// The read and partial-write assembly fill a unit missing from the
    /// result with zeros: a unit that went to the provider and did not come
    /// back must fail the request, never read (or be rewritten) as zeros.
    #[test]
    fn a_submitted_unit_missing_from_the_result_is_a_contract_violation() {
        assert!(contract_violation(collect_plaintexts(
            &[ct(3), ct(4)],
            vec![vec![pt(3)]],
            16
        )));
        assert!(contract_violation(collect_plaintexts(
            &[ct(3), ct(4)],
            vec![vec![pt(3), pt(5)]],
            16
        )));
        assert!(contract_violation(collect_plaintexts(
            &[ct(3), ct(4)],
            vec![vec![pt(3), pt(3)]],
            16
        )));
    }

    #[test]
    fn duplicate_outputs_fail_even_when_every_requested_unit_is_present() {
        assert!(contract_violation(collect_plaintexts(
            &[ct(3), ct(4)],
            vec![vec![pt(3), pt(4)], vec![pt(3)]],
            16
        )));
    }

    /// A plaintext for a unit that was not submitted would take the place
    /// of a hole's zeros or a cached plaintext in the read assembly.
    #[test]
    fn a_plaintext_for_an_unsubmitted_unit_is_a_contract_violation() {
        assert!(contract_violation(collect_plaintexts(
            &[ct(3)],
            vec![vec![pt(3), pt(5)]],
            16
        )));
        assert!(contract_violation(collect_plaintexts(
            &[ct(3)],
            vec![vec![pt(3)], vec![pt(4)]],
            16
        )));
    }

    #[test]
    fn a_plaintext_of_another_length_is_a_contract_violation() {
        assert!(contract_violation(collect_plaintexts(
            &[ct(3)],
            vec![vec![pt(3)]],
            32
        )));
    }
}
