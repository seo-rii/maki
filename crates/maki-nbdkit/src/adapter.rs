//! Blocking NBD adapter over the async engine (SPEC §48).
//!
//! - Engine calls run behind a panic boundary that maps a panic to EIO; the
//!   plugin's callbacks add one around everything else, so nothing ever
//!   unwinds across the FFI boundary.
//! - Capability surface per SPEC §48: FLUSH + FUA supported; TRIM enabled
//!   only for opt-in v3 volumes; native, chunked write-zeroes (R5-036), a
//!   fast zero refused by the plugin; multi-connection disabled.
//! - The NBD I/O limits are advertised through the plugin's `block_size`
//!   callback. Zero-length, misaligned, and out-of-range requests are
//!   refused with EINVAL before plaintext is copied or the engine entered
//!   (BUG-011). Negotiation is advisory: larger aligned reads, writes, and
//!   native write-zeroes are split into chunks of at most `nbd.maximum_io`
//!   (R5-038). The engine's individual read/write calls still refuse requests
//!   above that maximum (third review, F07); trims also use bounded chunks.
//! - `open_config` also binds and serves the per-volume control socket
//!   (SPEC §7, review M-005) on the adapter's runtime; a socket that cannot
//!   be bound fails attach. `shutdown` is the clean-detach path: FLUSH
//!   barrier, checkpoint, control socket removal, then release of the
//!   volume lock.

use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Instant;

use maki_core::engine::Engine;
use maki_core::CoreError;

use crate::daemon;
use crate::failure_log::FailureLog;

/// Panics caught at the boundary. A panic that repeats per request is
/// logged as request failures are, at most once per second.
static CAUGHT_PANICS: FailureLog<()> = FailureLog::new();

/// The `ERROR` line of a panic caught at `now`, unless `log` suppresses it;
/// a line written counts the ones suppressed since the previous one.
fn log_caught_panic(log: &FailureLog<()>, now: Instant, message: &str) {
    if let Some(suppressed) = log.admit((), now) {
        tracing::error!(suppressed, "panic caught at NBD boundary: {message}");
    }
}

pub const EIO: i32 = 5;
pub const EINVAL: i32 = 22;
pub const ENOSPC: i32 = 28;
pub const ESHUTDOWN: i32 = 108;

#[derive(Debug, thiserror::Error)]
#[error("adapter error (errno {errno}): {message}")]
pub struct AdapterError {
    pub errno: i32,
    /// The kind of failure, for the plugin's rate-limited `request failed`
    /// line: an errno alone does not tell a corrupt slot from a provider
    /// outage (both EIO). A short fixed name, never request data.
    pub cause: &'static str,
    pub message: String,
}

impl AdapterError {
    fn new(errno: i32, message: impl Into<String>) -> Self {
        Self::with_cause(errno, "adapter", message)
    }

    fn with_cause(errno: i32, cause: &'static str, message: impl Into<String>) -> Self {
        Self {
            errno,
            cause,
            message: message.into(),
        }
    }
}

/// The fixed name of an engine error's kind (see [`AdapterError::cause`]).
fn core_error_cause(e: &CoreError) -> &'static str {
    use maki_crypto::{CryptoError, ErrorClass};
    match e {
        CoreError::Io(_) => "io",
        CoreError::Format(_) => "format",
        CoreError::Corrupt(_) => "corrupt",
        CoreError::Durability(_) => "durability",
        CoreError::Invalid(_) => "invalid request",
        CoreError::Crypto(CryptoError::Integrity(_)) => "integrity",
        CoreError::Crypto(CryptoError::Contract(_)) => "provider contract",
        CoreError::Crypto(CryptoError::UnsupportedContext(_)) => "provider context",
        CoreError::Crypto(error) => match error.class() {
            ErrorClass::Retryable => "provider retryable",
            ErrorClass::Throttled => "provider throttled",
            ErrorClass::NonRetryableRequest => "provider request",
            ErrorClass::EndpointFatal => "provider endpoint",
            ErrorClass::ProviderFatal => "provider fatal",
        },
    }
}

fn map_core_error(e: &CoreError) -> AdapterError {
    let errno = match e {
        CoreError::Invalid(_) => EINVAL,
        // nbdkit classifies quota and file-size limits as capacity failures too.
        CoreError::Io(io)
            if matches!(
                io.kind(),
                std::io::ErrorKind::StorageFull
                    | std::io::ErrorKind::QuotaExceeded
                    | std::io::ErrorKind::FileTooLarge
            ) =>
        {
            ENOSPC
        }
        _ => EIO,
    };
    AdapterError::with_cause(errno, core_error_cause(e), e.to_string())
}

struct AdapterState {
    engine: Engine,
    /// (minimum, preferred, maximum) I/O sizes advertised to NBD.
    block_sizes: (u32, u32, u32),
    #[cfg(unix)]
    nbd_socket: Option<String>,
    crypto_stats: Option<Arc<maki_crypto::scheduler::SchedulerStats>>,
    endpoints: Option<Arc<maki_crypto::endpoint::EndpointSet>>,
}

impl AdapterState {
    // Socket and in-process observers share the engine's provider handles
    // and the gate that stops NBD admission on drain.
    fn control_backend(
        &self,
        admission: &Arc<crate::drain::DrainGate>,
        volume_name: impl Into<String>,
    ) -> crate::control::EngineControlBackend {
        let backend = crate::control::EngineControlBackend::new(self.engine.clone(), volume_name)
            .with_admission(admission.clone())
            .with_crypto_stats(self.crypto_stats.clone())
            .with_endpoints(self.endpoints.clone());
        #[cfg(unix)]
        let backend = backend.with_nbd_socket(self.nbd_socket.clone());
        backend
    }

    /// Relative ranges for a validated request. Prefer a cut between
    /// crypto units when the last chunk can absorb the shifted bytes.
    fn chunks(&self, offset: u64, length: usize) -> impl Iterator<Item = std::ops::Range<usize>> {
        let (minimum, _, maximum) = self.block_sizes;
        let unit = self.engine.geometry().crypto_unit_size;
        chunk_ranges(offset, length, minimum, maximum, unit)
    }
}

/// `minimum` is a power of two. Crypto units and a standalone engine's
/// maximum need only be multiples of the device block.
fn chunk_ranges(
    offset: u64,
    length: usize,
    minimum: u32,
    maximum: u32,
    unit: u32,
) -> impl Iterator<Item = std::ops::Range<usize>> {
    let maximum = maximum as usize;
    let mut alignment = u64::from(unit);
    if length > maximum {
        // Least common multiple with the advertised minimum.
        while !alignment.is_multiple_of(u64::from(minimum)) {
            alignment *= 2;
        }
    }
    let mut start = 0;
    std::iter::from_fn(move || {
        let remaining = length - start;
        if remaining == 0 {
            return None;
        }
        let mut end = start + remaining.min(maximum);
        if remaining > maximum {
            let shift = (offset + end as u64) % alignment;
            // The final chunk is 1..=maximum bytes. Avoid rounding the
            // full length up, which could overflow the address space.
            let last = (remaining - 1) % maximum + 1;
            if shift <= (maximum - last) as u64 {
                end -= shift as usize;
            }
        }
        let range = start..end;
        start = end;
        Some(range)
    })
}

/// The running control-socket server (Unix only).
#[cfg(unix)]
struct ControlServer {
    task: tokio::task::JoinHandle<()>,
    /// Signals the serve loop to stop accepting and drain live sessions,
    /// so no control session keeps an `Engine` reference (and the volume
    /// lock) alive past `shutdown` (BUG-015).
    shutdown: tokio::sync::watch::Sender<bool>,
    path: std::path::PathBuf,
}

/// Bind the volume's control socket and serve it on `runtime` (SPEC §7);
/// a socket that cannot be bound fails attach.
#[cfg(unix)]
fn start_control_server(
    runtime: &tokio::runtime::Runtime,
    config: &maki_format::config::VolumeConfig,
    backend: crate::control::EngineControlBackend,
) -> Result<ControlServer, AdapterError> {
    let socket = daemon::control_socket_path(config);
    let backend = Arc::new(backend);
    let group = config.control.group.clone();
    let listener = runtime
        .block_on(async {
            maki_control::uds::bind_control_socket(std::path::Path::new(&socket), group.as_deref())
        })
        .map_err(|e| AdapterError::new(EIO, format!("control socket {socket}: {e}")))?;
    let (shutdown, rx) = tokio::sync::watch::channel(false);
    let limits = maki_control::server::ControlLimits::default();
    let task = runtime.spawn(async move {
        if let Err(e) = maki_control::uds::serve_with_shutdown(listener, backend, limits, rx).await
        {
            tracing::error!("control socket server stopped: {e}");
        }
    });
    Ok(ControlServer {
        task,
        shutdown,
        path: std::path::PathBuf::from(socket),
    })
}

pub struct NbdAdapter {
    runtime: tokio::runtime::Runtime,
    state: parking_lot::RwLock<Option<Arc<AdapterState>>>,
    admission: Arc<crate::drain::DrainGate>,
    shutdown: parking_lot::Mutex<()>,
    #[cfg(unix)]
    control: parking_lot::Mutex<Option<ControlServer>>,
}

impl NbdAdapter {
    pub fn from_engine(engine: Engine, runtime: tokio::runtime::Runtime) -> Self {
        let g = engine.geometry();
        // Chunk boundaries must stay device-block aligned even when the
        // engine limit is larger than the u32 NBD wire field.
        let minimum = g.device_block_size;
        let maximum = engine.max_request_bytes().min(u64::from(u32::MAX)) as u32;
        let maximum = maximum - maximum % minimum;
        // NBD requires a power-of-two preference. Engine limits and crypto
        // units may otherwise be any positive multiple of the device block.
        let preferred = 1 << g.crypto_unit_size.min(maximum).ilog2();
        let block_sizes = (minimum, preferred, maximum);
        Self {
            runtime,
            admission: Arc::default(),
            shutdown: parking_lot::Mutex::new(()),
            state: parking_lot::RwLock::new(Some(Arc::new(AdapterState {
                engine,
                block_sizes,
                #[cfg(unix)]
                nbd_socket: None,
                crypto_stats: None,
                endpoints: None,
            }))),
            #[cfg(unix)]
            control: parking_lot::Mutex::new(None),
        }
    }

    /// Full daemon path: read the config through the checked reader
    /// ([`crate::config_file`]), parse + validate it, build backing/provider,
    /// run recovery + self-test, start the control socket, return a serving
    /// adapter.
    pub fn open_config(path: &str) -> Result<Self, AdapterError> {
        // Not started by nbdkit: no NBD listener of this process to check
        // or to report.
        Self::open_config_inner(std::path::Path::new(path), |_| Ok(None), None, None)
    }

    /// [`Self::open_config`] inside nbdkit. `listener` checks nbdkit's
    /// listener against the configured `nbd.socket` and answers the NBD
    /// socket the control socket reports; it runs before the volume is
    /// recovered, and a failure refuses the attach with EINVAL.
    #[cfg(target_os = "linux")]
    pub(crate) fn open_native_config(
        path: &std::path::Path,
        listener: impl FnOnce(Option<&str>) -> std::io::Result<Option<String>>,
        recovery: Arc<maki_core::recovery::RecoveryProgress<'static>>,
        probing: Arc<daemon::ProbeProgress>,
    ) -> Result<Self, AdapterError> {
        Self::open_config_inner(path, listener, Some(recovery), Some(probing))
    }

    fn open_config_inner(
        path: &std::path::Path,
        listener: impl FnOnce(Option<&str>) -> std::io::Result<Option<String>>,
        recovery: Option<Arc<maki_core::recovery::RecoveryProgress<'static>>>,
        probing: Option<Arc<daemon::ProbeProgress>>,
    ) -> Result<Self, AdapterError> {
        // The configuration decides where plaintext goes: only a file no
        // other user can write or substitute is loaded (SPEC §8).
        let raw = crate::config_file::read_volume_config(path)
            .map_err(|e| AdapterError::new(EINVAL, format!("config {}: {e}", path.display())))?;
        let config = daemon::parse_and_validate(&raw)
            .map_err(|e| AdapterError::new(EINVAL, e.to_string()))?;
        // Validate the same parsed configuration used for recovery. A helper
        // must never be directed to a different socket after native READY.
        let nbd_socket = listener(config.nbd.socket.as_deref())
            .map_err(|e| AdapterError::new(EINVAL, e.to_string()))?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(config.nbd.threads as usize)
            .enable_all()
            .build()
            .map_err(|e| AdapterError::new(EIO, e.to_string()))?;
        let daemon::Attached {
            engine,
            scheduler_stats: crypto_stats,
            endpoints,
        } = runtime
            .block_on(daemon::attach_from_config_with_progress(
                &config, recovery, probing,
            ))
            .map_err(|e| AdapterError::new(EIO, e.to_string()))?;
        #[cfg(not(unix))]
        let _ = nbd_socket;

        // Configuration validates the admission cost at nbd.minimum_io,
        // which may align requests more strictly than the device block size.
        let block_sizes = (
            config.nbd.minimum_io,
            config.nbd_preferred_io(),
            config.nbd.maximum_io.0 as u32,
        );

        let admission = Arc::new(crate::drain::DrainGate::default());
        let state = Arc::new(AdapterState {
            engine,
            block_sizes,
            #[cfg(unix)]
            nbd_socket,
            crypto_stats,
            endpoints,
        });
        #[cfg(unix)]
        let control = Some(start_control_server(
            &runtime,
            &config,
            state.control_backend(&admission, config.volume.name.clone()),
        )?);

        Ok(Self {
            runtime,
            admission,
            shutdown: parking_lot::Mutex::new(()),
            state: parking_lot::RwLock::new(Some(state)),
            #[cfg(unix)]
            control: parking_lot::Mutex::new(control),
        })
    }

    /// A control backend for this adapter's engine whose `drain` closes the
    /// adapter's own I/O admission, as the daemon's control socket does:
    /// once it acknowledges a drain, NBD callbacks fail with `ESHUTDOWN`.
    /// `None` once [`Self::shutdown`] has released the engine. The backend
    /// holds a clone of the engine, so the volume lock outlives a shutdown
    /// until the backend is dropped too, as for a control session (BUG-015).
    pub fn control_backend(
        &self,
        volume_name: impl Into<String>,
    ) -> Option<crate::control::EngineControlBackend> {
        let state = self.state.read().clone()?;
        Some(state.control_backend(&self.admission, volume_name))
    }

    /// Path of the served control socket, if one is running.
    #[cfg(unix)]
    pub fn control_socket_path(&self) -> Option<std::path::PathBuf> {
        self.control.lock().as_ref().map(|c| c.path.clone())
    }

    fn state(&self) -> Result<Arc<AdapterState>, AdapterError> {
        self.state
            .read()
            .clone()
            .ok_or_else(|| AdapterError::new(ESHUTDOWN, "volume detached"))
    }

    /// Run a blocking engine operation with a panic boundary.
    fn run<'a, T>(
        &self,
        op: impl FnOnce(Engine) -> BoxCoreFuture<'a, T>,
    ) -> Result<T, AdapterError> {
        let state = self.state()?;
        self.run_on(&state, op)
    }

    /// [`Self::run`] on a state the caller already holds: a callback that
    /// runs several engine operations looks the state up once. It cannot be
    /// released meanwhile, since `shutdown` drains admitted callbacks first.
    fn run_on<'a, T>(
        &self,
        state: &AdapterState,
        op: impl FnOnce(Engine) -> BoxCoreFuture<'a, T>,
    ) -> Result<T, AdapterError> {
        let engine = state.engine.clone();
        let outcome =
            std::panic::catch_unwind(AssertUnwindSafe(|| self.runtime.block_on(op(engine))));
        match outcome {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(map_core_error(&e)),
            Err(panic) => {
                let msg = crate::panic_report::caught(panic);
                log_caught_panic(&CAUGHT_PANICS, Instant::now(), &msg);
                Err(AdapterError::with_cause(
                    EIO,
                    "panic",
                    format!("internal panic: {msg}"),
                ))
            }
        }
    }

    pub fn get_size(&self) -> u64 {
        self.state
            .read()
            .as_ref()
            .map(|s| s.engine.size())
            .unwrap_or(0)
    }

    pub fn block_sizes(&self) -> (u32, u32, u32) {
        self.state
            .read()
            .as_ref()
            .map(|s| s.block_sizes)
            .unwrap_or((512, 4096, 1 << 20))
    }

    pub fn can_trim(&self) -> bool {
        self.state
            .read()
            .as_ref()
            .is_some_and(|s| s.engine.can_trim())
    }

    /// Alignment and bounds. Negotiation is advisory and the Linux NBD
    /// client ignores the maximum block size (6.12 sends up to
    /// `max_sectors_kb`), so a longer request is not refused: reads and
    /// writes are split into chunks of at most `maximum_io`, each admitted
    /// before plaintext is copied, which keeps the engine's per-request bound
    /// (R5-038). A trim carries no payload at all (R5-010).
    fn validate_extent(
        state: &AdapterState,
        offset: u64,
        length: usize,
    ) -> Result<(), AdapterError> {
        let (minimum, _, _) = state.block_sizes;
        if length == 0
            || !(length as u64).is_multiple_of(minimum as u64)
            || !offset.is_multiple_of(minimum as u64)
            || offset
                .checked_add(length as u64)
                .is_none_or(|end| end > state.engine.size())
        {
            return Err(AdapterError::new(
                EINVAL,
                "request exceeds NBD size or alignment constraints",
            ));
        }
        Ok(())
    }

    pub fn pread(&self, buf: &mut [u8], offset: u64) -> Result<(), AdapterError> {
        let _callback = self
            .admission
            .enter()
            .map_err(|e| AdapterError::new(ESHUTDOWN, e))?;
        let state = self.state()?;
        Self::validate_extent(&state, offset, buf.len())?;
        for range in state.chunks(offset, buf.len()) {
            let at = offset + range.start as u64;
            let len = range.len();
            // Plaintext stays in zeroizing buffers until it is copied into
            // the caller's (nbdkit's) buffer (SPEC §36).
            let data = self.run_on(&state, move |engine| {
                Box::pin(async move { engine.read_secret(at, len).await })
            })?;
            buf[range].copy_from_slice(data.expose());
        }
        Ok(())
    }

    pub fn pwrite(&self, data: &[u8], offset: u64, fua: bool) -> Result<(), AdapterError> {
        let _callback = self
            .admission
            .enter()
            .map_err(|e| AdapterError::new(ESHUTDOWN, e))?;
        let state = self.state()?;
        Self::validate_extent(&state, offset, data.len())?;
        for range in state.chunks(offset, data.len()) {
            let at = offset + range.start as u64;
            // FUA on the last chunk: its journal sync covers the earlier ones.
            let last = fua && range.end == data.len();
            let chunk = &data[range];
            // block_on completes before nbdkit reclaims its borrowed buffer.
            // The engine performs its first plaintext copy only after admission.
            self.run_on(&state, move |engine| {
                Box::pin(async move { engine.write(at, chunk, last).await })
            })?;
        }
        Ok(())
    }

    pub fn flush(&self) -> Result<(), AdapterError> {
        let _callback = self
            .admission
            .enter()
            .map_err(|e| AdapterError::new(ESHUTDOWN, e))?;
        self.run(move |engine| Box::pin(async move { engine.flush().await }))
    }

    pub fn trim(&self, offset: u64, len: usize, fua: bool) -> Result<(), AdapterError> {
        let _callback = self
            .admission
            .enter()
            .map_err(|e| AdapterError::new(ESHUTDOWN, e))?;
        let state = self.state()?;
        Self::validate_extent(&state, offset, len)?;
        self.run_on(&state, move |engine| {
            Box::pin(async move { engine.trim(offset, len, fua).await })
        })
    }

    /// WRITE_ZEROES. Like a trim it carries no payload, so it may be longer
    /// than `nbd.maximum_io` (R5-036): zeros are written in chunks of at
    /// most that size. With `may_trim` on a discard volume the whole units
    /// inside the range are discarded instead (a discarded unit reads as
    /// zeros) and only partial units at the edges are written. FUA applies
    /// to the last step, whose journal sync covers the earlier ones.
    pub fn zero(
        &self,
        offset: u64,
        len: usize,
        may_trim: bool,
        fua: bool,
    ) -> Result<(), AdapterError> {
        let _callback = self
            .admission
            .enter()
            .map_err(|e| AdapterError::new(ESHUTDOWN, e))?;
        let state = self.state()?;
        Self::validate_extent(&state, offset, len)?;
        let end = offset + len as u64;
        let (trim_start, trim_end) = if may_trim && state.engine.can_trim() {
            let unit = u64::from(state.engine.geometry().crypto_unit_size);
            (offset.div_ceil(unit) * unit, end / unit * unit)
        } else {
            (end, end)
        };
        if trim_start >= trim_end {
            return self.write_zeros(&state, offset, end, fua);
        }
        self.write_zeros(&state, offset, trim_start, false)?;
        let tail_fua = fua && trim_end < end;
        let trim_len = usize::try_from(trim_end - trim_start)
            .map_err(|_| AdapterError::new(EINVAL, "zero request exceeds the address space"))?;
        self.run_on(&state, move |engine| {
            Box::pin(async move { engine.trim(trim_start, trim_len, fua && !tail_fua).await })
        })?;
        self.write_zeros(&state, trim_end, end, tail_fua)
    }

    /// Write zeros over `start..end`, with FUA on the last chunk.
    fn write_zeros(
        &self,
        state: &AdapterState,
        start: u64,
        end: u64,
        fua: bool,
    ) -> Result<(), AdapterError> {
        let length = (end - start) as usize;
        for range in state.chunks(start, length) {
            let at = start + range.start as u64;
            let count = range.len();
            let last = range.end == length;
            self.run_on(state, move |engine| {
                Box::pin(async move { engine.write_zeroes(at, count, fua && last).await })
            })?;
        }
        Ok(())
    }

    pub fn checkpoint(&self) -> Result<u64, AdapterError> {
        let _callback = self
            .admission
            .enter()
            .map_err(|e| AdapterError::new(ESHUTDOWN, e))?;
        self.run(move |engine| Box::pin(async move { engine.checkpoint().await }))
    }

    /// Stop serving the control socket and remove its path. Signals the
    /// serve loop to drain its live sessions and *waits* for it, so no
    /// session still holds the `Engine` when `shutdown` returns (BUG-015);
    /// only then is the volume lock free to be released.
    #[cfg(unix)]
    fn stop_control(&self) {
        if let Some(control) = self.control.lock().take() {
            let _ = control.shutdown.send(true);
            // The serve loop breaks on the signal and awaits every session
            // (JoinSet::shutdown); joining the task here makes that drain
            // complete before we return.
            let _ = self.runtime.block_on(control.task);
            // ControlListener removes only its own inode. An unconditional
            // unlink here could delete a successor at the reused address.
        }
    }

    #[cfg(not(unix))]
    fn stop_control(&self) {}

    /// Clean detach: FLUSH, checkpoint, stop the control socket, release
    /// the volume lock.
    pub fn shutdown(&self) -> Result<(), AdapterError> {
        // Serialize through state release, before cloning the engine: a
        // waiting caller must not keep the volume locked after another
        // caller acknowledges a completed shutdown.
        let _shutdown = self.shutdown.lock();
        // A completed shutdown is idempotent. On error keep the engine,
        // control server and volume lock alive, with I/O admission closed.
        if self.state.read().is_none() {
            return Ok(());
        }
        let state = self.state()?;
        self.runtime
            .block_on(async {
                self.admission.drain(&state.engine).await?;
                state.engine.stop_checkpoint_worker().await;
                state
                    .engine
                    .release_writer()
                    .await
                    .map_err(|error| format!("writer release failed: {error}"))
            })
            .map_err(|e| AdapterError::new(EIO, e))?;
        drop(state);
        self.stop_control();
        *self.state.write() = None; // drops Engine → volume lock released
        Ok(())
    }
}

type BoxCoreFuture<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, CoreError>> + Send + 'a>>;

#[cfg(test)]
mod tests {
    use super::*;
    use maki_crypto::CryptoError;

    /// The level, message and `suppressed` field of every event.
    struct Capture(parking_lot::Mutex<Vec<(tracing::Level, String, Option<u64>)>>);

    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            #[derive(Default)]
            struct Fields(String, Option<u64>);
            impl tracing::field::Visit for Fields {
                fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
                    if field.name() == "suppressed" {
                        self.1 = Some(value);
                    }
                }
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "message" {
                        self.0 = format!("{value:?}");
                    }
                }
            }
            let mut fields = Fields::default();
            event.record(&mut fields);
            self.0
                .lock()
                .push((*event.metadata().level(), fields.0, fields.1));
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[test]
    fn chunking_preserves_the_minimum_and_never_adds_a_request() {
        for minimum in [512, 1024, 2048] {
            for unit in [512, 1536, 4096, 4608] {
                for maximum in [minimum, 2 * minimum, 4 * minimum] {
                    for first in 0..8 {
                        for blocks in 1..=25 {
                            let offset = u64::from(first * minimum);
                            let len = (blocks * minimum) as usize;
                            let mut next = 0;
                            let mut count = 0;
                            for range in chunk_ranges(offset, len, minimum, maximum, unit) {
                                assert_eq!(range.start, next);
                                assert!((1..=maximum as usize).contains(&range.len()));
                                assert!(range.len().is_multiple_of(minimum as usize));
                                next = range.end;
                                count += 1;
                            }
                            assert_eq!(next, len);
                            assert_eq!(count, len.div_ceil(maximum as usize));
                        }
                    }
                }
            }
        }
    }

    /// A panic that repeats per request wrote one ERROR line each time,
    /// outside the limit that request failures are logged under. The line
    /// is written at most once per second, the next one counting those
    /// suppressed in between.
    #[test]
    fn caught_panics_are_logged_at_most_once_per_second() {
        use std::time::{Duration, Instant};
        let capture = Arc::new(Capture(parking_lot::Mutex::new(Vec::new())));
        let _default = tracing::subscriber::set_default(capture.clone());
        let log = FailureLog::new();
        let start = Instant::now();
        for millis in [0, 100, 900, 1000, 1500] {
            log_caught_panic(&log, start + Duration::from_millis(millis), "boom");
        }
        let lines = capture.0.lock().clone();
        let expected = |suppressed| {
            (
                tracing::Level::ERROR,
                "panic caught at NBD boundary: boom".to_string(),
                Some(suppressed),
            )
        };
        assert_eq!(lines, vec![expected(0), expected(2)]);
    }

    /// The plugin's failure log is rate-limited per cause: a corrupt slot
    /// and a provider outage both answer EIO, so the cause must tell them
    /// apart before `map_core_error` flattens them into one errno.
    #[test]
    fn engine_errors_keep_their_cause_next_to_the_errno() {
        let cases: Vec<(CoreError, i32, &str)> = vec![
            (CoreError::Corrupt("slot".into()), EIO, "corrupt"),
            (CoreError::Durability("fua".into()), EIO, "durability"),
            (
                CoreError::Invalid("range".into()),
                EINVAL,
                "invalid request",
            ),
            (
                CoreError::Io(std::io::ErrorKind::StorageFull.into()),
                ENOSPC,
                "io",
            ),
            (
                // An I/O error that maki-format wrapped converts to `Io`.
                maki_format::FormatError::Io(std::io::ErrorKind::Other.into()).into(),
                EIO,
                "io",
            ),
            (
                maki_format::FormatError::Io(std::io::ErrorKind::StorageFull.into()).into(),
                ENOSPC,
                "io",
            ),
            (
                CoreError::Format(maki_format::FormatError::BadChecksum("map".into())),
                EIO,
                "format",
            ),
            (
                CryptoError::Integrity("tag".into()).into(),
                EIO,
                "integrity",
            ),
            (
                CryptoError::Retryable("deadline".into()).into(),
                EIO,
                "provider retryable",
            ),
            (
                CryptoError::Retryable("refused".into()).not_sent().into(),
                EIO,
                "provider retryable",
            ),
            (
                CryptoError::Throttled("429".into()).into(),
                EIO,
                "provider throttled",
            ),
            (
                CryptoError::EndpointFatal("tls".into()).into(),
                EIO,
                "provider endpoint",
            ),
            (
                CryptoError::ProviderFatal("config".into()).into(),
                EIO,
                "provider fatal",
            ),
            (
                CryptoError::Contract("size".into()).into(),
                EIO,
                "provider contract",
            ),
            (
                CryptoError::NonRetryableRequest("bad".into()).into(),
                EIO,
                "provider request",
            ),
        ];
        for (error, errno, cause) in cases {
            let mapped = map_core_error(&error);
            assert_eq!((mapped.errno, mapped.cause), (errno, cause), "{error}");
            assert_eq!(mapped.message, error.to_string());
        }
        assert_eq!(AdapterError::new(ESHUTDOWN, "drained").cause, "adapter");
    }

    /// The native open hands `nbd.socket` to the listener check nbdkit's
    /// plugin passes in, before it recovers the volume: a refusal fails the
    /// open with EINVAL and its own text where recovery of a volume that
    /// does not exist yet would fail otherwise, and the socket the check
    /// answers is the one the control socket reports.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_native_listener_check_runs_before_recovery_and_names_the_nbd_socket() {
        use std::os::unix::fs::PermissionsExt;

        let dir = crate::short_dir::tempdir().unwrap();
        let root = dir.path().join("volume");
        let control = dir.path().join("control.sock");
        let nbd = dir.path().join("nbd.sock");
        let raw = format!(
            r#"
config_schema_version = 1
[volume]
name = "listener"
max_virtual_size = "1MiB"
device_block_size = 512
crypto_unit_size = 4096
shard_logical_size = "64KiB"
[crypto]
provider = "fake"
crypto_compatibility_id = "test-profile-v1"
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4104
[backing]
root = {root:?}
journal_emergency_reserve_bytes = "0B"
[control]
socket = {control:?}
[nbd]
socket = {nbd:?}
[security]
disable_core_dump = false
madv_dontdump = false
memory_lock_mode = "off"
[cache]
lock_memory = false
"#
        );
        let path = dir.path().join("volume.toml");
        std::fs::write(&path, &raw).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let open = |listener: &mut dyn FnMut(Option<&str>) -> std::io::Result<Option<String>>| {
            NbdAdapter::open_native_config(&path, listener, Arc::new(|| {}), Arc::new(|| {}))
        };

        let mut seen = None;
        let error = open(&mut |configured| {
            seen = configured.map(str::to_owned);
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the listener check refused",
            ))
        })
        .err()
        .expect("a refused listener fails the open");
        assert_eq!(error.errno, EINVAL, "{}", error.message);
        assert_eq!(error.message, "the listener check refused");
        assert_eq!(seen.as_deref(), nbd.to_str());

        daemon::create_volume_from_config_str(&raw).unwrap();
        let adapter = open(&mut |configured| Ok(configured.map(str::to_owned))).unwrap();
        let status = adapter.runtime.block_on(async {
            use maki_control::protocol::{read_response, send_command, Request};
            let stream = tokio::net::UnixStream::connect(&control).await.unwrap();
            let (mut rd, mut wr) = tokio::io::split(stream);
            send_command(&mut wr, &Request::new("status"))
                .await
                .unwrap();
            read_response(&mut rd).await.unwrap()
        });
        assert_eq!(
            status["data"]["nbd_socket"],
            nbd.to_str().unwrap(),
            "{status}"
        );
        adapter.shutdown().unwrap();
    }
}
