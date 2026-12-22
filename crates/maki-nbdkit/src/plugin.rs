//! nbdkit C ABI shim (Linux only): exports `plugin_init` for
//! `nbdkit /usr/lib/maki/maki-nbdkit.so config=/etc/maki/volumes/<v>.toml`.
//!
//! Layout notes:
//! - Field order follows nbdkit-plugin.h API version 2 for the fields we
//!   populate; `_struct_size` includes the block_size callback so clients
//!   can negotiate the configured limits. Other optional callbacks stay
//!   NULL (multi-conn OFF). Zero is native and chunked (R5-036); fast zero
//!   is advertised and always refused (see `can_fast_zero`). TRIM is
//!   advertised per connection only for opt-in v3 volumes.
//! - `after_fork` initializes recovery, provider verification and the control
//!   listener before announcing readiness. `open` only uses this adapter;
//!   it never starts a runtime or retries a failed startup.
//! - MUST be layout-verified against the distribution's nbdkit-plugin.h in
//!   Linux qualification before production use (see docs/testing.md).

#![allow(non_camel_case_types)]

use std::ffi::{c_char, c_int, c_void, CStr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use parking_lot::Mutex;

use crate::adapter::{AdapterError, NbdAdapter};
use crate::failure_log::FailureLog;

/// `eprintln!` that cannot panic, for the lines this shim writes to stderr,
/// which nbdkit forwards to its log. `eprintln!` panics when the write fails
/// (a log pipe whose reader has gone, a full log file). Every caller is
/// inside a panic boundary, which would then fail the callback with EIO and
/// log a caught panic in place of the reason, and in `unload` skip the
/// `tracing` event that follows. A line stderr cannot take is dropped.
macro_rules! diagnostic {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock(), $($arg)*);
    }};
}

// `startup.rs` uses `diagnostic!`, and a `macro_rules!` macro is in scope
// only below its definition: this declaration must stay after the macro.
#[path = "startup.rs"]
mod startup;

/// Values from `nbdkit-common.h` / `nbdkit-plugin.h` the shim depends on.
/// `tests/review_abi.rs` compiles a C probe against the installed header
/// and checks every one of them plus the struct layout (third review,
/// F08: `can_fua` used to return 1, which is `NBDKIT_FUA_EMULATE`).
pub const NBDKIT_API_VERSION: c_int = 2;
pub const NBDKIT_THREAD_MODEL_PARALLEL: c_int = 3;
pub const NBDKIT_FUA_NONE: c_int = 0;
pub const NBDKIT_FUA_EMULATE: c_int = 1;
pub const NBDKIT_FUA_NATIVE: c_int = 2;
/// `NBDKIT_FLAG_FUA` (`1 << 1`): the request flag on `pwrite`.
pub const NBDKIT_FLAG_FUA: u32 = 1 << 1;
/// `NBDKIT_FLAG_MAY_TRIM` (`1 << 0`): a zero request may discard.
pub const NBDKIT_FLAG_MAY_TRIM: u32 = 1 << 0;
/// `NBDKIT_FLAG_FAST_ZERO` (`1 << 3`): fail rather than be slower than a
/// write of zeros.
pub const NBDKIT_FLAG_FAST_ZERO: u32 = 1 << 3;

const THREAD_MODEL_PARALLEL: c_int = NBDKIT_THREAD_MODEL_PARALLEL;
const API_VERSION: c_int = NBDKIT_API_VERSION;

static CONFIG_PATH: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);
static ADAPTER: OnceLock<NbdAdapter> = OnceLock::new();
// nbd.connections is validated as exactly one. A successful open owns this
// slot until nbdkit closes its handle; failed negotiations release it via
// that same close callback. Rejected opens create no plugin-owned work.
static ACTIVE_CONNECTION: AtomicBool = AtomicBool::new(false);
static STARTUP: startup::Startup = startup::Startup::new();
/// Tells systemd how the start, and later the stop, gets on.
static NOTIFIER: OnceLock<Arc<startup::WorkNotifier>> = OnceLock::new();

fn adapter() -> Option<&'static NbdAdapter> {
    STARTUP.ready().then(|| ADAPTER.get()).flatten()
}

/// The adapter behind a connection handle, for the callback that got it.
///
/// # Safety
///
/// `handle` must point to an adapter that stays alive while the returned
/// reference is used and is only ever used through shared references. A
/// handle `open` returned is one: it points to the adapter in `ADAPTER`, a
/// `OnceLock` static that is set once and never cleared or moved out of.
/// nbdkit passes a connection's callbacks only the handle its successful
/// `open` returned (a failed one returns NULL and gets no callbacks).
unsafe fn handle_adapter<'a>(handle: *mut c_void) -> &'a NbdAdapter {
    // SAFETY: the caller passes a pointer to a live adapter (see above).
    unsafe { &*(handle as *const NbdAdapter) }
}

/// The refusal of a data request nbdkit cannot send: its server requires
/// `count > 0` (`backend_valid_range`) and passes its own buffer, so only a
/// filter in front of the plugin could send one. Building a slice from a
/// NULL pointer is undefined behaviour even for length 0, so the callbacks
/// refuse it before they build one; the adapter refuses a zero-length
/// request with the same errno.
fn without_buffer(buf: *const c_void, count: u32) -> Option<AdapterError> {
    (buf.is_null() || count == 0).then(|| AdapterError {
        errno: libc::EINVAL,
        cause: "adapter",
        message: "request has no buffer or no length".to_string(),
    })
}

/// Run one callback body. A panic must never unwind into nbdkit's C frames
/// (that aborts the whole server): it is logged and the callback fails with
/// EIO instead (BUG-098). The adapter's engine calls have their own boundary;
/// this one also covers allocation, copying and the configuration callbacks.
/// The line carries the panic's message, and the panic is counted
/// ([`crate::panic_report`]).
fn guarded<T>(callback: &'static str, failure: T, body: impl FnOnce() -> T) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
        Ok(value) => value,
        Err(payload) => {
            let message = crate::panic_report::caught(payload);
            tracing::error!(
                callback,
                "panic caught at the nbdkit callback boundary: {message}"
            );
            set_errno(libc::EIO);
            failure
        }
    }
}

/// Failed requests, keyed by operation, errno and cause.
static FAILURES: FailureLog<(&'static str, i32, &'static str)> = FailureLog::new();
/// Refused second connections, logged at the same rate.
static REFUSED_CONNECTIONS: FailureLog<()> = FailureLog::new();
/// Connections refused because the volume was never opened.
static UNREADY_CONNECTIONS: FailureLog<()> = FailureLog::new();

/// Fail a request: nbdkit reads errno, and the log says why. The client
/// only ever sees an I/O error, so without this line a slot CRC failure, a
/// provider deadline or a refused admission left no trace (BUG-098). The
/// message never carries payload bytes.
fn fail(op: &'static str, offset: u64, count: u32, error: &AdapterError) -> c_int {
    if let Some(suppressed) = FAILURES.admit((op, error.errno, error.cause), Instant::now()) {
        tracing::warn!(
            op,
            offset,
            count,
            errno = error.errno,
            cause = error.cause,
            suppressed,
            "request failed: {}",
            error.message
        );
    }
    set_errno(error.errno);
    -1
}

/// Why `open` has no adapter, or `None` once startup has succeeded.
/// nbdkit before 1.22 has no `.after_fork` field: it copies the shorter
/// prefix of the plugin struct and never calls it, so startup never runs.
fn unready_reason(startup: &startup::Startup) -> Option<String> {
    match startup.outcome() {
        Some(Ok(())) => None,
        Some(Err(error)) => Some(format!("startup failed: {error}")),
        None => Some(
            "startup never ran: this nbdkit did not call the plugin's .after_fork \
             callback (nbdkit 1.30 or later is required)"
                .to_string(),
        ),
    }
}

unsafe extern "C" fn after_fork() -> c_int {
    // run catches initialization panics and records failure permanently, so
    // neither unwinding nor duplicate initialization can cross this ABI.
    STARTUP.run(|| {
        // The subscriber is process-global and survives nbdkit's fork, but
        // install it here too in case `config_complete` was skipped: every
        // runtime warning (checkpoint, journal sync, control server,
        // provider quarantine) must reach the captured stderr (R4-001).
        maki_core::logging::install_default_logging();
        let path = CONFIG_PATH.lock().clone().ok_or("missing config path")?;
        let notifier = NOTIFIER.get_or_init(|| {
            Arc::new(startup::WorkNotifier::new(std::env::var_os(
                "NOTIFY_SOCKET",
            )))
        });
        let recovery = notifier.clone();
        let probing = notifier.clone();
        let adapter = NbdAdapter::open_native_config(
            &path,
            startup::effective_nbd_socket,
            Arc::new(move || recovery.progress()),
            Arc::new(move || probing.probing()),
        )
        .map_err(|error| error.to_string())?;
        announce_and_publish(&ADAPTER, adapter, || notifier.ready())
    })
}

/// Announce readiness, then publish `adapter` for `open`. A failure shuts
/// the adapter down here: nbdkit exits as soon as after_fork fails, without
/// calling unload, and statics are not dropped at exit, so an adapter left
/// in the slot would keep its writer claim (a remote witness session stays
/// active and refuses the next start's claim) and its control socket.
/// nbdkit accepts no connection before after_fork returns, so nothing can
/// use the adapter between the notification and its publication.
fn announce_and_publish(
    slot: &OnceLock<NbdAdapter>,
    adapter: NbdAdapter,
    ready: impl FnOnce() -> std::io::Result<()>,
) -> Result<(), String> {
    let (adapter, error) = match ready() {
        Ok(()) => match slot.set(adapter) {
            Ok(()) => return Ok(()),
            Err(adapter) => (adapter, "adapter already initialized".to_string()),
        },
        Err(error) => (adapter, format!("readiness notification: {error}")),
    };
    // Should this shutdown fail, dropping the adapter still releases a
    // remote witness session on a best-effort basis.
    if let Err(shutdown) = adapter.shutdown() {
        diagnostic!("maki-nbdkit: shutdown after failed startup failed: {shutdown}");
        tracing::error!(error = %shutdown, "maki-nbdkit: shutdown after failed startup failed");
    }
    Err(error)
}

unsafe extern "C" fn config(key: *const c_char, value: *const c_char) -> c_int {
    guarded("config", -1, || {
        // SAFETY: nbdkit passes every `key=value` parameter as two non-NULL,
        // NUL-terminated strings that stay valid for the callback.
        let key = unsafe { CStr::from_ptr(key) }.to_string_lossy();
        // SAFETY: as for `key`.
        let value = unsafe { CStr::from_ptr(value) };
        if key == "config" {
            // A lossy conversion would store a different path (BUG-120).
            let Ok(path) = value.to_str() else {
                diagnostic!("maki-nbdkit: config=<path> must be valid UTF-8");
                return -1;
            };
            if path.is_empty() {
                diagnostic!("maki-nbdkit: config path is empty");
                return -1;
            }
            // nbdkit can change directory between config and after_fork. Join
            // the original spelling: a terminal /. still requires a directory.
            let path = std::path::Path::new(path);
            let path = if path.is_absolute() {
                path.to_path_buf()
            } else {
                match std::env::current_dir() {
                    Ok(directory) => directory.join(path),
                    Err(error) => {
                        diagnostic!("maki-nbdkit: resolving config path: {error}");
                        return -1;
                    }
                }
            };
            // nbdkit passes a repeated key again and refuses nothing: a
            // second `config=` would replace the first without a word.
            let mut stored = CONFIG_PATH.lock();
            if let Some(first) = stored.as_ref() {
                diagnostic!(
                    "maki-nbdkit: config=<path> given more than once (first {}, then {}); \
                     pass exactly one",
                    first.display(),
                    path.display()
                );
                return -1;
            }
            *stored = Some(path);
            0
        } else {
            diagnostic!("maki-nbdkit: unknown parameter {key}");
            -1
        }
    })
}

unsafe extern "C" fn config_complete() -> c_int {
    guarded("config_complete", -1, || {
        // Install the tracing sink before anything that can warn runs, so
        // even pre-fork validation failures are logged with their level
        // (R4-001).
        maki_core::logging::install_default_logging();
        if CONFIG_PATH.lock().is_none() {
            diagnostic!("maki-nbdkit: missing config=<path> parameter");
            return -1;
        }
        0
    })
}

unsafe extern "C" fn open(_readonly: c_int) -> *mut c_void {
    guarded("open", std::ptr::null_mut(), || match adapter() {
        Some(a) => {
            if ACTIVE_CONNECTION
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                a as *const NbdAdapter as *mut c_void
            } else {
                // nbdkit answers a failed open with NBD_REP_ERR_UNKNOWN and
                // no message, whatever the reason: only this log can say
                // that the export exists and is taken.
                if let Some(suppressed) = REFUSED_CONNECTIONS.admit((), Instant::now()) {
                    tracing::warn!(
                        suppressed,
                        "refused an NBD connection: the volume serves one connection at a time, \
                         and one is open"
                    );
                }
                set_errno(libc::EBUSY);
                std::ptr::null_mut()
            }
        }
        None => {
            // nbdkit answers NBD_REP_ERR_UNKNOWN with no message, so only
            // this line says why the volume serves nothing.
            if let Some(reason) = unready_reason(&STARTUP) {
                if let Some(suppressed) = UNREADY_CONNECTIONS.admit((), Instant::now()) {
                    tracing::warn!(suppressed, "refused an NBD connection: {reason}");
                }
            }
            std::ptr::null_mut()
        }
    })
}

unsafe extern "C" fn close(_handle: *mut c_void) {
    ACTIVE_CONNECTION.store(false, Ordering::Release);
}

unsafe extern "C" fn get_size(handle: *mut c_void) -> i64 {
    guarded("get_size", -1, || {
        // SAFETY: nbdkit passes the handle `open` returned.
        let a = unsafe { handle_adapter(handle) };
        a.get_size() as i64
    })
}

unsafe extern "C" fn block_size(
    handle: *mut c_void,
    minimum: *mut u32,
    preferred: *mut u32,
    maximum: *mut u32,
) -> c_int {
    guarded("block_size", -1, || {
        // SAFETY: nbdkit passes the handle `open` returned.
        let a = unsafe { handle_adapter(handle) };
        let sizes = a.block_sizes();
        // SAFETY: nbdkit passes three valid, aligned `uint32_t` output
        // pointers for the negotiation callback.
        unsafe {
            *minimum = sizes.0;
            *preferred = sizes.1;
            *maximum = sizes.2;
        }
        0
    })
}

unsafe extern "C" fn can_write(_h: *mut c_void) -> c_int {
    1
}

unsafe extern "C" fn can_flush(_h: *mut c_void) -> c_int {
    1
}

unsafe extern "C" fn is_rotational(_h: *mut c_void) -> c_int {
    0
}

unsafe extern "C" fn can_trim(handle: *mut c_void) -> c_int {
    guarded("can_trim", -1, || {
        // SAFETY: nbdkit passes the handle `open` returned.
        let adapter = unsafe { handle_adapter(handle) };
        c_int::from(adapter.can_trim())
    })
}

unsafe extern "C" fn can_zero(_h: *mut c_void) -> c_int {
    // Native `zero`: nbdkit's fallback writes the whole range in one
    // `pwrite`, which a range above `maximum_io` fails (R5-036).
    1
}

unsafe extern "C" fn can_fast_zero(_h: *mut c_void) -> c_int {
    // Advertised although `zero_v2` refuses every fast zero request. nbdkit
    // does not check that a request's FAST_ZERO flag was advertised: it
    // asserts it (`backend_zero`: `c->can_fast_zero == 1`), so with 0 here
    // one such request from any client aborts the whole server. The NBD
    // protocol lets a server advertise the flag and always fail with
    // ENOTSUP, and nbdkit sends that failure on without emulating a zero.
    1
}

unsafe extern "C" fn can_fua(_h: *mut c_void) -> c_int {
    // Native: the FUA flag reaches `pwrite_v2` and the engine syncs the
    // request's records (SPEC 24). Returning EMULATE (1) would make nbdkit
    // issue a full flush after every FUA write instead.
    NBDKIT_FUA_NATIVE
}

/// What `can_fua` answers (exposed for the ABI test).
pub fn can_fua_value() -> c_int {
    // SAFETY: the handle is unused.
    unsafe { can_fua(std::ptr::null_mut()) }
}

fn set_errno(errno: i32) {
    // errno_is_preserved = 1: nbdkit reads errno on failure.
    // SAFETY: `__errno_location` returns the calling thread's errno, valid
    // and aligned for as long as the thread runs.
    unsafe {
        *libc_errno_location() = errno;
    }
}

extern "C" {
    #[cfg_attr(target_os = "linux", link_name = "__errno_location")]
    fn libc_errno_location() -> *mut c_int;
}

unsafe extern "C" fn pread_v2(
    handle: *mut c_void,
    buf: *mut c_void,
    count: u32,
    offset: u64,
    _flags: u32,
) -> c_int {
    guarded("pread", -1, || {
        if let Some(error) = without_buffer(buf, count) {
            return fail("pread", offset, count, &error);
        }
        // SAFETY: nbdkit passes the handle `open` returned.
        let a = unsafe { handle_adapter(handle) };
        // SAFETY: `buf` is non-NULL and `count` non-zero (checked above).
        // nbdkit passes its thread-local request buffer of at least `count`
        // bytes, zeroed when it is allocated, so initialized; no other
        // reference to it exists while the callback runs, and it outlives
        // the call.
        let slice = unsafe { std::slice::from_raw_parts_mut(buf as *mut u8, count as usize) };
        match a.pread(slice, offset) {
            Ok(()) => 0,
            Err(e) => fail("pread", offset, count, &e),
        }
    })
}

unsafe extern "C" fn pwrite_v2(
    handle: *mut c_void,
    buf: *const c_void,
    count: u32,
    offset: u64,
    flags: u32,
) -> c_int {
    guarded("pwrite", -1, || {
        if let Some(error) = without_buffer(buf, count) {
            return fail("pwrite", offset, count, &error);
        }
        // SAFETY: nbdkit passes the handle `open` returned.
        let a = unsafe { handle_adapter(handle) };
        // SAFETY: `buf` is non-NULL and `count` non-zero (checked above).
        // nbdkit passes the `count` bytes of the request it received, which
        // nothing writes while the callback runs and which outlive the call.
        let slice = unsafe { std::slice::from_raw_parts(buf as *const u8, count as usize) };
        let fua = flags & NBDKIT_FLAG_FUA != 0;
        match a.pwrite(slice, offset, fua) {
            Ok(()) => 0,
            Err(e) => fail("pwrite", offset, count, &e),
        }
    })
}

unsafe extern "C" fn flush_v2(handle: *mut c_void, _flags: u32) -> c_int {
    guarded("flush", -1, || {
        // SAFETY: nbdkit passes the handle `open` returned.
        let a = unsafe { handle_adapter(handle) };
        match a.flush() {
            Ok(()) => 0,
            Err(e) => fail("flush", 0, 0, &e),
        }
    })
}

unsafe extern "C" fn trim_v2(handle: *mut c_void, count: u32, offset: u64, flags: u32) -> c_int {
    guarded("trim", -1, || {
        // SAFETY: nbdkit passes the handle `open` returned.
        let adapter = unsafe { handle_adapter(handle) };
        match adapter.trim(offset, count as usize, flags & NBDKIT_FLAG_FUA != 0) {
            Ok(()) => 0,
            Err(error) => fail("trim", offset, count, &error),
        }
    })
}

unsafe extern "C" fn zero_v2(handle: *mut c_void, count: u32, offset: u64, flags: u32) -> c_int {
    if flags & NBDKIT_FLAG_FAST_ZERO != 0 {
        // The client asked to fail rather than wait for a write. Partial
        // units are written, so a zero is never known to be faster than
        // writing zeros: refuse at once, before anything is changed.
        set_errno(libc::ENOTSUP);
        return -1;
    }
    guarded("zero", -1, || {
        // SAFETY: nbdkit passes the handle `open` returned.
        let adapter = unsafe { handle_adapter(handle) };
        match adapter.zero(
            offset,
            count as usize,
            flags & NBDKIT_FLAG_MAY_TRIM != 0,
            flags & NBDKIT_FLAG_FUA != 0,
        ) {
            Ok(()) => 0,
            Err(error) => fail("zero", offset, count, &error),
        }
    })
}

unsafe extern "C" fn unload() {
    guarded("unload", (), unload_adapter)
}

fn unload_adapter() {
    if let Some(a) = ADAPTER.get() {
        if let Some(notifier) = NOTIFIER.get() {
            notifier.stopping();
        }
        // `unload` is a void C callback, so a shutdown error cannot propagate
        // to the caller — but it must not be swallowed: a failed final
        // flush/checkpoint at shutdown is surfaced so an operator sees the
        // failure rather than mistaking it for a clean stop (MAKI-008). It is
        // written to stderr — which nbdkit captures to its log regardless of
        // whether a `tracing` subscriber is installed, the channel this crate
        // already uses for `open`-path failures (FUP-005) — as well as emitted
        // as a `tracing` event for hosts that do install one.
        if let Err(e) = a.shutdown() {
            diagnostic!("maki-nbdkit: shutdown during unload failed: {e}");
            tracing::error!(error = %e, "maki-nbdkit: shutdown during unload failed");
        }
    }
}

/// Mirror of the nbdkit_plugin v2 prefix (see module docs).
#[repr(C)]
struct nbdkit_plugin {
    _struct_size: u64,
    _api_version: c_int,
    _thread_model: c_int,
    name: *const c_char,
    longname: *const c_char,
    version: *const c_char,
    description: *const c_char,
    load: Option<unsafe extern "C" fn()>,
    unload: Option<unsafe extern "C" fn()>,
    config: Option<unsafe extern "C" fn(*const c_char, *const c_char) -> c_int>,
    config_complete: Option<unsafe extern "C" fn() -> c_int>,
    config_help: *const c_char,
    open: Option<unsafe extern "C" fn(c_int) -> *mut c_void>,
    close: Option<unsafe extern "C" fn(*mut c_void)>,
    get_size: Option<unsafe extern "C" fn(*mut c_void) -> i64>,
    can_write: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    can_flush: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    is_rotational: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    can_trim: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    _pread_v1: Option<unsafe extern "C" fn(*mut c_void, *mut c_void, u32, u64) -> c_int>,
    _pwrite_v1: Option<unsafe extern "C" fn(*mut c_void, *const c_void, u32, u64) -> c_int>,
    _flush_v1: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    _trim_v1: Option<unsafe extern "C" fn(*mut c_void, u32, u64) -> c_int>,
    _zero_v1: Option<unsafe extern "C" fn(*mut c_void, u32, u64, c_int) -> c_int>,
    errno_is_preserved: c_int,
    dump_plugin: Option<unsafe extern "C" fn()>,
    can_zero: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    can_fua: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    pread: Option<unsafe extern "C" fn(*mut c_void, *mut c_void, u32, u64, u32) -> c_int>,
    pwrite: Option<unsafe extern "C" fn(*mut c_void, *const c_void, u32, u64, u32) -> c_int>,
    flush: Option<unsafe extern "C" fn(*mut c_void, u32) -> c_int>,
    trim: Option<unsafe extern "C" fn(*mut c_void, u32, u64, u32) -> c_int>,
    zero: Option<unsafe extern "C" fn(*mut c_void, u32, u64, u32) -> c_int>,
    magic_config_key: *const c_char,
    can_multi_conn: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    can_extents: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    extents: Option<unsafe extern "C" fn(*mut c_void, u32, u64, u32, *mut c_void) -> c_int>,
    can_cache: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    cache: Option<unsafe extern "C" fn(*mut c_void, u32, u64, u32) -> c_int>,
    thread_model: Option<unsafe extern "C" fn() -> c_int>,
    can_fast_zero: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    preconnect: Option<unsafe extern "C" fn(c_int) -> c_int>,
    get_ready: Option<unsafe extern "C" fn() -> c_int>,
    after_fork: Option<unsafe extern "C" fn() -> c_int>,
    list_exports: Option<unsafe extern "C" fn(c_int, c_int, *mut c_void) -> c_int>,
    default_export: Option<unsafe extern "C" fn(c_int, c_int) -> *const c_char>,
    export_description: Option<unsafe extern "C" fn(*mut c_void) -> *const c_char>,
    cleanup: Option<unsafe extern "C" fn()>,
    block_size: Option<unsafe extern "C" fn(*mut c_void, *mut u32, *mut u32, *mut u32) -> c_int>,
}

// SAFETY: the only `nbdkit_plugin` is `PLUGIN`, an immutable static: its
// pointers name `'static` C string literals and nothing writes through them,
// and its function pointers are plain code addresses. Sharing it between
// threads therefore only ever reads constant data.
unsafe impl Sync for nbdkit_plugin {}

static PLUGIN: nbdkit_plugin = nbdkit_plugin {
    _struct_size: std::mem::size_of::<nbdkit_plugin>() as u64,
    _api_version: API_VERSION,
    _thread_model: THREAD_MODEL_PARALLEL,
    name: c"maki".as_ptr(),
    longname: c"Maki encrypted volume".as_ptr(),
    version: concat!(env!("CARGO_PKG_VERSION"), "\0")
        .as_ptr()
        .cast::<c_char>(),
    description: c"Crash-consistent encrypted block device (see SPEC.md)".as_ptr(),
    load: None,
    unload: Some(unload),
    config: Some(config),
    config_complete: Some(config_complete),
    config_help: c"config=<PATH>    volume TOML configuration".as_ptr(),
    open: Some(open),
    close: Some(close),
    get_size: Some(get_size),
    can_write: Some(can_write),
    can_flush: Some(can_flush),
    is_rotational: Some(is_rotational),
    can_trim: Some(can_trim),
    _pread_v1: None,
    _pwrite_v1: None,
    _flush_v1: None,
    _trim_v1: None,
    _zero_v1: None,
    errno_is_preserved: 1,
    dump_plugin: None,
    can_zero: Some(can_zero),
    can_fua: Some(can_fua),
    pread: Some(pread_v2),
    pwrite: Some(pwrite_v2),
    flush: Some(flush_v2),
    trim: Some(trim_v2),
    zero: Some(zero_v2),
    magic_config_key: std::ptr::null(),
    can_multi_conn: None,
    can_extents: None,
    extents: None,
    can_cache: None,
    cache: None,
    thread_model: None,
    can_fast_zero: Some(can_fast_zero),
    preconnect: None,
    get_ready: None,
    after_fork: Some(after_fork),
    list_exports: None,
    default_export: None,
    export_description: None,
    cleanup: None,
    block_size: Some(block_size),
};

#[no_mangle]
extern "C" fn plugin_init() -> *const nbdkit_plugin {
    &PLUGIN
}

/// The shim's view of the C ABI: byte offset of every `nbdkit_plugin`
/// field it populates (or must skip), the prefix size it declares, and the
/// constants it relies on. `tests/review_abi.rs` compares this with a C
/// probe compiled against the distribution's header.
pub fn abi_layout() -> Vec<(&'static str, usize)> {
    use std::mem::offset_of;
    vec![
        ("_struct_size", offset_of!(nbdkit_plugin, _struct_size)),
        ("_api_version", offset_of!(nbdkit_plugin, _api_version)),
        ("_thread_model", offset_of!(nbdkit_plugin, _thread_model)),
        ("name", offset_of!(nbdkit_plugin, name)),
        ("longname", offset_of!(nbdkit_plugin, longname)),
        ("version", offset_of!(nbdkit_plugin, version)),
        ("description", offset_of!(nbdkit_plugin, description)),
        ("load", offset_of!(nbdkit_plugin, load)),
        ("unload", offset_of!(nbdkit_plugin, unload)),
        ("config", offset_of!(nbdkit_plugin, config)),
        (
            "config_complete",
            offset_of!(nbdkit_plugin, config_complete),
        ),
        ("config_help", offset_of!(nbdkit_plugin, config_help)),
        ("open", offset_of!(nbdkit_plugin, open)),
        ("close", offset_of!(nbdkit_plugin, close)),
        ("get_size", offset_of!(nbdkit_plugin, get_size)),
        ("can_write", offset_of!(nbdkit_plugin, can_write)),
        ("can_flush", offset_of!(nbdkit_plugin, can_flush)),
        ("is_rotational", offset_of!(nbdkit_plugin, is_rotational)),
        ("can_trim", offset_of!(nbdkit_plugin, can_trim)),
        ("_pread_v1", offset_of!(nbdkit_plugin, _pread_v1)),
        ("_pwrite_v1", offset_of!(nbdkit_plugin, _pwrite_v1)),
        ("_flush_v1", offset_of!(nbdkit_plugin, _flush_v1)),
        ("_trim_v1", offset_of!(nbdkit_plugin, _trim_v1)),
        ("_zero_v1", offset_of!(nbdkit_plugin, _zero_v1)),
        (
            "errno_is_preserved",
            offset_of!(nbdkit_plugin, errno_is_preserved),
        ),
        ("dump_plugin", offset_of!(nbdkit_plugin, dump_plugin)),
        ("can_zero", offset_of!(nbdkit_plugin, can_zero)),
        ("can_fua", offset_of!(nbdkit_plugin, can_fua)),
        ("pread", offset_of!(nbdkit_plugin, pread)),
        ("pwrite", offset_of!(nbdkit_plugin, pwrite)),
        ("flush", offset_of!(nbdkit_plugin, flush)),
        ("trim", offset_of!(nbdkit_plugin, trim)),
        ("zero", offset_of!(nbdkit_plugin, zero)),
        (
            "magic_config_key",
            offset_of!(nbdkit_plugin, magic_config_key),
        ),
        ("can_multi_conn", offset_of!(nbdkit_plugin, can_multi_conn)),
        ("can_extents", offset_of!(nbdkit_plugin, can_extents)),
        ("extents", offset_of!(nbdkit_plugin, extents)),
        ("can_cache", offset_of!(nbdkit_plugin, can_cache)),
        ("cache", offset_of!(nbdkit_plugin, cache)),
        ("thread_model", offset_of!(nbdkit_plugin, thread_model)),
        ("can_fast_zero", offset_of!(nbdkit_plugin, can_fast_zero)),
        ("preconnect", offset_of!(nbdkit_plugin, preconnect)),
        ("get_ready", offset_of!(nbdkit_plugin, get_ready)),
        ("after_fork", offset_of!(nbdkit_plugin, after_fork)),
        ("list_exports", offset_of!(nbdkit_plugin, list_exports)),
        ("default_export", offset_of!(nbdkit_plugin, default_export)),
        (
            "export_description",
            offset_of!(nbdkit_plugin, export_description),
        ),
        ("cleanup", offset_of!(nbdkit_plugin, cleanup)),
        ("block_size", offset_of!(nbdkit_plugin, block_size)),
        ("sizeof_prefix", std::mem::size_of::<nbdkit_plugin>()),
        ("NBDKIT_API_VERSION", NBDKIT_API_VERSION as usize),
        (
            "NBDKIT_THREAD_MODEL_PARALLEL",
            NBDKIT_THREAD_MODEL_PARALLEL as usize,
        ),
        ("NBDKIT_FUA_NONE", NBDKIT_FUA_NONE as usize),
        ("NBDKIT_FUA_EMULATE", NBDKIT_FUA_EMULATE as usize),
        ("NBDKIT_FUA_NATIVE", NBDKIT_FUA_NATIVE as usize),
        ("NBDKIT_FLAG_FUA", NBDKIT_FLAG_FUA as usize),
        ("NBDKIT_FLAG_MAY_TRIM", NBDKIT_FLAG_MAY_TRIM as usize),
        ("NBDKIT_FLAG_FAST_ZERO", NBDKIT_FLAG_FAST_ZERO as usize),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The calling thread's errno, as nbdkit reads it after a callback.
    fn errno() -> c_int {
        // SAFETY: `__errno_location` returns the calling thread's errno,
        // valid and aligned for as long as the thread runs.
        unsafe { *libc_errno_location() }
    }

    /// nbdkit reads the fixed capabilities from the plugin table, so they
    /// are pinned here, where no nbdkit is needed: writes, FLUSH and native
    /// WRITE_ZEROES (0 from `can_zero` brings back nbdkit's single
    /// oversized `pwrite`, R5-036), no rotational hint, and no
    /// `can_multi_conn` callback, which nbdkit answers as multi-connection
    /// off.
    #[test]
    fn the_fixed_capabilities_are_answered_by_the_plugin_table() {
        let answer = |callback: Option<unsafe extern "C" fn(*mut c_void) -> c_int>| {
            // SAFETY: these callbacks do not read the handle.
            unsafe { callback.expect("callback is set")(std::ptr::null_mut()) }
        };
        assert_eq!(answer(PLUGIN.can_write), 1);
        assert_eq!(answer(PLUGIN.can_flush), 1);
        assert_eq!(answer(PLUGIN.can_zero), 1);
        assert_eq!(answer(PLUGIN.is_rotational), 0);
        assert!(PLUGIN.can_multi_conn.is_none());
    }

    #[test]
    fn fua_is_advertised_as_native_not_emulated() {
        assert_eq!(can_fua_value(), NBDKIT_FUA_NATIVE);
        assert_eq!(NBDKIT_FUA_NATIVE, 2, "nbdkit-common.h: NBDKIT_FUA_NATIVE 2");
        assert_ne!(can_fua_value(), NBDKIT_FUA_EMULATE);
    }

    /// nbdkit asserts, rather than checks, that a fast zero request was
    /// advertised (`backend_zero`), so the answer must be 1 for such a
    /// request to reach `zero_v2` at all. There it is refused before the
    /// handle is read, with ENOTSUP, whatever else the request asks for.
    #[test]
    fn fast_zero_is_advertised_and_every_request_refused_with_enotsup() {
        // SAFETY: the callback does not read the handle.
        assert_eq!(unsafe { can_fast_zero(std::ptr::null_mut()) }, 1);
        for extra in [0, NBDKIT_FLAG_MAY_TRIM, NBDKIT_FLAG_FUA] {
            set_errno(0);
            let flags = NBDKIT_FLAG_FAST_ZERO | extra;
            // SAFETY: a fast zero is refused before the handle is read.
            let status = unsafe { zero_v2(std::ptr::null_mut(), 4096, 0, flags) };
            assert_eq!(status, -1, "flags {flags:#x}");
            assert_eq!(errno(), libc::ENOTSUP);
        }
    }

    /// A discard volume on a crash-model backing, served by an adapter whose
    /// maximum request is two units.
    #[cfg(feature = "fake-provider")]
    fn crash_model_adapter(
        backing: &Arc<maki_test_support::CrashableBacking>,
        create: bool,
    ) -> NbdAdapter {
        const UNIT: u32 = 4096;
        if create {
            let superblock = maki_format::superblock::Superblock {
                generation: 0,
                volume_uuid: uuid::Uuid::from_u128(0xf1a9),
                provider_type: "fake".into(),
                crypto_compatibility_id: "test-profile-v1".into(),
                key_identity: "k".into(),
                geometry: maki_format::geometry::Geometry::compute(
                    512,
                    UNIT,
                    512,
                    UNIT + 8,
                    512 * u64::from(UNIT),
                    64 * u64::from(UNIT),
                )
                .unwrap(),
                format_version: 1,
                created_unix: 0,
            };
            maki_format::init::create_volume_with_discard(backing.as_ref(), superblock).unwrap();
        }
        let mut options = maki_core::engine::EngineOptions {
            checkpoint: maki_core::engine::CheckpointPolicy {
                emergency_reserve_bytes: 0,
                // No background checkpoint before the crash.
                interval: std::time::Duration::from_secs(24 * 60 * 60),
                ..Default::default()
            },
            ..Default::default()
        };
        options.limits.max_request_bytes = 2 * u64::from(UNIT);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let engine = runtime
            .block_on(maki_core::engine::Engine::attach(
                backing.process(),
                Arc::new(maki_test_support::FakeCryptoProvider::new(UNIT)),
                options,
            ))
            .unwrap();
        NbdAdapter::from_engine(engine, runtime)
    }

    /// The FUA flag nbdkit passes to `pwrite_v2`, `trim_v2` and `zero_v2`
    /// must reach the engine as FUA: after a power loss right after the
    /// request is acknowledged, all of it is there. Each request runs alone
    /// on a volume of its own, since one request's journal sync also makes
    /// the records before it durable. Without the flag each is lost whole,
    /// so nothing else made it durable.
    #[cfg(feature = "fake-provider")]
    #[test]
    fn the_fua_flag_of_each_request_survives_power_loss() {
        const SPAN: usize = 16 * 4096;
        let before: Vec<u8> = (0..SPAN).map(|i| (i % 251) as u8 + 1).collect();
        let payload = vec![0x3C_u8; 3 * 4096];
        // A write longer than the maximum, a trim of three units, and a
        // zero that may trim, over two partial units and two whole ones.
        let write = 4096 + 512..4096 + 512 + payload.len();
        let trim = 6 * 4096..9 * 4096;
        let zero = 10 * 4096 + 1024..13 * 4096 + 1024;
        for request in ["pwrite", "trim", "zero"] {
            let range = match request {
                "pwrite" => write.clone(),
                "trim" => trim.clone(),
                _ => zero.clone(),
            };
            let mut expected = before.clone();
            if request == "pwrite" {
                expected[range.clone()].copy_from_slice(&payload);
            } else {
                expected[range.clone()].fill(0);
            }
            for (flags, want) in [(NBDKIT_FLAG_FUA, &expected), (0, &before)] {
                let backing =
                    Arc::new(maki_test_support::CrashableBacking::new().with_tearing(512));
                let adapter = crash_model_adapter(&backing, true);
                for (index, chunk) in before.chunks(8192).enumerate() {
                    adapter.pwrite(chunk, (index * 8192) as u64, false).unwrap();
                }
                adapter.flush().unwrap();
                let handle = &adapter as *const NbdAdapter as *mut c_void;
                let (count, offset) = (range.len() as u32, range.start as u64);
                // SAFETY: `handle` is a live adapter and `payload` outlives
                // the call, as nbdkit guarantees for its handle and buffer.
                let status = unsafe {
                    match request {
                        "pwrite" => {
                            pwrite_v2(handle, payload.as_ptr().cast(), count, offset, flags)
                        }
                        "trim" => trim_v2(handle, count, offset, flags),
                        _ => zero_v2(handle, count, offset, flags | NBDKIT_FLAG_MAY_TRIM),
                    }
                };
                assert_eq!(status, 0, "{request}, flags {flags:#x}");
                drop(adapter);
                backing.crash_all_lost();

                let adapter = crash_model_adapter(&backing, false);
                let mut recovered = vec![0xEE; SPAN];
                for (index, chunk) in recovered.chunks_mut(8192).enumerate() {
                    adapter.pread(chunk, (index * 8192) as u64).unwrap();
                }
                let differs = (0..SPAN).find(|&i| recovered[i] != want[i]);
                assert_eq!(
                    differs, None,
                    "{request}, flags {flags:#x}: first byte that differs"
                );
            }
        }
    }

    /// nbdkit never passes a data callback a zero-length request or a NULL
    /// buffer (`backend_valid_range` requires `count > 0`, and the buffer is
    /// its thread-local one), but a filter in front of the plugin could:
    /// such a request is refused with EINVAL before a slice is built from
    /// the pointer, which a NULL one would make undefined behaviour.
    #[cfg(feature = "fake-provider")]
    #[test]
    fn a_request_without_a_buffer_is_refused_before_a_slice_is_built() {
        let backing = Arc::new(maki_test_support::CrashableBacking::new());
        let adapter = crash_model_adapter(&backing, true);
        let handle = &adapter as *const NbdAdapter as *mut c_void;
        let mut byte = 0u8;
        let some = std::ptr::addr_of_mut!(byte).cast::<c_void>();
        for (buffer, count) in [
            (std::ptr::null_mut(), 0),
            (std::ptr::null_mut(), 4096),
            (some, 0),
        ] {
            set_errno(0);
            // SAFETY: `handle` is a live adapter; the buffer is NULL or a
            // live byte, passed with a count the callback must refuse.
            let status = unsafe { pread_v2(handle, buffer, count, 0, 0) };
            assert_eq!(status, -1, "pread of {count} bytes");
            assert_eq!(errno(), libc::EINVAL);
            set_errno(0);
            // SAFETY: as above.
            let status = unsafe { pwrite_v2(handle, buffer, count, 0, NBDKIT_FLAG_FUA) };
            assert_eq!(status, -1, "pwrite of {count} bytes");
            assert_eq!(errno(), libc::EINVAL);
        }
    }

    /// The published prefix ends right after `block_size` (nbdkit >= 1.30),
    /// the last callback the shim populates: 384 bytes on LP64, with
    /// `block_size` at offset 376 (BUG-011; the C probe in
    /// `tests/review_abi.rs` confirms both against the installed header).
    #[test]
    fn declared_prefix_ends_after_the_block_size_callback() {
        let layout = abi_layout();
        let of = |n: &str| layout.iter().find(|(k, _)| *k == n).unwrap().1;
        assert_eq!(
            of("sizeof_prefix"),
            of("block_size") + std::mem::size_of::<usize>()
        );
        assert!(of("block_size") > of("zero"));
        assert_eq!(of("_struct_size"), 0);
        assert_eq!(PLUGIN._struct_size as usize, of("sizeof_prefix"));
    }

    // Both panic fixtures reach the same tracing callsite. Its first use on
    // an uncaptured thread must not race the other test's scoped subscriber.
    static CALLBACK_PANIC_TEST: Mutex<()> = Mutex::new(());

    /// BUG-098: a panic inside a callback must reach nbdkit as a failed
    /// request, never unwind into C, which aborts the whole server. Only
    /// the adapter's engine call had a boundary; buffer allocation and
    /// copying, and the configuration callbacks, ran outside it.
    #[test]
    fn a_panicking_callback_fails_the_request_with_eio() {
        let _serial = CALLBACK_PANIC_TEST.lock();
        set_errno(0);
        let status = guarded("pwrite", -1, || -> c_int { panic!("simulated") });
        assert_eq!(status, -1);
        assert_eq!(errno(), libc::EIO);
        assert!(guarded("open", std::ptr::null_mut::<c_void>(), || panic!()).is_null());
        assert_eq!(guarded("get_size", -1i64, || 7), 7);
    }

    /// The level, message and `callback` field of every event.
    #[derive(Default)]
    struct Capture(Mutex<Vec<(tracing::Level, String, String)>>);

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
            struct Fields(String, String);
            impl tracing::field::Visit for Fields {
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    if field.name() == "callback" {
                        self.1 = value.to_string();
                    }
                }
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    match field.name() {
                        "message" => self.0 = format!("{value:?}"),
                        "callback" => self.1 = format!("{value:?}"),
                        _ => {}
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

    /// A panic caught at a callback boundary was logged without its
    /// message, which reached the log only as the default panic hook's
    /// stderr line, with no level, target or callback; and nothing counted
    /// it. The ERROR line carries the message, whatever its payload type,
    /// and the panic is counted for `maki status` and `maki metrics`.
    #[test]
    fn a_caught_callback_panic_is_logged_with_its_message_and_counted() {
        let _serial = CALLBACK_PANIC_TEST.lock();
        let capture = Arc::new(Capture::default());
        let _default = tracing::subscriber::set_default(capture.clone());
        let before = crate::panic_report::caught_total();
        let owned = format!("simulated {} panic", "callback");
        assert_eq!(guarded("pwrite", -1, || -> c_int { panic!("{owned}") }), -1);
        assert_eq!(guarded("get_size", -1i64, || panic!("static payload")), -1);
        assert_eq!(
            guarded("flush", -1, || -> c_int { std::panic::panic_any(7u32) }),
            -1
        );
        // Other tests may catch panics meanwhile: the count is process-wide.
        assert!(crate::panic_report::caught_total() >= before + 3);
        let line = |message: &str, callback: &str| {
            (
                tracing::Level::ERROR,
                format!("panic caught at the nbdkit callback boundary: {message}"),
                callback.to_string(),
            )
        };
        assert_eq!(
            *capture.0.lock(),
            vec![
                line("simulated callback panic", "pwrite"),
                line("static payload", "get_size"),
                line("panic payload is not a string", "flush"),
            ]
        );
    }

    /// A panic during startup was reported as `startup failed: panic during
    /// startup`, to systemd and to every refused connection, without what
    /// panicked.
    #[test]
    fn a_startup_panic_is_reported_with_its_message() {
        let panicked = startup::Startup::new();
        assert_eq!(panicked.run(|| panic!("fixture startup panic")), -1);
        let reason = unready_reason(&panicked).expect("startup failed");
        assert!(
            reason.contains("panic during startup: fixture startup panic"),
            "{reason}"
        );
    }

    /// BUG-098: per-request failures reach the log, at most one line per
    /// second, with the number of lines suppressed in between.
    #[test]
    fn request_failures_are_logged_at_most_once_per_second() {
        use std::time::{Duration, Instant};
        let log = FailureLog::new();
        let start = Instant::now();
        let cause = ("pread", libc::EIO, "corrupt");
        assert_eq!(log.admit(cause, start), Some(0));
        assert_eq!(log.admit(cause, start + Duration::from_millis(100)), None);
        assert_eq!(log.admit(cause, start + Duration::from_millis(900)), None);
        assert_eq!(log.admit(cause, start + Duration::from_secs(1)), Some(2));
        assert_eq!(log.admit(cause, start + Duration::from_secs(1)), None);
    }

    /// One limiter for every failure let a steady flood of one kind (writes
    /// to a full backing store, a provider outage) suppress the only line of
    /// a rarer one, such as a read of a corrupt slot. Each operation, errno
    /// and cause has a window and a suppressed count of its own, so two
    /// causes that share an errno are told apart too.
    #[test]
    fn a_flood_of_one_failure_does_not_suppress_another() {
        use std::time::{Duration, Instant};
        let log = FailureLog::new();
        let start = Instant::now();
        let at = |millis| start + Duration::from_millis(millis);
        let full = ("pwrite", libc::ENOSPC, "io");
        let outage = ("pread", libc::EIO, "provider retryable");
        let corrupt = ("pread", libc::EIO, "corrupt");
        assert_eq!(log.admit(full, at(0)), Some(0));
        assert_eq!(log.admit(outage, at(10)), Some(0));
        assert_eq!(log.admit(full, at(100)), None);
        assert_eq!(log.admit(outage, at(150)), None);
        assert_eq!(
            log.admit(corrupt, at(200)),
            Some(0),
            "a new cause is logged at once"
        );
        assert_eq!(log.admit(full, at(300)), None);
        assert_eq!(log.admit(corrupt, at(400)), None);
        assert_eq!(log.admit(full, at(1000)), Some(2));
        assert_eq!(log.admit(outage, at(1010)), Some(1));
        assert_eq!(log.admit(corrupt, at(1100)), None);
        assert_eq!(log.admit(corrupt, at(1200)), Some(2));
    }

    /// nbdkit before 1.22 has no `.after_fork` and never calls it, so the
    /// volume is never opened; `open` refused every connection without a
    /// word, and an operator saw a server that listened and served nothing.
    #[test]
    fn an_unready_open_says_whether_startup_never_ran_or_failed() {
        let never = startup::Startup::new();
        let reason = unready_reason(&never).expect("startup never ran");
        assert!(reason.contains(".after_fork"), "{reason}");
        assert!(reason.contains("1.30"), "{reason}");

        let failed = startup::Startup::new();
        assert_eq!(failed.run(|| Err("fixture startup error".into())), -1);
        let reason = unready_reason(&failed).expect("startup failed");
        assert!(reason.contains("startup failed"), "{reason}");
        assert!(reason.contains("fixture startup error"), "{reason}");

        let ready = startup::Startup::new();
        assert_eq!(ready.run(|| Ok(())), 0);
        assert_eq!(unready_reason(&ready), None);
    }

    /// `CONFIG_PATH` is process-global: the tests that store a path take
    /// turns.
    static CONFIG_PATH_TEST: Mutex<()> = Mutex::new(());

    /// BUG-120: the `config` value went through `to_string_lossy`, so a path
    /// with a non-UTF-8 byte was stored with U+FFFD in its place and attach
    /// then failed with a misleading "not found", or opened a file whose
    /// name literally contains U+FFFD. Such a value is refused instead.
    #[test]
    fn config_keeps_the_original_path_across_daemonization() {
        let _turn = CONFIG_PATH_TEST.lock();
        let before = CONFIG_PATH.lock().take();
        // A trailing /. requires a directory. Anchoring must not turn it into a
        // valid regular-file path. Path equality normalizes this case, so
        // compare the OS strings as they will be passed to open.
        // SAFETY: both arguments are NUL-terminated string literals.
        let status = unsafe { config(c"config".as_ptr(), c"relative-volume.toml/.".as_ptr()) };
        let stored = CONFIG_PATH.lock().clone().unwrap();
        assert_eq!(status, 0);
        assert_eq!(
            stored.as_os_str(),
            std::env::current_dir()
                .unwrap()
                .join("relative-volume.toml/.")
                .as_os_str()
        );
        // SAFETY: both arguments are NUL-terminated string literals.
        let status = unsafe { config(c"config".as_ptr(), c"/tmp/\xff.toml".as_ptr()) };
        assert_eq!(status, -1);
        assert_eq!(
            *CONFIG_PATH.lock(),
            Some(stored),
            "a rewritten path was stored"
        );
        *CONFIG_PATH.lock() = before;
    }

    /// nbdkit passes every `key=value` to `.config` in order and does not
    /// refuse a repeated key: a second `config=` replaced the first without
    /// a word, so `config=a.toml config=b.toml` attached volume b.
    #[test]
    fn a_repeated_config_parameter_is_refused() {
        let _turn = CONFIG_PATH_TEST.lock();
        let before = CONFIG_PATH.lock().take();
        // SAFETY: both arguments are NUL-terminated string literals.
        let first = unsafe { config(c"config".as_ptr(), c"/etc/maki/volumes/a.toml".as_ptr()) };
        assert_eq!(first, 0);
        for repeated in [c"/etc/maki/volumes/b.toml", c"/etc/maki/volumes/a.toml"] {
            // SAFETY: both arguments are NUL-terminated string literals.
            let status = unsafe { config(c"config".as_ptr(), repeated.as_ptr()) };
            assert_eq!(status, -1, "a repeated config= was accepted: {repeated:?}");
        }
        assert_eq!(
            CONFIG_PATH.lock().as_deref(),
            Some(std::path::Path::new("/etc/maki/volumes/a.toml")),
            "the first config= was replaced"
        );
        *CONFIG_PATH.lock() = before;
    }

    #[test]
    fn plugin_version_is_the_crate_version() {
        // SAFETY: `version` points to a NUL-terminated `'static` literal.
        let version = unsafe { CStr::from_ptr(PLUGIN.version) };
        assert_eq!(version.to_str().unwrap(), env!("CARGO_PKG_VERSION"));
    }

    const UNREAD_STDERR_CHILD: &str = "MAKI_NBDKIT_PLUGIN_TEST_UNREAD_STDERR";

    /// Runs in a copy of this test binary whose stderr is a pipe nobody
    /// reads (see the test below): each callback refuses and reports why,
    /// and nothing panics.
    #[test]
    fn child_reports_refusals_to_an_unread_stderr() {
        if std::env::var_os(UNREAD_STDERR_CHILD).is_none() {
            return;
        }
        static PANICS: Mutex<Vec<String>> = Mutex::new(Vec::new());
        std::panic::set_hook(Box::new(|info| PANICS.lock().push(info.to_string())));
        let statuses = [
            // SAFETY: `config` gets NUL-terminated string literals here.
            ("unknown parameter", unsafe {
                config(c"volume".as_ptr(), c"example".as_ptr())
            }),
            // SAFETY: as above.
            ("non-UTF-8 config path", unsafe {
                config(c"config".as_ptr(), c"/tmp/\xff.toml".as_ptr())
            }),
            // SAFETY: `config_complete` takes no arguments.
            ("missing config path", unsafe { config_complete() }),
            // SAFETY: `config` gets NUL-terminated string literals here.
            ("repeated config path", unsafe {
                // The first must be accepted (a refused first one fails
                // the child as "not refused"); the second is the refusal.
                let first = config(c"config".as_ptr(), c"/tmp/first.toml".as_ptr());
                let second = config(c"config".as_ptr(), c"/tmp/second.toml".as_ptr());
                if first == 0 {
                    second
                } else {
                    0
                }
            }),
            (
                "failed startup",
                startup::Startup::new().run(|| Err("fixture startup error".into())),
            ),
        ];
        let panics = PANICS.lock().clone();
        let accepted: Vec<_> = statuses
            .iter()
            .filter(|(_, status)| *status != -1)
            .collect();
        println!("panics: {panics:?}; not refused: {accepted:?}");
        std::process::exit(if panics.is_empty() && accepted.is_empty() {
            0
        } else {
            1
        });
    }

    /// nbdkit forwards the plugin's stderr to its log. The configuration
    /// and startup callbacks reported a refusal with `eprintln!`, which
    /// panics when that write fails (a log pipe whose reader has gone, a
    /// full log file): the callback still failed, but through its panic
    /// boundary, which set EIO and logged a caught panic in place of the
    /// reason.
    #[test]
    fn refusals_reach_an_unread_stderr_without_a_panic() {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "plugin::tests::child_reports_refusals_to_an_unread_stderr",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(UNREAD_STDERR_CHILD, "1")
            .env("RUST_BACKTRACE", "0")
            .env_remove(maki_core::logging::LOG_ENV)
            .stderr(writer)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}
