# Status and metrics during storage stalls

`maki status <config>` and `maki metrics <config>` read in-memory observations.
They do not refresh filesystem free space or wait for a volume operation or
cache eviction to complete. This keeps a blocked checkpoint or `statvfs`
from also blocking the information needed to diagnose it (MAKI-039).

Status reports these observation boundaries:

| Field | Meaning |
|---|---|
| `version` | Workspace software version compiled into the running daemon. Several package builds can report the same value. Record the package revision and service restart when verifying an upgrade. |
| `state` | `ready` or `degraded` when the volume metadata can be observed immediately; `busy` while its lock is unavailable |
| `last_observed_state` | Engine state. While `busy`, the volume metadata is the cached observation, but the state is read again without the volume lock: a stopped engine, a stopped rollback session or a stopped checkpoint worker shows at once as `degraded` with its `degraded_reason`. A `ready` value while `busy` does not establish current readiness |
| `observability.volume_snapshot` | `current` for an immediate metadata observation, or `cached` for the last completed journal/flush/checkpoint observation |
| `observability.volume_snapshot_age_ms` | Age of that volume observation, using the engine's monotonic clock |
| `observability.backing_space` | `cached` after an operational free-space query completes, or `unavailable` before one has completed |
| `observability.backing_space_age_ms` | Age of the free-space sample, or `null` when unavailable |
| `backing_free_space_error` | The error of the last free-space query, or `null` once a query answered, with or without a reading |
| `observability.cache_snapshot` | `current` when cache statistics can be observed immediately, otherwise `unavailable` |
| `io_state`, `drain_error`, `io_active_callbacks` | Admission/drain state, the last drain error, and the count of unfinished operations admitted through the gate. That count includes NBD callbacks and admitted control requests such as checkpoint and cache reload. |

Journal sequences, journal size, overlay size and the `reclamation` state
come from one volume observation. When it is cached, those values remain the last observed values;
they are not reset to zero. Admission, latency and checkpoint counters are
sampled separately and may already include newer activity. The response is
an observation of those components, not a transaction across all of them.
An increasing snapshot age during `busy` indicates that a volume operation
has not yet published its result.

Free-space values are always cached and may be outdated. `null` means the
backing did not provide a measurement or no measurement is available. Status
never initiates a free-space query. It must not be used for capacity admission.

Metrics expose the same limitations through `maki_volume_busy`,
`maki_volume_snapshot_age_seconds`,
`maki_backing_space_sample_age_seconds` and `maki_cache_stats_available`.
`maki_volume_state` is `null` while busy; existing codes remain 1 for ready and
2 for degraded when immediately observable. Cache counters and sizes are
`null` when their observation is unavailable. Consumers must preserve these
unknown values rather than treating them as zero or ready.

Status is not a readiness gate for starting a workload and does not replace
the acknowledged drain result. A blocked process, exhausted runtime threads,
CPU starvation, or an unreachable control socket can still prevent a reply;
an external monitor must enforce its own response deadline. This change
removes storage-lock and storage-query dependencies from the monitoring path;
it does not isolate the control service into a separate process.

The regressions in
[`review_r3_monitoring.rs`](../crates/maki-nbdkit/tests/review_r3_monitoring.rs)
hold a drain's backing sync and a free-space query independently, verify that
status and metrics return before either is released, and then release and
join every fixture worker. They also verify that a first status request does
not invent a free-space observation.

## Request counts and latency boundaries

| Metric | Meaning |
|---|---|
| `maki_active_requests` | Public Engine read, write, trim and flush calls still waiting or executing; one request may run multiple provider batches |
| `maki_admission_slots` | Retained admission permits, including extra parallel batches and storage that continues after its caller is cancelled |
| `maki_active_callbacks` | Compatibility alias of `maki_admission_slots`; it is not the number of public requests |
| `maki_requests_success_total`, `maki_requests_error_total`, `maki_requests_cancelled_total` | Exactly one completed outcome per started Engine call; unwinding counts as an error |
| `maki_panics_caught_total` | Panics the plugin caught at its boundaries (an engine call of an NBD request, an nbdkit callback) since the daemon started; each failed its request or callback with EIO and is logged at `ERROR` with the panic's message (engine-call panics at most one line a second, counting the ones suppressed). Also `panics_caught_total` in `maki status`. Any increase is a bug to report |
| `maki_request_seconds` | All public Engine calls from first poll through return or cancellation, including validation, provider, admission, unit/volume locks and blocking-pool waits |
| `maki_read_request_seconds`, `maki_write_request_seconds`, `maki_trim_request_seconds`, `maki_flush_request_seconds` | The same complete interval split by operation |
| `maki_fua_request_seconds` | Complete write/trim calls submitted with FUA, including unsuccessful outcomes |
| `maki_journal_sync_seconds` | Actual explicit storage-barrier time, including failed FLUSH/FUA, inline admission barriers and the background checkpoint worker |
| `maki_flush_seconds`, `maki_fua_seconds` | Existing successful storage-only series; their names and sample semantics remain compatible |

The latency series in this table export `_sum`, `_count` and `_max`; the
dispatcher's `maki_crypto_latency_seconds` exports `_sum` and `_count` only.
Complete request series
include successful, failed and cancelled calls. For example, an FUA write that
spends 2s at the provider and 4s in a failed sync contributes 6s to complete FUA
request time and 4s to journal sync time, while the legacy successful-FUA count
stays unchanged. A FLUSH waiting 3s for the volume before a 4s failed sync
records 7s of complete request time.

A caller cancellation can leave `maki_active_requests = 0` and
`maki_admission_slots = 1` while already-dispatched storage finishes. This is
retained work, not a request or permit leak. Internal trim chunks and its
barrier count as one trim; the convenience `Engine::read` counts once through
`read_secret`.

These request clocks begin at Engine entry. Adapter validation, buffer copies
and NBD chunks before/around that entry are outside the interval; a larger NBD
callback may issue several Engine calls. Automatic journal segment rolls are
inside complete request latency but are not separate explicit journal-sync
samples. Provider processing remains the dispatcher's
`maki_crypto_latency_seconds` completed-attempt series. Use these boundaries
when attributing a wait; the series do not form an additive partition of a
request.

## Crypto queue and ciphertext gauges

| Metric | Meaning |
|---|---|
| `maki_crypto_pending_items`, `maki_crypto_pending_bytes` | Items and bytes queued in the remote batch scheduler and not yet dispatched, both lanes together: plaintext waiting for encryption and ciphertext waiting for decryption. `0` for local providers, which have no scheduler |
| `maki_submission_queue_items`, `maki_submission_queue_bytes` | Aliases of `maki_crypto_pending_items` and `maki_crypto_pending_bytes`, the same observation under the names SPEC §40 also lists; do not add them to the pending series |
| `maki_ciphertext_bytes` | The decrypt lane's share of `maki_crypto_pending_bytes`: ciphertext waiting for decryption, which `limits.max_ciphertext_bytes` bounds. `0` for local providers |
| `maki_overlay_bytes` | Ciphertext the overlay holds (journaled, not yet checkpointed records), which `limits.max_overlay_bytes` bounds, not `limits.max_ciphertext_bytes` ([journal bounds](configuration.md#journal-bounds)) |

`maki_plaintext_bytes` is the plaintext of admitted requests, which
`limits.max_plaintext_bytes` bounds. Pair each gauge with the limit named
here: the overlay may legitimately hold more ciphertext than
`limits.max_ciphertext_bytes` (256 MiB against 160 MiB by default).

## Logs

Status and metrics answer "what is the state now"; the log answers "why".
The plugin and the `maki`, `maki-check`, `maki-attach` and `maki-benchmark`
binaries install a stderr `tracing` subscriber at startup. The default
threshold is `info` and `MAKI_LOG` overrides it. `maki-witness` reports a
command's failure as a plain stderr line; its stderr `tracing` subscriber
logs at `info` and does not read `MAKI_LOG` (what `serve` logs is in the
[service guide](remote-witness-service.md#server-log)).
For the packaged daemon, checkpoint and journal-sync
failures (the checkpoint worker's, and those of a checkpoint or drain that
`maki checkpoint` or `maki drain` requested), a stopped rollback session,
provider quarantine, store repairs and control-server errors appear
in `journalctl -u maki@<volume>.service` with their level and target. A
`state: degraded` in `maki status` therefore has a matching `WARN` line
with the underlying error class (an `ERROR` line for a stopped engine). A
failed drain's line also says that I/O admission stays closed until a drain
succeeds. A control socket whose `accept` keeps failing (the daemon at its
descriptor limit, the host at its file table limit) is retried after a pause
that grows from 100 ms to 1 s; the first failure is a `WARN` `control socket
accept failed (retrying)` line, a failure that continues is logged at most
once a minute with the count of attempts and of the failures not logged, and
an `INFO` line says when the socket accepts again. A failed lookup of
`control.group` at attach names the group and the name service's error.
Each circuit-breaker transition of a remote crypto endpoint is
logged once: a `WARN` line when its circuit opens (the endpoint's name, how
long it stays open and the error that opened it, also when a half-open probe
fails and opens it again) and an `INFO` line when it closes. Under the `stall`
policy an operation retries for as long as its endpoints fail and never
returns their errors, so these lines, and each endpoint's `last_failure` in
`maki status`, are where such an outage shows its cause. A failed connection
to a remote endpoint names its cause there where the operating system or the
resolver reported one (a refused connection, a name that does not resolve;
see [WebSocket and gRPC contracts](configuration.md#websocket-and-grpc-contracts)).
At `debug`, the gRPC transport (target `maki_crypto_grpc`) also logs each
failed connection attempt and each channel it retires, with the reason, and
the WebSocket transport (`maki_crypto_websocket`) each failed connection
attempt; neither line holds the endpoint URL. A failed NBD request
(read, write, flush, trim or zero) is logged as a `WARN` `request failed` line
with the operation, offset, length, errno, cause and error. The `cause` is a
fixed name of the error's kind (`corrupt`, `integrity`, `io`, `format`,
`durability`, `invalid request`, `provider retryable`, `provider throttled`,
`provider request`, `provider endpoint`, `provider fatal`, `provider
contract`, `provider context`, `panic`, or `adapter` for the plugin's own
refusals such as a closed admission). Each operation, errno and cause is
logged at most once per second, and its next line counts the ones of the
same kind suppressed in between, so a flood of one failure (writes refused
for space, a provider outage) never hides another, such as a read of a
corrupt slot. With `memory_lock_mode = "secure-buffers"`, a secret buffer
that could not be page-locked is logged as a `WARN` at the first failure and
each time the count doubles; the count is
`security.secret_buffer_lock_failures` in `maki status` and
`maki_secret_buffer_lock_failures_total` in `maki metrics`. A panic caught
at an NBD request's engine call or at an nbdkit callback is an `ERROR` line
with the panic's message (and the callback's name); the request or callback
fails with EIO, and the panic is counted in `maki_panics_caught_total` (see
the table above). A panic during startup fails it with `startup failed:
panic during startup: <message>`. A connection
that the plugin refuses because the volume was never opened is logged too,
with the reason (startup failed, or startup never ran because the nbdkit is
older than 1.22 and has no `.after_fork`). Payload bytes are never
logged, whatever `MAKI_LOG` says: Maki's own events never carry them, and the
dependencies that print payload or credential bytes are capped under every
directive, including one naming their modules and span directives such as
`[name]=trace`. The targets `tungstenite` and `tokio_tungstenite` (the WebSocket
transport, whose trace output holds every frame's payload and the upgrade
request URL) and `reqwest` (its optional raw connection dump) are capped at
`debug`. The `tungstenite::protocol` subtree has a stricter `info` cap because
its debug output includes peer-supplied close reasons and reply frames, which
may contain request contents. WebSocket handshake debug diagnostics remain
available. The other libraries on the plaintext path (hyper, h2, rustls, tonic, tower,
hyper-util) log no payload or credential bytes at any level. See
[operations: logging](operations.md#logging).
