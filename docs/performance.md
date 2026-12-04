# Performance and memory profiles

A performance result belongs to one revision, configuration and environment.
Record the profile in [deployment qualification](deployment/qualification-profile.md)
before comparing results. Maki has no universal throughput, latency or RAM
minimum. The scoped measurements in [status](status.md) are evidence for those
profiles only.

## Measure the engine

Build `cargo build --release --locked -p maki-benchmark`. Use a dedicated
benchmark configuration with an empty backing directory and the same provider,
crypto unit, request limits, cache and batching settings as the intended profile.
Use a test key with that provider; do not copy production credentials into a
report. This tool overwrites its working set, including filesystem metadata on
an existing volume. An existing volume requires the explicit `--destroy-data`
flag, even if it appears empty.

```sh
# 10,000 sequential 128 KiB writes, one final FLUSH, then verified reads.
maki-benchmark --json benchmark.toml 10000 131072 > benchmark.json

# Separate empty backing/configuration: each write includes FUA as well.
maki-benchmark --json --fua benchmark-fua.toml 10000 131072 > benchmark-fua.json
```

Positional defaults remain 10,000 operations and 4,096 bytes. Operations must
be positive; I/O size must be block-aligned and fit both the volume and
`nbd.maximum_io`. Invalid arguments are rejected before volume creation.
The default working set covers the smaller of the operation count and the
whole I/O slots in the device; `--working-set` selects an explicit span. Reads check
the benchmark pattern, offset and latest successful write generation; a failed
operation or mismatch exits unsuccessfully without a success report. Generation
tracking uses eight bytes per I/O slot with a 64 MiB budget; workloads above
that bound are rejected before backing creation (see [the benchmark guide](benchmark.md)).

Both text and JSON report throughput, IOPS and request latency. The text form
is a summary that also names the provider, seed, read ratio and barrier
spacing; only `--json` prints the complete report
([reading the report](benchmark.md#reading-the-report)). JSON schema
version 1 records provider type, operation count, I/O size, selected concurrency,
FUA selection, the actual read-verification status and count, and the final
FLUSH time. A mixed run with no reads reports verification as skipped; see the
[report fields](benchmark.md).
The write throughput interval includes the final FLUSH; write latency samples
measure individual writes (including FUA when selected), and exclude that final
FLUSH. Read throughput includes verification; individual read latencies end
when the engine returns the buffer. Attach/self-tests, recovery, formatting
and report serialization are outside the timed I/O intervals.

Concurrent and mixed workloads use `--concurrency`, `--access`,
`--read-percent`, `--working-set`, `--flush-every` and `--seed`. For example,
with a separate empty benchmark configuration:

```sh
maki-benchmark --json --concurrency 8 --access random --read-percent 70 \
  --working-set 64MiB --flush-every 1000 --seed 12 \
  benchmark-concurrent.toml 100000 4096 > benchmark-concurrent.json
```

Compare concurrency 1, 2, 8 and 32 while holding the other parameters fixed.
The packaged daemon receives at most nbdkit's `--threads` requests at once,
16 unless a drop-in raises it ([NBD request limits](configuration.md#nbd-request-limits)),
so a concurrency above that measures a load it serves only with `--threads`
raised to match.
Mixed workloads initialize the whole working set before timing and report that
cost separately. Reports add per-class counts/barrier latency, exact submitted
pending-work peaks, sampled engine resource peaks and optional Linux process
RSS high-water evidence. See [benchmark options and report boundaries](benchmark.md)
for read/write ratios, random-address verification, cohort barriers, unavailable
RSS and the repeatable virtual-time endpoint outage/recovery scenario.
A FLUSH holds the volume's exclusive lock for its journal sync; to measure what
that costs reads and writes that are in flight, add
`--concurrent-flush-every N` and compare the report's `barrier_overlap`
classes ([FLUSH among in-flight requests](benchmark.md#flush-among-in-flight-requests)). Virtual
time is behavioral evidence, not real throughput.

`p50_upper_us`, `p95_upper_us` and `p99_upper_us` are nearest-rank histogram
upper bounds in microseconds, capped at the observed maximum. Each histogram
has a fixed 2,048-counter allocation independent of operation count. Its
nanosecond buckets have at most 3.125% relative width; this is a bounded-memory
estimate, not an exact sorted sample percentile. `mean_us` and `max_us` use
the actual observed durations.

This is an in-process engine measurement: one caller by default, up to 256
concurrent I/O jobs with `--concurrency`. It does not run nbdkit, kernel NBD,
LVM, XFS, systemd hardening or a database. Immediate reads may hit the configured
plaintext cache and the backing's OS cache. Record cache mode and working-set
size; use separate cold-start and warm-cache profiles when that distinction
matters. Use the packaged stack and the selected DB's load tool for the
application's latency target. Do not compare debug-build numbers with release
numbers or buffered filesystem I/O with direct engine I/O.

## Compare remote mappings

Compare per-item HTTP with a batched HTTP mapping (`body.items_path` and matching
response indices), WebSocket or gRPC only when the provider implements the
required contract. Changing endpoint/mapping settings needs a stopped restart;
follow [credential and endpoint changes](key-rotation.md). Preserve encryption
key, compatibility identity, integrity and context-binding requirements.

Keep revision, data size, I/O size, caller count, cache state, endpoint count,
TLS proxy layout and network impairment identical between comparisons. Record
`crypto.batch`, `limits.max_active_callbacks`, nbdkit's `--threads`
(16 unless given), provider concurrency limits, retry policy, and actual
latency/loss location. Do not increase all concurrency limits at once:
observe queueing, provider throttling and memory at each step.
With one item per HTTP request, the slowest item can dominate the parent
request even after R5-039's bounded parallelism.

The [2026-10-05 per-item HTTP experiment](qualification/debian13-postgresql-http-validation-2026-10-05.md#throughput-of-a-per-item-http-volume-r5-039)
measured 0.61 MiB/s with loopback delay of 10 ms ± 5 ms and 0.16–0.17 MiB/s
with 1% loss. That topology crossed the impaired loopback several times and
opened backend connections per request. These are neither WAN predictions nor
a performance target. Choose minimum throughput and maximum p95/p99 latency
for the actual application before tuning; keep all repetitions and failures,
not only the fastest sample.

## Establish a memory and capacity envelope

Measure the daemon and its cgroup separately. On the selected installed
instance, the following read-only commands identify both:

```sh
systemctl show maki@example.service -p MainPID -p ControlGroup -p MemoryCurrent -p MemoryPeak
maki status /etc/maki/volumes/example.toml
maki metrics /etc/maki/volumes/example.toml
```

For the reported PID, retain `/proc/<pid>/status` fields `VmRSS`, `VmHWM`,
`VmLck` and `VmSwap`. For its cgroup v2 path under `/sys/fs/cgroup`, retain
`memory.current`, `memory.peak`, `memory.events`, `memory.stat` and
`memory.swap.current`. A missing field is unavailable evidence, not zero.
Cgroup memory includes charged file cache and can exceed process RSS. Capture
before/after event-counter deltas within the same cgroup lifetime; service
restarts can reset the counters. Sample during startup/recovery, steady I/O,
checkpoint, provider stalls and return to idle, across the chosen fill ratios.

The memory envelope must cover request plaintext, serialized/decoded transport
copies, the plaintext cache, ciphertext overlay, allocation/catalog metadata,
runtime/connection state and recovery. `limits.max_plaintext_bytes`, cache size
and overlay bounds account for different subsets; adding them does not prove a
total-RSS upper bound. Keep both overlay bounds nonzero for a bounded profile.
See [transport memory](transport-memory.md) for owned-buffer protections and
library-private limitations. Check lock failures (`maki_secret_buffer_lock_failures_total`, the
`security.secret_buffer_lock_failures` field of `maki status`, and their
`WARN` lines) and the configured
memory-lock/secure-swap policy; `secure-buffers` is not proof that every
plaintext representation was locked.

Set the deployment memory ceiling and required headroom from measurements of
the worst selected profile. Record recovery time, peak RSS/cgroup memory, swap,
lock failures, OOM events and post-load retained memory. A low ceiling that was
merely touched without an OOM is not an established minimum. External
qualification remains required for that envelope.

To enforce the selected envelope, opt into
[`security.memory_budget`](configuration.md#measured-memory-budget) and render
the [systemd memory template](../packaging/examples/maki@.service.d/20-memory-budget.conf)
with the same decimal byte counts. `MemoryMax` sets the kernel cgroup charge
ceiling; `LimitMEMLOCK` supplies the required soft and hard lock limit. The
daemon checks the observed settings both before recovery and before readiness.
This work does not choose production values or install the drop-in. Keep a
dedicated service cgroup and include sibling consumption in parent-slice
headroom measurements. Admission is a snapshot: a sibling can consume that
headroom immediately afterwards. Kernel OOM behavior is still part of external
qualification, even when the startup checks pass.

The `cgroup-qualification` feature exposes the opt-in
`delegated_cgroup_oom_enforces_memory_max` test. It requires
`MAKI_MEMORY_TEST_CGROUP` to name a disposable, already delegated cgroup with
the memory controller enabled for children. It creates only a unique child,
sets a 32 MiB cap and zero swap on that child, and expects the allocating test
process to be killed with an increment in `memory.events:oom_kill`. It never
enables a host controller or alters its parent's limits. Run only in the
dedicated qualification environment:

```sh
cargo test -p maki-nbdkit --locked --features cgroup-qualification --test memory_budget \
  delegated_cgroup_oom_enforces_memory_max -- --ignored --exact
```

Use `maki volume inspect` offline for geometry capacity estimates. Keep journal
and checkpoint reserves, filesystem overhead and DB temporary/WAL growth
outside the usable-data budget. Set the backing-space alert threshold above
the configured emergency reserve plus checkpoint headroom and measured
operational margin. Below write admission's threshold, XFS deletion and
`fstrim` may both fail: free unrelated space on the backing filesystem or
expand it through the existing operational procedure. Never delete Maki's
journal, proof, slot or witness files to recover space. See
[space reclamation](space-reclamation.md) and
[storage recovery](storage-recovery.md).
