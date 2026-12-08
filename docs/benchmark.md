# Concurrent engine benchmarks

`maki-benchmark` performs verified I/O through the configured provider and
real engine on a disposable volume. A new volume is initialized automatically;
an existing volume requires `--destroy-data` because the benchmark overwrites
its working set. Configuration and workload bounds are checked before creation.
An existing volume must retain its stored geometry.
This also applies to local and remote rollback-protected volumes: reuse opens
the existing witness-backed format rather than starting enrollment again.
Incomplete or invalid formats are rejected even with `--destroy-data`.
A backing root that holds files of an earlier volume but no superblock is no
volume to reuse: creation refuses it with its cause, as `maki volume create`
does ("backing root is not empty: ... use an empty root"), with or without
`--destroy-data`, and the benchmark exits 1.

A run that fails still ends its writer session: it lets the requests already
submitted end, waits for the background checkpoint and releases a remote
writer, as a successful run does. A release that fails is reported after the
run's own failure ("...; additionally the writer could not be released: ...");
the remote writer can then stay claimed until `maki volume takeover`.

The default remains one caller, sequential writes, one final FLUSH, then
verified sequential reads, followed by a separate final verification sweep.
`ops` is the count in each phase; the JSON report
keeps `schema_version = 1` and the existing `write`, `read`, `flush_us`,
`concurrency`, `fua`, and `read_verified` fields.

`read_verified` is true only when at least one measured read passed its data
comparison. The additive `verified_read_operations` field counts those reads,
and `read_verification` is `"passed"` or `"skipped"`. A zero-read mixed run,
including `--read-percent 0` or a short run rounded down to zero reads, reports
`false`, `0`, and `"skipped"`; text output says `skipped: no read operations`.
Read or comparison failures exit unsuccessfully without a success report.
Working-set setup writes and attach self-tests are not measured read verification.
The final sweep has its own `verification` section and never changes the
measured-read verdict or sample count, including for `--read-percent 0`.

```sh
maki-benchmark --json /path/to/disposable-volume.toml 10000 4096
maki-benchmark --json --concurrency 32 --access random --read-percent 70 \
  --working-set 64MiB --flush-every 1000 --seed 12 \
  /path/to/disposable-volume.toml 100000 4096
```

| Option | Behavior |
| --- | --- |
| `--concurrency N` | At most N submitted I/O jobs and their completion results; 1–256, default 1. Compare 1, 2, 8 and 32 with the same configuration. |
| `--access sequential\|random` | Sequential wrapped addresses or reproducible independent random addresses; default sequential. |
| `--seed N` | Nonnegative seed for random addresses; default 1. |
| `--read-percent N` | Mixed workload with N percent reads, 0–100. `ops` becomes the total measured read/write count; reads number `floor(ops × N / 100)`. Omit to retain two phases. |
| `--working-set SIZE` | Positive multiple of I/O size within the volume, accepting bytes or KiB/MiB/GiB suffixes. Default is `min(ops, volume I/O slots) × io-size`. |
| `--fua` | Every measured write requests FUA. |
| `--flush-every N` | Drain each cohort of N measured operations, then FLUSH; requires N > 0. Phased reads do not issue FLUSH. The last cohort always has a final FLUSH. |
| `--concurrent-flush-every N` | Also request a FLUSH after every N submitted measured operations, issued from a task of its own while the cohort's other requests keep running; requires N > 0. See [FLUSH among in-flight requests](#flush-among-in-flight-requests). |
| `--` | Ends the options: every later argument is positional, so a configuration path that starts with `-` can be named. |

I/O size must fit the device and configured maximum request size and be a
multiple of its device block size. Before opening a volume, the benchmark checks
that a request at any slot in the working set fits the plaintext, overlay, and
journal budgets, including slots that span crypto-unit boundaries. `ops` must be in 1–1,000,000,000. Unknown,
duplicate, missing, malformed and out-of-range workload arguments fail before
backing creation.

Mixed workloads initialize the complete working set and FLUSH it before
measurement; `setup.writes`, `setup.flushes` and `setup.elapsed_seconds` report
that cost separately. Each address starts at generation zero; every successful
measured write advances its generation. Each 32-byte payload segment carries
its absolute byte position, the generation and a fresh per-run identifier.
Repeating the address seed reproduces the access pattern across runs. Reads compare against the latest successful write, so
returning an earlier value at the correct address fails verification.
Reads and writes sharing an address execute in submission order. A busy address
delays submission until its preceding operation finishes, so hot addresses can
reduce effective concurrency. Unrelated addresses use independent locks.
Phased random reads repeat the written address sequence, including wraps and
repeated draws. Choose a working set larger than the configured cache to measure
storage/provider behavior beyond cache capacity.

After all measured operations and resource sampling finish, a final sweep
compares the latest expected generation at every initialized address. Mixed
mode checks the entire working set, including addresses that received only a
setup write. Phased mode checks every distinct address written during the write
phase and skips unwritten addresses in a larger working set. A read failure or
data mismatch in this sweep exits unsuccessfully without a success report.
The check includes each slot's last measured write even when no measured read
follows it. Sequential mixed schedules can assign disjoint addresses to reads
and writes; successful measured reads alone do not validate those writes.

The sweep uses live reads through the same engine and cache. It does not close
and reopen the volume, bypass the cache, or qualify persistence after a crash or
power loss. Those guarantees require separate recovery and durability campaigns.

Sequential phased runs allocate eight oracle bytes per reachable slot, up to
the smaller of the working-set slot count and the operations per phase. For a
phased random run with at most one operation per four working-set slots, the
oracle indexes the distinct seeded addresses before measurement. Its index
reserves eight bytes per planned write, and each distinct address needs one
eight-byte generation. Denser random runs and mixed workloads use a direct
generation array for the full working set. The working-set limit remains
8,388,608 slots (64 MiB for a full oracle,
or a 32 GiB working set for 4 KiB I/O). Larger working sets are rejected before
backing creation. Only addresses with an outstanding job/result retain a lock,
so lock metadata is bounded by concurrency (at most 256 entries).

Jobs finish and refill in completion order while request memory remains bounded
by concurrency and I/O size. Periodic FLUSH drains a cohort before its barrier; if
the cohort is smaller than concurrency it also limits effective parallelism.

## What a measured write includes

The first write to a slot in an open session reserves that slot's checkpoint
destination before its journal append: an allocation in the shard's data file
followed by a full `fsync` of that file, one per shard file a request touches
([durable recovery](durable-recovery.md#cost-and-verification-limits)). Which slots are reserved is not
kept across opens, so every run pays this again, on a fresh volume and on a
reused one under `--destroy-data` alike; a fresh volume also creates each
shard's data file and allocation map on its first write. Later writes to a
reserved slot in the same run are overwrites without that barrier.

The two modes therefore time different writes. Mixed mode writes the whole
working set during setup, so the reservations fall under `setup` and every
measured write is an overwrite. Phased mode reserves during the write phase:
every write to an address not written before in the run includes a
shard-file `fsync`. With the default working set and sequential access that is
every measured write; only writes that wrap around a smaller `--working-set`,
or random draws that repeat an address, are overwrites. There is no
option to prefill in phased mode. Compare write figures only between runs of
the same mode, and do not attribute a difference between a phased and a
mixed run to concurrency or access pattern alone.

The report carries no engine counters for the measured interval: neither the
checkpoints, journal syncs and FUA syncs nor the cache hits and misses that
fell into it. A run in which a background checkpoint or a warm cache
influenced the timed window cannot be recognised from its report; repeat it
and compare the runs.

## FLUSH among in-flight requests

A FLUSH holds the volume's exclusive lock while it syncs the journal (see
[read and write semantics](architecture.md#read-and-write-semantics)), so no
read and no write's journal append proceeds during the barrier. The drained FLUSH of
`--flush-every` never overlaps a measured request and cannot show that cost.
`--concurrent-flush-every N` reproduces the pattern of a database that commits
while other requests are outstanding: after every N submitted measured
operations of the write phase or the mixed workload (counted across cohorts,
reads included), it requests a FLUSH from a separate task while the cohort keeps
submitting. Each operation counts once its engine call has been polled for the
first time. A cohort that crosses no threshold starts no FLUSH worker.
One such FLUSH runs at a time and at most one more waits; a request
that arrives while one waits joins it. Each cohort's concurrent FLUSHes end
before its drained FLUSH starts, so `flush` and `flush_us` keep their meaning.
Phased reads issue none. The data oracle does not depend on FLUSH, so
verification is unchanged.

The report's `concurrent_flush` section has the same shape as `flush` and
covers these barriers only. `barrier_overlap` splits the measured read and write
latencies, without changing the `read` and `write` sections, into
`write_during_flush`, `write_without_flush`, `read_during_flush` and
`read_without_flush` (count, mean, p50, p95, p99 and maximum, as in each
`latency`). A request counts as during a FLUSH when a concurrent FLUSH call was
in progress at any time during its engine call, waiting for the lock included.
The barrier a FUA write runs inside its own request, and the drained FLUSH, do
not count. Without this option every request is in the `without` classes and
`concurrent_flush` has no samples. Text output adds one line with the FLUSH
count, its latency and the p99 of each class. Compare the `during` and `without`
classes of one run, and runs with and without the option, at the same
concurrency.

## Reading the report

Each `write`, `read` and new `flush` section includes `latency.samples`, mean,
p50, p95, p99 and maximum, with a fixed-size histogram whose quantile upper
bounds overestimate by at most 3.125%. Read/write latency measures the engine
call; payload generation and read verification remain part of throughput time.
Default write throughput includes its final FLUSH, as before. Mixed read/write
throughput divides each operation count by the complete measured workload time,
including barriers. Empty read/write classes have zero counts and finite zero
latencies/throughput. `flush_us` is the last measured barrier latency; the
`flush` histogram covers all measured barriers and excludes setup.

`flush` and `concurrent_flush` keep the fields of `write` and `read`, with a
meaning of their own. `elapsed_seconds` is the interval in which barriers are
issued: the write phase of a phased run (its final FLUSH included, the same
interval as `write`) and the complete measured workload of a mixed run. `iops`
is the barrier count divided by that interval, the barrier rate, so it does not
depend on how long a phased run's reads take. A FLUSH moves no payload:
`mib_per_second` is always `0`.

`workload` records access, phase/mixed mode, read ratio, working-set bytes,
barrier spacing (`flush_every_operations` and
`concurrent_flush_every_operations`, `null` when not selected) and seed. The additive `verification` section reports distinct
slot coverage separately from the measured operation counts:

| Field | Meaning |
| --- | --- |
| `written_slots` | Distinct slots with a successful measured write; setup writes are excluded. |
| `read_after_write_verified_slots` | Distinct slots for which a measured read successfully compared a nonzero measured-write generation. A later write may have advanced the slot again. |
| `final_sweep_verified_slots` | Slots whose latest expected generation passed the final sweep; all working-set slots in mixed mode, only written slots in phased mode. |
| `final_sweep_elapsed_seconds` | Time spent in the separate final sweep, excluded from measured throughput, latency and resource sampling. |

A 50% sequential mixed run over an even number of slots can therefore report
successful measured reads with `read_after_write_verified_slots = 0`; its final
sweep still checks all latest writes. A 100% read run has `written_slots = 0`
and sweeps the complete initialized working set.

`resources` distinguishes exact and sampled values:

- `peak_pending_operations` is the largest number of measured engine reads and
  writes in progress at once. Counting starts when a worker polls the engine
  call and ends when the call completes. `pending_operations_at_exit` is zero
  on success.
- `oracle_generation_bytes` reports eight bytes per tracked slot, excluding
  allocator overhead and the at-most-256 sequencing locks.
- `oracle_slot_index_bytes` reports the reserved address-index storage for
  sparse phased random runs. Directly indexed workloads report zero.
- `observed_peak_active_callbacks`, `observed_peak_plaintext_bytes`,
  `observed_peak_overlay_bytes` and `observed_peak_journal_pending_bytes` come
  from nonblocking engine snapshots. The monitor samples at most once per
  millisecond, skips missed samples when delayed, and takes a final snapshot
  on shutdown. Short peaks can fall between samples. Snapshots can use the
  latest observation while the volume
  lock is busy. `monitor_samples` and `monitor_interval_ms` describe that
  sampling cost.
- `process_peak_rss_bytes` reads Linux `/proc/self/status` `VmHWM`, the
  process lifetime RSS high-water mark, including attach, setup and the final
  sweep. Its `rss_source` identifies this source. Other platforms or unavailable proc
  data report both fields as `null`; they do not substitute a zero measurement.

Text output is a summary of the JSON report. Besides the read and write
throughput and latency, the verdicts and the verification counts, it names the
provider, the seed, the read percentage (`none` in phased mode) and the
barrier spacing (`final only` without `--flush-every`), the count and latency
(mean, p99, maximum) of the measured barriers, and in mixed mode the setup's
writes, FLUSHes and time. It leaves out the latency histograms beyond those
quantiles, the sampled resource peaks and the oracle sizes; keep the `--json`
report when a run must be compared or reproduced later.

Compare runs with the same provider, geometry, working set, seed, cache, FUA and
barrier policy. Host scheduling, the observer and backing storage affect real
elapsed time; the tool does not claim a hardware-independent speedup.

## Reproducible endpoint recovery scenario

The test harness uses interchangeable fake providers, an injected clock, a
20ms slow peer and a 2ms healthy peer. It compares concurrency 1, 2, 8 and 32
across healthy operation, a temporary slow-peer outage and recovery. Each phase
verifies all 64 results and records virtual elapsed time, p95/p99, pending input
bytes and global admission count/byte peaks. It verifies healthy-peer use,
failover, renewed admission of the recovered peer, and complete permit/timer
release. Fault phases begin only after the previous phase has completed.

```sh
cargo test --locked -p maki-benchmark --test synthetic_recovery -- --nocapture
```

These numbers use virtual time and measure the dispatcher's behavior. The
harness does not contact, pause or reconfigure operational endpoints. Run the
CLI separately for real provider/backing throughput; external power-loss or
deployment qualification remains a separate campaign.
