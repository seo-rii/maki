# Background storage regression runs

`scripts/storage-repeat-validation.py` repeats existing storage tests on the
local Linux host without an interactive agent watching them. It creates no
cloud resources. The parser corpus campaign is separate: the
[fuzz qualification](testing.md#fuzz-qualification) workflow runs it.

```sh
# First check one round, including extended DB/persistence gates.
python3 -B scripts/storage-repeat-validation.py start --rounds 1 --max-seconds 1800

# After that passes, leave 100 rounds in the background (six-hour limit).
python3 -B scripts/storage-repeat-validation.py start --rounds 100 --max-seconds 21600

# Run the experimental rollback backing's four suites (one-hour limit).
python3 -B scripts/storage-repeat-validation.py start --profile rollback --rounds 100 --max-seconds 3600 --suite-timeout 120

# Read the latest run's state or request cancellation.
python3 -B scripts/storage-repeat-validation.py status
python3 -B scripts/storage-repeat-validation.py cancel

# Select an older run explicitly.
python3 -B scripts/storage-repeat-validation.py status --run-dir /absolute/run/directory
```

`start` returns the run directory and supervisor PID after archiving the source
and launching the supervisor. Logs live under a unique `~/logs/maki-storage-*`
directory. The log root and run directory use mode 0700; logs and JSON records
are created with mode 0600. Keep that directory to inspect results later.

The default `storage` profile runs eight suites sequentially, including all
ignored tests, with one libtest thread per suite:

| Suite | Checked behavior |
| --- | --- |
| `phase11_dbsim` | WAL-style transaction model, provider outage, crash recovery; extended gate runs 500 fixed seeds |
| `phase12_powerloss` | FLUSH/FUA persistence in the backing crash model; extended gate runs 500 seeds per scenario |
| `review_stress` | Concurrent readers/writers, checkpoints, recoverable I/O failures, acknowledged data after simulated crashes |
| `review_r3_space_admission` | Space headroom, reservation failures, retry, one real-file physical block reservation check |
| `review_r3_recovery_memory` | Recovery allocation regressions for distinct and repeatedly overwritten units |
| `review_discard_crash` | V3 discard durability through simulated crash boundaries |
| `review_discard_model` | V3 data/discard state against an independent block model |
| `review_discard_reclaim_retry` | V3 reclamation failure and retry |

The `rollback` profile selects separate suites for the experimental Linux
rollback backing. The host needs a writable directory on a filesystem other
than that of its temporary backing directory (the fixtures try `/dev/shm`,
`/run/user/<uid>`, `/var/tmp`, `/tmp`, `TMPDIR` and `/run`). The runner sets
`MAKI_TEST_REQUIRE_OTHER_FILESYSTEM=1` for these suites, so without one they
fail; elsewhere such a test prints that it is skipped and passes. This test
witness is deliberately volatile and is not an example of production witness
provisioning.

| Package / suite | Checked behavior |
| --- | --- |
| `maki-backing / rollback_backing` | Manifest/page integrity, witness selection, reservation and durability boundaries |
| `maki-backing / rollback_model` | 16 fixed seeds × 100 file operations, independent working/durable byte model, unlink/handle lifetime, closed-file space reuse, old-page replay |
| `maki-core / rollback_protection` | Freshness checks, FUA/recovery, full-capacity checkpoint, concurrent checkpoint/write, v3 discard |
| `maki-core / rollback_process` | Eight child-process SIGKILL/reopen cycles with a parent-owned acknowledgement oracle, alternating FUA/FLUSH and checkpoint paths |

The process suite retains the host kernel and page cache. It establishes process
interruption recovery, not physical power-loss durability. Its child helper is a
no-op when invoked without the parent-provided environment.

Rounds reuse the existing fixed seeds. Thread scheduling can vary, but repetition
does not enlarge the seed set. Each suite starts a new process, so this is not a
continuous-service memory-growth measurement. DB and power-loss suites use
`CrashableBacking`; they do not qualify real DB engines, kernel device stacks,
or physical power loss. Allocation tests do not establish a universal RSS bound.

## Frozen inputs and outcomes

The tracked working tree must be clean. `start` archives exact Git HEAD,
excluding untracked files, and copies its runner into the run directory before
launching. `config.json` records the source revision, archive and runner hashes,
Cargo version, selected profile and suites, and private target and build
directories. During preparation the supervisor uses an offline Cargo probe from
the snapshot directory to record the compiler path and verbose version in
`config.json`. The version query runs through Cargo’s configured compiler wrappers.
A failed probe stops the campaign and leaves diagnostics in `toolchain.log`.
The snapshot is compiled offline with `Cargo.lock` and at most two build jobs.
Both Cargo output and intermediate directories are private to that campaign,
overriding inherited environment and Cargo configuration paths so a
different source snapshot cannot supply cached test binaries. Missing cached
dependencies fail the run. Executables are copied into the private directory.
`binaries.json` records each hash, enumerated test count and the dynamic library
search path Cargo selected for that suite. The supervisor uses the same search
path for enumeration and every round. Do not edit the snapshot, copied runner
or binaries of a running job.

`status.json` records the current suite, completed rounds, passed test invocations,
errors and final exit code. `results.jsonl` records successful suite invocations.
Individual build/list/test logs are retained. A pass requires all requested
rounds, successful exits, and exactly the enumerated number of passing tests,
with none ignored or filtered out. Zero tests cannot pass. The passed count
includes repeated invocations, not just unique cases.

Cancellation creates `STOP`; the supervisor terminates its current child process
group and records `cancelled`. `SIGTERM` or `SIGINT` while a build or suite is
active follows the same cancellation path, kills that child's process group,
and records a nonzero supervisor exit. A suite timeout or the campaign deadline
leaves an incomplete result. The default suite timeout is 900 seconds; build timeout is
at most 1,800 seconds within the overall budget. Preparation shares that budget:
each test-list invocation gets at most 30 seconds and no more than the remaining
campaign time. The runner checks the deadline between builds, binary copies and
list invocations; an expired preparation records `incomplete` and starts no
further child. Output growth beyond 64 MiB per
child is checked periodically and stops the child; this is a stop threshold,
not an exact file-size cap. Less than 512 MiB free before a suite also stops the
run. Starting requires at least 2 GiB free.

After host reboot or premature supervisor death, `status` detects a missing or
reused PID using the boot ID and process start time and reports `interrupted`,
never `passed`. There is no automatic restart. `SIGKILL`, an OOM kill of only the
supervisor, or a supervisor crash cannot run child cleanup: a surviving child
then has no supervisor to enforce `STOP`, time, or output budgets. Run the
campaign in a host-managed cgroup that terminates all members if containment
across those failures is required. Descendants that deliberately create another
session or process group also fall outside process-group cleanup. Use `cancel`
for ordinary stops.

To validate the runner's exit/result accounting and cancellation:

```sh
python3 -B -m unittest discover -s scripts -p test_storage_repeat_validation.py -v
```

## Recorded runs

The runner's first runs, on 2026-09-19 and 2026-09-20, are recorded in
[local validation runs](qualification/local-validation-runs-2026-09.md#background-storage-runs).
A completed 100-round run repeats the existing fixed seeds, starts a new
process per suite and keeps the scope limits above. It does not establish
real-DB sustained-load, physical-power or parser qualification; the parser
campaign is the [fuzz qualification](testing.md#fuzz-qualification).
