# Local validation runs, 2026-09-12 to 2026-09-22

This is a dated record: the local runs that the maintained pages used to
cite when the features below were implemented. They ran on the author's
Linux workstation from frozen source snapshots. The evidence directories they
name (`~/logs/...`, `/home/seorii/logs/...`) and the process IDs are private
to that host and cannot be inspected by anyone else; the CI runs they link
can. Nothing here states current support: read [status](../status.md), and
for what each suite covers today the page that links here.

## Background storage runs

The [background storage runner](../background-storage-validation.md) repeats
storage suites without an interactive agent watching them.

### Initial execution, 2026-09-19

The first frozen-source run at `57ee9cbdf8918b52041467b748fef30818b283dd`
completed one round: **36 passed**, no ignored/filtered tests, supervisor exit
**0**, 152.8 seconds including build. The suites passed 3, 4, 2, 14 and 13 tests
respectively in the order of the runner's
[suite table](../background-storage-validation.md). This includes both extended ignored gates.
The private evidence directory is
`/home/seorii/logs/maki-storage-20260919T143502Z-840206` (supervisor PID 1261500).

Runner development followed RED before implementation and GREEN for seven
regressions. The complete Python validation suite subsequently passed 60 tests,
and the Debian package suite passed three. Both exited 0; logs are under
`/home/seorii/logs/maki-storage-runner-checks-20260919T143734Z`
(supervisor PID 1278408). These package checks use fixture artifacts and do not
repeat the earlier real-host package upgrade campaign.

### Completed 100-round execution, 2026-09-20 (`9fec035`)

The background run at `9fec035e92d1ea96ae9fa66f93e1fb3561d70684` completed
**100/100 rounds**, with **500 successful suite invocations and 3,600 passing
test invocations**. The supervisor exited **0** after 9,874.2 seconds
(2 hours, 44 minutes, 34 seconds). It started at 2026-09-19 23:38:56 KST and
finished at **2026-09-20 02:23:30 KST**. No suite failed, timed out, or omitted
an enumerated test. The CI run for this revision also
[passed](https://github.com/seo-rii/maki/actions/runs/35449380444).

| Suite | Completed invocations | Passing test invocations |
| --- | ---: | ---: |
| `phase11_dbsim` | 100 | 300 |
| `phase12_powerloss` | 100 | 400 |
| `review_stress` | 100 | 200 |
| `review_r3_space_admission` | 100 | 1,400 |
| `review_r3_recovery_memory` | 100 | 1,300 |

The private evidence directory is
`/home/seorii/logs/maki-storage-20260919T143856Z-b26167`; supervisor PID 1285310
has exited. `status.json` contains the final exit code, `results.jsonl` the
500 per-suite outcomes, and `round-*.log` their output. A subsequent audit
confirmed every expected round/suite pair appears exactly once, every outcome
has exit 0 and the enumerated pass count, and the source archive and all five
binary hashes still match their recorded manifests.

This closes the requested repeated model-regression run only. It repeats the
existing fixed seeds, starts a new process per suite and retains the runner's scope
limits. It does not establish real-DB sustained-load, physical-power,
or 24 CPU-hour-per-target parser qualification; the parser campaign has not
been launched.

### Extended 100-round execution, 2026-09-20 (`f5bde3e`)

A second extended campaign from `f5bde3e` ran from 2026-09-20 11:18:48 UTC to
17:04:40 UTC (2026-09-21 02:04:40 KST). It completed 100/100 rounds across all
eight suites: 800 successful suite executions and 4,800 passing test invocations
in 20,751.6 seconds, with supervisor exit 0. The private run directory is
`~/logs/maki-storage-20260920T111848Z-5111c6/`; `status.json`, the 800-row
`results.jsonl` ledger, frozen source and binary hashes, and per-suite logs retain
the evidence. The fixed-seed/model and simulated power-loss coverage does not
replace a real database, physical power loss, or production qualification.
Inspect the completed result without restarting it:

```bash
python3 -B scripts/storage-repeat-validation.py status --run-dir ~/logs/maki-storage-20260920T111848Z-5111c6
```

## Encrypted transports, 2026-09-20

The combined 2026-09-20 implementation passed `cargo fmt --all --check`,
`cargo clippy --workspace --all-targets --locked -- -D warnings`, and
`cargo test --workspace --locked`: 1,051 passing test invocations, zero failures
and ten ignored tests. This run used an immutable source snapshot and a private
`CARGO_TARGET_DIR`; evidence is in
`~/logs/maki-tls-final-20260920T090302Z/` (`exit.status` 0, `test.log`).
The ignored long-running and external-service gates were not part of this run.

## Transport memory, 2026-09-12 and 2026-09-20

The complete gRPC package passed 31 tests and all-targets strict Clippy on
2026-09-12.

The 2026-09-20 follow-up passed the complete `maki-crypto` and
`maki-crypto-http` suites (175 passing invocations, two ignored) and strict
all-target Clippy. Linux page-lifetime tests verify that spare-capacity pages
remain locked, that shared-page owners retain their locks, and that memory is
erased before deallocation. Evidence:
`~/logs/maki-http-memory-20260920T084013Z/` (`exit.status` 0).

The 2026-09-20 page-lock ownership follow-up passed all 32 gRPC package tests
and strict all-target Clippy in isolation from the separate TLS feature.
Evidence: `~/logs/maki-grpc-memory-20260920T085835Z/` (`exit.status` 0).

## Discard and reclamation, 2026-09-20

The complete workspace tests, formatting check, and strict all-target Clippy
passed against the isolated storage feature snapshot. The native userspace NBD
test executed through nbdkit and `libnbd.so.0` without skipping: it negotiated
TRIM, issued FUA write and trim, read zeroes, rewrote the range, and shut down.
Evidence: `~/logs/maki-discard-workspace-20260920T083655Z/` (`exit.status` 0);
the separately captured native run is `~/logs/maki-discard-native.ELD0mC.log`.

The frozen `f5bde3e` extended background campaign then completed 100 rounds of
eight storage suites, including discard crash, model, and reclamation retry:
800 suite executions and 4,800 passing tests, exit 0. Evidence is retained under
`~/logs/maki-storage-20260920T111848Z-5111c6/`. Separately, product revision
`fe259e3` passed ten GCE whole-instance resets through native NBD and the local
AES-GCM-SIV provider. Eleven boots verified 160 acknowledged units; the final
offline deep check reported proof/checkpoint sequence 190, eight shards, 15
allocated slots, and zero invalid slots. Exact-name instance and disk cleanup
queries were empty. See the [GCE v3 report](gce-discard-reset-validation-2026-09-20.md).
These runs do not establish production approval, real-database recovery, or
physical Persistent Disk power-loss behavior.

The post-recovery retry follow-up first reproduced four failing regressions
and a real-file run that retained all 1,160 allocated blocks. The implementation
passed all five retry tests, the complete core suite (251 passing, six ignored),
and strict core Clippy. Both real-file reclamation tests and formatting passed
in a separate frozen snapshot. Evidence:
`~/logs/maki-reclaim-green-20260920T093754Z/` and
`~/logs/maki-reclaim-physical-green-20260920T094025Z/` (both `exit.status` 0).

## Rollback-protected backing, 2026-09-21 and 09-22

Initial implementation validation used a frozen source tree based on `f8e6c3d`, with the
complete owned change set recorded by SHA-256 in `source.json`. The run at
`/home/seorii/logs/maki-rollback-final-20260921T114714Z/` (PID 92491, completed,
`exit.status = 0`) passed formatting, workspace strict Clippy, **1092 workspace
tests with 0 failures and 10 ignored**, and `cargo audit --deny warnings`
(258 dependencies). Its `step-0.log` through `step-3.log` and `status.json`
preserve the results. This includes the final witness-open durability repair;
the earlier 1090-test snapshot predates that repair.

Additional validation on 2026-09-22 found a capacity-progress defect: a deleted
file's reservation could remain counted after its namespace deletion was durable
and its final handle closed. The replacement-write regression failed with ENOSPC
before the fix. Reclamation now commits the pruned manifest before a space query
or reservation succeeds. Six injected cases (space query/reservation ×
arena/manifest/witness failure) preserve the prior root, stop the session and
successfully reopen and retry. The file model checks 1,600 operations across 16
fixed seeds, and eight child-process SIGKILL cycles check acknowledged FUA/FLUSH
writes and discards with and without checkpoints. These process tests retain the
host page cache.

The frozen reinforcement run at
`/home/seorii/logs/maki-rollback-reinforcement-20260922T053032Z/` (PID 99019,
completed, `exit.status = 0`) passed formatting, workspace strict Clippy,
**1100 Rust tests with 0 failures and 10 ignored**, and **71 Python tests**.
`source.json` records base `91df88f` and hashes of all eight overlaid task files;
the files matched the working tree after validation. The separate
[CI run for `91df88f`](https://github.com/seo-rii/maki/actions/runs/35690664557)
passed on both Ubuntu and Windows after fixing the WSS daemon fixture's bound
address. That CI run predates the new reclamation/model/process changes.

## Durable recovery memory

These are the heap peaks of the recovery thread that
[durable recovery](../durable-recovery.md#cost-and-verification-limits) used
to list, each from the revision named. They are allocations, not process RSS
or filesystem cache.

The controlled real-file tests compare 1 MiB and 64 MiB journal histories:

| Measured heap peak | 1 MiB history | 64 MiB history |
|---|---:|---:|
| Volume recovery before latest-record retention, four overwritten units | 1,060,000 bytes | 67,765,408 bytes |
| Volume recovery with latest-record retention, before overlay sharing, the same four units | 33,988 bytes | 33,988 bytes |
| Volume recovery with latest-record retention and shared overlay, the same four units | 21,280 bytes | 21,280 bytes |
| Checkpoint-covered public scan, including v2 metadata loading | 8,260 bytes | 8,260 bytes |
| Deep checker before discarding validated replay payloads | 1,060,242 bytes | 67,765,650 bytes |
| Deep checker with report-only retention, the same four units | 9,176 bytes | 9,176 bytes |

These are allocations made by the measured recovery thread, not process RSS or
filesystem cache. Fixed stack scratch is separate. The earlier 488-byte
covered-scan result in `133d36d` predates v2 envelope/proof loading and is a
historical intermediate result. So are the three volume-recovery rows: attach
no longer retains the latest record per unit, and the bounded replay of
revision `733833c` below replaced that. The regressions in
`review_r3_recovery_memory.rs` assert bounds on these peaks, not the measured
values.

With 64 units of 64 KiB ciphertext, the measured additional allocation peak
for promotion fell from 4,192,480 to 0 bytes. The real-file checkpoint peak
fell from 4,262,528 to 66,688 bytes; its per-slot encoding allocation remains.
These are controlled thread-local heap measurements, not total resident memory
or a new maximum supported overlay size.

Revision `733833c` removes the attach-time replay payload set: controlled
real-file recovery peaked at 1,079,060 bytes for 4,096 distinct 4 KiB records,
and at 1,068,272 bytes for 16,384 overwrites, while advancing the checkpoint
and pruning every covered segment. A crash injected while syncing replayed
slot data refused attach; the next recovery reproduced the exact state from
the journal. These measurements bound the replay payload batch, not the total
process.

The MAKI-020 integration in `1bc0ab5` passed 768 workspace tests (10 ignored),
all nine selected release gates, and Linux/Windows CI. The subsequent latest-
record retention change is tracked separately. These results do not establish
actual DB or hardware power-loss qualification.
