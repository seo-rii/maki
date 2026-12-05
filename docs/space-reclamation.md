# Discard and space reclamation

Status: implemented, with local regression qualification and scoped external
campaigns; [current status](status.md#volume-formats) is the page that states
current support. GCE whole-instance-reset campaigns passed on
[2026-09-20](qualification/gce-discard-reset-validation-2026-09-20.md) and,
after the R5 fixes, on
[2026-10-03](qualification/r5-hardware-validation-2026-10-03.md), when kernel
`fstrim` also reclaimed backing space through XFS, LVM and NBD. Scoped
PostgreSQL crash and lifecycle campaigns then passed on v3 volumes:
PostgreSQL 15 with `fstrim` under load
([2026-10-03](qualification/database-discard-pressure-validation-2026-10-03.md)),
PostgreSQL 15 over remote gRPC
([2026-10-04](qualification/remote-database-zero-mdwe-validation-2026-10-04.md))
and PostgreSQL 17 over per-item HTTP on Debian 13
([2026-10-05](qualification/debian13-postgresql-http-validation-2026-10-05.md)).
The default v2 format is unchanged. No run power-cycled physical storage: the
2026-09-20 reset did not power-cycle the physical Persistent Disk service, and
the later reports list physical power loss as not covered.

## Selecting the volume format

`maki volume create <config.toml> --discard` selects metadata envelope v3 for a
new volume. Ordinary creation keeps envelope v2 and does not advertise TRIM.
The envelope is independent of the provider's cryptographic `format_version`;
enabling discard does not change the provider context or ciphertext format.
Older Maki binaries refuse v3. Existing volumes are never converted by attach,
configuration reload, or a trim request. To use discard for existing data,
create a separate v3 volume and copy/restore the data using the application's
normal migration procedure.

## Logical discard and physical release

NBD TRIM discards the complete crypto units contained in its range. Partial
units at either edge remain unchanged. A trim may be longer than
`nbd.maximum_io`, which bounds payloads only: the engine journals it in
unit-aligned chunks of at most that size, and FUA on the request makes the
whole range durable (R5-010). Trim is a hint, so an edge-only request
can complete without changing data. Discarding an already-zero unit does not
create a shard, reserve a slot, or append another journal record. "Already
zero" is decided without verifying a payload: from the slot header, and on a
slot whose allocation bit is clear from its header and ciphertext area, which
are all zero only in a hole. A unit whose payload or header is damaged is
retired by its tombstone instead of failing the discard with EIO (R5-012).
A shard with no data file and no journaled record in the range holds only
holes: the engine skips it whole, under one freshness check, and chunks and
classifies only the shards that hold data, so a discard of a mostly empty
volume (`mkfs`, `blkdiscard`, `fstrim`) takes one step per empty shard, not
one per unit of the range. A unit's slot is probed once per request, also when
the request has to wait for or run a journal reclaim before it is admitted;
only a slot that could not be read is probed again.
Discard admission needs only the emergency reserve, not the checkpoint
headroom (R5-011), so a raw discard
of the exported device is still admitted inside the headroom. A filesystem on
the volume cannot use that: deleting a file needs writes, and XFS `fstrim`
forces a log write before it discards, so both are refused there
([known limitations](status.md#known-limitations)); free space on the backing
filesystem instead.

NBD WRITE_ZEROES is not a hint: every byte in its range reads as zero
afterwards, on every volume. The plugin handles it natively in requests of at
most `nbd.maximum_io` (nbdkit's emulation wrote the whole range in one
oversized write and failed, R5-036). When the client allows trimming and the
volume was created with `--discard`, the complete units inside the range are
discarded instead and only partial edge units are written; otherwise zeros are
written and encrypted like any data. A fast zero request
(`NBD_CMD_FLAG_FAST_ZERO`) is always refused with `ENOTSUP` and changes
nothing. The export advertises fast zero all the same: nbdkit asserts, rather
than checks, that a fast zero request was advertised, so without the flag one
such request can abort the server, and the NBD protocol allows a server that
advertises it to refuse every one. The Linux NBD driver neither reads that
flag nor sends such a request.

After a complete unit is discarded, reads return zero. A normal discard may
remain volatile; FLUSH and FUA use the same durable journal proof as writes.
Physical release happens during checkpointing. Thus completion of `fstrim`
does not imply that the backing filesystem has already reclaimed the space;
`maki checkpoint <config.toml>` applies durable discards.

A rejected first write can leave a physical reservation beneath a logically
unwritten slot. TRIM of that zero slot queues its existing shard in the discard
bitmap without creating a shard or appending a journal record. Checkpointing
persists both bitmap copies and their directory before reclaiming the range.
This also works when TRIM follows a restart; no in-memory list of failed writes
is needed. A live overlay version, including a volatile tombstone hiding an
older durable write, keeps its reservation protected. Ordinary writes acquire
no additional discard-metadata barriers from this cleanup path.

Linux backing files use `FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE`: complete
filesystem blocks in the range can be released, partial blocks are zeroed, and
file length remains unchanged. Checkpointing combines adjacent eligible slots
within each shard so their shared filesystem blocks can also be released.
Filesystems may reject hole punching. Such a
backing can still retain the logical zero state without physical release.
The first punch the backing answers as unsupported is logged as a warning,
once per attach, and `maki status` and `maki metrics` report it from then on
(see [monitoring](#monitoring)); `fstrim` still succeeds.
Reclamation is measured using the backing file's allocated blocks, rather than
its apparent length. See the [Linux API contract](https://man7.org/linux/man-pages/man2/fallocate.2.html).

## Persistence ordering

V3 journal records with empty payloads represent discard. V2 retains its
existing interpretation. Every v3 shard has a separate replicated discard
bitmap. Reads consult it before allocation-map and slot-header fallback, so a
punched header cannot resurrect old data or appear to be a damaged live slot.
Both empty discard maps and their directory are durable before a new shard's
data file is created. A crash during map creation can therefore leave only
unused maps, not a data shard with unknown discard history. An existing data
shard with neither valid discard-map copy is refused during recovery.

Checkpoint data writes finish and sync before publication changes the logical
bitmap. Both complete discard-map copies and their directory are synced before
the checkpoint sequence advances, and a checkpoint punches the slots it retires
only after its new checkpoint state and directory are synced. Until then
recovery replays from the older checkpoint and may rewrite an older durable
write of the unit into its slot before reaching the tombstone, which needs the
reservation (R5-008). A punch that fails after the state is durable does not
fail the checkpoint; it schedules the reclamation scan below. The current store is
updated, preserving concurrently created shards. Clearing a discard bit for a
later write follows the same two-copy rule after the new slot data is synced.
An interrupted publication keeps the covering journal for retry or recovery.
Recovery rewrites the selected discard state into both copies even when both
loaded copies decode successfully: a failed earlier sync can leave a newer
copy readable only in the page cache.

A checkpoint never punches a unit if the live overlay has any newer version
than its captured tombstone. Even a newer discard can hide an intermediate
durable write whose reserved space must remain available after a crash. Recovery
replays ordered bitmap transitions with bounded batches and never punches slots;
this also preserves reservations for newer writes later in the replay stream.
If recovery consumes a discard whose physical release was interrupted, its
logical zero remains durable while the old physical allocation can remain.
After the entire replay finishes, the volume schedules a scan of persisted
discard maps. Each subsequent checkpoint releases at most 4,096 discarded slots
from one shard, coalescing adjacent eligible slots. It finds them by scanning
the discard map from the cursor, a word at a time, for at most 2^26 positions
(8 MiB of bitmap); positions without a discard bit cost no pass of their own,
and a scan that finds none moves on into the next shard. This uses one cursor
and a bounded candidate batch, without another volume-sized bitmap or payload
list.
The background checkpoint worker runs these batches even with an empty journal;
after a successful batch it schedules the next without waiting another full
checkpoint interval. The volume lock is released between batches. A manual
`maki checkpoint` also advances one batch, so one command need not finish all
post-recovery reclamation.

The scan skips every unit with a remaining overlay version, including a newer
tombstone hiding an intermediate write reservation. Normal checkpointing handles
that newer version later. A failed punch or data sync is logged and never fails
the checkpoint, so `maki drain` and a clean shutdown still succeed while
punching keeps failing (for example ENOSPC splitting an extent on a full
filesystem). The scan remembers the earliest failed batch and moves on, so
later batches and shards are still reclaimed. The log shows changes, not
repetitions: the first failure is logged as a warning and later ones at debug
level, until the scan has released every discarded slot again, which is logged
once at info level; a failure after that warns again. When it reaches the end it
starts again from that batch as a deferred scan, which is no longer pending
work: the worker does not rerun it back to back, but waits one checkpoint
interval (30 seconds) and then retries it by itself, with no new write needed.
A checkpoint that runs meanwhile for other reasons, or the next attach, retries
it too. A checkpoint whose own punch fails defers its units the same way, from
the first of them rather than from the start of the volume. A zero-only TRIM
behind the running scan is remembered as a hint: when the scan ends it starts
again from there at once, unless an earlier failed batch comes first. Unsupported
punching completes the hint without releasing physical blocks and is not counted
as a failure. Each attach starts
a new scan, and nothing records that a slot was already released, so
previously punched holes can be visited again. Recovery itself
still performs no physical release while replaying journal records.

These rules preserve the write-admission reservation contract. A later write to
a reclaimed slot must reserve its full destination again before being accepted.
The punch phase holds the volume publication lock, so a new write cannot reserve
the same slot between eligibility checking and physical release. Coalescing
reduces the number of punch calls, but a slow backing filesystem can still delay
foreground requests during this phase.

## Monitoring

Physical release is a space hint, so none of its states makes the volume
`degraded`. `maki status` reports it under `reclamation`, and `maki metrics`
as gauges and a counter, all from the volume observation:

| Status field | Metric | Meaning |
|---|---|---|
| `reclamation.pending` | `maki_reclamation_pending` | A scan (after attach, or after a TRIM behind a running scan) still has discarded slots to visit; it advances one batch per checkpoint |
| `reclamation.deferred` | `maki_reclamation_deferred` | Releasing some discarded slots failed; the scan waits one checkpoint interval before it tries again |
| `reclamation.failures_total` | `maki_reclamation_failures_total` | Reclamation attempts (a checkpoint's own punch or a scan batch) that failed since attach |
| `reclamation.hole_punch_unsupported` | `maki_hole_punch_unsupported` | The backing answered a punch as unsupported since attach: discarded slots read as zeros but keep their space |

The metrics are 0 or 1 for the flags. A scan that is neither pending nor
deferred has finished; `failures_total` rising while `deferred` stays set means
the punch keeps failing (the log has the error of the first failure).

## Verification

`review_punch_hole.rs` checks actual Linux allocated-block reduction, stable file
length and neighboring bytes, unaligned ranges, overflow rejection, reopening
after sync, and reservation followed by rewriting. `review_discard_format.rs`
checks opt-in v3 creation, unchanged v2 defaults, unknown/mixed envelope rejection,
required proof and discard-map validation. Engine tests cover partial edges,
already-zero requests, cached reads, concurrent writes, FUA and crash recovery.
`review_discard_crash.rs` covers 112 sync/retry/restart/fallback combinations,
32 immediate simulated-crash cases, unsupported and partially failed punches,
repeated FUA discard, and transitions across replay batches. The separate model
suite runs eight fixed seeds with four mixed-write/discard crash epochs each
across four shards. The ext4 physical test discards 126 of 128 adjacent slots,
requires over 75% allocated-block reduction, and verifies retained neighbors,
reopening, and rewriting.
`review_discard_reclaim_retry.rs` covers idle checkpoint and worker progress after
replay, failed-release retry without failing the checkpoint or spinning the worker, preservation of newer write reservations, and the
per-checkpoint scan bound. `review_reclamation_progress.rs` covers progress past a
failed batch or shard and the idle worker's interval-spaced retry without new
writes. `review_reclamation_visibility.rs` covers the once-per-attach warning
for unsupported punching, warnings on failure state changes only, and the
engine statistics behind the status and metrics fields. The real-file suite also checks that an idle checkpoint
after recovery releases over 75% of blocks for the 126-of-128-slot discard case.

The native userspace NBD test runs through nbdkit and `libnbd.so.0`: it
negotiates TRIM, issues a FUA write and a trim, reads zeroes, rewrites the
range and shuts down. The local runs of 2026-09-20, and the background
campaign that repeated the discard suites 100 times, are recorded in
[local validation runs](qualification/local-validation-runs-2026-09.md#discard-and-reclamation-2026-09-20);
the GCE whole-instance resets are in the
[GCE v3 report](qualification/gce-discard-reset-validation-2026-09-20.md).
None of these establishes production approval, real-database recovery, or
physical Persistent Disk power-loss behavior.
