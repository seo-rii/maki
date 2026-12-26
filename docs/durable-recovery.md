# Durable recovery and volume compatibility

## Sealed metadata v1

New `maki volume setup` volumes wrap the inner v2 or v3 format in
`MAKIMET1`. Keep the configuration, the metadata credential and a binary
that understands this format. Older binaries cannot open it. After
restoring the backing with the daemon stopped, run
`maki check <config> --deep` using the matching offline key. If the key
or both superblock copies fail verification, recover the key or a consistent
backup before attempting to attach. Do not regenerate the key or remove the
metadata settings to work around an error.

Existing volumes retain their original format. There is no in-place
upgrade, downgrade or metadata rekey. To migrate, quiesce the application,
take a verified logical backup, create a separate target volume with the
desired settings and restore through the mounted filesystem or application.
Verify the restored data before retiring the source and its credentials.
Copying the backing directory preserves the source format and keys.

## Container v1

A volume in a [container](access-pattern-protection.md) (`MAKICTR1`) follows
the same rules: keep the configuration with its `[backing.container]`
section, the metadata key and a binary that understands the format, check a
restored copy with `maki check <config> --deep`, and move data between
formats only through a new volume. Copy the file `container` whole and with
the daemon stopped: a copy taken while it is written mixes pages of several
commits. `container.lock` is empty. A read-only inspection or check of a
restored copy locks `container` itself if the lock file is missing. The
first writable open recreates `container.lock` and checks for those readers
before writing.

## Before replacing an existing installation

New volumes use **superblock envelope v2** or **v3** (discard) and require
`journal/durable-proof.a` and `journal/durable-proof.b`. Binaries that only
understand envelope v1 reject these volumes. This envelope version is separate
from the crypto context's `format_version`; the latter is unchanged, including
its use in authenticated associated data.

The current writable recovery path refuses envelope-v1 volumes before changing
recovery metadata. It may acquire or create the advisory volume lock first.
Read-only checks still inspect v1 and report a legacy warning: those checks
cannot reconstruct a missing acknowledgement horizon or certify ambiguous
history. A deep check of a v1 volume that finds no error states `deep check
verdict: legacy`, never `clean`, writable or read-only: the next attach of
this build refuses it. There is **no automatic in-place upgrade** or downgrade
procedure.
Never delete proof files, alter version bytes, or reinitialize an existing
volume to silence a refusal.

For existing data, prepare an explicit migration:

1. Stop writers and automatic restarts. Preserve an untouched backing copy,
   the old executable, configuration, provider identity, and required keys or
   credential material. Protect secrets separately from general logs/backups.
2. Use an isolated recovery copy with the matching old software and provider
   if legacy recovery is needed. Keep the original untouched. A legacy tail
   may be indistinguishable from damaged acknowledged data when its advisory
   mark is missing or stale; successful old-version recovery does not certify
   that history. Resolve ambiguity using independent backups and external
   transaction/hash records before treating the source as complete.
3. Create a separate, empty v2 volume and restore a DB-native backup or perform
   a verified logical data copy. This is a data migration, not a metadata edit.
4. Verify the destination's logical contents and database consistency against
   the source and independent records, exercise backup restoration, and qualify
   its storage/provider configuration before switching the workload. Retain the
   preserved source until that verification and retention policy permit removal.

No command in this build performs those migration steps automatically.

The [2026-09-19 package and migration qualification](qualification/package-topology-migration-validation-2026-09-19.md)
exercised this procedure for one cleanly drained envelope-v1 SQLite source. The
matching old reader produced a native backup, the current writable path refused
the unchanged v1 superblocks, and restoring into a fresh v2 volume matched the
source logical hash. That result does not certify an ambiguous v1 tail, a live
snapshot, another database engine or production cutover.

## Protected outer backing formats

The optional local-witness outer format remains unchanged. Remote witnesses
select a distinct outer marker, `MAKI-REMOTE-WITNESS-COW-V2\n`, with a new
physical namespace for each writer fence/session. Its inner flat manifest
remains version 1; the independent witness state uses the version 2
`MAKIRW02` canonical envelope and checksum, with a private session-authorization
digest. The TLS request protocol is version 2. These versions are separate from the volume's
superblock envelope and crypto context. Older binaries and mismatched local
or remote configurations refuse the remote marker.

There is no in-place conversion between plain, local-witness and remote-witness
backings. Create a separate empty destination with a fresh witness identity,
then perform and verify a logical migration. Moving an existing file-backed
remote authority to quorum-backed service also requires a separate destination
with a fresh storage identity and verified logical copy; duplicating its
authority value while the old service can still run would fork trusted history.
Never change marker bytes or copy an old witness record over the current
authority.

Remote authority/wire v1 is refused before a server binds or serves requests.
There is no automatic or in-place v1-to-v2 authority upgrade: v1 never stored
private session ownership. Preserve the old authority and backing as evidence;
use the matching old software with isolated access to read the exact trusted
source. Create a separate v2 authority with a fresh identity and destination,
then perform and verify a logical copy before cutover. Do not replace magic
bytes, reset a fence, or copy the old authority into the destination. The local
witness, remote COW marker, manifest and supplementary enrollment v1 bytes,
inner superblock envelopes and crypto AAD are unchanged. See the
[service upgrade procedure](remote-witness-service.md#authority-protocol-compatibility).

Remote same-identity restoration is an explicit administrator operation: approve
the current fence/root and the independently recorded snapshot root, verify and
synchronize the copy, then advance the authority's generation and restore epoch.
It deliberately replaces application history with the approved older snapshot;
normal FLUSH/FUA crash guarantees do not mean that later acknowledged writes
survive this operator-directed restore. Ordinary attach never accepts old roots.
See [remote witness operations](remote-witness-service.md) for commands,
retention costs and interrupted enrollment/recovery behavior.

New remote creation also writes `remote.enrollment` before its first claim.
This supplementary immutable envelope is exactly 64 bytes: eight-byte
`MAKIRE01` marker, 16-byte storage identity, little-endian 64-bit approved
capacity, and a domain-separated SHA-256 checksum of the preceding 32 bytes.
It has its own version 1 encoding. It does not change the remote COW marker,
flat manifest encoding, witness state envelope, inner superblock or crypto
context. Already activated remote volumes without this supplementary file
remain readable; there is no in-place conversion or authority recreation.

Restore checks this binding against the approved storage identity and snapshot
capacity before claiming the authority. A matching binding permits restoration
even when the target's current generation is damaged. Without the supplementary
file, restore must authenticate the exact current generation in the target to
establish its identity and capacity; missing binding plus damaged current data
cannot be safely rebound from the backup. A corrupt or mismatched binding is
refused. GC also checks an existing binding against its authenticated current
generation before reclaiming namespaces.

Interrupted initial enrollment can be explicitly resumed under the same
storage identity only when the independent authority has never selected any
current descriptor. An administrator approves the exact observed fence,
storage identity and configuration capacity. Recovery uses full-record CAS
and a higher fence/session, verifies or explicitly creates the missing
identity/capacity binding, and synchronizes a fresh namespace before activation.
This covers a valid marker-only legacy attempt, an uncertain initial claim and
partially reserved unactivated namespaces. Subsequent GC may retire recognized
quiescent lower-fence candidates, while
live handles and unknown artifacts remain protected. Recovery does not accept
corrupt or differently bound enrollment metadata. A successful
activation, even when its reply was lost, permanently rules out enrollment
reset. Ordinary takeover retains that selected manifest; incomplete inner
volume initialization after activation is not continued: the daemon and the
offline commands report a current generation that holds only an unfinished
creation as such, and starting over takes a new authority and an emptied
backing root. See [initial enrollment recovery](rollback-protection.md#resume-interrupted-initial-enrollment).

Remote namespace retirement preserves the same outer format. GC first takes
the exclusive lifetime lock of an old lower-fence namespace, retaining the
current, pending and restore-source namespaces. It renames a retired namespace
without replacement to `.remote-gc-{namespace}` and synchronizes the root
directory before removing its contents. These supplementary tombstones let a
later GC pass resume interrupted removal. A root operation lock serializes
retirement with copying a selected source; a namespace still held by an old
writer is skipped. GC does not remove external backups or recreate any witness
history.

## Required horizon and acknowledgement ordering

Each proof is a fixed 64-byte CRC-protected record containing its generation,
volume UUID, durable sequence, segment index, and exact durable record-end
offset. Sequence zero uses index zero and size zero. Creation durably
initializes both copies and their directory entries before publishing the v2
superblock. Missing or invalid copies on both sides refuse recovery, even when
the volume otherwise appears empty.

A barrier first synchronizes its journal data. The proof store then performs
two A/B publications of the same horizon. Each publication rewrites and syncs
the highest valid preserved copy before replacing the lower/invalid side;
directory entries are synchronized as part of publication. A writer that has
published once keeps the exact bytes it wrote and synced to each copy; while
both copies still read back as those bytes, each is already durable under a
durable name, so a later barrier writes and syncs each side once and syncs no
directory: three flushes per barrier (journal, proof A, proof B) instead of
nine. The first barrier after attach, recovery's own publication and every
publication after a failed one take the preserving path. Only after both
copies are durable may the writer advance its public `durable_sequence` and
complete FLUSH/FUA. That public boundary also gates checkpoint eligibility.
The copies may have different generations but attest the same horizon after
a successful advance.

One missing, stale, or corrupt copy cannot lower the acknowledged horizon when
the other retains the current proof. Hard I/O errors, unsupported proof
versions, foreign volume identity, contradictory generations, and regressing
horizons refuse the operation. A new empty segment does not move the prior
sequence's proof to a different record end.

Failure of data sync or proof publication leaves the barrier pending. A retry,
including a FLUSH with no new append, rewrites and verifies the accepted data
range before syncing and completing proof publication. A plain retry of sync
is insufficient after writeback EIO may have cleared dirty page-cache bits.
Failed proof publication does not make new records checkpoint-eligible.

## Recovery, corruption and checkpoint pruning

Recovery loads the required proof before applying repairs; its first write
makes the selected superblock durable in both copies, since an interrupted
creation or a restart can hand it a copy that exists only in the page cache.
Above the selected checkpoint, the journal must bridge through the required
sequence and match its exact segment/record-end boundary. A missing final segment or a file
truncated exactly at an earlier complete record therefore fails explicitly.
If the checkpoint already covers the horizon, its old segment may legitimately
have been pruned; checkpointing does not lower the horizon. The reverse cannot
happen: a checkpoint only consumes records both copies attest, so a checkpoint
state above the proof's horizon is refused as damage by recovery and by the
deep check, before any repair. Accepting it would treat the acknowledged
records between the two as already applied. A covered proof is not matched
against the journal, but when newer records survive, the record end recovery
publishes for them must lie after the proof's stored location; a proof naming
a later segment or record end is refused the same way.

If a contiguous run of surviving journal records reaches the checkpoint,
recovery and the deep check compare the last covered record for each unit
with its slot metadata. A valid newer record for the same unit takes
precedence because replay can install it, including after a checkpoint that
was interrupted before publication. For a covered write, the slot sequence,
ciphertext length and checksum must agree. For a v3 discard, the discard map
must record the logical zero. A v2 empty write still requires a slot. The
comparison refuses missing or stale slot metadata before publishing
metadata or removing journal segments. Slot headers that are already
unreadable as corruption keep their existing read-error path. The deep
check reports them and also verifies slot ciphertext separately.

The comparison keeps at most 65,536 units' record metadata in memory at a
time. Larger surviving ranges require additional read-only scans of the
validated journal prefixes that can affect those units. These scans read
record headers only and must find exactly the headers the first scan
accepted; that scan already checked every payload, and recovery's rewrite of
each accepted prefix checks the whole content again before it is synced. The
number of such scans still grows with the number of distinct covered units,
so a covered suffix of millions of discard tombstones is read once per
65,536 of its units. Pruning can remove the records needed for this
comparison. Older records across a gap can have been superseded by pruned
records and provide no independent evidence of what their slots should hold.

Unproven final-tail bytes may be discarded after a crash. Intact later records
do not prove that earlier damaged bytes were durable: unsynced sectors may
persist out of order. Recovery rewrites, verifies, and synchronizes every
accepted prefix, then durably publishes the accepted horizon to both proof
copies before READY. The old single-file `durable-mark` remains advisory; it
cannot replace or weaken the v2 proof requirement.

These local CRC records do not authenticate metadata or prevent coordinated
valid rollback of both copies and the backing contents. They also cannot
establish previously lost legacy history. The two files share the backing
filesystem and are logical replicas, not independent physical failure domains.
The corruption policy is preservation of acknowledged data or explicit
refusal, not guaranteed availability after arbitrary damage.

## Cost and verification limits

Recovery rejects a checkpoint, accepted record range, segment index or
advisory index whose successor cannot be represented, before rewriting
checkpoint/proof metadata or applying journal repairs. On a v2/v3 volume it
also rejects a recovered durable sequence that leaves no sequence for one more
record, and a highest segment index (of a surviving segment, the durable proof
or the advisory mark) that leaves no index for one more segment: the resumed
writer opens a segment for its first append, so every write to such a volume
would fail. The deep check reports the same refusals. Exhaustion does not
permit wraparound or index reuse. A writer refuses an exhausted append or
segment roll before changing storage, including before sealing the previous
segment; what it wrote stays readable while it remains attached, and the next
recovery refuses the exhausted volume. Read-only inspection of a legacy v1
volume keeps the last representable sequence/index (`u64::MAX - 1`) readable.
This is an error-handling bound, not a change to the on-disk encoding.

Proof publication adds metadata-file syncs to journal barriers: two complete
preserving A/B stores (four file syncs and four directory syncs) on a writer's
first barrier and after a failed publication, one write and sync of each copy
on every other barrier. Barriers are not shared: concurrent FUA writes each
pay their own under the exclusive volume lock. Measure FUA/FLUSH tail latency
and recovery time on the intended backing before choosing a production
configuration.

Journal scanning streams segment contents. Volume attach first validates the
complete accepted journal while discarding replay payloads. After durable
prefix rewrite, proof publication and metadata repair, it scans the journal a
second time and applies accepted records to checkpoint slots through a
ciphertext batch with a 1 MiB grouping target. A geometry-valid record may
exceed the target; full or oversized batches are applied immediately, before
the scanner allocates another payload. Slot headers and ciphertext are written
separately, avoiding an additional payload-sized encoding copy. Within each
batch, only the final sequence
for each unit writes slot data; a final discard skips earlier writes. All
records still contribute allocation/discard evidence in sequence order, and
batch boundaries are unchanged. Shard data and allocation metadata are
synchronized before checkpoint state advances, and covered segments are
removed only afterward. A crash anywhere in that replay can retry from the
still-durable journal. Every record still undergoes sequence, CRC, geometry and
required-boundary checks; a damaged superseded record cannot be skipped.

Checkpoint destination ranges are physically reserved before journal append.
Sequence and impending segment-roll exhaustion are checked before any
reservation or barrier; refused appends must leave storage untouched.
Each reservation is followed by a full shard-file `fsync` barrier, including
allocation metadata inside an already durable EOF. The engine reserves a whole
request's new slots before its first append: each contiguous run of slots not
yet reserved in this open session takes one allocation, and each touched shard
file one barrier, so a 1 MiB write of 4 KiB units into one shard pays one
`fsync`, not 256. Sequence and roll exhaustion are checked for all of the
request's appends first. A failed allocation or barrier refuses the request
before any of its records is appended, so before sequence/overlay
publication; retry re-reserves and syncs the range. Slots it allocated stay
allocated and unreserved, reclaimable by TRIM like those of a refused append.
Since checkpoint slot I/O runs outside the volume lock, prepared plans also
record a reservation-failure generation. A concurrent reservation fsync
failure invalidates checkpoint publication even if its later shard sync
succeeds: Linux may have cleared the dirty checkpoint writes. The journal is
retained and the next checkpoint rewrites the complete snapshot. Foreground
writes still progress while checkpoint slot I/O is blocked. Doing this before append also covers implicit journal-roll durability,
as well as explicit FUA and FLUSH. This conservative policy adds a shard-file
barrier to each request that touches a new slot (reservations are forgotten at
every reopen, so the first write to each slot after a restart pays it again);
no throughput or latency improvement is claimed. `fsync` writes back every
dirty page of the file, so a reservation barrier taken while a checkpoint's
data phase is writing slots of the same shard also writes back the slot data
that checkpoint has not synced yet, under the volume write lock; with the
default 64 GiB shards that is usually the same file. The checkpoint does not
sync its shard in bounded steps meanwhile; the cost of that stall has not been
measured.
`review_reservation_durability` separates pending/committed unwritten extents
from durable file length and checks replay after simulated power loss plus
external ENOSPC. Actual ext4/XFS power-cut qualification remains pending.
See the [fsync metadata contract](https://man7.org/linux/man-pages/man2/fsync.2.html).

For a target T = 1 MiB and maximum ciphertext payload C, the replay's live
payload storage is bounded by T + C: a partial batch plus the next scanned
record. Batch record/index metadata, shard maps/catalogs, allocator overhead,
provider/cache state and filesystem cache are additional costs. For example,
C = 4 KiB gives a payload allowance of 1 MiB + 4 KiB; C = 16 MiB gives 17 MiB.
These are payload allowances, not RSS limits or minimum RAM recommendations.
The `review_f06_large_ciphertexts_do_not_overlap_in_replay_or_slot_encoding`
allocator regression covers records just below, at and above the batching
boundary and two consecutive 16 MiB records, including recovered data checks.

The controlled real-file regressions in `review_r3_recovery_memory.rs`
compare 1 MiB and 64 MiB journal histories and assert bounds on the heap
peaks of volume recovery, the checkpoint-covered public scan and the deep
checker, none of which grows with the history. They measure allocations made
by the recovery thread, not process RSS or filesystem cache; fixed stack
scratch is separate.

An unchanged latest/durable overlay version shares its immutable
ciphertext, including the internal checkpoint snapshot. A newer volatile
overwrite and its older durable predecessor still have separate storage.
Public `OverlayVersion` and `collect_durable` keep their independently owned
vector contract. `overlay.bytes()` also retains the conservative logical charge
for both latest and durable versions, even when they share one allocation.

Attach keeps no replay payload set: the bounded batch above is all the
replay payload it holds, also over many distinct units or many overwrites of
one, while it advances the checkpoint and prunes every covered segment. A
crash while replayed slot data is synced refuses attach, and the next
recovery reproduces the exact state from the journal
(`crash_during_batched_replay_restarts_from_the_durable_journal`). The bound
covers the replay payload batch, not the total process. Segment metadata,
shard catalogs, allocation maps, runtime/provider state and filesystem cache
still consume memory. The public `scan_journal` and
`recovery::recover` APIs retain their all-record return contract. The deep
checker continues to discard payloads immediately and does not apply repairs.
No arbitrary RAM refusal limit has been applied to existing readable volumes.

These suites do not establish actual DB or hardware power-loss
qualification. The heap peaks measured at each revision, and the MAKI-020
integration run, are recorded in
[local validation runs](qualification/local-validation-runs-2026-09.md#durable-recovery-memory).
See the [readiness record](qualification/historical-reviews/production-readiness-review-2026-09-08.md) for exact revisions
and completed versus pending validation, and
[storage recovery](storage-recovery.md) for the separate NBD/LVM/mount cleanup
limitations.
