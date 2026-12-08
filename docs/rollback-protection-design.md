# Rollback protection proposal

Status: extended design; [status](status.md#volume-formats) states what is
supported today. Experimental bounded
[local and remote witness backings](rollback-protection.md) implement an
independent authenticated root, copy-on-write pages and fail-closed recovery.
The remote V2 implementation uses TLS 1.3 mutual authentication, durable exact
compare-and-swap, monotonic fencing and explicit administrator restore epochs.
It retains the flat authenticated manifest; a Merkle-tree representation remains
a design proposal. Optional etcd v3 quorum transactions now replicate the same
canonical authority state, and identity-pinned clients fail over across shared
frontends. Automatic retirement GC and same-identity initial-enrollment recovery
are implemented with explicit physical and administrative guards. Default
V2/V3 directory backings still cannot detect every restoration of an older valid image.

The implemented remote writer claim leaves the current descriptor unchanged,
then copies its authenticated pages to a newly reserved physical namespace
identified by the fresh fence and session. Only a fully synchronized copy may
be activated. A revoked writer can finish an in-flight physical write in its
old namespace, but cannot publish a new root or reclaim the pages referenced
by the selected descriptor. Every cache/overlay read consults the authority.
An administrator restore verifies a separately approved snapshot root and
publishes it with both generation and epoch increased; it never rewinds the
witness. See the [service and recovery guide](remote-witness-service.md).

The etcd backend uses linearizable range reads and exact value/modification-
revision transactions on one key, never leases or a local witness fallback.
Every response must identify the independently pinned cluster and storage UUID;
a new frontend verifies the cluster before sending a transaction there. A
lost result retries the same role-bound operation. Replicas require quorum for
freshness; restoring an older etcd snapshot or weakening its pin is outside the
freshness guarantee. Witness clients share one deadline across bounded frontend
attempts, stopping on comparison or identity failures.

GC authenticates the physical current root, takes the root fork/snapshot lock,
retains every authority source, and obtains an old namespace's existing lifetime
lock before durable exclusive tombstone retirement. It never reuses the old
lock path or deletes an unlocked-looking pathname without fd/mount checks.
Enrollment recovery requires an administrator-approved exact never-activated
record and durable immutable identity/capacity binding before claiming a higher
fence. A descriptor that activated once can never be reset by this operation.

## Recommended boundary

Use an authenticated volume root anchored in an independent, strongly
consistent witness. Keep durable generations of data and metadata until the
witness commits their root. Implement this as a new, explicitly selected
format and durability mode; do not reinterpret existing volumes on attach.

A counter, MAC, signed checkpoint, hash chain, or Merkle root stored only in the
backing directory can be restored together with that directory. TLS protects a
connection but does not establish that an otherwise valid stored image is the
latest one. The freshness reference must survive independently of the backing
snapshot and must not share its restore procedure or deletion authority.

This is Maki's proposed design. Distributed storage work such as
[SUNDR](https://www.usenix.org/conference/osdi-04/secure-untrusted-data-repository-sundr)
also distinguishes authenticated contents from consistency across clients; its
fork-consistency detection depends on clients observing each other's changes.
For Maki's first implementation, an online witness gives a more direct rule for
accepting a durable generation than periodically comparing client histories.

## State to authenticate

The witness stores one current record per volume:

```text
volume UUID, format identity, epoch, writer fencing token,
durable sequence, authenticated root, commit operation ID
```

Each tree leaf binds the volume and epoch, unit index, unit generation,
allocation/discard state, and a hash of the exact ciphertext representation.
Internal nodes have distinct encodings from leaves. A discard is an explicit
authenticated zero state; a missing node or slot is an error, never an inferred
zero. Geometry and provider compatibility identity are also bound by the root.
The encoding and hash construction need fixed test vectors before implementation.

Reads verify the selected leaf and path against the witnessed root, or the
active writer's explicitly tracked pending generation. Replacing an old slot
alone then fails its leaf hash; restoring a whole older tree fails comparison
with the witness. Ordinary provider AEAD remains useful but is not a substitute
for this freshness check.

The witness must authenticate clients and responses, reject a decreasing epoch
or sequence, and atomically compare the expected predecessor with the new
record. A request ID makes retries identifiable. A witness restored to an old
backup without an independent recovery procedure defeats this design.

## Durable barrier protocol

The extra round trip belongs on successful FLUSH/FUA completion. Ordinary
non-FUA writes retain their existing volatile-write contract. Group commit can
amortize a witness transaction over a barrier's captured durable horizon.

1. Capture a fixed horizon and prepare its new data generation and tree.
2. Persist the generation, journal/manifest, and necessary directory entries.
   Retain everything needed to read the previous witnessed root.
3. Atomically advance the witness from the expected predecessor to the new
   `(epoch, fencing token, sequence, root, operation ID)`.
4. Confirm the witness result before completing the durable barrier.
5. Reclaim unreachable data only after it is no longer needed by the committed
   root, pending commits, readers, or the retained recovery generation.

```mermaid
sequenceDiagram
    participant C as NBD client
    participant M as Maki
    participant B as Backing store
    participant W as Independent witness
    C->>M: FLUSH or FUA
    M->>B: Persist candidate generation and root
    B-->>M: Durable
    M->>W: Compare predecessor and publish new root
    W-->>M: Committed operation ID
    M-->>C: Durable success
```

| Failure point | Required behavior |
|---|---|
| Local persistence fails | Do not advance the witness or return durable success. |
| Witness request fails before commit | Retain the predecessor and candidate; do not acknowledge durability. |
| Witness response is lost | Strongly read the operation ID/root to resolve the outcome; never assume failure and roll back the witness. |
| Witness commits, client reply is lost | Recovery selects the committed root; the client may retry its operation. |
| Witness is ahead of available local data | Refuse attachment and restore the exact committed generation; do not lower the witness. |
| Local storage has an uncommitted newer candidate | Recover from the witnessed root; discard or explicitly recommit the candidate under a fresh valid writer token. |
| Witness cannot be contacted at attach | Refuse writable readiness. Any offline access must be an explicitly separate mode without a freshness claim. |

## Required storage work

Current checkpoints overwrite fixed slot locations. Those writes can destroy
the previous root's data before a witness transaction completes. Adding a
counter update after today's checkpoint therefore does not make the protocol
above recoverable. A new format needs copy-on-write slots, immutable extents,
or a retained redo/undo generation that can serve the prior root until commit.
Its metadata and garbage collector must follow the same rule.

The V3 discard map is replicated crash metadata, not an authenticated tree.
Physical punching in a rollback-protected format must wait until no retained
root refers to the extent. Current discard ordering remains unchanged until
such a format is designed and qualified separately.

A writer session also needs an exclusive fencing token checked by every witness
commit. A superseded writer must stop serving its session; CAS on the witness
alone does not stop it overwriting in-place data or serving stale reads. The
first release should keep one writer and use immutable candidate generations,
with explicitly tested session revocation and reconnect behavior.

## Evaluating an incremental tree for larger volumes

The bounded witness format serializes a flat manifest at each commit. Before
raising its 1 GiB logical backing capacity, compare it with a separately
versioned format that writes only dirty leaves and their ancestor paths.
Measure bytes persisted per FLUSH/FUA, barrier latency, attach verification
time, peak memory and retained copy-on-write space. Exercise both sparse
random updates and dense checkpoints, including concurrent discards. A faster
manifest commit alone would leave the remote writer's namespace copy cost.

Define a canonical authenticated encoding for empty subtrees, allocated
units and tombstones. Bind the logical address, unit generation and any
future key epoch, and commit the catalog, journal horizon and checkpoint
state under the same root. The reader must distinguish a proved empty range
from a missing proof. Exercise restart and power loss between persisting the
changed paths, publishing the root at the witness and collecting predecessor
pages. Include retries after a lost publication response and readers of the
retained generation. Keep existing formats readable through their existing
decoders and require explicit migration for the new layout.

## Witness service and restoration

Use an existing trusted transactional service if one is available independently
of the backing. On GCP, a small witness service backed by Spanner serializable
read/write transactions and strong reads is one candidate: its documented
[external consistency](https://docs.cloud.google.com/spanner/docs/true-time-external-consistency)
and [transaction semantics](https://docs.cloud.google.com/spanner/docs/transactions)
can support the predecessor comparison. This is an architectural option, not a
deployment or cost decision; no witness resources have been created.

Restoring an older backup is an explicit administrative operation. Prefer a new
volume UUID with its own witness record and a recorded parent snapshot. If the
same logical volume must continue, advance to a new epoch under a controlled
restore protocol that revokes old writer tokens. Never expose an automatic
"accept older sequence" recovery switch.

Witness availability becomes part of durable-write availability. Returning
local-only durable success during a witness outage would create a rollback
window and must not be described as full rollback prevention. A deployment
choosing that tradeoff needs a separately named weaker mode.

## Implementation gates

Before production support, test same-unit old ciphertext, old discard state,
whole-volume image restoration, lost witness responses, every local/witness
commit boundary, conflicting writers, revoked sessions, missing committed
extents, and explicit backup restoration. The crash oracle must keep its ACK
ledger and witness outside the tested volume. Test that no acknowledged
generation disappears and that missing evidence stops readiness.

The local implementation's remaining gates are persistent-disk crash campaigns,
resource/latency qualification and independent witness operational procedures.
Remote restore, initial-enrollment recovery, namespace reclamation and etcd HA
now have automated protocol, physical-filesystem and local quorum tests. Their
external deployment, persistent-disk crash and resource qualification remain
required; local tests do not establish those operational properties.
