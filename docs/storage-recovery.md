# Recovering a disconnected attachment

`maki-attach recover` cleans up the recorded XFS mount and LVM mappings after
the NBD backend has disappeared. It never disconnects an active NBD backend,
starts a database, repairs a filesystem, or declares database recovery complete.
Use normal `detach` while the recorded backend is still connected.

Run every command on this page as root, in the host mount namespace. A
`cleanup` or `recover` `--plan` changes nothing, but it still reads the attach
configuration, which only root can open below `/etc/maki/attach`.

The packaged services call the convergent selector instead of choosing those
paths themselves:

```sh
maki-attach cleanup --volume pg --config /etc/maki/attach/pg.toml --plan
maki-attach cleanup --volume pg --config /etc/maki/attach/pg.toml
```

Under the attach lock, `cleanup` treats a missing trusted record as success,
routes a matching connected backend through detach, and routes a known absent
backend through recovery; the detach path lets go of the lock only for its
wait after the disconnect and takes it again before it acts
([privileged helper](operations.md#privileged-helper)). An unreadable backend fails without mutation and
preserves the record. A backend under another identity is never touched; its
record is retired only when nothing of the recorded attachment remains
([privileged helper](operations.md#privileged-helper)). Use explicit `detach` for planned connected
maintenance and explicit `recover` when diagnosing a known disconnected
attachment.

When nbdkit dies but its kernel NBD client remains connected, or `maki drain`
has closed the daemon's admission to reads, `cleanup` may use
the completed post-activation proof after normal `vgchange -an` exits nonzero.
This fallback accepts only a single target mapping: the original proof and the
current kernel inventory must each contain the same one top-level DM target,
with exact name, UUID, major/minor and slave edge, no mount or foreign holder,
open count zero, and the same backend nonce immediately before mutation. It
issues one plain `dmsetup remove`, rechecks mapping and holder absence, and then
disconnects NBD. It does not run after a command timeout or other I/O error and
never uses force, deferred removal, or retry options.

This path belongs only to convergent `cleanup`. Explicit `detach` and `recover`,
pre-activation intent, multi-LV/internal thin/cache/RAID mappings, open targets,
or changed identity remain fail closed with the trusted record intact. For a
planned stop this means that a VG outside the single-mapping topology is
detached before `maki drain`, not after
([planned stop](operations.md#privileged-helper)).

Before recovery, stop database writers and their supervisors, prevent automatic
restarts, and stop containers that use the volume. Run recovery from the host
mount namespace used by attach. Remove workload bind mounts in their own
namespaces before proceeding. In particular, this helper reads its own
`/proc/self/mountinfo`; it cannot certify that another namespace has no mount
of the volume.

Use the same root-controlled attachment configuration as the original attach:

```sh
maki-attach recover --volume pg --config /etc/maki/attach/pg.toml --plan
maki-attach recover --volume pg --config /etc/maki/attach/pg.toml
```

The plan lists conditional cleanup steps. Execution requires a trusted attach
record and an absent kernel NBD backend before and after every topology
observation. A connected, replaced, or unreadable backend stops cleanup. The
helper unmounts only the expected complete XFS mount, then deactivates only the
recorded VG, re-observing between steps. Another mount of any recorded device,
an unexpected holder, or changed block-device identity stops cleanup.

Before activation, the root-controlled attach record stores a recovery intent
containing the verified NBD device numbers and geometry, partition set, PV
labels, VG/LV UUIDs and admitted layouts. Attach publishes the complete mapping
proof atomically after activation, while its backend identifier still matches,
and removes the intent in the same record update. The proof adds mapper device
numbers, names, UUIDs and slave edges and is checked again before mounting.

If the helper exits between activation and proof publication, ordinary detach
may consume the intent while the recorded backend nonce remains connected;
`recover` may consume it only while that backend remains absent. Both paths
require the exact NBD geometry and partition set, only preflight-verified mapper
names, UUIDs and dependency edges, no unexpected holder, and no mount of the
candidate devices. A partial activation is accepted only when every observed
LV and internal mapping is a verified subset; an unknown mapping name or LVM
UUID suffix is refused. The LVM command is restricted to the recorded device
list and VG UUID. The intent never authorizes an unmount, mount, filesystem
access, or workload start. A record with neither the proof nor the new intent
retains the legacy fail-closed behavior. Topologies over the bounded record or
inventory limits are rejected.

LVM reads the volume group from the NBD device to run that command, so a
connected intent can be consumed only while the daemon still serves the
device. The packaged attach unit's failed-start hook therefore consumes it
before the recovery coordinator stops the daemon. When the daemon stopped
serving first, cleanup refuses, keeps the record and the mapping, and the
operations guide gives the
[manual step](operations.md#interrupted-activation-after-the-daemon-stopped).

## Checking LVM before activation

After connecting the recorded NBD backend, attach checks its kernel device
number and its actual child partitions, including their parent and geometry.
It refuses existing holders. For each candidate it holds a verified block
descriptor while running bounded, uncached `blkid --probe`, and inventories
the independently observed LVM PV identifiers. Duplicate PV identifiers are
refused even when LVM has selected one copy and omitted the other from its
report.

LVM's `pv_duplicate` field describes unused duplicate devices; a selected copy
can have a zero flag, and `fullreport` does not enumerate every discarded copy.
See the [LVM2 report implementation](https://github.com/lvmteam/lvm2/blob/v2_03_16/lib/report/report.c#L3272)
and [VG report traversal](https://github.com/lvmteam/lvm2/blob/v2_03_16/tools/reporter.c#L1043).

A bounded read-only LVM `fullreport` must agree with that inventory and show
the complete configured VG, including every PV and the configured LV. Foreign,
missing, partial, duplicate, or ambiguous membership refuses activation.
Overlapping PV regions are also refused, including a whole-device PV mixed
with child PV partitions. A discovered VG UUID that a device-mapper device
already on the host carries is refused too, whatever that device is named:
LVM finds an LV's mapping by its device-mapper UUID
(`LVM-<VG UUID><LV UUID>`), not by its name, and would take such a mapping
over, while `--devices` hides only the other VG's metadata. Without
`[lvm_identity]` pins nothing else ties the UUIDs to this volume: the daemon
and its crypto provider choose every byte the NBD device serves. The helper
repeats the observations before invoking `vgchange` with an explicit
candidate device list, the discovered VG UUID, and complete activation mode.
After activation it compares kernel mapping UUIDs with the discovered VG/LV
identifiers, then captures the existing topology proof. Plan mode prints these
conditional checks; it does not discover or certify live identities.

This path requires LVM2 support for `fullreport`, `--devices`, UUID selection,
and complete activation mode. Unsupported options or report fields fail
closed. The candidate inventory is limited to the NBD device and up to
64 partitions, the volume group to 64 logical volumes, hidden ones included,
and subprocess reports to 64 KiB. A larger inventory is refused before
anything is activated; the recorded mapping proof holds every device and
mapping within these limits.
Every candidate needs a recognized, unambiguous label:
blank spare partitions and unreadable or unclassified candidates are refused.
In particular, `blkid` exit 2 cannot establish that a device is safely empty.
The [blkid CLI implementation](https://github.com/util-linux/util-linux/blob/v2.38.1/misc-utils/blkid.c#L479)
uses that status for both missing signatures and some probe failures.
Shared VGs and VGs with a nonempty system ID require external ownership
coordination and are not admitted by this helper.
LVM cachevol layouts are also refused before activation: they can generate
internal cache device UUIDs that the report's LV UUID inventory does not
describe. The helper does not weaken mapping identity checks to admit them.
A VG with a thin pool or thin volume, a VDO pool or volume, or a classic
snapshot or snapshot origin (by the report's `lv_layout` and `lv_role`) is
refused before activation too: LVM activates a used thin pool, a VDO pool, a
snapshot and its origin as two devices, the lower one named
`<vg>-<lv>-<layer>` (`-tpool`, `-vpool`, `-cow`, `-real`), which the
post-activation identity check accepts under no LV. Activated, such a VG
would fail that check, and the rollback, which checks the same mappings,
would halt with the VG active.
UUID parsing supports the alphanumeric IDs generated by modern LVM2;
legacy identifiers containing `!` or `#` are refused.

The optional `[lvm_identity]` attachment table authenticates the independently
observed metadata against administrator-provided pins. It requires the complete
`pv_uuids` set plus `vg_uuid` and the configured target `lv_uuid`; a partial,
duplicate, malformed, missing, additional or changed identity refuses attach
before activation. Configuration order does not affect the PV set. The pins are
part of the trusted attachment identity, so grow and detach reject a changed or
newly omitted table before mutation. Only attach reads the read-only LVM report;
recovery does not run a new one. Recovery, and a detach that consumes a
pre-activation intent, check the identity persisted from attach's report
against the recorded pins, and the live NBD geometry and device-mapper names,
UUIDs and dependencies against that identity. After activation, recovery checks
the live mappings against the mapping proof recorded after the pinned
activation. Production configurations must provide this table. Omission
remains a compatibility mode and does not independently authenticate the
discovered LVM metadata.

Read-only LVM reporting is lockless and is not a promise that LVM leaves host
hint files untouched. The attach lock does not coordinate other privileged
tools or udev activation triggered by NBD connection. Device identity and
metadata can change after an observation; neither external root races nor
automatic udev activation are made safe by the UUID pins. Qualify the host's
activation policy separately. The provisioning guide creates the volume
group with LVM's autoactivation property off, so that LVM's event activation
skips it ([why](getting-started/first-volume.md#1-provision-and-record-the-layout));
a volume group created another way keeps the property it was given.

Failed-attach rollback uses the same preflight identities before any mount or
VG teardown, and limits VG deactivation to the validated UUID and devices.
An unexpected mapping UUID, or upper layers appearing before the helper
attempted verified activation, stops cleanup and retains the record.
A helper failure does not grant ownership of an unverified mapping.

After activation and before mounting, attach runs a bounded, uncached
`blkid --probe` on the selected LV. It requires XFS and, when configured,
the exact `fs_uuid`. A missing pinned UUID, unexpected filesystem type,
failed probe or ambiguous response refuses mount before filesystem recovery,
sentinel creation or the read/write probe can run. Backend and recorded
mapping identities are checked before and after the block probe and again
before mount. The existing post-mount identity checks remain in place.
Omitting `fs_uuid` checks the filesystem type without independently pinning
its identity. This check occurs after LVM activation. A failure before the
complete mapping proof is published leaves only the narrower recovery intent,
which permits deactivation but never permits mounting the selected LV.

A cleanup command can fail after its effect took place. On any failure, keep
the original attach record and investigate the reported condition. Re-running
the same recovery command observes the remaining layers and resumes cleanup;
it does not repeat an already completed unmount or VG deactivation. Successful
cleanup removes the record only after the backend is absent and the mount,
VG mappings, and NBD users are all gone. A further invocation reports that no
trusted attachment remains. Do not remove a retained record to bypass refusal.

## Checking storage before each workload start

Run the repeatable gate as root, using the same host mount namespace and
root-controlled configuration as attach:

```sh
maki-attach verify --volume pg --config /etc/maki/attach/pg.toml --plan
maki-attach verify --volume pg --config /etc/maki/attach/pg.toml
```

`--plan` prints the required checks only. It does not read the configuration
or inspect a live attachment, and its successful exit is not verification
evidence. Use the second command, without `--plan`, for a workload start gate.
The helper must run with root privileges; an ordinary `User=postgres` service
cannot access the trusted attach lock and record merely by adding an
`ExecStartPre` command. Arrange the privileged gate explicitly in the workload's
service configuration, and refuse workload startup when it fails.

Execution requires both `volume_uuid` and `fs_uuid` in the configuration.
Pin `fs_uuid` from independently verified filesystem identity; the gate never
learns or updates that pin. It accepts only `--volume`, `--config` and `--plan`;
identity overrides such as `--uuid`, `--fs-uuid`, `--mountpoint`, and
`--nbd-device` are rejected. The `--fs-uuid` override is accepted by
`attach` and `grow`, which verify the filesystem identity. `detach`,
`cleanup`, and `recover` reject this override.

The gate opens the existing root-controlled state directory and attach lock
without creating them. Under that lock it opens the configuration through
verified directory descriptors and refuses symlinks, untrusted ownership,
group/other write access, shared config files, or oversized content. The
configuration's attachment identity and optional fixed NBD device must match
the existing record. A missing record or persisted mapping proof fails closed.

Success requires the recorded backend identifier to remain connected, every
persisted mapping identity and dependency to match, and the expected complete
XFS filesystem to be mounted read/write in the caller's namespace. Missing,
stacked, subtree, or additional mounts of recorded devices refuse the gate.
Any nested mount below the configured root is also rejected, including a
foreign filesystem hiding a database data directory. A similarly named sibling
path is unrelated; when the configured root is `/`, every other mount is nested.
The filesystem probe reads an already opened and device-verified LV descriptor
with uncached `blkid --probe`, then checks the configured XFS UUID. The bounded
sentinel read uses held descriptors, refuses links and non-regular files, and
checks the mounted device. It opens with `O_NOATIME` and drops only that flag
when the kernel refuses it (a workload-owned file in a unit without
CAP_FOWNER); the attach mount's `noatime` option keeps access times unchanged
then too. A refused permission (EACCES) is never retried: in a unit whose
bounding set drops both CAP_DAC_READ_SEARCH and CAP_DAC_OVERRIDE, the mode
bits must let root read and search the volume root and read the sentinel
([unit requirements](operations.md#privileged-helper)). Backend and mapping
identity are checked again after both potentially blocking reads.

Both of those reads go through the volume's daemon, which can stall, so the
gate holds the host-wide attach lock only while it reads the record and makes
its first observation, lets go of it for the filesystem probe, the sentinel
read and the observation between them, and takes it again, in turn behind
the helpers that queued meanwhile, for its last observation. That observation
must find the same record and the same mount: a detach, cleanup or recovery
of the volume meanwhile retires the record or takes the mount away, and
attaching the volume again writes a record with a new connection identifier,
so each of them refuses the gate. A detach or cleanup of the same volume run
by hand during those reads no longer waits for the gate: it can find the
filesystem or the LV still open and fail, as it does when the workload holds
them, and keeps the record for a later run. The packaged units stop the
workload, and with it its gate, before they detach.

Verification does not initialize a sentinel, run a write probe, repair storage,
change the attach record, or start a database. A configured first-attach
`init_sentinel` option does not change that behavior. Existing records lacking
the post-activation proof remain insufficient, including records that contain
only a pre-activation recovery intent. A successful result is a current storage
check, not proof of database recovery, successful future writes, other
namespaces, or continued availability after the command exits. Separate WAL,
temporary-file, or log locations outside the configured root are not covered.
The subprocess probe has an internal bound, but waiting for the attach lock has
no internal deadline and a kernel filesystem read can still hang after backend
failure; the gate does not promise an overall completion deadline.
Because the gate is based on kernel identity and topology, it can still pass
immediately after nbdkit dies while the kernel NBD connection remains present.
Treat daemon supervision and an application I/O/health check as separate gates.

## Packaged workload lifecycle

Install the workload drop-in from
`packaging/examples/maki-workload.service.d/10-maki.conf`, adapt its volume and
service names, enable the workload, and enable
`maki-workload@<volume>.target`. Enable the target instead of the daemon or
attach units directly. The target requires attachment, and each registered
workload binds to that attachment, belongs to the target, conflicts with
recovery, and runs the privileged read-only verify gate before every start.

A daemon failure triggers `maki-recover@<volume>.service`. Its conflict and
ordering first stop registered workloads, the attach unit, and the daemon. It
then runs convergent cleanup. `OnSuccess=` starts a fresh lifecycle only after
cleanup succeeds; a cleanup failure leaves the workload stopped. Retry loops
are bounded by the daemon start limit and the recovery job timeout. The target
stop path queues daemon shutdown only after attach cleanup succeeds. A failed,
timed-out or killed cleanup preserves the daemon and the remaining attachment;
follow [failed planned-stop recovery](operations.md#retry-a-failed-planned-stop).
The daemon is not directly part of the target's stop propagation.

A target restart can retain the daemon while restarting the attachment and
workloads. For a full daemon/configuration/credential restart, stop the target,
wait for all units to be inactive, then start it. Explicit daemon stops and
host shutdown are separate from this planned-stop success gate.

The daemon unit allows three starts in five minutes (`StartLimitBurst=3`,
`StartLimitIntervalSec=300`). Once a crash loop reaches that limit, systemd
refuses every further start of `maki@<volume>.service`, including the one the
recovery unit's `OnSuccess=` requests and a manual `systemctl start`, until the
interval has passed or the failed state is cleared. After fixing the cause,
clear it for the whole lifecycle and start the target again:

```sh
systemctl reset-failed 'maki*@<volume>.*'
systemctl start maki-workload@<volume>.target
```

Keep the glob quoted. `systemctl` matches a glob only against loaded units, so
the command covers the daemon, attach, recovery and target units of that one
volume and skips any that are not loaded. A literal name of a unit that is not
loaded fails the command instead.

The graph controls only workloads registered in the target. Disable other
supervisors and Docker restart policies that could start the application
outside it. A host remount is not assumed to update an existing Docker bind
mount; stop and recreate the container, then report workload start success only
after database recovery and health checks complete.

On a disposable Debian 12 GCE host, actual systemd transactions stopped a
fixture workload, ran attach stop and recovery cleanup, and started new daemon
and workload processes (`43687` to `43714`, and `43692` to `43719`). Cleanup
failure did not restart the workload, and a per-start verify failure produced
zero workload `ExecStart` calls. A separate Docker/XFS/SQLite run observed
default `rprivate` propagation, different container IDs and creation times,
SQLite rows advancing from one to two with `integrity_check=ok`, and zero
container starts on a plain directory.

Those packaged lifecycle runs used fixture daemon/attach/verify steps and
loop-backed XFS. A later `8bf0e94` campaign combined actual Maki nbdkit, kernel
NBD, pinned single-PV LVM/XFS, trusted attach/verify/cleanup, and two distinct
default-`rprivate` Docker containers around one nbdkit `SIGKILL`.

Revision `448c0b2` then ran the installed packaged systemd graph over that real
stack on a disposable Debian 12 GCE host. Two automatic daemon `SIGKILL`
recoveries recreated the daemon, attachment, and container while advancing an
external fsynced SQLite ledger from 16 to 32 and 48 rows. During a third crash,
a root process held an open LV descriptor. Cleanup refused the open mapping,
kept the NBD connection and trusted record, removed the workload container, and
did not advance the ledger. Closing the descriptor and explicitly retrying the
recovery unit rebuilt the graph and reached 64 rows. An independent container
matched the complete ledger with `integrity_check=ok`.

For planned shutdown, the qualification workload had closed its database before
an explicit drain. Stopping the target then stopped the workload, ran attach
cleanup, and stopped the daemon. The target's own stop job can finish while
dependent service stop jobs are still deactivating, so the harness waited for
the workload, attach, daemon, and target units to report `inactive` before the
offline check and residual-state assertions.

## Remaining recovery limits

- A pre-activation intent permits only exact, mount-free mapping cleanup. Any
  foreign UUID, changed device number or geometry, changed partition set,
  unexpected holder, mounted upper layer, unreadable observation, or replaced
  backend stops cleanup and preserves the record. Older records without either
  a proof or intent still require independently verified manual recovery when
  an upper layer remains active.
- The attach lock serializes Maki helper operations. It does not coordinate
  manual LVM, mount, or NBD changes made by other privileged processes. Stop
  those operations before cleanup; namespace and concurrent root intervention
  are outside the helper's ownership guarantee.
- Foreign, partial-mapping, and most command-failure cleanup cases use
  production metadata observers with synthetic kernel metadata and injected
  outcomes. The actual single-target nbdkit-death and open-target refusal paths
  passed the installed packaged systemd, kernel NBD/LVM/XFS, and Docker ACK
  campaign above. Multi-mapping fallback, foreign-device replacement,
  whole-VM or physical power loss on this database topology, long-duration
  repetition, and a production topology remain separate qualification gates.
