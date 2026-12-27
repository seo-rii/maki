# Operations

This guide covers volume lifecycle, nbdkit integration, privilege separation,
control commands, and recovery. Commands that attach block devices, modify LVM,
mount filesystems, or grow filesystems require an isolated Linux target and
appropriate privileges.

The repository includes a guarded, destructive-target-restricted procedure in
[Privileged Linux validation](qualification/privileged-linux-validation.md).

## Volume compatibility before upgrade

New volumes use superblock envelope v2 with two required durable-proof files.
Older binaries reject v2. This build refuses writable recovery of legacy v1
before changing recovery metadata, although it may acquire/create the advisory
lock first. Read-only checks support v1 with a warning; they cannot certify
history whose durable horizon is missing.

Read [durable recovery and migration](durable-recovery.md) before replacing an
existing installation. There is no automatic in-place format upgrade. Preserve
an untouched source, old software and provider/key material, then use an
isolated recovery copy and verified logical/DB-native transfer to a fresh v2
volume. Copy backing files with `cp --reflink=never`: a reflink copy shares
extents with the source, which voids Maki's space reservation for both
([backing store](deployment/support-matrix.md#backing-store-below-maki)). Do
not remove proofs or change format bytes to bypass a refusal. The crypto
context's `format_version` is unchanged by the envelope version.

## Prerequisites

Install the package for your host and load the kernel's `nbd` module. Both
packages install the plugin at `/usr/lib/maki/maki-nbdkit.so` and use the
same configuration paths and systemd unit names.

| Host | Package manager | Server used by `maki@.service` | Check installed versions |
|---|---|---|---|
| [Debian 12](getting-started/installation-debian.md) | `apt` | `nbdkit` at `/usr/bin/nbdkit` | `dpkg-query -W maki nbdkit` |
| [RHEL 9 and related EL9 distributions](getting-started/installation-rhel.md) | `dnf` | `nbdkit-server` at `/usr/sbin/nbdkit` | `rpm -q maki nbdkit-server` |

On EL9, the RPM conflicts with the `nbdkit` metapackage and
`nbdkit-selinux`. If systemd cannot execute nbdkit, check the
[SELinux labels and audit log](getting-started/installation-rhel.md#selinux).
For manual LVM inspection, pass `--devices` with the verified NBD device.
Leave it out of the host's [devices file](getting-started/installation-rhel.md#the-lvm-devices-file).

Privileged attachment needs no NBD client package. The helper validates
`/dev/nbdN` as the configured block path, negotiates with the volume daemon's
socket itself (fixed-newstyle `NBD_OPT_GO` for the default export) and connects
and disconnects the kernel device with generic-netlink requests to the `nbd`
family, which needs a kernel whose `nbd` module has the netlink interface and
the backend identifier (SPEC §6). It refuses an export that does not advertise
FLUSH and FUA, before the kernel sees the socket. Two answers to a connect
mean "busy" and are retried every 100 ms, for up to 5 s from the first of them
and only while the device still shows no connection:

- the kernel's, while something has the unconnected device open (udev probes a
  device right after a disconnect). The helper sends its next request on the
  connection it has already negotiated, and negotiates a fresh one only when
  that connection has been closed or shut down;
- the daemon's, while its export is not available. The daemon serves one
  connection at a time and closes one a moment after its peer did, so a
  handshake right after a disconnect can be refused (`NBD_REP_ERR_UNKNOWN`).
  A server without a default export answers the same: when the 5 s are over,
  the refusal names both, and the daemon's own log says whether it refused a
  second connection ("the volume serves one connection at a time, and one is
  open").

A device that stays busy to the end shows nothing in sysfs. When the attach
allocated it (no pinned `nbd_device`), the helper gives it up, logs a warning
and tries the next free device within the same step's time; a pinned device
fails the attach. After a disconnect, `maki-attach nbd-disconnect`, detach and
cleanup wait up to 15 s, looking every 100 ms, until the device no longer shows
the connection: the kernel keeps showing it until whatever held the device open
at the disconnect (a probe of an earlier event, a monitoring tool, multipathd,
an operator's `blkid`) has closed it. The disconnect's own change event comes
only when the connection goes; the udev probe it starts is what can make a
connect right after it busy. If the device still shows the connection at the
end, `nbd-disconnect` fails, and detach and cleanup keep the attachment record
and fail; run them again once nothing holds the device open. When they have to
wait, detach and cleanup let go of the attach lock for the wait, so other
volumes' helpers do not wait for this device, and take it again before they
retire the record ([privileged helper](#privileged-helper)).

A new volume exports an empty device. Before its first `maki-attach attach`,
run `maki-attach provision --volume <volume>` once: it creates the PV, the
VG and the XFS data LV and records their identities in the attach
configuration ([provisioning the first volume](getting-started/first-volume.md));
the [quick start](getting-started/quickstart.md) runs the whole sequence
once.
Which hosts, backing stores and storage topologies are covered is listed in
the [support matrix](deployment/support-matrix.md).

## Build the plugin

Skip this step for a packaged installation. A source build needs Rust.
The plugin ABI test also needs `nbdkit-plugin-dev` on Debian or
[`nbdkit-devel` from CodeReady Linux Builder](getting-started/installation-rhel.md#repositories)
on EL9.

```bash
(
set -euo pipefail
plugin=$(cargo build --release --locked -p maki-nbdkit --message-format=json-render-diagnostics |
  python3 -c 'import json, sys
files = [path for event in map(json.loads, sys.stdin)
         if event.get("reason") == "compiler-artifact" and event["target"]["name"] == "maki_nbdkit"
         for path in event["filenames"] if path.endswith("/libmaki_nbdkit.so")]
if len(files) != 1: sys.exit("Expected one Linux plugin from this build")
print(files[0])')
nm -D --defined-only "$plugin" | grep -E '[[:space:]]T[[:space:]]plugin_init$'
)
```

The exported structure uses the validated nbdkit API-v2 prefix. FLUSH and
native FUA reach the engine, and the block-size callback advertises the
configured I/O limits. TRIM is available for new volumes explicitly created with
`--discard`; ordinary v2 volumes retain their existing behavior. Multi-connection
is disabled. See [space reclamation](space-reclamation.md) for format selection,
partial-unit behavior and checkpoint ordering. WRITE_ZEROES is native and
chunked to `nbd.maximum_io`, so a zero request of any length succeeds; on a
`--discard` volume whole units may be discarded when the client allows it.
Fast zero is advertised, and every fast zero request is refused with `ENOTSUP`
([why](space-reclamation.md)).

## Volume lifecycle

Initialize, inspect, and check a volume with the administrative CLI:

```bash
maki volume create /etc/maki/volumes/example.toml &&
  maki volume inspect /etc/maki/volumes/example.toml &&
  maki check /etc/maki/volumes/example.toml
```

`volume create` needs an empty backing root: it refuses a root whose `data/`,
`journal/` or `checkpoint/` directory still holds a file, because an earlier
volume's shards would otherwise be adopted and served by the new one, and a
root that still holds an earlier volume's `superblock.*`, `shard-catalog.*` or
`canary.*` (a stale key canary would otherwise fail the first attach as a key
mismatch). A leftover `volume.lock` is accepted.
The superblock copies are written last, once everything else is durable, and
the first one is written and synced under a temporary name (`superblock.next`)
and renamed into place, so a superblock file never holds anything but a
superblock. A creation interrupted before a superblock copy exists leaves a
root that is not a volume, and `volume create` refuses the files the
interrupted run left (in the layout directories, `shard-catalog.a`,
`superblock.next`) until the root is emptied. Once a copy exists, a
retried `volume create` reports `volume superblock already present`: the root
is a complete volume, except that a failed or killed creation may have left
that copy only in the page cache. The first attach makes both superblock copies
durable before it accepts writes; empty the root instead to start over.
A superblock file that holds no valid superblock is a third state. This
release does not produce it; an earlier one created the first copy before
writing it, so a creation it stopped there left an empty or partly written
`superblock.a`, and damage to both copies of a used volume looks the same.
`volume create` refuses such a root with both causes and never initializes it
again, and the daemon, `check` and `volume inspect` report `no valid
superblock`, followed by why each copy was rejected (`missing`, a wrong
length, `bad magic`, `bad checksum`, or an intact checksum over contents
this release refuses). Only if the volume was never attached, empty the root
and create it again; otherwise restore the root from a backup. Copies whose
checksum is intact but whose contents this release refuses (a geometry it no
longer accepts) are not damage, and a backup holds the same bytes: `volume
create` says so and refuses the root as well; open such a volume with the
release that created it.
A backing with a remote rollback witness is continued differently, without
emptying its root: see
[interrupted initial enrollment](rollback-protection.md#resume-interrupted-initial-enrollment).
A backing with a local witness is continued by running `volume create`
again, without emptying anything, wherever its creation stopped before the
volume's superblock was committed: before the witness anchor, or after it
while the volume inside the backing was being initialized. Until then the
daemon, `check` and `volume inspect` refuse it and name that command
([local rollback creation](rollback-protection.md#local-configuration-and-creation)).

`volume inspect` and `check`, including `check --deep`, require an existing
backing-root directory, and so does the daemon's attach. A missing root or
parent is rejected before constructing the backing, with its path and the
`backing.root` setting, and is not created by these commands. New paths
remain supported by `volume create`. On Linux, a root the user running them may not write, such
as one on a read-only mount, is opened read-only, and what the check then
reports means less ([checking a backing that cannot be written](#checking-a-backing-that-cannot-be-written)).

The first line of the inspect output, `configured name`, comes from the
configuration because the volume stores no name. The volume supplies
`uuid`, `provider`, `compatibility`, `key identity` (the key name the
volume was created with, quoted, or `none` for a volume a remote provider
created), `crypto format`, `created` (UTC, then the stored Unix seconds), the
geometry, `generation` and `metadata envelope`.

The inspect output includes `maximum units`, `maximum shards`, `full slot span
bytes`, `allocation map A/B bytes`, `discard map A/B bytes`, and `catalog A/B bytes`.
The discard-map estimate is zero for v2 and equals the allocation-map estimate
for v3. Use them as the
format-file baseline for a fully allocated volume. They do not include journal
or checkpoint headroom, filesystem metadata, copy-on-write overhead, or
database temporary files, and the command does not reserve disk space. Keep
the configured reserves and independently qualified operational margin beyond
the reported values.

`volume create` writes the initial superblock, catalog, and backing directories,
all owner-only (`0700` directories, `0600` files). The command must target an
empty, reviewed backing location, and the tree must end up owned by the daemon
user: `/var/lib/maki` is `root:maki 0750`, so create the volume directory for
the daemon and run the command as that user:

```bash
install -d -o maki -g maki -m 0700 /var/lib/maki/example
runuser -u maki -- maki volume create /etc/maki/volumes/example.toml
```

The backing filesystem must overwrite allocated blocks in place, or the
space reservation does not hold. A copy-on-write backing (btrfs with its
default copy-on-write data, ZFS) is unsupported. On btrfs, running
`chattr +C /var/lib/maki/example` between the two commands makes every backing
file created afterwards NOCOW; that configuration is not qualified
([copy-on-write filesystems](deployment/support-matrix.md#copy-on-write-filesystems)).

A `maki` command run as root creates every file and directory below an
existing backing root for the owner of the directory it creates it in, so a
root `volume create` into a volume directory created as above leaves the same
daemon-owned tree. A volume directory the command has to create itself is
root's, and so is everything in it: a root-owned `0700` tree is unreadable to
the daemon, which then fails to attach. `volume create` then warns with the
`chown -R maki:maki` to run before the first start. The offline commands below
follow the same rule. A root run that a crash interrupts can leave an empty
root-owned directory behind (or, on a filesystem without `O_TMPFILE`, an empty
root-owned file), which later runs open as it is; hand the tree back with
`chown -R maki:maki` after such a crash. In a remote rollback backing the
leftover of an interrupted takeover, restore or enrollment recovery is a
writer namespace directory: the daemon keeps attaching, and its namespace
cleanup reports that directory as one it may not open
([GC reports](remote-witness-service.md#retire-old-writer-namespaces)).

The packaged units derive every path from the systemd instance name, so with
them the instance, the file names and two configuration values must agree. For
instance `example`:

| Item | Required value |
|---|---|
| Volume configuration | `/etc/maki/volumes/example.toml` (`maki@example` reads it) |
| `volume.name` | `example`: the default control socket is `/run/maki-control/<volume.name>/control.sock`, and the unit only creates and permits `/run/maki-control/example` and `/run/maki/example` |
| `backing.root` | `/var/lib/maki/example`: `ProtectSystem=strict` leaves only that tree writable |
| Attach configuration | `/etc/maki/attach/example.toml` (`maki-attach@example` reads it and connects to `/run/maki/example/nbd.sock`) |
| Credential | `/etc/maki/secrets/example.token`, loaded as `crypto-token` |

A mismatch shows up as a daemon that cannot bind its control socket or open
its backing. Override paths only together with a matching service drop-in.

For a [sealed volume](configuration.md#sealed-metadata), stop the daemon
and run `maki check /etc/maki/volumes/example.toml --deep` with the offline
key accessible. Direct directory checks cannot open sealed metadata or a
[container](access-pattern-protection.md). A container is checked and
inspected [only while it is detached](access-pattern-protection.md#create-a-volume-in-a-container).
One written [at a steady pace](access-pattern-protection.md#write-at-a-steady-pace)
writes without anybody using it (one with `layout = "oblivious"` reads, too),
answers each FLUSH after a few intervals, and
logs `the container's writes missed their beat` when the interval is too short
for the machine.

For an ordinary v2/v3 directory, either command can check the volume.

```bash
maki-check /var/lib/maki/example
maki-check /var/lib/maki/example --deep
maki check /etc/maki/volumes/example.toml --deep
```

Without `--deep` the check covers the superblock, required v2 proof records,
shard catalog, allocation-map sizes, cataloged shard data-file sizes, and the
checkpoint state: at least one copy must decode, and a copy that does not
draws a warning. `--deep` additionally
reads the selected checkpoint state, the key canary, and every journal
segment as recovery would scan it, including the required horizon and its
exact record end (or the legacy advisory-mark policy). It reports the repairs
recovery would make and checks every allocated slot's stored structure and
checksums. A successful deep check
does not decrypt data, authenticate its ciphertext, establish freshness, or
prove filesystem or database consistency. Canary checking here validates its
stored structure, volume identity and reserved unit index; actual key
verification happens at attach. Combine these checks with provider authentication and application
recovery/backup verification before accepting recovered data.

`maki check` and `maki check --deep` also compare the configuration with the
volume, with the comparison attach makes before it loads any provider
credential or builds a provider transport: the geometry
(`volume.device_block_size`, `volume.crypto_unit_size`,
`volume.shard_logical_size`, `volume.max_virtual_size`,
`backing.slot_alignment`, `crypto.capabilities.max_ciphertext_size`),
`crypto.provider`, the key's name (`crypto.key.name`, stored as the volume's
key identity), `crypto.crypto_compatibility_id` and
`crypto.random_prefix_bytes`. Each setting that differs is an
`ERROR: configuration mismatch:` line with the configured value and the
volume's, and the check fails. These settings are fixed at creation: correct
the configuration to the volume's values. The values printed are sizes,
provider and credential names and compatibility ids, never key material. A
protected backing's `backing.rollback_protection.capacity` is compared when
the backing is opened: a mismatch stops the command before the check, with
both values. The check loads no provider credential and contacts no provider
(with a remote witness it loads the witness client's TLS identity, to ask the
authority), so attach alone finds a different key under the same name (the key
canary), a credential that is unavailable or does not fit the provider, a
provider that fails its self-test, endpoints that are unreachable or not
interchangeable, and the memory and swap checks. A valid configuration that
serves badly passes with a `warning:` line, which `maki volume create` prints
too and attach logs, each naming its key: an HTTP provider `timeout` under
600 ms ([remote HTTP mapping](configuration.md#remote-http-mapping)), a remote
transport `timeout` above 60 s, a remote provider's `crypto.batch.max_wait`
above 1 s, a `crypto.max_operation_time` that the `stall` policy does not
apply, and, with `bounded-error` and two or more endpoints, one not longer
than the transport `timeout` (twice it for a `retry_safe` WebSocket provider),
which can leave an unanswered call no time to fail over
([configuration](configuration.md#crypto)).
It also reports HTTP mapping keys that an operation never reads, such as an
`item_index_path` on a raw response whose unit echo is then not checked.
`maki-check <root>` reads no configuration and compares none. `maki volume
inspect` reports the stored geometry and crypto identity without running
the full configuration comparison. Opening the backing still checks its
capacity. A protected backing requires the configured
`backing.rollback_protection.capacity` to match.

For a container, the configured volume and journal must fit in the stored
space and file slots, even for inspection. If they fit, a different
`volume.max_virtual_size` still leaves inspect showing the stored size.
If they exceed capacity, inspect stops. When it can read the superblock
and the geometry differs, it reports the configuration mismatch, including
the configured and stored values.

`--deep` takes the volume lock and refuses to run while a daemon is attached.
On a backing root it can write it recreates a missing `volume.lock` (a restore
or copy can drop the empty file); run as root, it creates the file for the
owner of the backing root, so the daemon can still take the lock and nothing
has to be handed back unless a crash interrupted the run (above). On one it
cannot write it creates nothing ([below](#checking-a-backing-that-cannot-be-written)).

When checking a backing root directly, `maki-check` needs no segment size.
Three limits govern journal segments.

- The [configuration](../crates/maki-format/tests/review_r5_segment_limit.rs)
  accepts `journal_segment_size` up to 1 GiB. The optional
  `--journal-segment-size` flag accepts 1 byte through 1 GiB. Other values
  are invalid usage (status 2). No accepted value changes the verdict.
- A writer normally rolls to the next segment before exceeding its configured
  size. An empty segment can take one oversized record. Its 48-byte segment
  header, 32-byte record header and at most 16 MiB of payload still fit
  within 1 GiB.
- Recovery and the deep check use a separate
  [compatibility limit](../crates/maki-format/src/journal.rs) so older
  segments remain readable after the setting is lowered. For all valid
  configurations it is `4 × 1 GiB + 16 MiB + 48 + 32` bytes (4,311,744,592).
  The [length check](../crates/maki-core/tests/review_storage.rs) rejects
  larger files before reading their contents. At or below the limit the
  scanner still validates the header, records and durability evidence.

A deep check that runs to its end states one of four verdicts as an
`info: deep check verdict:` line, printed before any `warning:` and `ERROR:`
lines; the report ends with `check passed` or `check FAILED`. One that stops
early prints no verdict line: when the root holds no superblock file, the
volume lock is held, a read-only check finds `volume.lock` missing, the
superblock no longer loads or no checkpoint state copy is valid, the report
ends with its `ERROR:` lines and `check FAILED`, and one that cannot finish
reading (an I/O error, or a remote witness whose record changed meanwhile)
prints only an `error:` line on stderr. Both exit with status 1. The verdict
describes the volume: a
configuration mismatch (above) fails the check whatever the verdict says. A
check of a backing root it may not write states a fifth, `unproven`, in place
of `clean` and `recoverable` ([below](#checking-a-backing-that-cannot-be-written)).

| `deep check verdict:` | Meaning | Operator action |
|---|---|---|
| `clean` | Every allocated slot reads back, and every unlisted slot is a hole or holds a valid header for its unit over ciphertext that matches the header's checksum; ordinary replay of the journal is all the next attach does | None |
| `recoverable` | Some slot payloads are damaged, but each such unit has a validated journal record newer than the checkpoint, so recovery rewrites (or discards) the slot before the volume is exposed. The report lists them as `warning: slot: recoverable: …` and `check passed` | Attach normally; re-run the deep check afterwards and expect `clean` |
| `legacy` | No error was found, but the volume is in the superblock envelope v1 of an earlier release (the report's `warning: legacy v1 volume:` line), which every attach of this build refuses, writable or not, however intact it reads. A read-only check states it too, in place of `unproven` | Migrate it as [durable recovery](durable-recovery.md) describes; do not attach it or edit its version bytes |
| `unrecoverable` | A slot is damaged and no journal record can repair it (the unit reads EIO at runtime), or checkpoint, canary or journal metadata failed validation in a way attach refuses. These are `ERROR:` lines and `check FAILED` | Restore from backup or migrate the database; do not edit format bytes |

A key canary with no valid copy is reported as `key canary: absent` or, when
canary files exist but none validates, `key canary: copies exist but no copy
validates`. Attach binds a new canary on a volume that holds no data, and on a
volume with data only after an integrity-capable provider decrypts existing
ciphertext; without such a provider, or with no ciphertext left (every unit
trimmed), it refuses. The offline check does not know the provider, so it
reports a lost canary as an `ERROR:` only when the volume has history but no
ciphertext to probe, which every attach refuses; otherwise it is a `warning:`
that says what attach needs.

The check reads every slot the map lists and probes every slot it does not
list in an existing shard, exactly like the read path: a cleared slot is a
hole only if its header and ciphertext area are all zero. A non-zero header
that does not decode there is damage (EIO at runtime), and so is an all-zero
header over ciphertext bytes that are not all zero, such as a header sector
that reads back as zeros. A slot write that tore that way in a crash has a
journal record newer than the checkpoint and is reported as recoverable.
Each probe reads the slot's header and ciphertext area, not only its 64
header bytes, so a deep check reads nearly all of every shard file.

The raw slot reader and recovery see different states of the same volume:
the checker reports what is on disk, the verdict says what the next attach
will make of it.

Run offline checks only after the daemon or nbdkit process has released the
volume lock.

### Checking a backing that cannot be written

On Linux, `volume inspect`, `check`, `check --deep` and `maki-check` ask the
kernel first whether the user running them may write the backing root
directory: the answer is no on a read-only mount (a read-only bind mount
too), for a directory without write permission for that user, and for an
immutable directory. Where it may, they open the backing as they always did.
Where it may not, a plain backing is opened read-only, and nothing below the
root is created, written, synced or removed. Other platforms, which serve
development only, do not ask and open every root writable. `maki` asks
about `backing.root`, and `maki-check` about the root it is given.

For a plain backing only the root decides, in both directions (a local
rollback-protected backing, below, also asks about its witness directory, and
a remote one is read read-only on every root). A writable root whose files the
user may not write still fails ("Permission denied", or "Operation not
permitted" for an immutable file), so make the root unwritable too (or mount
the backing read-only) to check such a copy. Conversely, a root the user may
not write is checked read-only even when its files are writable (a `0500`
volume directory holding `0600` files): its deep verdict is `unproven`, and a
missing `volume.lock` is not recreated there. The deep check stops with
`volume lock: volume.lock is missing`.

A read-only check reads exactly what a writable one reads and finds the same
damage, but it proves less, and its report says so in a `warning: read-only
check:` line. Recovery rewrites and syncs everything it accepts, and repairs
what it must, before a writer resumes; through a read-only backing none of
that can happen, and what was read may exist only in the page cache (a failed
writeback, or a process that stopped before its sync, leaves bytes there that
the disk does not hold). Therefore:

- the deep verdict is `unproven` where a writable check would say `clean` or
  `recoverable` (`legacy` for an envelope-v1 volume, as a writable check
  says); an `ERROR:` still makes it `unrecoverable`;
- records newer than the checkpoint, which recovery would replay, and the
  journal repairs it would make (a torn tail to truncate, an unfinished
  segment to discard) are `warning:` lines, not `info:` lines;
- the deep check takes the volume lock shared, through a read-only
  descriptor. A writer is excluded as before (a daemon that starts during the
  check fails to take the lock, and the check refuses a volume a daemon
  holds), and other read-only checks are admitted. It cannot create a missing
  `volume.lock`, so without one it does not run and fails with `volume lock:
  volume.lock is missing`;
- the report still ends with `check passed` when nothing is wrong with what
  was read, and the exit status is the same as for a writable check: zero
  with `unproven`, so a script that gates on the exit status alone does not
  learn that the volume is `clean` (nor does it from a writable
  `recoverable` or from `legacy`); read the verdict line.

| `deep check verdict:` | Meaning | Operator action |
|---|---|---|
| `unproven` | Read-only check only: nothing that attach refuses was found in what was read, but none of it is shown to be on disk, and nothing recovery would replay or repair (the `warning:` lines) was done | Attach where the backing can be written, which recovers it, or check it there for a `clean` verdict |

`volume inspect` prints the same fields read-only, and the fast check reports
the same lines plus the warning.

A rollback-protected backing is read read-only too: with a local witness where
the user may not write its backing root or its witness directory, either of
them, and with a remote witness always. Opening one to write, as attach does,
rewrites and syncs its authenticated pages, manifest and format marker and
publishes the witness anchor again by creating a new record in the witness
directory and renaming it over the old one; with a remote witness it claims a
writer at the authority and copies the current state into a namespace of its
own, which a command that only reads must never do. A local backing whose two
directories can both be written is opened to write, as before. Where the
backing root can be written but the witness directory cannot, that open would
fail at the witness, when it takes the witness's lock or publishes the
anchor, before it writes a page, the manifest or the marker; it would already
have taken the root's lock, creating `rollback.lock` there if that file was
missing. Where the backing root cannot be written, the root decides as it
does for a plain backing: the pair is read read-only even when the files in
the root could be written. (A writable open would succeed there, for a `0500`
root holding `0600` files, and rewrite them, but could not recreate a missing
lock file or manifest slot.)
The read-only open makes the authentication attach makes before the command
reads the volume: the format marker, the manifest the witness selects (exact,
canonical, of the witness's generation), the sizes of its slot and of the
arena, and every committed page against its digest. A damaged page, a manifest
the witness does not select, a configured capacity that differs from the
stored one and an unfinished creation are refused, as attach refuses them. It
creates, writes, syncs and removes nothing below the backing root or in the
witness directory, and asks a remote authority only to inspect: no claim, no
namespace, no operation guard. It takes the locks that keep a writer out
shared, and never creates them: `rollback.lock` and the witness directory's
`witness.lock`, which a writer holds while the volume is attached, or with a
remote witness the root's `remote.operation.lock`, which attach (while it
opens the backing), takeover, restore and GC hold, and the current
namespace's `rollback.lock`, which its writer holds (`maki volume snapshot`
reads the volume it copies through this view too, and takes both shared). It
holds them before it reads anything in either directory, apart from a remote
root's format marker.
So, unlike on a plain backing, the fast check and `volume inspect` take a lock
too:

- `volume inspect`, `check` and `check --deep` all refuse a backing that a
  daemon or another writer holds (`… is held by another process`), and a
  missing lock file (`… is missing, and a read-only open cannot create it`).
  For a local backing root's `rollback.lock` and the witness directory's
  `witness.lock` the refusal adds that opening the backing where it can be
  written recreates the file, as attach does. Every operation that changes a
  remote root, its creation included, creates its `remote.operation.lock`,
  so a remote root without it is either the volume's live root with the file
  removed or a copy made by a tool that left lock files out, which nothing
  in the root tells apart; the refusal says so, that opening the live root
  to write recreates the file, and not to attach a copy or open it to write.
  No open recreates the `rollback.lock` of a remote root's current
  namespace: a writer creates it when it forks the namespace, before the
  authority names it, and attach forks a new namespace rather than open the
  current one. Its refusal says instead that the root is probably not the
  volume's live root but a copy of its current namespace, such as a
  snapshot destination, and not to attach it or open it to write (below).
  A writable open of a copy that holds the authority's current generation
  claims a writer and moves the volume onto the copy;
- a daemon that starts while one of them runs fails to take its lock, and
  other read-only checks are admitted;
- with a remote witness the authority's record is read again once both locks
  are held, and one that changed in between refuses the command;
- a configuration whose `backing.root` is a snapshot destination (the
  target of `maki volume snapshot`) is refused. While the authority still
  names the namespace the snapshot copied, the refusal is `… is missing, and
  a read-only open cannot create it`, with the warning above: the snapshot
  copies the current generation into a namespace of the same name without
  the `rollback.lock` that a writer's namespace holds, and `maki volume
  snapshot` with that configuration is refused the same way. Do not attach
  that configuration: attach opens the destination to write, which claims a
  writer at the authority and forks the current generation inside the
  snapshot directory, which then holds the volume. Attach, `check`, `volume
  inspect`, `volume snapshot`, `volume takeover` and `volume gc` with the
  volume's own configuration then refuse its own root as one that does not
  hold the authority's current generation;
  `maki volume restore` does not, since the root's `remote.enrollment`
  identifies it (a root without that binding, such as an activated root an
  older release wrote, is refused by restore too, and this way back is
  closed to it). To put the volume back on its own root, detach it, snapshot
  the copy (with a configuration that names it) into a new directory and
  restore that snapshot onto the volume's root
  ([snapshot, takeover and restore](remote-witness-service.md#snapshot-takeover-and-restore)):
  the volume keeps what was written on the copy. Once the volume has been
  opened to write again from its own root, the authority names a namespace
  the snapshot does not hold, and the refusal is `this backing root does not
  hold the remote authority's current generation …`.

Every read is authenticated again against the manifest that was read. A local
witness is read again before every operation, as a writer's operations read
it, and one that stops selecting what was read stops the command with an
error. A remote authority is asked again once the command has read
everything, before it reports (and by `check --deep` once more, before its
verdict), not before every operation: `volume inspect` and `check` send it
three inspections and `check --deep` four, however large the volume. A
command that fails once the view has read the record asks it again before it
reports the failure, too, also when the failure stopped the view (a page that
no longer authenticates). An authority that changed since the view was
opened fails the command (`the remote authority changed after the backing
was opened read-only`, or `… while the backing was opened read-only: run the
command again` when the open itself failed), and that is reported instead of
what the command read or of the failure it met. The command's log lines are
held back the same way: what it logs once the view is open (the store's
warnings about repairs recovery would make, such as `shard data file not
listed by the loaded catalog copy; adopting it`, or the view's own
`read-only rollback session stopped: …`) is written to stderr only once the
authority has answered that it still selects what was read, before the
report or the failure. When the authority does not confirm it (it changed,
answered so that the view stopped, or could not be asked), every line held
is dropped, including any warning about the connections to the authority, and
`warning: dropped N log lines held back since the volume was opened: …` says
how many before the error. A command that panics drops them too, and logs
how many. A command that succeeds writes every line it held, up to 16 MiB of
log text: lines beyond that are counted and not kept, and a warning says how
many. Asking at those points proves what asking before every operation
would: the view's locks keep every operation that changes the root out
while it reads, each read is authenticated, and the authority's record
never takes an earlier value again, so a record that is the same at the end
was the same throughout. The deep verdict is `unproven`, as for a plain
backing read read-only.

## Swap dependency checks

With `security.require_secure_swap_policy`, Linux attach accepts no swap,
RAM-only zram, or dm-crypt whose complete kernel dependency graph terminates
at independent physical devices. The same check applies to zram writeback.
Encrypted swap above NBD, including through partitions, LVM, or MD, is refused:
paging out Maki must not require Maki to serve that paging I/O.
The swap device must itself be the dm-crypt mapping. Swap on an LVM logical
volume above a LUKS physical volume, the "encrypted LVM" layout of the
Debian, Ubuntu and RHEL installers, is refused although everything below it
is encrypted, and so is any other device above dm-crypt. On such a host,
put swap on a dm-crypt mapping of its own (for example a separate partition
or logical volume opened with a random key in `/etc/crypttab`), use RAM-only
zram, or disable swap. Missing or
inconsistent sysfs metadata, cycles, and unproven virtual backing are refused.
"dm-crypt" means a cryptsetup mapping of an encrypting type (LUKS1, LUKS2,
plain, loop-AES, TrueCrypt/VeraCrypt, BitLocker, FileVault2): cryptsetup also
names integrity-only (`integritysetup`), dm-verity and helper devices
`CRYPT-…`, and those are refused. A mapping set up with `cipher_null` cannot
be distinguished in sysfs; do not use one for swap.
Keep swap and its dependency topology fixed while the attachment is running;
this is an attach-time check, not a watcher of privileged device changes.

## Hibernation

Suspend to disk writes all of memory to the hibernation image, Maki's locked
secret buffers and key material included. Maki does not check whether the
host can hibernate (SPEC §36): disable it on every host that runs a volume.
Boot with the kernel parameter `nohibernate` (`/sys/power/state` then no
longer lists `disk`), or mask systemd's hibernation targets:

```bash
systemctl mask hibernate.target hybrid-sleep.target suspend-then-hibernate.target
```

The kernel writes its hibernation image to a swap device, so a host whose
swap passes the [swap dependency checks](#swap-dependency-checks) writes no
plaintext image there; those checks run only with
`security.require_secure_swap_policy` and only at attach, and they do not
replace disabling hibernation.

## Key binding at first attach

The first attach of a freshly created volume binds the configured provider and
key to it: Maki encrypts a fixed canary and stores it as `canary.a`/`canary.b`
in the backing root. Every later attach decrypts the canary before the volume
is exposed, so a rotated key file, a different key name, or a different
provider type under the same compatibility identity refuses attach with
`key canary verification failed` or `crypto identity mismatch`. This is the
only wrong-key detection for `local-aes-xts`, which otherwise decrypts to
garbage without an error.

After verifying an existing canary, attach rewrites and syncs both copies and
the backing directory before accepting I/O. A readable copy may have survived
only in the page cache after an earlier sync failure. This adds metadata I/O
on attach, once per attach: with several endpoints, the endpoints after the
first one whose check succeeds, and the engine's own check, verify the copies
that check made durable without rewriting them. A failed sync refuses attach
and can be retried after correcting the backing error. A wrong key is rejected
before either copy is rewritten.

Consequences for operations:

- Attach a new volume once with the intended production key before handing it
  to a workload. If the wrong key was used on an empty volume, delete and
  recreate the volume rather than trying to re-bind it.
- With several endpoints, the first one in configuration order whose canary
  check succeeds establishes the canary, and the canary stays when a later
  endpoint then refuses the attach because it cannot decrypt it: a refused
  first attach still binds the first endpoint's key. That refusal names the
  endpoint that cannot decrypt the canary and adds `the key canary was
  established in this attach by endpoint "<name>"`. If the endpoint it names
  as establishing the canary is the misconfigured one, correcting it is not
  enough: delete and recreate the volume.
- Key rotation is a migration (new volume, copy data), not a config change.
- A remote endpoint that returns from an outage (its circuit opened) checks
  the canary again, with its self-test and, when a validated peer serves,
  the cross-endpoint check, before it takes a volume request; one that came
  back with another key is excluded until the daemon restarts, and with no
  endpoint left the volume's requests fail. A provider that changes its key
  while its circuit stays closed is caught only at the next attach, after
  writes it acknowledged under that key: change a provider's key only with
  the volume detached.
- A volume written before canaries existed is bound on its next attach after
  one existing unit is decrypted with an integrity-capable provider
  (`local-aes-gcm-siv`, or a remote provider declaring integrity); damaged
  slots, which read EIO, are passed over for the first one that reads, with a
  warning counting them. Such a
  volume cannot be attached with `local-aes-xts` until it has a canary.

## Run nbdkit

Use a dedicated socket and one daemon per volume:

```bash
nbdkit --foreground \
  -U /run/maki/example/nbd.sock \
  /usr/lib/maki/maki-nbdkit.so \
  config=/etc/maki/volumes/example.toml
```

Always pass `-U`: started without it, nbdkit listens on TCP port 10809 on
every interface, where any host that reaches the port could read and write
the volume's plaintext. The plugin refuses to start, before recovery and
READY, when any listener is not a Unix pathname socket (`-p`, `-i`,
`--vsock`, or a TCP listener handed over by socket activation).

The plugin creates its Tokio runtime after nbdkit forks. Run it in the foreground,
including under systemd, and retain stderr in the service journal: attach and
unload failures are reported there. Background daemonization is not a qualified
logging mode. Clean shutdown closes I/O admission, waits for admitted operations,
flushes the engine, checkpoints durable state, and releases the volume lock.

After stopping workloads and unmounting their filesystems, use `maki drain` to
obtain an explicit durability acknowledgement before stopping nbdkit. The
plugin's unload callback cannot return an error to nbdkit; a zero process exit
status alone does not acknowledge a successful drain. The packaged service's
stop path is not a substitute for this administrative check. A drained daemon
refuses reads as well, which limits how a kernel attachment that is still
connected can be detached; see the [privileged helper](#privileged-helper).

### Logging

The plugin installs a `tracing` subscriber that writes to stderr as soon as
nbdkit has parsed its configuration, so every runtime event the engine,
store, control server and providers emit reaches nbdkit's log and, under the
packaged unit, the service journal. Without it these events would be
silently dropped; startup and unload failures were already printed directly.
The `maki` and `maki-check` binaries install the same subscriber, so an
offline check shows the repairs the store made at open. The privileged
helper `maki-attach` installs an equivalent one (from `maki-privileged`, which
links no crypto crate): every executed step is logged at `INFO` and every
halted rollback at `ERROR`/`WARN` ("rollback halted…", "keeping the attach
record"), and it reaches `journalctl -u maki-attach@<volume>.service`.

Events that matter operationally:

| Level | Event |
|---|---|
| `ERROR` | control socket server stopped; shutdown during unload failed; panic caught at the NBD boundary (at most one line a second, counting the ones suppressed) or at an nbdkit callback boundary (naming the callback), each with the panic's message and counted in `maki_panics_caught_total`; `maki-attach` rollback halted (attach record kept) |
| `WARN` | checkpoint worker: journal sync failed / checkpoint failed; requested checkpoint failed; drain failed (I/O admission stays closed); drain still waiting for admitted operations (every 10 s); control socket cleanup failed; rollback session stopped; endpoint quarantined at attach; key probe of a volume without a canary skipped damaged slots; allocation map repaired from slot headers; a slot served although its allocation copies do not list it (once per unit, with its shard, until a checkpoint lists it); adopted or truncated shard data file; journal recovery removed an unfinished final segment or truncated a torn tail (segment, old and new length); recovery rewrote a missing or invalid superblock copy from the other one; swap policy findings; automatic remote namespace GC did not complete, or kept namespaces it could not examine or could not finish retiring |
| `INFO` | default threshold; lifecycle milestones; `journal recovery complete` after every recovery, which each attach runs (checkpoint and durable-proof sequence before, checkpoint after, durable sequence, segments scanned and removed, records replayed, repairs applied) |
| `DEBUG` | free-space query failures after the first (the first failure after a query that answered is a `WARN` naming the error, unless the rollback session stopped, which is logged once as its own `WARN`), control session lifecycle |

`MAKI_LOG` selects the threshold with comma-separated
`tracing_subscriber::EnvFilter` directives, for example `MAKI_LOG=warn` or
`MAKI_LOG=info,maki_core=debug`. Each directive names its level: either a
level alone (`off`, `error`, `warn`, `info`, `debug` or `trace`, in any case)
or a target or span selector followed by `=<level>` (`maki_core::engine=debug`,
`[name]=trace`). EnvFilter itself would read a word without a level, such as
the misspelt `warning` or `err` or a bare `maki_core`, as a target enabled at
`trace` and turn every other target off, ERROR included, so Maki refuses it.
Unset or empty values mean `info`; so do invalid ones, and the process then
logs one `WARN` line, `MAKI_LOG is not a valid filter`, with a fixed reason
and the 1-based directive index when available. Selector values and detailed
parser errors are omitted because they can contain user data. A list without
a level alone logs only the targets it names:
`MAKI_LOG=maki_core=debug` hides the plugin's own `maki_nbdkit` errors, so
give the rest a threshold too, as in `info,maki_core=debug`. Set it through a
drop-in on the packaged unit:

```ini
[Service]
Environment=MAKI_LOG=info,maki_core::engine=debug
```

Lines carry the level, the target module and structured fields such as the
volume, operation and error class. Keys, plaintext, credentials and request
payloads are never passed to a log macro; `SecretBuffer` redacts itself.
Dependencies that would print payloads or credentials at trace level
(`tungstenite`, `tokio_tungstenite`, `reqwest`) are capped at `debug`, even
under `MAKI_LOG=trace` or a directive that names them
([observability](observability.md#logs)). The `tungstenite::protocol` subtree
is capped at `info` because its debug output also includes the peer's close
reason and reply frame. WebSocket handshake debug diagnostics remain available.
Read the journal with `journalctl -u maki@<volume>.service`.

## Rootless userspace smoke test

This optional test needs `nbdinfo` and `nbdcopy` (`libnbd-bin` on Debian,
`libnbd` on EL9), fio with its NBD engine, and nbdkit's `nbd` plugin and
`offset` filter. On EL9, check `dnf provides '*/nbdkit-nbd-plugin.so'`
and `dnf provides '*/nbdkit-offset-filter.so'` for the individual packages.
Make sure `/usr/sbin` is on the test user's `PATH`.

Use a disposable export at least 8 MiB in size. This test overwrites its first
8 MiB. The readback uses the nbdkit offset filter to copy exactly that range:

```bash
(
set -euo pipefail
uri='nbd+unix:///?socket=/run/maki/example/nbd.sock'
test_dir="$(mktemp -d)"

nbdinfo "$uri"
dd if=/dev/urandom of="$test_dir/source.bin" bs=1M count=8 status=none
nbdcopy --flush --synchronous "$test_dir/source.bin" "$uri"
export test_dir
nbdkit -r -U - --filter=offset nbd "$uri" range=8M \
  --run 'nbdcopy --synchronous "$uri" "$test_dir/roundtrip.bin"'
cmp "$test_dir/source.bin" "$test_dir/roundtrip.bin"

fio --name=maki-nbd-verify \
  --ioengine=nbd --uri="$uri" \
  --rw=write --bs=4k --size=8M --iodepth=1 --fsync=32 \
  --verify=crc32c --do_verify=1 --verify_fatal=1 \
  --verify_state_save=0
)
```

This covers Maki through nbdkit and libnbd without a kernel device. It does not
qualify `/dev/nbd`, LVM, XFS, or raw-device durability.

## Control plane

The data plane binds the per-volume control socket while attaching, at
`control.socket` or by default `/run/maki-control/<volume>/control.sock`, with mode
0660 and the group named by `control.group` (`maki-admin` in the packaged
example configuration; `sysusers.d` makes `maki` a member so the unprivileged daemon can apply
it). A socket that cannot be bound fails attach: a daemon without its control
socket is not operable. Rootless runs must therefore set `control.socket` to a
writable path. An address with a live listener, including a full connection
backlog, is refused instead of replaced. Stale sockets can be reclaimed; any
other file at the address (a regular file, a symlink, a directory) is refused
and left untouched, so a mistyped `control.socket` cannot overwrite volume
data. Concurrent publishers serialize the address check and publication. Clean
detach removes only the socket inode owned by that listener, so an older
daemon cannot remove a successor that reused its pathname. Both steps take a
`flock` on the socket's directory, which any process that can open that
directory can hold. Each waits at most 5 s for it: an attach whose wait ends
fails with "control socket directory ... is locked by another process", and a
detach whose wait ends leaves the socket in place (logged as a warning) for
the next attach to reclaim as a stale one. The packaged per-volume directory
admits only the daemon user; a custom `control.socket` in a directory other
users can read lets them cause these failures.

The packaged `/run/maki-control` directory is `root:maki-admin` 0750; its
per-volume children are `maki:maki` 0711. This lets administrators traverse
the control path while `/run/maki` (`root:maki` 0750) restricts access to NBD.
The daemon keeps `Group=maki`. Set `control.group = "maki-admin"` to apply the
administrative socket group; omitting it retains the daemon's socket group.
NBD isolation relies on the restricted ancestor: nbdkit resets its own umask,
so a service `UMask` is not a socket-mode guarantee.
[nbdkit plugin manual](https://libguestfs.org/nbdkit-plugin.3.html#UMASK)

The unprivileged control socket uses one JSON object per line for requests and
responses. Each payload can be up to 64 KiB, excluding its terminating newline.
Writers send a newline after each object. A reader also accepts a complete
final object when the peer closes its write side immediately after the JSON.
An empty end of stream closes the session. Incomplete JSON at end of stream
produces a parse error.

The `maki` CLI exposes the supported operations:

```bash
maki status /etc/maki/volumes/example.toml
maki metrics /etc/maki/volumes/example.toml
maki checkpoint /etc/maki/volumes/example.toml
maki drain /etc/maki/volumes/example.toml
maki reload /etc/maki/volumes/example.toml cache --max-bytes 256MiB
maki reload /etc/maki/volumes/example.toml cache --max-bytes 256MiB --ttl 1s
```

The control commands read the configured socket path and skip attach-time
validation. The full file must still parse as a Maki configuration. If an edit
prevents parsing, use `--socket` to reach the running daemon directly. The
packaged configuration is readable only by root and group `maki`, so members
of `maki-admin` also use this form.

```bash
maki status --socket /run/maki-control/example/control.sock
maki drain --socket /run/maki-control/example/control.sock
maki reload --socket /run/maki-control/example/control.sock cache --max-bytes 256MiB
```

Each command prints the daemon's JSON answer on stdout. A request the daemon
refuses (`"ok": false`) exits 1 and also prints `error: <command>: daemon
refused: <reason>` on stderr, so a caller that discards stdout, or a journal
that keeps only stderr, still has the reason. A command with no answer within
its timeout exits 1 with `error: <command>: no response from <socket> ...`:
the outcome is unknown, so read `status` before repeating it.

`drain` permanently closes admission to reads, writes, flushes, checkpoints,
and reloads for that attachment. It waits for already admitted operations,
including writes still waiting for encryption, then flushes and checkpoints.
Success returns `checkpoint_sequence`; repeated drains return the same
acknowledgement. `status` and `metrics` remain available, and the daemon retains
the volume lock until shutdown. Reattach to resume I/O.

The reads it refuses include the ones LVM makes on the exported PV, so after a
drain `vgchange -an` can no longer read the VG's metadata from the device. The
[privileged helper](#privileged-helper) section says what that leaves of
detach and cleanup.

`status` includes `io_state` (`running`, `draining`, `failed`, or `drained`),
`drain_error`, and `io_active_callbacks`, the number of unfinished operations
admitted by the gate. This includes NBD callbacks and control requests for
checkpoint and cache reload. The wait has no bound: an operation blocked in
the provider (under `availability_policy = "stall"`) or in storage keeps
`maki drain` and `systemctl stop` waiting. A drain that has to wait logs
`drain waiting for <n> admitted operation(s)` at `INFO` and then, every
10 s while it still waits, `drain still waiting for <n> admitted operation(s)
after <s> s` at `WARN`. A delayed timer reports the current count and elapsed
time once. A failed drain returns an error to the CLI, preserves the engine
and volume lock, and keeps admission closed. Correct the storage failure and
retry `maki drain` while the process is still alive. A timeout is not an
acknowledgement: inspect status and retry. If the process exits after a failed
drain, its unload error is logged; the next attach performs recovery. Do not
treat process cleanup or socket removal as proof that the failed barrier
succeeded.

`reload cache` takes a new size with `--max-bytes`, between one crypto unit
(`volume.crypto_unit_size`) and the
device size, written as `cache.max_bytes` is (a byte count such as
`268435456`, or one with a `B`, `KiB`, `MiB`, `GiB` or `TiB` suffix such as
`256MiB`), a new TTL with `--ttl`, or both; omitting either keeps its
current value. A size outside that range is refused (not silently
accepted),
also on a volume smaller than its configured `cache.max_bytes`, which startup
accepts: change only the TTL there. Everything is refused on a daemon running with
`cache.mode = "off"`. `--ttl` uses the configuration duration syntax and
must be positive. The daemon
validates the complete payload before applying size and TTL together. Invalid
TTL and unknown fields leave both settings unchanged.

Attach, detach, mount, unmount, NBD, and growth verbs are deliberately absent
from the control socket.

## Data-plane readiness

The packaged data-plane service uses `Type=notify`. The native plugin opens
the configured volume in nbdkit's `after_fork` callback, before the first NBD
client, and sends `READY=1` after recovery, the configured provider checks, and
control socket binding succeed. `maki-attach@` therefore waits for this initial
data-plane readiness through its existing `BindsTo=` and `After=` ordering.
An initialization or notification failure fails startup. After a
notification failure the plugin first shuts the opened volume down as a detach
does, which releases a remote witness session and removes the control socket,
so the next start needs no takeover unless that release itself failed. The
initial deadline is 180 seconds. During journal recovery, completed scan,
repair and replay work can send `EXTEND_TIMEOUT_USEC=180000000`, at most once
every 30 seconds, and so can the tables of a container
(`[backing.container]`), read before that. There
is no timer sending extensions while an operation is blocked; without further
progress the last granted deadline expires. Provider verification receives no
unconditional heartbeat either. While a remote provider's endpoints are probed
at attach, each probe request that ends, answered or failed, and each request
of the cross-endpoint check that follows sends the same extension with
`STATUS=Probing crypto endpoints`, under the same 30-second limit. Each such
request ends within the transport's `timeout` (twice that over WebSocket,
where a `retry_safe` provider sends a request once more when the connection
an earlier request opened is lost under it) and the probes
make a bounded number of them, so an outage extends the deadline only while
they run, and the deadline expires during them only when no request ends for
about 150 seconds. Within a probe the longest such time is one request
after the `retry.initial_delay` that precedes an attempt, so twice the
WebSocket `timeout`, or another transport's `timeout`, plus that delay above
about 150 seconds allows it. The engine's self-test after the probes, which
goes through the dispatcher and under `stall` waits for an endpoint, sends
none. Qualify startup and recovery time for the selected
journal size, storage and provider, including a single slow operation that
cannot report progress within the deadline.

The packaged foreground process is the notification sender. A failed progress
notification prevents `READY=1`, even if subsequent recovery completes, and no
later extension is sent. It is logged when it happens, as "startup progress
notification failed Ns into startup:" followed by the operating-system error
(a full receiver queue, a refused connection and a missing socket read
differently), and the refused readiness repeats that text. The
notifications do not persist a replay checkpoint across process termination or OOM;
repeated interrupted recovery still needs the target-profile campaign. Manual
runs without `NOTIFY_SOCKET` initialize before accepting clients without sending
service notifications.

A volume in a container that is written
[at a steady pace](access-pattern-protection.md#write-at-a-steady-pace) also
extends its stop. Its last checkpoint can take minutes, so every commit that
carries something sends the same extension while the daemon stops, with
`STATUS=Writing volume data` and under the same 30-second limit. No other stop
is extended. If one cannot be sent, "stop progress notification failed" is logged;
systemd then kills the daemon at its deadline, and the next start recovers
what was not checkpointed from the journal. Raise `WAIT_SECONDS` in the
[stop procedure](#privileged-helper) for such a volume.

This notification does not certify XFS attachment, database recovery, or
continued health. Mount readiness still requires successful attach, and every
workload start needs the fresh [storage identity gate](storage-recovery.md#checking-storage-before-each-workload-start).
The lifecycle follows nbdkit's [after-fork callback contract](https://libguestfs.org/nbdkit-plugin.3.html#Callback-lifecycle)
and systemd's [notification protocol](https://github.com/systemd/systemd/blob/v252/man/sd_notify.xml#L370).

## Privileged helper

`maki-attach` reads its parameters from the root-owned
`/etc/maki/attach/<volume>.toml` (template:
[`packaging/examples/attach.toml`](../packaging/examples/attach.toml)): the Maki
volume UUID, the mountpoint, VG and LV names, an optional pinned NBD device and
an optional expected XFS UUID. The production profile also provides the complete
PV UUID set, VG UUID and configured target-LV UUID in `[lvm_identity]`.
Every executing verb (attach, detach, cleanup, recover, grow, verify, and
the `recover-failed-start` hook) reads this file only when it is a root-owned regular file with one link, not
writable by group or others, below root-owned directories with the same
restriction: the helper runs as root on what it says. `--plan` reads any file.
Without `--config`, only a default path that does not exist selects the
built-in defaults. A path the caller cannot examine, for example because
`/etc/maki/attach` is closed to that user, is an error that names the path,
for `--plan` too: a plan from the defaults would show another attachment than
the configured one. Detach, cleanup, recover, grow and verify refuse a
configuration that names another attachment than the trusted record before
they change anything, and the refusal names the settings that differ
(`... does not match the trusted attach record; it differs in volume_uuid`),
never their values; when no file was at the default path, a note says that
the verb ran on the built-in defaults, which set no `volume_uuid` unless
`--uuid` gives one.
For attach, detach, recover, cleanup and grow, command-line flags override the
NBD device, NBD socket, VG, LV, mountpoint, volume UUID and XFS UUID, and
`--init-sentinel` (attach only) turns the sentinel option on, never off.
`device_block_size` and the LVM pins come from the file only. `verify` and
`recover-failed-start` accept no override, and `recover-failed-start` reads
only the default path (it refuses `--config`).
Every value is checked before it reaches a system utility: option-like values,
relative or non-canonical paths, non-canonical pinned devices (`/dev/nbd01`)
and malformed UUIDs are rejected with exit code 2 and no plan is printed.

Right before the XFS mount the helper checks the mountpoint path itself:
every ancestor directory must be a real directory (no symlink), owned by
root and not writable by group or others, and the mountpoint must be a real
directory. `mount(8)` runs as root and resolves the path, so a workload able
to replace a component could otherwise have its filesystem mounted over, say,
`/etc`, where neither rollback nor detach would find it. Use a mountpoint
such as `/srv/<volume>` created by root (`install -d -m 0755 /srv/<volume>`):
the mountpoint directory itself must also be root-owned and not writable by
group or others, or a workload could stack a FUSE mount over it before the
volume is mounted. It is hidden once the volume is mounted; the volume's own
root directory carries the workload's ownership. If the workload unit's
`CapabilityBoundingSet=` drops both CAP_DAC_READ_SEARCH and CAP_DAC_OVERRIDE,
that root must stay readable and searchable by root, or the workload's verify
gate fails (see the gate requirements below). `/` is refused as a mountpoint.

Before its LVM activation, attach inventories the recorded NBD and its kernel
partitions, compares independently probed PV identifiers with the complete VG
report, and limits activation to those devices and the discovered VG UUID.
It refuses incomplete or foreign membership, duplicate PV labels, existing
holders, a VG UUID that a device-mapper device on the host already carries
under any name, overlapping PV regions, blank or unclassified candidates,
shared VGs, nonempty VG system IDs, cachevol layouts, and thin, VDO and
classic snapshot LVs, whose name-layered mappings it could not verify after
activation. This
requires compatible LVM2 report and scoped activation options.
When `[lvm_identity]` is present, attach additionally requires the observed PV
set and VG/target-LV UUIDs to equal the administrator pins before activation.
Those pins become part of the trusted record. Recovery does not read LVM
metadata again: it checks the identity persisted from attach's report against
the pins, and the live device-mapper mappings against that identity or the
post-activation mapping proof. A grow or detach whose current configuration
omits or changes them is refused before mutation. Omitting the table is
supported only for compatibility and is outside the production profile; such
an attach warns about it in the journal on every run. The checks do not
coordinate host udev or other
privileged processes. See [the support limits](storage-recovery.md#checking-lvm-before-activation)
before using an existing partition layout or host activation policy.

The helper prints an auditable operation plan before execution. Always review
plan mode first:

```bash
maki-attach attach --volume example --plan
maki-attach detach --volume example --plan
maki-attach grow --volume example --size-bytes 2147483648 --plan
```

`grow --size-bytes` is an absolute minimum LV size in bytes, given as plain
decimal digits and a multiple of 512. LVM may round
up to its extent size; an LV already at or above the target is left unchanged,
and XFS growth is retried. Reuse the same target after a timeout or failure,
including a failure after `lvextend` already changed the LV. The former
`--add-bytes` option is rejected because a relative increase cannot identify
a retry. Growth revalidates the live attachment before each mutation and
never shrinks the LV or filesystem.

For attachments with a stored mapping proof, packaged growth requires direct
mappings to the qualified whole-device single-PV layout. Partition-PV and
layered mapper layouts are refused before either `lvextend` or `xfs_growfs`:
extending into another partition can change the mapper's slave list and
invalidate the recorded attachment proof. Attach's partition inventory does
not establish support for growing that layout.
New attachments capture this proof; legacy records without one retain their
existing checks and do not establish qualification for other layouts.

Execution (Linux, root) then:

1. opens `/run/maki-attach` through verified root-owned directory descriptors,
   takes its private `attach.lock` (a lock granted on a file that was removed
   while the helper waited is let go and taken again on the file the name
   refers to then, and one given a second name meanwhile is refused), and,
   unless a device is pinned, allocates the lowest unused `/dev/nbdN` from
   sysfs. Automatic selection skips connected
   devices, devices whose root or partitions have holders or direct mounts
   in the helper's mount namespace, and devices that another volume's
   attachment record names. Unreadable or inconsistent observations
   refuse allocation; the helper checks the selected device again before
   connecting it. It chooses among the devices the `nbd` module created when
   it was loaded, `nbds_max` of them (16 unless set): when every one is
   connected, in use or recorded, the attach fails with "no free /dev/nbdN
   device", which names `nbds_max`. A host that attaches more volumes, or
   shares its NBD devices with other users, sets the parameter (for example
   `options nbd nbds_max=64` in `/etc/modprobe.d/nbd.conf`); it takes effect
   when the module is next loaded, after a reboot or once no device is
   connected;
2. records the requested attachment and a random connection identifier before
   connecting NBD, then connects with the configured block size, waits until
   the device reports a size, and verifies its kernel backend identifier. An
   allocated device that the kernel keeps refusing as busy is given up for
   the next free one: the record is replaced by one that names that device,
   under a new identifier, before it is connected;
3. activates the VG and records its mapping identity, then verifies XFS TYPE
   and the optional configured `fs_uuid` with a bounded block probe before
   mounting with `noatime,nosuid,nodev`: the filesystem's bytes come from the
   unprivileged daemon and the provider, so a setuid binary or a device node
   in it never takes effect on the host. Workloads that need setuid programs
   or device nodes on the volume are not supported. It rechecks backend/mapping identity around that probe. After
   mounting, `--init-sentinel` (or `init_sentinel = true`, first boot only)
   creates `<mountpoint>/.maki-sentinel` holding the volume UUID, never
   overwriting a different value; see [attachment limits](storage-recovery.md);
4. verifies the mount identity (including `nosuid` and `nodev`) from `/proc/self/mountinfo`, `blkid`, sysfs NBD
   state, the sentinel, and a read/write probe (the mount root belongs to the
   workload: the sentinel is opened without following symlinks and read to a
   4 KiB bound, and the probe file is unnamed (`O_TMPFILE`), so nothing
   planted there can make root overwrite or block). A new sentinel is staged
   as an unnamed file too and linked under its name once synced, so a helper
   killed during either leaves no file of its own in the mount root. A
   failed probe names its cause (`read/write probe failed: No space left on
   device (os error 28)`); a filesystem without a free block cannot pass it,
   see [a full filesystem](#a-full-filesystem-cannot-be-attached);
5. on any failure rolls back the executed steps in reverse (umount, VG
   deactivate, NBD disconnect — a device that connected but never became
   ready is disconnected too, only if its recorded backend identity still
   matches) and exits non-zero, reporting rollback steps that themselves failed.

Only an attach rolls back. A detach or grow whose step fails exits non-zero
with that step's error and keeps the record; the next run observes the
attachment again and resumes. A step whose command fails is reported with its
exit status and what the command wrote to stderr (`step "umount /srv/pg"
failed with status 32: umount: /srv/pg: target is busy.`), and so are the
scoped LVM commands, the LVM report and label probes of the preflight, which
refuse any warning, and the `dmsetup remove` of cleanup. The text is cut to
its last 512 bytes and printed as one line of printable ASCII: line breaks
become ` | `, and every other byte that is not printable ASCII becomes `?`.

Attachment records live in `/run/maki-attach/<volume>.nbd`, under a
`root:root` 0700 directory. Records are bounded, private, single-link regular
files containing versioned JSON. The helper refuses symlinks, writable
ancestors, unexpected ownership, and malformed or legacy device-only records.
An atomic replacement binds the volume UUID, socket, mountpoint, VG, LV,
optional administrator LVM pins, device, random connection identifier, and
either the pre-activation recovery intent or the complete post-activation
mapping proof.

A record can outlive its kernel connection: a helper killed between publishing
the record and connecting, or between disconnecting and retiring it, leaves a
record whose device has no backend, holder or mount. The device stays that
volume's until its next attach replaces the record, or its next cleanup,
detach or recover retires it. Every attach therefore reads all records under
the lock before choosing a device: automatic selection skips a device that
another volume's record names, a pinned `nbd_device` that another volume's
record names is refused, and a `<volume>.nbd` entry that cannot be read refuses
the attach and names the file, because it could name any device.

A recorded device can still be found connected under another identity: an
NBD client started outside the helper, or two volumes left sharing a device by
a helper from before this rule. The device is no longer the record's, but the
record is still the only authority over what its attachment may have left: a
mount at its mountpoint, or a mapping of its VG, which on the device's number
would now read the other connection's data. Attach, cleanup, recover and
detach of the recorded volume therefore retire such a record, under the lock,
only when every observation shows that nothing of the attachment remains:

- the record names its VG UUID, in its mapping proof, its pre-activation
  intent or the administrator LVM pins;
- no device-mapper device on the host belongs to that VG (its uuid starts with
  `LVM-` and the VG UUID without dashes), and every holder of the device and of
  its partitions is an LVM mapping of another VG, whose uuid is `LVM-` and
  that VG's UUID. A crypt, multipath or partition mapping, a mapping without a
  uuid, or any other kind of holder keeps the record;
- nothing is mounted at the recorded mountpoint, and no mount is of a mapping
  of that VG;
- no other volume's record names the device with the same VG UUID (a cloned
  image) or with none;
- the device keeps the same backend across two such observations of the host.

Retiring runs no command and touches neither the device nor its connection.
Cleanup, recover and detach then succeed; detach logs that nothing was
attached. Attach goes on to choose a device without the recorded one, which is
connected and may also be reserved by the other volume's record. Grow refuses
and points to cleanup.

Otherwise every verb refuses without changing anything, keeps the record and
names what keeps it, including an observation that cannot be read. A mapping
of the recorded VG that still sits on the device's number reads the other
connection's data: stop whatever uses it first. Then detach the volume or
disconnect the client that uses the device and run
`maki-attach cleanup --volume <volume>`, which finds the device without a
backend and continues as for any disconnected attachment. A record that names
no VG UUID (an attach without `[lvm_identity]` pins that stopped before LVM
activation, or a record from before activation intents) is never retired this
way. If the device's present user has to stay up, confirm independently that
nothing is mounted at the recorded mountpoint and that no device-mapper mapping
of the recorded VG exists, and only then remove `/run/maki-attach/<volume>.nbd`
by hand.

`maki-attach detach` takes the same lock and compares the requested attachment
with that record and the live `/sys/block/nbdN/backend` before unmounting or
deactivating a VG. It verifies the backend again immediately before disconnect,
including rollback. Missing records or mismatched identities refuse execution;
an explicit `--nbd-device` cannot bypass this check. After the disconnect,
detach and cleanup wait until the device shows no connection (up to 15 s, as
described under [prerequisites](#prerequisites)), and retire the record only
then. When the device still shows the connection at their first look, they
let go of the attach lock for the wait, and take it again, in turn behind the
helpers that queued meanwhile, before they retire the record. A device that
still shows the connection at the end, or shows one under another identity
while the record is unchanged, keeps the record and fails the command; one
whose backend cannot be read fails it too. Once nothing holds the device open, a later run finishes the
first case; in the second a later cleanup retires the record only by the
rules above for a device connected under another identity. Under the lock
again they read the record anew and retire only the record they
disconnected, once they have observed again that nothing of its attachment
remains. If another helper retired it meanwhile (a `cleanup` run by hand
finds the disconnected record with nothing left of it), the command
succeeds; if another helper replaced it (an `attach` of the same volume),
that record and its attachment are left alone and the command fails and says
so, also when that attach took the same device and its connection is what
ended the wait; do not run `cleanup` then, which would detach the new
attachment. Only a helper of the same volume can replace or retire the record
meanwhile; until then it still names the device, so no other volume's attach
takes it: an attach pinned to that device (`nbd_device`) is refused at once,
and an automatic attach for which that device was the last free one fails
with no free device. Run it again once the
detach has finished. The failed-start hook's rollback keeps the lock through
its wait, within its time for commands.

Detach, cleanup, recover and grow address the VG only where attach found it.
Their `vgchange --activate n` and `lvextend` run with the record's candidate
PVs as `--devices`: the NBD device and its partitions as the mapping proof or
the pre-activation intent recorded them, or the NBD device alone for a record
from before both. The deactivation also selects the recorded VG UUID, which
the proof's mapping uuids or the intent name; for a record with neither it
comes from the administrator pins, and pins must always agree with the record.
`lvextend` has no selection: with `--devices` it looks for the VG name only on
those devices, and grow runs it only after checking that the live mapping is
the recorded one. A VG of the same name on another disk (a second disk, a
cloned image) is therefore never extended or deactivated, and because
`--devices` replaces the host's own LVM device scan, a devices file or filter
that leaves `/dev/nbd*` out does not stop detach or grow either.

The VG and LV UUIDs `lvextend` works with are still those of the metadata the
NBD device serves, which the daemon and its crypto provider choose, and LVM
suspends and reloads the mapping it finds under those UUIDs: metadata naming
a host LV's UUIDs would have it suspend that LV, the root LV for example, with
a table of the daemon's choosing. Where the record names the VG UUID (a
mapping proof, an activation intent or `[lvm_identity]` pins), grow therefore
runs `lvextend --driverloaded n`, which changes the metadata on the recorded
PVs and no mapping, and then reloads the LV with
`lvchange --devices <recorded> --refresh --select vg_uuid=<recorded> <vg>/<lv>`.
Metadata that does not carry the recorded VG UUID selects nothing, and grow
then fails before `xfs_growfs` because the LV is still smaller than the
target, and keeps the record. The refresh also runs after a failed
`lvextend`: a retry finds the metadata already at the target, which LVM
refuses to extend to again, and the refresh gives the mapping that size. A
record from before proofs and intents without pins still runs one
`lvextend` that reloads the mapping itself.

For a record with a mapping proof, or one from before proofs and intents, the
deactivation also names the VG: when LVM cannot read it, as after the daemon
stopped serving, the command fails instead of succeeding without effect, and
cleanup can continue with the fallback below. The deactivation of a
pre-activation intent selects the VG by UUID without naming it, as before; the
helper observes the mappings again afterwards instead of trusting its status.

`maki-attach cleanup --volume <volume>` is the idempotent selector used by the
packaged service lifecycle. It reads the record and chooses its path under the
attach lock: no trusted record is already clean and succeeds without probing
the backend. A matching connected backend follows the detach path, which lets
go of the lock only for its wait after the disconnect (above); a known absent
backend follows the recovery path. Cleanup logs which of the two it takes,
before it takes it (`<device> shows the attachment's connection; cleanup
follows the detach path`, or `shows no connection; cleanup follows
disconnected recovery`). The kernel keeps a connection's `backend` and
`pid` while anything holds the device open, a mount or an LV mapping above
all (read from its NBD driver, and seen on a GitHub runner's Linux 7.0
kernel for an LV mapping, which kept them after the filesystem on it was
unmounted), so a recorded device that shows no connection normally has nothing
of the attachment left, and recovery then retires the record. An unreadable backend fails before mutation and keeps the
record; a backend under another identity is never touched, and its record is
retired only as described above. Re-run cleanup after a partial successful effect; each selected
path re-observes storage identity before its next change.

If the daemon stops serving reads while its recorded kernel connection is
present (a dead nbdkit server, or a daemon after `maki drain`, which refuses
every read), only
`cleanup` has a narrow fallback for the resulting LVM read failure. It first
runs the normal `vgchange -an`; only an exited command with a nonzero status may
continue. The completed post-activation proof must contain one recorded target
mapping and no other DM layer. The current mapping must still match its name,
UUID, major/minor, slave edge and backend nonce, have no mount or foreign holder,
and report open count zero through `dmsetup info`. Cleanup then issues one plain
`dmsetup remove` for that exact name, rechecks that the mapping and holder are
gone, and only then disconnects NBD. It never uses force, deferred removal, or
retry flags.

Explicit `detach` and `recover`, a pre-activation intent, multi-LV/internal
thin/cache/RAID mappings, open or changed targets, backend changes, and command
timeouts do not enter this fallback. They retain the trusted record and require
operator diagnosis. This limit keeps direct device-mapper mutation within the
single-LV topology qualified on the disposable GCE host.

After `maki drain` these limits decide how the attachment comes down. The
cleanup that the target stop runs finishes a single-LV attachment through the
fallback. An explicit `maki-attach detach` stops at the failed `vgchange -an`
and keeps the record; run `maki-attach cleanup` instead. On a VG with an
additional LV or an internal mapping the fallback is refused as it is after a
server death (the proof lists every mapping attach activated), and the VG
stays active on a daemon that will not serve LVM's reads again. Detach such a
volume before draining it (see the planned stop below).

Detach retries observe current mountinfo and sysfs state before each step.
An already completed unmount or VG deactivation is skipped. A remaining mount
must identify the expected LV device and XFS root, and active VG mappings must
use the recorded NBD device. Detach, cleanup and attach rollback identify the
mount from kernel metadata only: the sentinel lives in the workload-owned mount
root, so deleting or rewriting it must not be able to block cleanup (attach and
`verify` still require it). A different mount or backend,
unreadable observations, remaining device holders (including partition
holders), and direct mounts of the NBD device or its partitions block unsafe
deactivation or disconnect. A block device that goes, or is not complete yet,
while an observation walks `/sys/class/block` (a partition the kernel drops
once the disk is disconnected, any device-mapper device created or removed on
the host) only means the listing changed: the helper makes the observation again,
three times in all, and only an attribute still missing at the third is an
unreadable observation. Its error names the path it could not read.

If attach stopped after verified activation but before publishing the complete
mapping proof, normal detach may use the saved recovery intent only while its
backend nonce remains connected. It refuses any mount and any changed device,
partition, mapper name, UUID, dependency or holder. A verified partial mapping
subset can be deactivated with the recorded device list and VG UUID; an unknown
internal LVM UUID suffix is not treated as owned. The intent never authorizes an
unmount or workload access. LVM reads the volume group from the NBD device for
this deactivation, so it works only while the daemon serves that device; the
packaged failed-start hook runs it before the recovery coordinator stops the
daemon, and [one state is left to the operator](#interrupted-activation-after-the-daemon-stopped).

If disconnect succeeded but the process stopped before retiring its record,
a retry may remove that record without running device commands only after
confirming the mount is absent, the VG is inactive, and the disconnected NBD
has no observed remaining use. This uses the helper's current mount namespace;
cross-namespace operational qualification remains a target-host check. The
trusted record format and the legacy migration requirements remain the same.

This requires a kernel whose `nbd` netlink family takes the backend identifier;
the helper refuses to connect on one that does not, and an unverifiable
connection fails closed. The helper sets the identifier itself; until the
change that made it do so, it ran `nbd-client` 3.27 or later, which set the
same kernel attribute, so attachments connected that way stay detachable.
Qualify the updated helper on the intended Linux target before deployment:
every external campaign that attached a kernel NBD device did so through
`nbd-client` (3.27.1 where the report names the version; 3.24 in the
2026-09-02 privileged run), and none covers the helper's own connect.

`maki-attach@<volume>.service` becomes active after the identity check passes.
Its `RemainAfterExit=yes` retains that past result even if the mount later
disappears; the service state is not a live readiness check. The packaged
`maki-workload@<volume>.target` requires the attach unit, while the attach unit
binds to the daemon. `AssertPathExists` makes a missing attach configuration
fail startup. Every registered workload start also needs a fresh mount/backend
identity check, including container recreation. Execution without a volume
UUID is refused.

Use `maki-attach verify --volume <volume>` as the repeatable, read-only storage
gate. It requires root privileges, an existing trusted attachment record and
both UUIDs pinned in the root-controlled attach configuration. Do not pass
`--plan` to a workload gate: that option only prints a preview. For a host
systemd service whose namespace exposes the configured mount, install the
example `packaging/examples/maki-workload.service.d/10-maki.conf`, replace `pg`
with the volume name, and adapt it below the real workload unit. Its essential
contract is:

```ini
[Unit]
BindsTo=maki-attach@pg.service
After=maki-attach@pg.service
PartOf=maki-workload@pg.target
Conflicts=maki-recover@pg.service

[Service]
ExecStartPre=!/usr/bin/maki-attach verify --volume pg

[Install]
RequiredBy=maki-workload@pg.target
```

The `!` keeps the helper's root user/group credentials while retaining the
service's other restrictions, including its filesystem view. The gate must
still be able to read the trusted configuration/state and probe the verified LV
under those restrictions: it opens `/dev/<vg>/<lv>`, so the unit must not use
`PrivateDevices=yes`, and any `DevicePolicy=` must allow reading that node.
It also opens the mounted volume's root directory and reads `.maki-sentinel`
in it. The gate runs as root, but only with the capabilities the unit's
`CapabilityBoundingSet=` keeps. If that drops both CAP_DAC_READ_SEARCH and
CAP_DAC_OVERRIDE, the kernel checks the gate's opens against the mode bits as
for any process with user and group root: it needs read and search
permission on the volume root and read permission on the sentinel. A volume
root owned by the workload user with mode `0700` (or `0750` with the
workload's group) then fails the gate with EACCES (`Permission denied`), and
so does a sentinel the workload replaced with one root cannot read (attach
creates it root-owned, mode `0600`). For such a unit, keep CAP_DAC_READ_SEARCH
(sufficient on its own) or CAP_DAC_OVERRIDE in the bounding set, or leave the
volume root readable and searchable by others (for example `0755`) with the
workload's private directory below it, as the
[PostgreSQL guide](deployment/postgres.md) does. The gate retries an open only
without `O_NOATIME`, when the kernel refuses that flag (it needs CAP_FOWNER
for an inode root does not own), never after EACCES.
Keep the configuration root-controlled; this is not a generic sudo grant. A
failed check prevents that start. Qualify the service's actual mount namespace
and sandbox on the target host. A host check cannot establish which
filesystem an existing container's bind mount exposes; stop and recreate those
bindings through the workload recovery procedure. See the
[gate's checks and limits](storage-recovery.md#checking-storage-before-each-workload-start).

The gate proves current kernel identity, mapping and mount topology, including
a read-write mount with `nosuid` and `nodev`; a volume mounted before that rule
(or remounted without it) fails the gate until it is reattached. It does not
perform data I/O or test nbdkit process liveness. In the qualified crash run it
still returned success immediately after nbdkit was killed because the kernel
NBD connection and mapping remained. The lifecycle must react to daemon failure
and complete cleanup/restart rather than treating `verify` alone as a health
probe.

Enable the workload so its `RequiredBy=` link is installed, then enable and
start the lifecycle target:

```bash
systemctl enable your-workload.service &&
  systemctl enable --now maki-workload@pg.target
```

Do not enable `maki@pg.service` or `maki-attach@pg.service` directly. A daemon
failure triggers `maki-recover@pg.service`, which stops the target's registered
workloads, attachment, and daemon. Only a successful cleanup activates the
target again; the workload's privileged `ExecStartPre` gate then rechecks the
new attachment. Configure the workload so its start succeeds only after its
own database recovery and health gate is complete.

For Docker, put container creation and removal in the registered workload unit
and disable an independent `restart: always` path that could bypass the target.
Docker bind mounts are `rprivate` by default, so a host remount does not make an
old container safe; the lifecycle must stop and create the container again.
For a normal packaged shutdown, stop `maki-workload@pg.target` while engine
admission is still open. Filesystem unmount may need to write dirty data or
metadata; running `maki drain` before unmount prevents those writes. The
target stop unmounts through attach cleanup. Only successful cleanup queues
daemon shutdown and its final drain. A cleanup failure, timeout or killed
helper leaves the daemon running so a remaining mount keeps its backend.
Do not stop only the workload or attach unit: the
`Requires=` and `PartOf=` relationships can deactivate the rest of the graph.
For an explicit durability acknowledgement, first quiesce and close the
application through its own shutdown interface, unmount its verified filesystem
while the daemon is running, then run `maki drain` and require success before
stopping the target. If unmount fails, keep admission open and resolve that
failure; a successful drain cannot substitute for a successful unmount.
The target stop after a drain has to deactivate the VG while the daemon
refuses LVM's reads: it depends on the cleanup fallback above, which covers
only the qualified one-LV topology. With an additional LV in the VG, close
whatever uses it and run `maki-attach detach --volume pg` (the command, not a
stop of the attach unit) before `maki drain`, in place of the manual unmount:
the helper unmounts, deactivates the whole VG and disconnects NBD while the
daemon still serves reads, and leaves the daemon running. `maki drain` then
returns its acknowledgement as before, and the target stop finds no
attachment record left to clean up.

The target stop orders the workload before attach cleanup; successful cleanup
requests daemon shutdown without waiting inside the attach stop job. The
request uses `--job-mode=fail`, so it cannot replace an already queued
start/restart. Such a conflict preserves the daemon instead of failing the
completed detach. Any other stop-request error also leaves the daemon running
and must be diagnosed if the full-stop wait below does not finish.
The target's own stop job may finish while those
dependent stop jobs are still deactivating. Wait for every lifecycle unit to
become inactive before running an offline check, taking a snapshot, or removing
backing storage:

```bash
# Succeeds once every named unit is inactive; fails at once if one failed
# (inspect it before continuing) or after WAIT_SECONDS (default 600).
wait_stopped() {
    local unit state pending deadline=$((SECONDS + ${WAIT_SECONDS:-600}))
    while :; do
        pending=
        for unit in "$@"; do
            state=$(systemctl show -P ActiveState "$unit") || return 1
            if [ "$state" = failed ]; then
                echo "$unit failed: preserve the host state and inspect it" >&2
                return 1
            fi
            if [ "$state" != inactive ]; then pending="$unit ($state)"; fi
        done
        [ -n "$pending" ] || return 0
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "Still waiting for $pending" >&2
            return 1
        fi
        sleep 1
    done
}
systemctl stop maki-workload@pg.target
wait_stopped your-workload.service maki-attach@pg.service maki@pg.service &&
    maki check /etc/maki/volumes/pg.toml
```

Do not wait with `systemctl is-active`: it fails, and so ends a wait loop, as
soon as a unit is `deactivating` (the daemon is still flushing, checkpointing
and holding the volume lock) or `failed` (attach cleanup left a mount or
mapping behind). Wait for `ActiveState` to read `inactive`. If a unit fails or
the bounded wait expires, preserve the host state for diagnosis rather than
forcing NBD, LVM, or device-mapper cleanup.
The 2026-09-17 combined qualification observed this asynchronous tail directly;
after all named units became inactive, no mount, mapping, NBD connection,
trusted volume record, or workload container remained.

`systemctl restart maki-workload@pg.target` restarts the attachment and registered
workloads while retaining the daemon when their restart job prevents its stop.
For a new daemon process, configuration or credential reload, use the full
stop, wait for every unit to become inactive, then start the target.

> [!CAUTION]
> For attach, detach, recover and grow, removing `--plan` executes the planned
> storage changes on Linux. The separate `verify` command performs observations.

The helper has no crypto dependencies and must not receive provider credentials.

## systemd deployment

The repository provides templates under `packaging/systemd/`, users and groups
under `packaging/sysusers.d/`, and runtime directory rules under
`packaging/tmpfiles.d/`.

The data-plane unit runs as `maki`, has an empty capability set, disables core
dumps, uses `NoNewPrivileges`, and receives crypto credentials. The attach unit
is a separate privileged oneshot service without credentials.

The recovery template uses `OnSuccess=`, which requires systemd 249 or later.
This version boundary is recorded in the
[upstream v249 unit documentation](https://github.com/systemd/systemd/blob/v249/man/systemd.unit.xml).

The attach oneshot's `ExecStopPost` invokes `maki-attach recover-failed-start`.
It schedules the recovery coordinator only when systemd reports both a failed
service result and a failed main (`ExecStart`) process, and the exact attach
unit still has a running start job. A stop, restart, missing or unrecognized
job does not authorize recovery. The coordinator stops
registered workloads before identity-checked cleanup and starts the lifecycle
again only after cleanup succeeds.

The hook itself performs one cleanup, on the same evidence, after it has asked
systemd to queue the coordinator. It also runs when systemd refuses that
request, for example while the coordinator is masked as in the maintenance
procedure below: it is the rollback the dead helper would have run, checked
against the recorded identity. If the trusted record holds only a
pre-activation intent and its device still carries the recorded backend
identifier (the helper died between LVM activation and the mapping proof), the
hook runs that attach's rollback: the scoped VG deactivation of the
[privileged helper](#privileged-helper), then the NBD disconnect, and it
retires the record. The coordinator cannot do this later, because it stops the
daemon before its cleanup and LVM can then no longer read the volume group.
The coordinator's stop of the daemon is ordered after the attach unit's stop
job, which does not finish before the hook does, so the daemon is still
serving while the hook runs. The hook never unmounts and leaves every other
record to the coordinator. It first reads the record, without the attach lock.
Only when the record holds an intent does it read the same
`/etc/maki/attach/<volume>.toml` as `cleanup`, so an invalid or untrusted
attach configuration is reported by the hook only when there is an activation
to roll back.

Three bounds keep the hook inside the unit's `TimeoutStopSec=120` and inside
what the coordinator's `JobTimeoutSec=360` leaves after the daemon's stop
(systemd's default of 90 seconds) and its own cleanup (`TimeoutStartSec=180`).
The hook first waits up to 15 seconds until it is the only process in the
attach unit's control group: a command of the failed start, such as a
`vgchange` that defers signals until it has finished, can outlive the helper
there. This check needs the unified cgroup hierarchy. It then waits up to 40
seconds for the global attach lock, in turn behind the helpers already waiting
for it (other volumes' attach, detach and cleanup), and its commands, with the
wait for the device after its disconnect, have 30 seconds once it holds the
lock. If the record or the control group cannot be read, the group does not
settle, a bound expires, or the rollback is refused, the hook logs the reason
and the coordinator proceeds as it would have without it. Before all of this,
each of the hook's two `systemctl` calls (the look at the start job and the
request to queue the coordinator) runs as the helper's other commands do, in a
clean environment and its own process group, and is ended after 10 seconds;
the hook then logs the error with the end of what `systemctl` wrote to
standard error, and a start job it could not look at queues nothing. An attach
of another volume can hold the attach lock for up to its 180-second start
timeout, longer than any lock wait these timeouts leave room for: contention of
that length is one way into
[the state below](#interrupted-activation-after-the-daemon-stopped).
`maki-attach provision` holds the lock for its whole run, the daemon start (up
to 600 seconds) and `mkfs.xfs` (which discards the whole logical volume, up to
six hours) included, and every other volume's attach, detach, cleanup and grow
waits for it: provision a new volume while no other volume on the host is being
started or stopped
([what a run does](getting-started/first-volume.md#what-a-run-does)).

The planned stop's `cleanup` (`ExecStop`) runs under the same
`TimeoutStopSec=120`. Its wait for the device after the disconnect, up to 15
seconds, runs without the attach lock. When the devices of many volumes are
all held open at their disconnects (a monitoring tool that keeps every
`/dev/nbdN` open) and the volumes stop together, their cleanups still take
the lock one at a time, for their own steps (the unmount, the VG deactivation
and the disconnect) and for the checks before the record is retired, but
their waits run side by side: no cleanup waits for another volume's opener. A
device held open for the whole 15 seconds fails its own cleanup with
"disconnect has not completed", as it does when one volume stops; by then the
volume is unmounted, its VG deactivated and its device disconnected, and only
the record is kept, which a later cleanup retires once nothing holds the
device open.

A cleanup reaches its stop timeout only when its two turns on the lock, its
own steps and its wait (at most 15 seconds) add up to 120 seconds. A turn is
long when the helpers ahead of it hold the lock long: the steps of the
cleanups ahead of it, whose length on a host (an unmount that writes back a
large page cache, above all) has not been measured, and an attach of another
volume, which can hold it for up to its 180-second start timeout, in either
turn; the second turn, after the wait, queues behind every helper that took
the lock meanwhile. systemd ends a cleanup that waits for its first turn
before it has changed anything: the attachment and its record stay as they
were. One that waits for its second turn has torn its volume down, and the
next cleanup retires its record from what the device shows. In a planned stop
of the attach units the daemon keeps serving, and the stop is retried as for
any [failed planned stop](#retry-a-failed-planned-stop); a
cleanup ended during its own steps is resumed by the next one, which observes
again before each step. At a host shutdown nothing retries it: `maki@` is
stopped next all the same (`maki-attach@` is ordered after it), so a
filesystem that such a cleanup did not unmount stays mounted, for the rest of
the shutdown, on a device whose daemon is gone.

Attach starts are limited to three in 300 seconds; inspect the failure before
resetting a start-limit failure.

A successful `ExecStart` followed by failed `ExecStop` cleanup does not request
an automatic restart. A stop already replacing the attach start job also
prevents the hook from scheduling recovery. The manager query and recovery
request are separate operations: a concurrent operator stop can race that
request, and stopping only the workload target does not cancel an already
running coordinator's `OnSuccess` restart.

For maintenance during a failed or recovering start, first block new recovery
requests, then stop the coordinator before stopping the workload lifecycle:

```bash
systemctl mask --runtime maki-recover@pg.service &&
    systemctl stop maki-recover@pg.service &&
    systemctl stop maki-workload@pg.target
```

Wait for the workload and attach stop jobs to finish and inspect any failed
unit. A cancelled attach start skips `ExecStop` and preserves the daemon and
any partial attachment for explicit cleanup. A failed cleanup also keeps the
daemon running. Keep the runtime mask until recovery is deliberately re-enabled
with `systemctl unmask --runtime maki-recover@pg.service`; a reboot removes a
runtime mask. This procedure must be qualified on the installed stack.

### Interrupted activation after the daemon stopped

One state has no helper path. The attach helper died between LVM activation
and its mapping proof, so the record holds only the pre-activation intent and
the VG's mappings are active but unmounted; and the daemon behind the
recorded kernel connection stopped serving reads before that activation was
rolled back. That takes a second fault: the daemon failed or was stopped
within the same window, or the hook's rollback above did not complete before
the coordinator stopped the daemon, for example because other helpers held
the attach lock for longer than the hook waits for it. LVM cannot read the
volume group through that connection again (a restarted daemon serves new
connections only), and the `dmsetup` fallback requires the completed mapping
proof. `maki-attach cleanup`, and with it `maki-recover@pg.service`, then
fails with an error that ends in one of

```text
scoped LVM deactivation of the interrupted activation on /dev/nbd3 failed (...). LVM reads the volume group from that device and can deactivate the mapping only while the volume's daemon serves it; keeping the attach record
scoped LVM deactivation of the interrupted activation on /dev/nbd3 left its mapping active. LVM reads the volume group from that device and can deactivate the mapping only while the volume's daemon serves it; keeping the attach record
```

and the next attach reports `recorded device is still connected`. The record,
the kernel NBD connection and the mappings stay as they are. Nothing was
mounted from this activation, and the intent never allowed a workload to use
it.

Mask the recovery coordinator as above and keep the workloads stopped. For
each device-mapper name of the volume group (`vg_maki_pg-data` for the default
names; LVM doubles a hyphen that is part of a VG or LV name, and `dmsetup ls`
lists them), confirm that it is an unused LVM mapping on the NBD device the
message names, remove it without force, and let cleanup finish:

```bash
dmsetup info -c -o name,uuid,open vg_maki_pg-data  # UUID starts with LVM-, Open is 0
dmsetup deps -o devname vg_maki_pg-data            # only that nbdN or its partitions
dmsetup remove vg_maki_pg-data                     # never --force or --deferred
maki-attach cleanup --volume pg
```

A plain `dmsetup remove` refuses a mapping that is open, including one that
another mapping is stacked on; remove the upper one first, by the same checks. Cleanup then
verifies the recorded device identity again, disconnects NBD and retires the
record. Stop the daemon if it is running and reset the failed units before
re-enabling recovery, as after [a failed planned stop](#retry-a-failed-planned-stop).
If a mapping is open, does not carry an LVM UUID, or depends on any other
device, stop and preserve the host state for diagnosis. A reboot also ends
this state: the mappings, the kernel connection and the record under `/run`
do not survive it.

### A full filesystem cannot be attached

The last attach step writes, syncs and reads back a probe file in the root of
the mounted filesystem (SPEC §39). XFS keeps no blocks back for root, so once
the workload has filled the filesystem to its last block (or to a quota that
covers its root directory) the probe cannot create its file, the attach rolls
back, and every start of `maki-attach@pg.service` fails, up to its start
limit, with an error that contains

```text
secure mount validation failed: read/write probe failed: No space left on device (os error 28); the filesystem has no room for the probe file, which XFS refuses root too: see "A full filesystem cannot be attached" in the operations guide
```

`maki-attach grow` needs a live attachment, so it cannot make room either. One
free block is enough. Stop the lifecycle as in the maintenance procedure above
and start only the daemon:

```bash
systemctl mask --runtime maki-recover@pg.service &&
    systemctl stop maki-recover@pg.service &&
    systemctl stop maki-workload@pg.target &&
    systemctl start maki@pg.service
```

Use one interactive root Bash shell throughout, so the helper's attach lock on
file descriptor 9 survives between commands. Read `/etc/maki/attach/pg.toml`
and adjust the socket, block size, VG and LV below to that configuration.
Use an unused NBD device and a fresh private mountpoint, `/root/maki-pg-full`.
Keep other NBD and LVM administration on those devices stopped until teardown.
At the prompt, enter the recorded `vg_uuid` and `lv_uuid` from
`[lvm_identity]`, separated by a space and without TOML quotes. The block turns off Bash
`errexit` so a failed step leaves this shell and its lock available. These pins
identify the intended volume group and logical volume even if names are reused.

```bash
set +e
connect_pg_for_maintenance() {
    if { : >&9; } 2>/dev/null; then
        echo "Descriptor 9 is in use; inspect the existing maintenance session." >&2
        return 1
    fi
    dev=/dev/nbd0 socket=/run/maki/pg/nbd.sock block_size=4096
    vg=vg_maki_pg lv=data
    local uuid_pattern='^[A-Za-z0-9]{6}(-[A-Za-z0-9]{4}){5}-[A-Za-z0-9]{6}$'
    read -r -p 'Enter the recorded vg_uuid and lv_uuid: ' vg_uuid lv_uuid || return 1
    if ! [[ $vg_uuid =~ $uuid_pattern && $lv_uuid =~ $uuid_pattern ]]; then
        echo "Expected two LVM UUIDs from /etc/maki/attach/pg.toml." >&2
        return 1
    fi
    id=$(cat /proc/sys/kernel/random/uuid) || return 1
    id="maki-maintenance-$id"
    export LVM_SUPPRESS_FD_WARNINGS=1
    exec 9>>/run/maki-attach/attach.lock || return 1
    if ! flock -n 9; then
        exec 9>&-
        echo "Another operation holds the attach lock; try again later." >&2
        return 1
    fi
    maki-attach nbd-connect --nbd-device "$dev" --socket "$socket" \
        --block-size "$block_size" --identifier "$id" 9>&-
}

mount_pg_for_maintenance() {
    local backend live_vg lv_device dm_uuid slaves
    if ! [[ /proc/self/fd/9 -ef /run/maki-attach/attach.lock ]] || ! flock -n 9; then
        echo "The maintenance shell must hold the attach lock." >&2
        return 1
    fi
    backend=$(cat "/sys/block/${dev##*/}/backend") || return 1
    [[ $backend == "$id" ]] || { echo "NBD backend identifier differs." >&2; return 1; }
    live_vg=$(vgs --readonly --devices "$dev" --noheadings -o vg_uuid "$vg") || return 1
    [[ $live_vg =~ ^[[:blank:]]*"$vg_uuid"[[:blank:]]*$ ]] ||
        { echo "VG UUID differs from the recorded value." >&2; return 1; }
    vgchange --devices "$dev" --activate y "$vg" || return 1
    lv_device=$(readlink -e "/dev/$vg/$lv") || return 1
    [[ $lv_device =~ ^/dev/dm-[0-9]+$ ]] || { echo "Expected a device-mapper LV." >&2; return 1; }
    dm_uuid=$(cat "/sys/class/block/${lv_device##*/}/dm/uuid") || return 1
    [[ $dm_uuid == "LVM-${vg_uuid//-/}${lv_uuid//-/}" ]] ||
        { echo "Live LV identity differs from the recorded VG and LV." >&2; return 1; }
    slaves=$(ls -A "/sys/class/block/${lv_device##*/}/slaves") || return 1
    [[ $slaves == "${dev##*/}" ]] || { echo "LV does not map solely to $dev." >&2; return 1; }
    mkdir -m 0700 /root/maki-pg-full || return 1
    mount -t xfs -o noatime,nosuid,nodev "$lv_device" /root/maki-pg-full
}

connect_pg_for_maintenance && mount_pg_for_maintenance
```

Continue only after the mount succeeds. If the connection or a later step
fails, keep the same shell open and retain `$id`. Inspect the backend in
`/sys/block/${dev##*/}/backend`, the mapping and the mount before retrying.
If the backend matches `$id`, keep that connection while diagnosing the
failure. Once the recorded identities have been confirmed and the private
path is unused, `mount_pg_for_maintenance` repeats the identity checks
without reconnecting. If a failed mount left an empty directory, confirm it
is unmounted before using `rmdir /root/maki-pg-full` to free the name. To
abandon a partial operation, undo only the steps confirmed to have completed:
deactivate only a verified VG and disconnect only the matching backend. Keep
the lock and recovery mask in place while the state is uncertain.

Make room: remove files the workload can do without, or, when the VG has free
extents, extend the LV and the filesystem
(`lvextend --devices "$dev" -L +1G "$vg/$lv"`, then
`xfs_growfs /root/maki-pg-full`). Then undo the steps in reverse, release the
lock, and restart the lifecycle:

```bash
umount /root/maki-pg-full &&
    vgchange --devices "$dev" --activate n "$vg" &&
    maki-attach nbd-disconnect --nbd-device "$dev" --identifier "$id" 9>&- &&
    exec 9>&- &&
    systemctl stop maki@pg.service &&
    systemctl reset-failed maki-attach@pg.service &&
    systemctl unmask --runtime maki-recover@pg.service &&
    systemctl start maki-workload@pg.target
```

If a step fails, keep the same shell open. Resolve the reported holder or
other error and continue from the failed step. The shell holds the lock
until all three storage cleanup commands succeed. After a successful teardown,
remove the empty private mountpoint with `rmdir /root/maki-pg-full` so its name
is available for the next maintenance run.
Naming the VG makes a deactivation that does not find it fail instead of
succeeding without effect. If `nbd-disconnect` reports that something still
holds the device open, run it again once nothing does, before you release the
lock. Leave enough free space for the workload to start, or the next fill
ends the same way. This procedure has not been qualified on the installed
stack.

### Retry a failed planned stop

Keep the recovery coordinator masked as above and every registered workload
stopped. Resolve the reported holder, open file or working directory without
forcing NBD or device-mapper removal. Retry identity-checked cleanup; stop the
daemon only after that succeeds:

```bash
maki-attach cleanup --volume pg &&
    systemctl stop maki@pg.service &&
    systemctl reset-failed maki-attach@pg.service
```

Then use the bounded `wait_stopped` above for the workload, attach and daemon
before an offline check or backup. If cleanup fails again, preserve the backend
and state for diagnosis. Re-enable recovery only when ready to start the target.
The success gate applies to planned target stops: an explicit daemon stop,
host shutdown, crash or recovery coordinator can independently stop the daemon.
The [installed-stack campaign](deployment/first-production-candidate.md) remains
separate from service-manager tests using simulated storage resources.

Before production use, verify the installed units on the target distribution:

```bash
systemd-analyze security maki@example.service
systemd-analyze verify \
  maki@example.service \
  maki-attach@example.service \
  maki-recover@example.service \
  maki-workload@example.target \
  your-workload.service
```

Also verify socket ACLs, effective capabilities, core-dump policy, duplicate
attach rejection, mount identity, and normal I/O under the service sandbox.

### Upgrading the runtime layout

The September 2026 fixes change helper records and the default control socket
path. Apply the package changes during a planned maintenance window:

1. Stop dependent workloads and detach existing volumes **using the old
   helper before replacing it**. Do not copy legacy
   `/run/maki/attach/<volume>.nbd` files into the new helper directory.
2. Disable old direct enablement of `maki@<volume>` and
   `maki-attach@<volume>`. Install the updated helper, daemon, attach, recover,
   and workload-target units plus tmpfiles rules, and ensure the systemd and
   kernel requirements above are satisfied.
3. Update explicit `control.socket` values to
   `/run/maki-control/<volume>/control.sock`, or provision an equivalent custom
   path whose ancestors permit the configured control group to traverse it.
4. Install the workload drop-in, enable the workload to create its
   `RequiredBy=maki-workload@<volume>.target` link, and enable the lifecycle
   target. Reattach through that target and verify the trusted record, mount
   identity, administrator control access, NBD socket isolation, and workload
   start gate.

If the helper has already been upgraded while a legacy attachment is live,
missing trusted state requires independently verified manual cleanup. Pinning
the NBD device is not a migration shortcut.

The November 2026 configuration-file check refuses a volume configuration that
another user could change or substitute
([configuration file](configuration.md#configuration-file)): a daemon started
on one fails attach, and every `maki` command refuses it. Before upgrading,
list the files it would refuse, then replace each listed file with a
`root:maki 0640` copy of its contents (`install` replaces the name, so a
symlink or second link is gone afterwards):

```bash
find /etc/maki/volumes -name '*.toml' \
    \( -type l -o -links +1 -o -perm /022 -o ! -user root \) -print
cp --dereference /etc/maki/volumes/<volume>.toml /root/<volume>.toml.copy
install -m 0640 -o root -g maki /root/<volume>.toml.copy /etc/maki/volumes/<volume>.toml
```

Review the copied contents before installing them. A listed file owned by the
daemon user is still accepted by the daemon, but not by `maki` commands run as
root.

On Debian, the package's `prerm` protects the helper needed for detach.
Removing the package (`apt remove maki`) is refused while any trusted
attachment record exists or a `maki@`, `maki-attach@`, `maki-recover@` or
`maki-workload@` unit is active. A failed `systemctl` query refuses removal
too. On EL9 the RPM's `%preun` applies the same checks to `rpm -e maki`.
The RPM installs dnf protection to prevent removal of dependencies while
Maki is still installed. Even after detach, `dnf remove maki` is refused
([RHEL 9 removal](getting-started/installation-rhel.md#upgrading-and-removal)).

Stop each volume's `maki-workload@<volume>.target` first and wait for its
units to become inactive, as in the [planned stop](#privileged-helper). Do not
drain before the unmount. The target stop unmounts while the daemon still
accepts I/O, and daemon shutdown performs the final drain.

Upgrades are not blocked by either package's removal checks. Neither
[Debian](../packaging/debian/README.md#removal-and-upgrade-behaviour) nor
[RPM](../packaging/rpm/README.md#scriptlets-and-removal) scripts start, stop
or restart services. A running volume keeps its original plugin until its `maki@` unit
restarts. Record the [installed package revision](#prerequisites) and confirm
that each volume was stopped before the upgrade and started again afterwards.
The `version` in `maki status` can be identical across package revisions.

The [2026-09-19 package qualification](qualification/package-topology-migration-validation-2026-09-19.md)
installed a generated pre-upgrade Debian package on a clean Debian 12 VM,
detached two live volumes using that helper, upgraded to the current generated
package without auto-start, and reattached both with unchanged configuration,
credential and logical SQLite hashes. This covers one direct `dpkg -i` path;
signed repositories, downgrade and maintainer-script rollback remain separate
release checks.

### Fresh-host restore of an unchanged v2 backing

Use this procedure only when restoring the same v2 volume UUID, backing data,
crypto compatibility identity and key. A DB-native or legacy-v1 migration uses
the separate process in [durable recovery](durable-recovery.md).

1. Stop database writers and close database connections through the application
   shutdown interface. Unmount the verified filesystem while engine admission
   is open, then require a successful `maki drain` acknowledgement (a VG with
   an additional LV is detached before the drain instead; see the
   [planned stop](#privileged-helper)). Stop
   `maki-workload@<volume>.target` and wait until the workload, attach and daemon
   units are inactive. Run `maki check` before capture.
2. Capture the complete volume backing, volume TOML and root-owned attach TOML.
   A same-host capture must copy data, not clone extents (`cp --reflink=never`;
   see [backing store](deployment/support-matrix.md#backing-store-below-maki)).
   Capture the credential through the deployment's secret-backup mechanism,
   separately from ordinary logs and backups. Record hashes, Maki revision,
   volume UUID, provider identity, filesystem and LVM identities, tool versions,
   and an independent database transaction or content ledger.
3. On the fresh host, install the same qualified runtime and packaged systemd,
   sysusers and tmpfiles artifacts. Recreate package directory modes explicitly;
   in particular `/usr/lib/maki` must be traversable by the `maki` service.
   Run sysusers before restoring ownership because a dynamic service UID may
   differ from the source host.
4. Restore the backing as `maki:maki`, the volume config as `root:maki 0640`,
   the attach config as `root:root 0600`, and the credential as
   `root:root 0400`. Recreate the configured mountpoint, then run `maki volume
   inspect` and the offline check before starting the target.
5. Start the workload target, run `maki-attach verify`, and compare logical DB
   contents and database integrity with the independent ledger. Perform a
   planned drain and restart, then repeat the comparison before accepting the
   restored host.

The [2026-09-17 qualification](qualification/fresh-host-restore-validation-2026-09-17.md)
passed this flow for one graceful local-provider, single-PV/LV, SQLite backing.
It was an ad hoc artifact install. A later
[package and migration campaign](qualification/package-topology-migration-validation-2026-09-19.md)
qualified one generated Debian package upgrade plus stopped-source SQLite
DB-native and legacy-v1 backup/restore. Other distributions, databases,
live/crash-time backup and production cutover remain separate qualifications.

## Growth and cache reload

Maki allocates backing shards lazily within the configured virtual capacity.
Growing the mounted filesystem is a privileged LVM and XFS operation exposed by
`maki-attach grow`. The configured maximum virtual size does not change.
[EL9 testing](getting-started/installation-rhel.md#status-not-qualified)
has not covered `maki-attach grow` on an EL9 kernel.

The read-cache size and TTL are runtime settings. Send the desired values
through the control socket with `maki reload <config> cache --max-bytes SIZE
[--ttl DURATION]`; editing the configuration file alone does not apply them.
Reducing the byte limit evicts entries immediately. The control command
requires a limit of at least one crypto unit, as attach validation does;
`cache.mode = "off"` remains an attach-time setting.
Changing TTL retains insertion times, so a shorter TTL can expire entries on
their next lookup.

## Metrics and health

Status and metrics use in-memory observations and remain callable while a
volume operation or free-space query is blocked. Busy, cached, and unavailable
fields must not be interpreted as current readiness or zero counters; see
[observation freshness and failure limits](observability.md).

`maki metrics` carries every metric SPEC §40 names: request and byte admission
(`maki_active_callbacks`, `maki_plaintext_bytes`), ciphertext queued for
decryption (`maki_ciphertext_bytes`, which `limits.max_ciphertext_bytes`
bounds; the overlay's ciphertext is `maki_overlay_bytes`), the crypto
submission queue (`maki_submission_queue_*`, aliases of
`maki_crypto_pending_*`) and inflight batches and bytes, per-endpoint
inflight work, crypto latency (`_sum`/`_count`), retries, retry-budget tokens,
circuit state (0 closed, 1 open, 2 half-open) and how often each circuit
opened (`maki_circuit_opened_total`, which also counts a circuit that opened
and closed again between two scrapes), failover count, journal size and
sequences, journal sync failures (`maki_journal_sync_failures_total`,
`maki_journal_writeback_uncertain`), checkpoint lag, FLUSH and FUA latency
(`_sum`/`_count`/`_max`), cache hits and misses, backing free space, and volume
state. Per-endpoint values are objects keyed by endpoint name (empty for local
providers). `maki status` lists each endpoint under `crypto.endpoints` with its
circuit, `circuit_opened_total`, validation, inflight RPCs, retry-budget tokens
and `last_failure`: the class, text (cut to 96 bytes of JSON) and age in
milliseconds of the last error that counted against its circuit, kept after the
endpoint recovers, or `null` when it has none. Actual Engine requests and
retained admission slots are separate: `maki_active_requests` counts public
calls, while `maki_admission_slots` and its
legacy alias `maki_active_callbacks` count resource permits. Complete request
latencies and success/error/cancellation totals include resource waits and
unsuccessful outcomes; explicit journal-sync time is separate. See
[metric boundaries](observability.md#request-counts-and-latency-boundaries).
Do not add unit indexes, LBAs, request IDs, or other high-cardinality values as
metric labels.

Writes and trims that admission refuses with ENOSPC are counted by cause:
`maki_write_refusals_reserve_total` (free space below the emergency reserve,
checkpoint headroom and append), `maki_write_refusals_space_unknown_total`
(the reserve is enabled and the backing has no reading or its query failed),
`maki_write_refusals_journal_limit_total` and
`maki_write_refusals_overlay_limit_total` (the journal hard limit or overlay
bound still exceeded after an inline checkpoint). `maki_inline_reclaims_total`
counts the checkpoints a write ran inline at the journal or overlay bound, and
`maki_reclaim_queue_waits_total` the times a write waited behind another
one's inline reclaim; both rising steadily mean the worker's watermarks are
too high or its checkpoints too slow. A refusal below the reserve also wakes
the worker, whose pass `maki_checkpoints_total` counts even when it has
nothing to apply.

Physical release of discarded slots on a `--discard` volume is reported by
`maki_reclamation_pending`, `maki_reclamation_deferred`,
`maki_reclamation_failures_total` and `maki_hole_punch_unsupported` (in
`maki status`, the `reclamation` object). A backing that cannot punch holes
completes every TRIM logically and releases no space; see
[space reclamation monitoring](space-reclamation.md#monitoring).

`maki_checkpoint_lag_bytes` counts durable journal records newer than the
published checkpoint, in bytes including record headers. Repeated writes to
one unit count once per journal record. A TRIM tombstone counts its header.
Unsynced records enter this gauge when they become durable.

`maki_crypto_deadline_exceeded_total` counts crypto encrypt/decrypt calls that
ended because their `bounded-error` deadline expired, whatever error they
returned. Such a call returns the last error an endpoint gave before the
deadline for the RPC batch in progress (one batch of items with its retries and
failovers; a call sent as several RPC batches reports only the current one),
with that error's own class, or `operation deadline exceeded` when no endpoint
failed that batch, so alert on this counter rather than on the error text.
With batching enabled it counts scheduler callers: queue admission,
coalescing, batch-slot waits and RPC time share each caller's budget. Two
expired callers in one coalesced RPC contribute two; a caller contributes only
once even if the dispatcher also observes the deadline. Success, errors that
end a call before its deadline and caller cancellation do not increment it.
Without a scheduler, the metric uses the dispatcher's deadline counter. These
are crypto calls, not Engine or NBD requests, which may issue several crypto
calls.

## Failure handling

- Provider contract or compatibility failures refuse attach.
- A wrong key, key name, or provider type refuses attach (key canary).
- Corrupt metadata, sequence gaps, and failure to reach the required v2 horizon
  at its exact record end fail loudly. Its segment may be absent only when the
  selected checkpoint already covers it. Losing both valid proof copies also
  refuses recovery of an otherwise empty-looking volume.
- A torn final journal tail beyond the proven boundary may be truncated during
  recovery. A missing/stale advisory mark does not weaken the v2 proof rule.
- A failed journal `fdatasync` or required proof publication fails the FLUSH or
  FUA that needed it, and every later barrier keeps failing until the journal has *rewritten* the
  unsynced records, verified them against what it accepted, and synced them
  (a bare retry of `fdatasync` succeeds on Linux without writing anything).
  `maki status` shows `journal_writeback_uncertain: true`, reports `state:
  degraded`, and counts every failed barrier in `journal_sync_failures_total`
  while this lasts; reads keep working. If the
  cached bytes no longer match what was accepted, no barrier can succeed:
  restart the daemon so recovery re-scans the journal and discards what was
  never acknowledged. After a restart, recovery rewrites and verifies every
  segment prefix it accepted before it syncs, then publishes both required
  proofs before READY. New records become checkpoint-eligible only after
  their proof publication succeeds. See [durability ordering and limits](durable-recovery.md).
- A journal write that fails part-way leaves no torn bytes behind: the
  segment is truncated back to its last record before anything is appended
  or the segment is sealed, and the segment is sealed only once a sync
  covering that truncation has succeeded; while the truncation itself
  fails, writes and barriers fail, and `maki status` reports it like a failed sync
  (`journal_writeback_uncertain: true`, `state: degraded`, each failed
  barrier counted in `journal_sync_failures_total`) until a barrier
  succeeds.
- The NBD plugin advertises `nbd.minimum_io`, `preferred_io` and
  `maximum_io` through nbdkit's block-size negotiation. It refuses a
  misaligned or out-of-range request (EINVAL) before any plaintext is copied,
  and serves a longer one (the Linux NBD driver ignores the maximum) in
  chunks of at most `maximum_io`; the engine refuses a larger request
  outright, so the value bounds the memory one engine request pins (R5-038).
- The control socket serves at most 64 sessions at once (further clients wait
  in the listen backlog), closes a session idle for 60 s or a client that does
  not drain a response within 10 s, and runs one `checkpoint`, `reload`, or
  `drain` at a time: a concurrent one is answered `busy` and must be retried.
- `maki-attach detach` compares the request with the trusted attach record
  under the attach lock and refuses one the record does not back (a different
  device, mountpoint, VG or LV, a re-attached volume, a live backend with
  another identity while anything of the recorded attachment remains); see the
  helper section above.
- `maki-attach attach` verifies, before the sentinel is written or the probe
  runs, that the mounted filesystem is stored only on the NBD device it
  connected (device-mapper stacks are walked through sysfs); a filesystem on
  any other device, or a volume group spanning other devices, is refused.
- An attach helper that dies between LVM activation and its mapping record is
  rolled back by the packaged failed-start hook while the daemon still serves
  the device. If the daemon stopped serving first, `cleanup` refuses and
  keeps the record and the mapping; see
  [the manual step](#interrupted-activation-after-the-daemon-stopped).
- An allocated slot that cannot be validated returns EIO, never fabricated zeros.
- A second process cannot attach while the volume lock is held.
- Clean detach requires FLUSH, checkpoint, engine drop, and lock release.
- A write that would push the in-memory overlay past
  `limits.max_overlay_bytes` or `limits.max_overlay_entries` first syncs and
  checkpoints inline; if the checkpoint fails it returns ENOSPC and the
  engine reports `state: degraded` until a later checkpoint succeeds. The
  worker also checkpoints when the overlay reaches half of either bound, so
  the inline path is the exception, not the norm. Reads are unaffected.
- Writes fail with ENOSPC unless fresh backing free space covers
  `backing.journal_emergency_reserve_bytes`,
  `backing.checkpoint_reserve_bytes`, and the projected record and
  segment-header footprint of the write, or when that write would exceed
  `backing.journal_max_bytes` even after an inline checkpoint. An unavailable
  or failed free-space query also fails closed while the emergency reserve is
  enabled; the refusal says which (`the backing reports no free-space reading`,
  or `free-space query failed:` with the query's error), and `maki status`
  shows the last query's error as `backing_free_space_error` until a query
  answers again. A zero emergency reserve disables this admission check while the
  checkpoint reserve still controls the worker. Admission
  refreshes the observation; that threshold check alone does not reserve
  storage. After admission, the Linux file backing uses `posix_fallocate` for
  the exact journal range and physical checkpoint-completion space before it
  publishes the record. A scoped ext4/GCE Persistent Disk campaign verified
  allocation before FUA acknowledgement and an ENOSPC refusal with no sequence
  or journal change; see the
  [physical reservation report](qualification/physical-reservation-validation-2026-09-18.md).
  This does not preallocate untouched slots or cover non-Linux backing behavior.
  It does not cover one metadata store either: an A/B copy that a power loss
  left undecodable is emptied before it is written again, so that store needs
  free blocks and can fail with ENOSPC on a filesystem that has none. The
  checkpoint, barrier or attach that needed it then fails; the other copy and
  the journal are untouched, and it succeeds once space is available.
  A reserve-only refusal leaves existing data readable and does not
  by itself set a checkpoint error or change the engine state. It wakes the
  checkpoint worker for an immediate pass, which deletes covered journal
  segments and punches pending trims, so space a checkpoint can give back
  returns without waiting for the worker's interval. A failed
  checkpoint reports `state: degraded` with its error, cleared by a successful
  checkpoint; the worker retries on its interval and writes retry necessary
  reclaim. Other outstanding failure states can still prevent `ready`.
- `maki reload` returns an error naming the section for any change the running
  daemon cannot apply; only `cache` is applied at runtime today. An error means
  the change was not applied: restart the daemon. A section other than
  `cache`, `retry`, `circuit-breaker`, `batch`, `limits`, `timeouts`,
  `semaphores`, `endpoints` and `credentials` is misuse: `maki` refuses it
  with exit status 2 before it reads the configuration or contacts the
  daemon. With `--socket`, that includes a forgotten section, which leaves
  the configuration's path in its place.
- `maki status`, `metrics`, `checkpoint`, `drain` and `reload` give up when the
  daemon does not answer within 60 s (600 s for `checkpoint` and `drain`); pass
  `--timeout <seconds>` to wait longer. A timeout means the daemon is stalled
  or busy, not that the command was rejected. Commands without a control
  round trip (`volume`, `check`) refuse `--timeout` with exit status 2,
  printing `error: --timeout applies only to the control commands (...)`
  and the usage.
- While the journal cannot be synced (see the writeback item above) `maki
  status` reports `state: degraded` with the reason, and `maki_volume_state`
  is 2, until a barrier succeeds; a successful checkpoint alone does not clear
  it.
- If a storage task panics while it holds the volume write lock (a bug, not
  an I/O error), the engine stops: the in-memory volume may be half updated,
  so every later read, write, trim, FLUSH and checkpoint fails with EIO,
  `maki status` reports `state: degraded` with a reason starting `engine
  stopped:`, and the log has an `ERROR` line. Nothing clears it. Restart the
  daemon; recovery rebuilds the state from disk and keeps every write a FLUSH
  or FUA acknowledged. `maki drain` fails meanwhile, which is correct: it
  cannot prove durability through that state.
- If the background checkpoint worker panics (a bug), background checkpoints
  stop for the life of the daemon: writes are still served, and checkpoint
  only inline when they reach the journal or overlay bound or when `maki
  checkpoint` or `drain` asks. `maki status` reports `state: degraded` with a
  reason starting `checkpoint worker panicked:`, and the log has an `ERROR`
  line. Nothing clears it; restart the daemon to start a new worker.
- When the session of a rollback-protected volume stops
  ([rollback protection](rollback-protection.md)), every later request fails
  with EIO. From the first request that finds the stop, `maki status`
  reports `state: degraded` with a reason starting `rollback session
  stopped:` and the cause, `maki_volume_state` is 2, and the log has one
  `WARN` line with the cause. Nothing clears it. What to do depends on the
  cause:
  - The witness no longer names this writer's state (`remote writer revoked
    or witness changed`, `witness anchor changed while locked`, a missing or
    invalid anchor, or a remote witness's denial or invalid answer). After a
    `maki volume takeover` or `restore`, another writer owns the volume:
    leave this daemon stopped. Otherwise find out what changed the witness
    (a witness directory that is not mounted or was replaced, an older
    anchor put back, a changed allow-list) before you restart it.
  - A commit or a page write whose outcome is uncertain (`manifest commit
    failed: <error>`, `arena page write failed: <error>`). The error says
    what failed. Correct a storage error (a failed sync or write, a full
    filesystem) before the volume is opened again; the reopened volume keeps
    every acknowledged write. A commit the witness refused (a predecessor
    conflict, a denial) is treated as in the item above.
  - A page the committed state references is missing, short or does not
    authenticate (`arena page read failed: <error>`, `rollback arena page
    authentication failed`): media damage looks like this, and so does an
    older copy of a page put back, which is the rollback this protection
    detects. Inspect the backing before you restart: attach refuses the
    volume until every committed page authenticates again.

  With a local witness, restarting the daemon opens the volume again. With a
  remote witness, a restart alone is refused: the stopped daemon's shutdown
  drain fails, so it never releases its session, and the authority refuses
  the next daemon's claim (a predecessor conflict) until an administrator
  replaces the session with `maki volume takeover`, as for a
  [stale or failed writer](remote-witness-service.md#snapshot-takeover-and-restore);
  the takeover keeps every acknowledged write.
- A volume configuration that is a symlink, has a second hard link, is owned
  by a user other than root and the loading process's user, or is writable by
  its group or others is refused before it is parsed, by the daemon (attach
  fails), by every `maki` command that reads it and by `maki-benchmark`; the
  error names the file and the problem. Install it `root:maki 0640`
  ([configuration file](configuration.md#configuration-file)); a file owned
  by the daemon user is accepted only by processes running as that user.
- Volume directories are created `0700` and their files `0600`; a `file`
  credential must be a regular file with no group or other permission bits
  (for example `0600` or `0400`), owned by root
  or by the user the daemon runs as, or attach is refused. A `credential`
  (systemd `LoadCredential=`) has the same owner rule and may also be `0440`
  when its group is the daemon's own or root, as systemd 257 (Debian 13)
  writes them; group write and any access by others are refused (R5-037).
  An empty or whitespace-only credential is refused like a missing one.
- The control socket is `0660` with `control.group`; administrators reach it
  through the `root:maki-admin` `/run/maki-control` tree, while the NBD
  socket stays behind `/run/maki` (`root:maki` 0750), which only the daemon
  user and root (the attach helper) can enter.

Use [Testing and qualification](testing.md) before interpreting a successful
userspace smoke test as production readiness.
