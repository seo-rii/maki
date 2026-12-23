# Support matrix

This page answers "does Maki work on my setup?" in one place. It separates the
three layers that are easy to confuse:

```text
        workload (database, files)
                 │
   exported stack: XFS ─ LV ─ VG ─ PV ─ /dev/nbdN     ← "above Maki"
                 │
              Maki nbdkit plugin (ciphertext journal, slots)
                 │
   backing store: directory on a local filesystem       ← "below Maki"
                 │
              host: kernel, distribution, VM or metal
```

Status words have fixed meanings:

| Word | Meaning |
|---|---|
| **Campaign passed** | An external, disposable-host campaign recorded under [`qualification/`](../qualification/README.md) exercised it. Scoped, not production approval |
| **Expected** | The code path is exercised by automated tests or has no environment-specific behavior, but no external campaign covered it |
| **Not qualified** | Nothing prevents it, but Maki makes no claim; qualify it yourself before relying on it |
| **Refused** | The helper or daemon detects it and fails closed |
| **Unsupported** | Outside the design; do not use |

Current overall state is in [status](../status.md).

## Host platform

| Platform | Status | Notes |
|---|---|---|
| Debian 12 (bookworm) on Google Compute Engine, Linux `6.1.0-*-cloud-amd64` | **Campaign passed** | Broadest coverage: kernel NBD/LVM/XFS, systemd lifecycle, package, database, workload-VM and provider-host reset campaigns. Those that attached a kernel NBD device did so through `nbd-client` (3.27.1 where the report names the version; 3.24 in the 2026-09-02 privileged run), before the helper connected NBD devices itself; the workload-VM reset campaigns used userspace libnbd |
| Debian 12 on KVM (other hypervisor) | **Campaign passed** (rootless data path only) | nbdkit/libnbd/fio path; kernel attachment not run in that campaign. On every change CI also boots Debian 12's generic cloud image (Linux 6.1) as a KVM guest on a GitHub runner VM and runs the Debian guide's install steps and the quick start (`maki volume setup`, `maki-attach provision`) with the package built from the commit, and in another guest the privileged runner's lifecycle ([testing](../testing.md#automated-ci)); that is CI, not a campaign, and the guest is a virtual machine on GitHub's hardware, not a bare-metal host |
| Firecracker microVM guest | **Campaign passed** (guest crash only) | 20 abrupt VMM kills; the L1 host and its caches stayed alive |
| Debian 13 (trixie) on Google Compute Engine, Linux `6.12.*-cloud-amd64` | **Campaign passed** (scoped) | Remote HTTP/WebSocket/gRPC lifecycles under the shipped sandbox, netem latency and loss, NBD zeroing, with XFS directly on the NBD device ([record](../qualification/debian13-remote-transport-validation-2026-10-04.md)). Needs `fc8d697` or later (R5-037, R5-038). The campaigns ran with a source-built `nbd-client` 3.27, which the helper no longer uses. PostgreSQL 17 then passed its crash and lifecycle scenario under the packaged `maki-attach` LVM lifecycle ([record](../qualification/debian13-postgresql-http-validation-2026-10-05.md)) |
| Later Debian releases | Not qualified | Check that systemd ≥ 249 is available |
| Ubuntu 22.04 / 24.04 | Not qualified | Same requirements; the Debian packaging is not built for Ubuntu |
| RHEL 9 and related EL9 distributions | Not qualified | [RPM installation](../getting-started/installation-rhel.md) with BaseOS and AppStream. CI checks CentOS Stream 9 userspace and the kernel attachment on Rocky Linux 9.9 with SELinux enforcing. No tests on RHEL itself or AlmaLinux, and no external EL9 campaign. See [EL9 coverage](#el9-coverage) |
| Fedora | Not qualified | Not built or tested; the RHEL 9 RPM is built against EL9's glibc and package names |
| RHEL 8 and its rebuilds | Unsupported | systemd 239 lacks the recovery unit's `OnSuccess=` |
| Bare metal (any distribution) | Not qualified | Physical power-loss durability is an **open** gate; see [failure evidence](../status.md#failure-injection-evidence) |
| AWS EC2, Azure, other clouds | Not qualified | Reset semantics of the block service differ from GCE Persistent Disk |
| Windows | Unsupported for the data plane | CI builds the workspace and runs its portable tests; nbdkit plugin and privileged helper are Linux-only |
| macOS | Unsupported for the data plane | Never built or tested: no CI job runs on macOS, so whether the portable crates build there is unchecked |

Whole-process locking and the enforced swap check require Linux. This applies
to attach and to offline commands using a remote witness identity.
See [security settings](../configuration.md#security-settings).

Both the [Debian 12 package](../getting-started/installation-debian.md) and
the [RHEL 9 RPM](../getting-started/installation-rhel.md) require nbdkit
1.32.5 or later, LVM2 with `fullreport` and `--devices`, xfsprogs, util-linux,
kmod and systemd ≥ 249 for the recovery unit's `OnSuccess=`. The helper
connects the device itself through the kernel's `nbd` module. It needs
generic netlink and the sysfs backend identifier. No NBD client package is
required.

### EL9 coverage

- In a CentOS Stream 9 container on Ubuntu's kernel, CI builds, installs
  and removes the RPM, checks the nbdkit plugin ABI and runs the helper,
  attach and plugin tests against nbdkit 1.38.
- In Rocky Linux 9.9 KVM guests, CI runs the RPM installation, the
  [quick start](../getting-started/quickstart.md) including LVM/XFS
  provisioning, and the privileged attach lifecycle. Checks include auditd,
  SELinux denials related to Maki or NBD and the daemon's
  `unconfined_service_t` domain. Only Rocky's kernel runs these
  [EL9 guest tests](../testing.md#automated-ci).

Keep the host's [LVM devices file](../getting-started/installation-rhel.md#the-lvm-devices-file)
unchanged. The RPM requires `nbdkit-server`, conflicts with `nbdkit` and
`nbdkit-selinux`, and installs dnf protection. After detaching all volumes,
use [`rpm -e maki`](../getting-started/installation-rhel.md#upgrading-and-removal).

## Explicit memory admission

| Policy | Status | Notes |
|---|---|---|
| Measured `security.memory_budget` with Linux cgroup v2 | Expected | Requires a finite matching leaf `memory.max`, no `memory.high` below it, adequate visible ancestor headroom and `RLIMIT_MEMLOCK`, checked before recovery and READY. The service manager applies the limit; full host cgroup visibility is required for ancestor assessment. No universal minimum RAM or sustained headroom guarantee ([configuration](../configuration.md#measured-memory-budget)) |
| Budget with missing/mismatched/unlimited leaf cgroup policy | Refused | No guessed limit or silent downgrade; omit the optional stanza to retain existing behavior |
| Replay payload storage | Geometry-dependent | 1 MiB grouping target plus one `max_ciphertext_size` payload; metadata, provider/cache buffers and filesystem cache are separate costs. This is not a total-RSS ceiling ([recovery](../durable-recovery.md)) |

## Backing store (below Maki)

The backing is an ordinary directory (`backing.root`). Maki relies on the
filesystem honouring `fdatasync`, directory `fsync`, `posix_fallocate`, file
locks and atomic rename, and on it overwriting allocated blocks in place
([copy-on-write](#copy-on-write-filesystems)). It also relies on a file never
showing old blocks after a crash: a truncation that was synced is durable,
and a file grown after it reads as zeros where nothing was written. The
journal's tail truncation, the shard data files and the A/B metadata stores
(SPEC §43) depend on that. ext4 mounted with `data=writeback` does not give
it: the kernel's ext4 documentation says that mode can leave stale data
exposed in recently written files after an unclean shutdown. The rows below
do not distinguish mount options.

| Backing | Status | Notes |
|---|---|---|
| GCE balanced/standard Persistent Disk, ext4 | **Campaign passed** | Physical reservation, whole-instance reset, database and package campaigns |
| Single local NVMe/SATA SSD or HDD, ext4 | Expected | Same code path; write-cache and power-loss behaviour of the device are not qualified |
| Single local disk, XFS as the *backing* filesystem | Expected | Not exercised externally. Backing files must not share extents with reflink copies (below) |
| btrfs with its default copy-on-write data, ZFS | Unsupported | Every overwrite of written data needs new space, which `posix_fallocate` does not reserve ([copy-on-write](#copy-on-write-filesystems)) |
| btrfs with NOCOW backing files (`chattr +C` on the backing directory before volume creation) | Not qualified | Unshared NOCOW extents are overwritten in place; snapshots and reflinks still share them. Not exercised, and Maki does not check the attribute ([copy-on-write](#copy-on-write-filesystems)) |
| Software RAID (`mdadm`) below the backing filesystem | Not qualified | Correctness depends on the array honouring FLUSH/FUA to all members; see [RAID](raid.md) |
| Hardware RAID controller below the backing filesystem | Not qualified | Depends on controller cache policy (battery-backed write cache or write-through) |
| LVM (plain, thin, cache) below the backing filesystem | Not qualified | The daemon does not inspect what is under its filesystem |
| dm-crypt below the backing filesystem | Not qualified | Redundant with Maki's own encryption; permitted |
| Network filesystems (NFS, SMB/CIFS) | Unsupported | Locking, `fsync` and directory-sync semantics are not honest enough for the durability model |
| FUSE filesystems, 9p/WSL mounts | Unsupported for durability claims | Development only |
| tmpfs, RAM disks | Unsupported for production | Tests use RAM filesystems deliberately; data does not survive a reboot |
| [Sealed metadata v1](../configuration.md#sealed-metadata) | Expected | New setup default over v2/v3. Local key required for offline checks. No in-place conversion, witness combination or external campaign |
| [Container v1](../access-pattern-protection.md) (`fixed`, `write-oblivious`, `oblivious`) | Expected (experimental) | Takes its whole size from the start; a thin-provisioned, deduplicating or copy-on-write filesystem below it gives observers earlier versions. Local key required for offline checks. No witness combination or external campaign |
| Remote-witness protected backing V2 | Expected (experimental) | Separate durable TLS authority/wire v2 with private session capabilities, exact compare-and-swap and physically separate writer namespaces; safe automatic namespace GC, same-identity initial-enrollment recovery and optional etcd-quorum replication with frontend failover. Admin-only same-identity restore advances epoch/generation. GC requires Linux statx mount IDs (kernel 5.8+) and shared advisory-lock semantics; unsupported cleanup postpones reclamation. No external qualification ([service guide](../remote-witness-service.md)) |
| Snapshot- or restore-managed filesystems | See limitation | Restoring an older backing image is not detected by default formats ([rollback protection](../rollback-protection.md)) |

The backing directory and its ancestors must be real directories (no
symlinks) on Linux. The backing directory itself must be owned by the daemon
user, mode `0700`; its ancestors need not be (the packaged `/var/lib/maki` is
`root:maki` `0750`).
Backing files, including volume locks, must be regular files with exactly one
hard link. Linux checks this on open and refuses existing hardlink aliases,
including hardlink-based backing copies. The check cannot prevent later link
creation or revoke already-open handles; filesystem ownership and permissions
must protect the backing namespace and inodes
([details](../architecture.md#backing-namespace)).

Backing files must not share extents with copies. On a filesystem with
reflinks (XFS formatted with `reflink=1`, the `mkfs.xfs` default including
Debian 12; btrfs), `cp --reflink` makes such a copy, and GNU coreutils 9 `cp`
(Debian 12 ships 9.1) does so by default (`--reflink=auto`). `posix_fallocate`
then succeeds without unsharing the extents, so Maki's space reservation does
not cover an in-place overwrite: a checkpoint's slot write, or recovery's
rewrite of journal records, is copy-on-write, needs new space and fails with
ENOSPC when the filesystem has none left. This applies to the original and to
the copy. A failed checkpoint degrades the volume and writes are refused
once the journal cannot be reclaimed; acknowledged writes stay in the journal,
so it is an availability failure, not data loss. Make backing copies with
`cp --reflink=never` (or a tool that copies data rather than cloning extents),
and do not run a volume while its files still share extents with another copy.
Maki does not detect shared extents.

### Copy-on-write filesystems

A copy-on-write filesystem voids the reservation without any copy. btrfs
writes file data copy-on-write by default: `posix_fallocate` allocates the
range, but once data has been written there, every overwrite goes to newly
allocated space. Maki rewrites data in place routinely: a checkpoint rewrites
a unit's slot, each barrier (FLUSH or FUA) that makes new journal records
durable and each checkpoint rewrite A/B metadata copies, and recovery rewrites
journal records. On a full filesystem those writes fail with ENOSPC; a barrier
is then refused rather than acknowledged, and a failed checkpoint degrades the
volume as above. ZFS always writes changed blocks to new space, so no setting
avoids this there. Such a backing is unsupported.

btrfs overwrites the data of a NOCOW file in place unless it falls back to
copy-on-write, which it does at least for an extent that a snapshot of the
subvolume or a reflink copy shares; the shared-extent rule above therefore
still applies. Set the attribute on the backing directory before
`maki volume create` writes any file into it
(`chattr +C /var/lib/maki/<volume>`): files and directories created in it
afterwards inherit it. `chattr +C` on a file that already holds data has no
defined effect (chattr(1)), so an existing volume's files are not converted in
place, and the `nodatacow` mount option applies only to files created while it
is in effect. `lsattr` shows `C` on a NOCOW file. NOCOW also turns off btrfs
data checksums and compression for those files. This configuration is not
qualified: Maki checks neither the filesystem nor the attribute, and whether
btrfs can still refuse these overwrites for lack of metadata space has not
been examined.

## Exported stack (above Maki)

`maki-attach` owns this layer. It attaches `/dev/nbdN`, activates exactly one
volume group on it, mounts exactly one XFS logical volume and verifies the
identity of each layer before and after every change.

| Topology on `/dev/nbdN` | Status | Notes |
|---|---|---|
| Whole device as one PV → one VG → one XFS data LV | **Campaign passed** | The qualified topology; pin `fs_uuid` and `[lvm_identity]` |
| Same VG with an additional LV (for example a sidecar LV) | **Campaign passed** (attach and fail-closed cleanup) | Attach and detach work while the daemon serves reads. The narrow cleanup fallback for a dead or drained daemon applies only to a single mapping, so recovery of a multi-LV VG needs operator diagnosis, and a planned stop that takes a `maki drain` acknowledgement must detach before draining ([planned stop](../operations.md#privileged-helper)) |
| PV on a partition of the NBD device | Not qualified; packaged growth refused before mutation | Partitions are inventoried and mixed whole-device/partition PVs are refused; read [LVM activation checks](../storage-recovery.md#checking-lvm-before-activation) first |
| VG that also spans other block devices | **Refused** | The filesystem must be stored only on the NBD device Maki connected |
| LVM cache (`cachevol`) layouts | **Refused** at activation | |
| LVM thin pools and thin LVs, VDO, classic snapshots and their origins | **Refused** at activation | Their name-layered mappings (`<vg>-<lv>-tpool`, `-vpool`, `-cow`, `-real`) cannot be verified after activation ([LVM activation checks](../storage-recovery.md#checking-lvm-before-activation)) |
| LVM RAID LVs, other internal device-mapper layers | Not qualified; fail closed in cleanup | Activation may succeed, but recovery paths refuse anything except the single-target mapping |
| ext4, btrfs or another filesystem on the LV | Unsupported by the helper | The helper verifies XFS `TYPE` before mounting |
| Filesystem directly on `/dev/nbdN` without LVM | Unsupported by the helper | Usable only by hand; no trusted record, no verify gate, no packaged recovery |
| `mdadm`/LVM RAID across several Maki devices | Unsupported | Each `maki-attach` instance owns one device; see [RAID](raid.md) |
| Swap on the exported device (directly or via LVM/MD/dm-crypt) | **Refused** when `require_secure_swap_policy` is on | Paging Maki out must never require Maki |
| Multiple NBD connections to one export | **Refused** | `nbd.connections` must be `1` |

Growth: `maki-attach grow --size-bytes` extends the data LV within the VG's
free space and grows XFS; the NBD device size (`volume.max_virtual_size`) is
fixed at creation.

## Workloads

| Workload | Status | Notes |
|---|---|---|
| SQLite WAL, `synchronous=FULL` | **Campaign passed** | Several campaigns with an external fsynced ACK ledger |
| PostgreSQL 15 with checksums, `fsync`, `synchronous_commit`, `full_page_writes` | **Campaign passed** (scoped, Debian 12) | Local-provider and remote gRPC crash/lifecycle scenarios, including v3 discard under load; production profiles and long runs remain open. [PostgreSQL deployment guide](postgres.md) |
| PostgreSQL 17 with the same durability settings | **Campaign passed** (scoped, Debian 13) | Per-item HTTP reference provider, packaged `maki-attach` LVM lifecycle, postmaster crash, endpoint outage, `fstrim`, ACK ledger and `pg_amcheck` ([record](../qualification/debian13-postgresql-http-validation-2026-10-05.md)); production profiles and long runs remain open |
| PostgreSQL versions/settings beyond those scoped campaigns, MySQL/MariaDB, ClickHouse, MinIO | Not qualified | |
| Docker containers with bind mounts of the mountpoint | **Campaign passed** | Containers must be recreated by the lifecycle, not restarted independently |
| Plain file storage | Expected | |

## Runtime cache configuration

| Change | Status | Notes |
|---|---|---|
| Read-cache byte limit and TTL | Expected | Applied together after complete validation through the control socket. Existing entries retain insertion times. `maki reload <config> cache --max-bytes SIZE [--ttl DURATION]`; [procedure](../operations.md#growth-and-cache-reload) |
| Cache mode and `verify_on_hit` | Restart required | The live reload accepts only `max_bytes` and optional `ttl`; unsupported fields are refused |

## Crypto providers and formats

See [status](../status.md#crypto-providers) and
[status: volume formats](../status.md#volume-formats).

## How to read a report

Each campaign report names its revision, image, machine type, kernel, tool
versions and exactly what it did not do. A "Campaign passed" entry above
inherits every one of those limits. The
[external qualification checklist](../testing.md#external-qualification-checklist)
lists what remains before any production approval.
