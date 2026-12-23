# Project status

This page is the single authoritative statement of what Maki supports today.
Other documents describe procedures or record evidence; when they disagree
with this page about the *current* state, this page wins and the other
document needs a fix. Dated reports under [`qualification/`](qualification/README.md)
describe what was true when they were written and never claim current state.

Last updated: 2026-12-23. External campaign evidence below runs through
2026-10-05; each report identifies the revision it exercised. See the
[remediation log](review-remediation.md) for implementation changes.

## Release state

| Item | Value |
|---|---|
| Version | `0.1.0` (workspace `Cargo.toml`). No final release; release candidates `v0.1.0-rc.<n>` are tagged only by the [release workflow](releasing.md#publishing-a-pre-release), as GitHub pre-releases |
| Production approval | **Pending.** No configuration of Maki is production-qualified |
| Recommended use | Evaluation and development on disposable Linux hosts |
| Primary platform | Debian 12 (bookworm), Linux 6.1, systemd 252, on Google Compute Engine VMs |
| Architectures | 64-bit Linux targets only: a 32-bit glibc target's `off_t` cannot address a volume file past 2 GiB, so the crates refuse such a target at compile time and the Debian builder refuses `i386`, `armhf` and `armel` |
| Prebuilt packages | Only in GitHub pre-releases from the [release workflow](releasing.md#publishing-a-pre-release): a Debian 12 amd64 `.deb`, a RHEL 9 x86_64 `.rpm` and the source, unsigned, with `SHA256SUMS`; otherwise build from source ([Debian](getting-started/installation-debian.md), [RHEL 9](getting-started/installation-rhel.md)) |
| RHEL 9 | **Not qualified.** The [EL9 RPM](getting-started/installation-rhel.md) uses the same [quick start](getting-started/quickstart.md) as Debian 12. [CI](testing.md#automated-ci) checks CentOS Stream 9 userspace and kernel attachment in a Rocky Linux 9 KVM guest with SELinux enforcing. RHEL itself, AlmaLinux, bare metal and external EL9 campaigns remain untested. [EL9 coverage](deployment/support-matrix.md#el9-coverage) |

A configuration requiring whole-process memory locking or a secure swap
inventory needs Linux for attach and for offline commands using a remote
witness credential. See [security settings](configuration.md#security-settings).

## Volume formats

| Format | Selection | Status |
|---|---|---|
| Superblock envelope v2, mirrored durable proofs | Default for `maki volume create` | Current default; all scoped campaigns below used it unless noted |
| Envelope v3 with durable TRIM and space reclamation | `maki volume create <config> --discard` | Implemented; scoped GCE whole-instance-reset campaigns passed (2026-09-20, and 2026-10-03 after the R5 fixes), kernel `fstrim` reclaimed backing space through XFS/LVM/NBD, and scoped PostgreSQL 15 and 17 crash and lifecycle campaigns passed ([details](space-reclamation.md)) |
| [Sealed metadata v1](configuration.md#sealed-metadata) over v2/v3 | New `maki volume setup` volumes or explicit `backing.metadata_key` | Focused Linux tests only. Earlier campaigns cover ordinary envelopes. No witness or access-pattern protection |
| [Container v1](access-pattern-protection.md), layouts `fixed`, `write-oblivious` and `oblivious` | `maki volume setup --container <layout>` or `[backing.container]` on a new volume | **Experimental.** Focused tests only: crash model, damage, snapshots, I/O traces, native nbdkit kill and restart, and one [measurement of what it shows and costs](qualification/container-observation-2026-12-23.md). No external campaign. `fixed` hides structure and use from one observation of the disk; `write-oblivious` also which data was written, from several or from every write; `oblivious` also which data is read, at about a hundred times the I/O. Times and amounts stay visible without `write_interval_ms`, reads in `write-oblivious` without `reads = "resident"` |
| Rollback-protected backing (local witness) | `[backing.rollback_protection]` on a new volume | **Experimental.** Focused test suites only; not campaign-qualified ([details](rollback-protection.md)) |
| Rollback-protected backing (remote witness V2) | `[backing.rollback_protection.remote]` on a new volume | **Experimental.** TLS 1.3 mutual authentication, authority/wire v2 with private session capabilities, durable compare-and-swap, separate writer namespaces, automatic safe namespace GC and administrator restore/enrollment recovery; optional etcd-quorum replication and identity-pinned frontend failover; automated fault, real-TLS and local 3-member etcd tests, no external campaign ([service guide](remote-witness-service.md)) |
| Legacy envelope v1 | Existing volumes only | Read-only checks with a warning; writable recovery is refused; migrate through [durable recovery](durable-recovery.md) |

There is no in-place format upgrade between envelopes.

## Crypto providers

| Provider | Status |
|---|---|
| `local-aes-gcm-siv` | Supported and used by the local-provider kernel NBD/LVM/XFS campaigns; authenticated and context-bound |
| `local-aes-xts` | Supported; no authenticated integrity, wrong-key detection only through the key canary; not used in external campaigns |
| `remote-http` | Supported; scoped campaigns against a reference provider (loopback, then cross-host TLS 1.2/1.3, mTLS, bearer, failover, credential and CA rotation, shipped sandbox and provider-host reset; SQLite and PostgreSQL 17). No commercial vendor endpoint qualified |
| `remote-websocket`, `remote-grpc` | Supported; scoped campaigns against a reference provider, single-host and cross-host (TLS 1.2/1.3, mTLS, failover, total-outage stall and resume, restart, deep check, shipped sandbox and provider-host reset; PostgreSQL 15 over gRPC). No commercial vendor endpoint qualified |

## Deployment topology

The attachment topology covered by packaged recovery campaigns is one whole
NBD device as a single LVM PV, one VG, one XFS data LV, attached through
`maki-attach` with `fs_uuid` and
`[lvm_identity]` pins, under the packaged systemd lifecycle. Everything else is
enumerated, with its status, in the [support matrix](deployment/support-matrix.md).

## Databases and workloads

| Workload | Status |
|---|---|
| SQLite WAL (`synchronous=FULL`) | Scoped campaigns: installed lifecycle with nbdkit crashes, fresh-host restore, package upgrade, migration, provider outage |
| PostgreSQL 15 (checksums, `fsync`, `synchronous_commit`, `full_page_writes` on) | Scoped postmaster-`SIGKILL` crash and lifecycle campaigns on Debian 12, including v3 discard under load and a remote gRPC reference provider; `pg_amcheck` passed. Production profiles and long runs open |
| PostgreSQL 17 (same durability settings) | One scoped crash and packaged LVM lifecycle campaign on Debian 13 over a per-item HTTP reference provider, with `fstrim` and an endpoint outage under load; `pg_amcheck` passed. Production profiles and long runs open |
| Other databases and object stores | Not tested |

## Failure-injection evidence

| Tier | Status |
|---|---|
| Deterministic simulation (model, crash, fault, chaos, fuzz) | Passing in CI and release gates |
| Native nbdkit process kill, cgroup CPU/freeze/OOM | Scoped campaigns passed; constrained-recovery RSS measured for one profile |
| Firecracker guest loss, GCE whole-instance hard reset | Scoped campaigns passed (v2 and v3) |
| Remote provider-host hard reset | One scoped Debian 12 cross-host campaign passed for HTTP, WebSocket and gRPC; sequential fsync'd files, reference provider, approximately 12–20 s stalls |
| Physical power loss, QEMU power cuts, 72-hour mixed soak | **Open** |

The October boundary-review fixes are merged in `main`. The scheduled
[CI run 39109347979](https://github.com/seo-rii/maki/actions/runs/39109347979)
passed all six jobs on `e50bcea0857de5750ef8ae4f06d40bbb51dfce0d`, including
both Windows toolchains, release/native gates and real three-member etcd
qualification. The [boundary review record](review-boundaries-2026-10-15.md#main-verification--2026-10-19)
maps the original findings to corrections and their remaining scope.

## Runtime cache settings

An enabled read cache accepts byte-limit and TTL updates through the control
socket and `maki reload <config> cache --max-bytes SIZE [--ttl DURATION]`.
Omitting TTL preserves it. Invalid fields leave both settings unchanged;
cache mode and payload verification still require a restart.
See [cache reload](operations.md#growth-and-cache-reload).

## Campaigns after the R5 fixes

Each of these scoped campaigns is a dated record; the
[qualification index](qualification/README.md) lists them all.

- 2026-10-03, Debian 12 on GCE: ten v3 discard resets, kernel `fstrim`
  reclamation through XFS/LVM/NBD, the `nosuid,nodev` mount, attach-config
  ownership and the packaged quick start under the `maki@.service` sandbox
  ([record](qualification/r5-hardware-validation-2026-10-03.md)); PostgreSQL
  15 crash and lifecycle tests on a v3 volume with `fstrim` under load, and
  three lifecycles under the adopted syscall filter
  ([record](qualification/database-discard-pressure-validation-2026-10-03.md)).
- 2026-10-04: all three remote transports under that filter, each with mTLS,
  endpoint failover, a total-outage stall and resume, `fstrim` and a
  restart, with no syscall outside `@system-service`
  ([record](qualification/remote-transport-syscall-filter-validation-2026-10-04.md));
  PostgreSQL 15 over remote gRPC with an endpoint outage under load, under
  the packaged unit including `MemoryDenyWriteExecute=yes`
  ([record](qualification/remote-database-zero-mdwe-validation-2026-10-04.md)).
- 2026-10-04 and 10-05, Debian 13 (systemd 257, glibc 2.41, Linux 6.12): all
  three remote transports under the shipped sandbox, with latency and packet
  loss, and NBD zeroing
  ([record](qualification/debian13-remote-transport-validation-2026-10-04.md));
  it needs `fc8d697` or later, and ran with nbd-client 3.27 built from
  source, which the helper no longer uses (see the limitations below).
  PostgreSQL 17 over a per-item HTTP mapping with the packaged `maki-attach`
  LVM lifecycle
  ([record](qualification/debian13-postgresql-http-validation-2026-10-05.md)).
- 2026-10-05, Debian 12, client and provider on separate VMs with the
  provider reached by its internal DNS name: all three remote transports
  under the shipped sandbox
  ([record](qualification/cross-host-sandbox-validation-2026-10-05.md));
  hard resets of that provider host during fsync'd writes stalled the
  writer for 12–20 s per transport, with no failed write and no lost
  acknowledged data
  ([record](qualification/provider-host-reset-validation-2026-10-05.md)).

## Known limitations

- Linux backing files and locks must be regular files with one hard link.
  Hardlink-based backing copies are unsupported while the extra links exist.
  The check occurs on open; later link creation and already-open handles are
  outside its protection ([namespace boundary](architecture.md#backing-namespace)).
- Maki's space reservation (`posix_fallocate`) holds only where the backing
  filesystem overwrites allocated blocks in place. Backing files must not
  share extents with reflink copies (`cp --reflink`, and coreutils 9 `cp` by
  default on XFS or btrfs) or btrfs snapshots, and a copy-on-write backing
  filesystem (btrfs with its default copy-on-write data, ZFS) is unsupported:
  there an overwrite needs new space and can fail with ENOSPC despite the
  reservation. btrfs with NOCOW backing files is not qualified. Maki detects
  neither shared extents nor copy-on-write
  ([backing store](deployment/support-matrix.md#backing-store-below-maki),
  [copy-on-write filesystems](deployment/support-matrix.md#copy-on-write-filesystems)).
- Admission limits cover Maki-owned engine work and plugin handles.
  nbdkit owns sockets and threads before plugin open; these limits do not
  establish a process-wide cap on negotiation resources.
- Dirty-XFS full stop, repeated recovery timeout/OOM convergence, and
  interruption at every attach step still need campaigns on the current
  integrated revision. Shutdown procedures now allow unmount writes before
  drain. Failed attach startup can schedule the workload recovery coordinator,
  and completed recovery work and each request of the attach's endpoint
  probes that ends can extend the daemon startup deadline; neither
  establishes installed-stack convergence or persistent replay progress across
  repeated interruptions. Follow the [first production campaign](deployment/first-production-candidate.md)
  and [review scope](review-boundaries-2026-10-15.md#known-operational-items).
- Default v2/v3 backings cannot detect restoration of an older, internally
  valid volume image (historical rollback). Only the experimental
  rollback-protected backing addresses this, and it is not qualified.
- On Linux, a backing root the user may not write (a read-only mount, for
  example) is checked and inspected read-only; on other platforms every root
  opens as before. A read-only check cannot show that what it reads is on
  disk, or make the rewrites and repairs recovery makes, so its deep verdict
  is `unproven`, never `clean`. A rollback-protected backing whose root or
  witness directory the user may not write, and every one with a remote
  witness, is read through a read-only view that
  authenticates it as attach does, writes nothing and asks a remote
  authority only to inspect, three times per command (four for `check
  --deep`) however large the volume; it takes the writer's locks shared, so
  these commands refuse such a backing while a daemon holds it
  ([checking a backing that cannot be written](operations.md#checking-a-backing-that-cannot-be-written)).
  With a remote witness, attach refuses a configuration that does not match
  the volume before it claims a writer at the authority.
- `local-aes-xts` returns garbage rather than an error for a wrong key once
  the canary check is bypassed by an empty volume; use `local-aes-gcm-siv`.
- A remote provider that changes its key while its circuit stays closed is
  not detected before the next attach, and writes it acknowledged meanwhile
  are unreadable through its peers. One that changes it during an outage
  (its circuit opened) is validated again, the key canary included, before
  it serves ([key binding](operations.md#key-binding-at-first-attach)).
- Remote transport libraries may keep plaintext copies outside `SecretBuffer`,
  and stack temporaries of the local cipher implementations are outside the
  `secure-buffers` page lock ([transport memory](transport-memory.md)).
- A TLS failure on an established gRPC connection (a record that does not
  decrypt, a fatal alert, a TLS 1.3 server's refusal of the client
  certificate, which arrives after the handshake) is reported with a
  retryable status (`grpc status Unknown`, `Cancelled` or `Unavailable`)
  counted as sent, not as a TLS authentication or protocol failure: the
  HTTP/2 library does not keep the TLS error. HTTP and WebSocket report the
  same failures as endpoint failures when they read the bad record or the
  server's alert before the connection is lost; a connection reset first
  leaves a retryable lost connection on every transport
  ([provider error signals](configuration.md#provider-error-signals)).
- Over TLS 1.2 with an AES-GCM cipher suite, every 2^24 records a remote
  transport's connection runs out of traffic keys and rustls closes it: the
  requests in flight on it fail as a lost connection counted as sent, so a
  provider that is not `retry_safe` fails them. No transport retires a
  connection before its limit. A busy gRPC or WebSocket connection, which
  carries all of a provider's requests, reaches it after hours at several
  hundred requests per second; an endpoint that offers TLS 1.3 never does
  ([provider error signals](configuration.md#provider-error-signals)).
- An endpoint address that does not answer still costs time on every
  connect. All three remote transports try the other address family 300 ms
  after the first, so a dead IPv6 route before a live IPv4 address costs
  about 300 ms. Within a family each transport gives each address a share
  of the timeout, so a dead address before a live one of the same family
  (two IPv4 addresses, say) costs its share: half the timeout for two. With
  less than 600 ms of a connect left, the WebSocket transport starts the
  other family halfway to its deadline instead, and with a `timeout` under
  600 ms the gRPC transport halfway through it. The HTTP transport cannot:
  the 300 ms is set in hyper-util's connector, which reqwest builds and
  offers no way to change or to replace
  ([architecture](architecture.md#provider-boundary) says why), so
  with an HTTP `timeout` of 300 ms or less the other family is never tried
  when the first one does not answer, and below 600 ms it has less than
  half of the time; such a `timeout` is accepted with a warning. The HTTP
  shares are fixed, as in the gRPC connector: each of a family's `n`
  addresses may take `timeout / n`, however soon the one before it failed,
  so one refused at once does not pass its time on, and a live address
  slower to accept the connection than its share is given up. The tests
  reach IPv6 only on loopback, and a route that drops packets only as a
  packet filter in a private network namespace (a root-only test).
- Recovery uses a 1 MiB replay grouping target; a permitted single record
  can be larger. Live replay payload storage is bounded by 1 MiB plus
  `max_ciphertext_size`, with record/index metadata and shard maps/catalogs
  additional ([recovery memory](durable-recovery.md)). The journaled overlay is
  bounded by `limits.max_overlay_bytes`/`max_overlay_entries`, but a total-RSS
  bound for arbitrary geometry, provider and cache settings is unestablished.
  Opt-in `security.memory_budget` now checks an explicitly measured cgroup-v2
  ceiling, visible ancestor headroom and memlock before recovery and READY.
  The service manager applies the kernel limit; this does not establish a
  universal minimum RAM requirement or reserve runtime headroom
  ([configuration](configuration.md#measured-memory-budget)).
- The volume's XFS filesystem is mounted `nosuid,nodev`; workloads that need
  setuid programs or device nodes on it are not supported.
- A per-item HTTP mapping (no `body.items_path`) makes one round trip per
  unit: a request's units go out concurrently (R5-039), but on Debian 13 a
  per-item HTTP volume did 0.61 MiB/s of sequential direct I/O with
  10 ms ± 5 ms of loopback latency and 0.16–0.17 MiB/s with 1 % loss added;
  prefer a batched mapping
  ([record](qualification/debian13-postgresql-http-validation-2026-10-05.md)).
- Below the backing's emergency reserve plus checkpoint headroom, writes are
  refused. A filesystem on the volume can then neither delete files nor run
  `fstrim` (XFS returned EIO for both); recover by freeing space on the
  backing filesystem. Raw discards need no checkpoint headroom and are still
  admitted while free space covers the emergency reserve and their journal
  records.
- Automatic dead-daemon cleanup supports the pinned single-PV/single-data-LV
  XFS topology. A sidecar LV passed attach/detach, but multi-mapping and other
  device-mapper recovery layouts fail closed and need operator diagnosis
  ([storage recovery limits](storage-recovery.md#remaining-recovery-limits)).
  A daemon that stops while an attach is between LVM activation and its
  mapping record, with the helper gone as well, leaves an unused mapping that
  takes [one manual step](operations.md#interrupted-activation-after-the-daemon-stopped)
  to remove.
- No NBD client package is needed: the privileged helper negotiates with the
  daemon's socket and connects the kernel device over netlink itself, and
  refuses an export without FLUSH and FUA. Every external campaign that
  attached a kernel NBD device did so through nbd-client (3.27.1 where the
  report names the version; 3.24 in the 2026-09-02 privileged run) and
  predates the helper's own connect; the others attached none. Unit
  tests, tests against a real nbdkit and Maki's plugin, a root-only kernel
  test in CI (whose runners load the `nbd` module) and CI's whole attachments
  (next item) cover the helper's connect; no external campaign has run it yet.
- On every change, CI's `kernel-lifecycle` job drives whole attachments
  through the kernel NBD, udev, device-mapper, LVM and XFS of a disposable
  GitHub Ubuntu runner, not the Debian 12 primary platform
  ([testing](testing.md#automated-ci)): the privileged runner's attach,
  detach while another process holds the device open, nbdkit killed under
  the mount and cleaned up on both of cleanup's paths, the Debian guide's
  install steps and the quick start as written, whose volume `maki volume
  setup` creates and `maki-attach provision` provisions (also with the
  provisioning stopped once, at `mkfs.xfs` or at `vgchange`, and continued),
  under systemd with the installed units,
  and three volumes stopped together while their devices are held open.
  These are local-provider volumes on GitHub's runner kernels, and nbdkit is
  killed only while the filesystem is idle after a sync. How often something
  holds a device open at a detach on a production host has not been
  measured. What the job's runs showed is in the
  [remediation log](review-remediation.md#third-follow-up-round-2026-11-27-aud-205aud-210).
- On every change, CI's booted-host jobs boot Debian 12's generic cloud image
  (Debian's standard kernel, Linux 6.1) and Rocky Linux 9.9's GenericCloud
  image with SELinux enforcing as KVM guests on GitHub runner VMs, a fresh
  guest per suite, with images pinned by digest
  ([testing](testing.md#automated-ci)). In one guest per distribution, as
  root on its own kernel, systemd and udev, the installation guide's host
  steps (the RHEL guide's on Rocky Linux) and the quick start, with its
  `maki volume setup` and `maki-attach provision`, run as written with the
  package built from the
  commit on that distribution; in another, as the guest's user `ci` with
  passwordless sudo, the privileged runner's lifecycle runs with that
  package's binaries. On Rocky Linux the job requires, after either suite,
  SELinux still enforcing, auditd active and no AVC that names Maki or an
  NBD device, and after the guides the nbdkit of `maki@` in
  `unconfined_service_t` and the file labels the RHEL guide lists. These are
  virtual machines on GitHub's hardware with QEMU's user-mode network, not
  bare-metal hosts, Rocky Linux is a rebuild of RHEL rather than RHEL, and
  the jobs use the local provider, one volume at a time and no power loss.

## Where the evidence lives

- Automated coverage and release gates: [testing](testing.md).
- Dated external campaigns and reviews: [qualification index](qualification/README.md).
- Review findings and fixes: [remediation log](review-remediation.md).
- Remaining external checks before any production approval:
  [external qualification checklist](testing.md#external-qualification-checklist).
