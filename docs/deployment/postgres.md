# PostgreSQL deployment guide

This guide assembles the **production profile** for one PostgreSQL cluster on
one Maki volume: the data-plane configuration, the pinned attach
configuration, the credential, the registered workload unit and the checks
around them. The profile is spread across several reference documents; this
page puts it in one order and links to each rule.

The worked example and [file set](../../examples/postgres-local/README.md)
use PostgreSQL 15 on [Debian 12](../getting-started/installation-debian.md).
For [RHEL 9](../getting-started/installation-rhel.md), review the
[AppStream differences](#rhel-9-appstream) before provisioning anything.
The [PostgreSQL campaigns](../status.md#databases-and-workloads) cover
specific Debian deployments. Production approval is still pending.

## RHEL 9 AppStream

First run the [Maki quick start](../getting-started/quickstart.md) on a
disposable host. EL9 CI exercises that storage lifecycle with the RPM.
It does not exercise PostgreSQL. For an evaluation with
[Red Hat's PostgreSQL packages](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/configuring_and_using_database_servers/using-postgresql_configuring-and-using-database-servers),
use the Maki settings and storage layout in steps 1–4. Adapt the database
steps below before running them.

| Check | Debian 12 example | RHEL 9 AppStream |
|---|---|---|
| Cluster tools | `pg_lsclusters`, `pg_createcluster` | `postgresql-setup` for the selected stream |
| Unit to register, verify and wait for | `postgresql@15-main.service` | `postgresql.service`. Inspect `systemctl cat postgresql.service` first. |
| Workload drop-in directory | `/etc/systemd/system/postgresql@15-main.service.d/` | `/etc/systemd/system/postgresql.service.d/` |
| Data directory | `/srv/postgres/15/main` on the Maki mount | The default `/var/lib/pgsql/data` lies outside the example mount. Configure the service and initialization tool to use the same directory under `/srv/postgres`. |

Before initializing a new cluster, start `maki-workload@postgres.target`,
check both Maki services and run `maki-attach verify --volume postgres`.
Confirm that the selected data and WAL paths are on the verified filesystem,
that the database account can use them under enforcing SELinux, and that
initialization will enable data checksums. Stop if any check fails.
Keep the Maki dependencies and identity gate from step 5 on the actual
database unit. After startup, check `SHOW data_directory` and
`SHOW data_checksums` in PostgreSQL and repeat the checks after a full stop
and start. Record the result for [this deployment](qualification-profile.md).

## What "production profile" means

| Rule | Where it is defined |
|---|---|
| `crypto.provider_policy = "local-aead"` with `local-aes-gcm-siv`, or explicitly trust a remote contract as described below | [configuration](../configuration.md#providers) |
| Secrets only as credential references, delivered with systemd `LoadCredential=` | [configuration](../configuration.md#credentials-and-secrets), SPEC §9 |
| `security.require_secure_swap_policy = true`, core dumps off, locked secret buffers | [configuration](../configuration.md#security-settings) |
| Hibernation disabled on the host (Maki does not check it) | [operations](../operations.md#hibernation) |
| Emergency and checkpoint reserves enabled on the backing | [configuration](../configuration.md#journal-bounds) |
| Attach pins `fs_uuid` **and** the complete `[lvm_identity]` | [configuration](../configuration.md#privileged-attachment-identity) |
| The qualified topology: whole NBD device → one PV → one VG → one linear XFS data LV | [support matrix](support-matrix.md#exported-stack-above-maki) |
| The workload is registered against `maki-workload@<volume>.target` and gated by `maki-attach verify` on every start | [operations](../operations.md#privileged-helper) |
| Planned stops stop the lifecycle target with I/O admission open, allowing unmount before daemon drain | [operations](../operations.md#privileged-helper) |
| Backups capture the backing, both configurations and the credential separately, or use a database-native dump | [operations](../operations.md#fresh-host-restore-of-an-unchanged-v2-backing) |

## 1. Choose the provider

Start with the local provider. It is what every kernel-path campaign used,
needs no network, and gives authenticated, context-bound ciphertext.

Move to `remote-http` only when key custody must leave the host. Then start
from [`packaging/examples/postgres-prod.toml`](../../packaging/examples/postgres-prod.toml),
keep `provider_policy = "local-aead-or-remote-contract"` and declare both
`integrity = "contractual"` and `context_binding = "contractual"`. The remote
service receives plaintext. Compare its key-handling and algorithm guarantees
with your requirements and qualify the vendor endpoint using the
[credential rotation](../key-rotation.md) procedures before production. No
commercial endpoint has been qualified.

## 2. Volume configuration

For a new volume requiring a private daemon UID and a TPM2-wrapped key,
use [per-volume identities and TPM2-wrapped keys](isolated-credentials.md)
for steps 2 and 3, then continue at step 4.

`/etc/maki/volumes/postgres.toml`, `root:maki 0640`. The example
[`volume.toml`](../../examples/postgres-local/volume.toml) is a complete file;
the values that need a decision:

| Setting | Guidance |
|---|---|
| `volume.max_virtual_size` | The exported device size. It cannot grow. Size for the cluster's lifetime; the backing filesystem only needs space for what is written plus reserves |
| `backing.journal_max_bytes`, `checkpoint_reserve_bytes`, `journal_emergency_reserve_bytes` | The shipped 4 GiB / 4 GiB / 1 GiB suit a multi-GiB backing filesystem; keep the emergency reserve non-zero so ENOSPC is refused before acknowledgement |
| `cache.mode` | `off` for a database that has its own buffer cache; `read` only when measured to help (cached plaintext is page-locked as `security.memory_lock_mode` selects, whatever `cache.lock_memory` says) |
| `nbd.maximum_io` | 1 MiB matches PostgreSQL's large sequential I/O; `limits.max_plaintext_bytes` must cover every full crypto unit touched by one permitted request, including alignment and export bounds; configuration validation reports the required budget |
| `security.require_secure_swap_policy` | `true`. Attach then refuses swap that depends on NBD, and requires readable `/proc/swaps` |

Create the volume as the daemon user, then check it:

```bash
install -d -o maki -g maki -m 0700 /var/lib/maki/postgres &&
  runuser -u maki -- maki volume create /etc/maki/volumes/postgres.toml &&
  maki volume inspect /etc/maki/volumes/postgres.toml
```

`inspect` reports the format-file sizes at full allocation. Size the backing
filesystem for those, plus journal and checkpoint headroom, filesystem
metadata and PostgreSQL's own temporary space
([capacity](../configuration.md#capacity-and-limits)).

## 3. Credential

```bash
bash <<'BASH'
set -euo pipefail
umask 077
install -d -m 0700 -o root -g root /etc/maki/secrets
python3 - <<'PY'
import os
import tempfile

target = "/etc/maki/secrets/postgres.token"
directory = os.path.dirname(target)
directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try:
    with tempfile.NamedTemporaryFile(dir=directory, prefix=".maki-key-") as key:
        os.fchmod(key.fileno(), 0o400)
        key.write(os.urandom(32))
        key.flush()
        os.fsync(key.fileno())
        # Atomic publication refuses every existing path, including symlinks.
        os.link(key.name, target, follow_symlinks=False)
    os.fsync(directory_fd)
finally:
    os.close(directory_fd)
PY
BASH
```

Run the whole block and continue only on success. Existing files and symlinks
are refused without changing their contents. Preserve an existing key; do not
delete it to make initialization succeed. The complete `0400` key is published
only after its bytes are synced. A later directory-sync failure leaves that
key in place for inspection, rather than removing or regenerating it.

The packaged unit loads it as `crypto-token`. Store a copy in the
deployment's secret store, never in the same backup as the backing directory.
Key rotation is a [migration to a new volume](../key-rotation.md#migrate-to-a-different-encryption-key),
not a file replacement.

## 4. Storage layout and attach configuration

Provision the layout with the bootstrap block of
[provisioning the first volume](../getting-started/first-volume.md#1-provision-and-record-the-layout).
That block is written for `demo`; set its variables together for this volume
before running it:

| Variable | Value for `postgres` |
|---|---|
| `volume` | `postgres` |
| `dev` | an unused NBD device (`/dev/nbd0` when it is free) |
| `expected_bytes` | `volume.max_virtual_size` in bytes: `1099511627776` for the example's `1TiB` |
| `block_size` | `volume.device_block_size`: `4096` |
| `vg`, `lv` | `vg_maki_postgres`, `data` |
| `lv_size` | the data LV's size, which must fit the exported device (the `demo` block makes 6G of 8 GiB) |
| `mountpoint` | `/srv/postgres` |
| `config` | `/etc/maki/volumes/postgres.toml` |
| `socket` | the configuration's `nbd.socket`: `/run/maki/postgres/nbd.sock` |
| `attach_config` | `/etc/maki/attach/postgres.toml` |
| `record` | `/etc/maki/attach/postgres.bootstrap` |

The bootstrap writes `/etc/maki/attach/postgres.toml` itself (`root:root
0600`) from the identities it observed, with `init_sentinel = true`, and
refuses to start when that file already exists. Keep the file it writes: do
not install [`attach.toml`](../../examples/postgres-local/attach.toml) before
it or over it. The example shows the same keys with placeholders and serves
only to review the generated file. Review that file and the plan as the
bootstrap page's step 2 describes, but skip its step 3, which starts the
`demo` target: this volume's first attach is the target start in step 5
below, after which `init_sentinel` is set to `false`.

Mountpoint: `/srv/postgres`. The PostgreSQL data directory and `pg_wal` both
live on this filesystem; do not split WAL onto unencrypted storage.

## 5. Register the PostgreSQL unit

The commands in steps 5 and 6 use Debian's cluster tools and service name.
For EL9, see [RHEL 9 AppStream](#rhel-9-appstream).

Debian runs clusters as `postgresql@<version>-<cluster>.service`. Installing
the `postgresql-15` package normally creates an empty default cluster
`15/main` under `/var/lib/postgresql`, on the unencrypted host filesystem, and
`pg_createcluster` refuses a cluster name that already has a configuration
(`Error: cluster configuration already exists`). Check with `pg_lsclusters`
first. Either install `postgresql-common`, set `create_main_cluster = false`
in its `/etc/postgresql-common/createcluster.conf` and only then install
`postgresql-15`, or, after confirming that the default cluster holds no data,
remove it with `pg_dropcluster --stop 15 main`.

Create the cluster on the mounted volume once the first attach has succeeded:

```bash
(
set -euo pipefail
systemctl start maki-workload@postgres.target
systemctl is-active --quiet maki@postgres.service
systemctl is-active --quiet maki-attach@postgres.service
maki-attach verify --volume postgres
install -d -o postgres -g postgres -m 0700 /srv/postgres/15
pg_createcluster -d /srv/postgres/15/main 15 main -- --data-checksums
)
```

This block stops at the first failure. The identity gate must succeed before
creating the data directory, so an unattached mountpoint cannot receive the
cluster's files on the host filesystem. Afterwards `pg_lsclusters` must show
`/srv/postgres/15/main` as the data directory of `15 main`; any other
directory there means the next step would register a cluster that is not on
the volume.

That target start was the volume's first attach, which created the sentinel.
Check it and turn sentinel creation off, so a later attach on a wrong or
empty filesystem cannot plant a new one:

```bash
cat /srv/postgres/.maki-sentinel          # the volume UUID
sed -i 's/^init_sentinel = true/init_sentinel = false/' /etc/maki/attach/postgres.toml
```

Then install the drop-in
[`postgresql.service.d/10-maki.conf`](../../examples/postgres-local/postgresql.service.d/10-maki.conf)
as `/etc/systemd/system/postgresql@15-main.service.d/10-maki.conf`:

```ini
[Unit]
BindsTo=maki-attach@postgres.service
After=maki-attach@postgres.service
PartOf=maki-workload@postgres.target
Conflicts=maki-recover@postgres.service

[Service]
ExecStartPre=!/usr/bin/maki-attach verify --volume postgres

[Install]
RequiredBy=maki-workload@postgres.target
```

```bash
systemctl daemon-reload
systemctl enable postgresql@15-main.service      # installs the RequiredBy link
systemctl enable --now maki-workload@postgres.target
systemctl status postgresql@15-main.service
```

`ExecStartPre=!` runs the read-only identity gate as root even though the
service runs as `postgres`. A failed gate prevents the start. The gate does
not test data I/O or daemon liveness; the lifecycle target and
`maki-recover@` handle daemon failure
([what the gate proves](../storage-recovery.md#checking-storage-before-each-workload-start)).

Keep the durability settings the campaign used: `fsync = on`,
`synchronous_commit = on`, `full_page_writes = on`, data checksums enabled.

## 6. Planned stop and start

Stop the target with engine I/O admission open. Its ordered stop shuts down
PostgreSQL, unmounts the filesystem through attach cleanup, then requests
daemon shutdown only if cleanup succeeds. Failed or timed-out cleanup keeps
the backend running; resolve the cause and use the
[failed-stop procedure](../operations.md#retry-a-failed-planned-stop).
Do not drain before unmount or stop only the PostgreSQL or
attach unit. For a separate durability acknowledgement, use the
[explicit unmount-then-drain procedure](../operations.md#privileged-helper).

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
systemctl stop maki-workload@postgres.target &&
wait_stopped postgresql@15-main.service maki-attach@postgres.service maki@postgres.service &&
    maki check /etc/maki/volumes/postgres.toml --deep
```

`wait_stopped` polls `ActiveState` because `systemctl is-active` also fails
while a unit is still `deactivating` or has `failed`
([why](../operations.md#privileged-helper)).

Start with `systemctl start maki-workload@postgres.target`; the target starts
the daemon, waits for its readiness notification, attaches, runs the gate,
and starts PostgreSQL. Do not start `maki@` or `maki-attach@` by hand in
production.

A target `restart` may retain the daemon. To reload its configuration or key,
use the full stop/wait/start sequence above; attachment and PostgreSQL restart
alone do not reload the provider.

## 7. Failure behaviour to expect

- Daemon crash: `maki-recover@postgres.service` stops PostgreSQL, cleans up
  the attachment and restarts the lifecycle. PostgreSQL then performs its own
  WAL recovery. The campaign observed this shape with `SIGKILL` of the
  postmaster and of `nbdkit`.
- Cleanup blocked by an open file on the LV: the lifecycle stays down and
  reports the failure; close the descriptor and retry
  ([storage recovery](../storage-recovery.md)).
- Repeated daemon failures: after three starts in five minutes systemd refuses
  to start `maki@postgres.service` again. Fix the cause, then run
  `systemctl reset-failed 'maki*@postgres.*'` before
  `systemctl start maki-workload@postgres.target`
  ([packaged lifecycle](../storage-recovery.md#packaged-workload-lifecycle)).
- Backing filesystem full (free space below the emergency reserve plus the
  checkpoint headroom): Maki refuses writes before acknowledgement, and the
  kernel NBD client reports them to the filesystem as I/O errors (EIO), not
  ENOSPC. PostgreSQL stops on the write error. Do not count on reading data
  through the mount meanwhile: XFS shuts itself down when a log write fails,
  and deleting files inside the volume does not help, because a delete is a
  write too. Free space on the backing filesystem, then restart the lifecycle.
  No database run under space pressure has been qualified yet
  ([pressure run](../qualification/database-discard-pressure-validation-2026-10-03.md)).
- Provider unavailable (remote provider): with `availability_policy = "stall"`
  I/O stalls until an endpoint returns; nothing is acknowledged meanwhile. A
  daemon that starts while its only endpoint is away logs a warning naming
  the endpoint and its failure and waits for it, within the unit's start
  timeout, when the provider is `retry_safe` or the endpoint refused the
  connection. Otherwise (an endpoint failure such as a TLS or authentication
  failure, or a provider that is not `retry_safe` whose request may have
  reached the endpoint), and when a set's endpoints are all unreachable, it
  refuses the attach and names each endpoint's failure.

## 8. Backup and restore

Two supported shapes. Each was qualified once on Debian 12 with an SQLite
workload, never with PostgreSQL: no unchanged-backing restore, `pg_dump` or
`pg_basebackup` of a PostgreSQL cluster on Maki has been run
([fresh-host restore](../qualification/fresh-host-restore-validation-2026-09-17.md),
[package and migration campaign](../qualification/package-topology-migration-validation-2026-09-19.md)).
Rehearse the shape you choose with this cluster, and check the restored
database, before relying on it.

1. **Unchanged backing restore**: quiesce, unmount, acknowledge drain, stop the
   target and wait for every unit to be inactive, then capture `/var/lib/maki/postgres`,
   both configuration files and the credential (separately), restore on a
   host with the same package, and verify against an independent ledger
   ([procedure](../operations.md#fresh-host-restore-of-an-unchanged-v2-backing)).
2. **Database-native**: `pg_dump`/`pg_basebackup` from the stopped or quiesced
   cluster into a new volume, which is also the only way to change the
   encryption key or move between formats ([durable recovery](../durable-recovery.md)).

## Checklist

The [deployment checklist](../../examples/postgres-local/checklist.md) lists
every item above as a box to tick, plus the host checks from
[operations](../operations.md#systemd-deployment).
