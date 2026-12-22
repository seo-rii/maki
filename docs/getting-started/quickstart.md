# Quick start

[한국어 빠른 시작](../ko/quickstart.md)

Create one volume with local AES-256-GCM-SIV, write a file, stop the
packaged services and read the file back after a restart. Two commands set
the volume up; the rest starts it, uses it and stops it. Run the steps in
order in a root Bash shell on a disposable 64-bit host.

Remote crypto providers, pinned NBD devices, database workloads and
production hardening are deliberately left out; the
[PostgreSQL deployment guide](../deployment/postgres.md) is the next step
after this page.

## Choose your host

| Host | Before creating the volume |
|---|---|
| [Debian 12](installation-debian.md) | Install the `.deb` with `apt`. It pulls in `nbdkit`. |
| [RHEL 9 or a related EL9 distribution](installation-rhel.md) | Install the `.rpm` with `dnf` using BaseOS and AppStream. Let the RPM pull in `nbdkit-server`. The `nbdkit` metapackage and `nbdkit-selinux` [conflict with Maki](installation-rhel.md#selinux). |

Finish the installation guide, including `modprobe nbd` and the systemd
unit check. Reserve at least 10 GiB under `/var/lib/maki` and an unused VG
name `vg_maki_demo`. The mountpoint `/srv/demo` must not exist, or be an
empty directory of root.

Steps 1–7 are identical on both platforms. [CI](../testing.md#automated-ci)
runs them in Debian 12 and Rocky Linux 9 guests with SELinux enforcing on
Rocky. RHEL 9 itself is untested. [Production approval](../status.md#release-state)
is pending for all platforms.

## 1. Create the volume

The volume is ordinary files in `/var/lib/maki/demo` and takes no disk of
its own. To use the filesystem `/var/lib/maki` is on, go straight to the
command below. To keep the volume on a partition of its own instead, make a
filesystem on that partition and mount it there first. The device name is
an example, and `mkfs.ext4` erases what it names:

```text
mkfs.ext4 /dev/disk/by-partlabel/maki-demo
install -d -m 0700 /var/lib/maki/demo
mount /dev/disk/by-partlabel/maki-demo /var/lib/maki/demo
```

Add an `/etc/fstab` entry so that it is mounted again at boot
([details](first-volume.md#keeping-the-volume-on-a-partition-of-its-own)).
Then, with or without a partition of its own:

```bash
maki volume setup demo --size 8GiB
```

One command, as root, makes everything the packaged units read for a volume
named `demo`:

| File | What it is |
|---|---|
| `/etc/maki/secrets/demo.token` | A new 32-byte AES key from the operating system's random source, `root`, mode `0400`. The data-plane unit loads it as the credential `crypto-token`. |
| `/etc/maki/volumes/demo.toml` | The volume configuration, `root:maki`, mode `0640`: local AES-256-GCM-SIV, 4096-byte blocks, an 8 GiB export (fixed after creation). |
| `/var/lib/maki/demo` | The backing directory, owned by the daemon user `maki`, holding the new volume. |

It refuses, before it changes anything, a name whose key or configuration
already exists, or whose backing directory holds anything but the
`lost+found` of a new filesystem: it never replaces a key or a volume. If
it stops later, it says which files it left and how to continue. Never
regenerate a key to get past an error.

`volume setup` also encrypts metadata on new volumes. Maki derives
separate metadata keys from the key above. The daemon uses the systemd
credential. The `volume inspect` and `check` commands below read the key
file directly as root. Existing volumes keep their format.

Back the key file up separately from the backing directory. Without it the
volume is unreadable; with it and the backing directory the volume is
recoverable on any host.

Look at what it made:

```bash
cat /etc/maki/volumes/demo.toml &&
    maki volume inspect /etc/maki/volumes/demo.toml &&
    maki check /etc/maki/volumes/demo.toml
```

The first command prints the configuration as `volume setup` wrote it:

```toml
# Written by `maki volume setup demo`. docs/configuration.md describes every
# section and the settings left at their defaults here.
config_schema_version = 1

[volume]
name = "demo"
# The size of the exported block device (8589934592 bytes); fixed at creation.
max_virtual_size = "8GiB"
device_block_size = 4096
crypto_unit_size = 4096
shard_logical_size = "1GiB"

[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "local-aes-gcm-siv-v1"
# The key arrives as the systemd credential `crypto-token`, which
# maki@demo.service loads from /etc/maki/secrets/demo.token.
key = { source = "credential", name = "crypto-token" }

[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384

[backing]
root = "/var/lib/maki/demo"
metadata_key = { source = "credential", name = "crypto-token" }
offline_metadata_key = { source = "file", name = "/etc/maki/secrets/demo.token" }
journal_segment_size = "64MiB"
journal_max_bytes = "512MiB"
checkpoint_reserve_bytes = "512MiB"
journal_emergency_reserve_bytes = "256MiB"

[nbd]
socket = "/run/maki/demo/nbd.sock"
device_block_size = 4096

[control]
socket = "/run/maki-control/demo/control.sock"
group = "maki-admin"
```

`inspect` prints the volume UUID and the format-file sizes at full
allocation. The [configuration reference](../configuration.md) explains
every section of the file; the `[security]` defaults (locked secret buffers,
no core dumps) apply without being written, and the production profile
additionally sets `require_secure_swap_policy = true`. For another provider,
cipher or geometry, write the configuration yourself and create the volume
from it: [creating a volume by hand](first-volume.md#creating-a-volume-by-hand).

## 2. Provision LVM and XFS on the export

`maki-attach attach` mounts an existing XFS filesystem on an existing LVM
logical volume, and a new volume exports an empty block device. Create the
layout once:

```bash
maki-attach provision --volume demo
```

The helper starts the daemon, connects the export to a free NBD device,
refuses an export that holds any signature, creates the PV, the VG
`vg_maki_demo`, the LV `data` and XFS on it, writes the volume's sentinel,
releases everything again and writes `/etc/maki/attach/demo.toml` with the
UUIDs it observed. It prints each command before it runs it;
`maki-attach provision --volume demo --plan` prints them without running
anything. The first daemon start binds the data encryption key to the volume
([key binding](../operations.md#key-binding-at-first-attach)).

If it fails, it has released the export and says whether to run it again
or to recreate the volume first; a run that could not release says to run
the same command again. [Provisioning the first volume](first-volume.md)
describes what it checks, its options and
[how a failed run is continued](first-volume.md#recovering-from-a-failed-provisioning).
Never format the logical volume by hand to get past a failure.

## 3. Review the attach configuration

```bash
cat /etc/maki/attach/demo.toml
maki-attach attach --volume demo --plan
```

The plan lists every command the helper would run. Nothing has executed yet.

## 4. Start the lifecycle and write data

```bash
(
set -euo pipefail
systemctl start maki-workload@demo.target
systemctl is-active --quiet maki@demo.service
systemctl is-active --quiet maki-attach@demo.service
maki-attach verify --volume demo
findmnt /srv/demo
cat /srv/demo/.maki-sentinel                 # equals volume_uuid in the attach configuration

echo "hello from maki $(date -u +%FT%TZ)" > /srv/demo/hello.txt
sync
maki status /etc/maki/volumes/demo.toml
)
```

`verify` is the read-only gate a real workload runs in `ExecStartPre=`
before every start. The subshell stops at the first failure, and the identity
gate runs before creating any workload data. `status` should report `state: ready`.

## 5. Planned stop with a durability acknowledgement

`maki drain` closes I/O admission, flushes and checkpoints, and returns the
checkpoint sequence as an explicit acknowledgement that everything written so
far is durable. First close every file on the demo mount, verify its identity,
and unmount while admission is still open: unmount may write filesystem data
or metadata even after `sync`. Only after unmount succeeds, drain, stop the
target, and wait for every unit to become inactive before an offline check.
A drained daemon refuses reads too, LVM's included, so this target stop
depends on a cleanup fallback that covers only a volume group with one LV, as
provisioned here; with more LVs, detach before draining
([planned stop](../operations.md#privileged-helper)).
For a normal stop without a separate acknowledgement, stop the target directly;
successful cleanup unmounts before requesting daemon shutdown and final drain.
If cleanup fails, the daemon stays running for the remaining mount; follow the
[failed-stop procedure](../operations.md#retry-a-failed-planned-stop).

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
# util-linux mountpoint returns 32 only for a path that is not a mountpoint.
is_unmounted() {
    if mountpoint -- "$1"; then
        return 1
    else
        [ "$?" -eq 32 ]
    fi
}
maki-attach verify --volume demo &&
    umount -- /srv/demo &&
    maki drain /etc/maki/volumes/demo.toml &&
    systemctl stop maki-workload@demo.target &&
wait_stopped maki-attach@demo.service maki@demo.service &&
    is_unmounted /srv/demo &&
    maki check /etc/maki/volumes/demo.toml --deep
```

`systemctl is-active` is not a stop test: it also fails while a unit is still
`deactivating` or has `failed`, so `wait_stopped` polls for `inactive`.

## 6. Start again and read the data back

```bash
systemctl start maki-workload@demo.target &&
    maki-attach verify --volume demo &&
    cat /srv/demo/hello.txt
```

The same commands work after a reboot once the target is enabled:

```bash
systemctl enable maki-workload@demo.target
```

Do not enable `maki@demo.service` or `maki-attach@demo.service` directly;
the target owns their ordering and the recovery unit
([why](../operations.md#privileged-helper)).

## 7. Clean up

```bash
systemctl disable --now maki-workload@demo.target &&
wait_stopped maki-attach@demo.service maki@demo.service &&
    rmdir /srv/demo &&
    rm -rf /var/lib/maki/demo /etc/maki/attach/demo.toml /etc/maki/volumes/demo.toml &&
    shred -u /etc/maki/secrets/demo.token
```

`rmdir` removes the empty mountpoint that provisioning created. It refuses a
directory that is still a mountpoint or not empty, which stops the cleanup
before any volume file is deleted. With the key, the configuration and the
backing directory gone, this guide can run again from step 1.

## What you have and have not seen

You ran the real data plane, kernel NBD, LVM, XFS, the trusted attach
record, the identity gate and a checkpoint acknowledgement. You have not
exercised recovery after a crash, provider failure, or a database. Continue
with:

- [Operations](../operations.md): drain, recovery, control socket, growth.
- [PostgreSQL deployment guide](../deployment/postgres.md): the production
  profile with a registered workload.
- [Support matrix](../deployment/support-matrix.md): before changing any layer
  of the stack.
