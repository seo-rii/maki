# Provisioning the first volume

A new volume needs three things before the packaged units can run it: a key,
a volume configuration with the volume it describes, and a filesystem on the
export with the root-owned attach configuration that pins its identity. Two
commands make them:

```bash
maki volume setup demo --size 8GiB
maki-attach provision --volume demo
```

The [quick start](quickstart.md) runs exactly these and then starts the
volume. This page says what each command does and refuses, which options it
takes, and how a run that stopped is continued.

Install the [Debian 12 package](installation-debian.md) or the
[RHEL 9 RPM](installation-rhel.md) first, and run both commands as root. Do
not run other provisioning, LVM or NBD commands on the same devices
meanwhile: `maki-attach` coordinates its own commands with the attach lock,
which unrelated administrator commands do not take.

## 1. Create the volume

`maki volume setup <name> --size <size>` creates a volume that uses the
local AES-256-GCM-SIV provider. `<size>` is the size of the block device the
volume exports and is fixed at creation.

| Option | Meaning |
|---|---|
| `--size <size>` | Required. The export size must be a positive multiple of 4 KiB, such as `8GiB` or `500GiB`. Setup can create smaller volumes, but recommends `maki-attach provision` only for exports of at least 301 MiB ([what a run does](#what-a-run-does), step 4). |
| `--backing-root <dir>` | Absolute directory for the volume's files. The packaged `maki@<name>.service` can write to `/var/lib/maki/<name>` (the default) and its subdirectories. For a directory outside this tree, install the drop-in printed by setup before starting the service ([unit layout](../operations.md#volume-lifecycle)). |
| `--discard` | Create the volume with discard support, as `maki volume create --discard` does. |

Choose a directory the service can see. With `PrivateTmp=yes` it has its own
`/tmp` and `/var/tmp`, and `ProtectHome=yes` hides `/home`, `/root`
and `/run/user`. `ReadWritePaths` alone cannot expose host files there.

For an external directory, the drop-in clears the packaged `ReadWritePaths`
list so the default directory can be absent. It restores both runtime paths
and adds the backing directory. Keep the quotes and doubled percent signs
as printed, and include any extra write paths your other drop-ins require.
Run `systemctl daemon-reload` after installing it.

Everything is checked before the first change: the name, the size, that the
command runs as root, that the user `maki` exists, and that none of the
three results exists yet. Then, in this order:

1. The backing directory is created for the daemon user, mode `0700`. An
   existing one is handed over through a descriptor of the directory
   itself, never through a path that could have come to name a link.
2. `/etc/maki/volumes/<name>.toml` is written, `root:maki`, mode `0640`: what
   every loader requires of a configuration
   ([configuration file](../configuration.md#configuration-file)).
3. `/etc/maki/secrets/<name>.token` is written: 32 bytes from the operating
   system's random source, `root`, mode `0400`. `maki@<name>.service` loads
   it as the credential `crypto-token`; the configuration names that
   credential and never holds a key.
4. The process keeps the key in memory, permanently drops privileges to
   `maki` and creates the volume with [sealed metadata](../configuration.md#sealed-metadata).
   The daemon owns the backing files. Only root can read the original key file.

The key and the configuration are each written and synced under a temporary
name and then linked to their own name, which fails for any existing entry,
a symlink included: neither name ever holds part of a file, and nothing is
replaced. The command removes nothing after a failure. Its message says
what exists and how to go on: before the key is written, run it again; once
the key exists, create the volume from the configuration it wrote, with the
command it prints. Never delete a key to retry.

Back the key file up separately from the backing directory. A volume cannot
be read without the key it was created with.

### Keeping the volume on a partition of its own

A volume does not take a disk: it is ordinary files in its backing
directory, and it needs no more of a filesystem than those files (`maki
volume inspect` prints their sizes at full allocation;
[capacity](../configuration.md#capacity-and-limits)). To keep them on a
partition or a logical volume of their own, make a filesystem on it and
mount it at the default backing directory before `volume setup`, with an
`/etc/fstab` entry so that it is mounted again at boot:

```bash
mkfs.ext4 /dev/disk/by-partlabel/maki-demo &&
    install -d -m 0700 /var/lib/maki/demo &&
    mount /dev/disk/by-partlabel/maki-demo /var/lib/maki/demo &&
    maki volume setup demo --size 8GiB
```

The device name is an example, and `mkfs.ext4` erases what it names.
`volume setup` uses a backing directory that already exists only when it
holds nothing, or nothing but the `lost+found` of a new ext4 filesystem,
and belongs to root or to the user `maki`; it gives the directory to `maki`
with mode `0700`. The [support matrix](../deployment/support-matrix.md#backing-store-below-maki)
says which filesystems and devices below the backing directory are
qualified.

The partition bounds the volume's files. The device the volume exports is
a separate thing: its size is `--size`, `maki-attach provision` makes the
whole of it one LVM physical volume, and `--size-bytes` there makes the
logical volume smaller than the volume group.

### Creating a volume by hand

`volume setup` writes one configuration. For another provider, cipher, block
size or geometry, do its steps yourself:

```bash
maki key generate /etc/maki/secrets/demo.token
```

writes a key file as `volume setup` does (`--bytes 64` for
`local-aes-xts`); a remote provider's credential is the token its endpoint
expects instead. Write `/etc/maki/volumes/demo.toml` from the
[configuration reference](../configuration.md). For a new directory
volume with a root-only offline metadata key, run the following as root.
Linux creates the backing files for the owner of the existing directory.
Keep any remote provider token separate from the metadata key.

```bash
install -m 0640 -o root -g maki demo.toml /etc/maki/volumes/demo.toml &&
    install -d -o maki -g maki -m 0700 /var/lib/maki/demo &&
    maki volume create /etc/maki/volumes/demo.toml
```

If creation requires no root-only key, the last command can also run as
`runuser -u maki -- maki volume create /etc/maki/volumes/demo.toml`.

`maki-attach provision` does not care which way the volume was created.

## 2. Provision the layout

`maki-attach attach` mounts an *existing* XFS filesystem on an *existing*
LVM logical volume, and a new volume exports an empty block device.
`maki-attach provision --volume <name>` creates the physical volume, the
volume group, the logical volume and the filesystem once, and records their
identities in `/etc/maki/attach/<name>.toml`.

| Option | Default | Meaning |
|---|---|---|
| `--vg <vg>` | `vg_maki_<name>` | The volume group to create. The name must be unused on the host. |
| `--lv <lv>` | `data` | The logical volume to create. |
| `--mountpoint <dir>` | `/srv/<name>` | Where the volume will be mounted. It must not exist, or be an empty directory of root that only root can write to, and every directory above it that exists must be a directory of root, not a link, that only root can write to. |
| `--size-bytes <n>` | the whole VG | The logical volume's size, a multiple of 512, at least 300 MiB and at most what the volume group holds: the export less 1 MiB for LVM's metadata, in whole 4 MiB extents. A smaller LV leaves room for `maki-attach grow`; the export size itself is fixed. |
| `--nbd-device /dev/nbdN` | the lowest free one | The NBD device to work on. It is not written to the attach configuration: every attach allocates a free device. |
| `--uuid <volume-uuid>` | from `maki volume inspect` | The volume UUID to pin, when the volume configuration is not at `/etc/maki/volumes/<name>.toml`. |
| `--socket <path>` | `/run/maki/<name>/nbd.sock` | The daemon's NBD socket, when the volume configuration sets another. |
| `--block-size <n>` | `4096` | The volume's `device_block_size`. |
| `--plan` | | Print what would run and change nothing. |

On EL9, leave the NBD devices out of the host's
[LVM devices file](installation-rhel.md#the-lvm-devices-file). The helper
passes `--devices` to every LVM command it runs on the export; a device in
the file would be exposed to unrelated host LVM commands.

### What a run does

The helper prints each command before it runs it, and `--plan` prints the
whole list. The run holds the attach lock from its first check to its last
step, so every other volume's attach, detach, cleanup and grow waits for it
to end: seconds to minutes for a small volume, and as long as `mkfs.xfs`
takes to discard a large one. Provision while no other volume on the host
is being started or stopped
([what waits on the lock](../operations.md#systemd-deployment)). Under the
attach lock:

1. **Refuse what is in use.** The attach configuration must not exist, the
   volume must have no attach record, the VG name must be unknown to
   `vgs`, `/dev/<vg>/<lv>` must not exist, and the mountpoint must be free
   as above, below directories of root that only root can write to (the
   mount in step 7 refuses any other path, and by then the export has been
   written to). `maki@<name>.service` must not be running: the run starts
   the daemon itself and stops it at its end, so a unit that is active, or
   starting or stopping, is refused and not stopped; one that is inactive
   or failed is started. A named NBD device must exist, show no connection,
   have no holders and belong to no attach record. A query that fails stops
   the run: absence is never inferred from an error.
2. **Record the run.** `/etc/maki/attach/<name>.provision` (root, mode
   `0600`) is published before the first change to the host. It holds the
   run's options, the volume UUID, a new connection identifier
   (`maki-provision-<uuid>`) and the host's boot ID, and gains every
   identity as soon as it is read. Each version is written and synced under
   a temporary name before it takes the record's name.
3. **Start the daemon and connect the export.** `systemctl start
   maki@<name>.service`, then a kernel NBD connection under the run's
   identifier, as `maki-attach nbd-connect` makes it. The first daemon start
   binds the configured key through the key canary. Make sure it is the
   intended key: an empty volume bound to the wrong key must be recreated
   ([key binding](../operations.md#key-binding-at-first-attach)).
4. **Refuse what cannot fit, and an export that holds anything.** The
   export's size is read from the connected device. The logical volume
   must fit in the volume group (`--size-bytes`, rounded up to whole 4 MiB
   extents, against the export less 1 MiB) and hold at least 300 MiB, the
   smallest filesystem `mkfs.xfs` makes (xfsprogs 5.19 and later; the
   helper refuses a smaller one with any version): without `--size-bytes`
   that is an export of at least 301 MiB. A run that stops here has written
   nothing. Then `wipefs --no-act` must report no signature. Neither
   `pvcreate` nor `mkfs.xfs` is run with force.
5. **Create the PV, the VG and the LV**, each restricted to the one device
   with `--devices`. Before each command that writes, the device must still
   show the run's connection and the export size the run recorded.
6. **Create the filesystem.** Immediately before `mkfs.xfs`, the logical
   volume's device-mapper UUID must be that of the VG and LV UUIDs just
   read, and its only backing device must be the run's NBD device. `mkfs.xfs`
   discards the whole LV first and may take long on a large volume.
7. **Write the sentinel.** The helper mounts the new filesystem on the
   mountpoint (created `0700` if absent), verifies that the mount lives on
   the run's device, writes the volume UUID to `.maki-sentinel`, and
   unmounts. No attach is ever asked to create a sentinel: the attach
   configuration says `init_sentinel = false` from the start.
8. **Release.** The VG is deactivated only while the device shows the run's
   connection and size and each of its holders is a mapping of this VG (a
   device-mapper UUID that begins with `LVM-` and the VG's UUID). Only the
   run's own connection is disconnected; the helper then waits up to 15
   seconds until the device no longer shows it, which the kernel keeps
   showing while anything has the device open. Then `systemctl stop
   maki@<name>.service`.
9. **Write the attach configuration**, `/etc/maki/attach/<name>.toml` (root,
   mode `0600`), with the volume UUID, the filesystem UUID and the complete
   LVM identity, and remove the record once the configuration and its name
   are synced.

These checks assume a trusted root administrator; they cannot prevent
another root process from replacing a mapping between a check and a command.

The VG is created with LVM's autoactivation property off
(`--setautoactivation n`, an option as old as `--devices`: LVM 2.03.12), as
a precaution. `maki-attach` activates the VG itself, by its UUID and on the
device it verified, and refuses an attach that finds a mapping of the VG
already active (a device-mapper device named for the VG, or one whose
device-mapper UUID carries the VG's UUID, `LVM-<VG UUID>...`, whatever its
name), so nothing else should activate it. LVM's event activation, on by
default in Debian 12 and RHEL 9 (`event_activation = 1`), runs
`vgchange -aay` from a udev rule when a PV appears. For a device that is not
a device-mapper, MD or loop device, that rule acts only on the device's
`add` event, and a kernel NBD device that already exists gets `change`
events when it is connected and disconnected, so the rule does not normally
act on a Maki volume. It can when an `add` event of the device is handled
while the export is connected: when the `nbd` module was loaded only just
before the connect, which `maki-attach` does if the module is missing
(the installation guides load it at boot), or when events are replayed with
`udevadm trigger --action=add`. With the property off, `vgchange -aay` skips
the VG. Plain activation ignores the property, so `lvcreate` above and the
helper's own activation are unaffected. On RHEL 9, a devices file that does
not list the NBD device already keeps LVM commands that pass no `--devices`,
the rule's `pvscan` included, from using it
([LVM devices file](installation-rhel.md#the-lvm-devices-file)). This is read
from the udev rules and manual pages that Debian 12 (LVM 2.03.16) and RHEL 9
(LVM 2.03.33) ship, from the LVM 2.03.16 sources and from the kernel's NBD
driver; none of it has been exercised on a host.

## 3. Review the attach configuration and attach

Compare the configuration the helper wrote with the
[attach template](../../packaging/examples/attach.toml), then inspect the
plan:

```bash
cat /etc/maki/attach/demo.toml
maki-attach attach --volume demo --plan
```

The plan is read-only. Omitting identity pins is outside the production
profile: the helper needs them to authenticate the layout it discovers.

```bash
systemctl start maki-workload@demo.target
findmnt /srv/demo
cat /srv/demo/.maki-sentinel          # the volume UUID
maki-attach verify --volume demo      # read-only identity gate, exit 0
```

The volume is provisioned. Register a workload against the target as
described in [operations](../operations.md#privileged-helper), or continue
with the [quick start](quickstart.md) for a restart round trip.

## Recovering from a failed provisioning

How a run ended is in its last message. There are three ways.

**Refused.** The run changed nothing: it started no daemon, connected
nothing and left no record. Resolve what it names (a VG name or mountpoint
in use, an attach configuration that exists, a volume that is attached) and
run the command again. A VG, LV or attach configuration that already exists
belongs to something else: choose unused names, or use the existing
volume's attach procedure.

**Stopped and released.** A step failed after the run had published its
record. The run then released everything at once, exactly as a finished run
does, removed its record and failed. Its message says which of two states
the volume is in:

- *Nothing was written to the export.* Resolve the cause and run the
  command again. A `--size-bytes` the export does not hold, or a logical
  volume under 300 MiB, is this case (for an export that is itself too
  small, raise `max_virtual_size` in `/etc/maki/volumes/demo.toml` and
  recreate the volume as below). An export that already holds a signature
  is this case too, and
  it may hold data: confirm the configuration, the socket and the volume
  UUID before anything else. Never erase signatures to get past the check.
- *The run had started writing to the export.* It reached `pvcreate`, so the
  export holds a PV and perhaps more, and the next run refuses it. A volume
  that never held data is reset by deleting and recreating it, with the key
  and the configuration it has. For the quick start's disposable `demo`
  directory only, run the following as root while `maki@demo.service` is
  stopped. Root can read the offline metadata key. The new directory and
  every file Maki creates in it belong to the daemon. The key stays root-only.

```bash
rm -rf /var/lib/maki/demo &&
    install -d -o maki -g maki -m 0700 /var/lib/maki/demo &&
    maki volume create /etc/maki/volumes/demo.toml
```

  Then run `maki-attach provision --volume demo` again. The same reset
  serves a new volume bound to the wrong key
  ([key binding](../operations.md#key-binding-at-first-attach)).

**The record is kept.** The run could not release what it holds, or was
killed, or the host lost power. `/etc/maki/attach/demo.provision` then
remains, the daemon may be running, the export may be connected under the
recorded `connection_id`, and the PV, VG, LV or filesystem may be partly
created. Until a run of the command has released it:

- Keep the record as it is: it holds the only copy of the connection
  identifier and of the identities the run had read.
- Leave `maki@demo.service` as it is. The command stops it once the export
  is released.
- Release the connection only by running the command. Never use
  `nbd-client -d`.
- Do not activate the VG, mount or format the LV, start
  `maki-workload@demo.target`, or provision anything else on the device or
  VG.

Resolve what the run printed and run the same command again, with the same
options: it refuses a record whose volume UUID, socket, block size, VG, LV,
LV size, mountpoint or named device differ from them. It then reads the
record instead of checking for unused resources, creates nothing, and
releases what the record names as step 8 above does. If the record names
the whole layout, sentinel included, the run writes the attach
configuration from the record and succeeds; it keeps an attach
configuration that already exists only if it has exactly the content the
record gives. If the record names less, the layout is incomplete: the run
removes the record and fails as a run that stopped and released does,
saying whether the volume must be recreated.

A run that stops again keeps the record; resolve the new cause and run the
command once more. When the disconnect stops it because something still has
the device open, find what does before running it again: `udevadm settle`
waits for udev's probes, and `fuser -v /dev/nbd0` (psmisc) lists the
processes that have the device open. The record names the device.

If the host has restarted since the record was made, the run says so: the
restart ended the recorded connection, and the device may since have been
connected for something else, such as another volume's attachment. The run
never disconnects another identifier's connection. If it then stops, check
what is connected with `cat /sys/block/nbd0/backend`.

The command refuses a record it cannot continue from, and says so: one that
is not a regular file of root with mode `0600` and one name, does not
parse, names another volume, or holds an invalid identity. It changes nothing then. Do
not remove such a record to start over: whatever it still names is the only
record of the run. The same holds for a record of the procedure that earlier
releases documented, `/etc/maki/attach/demo.bootstrap`, which this command
does not continue. Identify the layout by hand, as the last item below says.

- Do not run `mkfs.xfs` yourself, add `-f`, or erase signatures to get past
  a failed check. Inspect the NBD backend, the LVM identities and any
  partial layout first.
- The attach plan fails validation: inspect the root-owned configuration and
  compare its UUIDs with the intended layout. Never remove pins to bypass a
  mismatch.
- A run refuses to release the export (a holder that is not a mapping of
  this VG, another backend identifier, a changed size, a foreign mount on
  the mountpoint), refuses the record, or the record is gone: identify the
  layout first, then deactivate only the VG you created and disconnect only
  an NBD backend that still has this run's connection identity. The command
  never deactivates, disconnects or stops anything for a device whose
  ownership it cannot show.
