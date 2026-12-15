# Operating your first Maki volume

[한국어 운영 안내](../ko/README.md)

Use a disposable Linux host for the first run. The example uses a volume
called `demo`, a local encryption key, one LVM logical volume and XFS. Its
acceptance test is a file that you can read back after stopping and starting
the complete stack. Check the [project status](../status.md) before choosing
a host or workload.

## Install, configure and prove the first write

| Step | What to do | What to check before continuing |
|---|---|---|
| 1. Install the package | Follow the [Debian 12](installation-debian.md) or [RHEL 9](installation-rhel.md) instructions, using the package you verified. | The kernel NBD module loads and systemd can verify the packaged unit files. |
| 2. Create a new volume | Run `maki volume setup` as root ([quick start step 1](quickstart.md#1-create-the-volume)), or [create the volume by hand](first-volume.md#creating-a-volume-by-hand) for another provider or geometry. Keep the original key. The volume TOML names the backing, geometry and crypto provider. | `maki volume inspect` prints the new volume's identity. `maki check` succeeds with this configuration. |
| 3. Prepare its filesystem once | Run `maki-attach provision` on the new, empty Maki export ([what it does](first-volume.md#2-provision-the-layout)). It records the filesystem and LVM UUIDs in the root-owned attach TOML. | Review the generated config and the attach plan. After a run that stopped, follow its last message and the [recovery section](first-volume.md#recovering-from-a-failed-provisioning). |
| 4. Start and verify | Start `maki-workload@demo.target`. Run `maki-attach verify --volume demo` before writing. | The helper verifies the mounted storage's identity. Follow [steps 4–6](quickstart.md#4-start-the-lifecycle-and-write-data) to write a file, stop, restart and read the same contents. |

The daemon reads `/etc/maki/volumes/demo.toml`. The privileged helper reads
`/etc/maki/attach/demo.toml`. The mounted application files are under
`/srv/demo`, while the encrypted backing is under `/var/lib/maki/demo`.
Changing geometry, key identity or provider on an existing volume can make
attach refuse the configuration. For changes to the running cache, use the
documented reload command. [Configuration reference](../configuration.md) ·
[Cache reload](../operations.md#growth-and-cache-reload)

## If start or stop fails

On the host, inspect the daemon and helper from the same boot. These commands
read state and work even when the daemon cannot open its control socket:

```sh
systemctl status --no-pager maki@demo.service maki-attach@demo.service
journalctl -b --no-pager -n 100 -u maki@demo.service -u maki-attach@demo.service -u maki-recover@demo.service
findmnt --mountpoint /srv/demo
```

- **Daemon failed before READY.** Start with its first error. Check access
  to the backing and original key. If a stopped volume reports a configuration
  mismatch, compare the reported field with the saved TOML. A different key
  with the same name can pass an offline check and still fail at attach.
  [Key binding](../operations.md#key-binding-at-first-attach)
- **On EL9, systemd cannot execute nbdkit.** Check the label with
  `ls -Z /usr/sbin/nbdkit` and look for denials from the same boot. The RPM
  expects `nbdkit-server` with the `bin_t` label under the
  [targeted SELinux policy](installation-rhel.md#selinux).
- **On EL9, `vgs` omits an attached volume.** The host's
  [LVM devices file](installation-rhel.md#the-lvm-devices-file) can hide it.
  Once you have confirmed the attached device, scope the query to it, for
  example `vgs --readonly --devices /dev/nbd0`. Leave the devices file alone.
- **The helper refused a mount or its identity.** Keep writers stopped.
  Compare the mountpoint and the pinned UUIDs with the provisioning record.
  If the write probe reports `No space left on device`, determine whether
  XFS or the backing store is full. [Storage verification](../storage-recovery.md#checking-storage-before-each-workload-start) · [Full XFS recovery](../operations.md#a-full-filesystem-cannot-be-attached)
- **The target stopped but the mount is busy.** Close open files and shell
  working directories on the mount. Keep the daemon available for XFS
  writeback. Follow the failed-stop procedure and wait for the dependent
  units to become inactive before checking, copying or removing the volume.
  [Retry a failed planned stop](../operations.md#retry-a-failed-planned-stop)

## Back up before removing anything

For an ordinary v2 backing, stop the application and the target, wait for its
units to become inactive, then capture the entire backing and both TOML
files. Keep the key in a separate secret backup. Record the volume UUID and
an independent digest of a known file or an application transaction. Restore
to a separate host, check the restored backing offline, start and verify the
mount, and compare the file or database after a restart. A successful metadata
check alone cannot prove application recovery. [Fresh-host restore procedure](../operations.md#fresh-host-restore-of-an-unchanged-v2-backing)

For a remote-witness volume, use the snapshot and restore procedure with
the independently approved snapshot root. Give each backup an empty
destination outside the live backing and keep that directory at a fixed
path until the command has finished. [Remote witness operations](../remote-witness-service.md)

To **keep the data and uninstall Maki**, first stop workloads and disable
the lifecycle targets you enabled. Wait for every Maki instance to become
inactive and confirm detach before removing the package. Debian uses
`apt remove maki`; RHEL uses `rpm -e maki`. If removal is refused, inspect the
remaining units and attachment records with the helper still installed.
[Debian package removal](../../packaging/debian/README.md#removal-and-upgrade-behaviour) · [RHEL package removal](installation-rhel.md#upgrading-and-removal)

The quick start's [cleanup step](quickstart.md#7-clean-up) deliberately
destroys the disposable demo, including its key. Use it only after deciding
to discard that volume. For retained data, keep the backing, configs and
credential together in the recovery inventory.
