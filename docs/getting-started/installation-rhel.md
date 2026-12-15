# Installing Maki on RHEL 9

Use this guide to evaluate the Maki RPM on RHEL 9 or a related EL9
distribution (CentOS Stream 9, Rocky Linux 9 or AlmaLinux 9). Runtime
dependencies come from BaseOS and AppStream. After installation, follow
the same [quick start](quickstart.md) as on Debian 12.

Let `dnf` install `nbdkit-server` with Maki. If the host needs the `nbdkit`
metapackage or `nbdkit-selinux`, use a separate VM. Both packages
[conflict with the RPM](#selinux).

Everything here runs as root unless stated otherwise. Use a disposable host.

## Status: not qualified

RHEL 9 is **not qualified**. No external campaign has run on EL9, and
RHEL itself and AlmaLinux remain untested. Two [CI jobs](../testing.md#automated-ci)
use the RPM that `el9-package` builds on each change.

- `rhel9` installs and removes the RPM in a CentOS Stream 9 container on
  Ubuntu's kernel. It checks the plugin ABI against EL9's nbdkit header
  and runs the helper, attach and plugin suites with nbdkit 1.38.
- `el9-guest` boots Rocky Linux 9.9 KVM guests with SELinux enforcing. One
  runs the repository and installation steps below, then the quick start,
  with its volume setup and provisioning commands, on Rocky's kernel. The
  other runs the
  privileged attach lifecycle and workload. The job checks auditd and
  [SELinux denials, domains and labels](#selinux).

These tests leave bare metal and `maki-attach grow` on EL9 untested.
[RHEL 8 is unsupported](../deployment/support-matrix.md#host-platform)
because its systemd 239 lacks the recovery unit's `OnSuccess=`.

## What Maki needs on the host

Versions are those of CentOS Stream 9 on 2026-11-24.

| Component | Requirement | RHEL 9 package (repository) | Version seen |
|---|---|---|---|
| nbdkit | 1.32.5 or later, as `/usr/sbin/nbdkit`; the package refuses an older one | `nbdkit-server` (AppStream) | 1.38.5 |
| Kernel NBD module | `nbd` with the sysfs backend identifier | `kernel-modules-core` (BaseOS), installed with the kernel | 5.14.0-765 |
| kmod | `modprobe` to load the module | `kmod` (BaseOS) | 31 |
| LVM2 | `fullreport`, `--devices` and UUID-scoped activation | `lvm2` (BaseOS) | 2.03.33 |
| XFS tools | `mkfs.xfs`, `xfs_growfs` | `xfsprogs` (BaseOS) | 6.4.0 |
| systemd | 249 or later for `OnSuccess=` in the recovery unit | `systemd` (BaseOS) | 252 |
| util-linux | `blkid`, `blockdev`, `findmnt` | `util-linux` (BaseOS) | 2.37.4 |
| glibc | 2.34, the version the binaries are built against | `glibc` (BaseOS) | 2.34 |

The EL9 kernel's `nbd` driver sets the sysfs `backend` attribute from the
identifier given when a device is connected (checked in the CentOS Stream 9
kernel source). Maki does not use `nbd-client`, which RHEL 9 does not ship.

The RPM declares the following requirements, conflicts and accounts. RPM
also adds shared-library requirements, and the builder adds the package
that owns the ELF loader (`glibc`).

```text
Requires: nbdkit-server >= 1.32.5, lvm2, xfsprogs, util-linux, systemd >= 249, kmod
Conflicts: nbdkit-selinux, nbdkit
Provides: user(maki), group(maki), group(maki-admin)
```

`dnf install ./maki.rpm` resolves missing dependencies from BaseOS and
AppStream. Install any additional nbdkit plugins or filters by their
individual package names, such as `nbdkit-basic-plugins`. Maki is a
protected package in dnf. Use [`rpm -e maki`](#upgrading-and-removal)
for removal after all volumes have detached.

## Repositories

BaseOS and AppStream are enabled by default on RHEL 9 with a subscription,
and on CentOS Stream 9, Rocky Linux 9 and AlmaLinux 9. Nothing here needs EPEL.
Check with:

```bash
dnf repolist
```

The CodeReady Linux Builder repository (`crb` on the rebuilds,
`codeready-builder-for-rhel-9-$(arch)-rpms` on RHEL) holds `nbdkit-devel`,
which only the ABI test (`cargo test -p maki-nbdkit --test review_abi`) needs.
Neither building nor installing Maki needs it.

## Build the Maki package

**Prebuilt package.** Download the EL9 x86_64 `.rpm` and `SHA256SUMS` from
the same [GitHub pre-release](https://github.com/seo-rii/maki/releases).
The files are unsigned. Verify their origin, then in the download directory
set `maki_release_asset` to the exact filename (for example,
`maki_release_asset=maki-0.1.0-rc.7-el9-x86_64.rpm`). Skip to
[Install the Maki package](#install-the-maki-package) in the same shell.

**Source build.** Build the release binaries and RPM on an EL9 build host,
then copy the `.rpm` to the target. The binaries
link against the build host's glibc, and the RPM builder requires that a
package of the build host's RPM database owns their ELF loader, so do not
build the RPM on another distribution. For a candidate bundle that also
records the exact committed source, tool versions and checksums, follow
[release preparation](../releasing.md).

The pinned toolchain is Rust **1.94.0**, the CI baseline. AppStream's
`rust-toolset` (1.99.1 on CentOS Stream 9 on 2026-11-24) meets the minimum
versions the lockfile declares (the highest is 1.88), but no CI job builds
with it; use rustup, which BaseOS and AppStream do not package. Install it
from [rustup.rs](https://rustup.rs/), as the user who builds:

```bash
set -euo pipefail
dnf install -y gcc git-core python3 python3.11 rpm-build
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o rustup-init.sh
sh rustup-init.sh -y --profile minimal --default-toolchain none
. "$HOME/.cargo/env"
rustup toolchain install 1.94.0 --profile minimal
```

Build the RPM from the selected revision.

```bash
set -euo pipefail
git clone https://github.com/seo-rii/maki.git
cd maki
# Select and record the immutable revision being qualified before building.
git rev-parse HEAD
maki_version="$(python3.11 -B scripts/prepare_release.py --print-version)"
maki_target_dir="$(cargo +1.94.0 metadata --format-version 1 --no-deps |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')"
maki_host="$(rustc +1.94.0 -vV | sed -n 's/^host: //p')"
cargo +1.94.0 build --release --locked --target "$maki_host" \
  -p maki -p maki-attach -p maki-check -p maki-nbdkit
SOURCE_DATE_EPOCH="$(git --no-replace-objects show --no-show-signature -s --format=%ct HEAD)" \
python3 packaging/rpm/build-rpm.py \
  --release-dir "$maki_target_dir/$maki_host/release" \
  --version "$maki_version" \
  --architecture "$(rpm --eval '%{_arch}')" \
  --output ../maki.rpm
```

The version command needs Python 3.11 or newer (RHEL 9's `python3` is 3.9;
`python3.11` is in AppStream), a clean tracked checkout and complete Git
history (`git fetch --unshallow` for a shallow clone). The RPM uses the same
[candidate version](../releasing.md#candidate-version-ordering) as the Debian
package, and rpm orders it the same way. The builder checks that every
artifact is an ELF image for the requested architecture (`x86_64`,
`aarch64`, `ppc64le` or `s390x`).
[`packaging/rpm/README.md`](../../packaging/rpm/README.md) describes what the
package contains and how it differs from the Debian package: the daemon unit
runs `/usr/sbin/nbdkit`, and the Apache-2.0 text is added under
`/usr/share/licenses/maki/`. It owns nothing below `/etc/maki`, does not
enable a volume, and never starts, stops or restarts a service. Like the
Debian package, it does not contain the `maki-witness` server of the
experimental remote rollback mode, only its client side; the
[remote witness guide](../remote-witness-service.md) says how to build and run
it.

## Install the Maki package

```bash
set -e
if [ -n "${maki_release_asset:-}" ]; then
    sha256sum -- "$maki_release_asset" | grep -Fxf - SHA256SUMS
fi
dnf install -y "./${maki_release_asset:-maki.rpm}"
! rpm -q nbdkit-selinux   # expected: package nbdkit-selinux is not installed
```

The `!` turns the check around: the line succeeds while the SELinux module is
absent and fails if it is installed.

The package's `%post` runs `systemd-sysusers` and `systemd-tmpfiles --create`
for Maki's rules, so the `maki` user, the `maki-admin` group and the runtime
directories exist once the command returns:

| Path | Owner and mode | Purpose |
|---|---|---|
| `/etc/maki/volumes/` | `root:maki 0750` | Data-plane volume configurations (`<volume>.toml`, each `root:maki 0640`) |
| `/etc/maki/attach/` | `root:root 0700` | Privileged attach configurations, never readable by the daemon |
| `/etc/maki/secrets/` | `root:root 0700` | Credentials loaded by systemd `LoadCredential=` |
| `/var/lib/maki/` | `root:maki 0750` | Backing directories, one `0700` subdirectory per volume owned by `maki` |
| `/run/maki/` | `root:maki 0750` | NBD sockets |
| `/run/maki-control/` | `root:maki-admin 0750` | Administrative control sockets |
| `/run/maki-attach/` | `root:root 0700` | Trusted attachment records |

Make sure the kernel module is available now and after reboot:

```bash
set -e
modprobe nbd
echo nbd > /etc/modules-load.d/maki.conf
```

Check the installed units once:

```bash
systemd-analyze verify maki@demo.service maki-attach@demo.service \
  maki-recover@demo.service maki-workload@demo.target
```

As on Debian, `verify` does not evaluate `Assert*=` settings, so it says
nothing about the `/etc/maki/attach/demo.toml` that `maki-attach@demo.service`
asserts; [provisioning](first-volume.md) writes that file.
`systemd-analyze condition --unit=maki-attach@demo.service` evaluates the
assertion without starting anything.

Give administrators access through the `maki-admin` group. Members can query
a running volume directly with `maki status --socket /run/maki-control/demo/control.sock`.
Keep them out of the `maki` group, which also grants access to NBD sockets.

## The LVM devices file

RHEL 9's LVM2 enables its devices file by default (`use_devicesfile=1`).
Where `/etc/lvm/devices/system.devices` exists (the RHEL installer writes it),
LVM uses only the devices listed there, and `pvcreate` and `vgcreate` add the
PVs they create. Do not add `/dev/nbd*` to it (`lvmdevices --adddev`). Every
LVM command the helper runs passes `--devices` with the NBD device and
partitions it verified or recorded, which replaces the devices file for that
command, `maki-attach provision` included
([provisioning](first-volume.md)). Listed
in the file, a Maki device would also be seen by the host's own LVM commands
and autoactivation, outside the helper's identity checks. To inspect a volume
by hand, pass `--devices /dev/nbdN` as well, for example
`vgs --readonly --devices /dev/nbd0`.

With LVM 2.03.33 on a loop device (no activation) and a devices file present,
`pvcreate --devices` and `vgcreate --devices` left the file unchanged, `vgs`
without `--devices` did not find the new VG, and `vgs --devices` did.

## SELinux

Maki ships no SELinux policy module, and the targeted policy has none for it.
What follows was read from the CentOS Stream 9 targeted policy
(`selinux-policy-targeted` 38.1.87) with `sesearch` and `selabel_lookup`. The
`el9-guest` CI job runs the quick start on Rocky Linux 9.9 with SELinux
enforcing and fails unless auditd is active, no AVC denial names Maki or an
NBD device, the nbdkit of `maki@demo.service` runs in `unconfined_service_t`,
and these carry the labels listed below: `/usr/bin/maki`, `maki-attach` and
`maki-check`, `/usr/sbin/nbdkit`, the plugin, `/etc/maki`, `/var/lib/maki`,
`/run/maki`, `/run/maki-control`, `/run/maki-attach`, the four unit files,
and `/dev/nbd0`, the device the quick start attaches; no other NBD device is
checked ([testing](../testing.md#automated-ci)). The metapackage case below
was not run.

- The installed files take the policy's default labels: the binaries
  `bin_t`, the plugin `lib_t`, `/etc/maki` `etc_t`, `/var/lib/maki`
  `var_lib_t`, `/run/maki*` `var_run_t`, the units `systemd_unit_file_t`, and
  `/dev/nbd*` `fixed_disk_device_t`. rpm labels the files when it installs
  them; after copying a file by hand, run `restorecon -v` on it.
- systemd starts a `bin_t` program in `unconfined_service_t`
  (`type_transition init_t bin_t:process unconfined_service_t`), so the
  daemon (`maki@`, nbdkit with the plugin) and the helper (`maki-attach@`)
  both run unconfined. SELinux adds no confinement; the boundaries are the
  daemon unit's sandbox and unprivileged user and the helper's checks
  ([security boundaries](../architecture.md#security-boundaries)).
- The `nbdkit` metapackage requires `nbdkit-selinux` on any host with the
  targeted policy. That module labels `/usr/sbin/nbdkit` `nbdkit_exec_t` for
  libvirt (only `virtd_t` transitions to `nbdkit_t`), and the policy gives
  systemd's `init_t` neither a transition for that type nor permission to
  execute it, so in enforcing mode systemd would be refused when it starts
  `maki@` (this follows from the policy; it was not observed). The Maki RPM
  requires `nbdkit-server`, which does not install the module, and declares
  `Conflicts: nbdkit-selinux, nbdkit`: dnf refuses to install Maki where the
  module or the metapackage is installed, and refuses a later transaction
  that would add either (such as `dnf install nbdkit`), naming the conflict,
  rather than leaving `maki@` to fail at its next start, which may be the
  next boot. Nothing in BaseOS or AppStream requires the metapackage
  (libvirt's QEMU driver recommends it, and dnf leaves a recommendation out
  that it cannot install). The cost: Maki cannot be installed beside the
  module or the metapackage, so neither a host that needs the module for
  libvirt or virt-v2v nor one where SELinux is permissive or disabled and
  the module would be harmless can run Maki; both are outside what this
  guide covers. `dnf --allowerasing` does not get around the conflict: Maki
  is a protected package ([removal](#upgrading-and-removal)), so dnf refuses
  that transaction too. The metapackage is named for that reason: with only
  the module refused, `dnf install --allowerasing nbdkit` proposed to
  satisfy the metapackage by replacing `selinux-policy-targeted` with
  another policy (dnf 4.14, in a CentOS Stream 9 root with the Core group).
  `ls -Z /usr/sbin/nbdkit` should show `bin_t`.

Check the mode and look for denials after starting a volume:

```bash
getenforce
ausearch -m AVC,USER_AVC -ts recent
ausearch -m AVC -c nbdkit
ausearch -m AVC -c maki-attach
```

`ausearch` is in the `audit` package. Report any denial that involves Maki's
files, processes or `/dev/nbd*` with the policy version
(`rpm -q selinux-policy-targeted`).

## Next steps

- Follow the [quick start](quickstart.md) to create a key and volume, attach
  the filesystem and read a file back after a restart.
- [Provisioning the first volume](first-volume.md): what `maki volume setup`
  and `maki-attach provision` do, in detail.
- [Operations](../operations.md): the full lifecycle reference.

## Upgrading and removal

Stop workloads and detach every volume with the *old* helper before
installing a newer package (`dnf install ./maki.rpm` with the newer file),
then follow
[upgrading the runtime layout](../operations.md#upgrading-the-runtime-layout).
No package script stops or restarts a service, and an upgrade, a downgrade
or a reinstallation is never refused.

Maki is removed with rpm, not with dnf. The package installs
`/etc/dnf/protected.d/maki.conf`, which names `maki` as a protected package:
`dnf remove maki` fails with "The operation would result in removing the
following protected packages: maki", whether or not a volume is attached,
and so does a transaction that would remove a package Maki requires (such as
`dnf remove lvm2`) or install one it conflicts with. dnf decides that before
it changes anything. The reason is that rpm cannot stop a transaction from a
package's `%preun`: without the protection, a `dnf remove maki` that `%preun`
refused under an attached volume kept Maki but went on to erase
`nbdkit-server`, `lvm2`, `xfsprogs` and `kmod` as unused dependencies. The
`v0.1.0-rc.1` RPM has no protection file and behaves that way: remove it
with `rpm -e` as well.

To remove Maki, stop the workloads, stop each
`maki-workload@<volume>.target` and wait for its units to become inactive.
Then:

```bash
set -e
rpm -e maki
dnf autoremove
```

`rpm -e maki` is refused while any volume is attached (an attachment record
under `/run/maki-attach/` or an active Maki unit): the package's `%preun`
fails with the stop procedure, and rpm keeps the package installed.
`dnf autoremove` then offers the dependencies that nothing else needs. Do not
lift the protection for a single command (`--setopt=protected_packages=`) on
a host with an attached volume: dnf then runs the transaction described
above. The protection file is a configuration file; an administrator's
change to it is kept by upgrades.
