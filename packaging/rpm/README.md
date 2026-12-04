# RPM package build (RHEL 9)

`build-rpm.py` packages prebuilt release artifacts for RHEL 9 and its
rebuilds (CentOS Stream 9, Rocky Linux 9, AlmaLinux 9) with `maki.spec`.
Nothing is compiled by `rpmbuild`. The
[RHEL 9 installation guide](../../docs/getting-started/installation-rhel.md)
gives the whole procedure; on a RHEL 9 build host, with the release binaries
built and the version selected as there:

```bash
set -euo pipefail
SOURCE_DATE_EPOCH="$(git --no-replace-objects show --no-show-signature -s --format=%ct HEAD)" \
python3 packaging/rpm/build-rpm.py \
  --release-dir "$maki_target_dir/$maki_host/release" \
  --version "$maki_version" \
  --architecture "$(rpm --eval '%{_arch}')" \
  --output ../maki.rpm
```

`--version` takes the same candidate version as the Debian package
(`<workspace>~rc+rev<count>.git<commit>`), which rpm orders the way dpkg
does: descendants sort higher and candidates sort below the final workspace
version. `--release` (default `1`) is the RPM release.

For a reviewable candidate with source provenance, host metadata and
checksums, use the release preparation command with `--package-format rpm`
([RPM candidates](../../docs/releasing.md#rpm-candidates)), as the release
workflow does. It builds from committed source and runs this builder with its
automatic requirements.

## What the package installs

The same files, owners and modes as the [Debian package](../debian/README.md),
at the same paths: the three binaries in `/usr/bin`, the plugin at
`/usr/lib/maki/maki-nbdkit.so`, the systemd units, sysusers and tmpfiles
rules, the examples, `NEWS.gz`, the manual pages and the notice at
`/usr/share/doc/maki/copyright`, everything owned by root. The test suite
builds both packages from the same artifacts and compares them file by file.
The differences are deliberate:

- `maki@.service` runs `/usr/sbin/nbdkit`, where RHEL 9's `nbdkit-server`
  installs it; Debian installs `/usr/bin/nbdkit`. The checked-in unit names
  the Debian path and the builder rewrites exactly that line, refusing a unit
  without exactly one such `ExecStart=`. A bare `ExecStart=nbdkit` would work
  on both, but systemd resolves a bare name through `/usr/local/sbin` and
  `/usr/local/bin` first, and whatever it finds there would receive the
  volume's crypto credential instead of the nbdkit the package requires.
- The RPM adds the Apache-2.0 text at `/usr/share/licenses/maki/LICENSE`:
  the notice points to Debian's `/usr/share/common-licenses`, which RHEL
  does not have. Both license files are `%license` files, so an installation
  without documentation (`--nodocs`, as in container images) keeps them;
  the manual pages, examples and `NEWS.gz` are documentation.
- There is no `changelog.Debian.gz`; the package's own entry is in the RPM
  header (`rpm -q --changelog maki`).
- The RPM adds `/etc/dnf/protected.d/maki.conf` (from
  [`dnf-protected.conf`](dnf-protected.conf)), a `%config(noreplace)` file
  that names `maki` as a package dnf must not remove
  ([removal](#scriptlets-and-removal)). apt needs no counterpart: it stops at
  a `prerm` that fails.

The package owns only its own directories and, outside `/usr`, that one
file. It owns no file below `/etc/maki`, does not enable a volume, and does
not start, stop or restart a service during install, upgrade or removal.

## Dependencies

```text
Requires: nbdkit-server >= 1.32.5, lvm2, xfsprogs, util-linux, systemd >= 249, kmod
Conflicts: nbdkit-selinux, nbdkit
Provides: user(maki), group(maki), group(maki-admin)
```

`nbdkit-server` provides `/usr/sbin/nbdkit`; the `nbdkit` metapackage would
add plugins and filters Maki does not use and, on a host with the targeted
SELinux policy, the `nbdkit-selinux` module, under which the policy lets
systemd neither execute nbdkit nor transition to its domain
([SELinux](../../docs/getting-started/installation-rhel.md#selinux)). The
conflicts make dnf refuse that module and the metapackage, also when a later
transaction would pull one in, instead of leaving `maki@` unable to start
under enforcing SELinux; the price is that Maki cannot be installed beside
either (libvirt and virt-v2v hosts, or hosts with SELinux off, where the
module would be harmless). Only the metapackage requires the module, and
only where `selinux-policy-targeted` is installed. It is named as well
because Maki is a protected package
([removal](#scriptlets-and-removal)): with the module alone refused,
`dnf install --allowerasing nbdkit` satisfied the metapackage by proposing
to replace `selinux-policy-targeted` with another policy. nbdkit's plugins
and filters (`nbdkit-basic-plugins`, `nbdkit-basic-filters` and the others)
install beside Maki under their own names. nbd-client is not required.

rpm adds the binaries' shared-library requirements itself (`libc.so.6`,
`libgcc_s.so.1`, `libm.so.6` with their symbol versions). Its generator reads
`DT_NEEDED` but not the ELF interpreter, so by default the builder also asks
the build host's RPM database which package owns each binary's `PT_INTERP`
loader and requires it (`glibc`), and refuses to build when no package owns
it: a private loader path would otherwise produce a package that installs and
cannot start. Build on the target distribution for that reason; on a host
without an RPM database the default build fails. `--no-autoreq` turns both
off with a warning and keeps only the static `Requires`; it exists for the
contract tests' header-only ELF stubs and must not be used for a package that
will be installed. The plugin is excluded from rpm's provides: it is loaded by
nbdkit, not linked by other packages.

The package provides the user and the groups that its sysusers file creates,
under the names other EL9 packages carry (`user(maki)`, `group(maki)`,
`group(maki-admin)`), so that a package may require them. The spec declares
them and turns rpm's sysusers dependency generator off: the generator comes
with `systemd-rpm-macros`, which a RHEL 9 host with systemd has and the
minimal container image has not, so it added them on one build host and not
on the other.

## Artifact validation

The builder applies the Debian builder's ELF checks (machine, class, byte
order, OS ABI, executable versus shared object, PIE markers on the plugin) for
the RPM architectures RHEL 9 is built for: `x86_64`, `aarch64`, `ppc64le`
(ELFv2 or ABI-neutral) and `s390x`. Any other architecture is refused.
Both builders take these checks, the tables of what both packages install
and the removal guard of `%preun` and the Debian `prerm` from
[`packaging/common.py`](../common.py); the builder writes the guard into a
copy of `maki.spec` at its `%{maki_removal_guard}` line. The spec's `%files`
list is the one other copy of what the package installs: `rpmbuild` refuses
a staged file it does not list and a listed file that is not staged.

The release binaries are packaged byte for byte: the spec turns off
stripping, the debuginfo split, build-id links and the other post-install
processing that would change them, so there is no `-debuginfo` package. The
committed release profile emits line tables only
(`debug = "line-tables-only"`), as for the Debian package: backtraces are
symbolised with file and line, and the package does not carry the full debug
info that made it about 95 MB.

## Scriptlets and removal

`%post` runs `systemd-sysusers maki.conf` and
`systemd-tmpfiles --create maki.conf`, and `systemctl daemon-reload` when
systemd is running, the same commands as the Debian `postinst`. Both tools
are given the file's name, not its path, so a `maki.conf` under
`/etc/sysusers.d/` or `/etc/tmpfiles.d/` replaces the packaged rules and a
link to `/dev/null` there turns them off, as at boot. `%postun` reloads
systemd after an erase. `%preun` refuses an
erase while any volume is attached (an attachment record under
`/run/maki-attach/`, or an active `maki@`, `maki-attach@`, `maki-recover@` or
`maki-workload@` unit, or a failed `systemctl` query), with the same check and
message as the Debian `prerm`; rpm then keeps the package installed. An
upgrade is never blocked: detach with the old helper first, as the
[runtime-layout upgrade procedure](../../docs/operations.md#upgrading-the-runtime-layout)
describes.

`%preun` can keep only Maki itself. rpm 4.16 has no scriptlet that stops a
transaction: when `%preun` fails, rpm skips that one erase and goes on. Under
an attached volume `dnf remove maki` therefore kept Maki and erased
`nbdkit-server`, `lvm2`, `xfsprogs` and `kmod`, which dnf had installed as
Maki's dependencies and removes with it, and `dnf install --allowerasing` of
a conflicting package installed it beside Maki. So the package names itself
in `/etc/dnf/protected.d/maki.conf`: dnf (and microdnf) refuse, before they
change anything, a transaction that would remove Maki or break its
dependencies, attached or not. `rpm -e maki` removes the package, with
`%preun`'s refusal in force, and `dnf autoremove` afterwards the
dependencies nothing else needs; upgrades, downgrades and reinstallations
are not affected. The
[installation guide](../../docs/getting-started/installation-rhel.md#upgrading-and-removal)
has the procedure.

## Builds and tests

`SOURCE_DATE_EPOCH` is required, from 1990-01-01 through 2106-02-06 UTC. The build time, every
file time and the changelog entry come from it, and rpm cannot date a
changelog entry before 1990 (it reports "bad date in %changelog" and still
writes a package without the entry). The build is reproducible for a given
`SOURCE_DATE_EPOCH` on EL9, whichever of its dependency generators the build
host has installed: the build host name is fixed, and the user and group
provides come from the spec. Another rpm version or another distribution's
rpm configuration (payload compression, `rpmlib()` requirements) writes a
different file with the same contents. The `v0.1.0-rc.1` RPM predates this:
built in a container without the sysusers generator, it has none of the
three `user()` and `group()` provides, which the same build on a RHEL 9 host
carried. Run the contract tests with:

```bash
python3 -B -m unittest scripts.test_rpm_package -v
```

They need `rpm`, `rpmbuild`, `rpm2cpio` and `cpio`; on Debian and Ubuntu
`apt install rpm cpio` provides them, and Python 3.9 or newer. The comparison
with the Debian package also needs `dpkg-deb` and is skipped without it (on
RHEL), unless `MAKI_TEST_REQUIRE_DPKG_DEB=1`.
