#!/usr/bin/env python3
"""Build a deterministic Debian package from Maki release artifacts."""

import argparse
from email.utils import formatdate
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile


ROOT = pathlib.Path(__file__).resolve().parents[2]
# The tables, the artifact checks and the removal guard the RPM shares.
# No packaging/__pycache__ in the checkout: the guides run the builders
# without -B, and the SPEC's layout lists every packaging directory.
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "packaging"))
import common  # noqa: E402
from common import RELEASE_FILES, install_file, install_gzip, write_file  # noqa: E402

MAINTAINER = "Maki Developers <me@seorii.page>"


def fail(message):
    raise SystemExit(f"build-deb: {message}")


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-dir", required=True, type=pathlib.Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--architecture", required=True)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    parser.add_argument(
        "--shlibdeps",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="compute native library dependencies of the release artifacts with "
        "dpkg-shlibdeps and add them to Depends (default; fails the build if the "
        "scan fails). --no-shlibdeps keeps only the static Depends and is meant "
        "for test fixtures, not for packages that will be installed",
    )
    return parser.parse_args()


def interpreter_dependencies(interpreters, architecture):
    """PT_INTERP has no DT_NEEDED entry for dpkg-shlibdeps to resolve."""
    if not interpreters:
        return set()
    owners = {}
    for runtime in ("libc6", "musl"):
        listing = subprocess.run(["dpkg-query", "-L", f"{runtime}:{architecture}"],
                                 capture_output=True, text=True)
        if listing.returncode == 0:
            for line in listing.stdout.splitlines():
                path = pathlib.Path(line)
                if path.is_absolute() and re.fullmatch(r"ld[\w.-]*\.so(?:\.\d+)*", path.name):
                    owners[path] = runtime

    # Different distro releases record opposite sides of the merged-/usr
    # symlinks. Only translate the distribution's top-level library dirs:
    # resolving arbitrary aliases would accept a build-host-only symlink.
    merged = {}
    for directory in ("/lib", "/lib32", "/lib64", "/libx32"):
        old = pathlib.Path(directory)
        new = pathlib.Path("/usr" + directory)
        if old.is_symlink() and old.resolve() == new:
            merged[old] = new
            merged[new] = old

    dependencies = set()
    for spelling, source in interpreters.items():
        path = pathlib.Path(spelling)
        owner = owners.get(path)
        for prefix, alias in merged.items():
            if owner is None and path.is_relative_to(prefix):
                owner = owners.get(alias / path.relative_to(prefix))
        # The kernel opens the original spelling. A directory-only suffix on
        # a valid loader is an error even though pathlib normalizes it away.
        if owner is None or not os.path.isfile(spelling) or not os.access(spelling, os.X_OK):
            fail(f"{source} interpreter {spelling!r} is not a packaged runtime loader for {architecture}")
        dependencies.add(owner)
    return dependencies


def shared_library_dependencies(package_root):
    """`dpkg-shlibdeps` needs a source tree with debian/control; give it a
    minimal one and read the substvar it prints with -O."""
    binaries = [package_root / installed for installed in RELEASE_FILES.values()]
    with tempfile.TemporaryDirectory(prefix="maki-shlibdeps-") as temporary:
        source = pathlib.Path(temporary)
        write_file(
            source / "debian/control",
            f"Source: maki\nMaintainer: {MAINTAINER}\n\nPackage: maki\nArchitecture: any\n",
            0o644,
        )
        result = subprocess.run(
            ["dpkg-shlibdeps", "-O", *(str(binary) for binary in binaries)],
            cwd=source,
            capture_output=True,
            text=True,
        )
    if result.returncode:
        fail(
            "dpkg-shlibdeps failed to analyse the release artifacts; refusing to guess "
            f"native dependencies:\n{result.stderr.strip()}"
        )
    for line in result.stdout.splitlines():
        if line.startswith("shlibs:Depends="):
            value = line.split("=", 1)[1].strip()
            return [entry.strip() for entry in value.split(",") if entry.strip()]
    fail("dpkg-shlibdeps printed no shlibs:Depends line")


def validate(args):
    if not args.release_dir.is_dir():
        fail(f"release directory does not exist: {args.release_dir}")
    if args.output.name in RELEASE_FILES:
        output_parent = args.output.parent.resolve()
        if output_parent.is_dir() and output_parent.samefile(args.release_dir):
            fail(f"output would overwrite a release input: {args.output}")
    version = subprocess.run(
        ["dpkg", "--validate-version", args.version],
        capture_output=True,
        text=True,
    )
    if version.returncode:
        fail(version.stderr.strip() or "invalid Debian version")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", args.architecture):
        fail(f"invalid Debian architecture: {args.architecture}")
    if args.shlibdeps and shutil.which("dpkg-shlibdeps") is None:
        fail(
            "computing native library dependencies requires dpkg-shlibdeps "
            "(package dpkg-dev); pass --no-shlibdeps only for a package that "
            "will not be installed"
        )
    if not args.shlibdeps:
        print(
            "build-deb: warning: --no-shlibdeps: Depends omits the binaries' native "
            "library dependencies",
            file=sys.stderr,
        )
    try:
        epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
    except ValueError:
        fail("SOURCE_DATE_EPOCH must be an integer")
    if epoch < 0:
        fail("SOURCE_DATE_EPOCH must not be negative")
    return epoch


def create_tree(package_root, args, epoch):
    staged = package_root.parent / "release"
    for source_name in RELEASE_FILES:
        install_file(args.release_dir / source_name, staged / source_name, 0o755)
    if args.architecture in common.DEBIAN_32_BIT_ARCHITECTURES:
        fail(
            f"Debian architecture {args.architecture!r} is 32-bit: Maki builds only for "
            "64-bit targets, whose off_t addresses volume files past 2 GiB"
        )
    if args.architecture not in common.ELF_ARCHITECTURES:
        fail(
            f"unknown Debian architecture {args.architecture!r}: add its ELF machine "
            "identity to ELF_ARCHITECTURES in packaging/common.py before packaging for it"
        )
    interpreters = common.validate_release_files(staged, args.architecture, args.architecture)
    runtimes = interpreter_dependencies(interpreters, args.architecture) if args.shlibdeps else set()
    for source_name, installed_name in RELEASE_FILES.items():
        destination = package_root / installed_name
        destination.parent.mkdir(parents=True, exist_ok=True)
        (staged / source_name).rename(destination)

    common.install_shared_files(package_root, ROOT)

    docs = package_root / "usr/share/doc/maki"
    changelog = (
        f"maki ({args.version}) unstable; urgency=medium\n\n"
        "  * Build Maki from the supplied release artifacts. See NEWS.gz for upstream changes.\n\n"
        f" -- {MAINTAINER}  {formatdate(epoch)}\n"
    )
    install_gzip(changelog.encode("utf-8"), docs / "changelog.Debian.gz")

    # nbdkit 1.32.5 (Debian 12) is the oldest server the helper's handshake
    # and the plugin's capability answers were checked against; the plugin
    # also registers the `block_size` callback, which nbdkit has from 1.30.
    depends = ["nbdkit (>= 1.32.5)", "lvm2", "xfsprogs", "util-linux", "systemd (>= 249)", "kmod"]
    if args.shlibdeps:
        for entry in shared_library_dependencies(package_root):
            if entry not in depends:
                depends.append(entry)
        common.validate_plugin_export(package_root / RELEASE_FILES["libmaki_nbdkit.so"])
        for runtime in sorted(runtimes):
            if not any(entry.split()[0] == runtime for entry in depends):
                depends.append(runtime)
    # The rules are named, not given by path: with a path both tools read
    # exactly that file, and an administrator's /etc/sysusers.d/maki.conf or
    # /etc/tmpfiles.d/maki.conf (or a mask of either) would be overridden at
    # every install and upgrade. The RPM's %post runs the same commands.
    postinst = """#!/bin/sh
set -e
if [ "$1" = configure ]; then
    systemd-sysusers maki.conf
    systemd-tmpfiles --create maki.conf
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload
    fi
fi
exit 0
"""
    # The removal guard runs for `remove` and `deconfigure`, never for an
    # upgrade (see common.REMOVAL_GUARD).
    prerm = f"""#!/bin/sh
set -e
case "$1" in
    remove|deconfigure)
{common.removal_guard(8)}        ;;
esac
exit 0
"""
    postrm = """#!/bin/sh
set -e
if [ "$1" = remove ] || [ "$1" = purge ]; then
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload
    fi
fi
exit 0
"""
    write_file(package_root / "DEBIAN/postinst", postinst, 0o755)
    write_file(package_root / "DEBIAN/prerm", prerm, 0o755)
    write_file(package_root / "DEBIAN/postrm", postrm, 0o755)

    # dpkg-gencontrol counts the staged tree, including its root and maintainer
    # scripts, before writing control. Each directory costs one KiB and each
    # regular file is rounded up individually. This tree contains no hardlinks.
    installed_size = 1 + sum(
        1 if path.is_dir() else (path.stat().st_size + 1023) // 1024
        for path in package_root.rglob("*")
    )
    control = f"""Package: maki
Version: {args.version}
Section: admin
Priority: optional
Architecture: {args.architecture}
Installed-Size: {installed_size}
Maintainer: {MAINTAINER}
Depends: {", ".join(depends)}
Description: encrypted block storage daemon and recovery controller
 Maki exposes encrypted backing storage through nbdkit and provides a
 fail-closed privileged helper for NBD, LVM, XFS, and workload recovery.
"""
    write_file(package_root / "DEBIAN/control", control, 0o644)


def main():
    args = parse_args()
    epoch = validate(args)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="maki-deb-") as temporary:
        package_root = pathlib.Path(temporary) / "root"
        package_root.mkdir(mode=0o755)
        (package_root / "DEBIAN").mkdir(mode=0o755)
        create_tree(package_root, args, epoch)
        common.normalize_directory_permissions(package_root)
        common.normalize_timestamps(package_root, epoch)
        with tempfile.TemporaryDirectory(prefix=".maki-deb-", dir=args.output.parent) as staging:
            temporary_output = pathlib.Path(staging) / "maki.deb"
            subprocess.run(
                [
                    "dpkg-deb",
                    "--build",
                    "--root-owner-group",
                    str(package_root),
                    str(temporary_output),
                ],
                env={**os.environ, "SOURCE_DATE_EPOCH": str(epoch)},
                check=True,
            )
            temporary_output.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
            temporary_output.replace(args.output)
    print(args.output)


if __name__ == "__main__":
    try:
        main()
    except common.Refusal as refusal:
        fail(refusal)
    except subprocess.CalledProcessError as error:
        fail(f"command failed with exit {error.returncode}: {error.cmd}")
