#!/usr/bin/env python3
"""Build a deterministic RPM package for RHEL 9 from Maki release artifacts."""

import argparse
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time


ROOT = pathlib.Path(__file__).resolve().parents[2]
# The RPM installs what the Debian package installs and refuses the same
# artifacts: the tables, the checks and the removal guard are shared.
# No packaging/__pycache__ in the checkout: the guides run the builders
# without -B, and the SPEC's layout lists every packaging directory.
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "packaging"))
import common  # noqa: E402
from common import RELEASE_FILES, install_file, write_file  # noqa: E402

SPEC = ROOT / "packaging/rpm/maki.spec"
# The line of the spec's %preun that the builder replaces with the guard.
REMOVAL_GUARD_LINE = "%{maki_removal_guard}"
PACKAGER = "Maki Developers <me@seorii.page>"

# RPM architecture -> the Debian architecture with the same ELF identity
# (the key of common.ELF_ARCHITECTURES and its architecture-specific checks).
# These are the architectures RHEL 9 is built for.
RPM_ARCHITECTURES = {
    "x86_64": "amd64",
    "aarch64": "arm64",
    "ppc64le": "ppc64el",
    "s390x": "s390x",
}
# rpm refuses '-' (it separates the release) and ':' (the epoch) in a version.
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~^]*")
# The checked-in unit names Debian's nbdkit. RHEL 9 installs nbdkit as
# /usr/sbin/nbdkit (package nbdkit-server). The unit keeps an absolute path:
# systemd resolves a bare name through /usr/local/sbin and /usr/local/bin
# first, so a binary there would receive the volume's crypto credential.
DEBIAN_NBDKIT = "ExecStart=/usr/bin/nbdkit \\"
RPM_NBDKIT = "ExecStart=/usr/sbin/nbdkit \\"
# The license text the Debian notice points to under /usr/share/common-licenses.
LICENSE = "usr/share/licenses/maki/LICENSE"
# Names `maki` as a package dnf must not remove (dnf.conf(5), protected_packages).
DNF_PROTECTED = "etc/dnf/protected.d/maki.conf"
# rpm refuses a changelog year before 1990 ("bad date in %changelog") and still
# writes the package, without the entry.
OLDEST_CHANGELOG = 631152000  # 1990-01-01T00:00:00Z
DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def fail(message):
    raise SystemExit(f"build-rpm: {message}")


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-dir", required=True, type=pathlib.Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--release", default="1",
                        help="the RPM release of this version (default 1)")
    parser.add_argument("--architecture", required=True,
                        help="RPM architecture: " + ", ".join(RPM_ARCHITECTURES))
    parser.add_argument("--output", required=True, type=pathlib.Path)
    parser.add_argument(
        "--autoreq",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="let rpm add the binaries' shared-library requirements and require "
        "the build host package that owns their ELF interpreter (default; fails "
        "the build if the interpreter is not a packaged loader). --no-autoreq "
        "keeps only the static Requires and is meant for test fixtures, not for "
        "packages that will be installed",
    )
    return parser.parse_args()


def loader_dependencies(interpreters):
    """rpm's ELF dependency generator reads DT_NEEDED but not PT_INTERP, so a
    private loader path would still yield an installable package. Require the
    package that owns each loader in this build host's RPM database."""
    owners = set()
    for spelling, source in interpreters.items():
        query = subprocess.run(["rpm", "-qf", "--queryformat", "%{NAME}\\n", spelling],
                               capture_output=True, text=True)
        names = set(query.stdout.split())
        # The kernel opens the original spelling; a directory-only suffix on a
        # valid loader is an error even though rpm may normalize it away.
        if (query.returncode or len(names) != 1
                or not os.path.isfile(spelling) or not os.access(spelling, os.X_OK)):
            fail(f"{source} interpreter {spelling!r} is not a packaged runtime loader on "
                 "this build host (build the package on the target distribution)")
        owners.update(names)
    return owners


def validate(args):
    if not args.release_dir.is_dir():
        fail(f"release directory does not exist: {args.release_dir}")
    if args.output.name in RELEASE_FILES:
        output_parent = args.output.parent.resolve()
        if output_parent.is_dir() and output_parent.samefile(args.release_dir):
            fail(f"output would overwrite a release input: {args.output}")
    for name, value in (("version", args.version), ("release", args.release)):
        if not VERSION.fullmatch(value):
            fail(f"invalid RPM {name} {value!r}: use letters, digits and . _ + ~ ^, "
                 "starting with a letter or digit")
    if args.architecture not in RPM_ARCHITECTURES:
        fail(f"unknown RPM architecture {args.architecture!r}: expected one of "
             + ", ".join(RPM_ARCHITECTURES))
    interpreters = common.validate_release_files(
        args.release_dir, RPM_ARCHITECTURES[args.architecture], args.architecture)
    if shutil.which("rpmbuild") is None:
        fail("building the package requires rpmbuild (package rpm-build)")
    if not args.autoreq:
        print(
            "build-rpm: warning: --no-autoreq: Requires omits the binaries' native "
            "library dependencies",
            file=sys.stderr,
        )
    if "SOURCE_DATE_EPOCH" not in os.environ:
        fail("set SOURCE_DATE_EPOCH to the source's timestamp (for example the commit time): "
             "the build time, the file times and the changelog entry come from it")
    try:
        epoch = int(os.environ["SOURCE_DATE_EPOCH"])
    except ValueError:
        fail("SOURCE_DATE_EPOCH must be an integer")
    if epoch < OLDEST_CHANGELOG:
        fail(f"SOURCE_DATE_EPOCH must not be before 1990-01-01 ({OLDEST_CHANGELOG}): rpm "
             "cannot date a changelog entry earlier")
    # RPM stores build time and file modification times as unsigned 32-bit seconds.
    # A changelog date is stored at noon UTC on the given day.
    if epoch > 0xFFFFFFFF or epoch // 86400 * 86400 + 43200 > 0xFFFFFFFF:
        fail("SOURCE_DATE_EPOCH or its changelog date exceeds RPM’s 32-bit timestamp range")
    owners = loader_dependencies(interpreters) if args.autoreq else set()
    return epoch, owners


def daemon_unit():
    unit = (ROOT / "packaging/systemd/maki@.service").read_text(encoding="utf-8")
    lines = unit.split("\n")
    if [line for line in lines if line.startswith("ExecStart=")] != [DEBIAN_NBDKIT]:
        fail(f"maki@.service must have exactly one ExecStart=, the line {DEBIAN_NBDKIT!r}")
    return "\n".join(RPM_NBDKIT if line == DEBIAN_NBDKIT else line for line in lines)


def create_tree(package_root, args):
    """Stage the files the Debian package installs, at the same paths, and
    the RPM's own: the license text and dnf's protected.d entry. rpmbuild
    refuses a staged file the spec's %files does not list, and a listed one
    that is not staged."""
    for source_name, installed_name in RELEASE_FILES.items():
        install_file(args.release_dir / source_name, package_root / installed_name, 0o755)
    common.install_shared_files(package_root, ROOT)
    write_file(package_root / "usr/lib/systemd/system/maki@.service", daemon_unit(), 0o644)
    install_file(ROOT / "LICENSE", package_root / LICENSE, 0o644)
    install_file(ROOT / "packaging/rpm/dnf-protected.conf", package_root / DNF_PROTECTED, 0o644)


def spec_text():
    """The checked-in spec with the removal guard in its %preun."""
    lines = SPEC.read_text(encoding="utf-8").splitlines(keepends=True)
    at = [index for index, line in enumerate(lines) if line.rstrip("\n") == REMOVAL_GUARD_LINE]
    if len(at) != 1:
        fail(f"maki.spec must have exactly one line {REMOVAL_GUARD_LINE!r}")
    # rpm expands macros in a scriptlet: keep a `%` in the guard literal.
    lines[at[0]] = common.removal_guard(4).replace("%", "%%")
    return "".join(lines)


def changelog_date(epoch):
    moment = time.gmtime(epoch)
    return f"{DAYS[moment.tm_wday]} {MONTHS[moment.tm_mon - 1]} {moment.tm_mday:02d} {moment.tm_year}"


def build(stage, top, args, epoch, owners):
    defines = {
        "_topdir": str(top),
        "maki_version": args.version,
        "maki_release": args.release,
        "maki_stage": str(stage),
        "maki_autoreq": "1" if args.autoreq else "0",
        "maki_changelog_date": changelog_date(epoch),
        # Reproducible headers and payload: the build time and every file
        # time come from SOURCE_DATE_EPOCH, and the host name is fixed.
        "use_source_date_epoch_as_buildtime": "1",
        "clamp_mtime_to_source_date_epoch": "1",
        "_buildhost": "reproducible",
    }
    if owners:
        defines["maki_loader_requires"] = ", ".join(sorted(owners))
    command = ["rpmbuild", "-bb", "--quiet", "--target", args.architecture]
    for name, value in defines.items():
        command += ["--define", f"{name} {value}"]
    spec = top.parent / "maki.spec"
    write_file(spec, spec_text(), 0o644)
    command.append(str(spec))
    subprocess.run(command, env={**os.environ, "SOURCE_DATE_EPOCH": str(epoch), "LC_ALL": "C"},
                   check=True)
    built = top / "RPMS" / args.architecture / f"maki-{args.version}-{args.release}.{args.architecture}.rpm"
    if not built.is_file():
        fail(f"rpmbuild did not write {built.name}")
    return built


def main():
    args = parse_args()
    epoch, owners = validate(args)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="maki-rpm-") as temporary:
        work = pathlib.Path(temporary)
        stage = work / "root"
        stage.mkdir(mode=0o755)
        create_tree(stage, args)
        if args.autoreq:
            common.validate_plugin_export(stage / RELEASE_FILES["libmaki_nbdkit.so"])
        common.normalize_directory_permissions(stage)
        common.normalize_timestamps(stage, epoch)
        built = build(stage, work / "rpmbuild", args, epoch, owners)
        with tempfile.TemporaryDirectory(prefix=".maki-rpm-", dir=args.output.parent) as staging:
            temporary_output = pathlib.Path(staging) / "maki.rpm"
            shutil.copyfile(built, temporary_output)
            temporary_output.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
            temporary_output.replace(args.output)
    try:
        print(args.output, flush=True)
    except BrokenPipeError:
        # The package was published. Avoid retrying buffered output on exit.
        with open(os.devnull, "wb") as sink:
            os.dup2(sink.fileno(), sys.stdout.fileno())


if __name__ == "__main__":
    try:
        main()
    except common.Refusal as refusal:
        fail(refusal)
    except subprocess.CalledProcessError as error:
        fail(f"command failed with exit {error.returncode}: {error.cmd}")
