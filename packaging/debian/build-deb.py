#!/usr/bin/env python3
"""Build a deterministic Debian package from Maki release artifacts."""

import argparse
from email.utils import formatdate
import gzip
import os
import pathlib
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile


ROOT = pathlib.Path(__file__).resolve().parents[2]
MAINTAINER = "Maki Developers <me@seorii.page>"
RELEASE_FILES = {
    "maki": "usr/bin/maki",
    "maki-attach": "usr/bin/maki-attach",
    "maki-check": "usr/bin/maki-check",
    "libmaki_nbdkit.so": "usr/lib/maki/maki-nbdkit.so",
}
SHARED_OBJECTS = {"libmaki_nbdkit.so"}
SYSTEMD_UNITS = (
    "maki@.service",
    "maki-attach@.service",
    "maki-recover@.service",
    "maki-workload@.target",
)
EXAMPLE_FILES = (
    "attach.toml",
    "maki-crypto.proto",
    "maki-workload.service.d/10-maki.conf",
    "maki@.service.d/20-memory-budget.conf",
    "postgres-prod.toml",
)

# ELF identity a Debian architecture's binaries must carry:
# (e_machine, ELF class, byte order). The builder refuses an artifact that
# does not match the requested `--architecture` (R4-007: an x86-64 file used
# to become a "valid" arm64 package).
ELF_ARCHITECTURES = {
    "amd64": (0x3E, 64, "little"),
    "arm64": (0xB7, 64, "little"),
    "i386": (0x03, 32, "little"),
    "armhf": (0x28, 32, "little"),
    "armel": (0x28, 32, "little"),
    "ppc64el": (0x15, 64, "little"),
    "s390x": (0x16, 64, "big"),
    "riscv64": (0xF3, 64, "little"),
    "mips64el": (0x08, 64, "little"),
    "loong64": (0x102, 64, "little"),
}
ELF_MACHINE_NAMES = {
    0x03: "x86 (i386)",
    0x08: "MIPS",
    0x15: "PowerPC64",
    0x16: "IBM S/390",
    0x28: "ARM",
    0x3E: "x86-64",
    0xB7: "AArch64",
    0xF3: "RISC-V",
    0x102: "LoongArch",
}
ET_REL, ET_EXEC, ET_DYN = 1, 2, 3
PT_DYNAMIC, PT_INTERP = 2, 3
PT_MIPS_ABIFLAGS = 0x70000003
DT_NULL, DT_FLAGS_1 = 0, 0x6FFFFFFB
DF_1_PIE = 0x08000000
EF_PPC64_ABI = 0x3
EF_RISCV_FLOAT_ABI_MASK, EF_RISCV_FLOAT_ABI_DOUBLE = 0x6, 0x4
EF_LARCH_ABI_MODIFIER_MASK, EF_LARCH_ABI_DOUBLE_FLOAT = 0x7, 0x3
EF_ARM_EABIMASK, EF_ARM_EABI_VER5 = 0xFF000000, 0x05000000
EF_ARM_ABI_FLOAT_SOFT, EF_ARM_ABI_FLOAT_HARD = 0x200, 0x400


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


def inspect_elf(path):
    """Return (e_type, e_machine, class, byte order, e_flags), or fail."""
    with path.open("rb") as handle:
        header = handle.read(64)
    if len(header) < 52 or header[:4] != b"\x7fELF":
        fail(f"{path.name} is not an ELF image")
    if header[7] not in (0, 3):  # ELFOSABI_SYSV and ELFOSABI_GNU
        fail(f"{path.name} declares ELF OS ABI {header[7]}, incompatible with Debian Linux")
    elf_class = {1: 32, 2: 64}.get(header[4])
    endian = {1: "little", 2: "big"}.get(header[5])
    if elf_class is None or endian is None:
        fail(f"{path.name} has an unsupported ELF class or byte order")
    if elf_class == 64 and len(header) < 64:
        fail(f"{path.name} has a truncated ELF64 header")
    order = "<" if endian == "little" else ">"
    e_type, e_machine = struct.unpack(f"{order}HH", header[16:20])
    e_flags = struct.unpack_from(f"{order}I", header, 48 if elf_class == 64 else 36)[0]
    return e_type, e_machine, elf_class, endian, e_flags


def inspect_loader(path, elf_class, endian, architecture):
    """Read entry point and PIE markers from bounded loader metadata."""
    order = "<" if endian == "little" else ">"
    is_64 = elf_class == 64
    program_format = f"{order}{'IIQQQQQQ' if is_64 else 'IIIIIIII'}"
    dynamic_format = f"{order}{'qQ' if is_64 else 'iI'}"
    program_size = struct.calcsize(program_format)
    dynamic_size = struct.calcsize(dynamic_format)
    with path.open("rb") as handle:
        header = handle.read(64 if is_64 else 52)
        if len(header) < (64 if is_64 else 52):
            fail(f"{path.name} has a truncated ELF header")
        entry_point = struct.unpack_from(f"{order}{'Q' if is_64 else 'I'}", header, 24)[0]
        interpreter, pie = None, False
        mips_abi_seen = False
        program_offset = struct.unpack_from(f"{order}{'Q' if is_64 else 'I'}", header,
                                            32 if is_64 else 28)[0]
        entry_size, count = struct.unpack_from(f"{order}HH", header, 54 if is_64 else 42)
        if count == 0xFFFF:
            fail(f"{path.name} uses an unsupported extended ELF program-header count")
        if count and entry_size < program_size:
            fail(f"{path.name} has truncated ELF program-header entries")
        file_size = os.fstat(handle.fileno()).st_size
        if program_offset + count * entry_size > file_size:
            fail(f"{path.name} has a truncated ELF program-header table")
        # Read one fixed-size entry at a time. Counts and segment ranges must
        # fit the file; neither table nor segment contents are copied wholesale.
        for index in range(count):
            handle.seek(program_offset + index * entry_size)
            program = handle.read(program_size)
            if len(program) != program_size:
                fail(f"{path.name} has a truncated ELF program-header entry")
            fields = struct.unpack(program_format, program)
            offset, size = (fields[2], fields[5]) if is_64 else (fields[1], fields[4])
            if fields[0] == PT_INTERP:
                # Linux binfmt_elf caps this record at PATH_MAX including NUL.
                if interpreter is not None or not 2 <= size <= 4096 or offset + size > file_size:
                    fail(f"{path.name} has an invalid PT_INTERP segment")
                handle.seek(offset)
                raw = handle.read(size)
                if len(raw) != size or not raw.startswith(b"/") or not raw.endswith(b"\0") or b"\0" in raw[:-1]:
                    fail(f"{path.name} PT_INTERP must contain one complete absolute interpreter path")
                interpreter = os.fsdecode(raw[:-1])
            if fields[0] == PT_MIPS_ABIFLAGS and architecture == "mips64el":
                # Elf_MIPS_ABIFlags_v0 is a 24-byte loader record, also
                # available in stripped binaries. Byte 7 holds the FP ABI.
                if mips_abi_seen or size != 24 or offset + size > file_size:
                    fail(f"{path.name} has invalid mips64el ABI flags")
                handle.seek(offset)
                abi = handle.read(24)
                if len(abi) != 24 or abi[:2] != b"\0\0" or abi[7] not in (0, 1):
                    fail(f"{path.name} must use a double-float compatible ABI for mips64el")
                mips_abi_seen = True
            if fields[0] != PT_DYNAMIC:
                continue
            if offset + size > file_size or size % dynamic_size:
                fail(f"{path.name} has a truncated ELF dynamic table")
            handle.seek(offset)
            for _ in range(size // dynamic_size):
                entry = handle.read(dynamic_size)
                if len(entry) != dynamic_size:
                    fail(f"{path.name} has a truncated ELF dynamic entry")
                tag, value = struct.unpack(dynamic_format, entry)
                if tag == DT_NULL:
                    break
                if tag == DT_FLAGS_1 and value & DF_1_PIE:
                    pie = True
        if architecture == "mips64el" and not mips_abi_seen:
            fail(f"{path.name} is missing mips64el ABI flags")
        return entry_point, interpreter, pie


def validate_shared_object(path, interpreter, pie):
    """A plugin must not carry the loader markers of an executable."""
    if interpreter or pie:
        marker = "PT_INTERP" if interpreter else "DF_1_PIE"
        fail(f"{path.name} must be an ELF shared object, not a PIE executable ({marker})")


def validate_plugin_export(plugin):
    """Read the loader's symbol table without executing the target plugin."""
    try:
        result = subprocess.run(
            ["readelf", "--use-dynamic", "--symbols", "--wide", str(plugin)],
            capture_output=True, text=True, errors="replace", env={**os.environ, "LC_ALL": "C"},
        )
    except OSError as error:
        fail(f"checking {plugin.name} requires readelf (binutils): {error}")
    if result.returncode:
        fail(f"cannot inspect {plugin.name} dynamic symbols: {result.stderr.strip()}")
    for line in result.stdout.splitlines():
        fields = line.split()
        if (len(fields) >= 8 and fields[3] in {"FUNC", "IFUNC"}
                and fields[4] in {"GLOBAL", "WEAK"} and fields[5] in {"DEFAULT", "PROTECTED"}
                and fields[6] != "UND" and fields[7].split("@@", 1)[0] == "plugin_init"):
            return
    fail(f"{plugin.name} does not export the nbdkit plugin_init function")


def validate_executable(path, e_type, entry_point, interpreter, pie):
    if entry_point == 0:
        fail(f"{path.name} must have a nonzero ELF executable entry point")
    # Older dynamic PIEs may only carry PT_INTERP. Static PIEs have no
    # interpreter but carry DF_1_PIE. An ordinary shared library is neither.
    if e_type == ET_DYN and not (interpreter or pie):
        fail(f"{path.name} must be an ELF executable (ET_EXEC or PIE), not a shared library")


def describe(e_machine, elf_class, endian):
    name = ELF_MACHINE_NAMES.get(e_machine, f"machine 0x{e_machine:x}")
    return f"{name}, {elf_class}-bit {endian}-endian"


def validate_release_files(args, release_dir):
    expected = ELF_ARCHITECTURES.get(args.architecture)
    if expected is None:
        fail(
            f"unknown Debian architecture {args.architecture!r}: add its ELF machine "
            "identity to ELF_ARCHITECTURES before packaging for it"
        )
    machine, elf_class, endian = expected
    interpreters = {}
    for source_name in RELEASE_FILES:
        path = release_dir / source_name
        if not path.is_file() or path.is_symlink():
            fail(f"required regular file is missing: {source_name}")
        e_type, e_machine, file_class, file_endian, e_flags = inspect_elf(path)
        if (e_machine, file_class, file_endian) != (machine, elf_class, endian):
            fail(
                f"{source_name} is {describe(e_machine, file_class, file_endian)} but the "
                f"package architecture is {args.architecture} "
                f"({describe(machine, elf_class, endian)})"
            )
        if args.architecture == "riscv64" and e_flags & EF_RISCV_FLOAT_ABI_MASK != EF_RISCV_FLOAT_ABI_DOUBLE:
            fail(f"{source_name} must use the double-float LP64D ABI for riscv64")
        if args.architecture == "loong64" and e_flags & EF_LARCH_ABI_MODIFIER_MASK != EF_LARCH_ABI_DOUBLE_FLOAT:
            fail(f"{source_name} must use the double-float LP64D ABI for loong64")
        if args.architecture == "ppc64el" and e_flags & EF_PPC64_ABI not in (0, 2):
            fail(f"{source_name} must be ABI-neutral or use ELFv2 for ppc64el")
        if args.architecture in ("armel", "armhf"):
            # Both Debian ports use ARM EABI5, but their floating-point
            # procedure-call standards differ despite identical ELF identity.
            if e_flags & EF_ARM_EABIMASK != EF_ARM_EABI_VER5:
                fail(f"{source_name} must use ARM EABI version 5 for {args.architecture}")
            float_flags = e_flags & (EF_ARM_ABI_FLOAT_SOFT | EF_ARM_ABI_FLOAT_HARD)
            if float_flags == EF_ARM_ABI_FLOAT_SOFT | EF_ARM_ABI_FLOAT_HARD:
                fail(f"{source_name} has conflicting ARM float ABI flags")
            # AAELF32 specifies the base (soft-float) PCS when both flags are clear.
            hard_float = bool(float_flags & EF_ARM_ABI_FLOAT_HARD)
            if hard_float != (args.architecture == "armhf"):
                actual_abi = "hard-float" if hard_float else "soft-float"
                fail(f"{source_name} uses the ARM {actual_abi} ABI but the "
                     f"package architecture is {args.architecture}")
        entry_point, interpreter, pie = inspect_loader(path, file_class, file_endian, args.architecture)
        if source_name in SHARED_OBJECTS:
            if e_type != ET_DYN:
                fail(f"{source_name} must be an ELF shared object (ET_DYN), found type {e_type}")
            validate_shared_object(path, interpreter, pie)
        elif e_type not in (ET_EXEC, ET_DYN):
            fail(f"{source_name} must be an ELF executable (ET_EXEC or PIE), found type {e_type}")
        else:
            validate_executable(path, e_type, entry_point, interpreter, pie)
            if interpreter:
                interpreters.setdefault(interpreter, source_name)
    return interpreters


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


def install_file(source, destination, mode):
    if not source.is_file() or source.is_symlink():
        fail(f"required regular file is missing: {source.name}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(mode)


def write_file(path, contents, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contents, encoding="utf-8")
    path.chmod(mode)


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


def install_gzip(contents, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("wb") as output:
        with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0) as compressed:
            compressed.write(contents)
    destination.chmod(0o644)


def create_tree(package_root, args, epoch):
    staged = package_root.parent / "release"
    for source_name in RELEASE_FILES:
        install_file(args.release_dir / source_name, staged / source_name, 0o755)
    interpreters = validate_release_files(args, staged)
    runtimes = interpreter_dependencies(interpreters, args.architecture) if args.shlibdeps else set()
    for source_name, installed_name in RELEASE_FILES.items():
        destination = package_root / installed_name
        destination.parent.mkdir(parents=True, exist_ok=True)
        (staged / source_name).rename(destination)

    for unit in SYSTEMD_UNITS:
        install_file(ROOT / "packaging/systemd" / unit, package_root / "usr/lib/systemd/system" / unit, 0o644)
    install_file(
        ROOT / "packaging/sysusers.d/maki.conf",
        package_root / "usr/lib/sysusers.d/maki.conf",
        0o644,
    )
    install_file(
        ROOT / "packaging/tmpfiles.d/maki.conf",
        package_root / "usr/lib/tmpfiles.d/maki.conf",
        0o644,
    )
    for example in EXAMPLE_FILES:
        install_file(ROOT / "packaging/examples" / example,
                     package_root / "usr/share/doc/maki/examples" / example, 0o644)
    install_file(ROOT / "packaging/debian/copyright", package_root / "usr/share/doc/maki/copyright", 0o644)

    docs = package_root / "usr/share/doc/maki"
    changelog = (
        f"maki ({args.version}) unstable; urgency=medium\n\n"
        "  * Build Maki from the supplied release artifacts. See NEWS.gz for upstream changes.\n\n"
        f" -- {MAINTAINER}  {formatdate(epoch)}\n"
    )
    install_gzip(changelog.encode("utf-8"), docs / "changelog.Debian.gz")
    install_gzip((ROOT / "CHANGELOG.md").read_bytes(), docs / "NEWS.gz")
    for name in ("maki", "maki-attach", "maki-check"):
        page = ROOT / "packaging/debian/man" / f"{name}.8"
        install_gzip(page.read_bytes(), package_root / "usr/share/man/man8" / f"{name}.8.gz")

    # nbdkit 1.32.5 (Debian 12) is the oldest server the helper's handshake
    # and the plugin's capability answers were checked against; the plugin
    # also registers the `block_size` callback, which nbdkit has from 1.30.
    depends = ["nbdkit (>= 1.32.5)", "lvm2", "xfsprogs", "util-linux", "systemd (>= 249)", "kmod"]
    if args.shlibdeps:
        for entry in shared_library_dependencies(package_root):
            if entry not in depends:
                depends.append(entry)
        validate_plugin_export(package_root / RELEASE_FILES["libmaki_nbdkit.so"])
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
    # Removal refuses while any volume is attached (R4-003): the helper the
    # lifecycle needs for cleanup is part of this package, so removing it
    # under a live attachment would leave the operator without a normal
    # detach path. Upgrades are deliberately exempt: the operator detaches
    # with the old helper as part of the documented maintenance procedure,
    # and a running attachment must never be stopped by a package script.
    prerm = """#!/bin/sh
set -e
case "$1" in
    remove|deconfigure)
        busy=""
        for record in /run/maki-attach/*.nbd; do
            if [ -e "$record" ]; then
                busy="$busy attachment-record:$(basename "$record" .nbd)"
            fi
        done
        if [ -d /run/systemd/system ]; then
            # A failed query proves nothing about the units: refuse rather
            # than read its empty output as "idle".
            if listed=$(systemctl list-units --plain --no-legend \\
                --state=active,activating,reloading,deactivating \\
                'maki@*.service' 'maki-attach@*.service' 'maki-recover@*.service' \\
                'maki-workload@*.target' 2>/dev/null); then
                if [ -n "$listed" ]; then
                    busy="$busy active systemd units: $listed"
                fi
            else
                busy="$busy systemd-unit-query-failed"
            fi
        fi
        if [ -n "$busy" ]; then
            echo "maki: refusing to remove the package while volumes are attached:$busy" >&2
            echo "maki: for each volume stop workloads, then deactivate its lifecycle target" \\
                "maki-workload@<volume>.target: unmount/detach while the daemon still accepts I/O," \\
                "then let daemon shutdown perform the final drain/checkpoint. Wait for" \\
                "maki-attach@, maki-recover@ and maki@ to become inactive, and retry the removal" >&2
            exit 1
        fi
        ;;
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


def normalize_timestamps(root, epoch):
    paths = sorted(root.rglob("*"), key=lambda path: len(path.parts), reverse=True)
    for path in paths + [root]:
        os.utime(path, (epoch, epoch), follow_symlinks=False)


def normalize_directory_permissions(root):
    root.chmod(0o755)
    for path in root.rglob("*"):
        if path.is_dir():
            path.chmod(0o755)


def main():
    args = parse_args()
    epoch = validate(args)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="maki-deb-") as temporary:
        package_root = pathlib.Path(temporary) / "root"
        package_root.mkdir(mode=0o755)
        (package_root / "DEBIAN").mkdir(mode=0o755)
        create_tree(package_root, args, epoch)
        normalize_directory_permissions(package_root)
        normalize_timestamps(package_root, epoch)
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
    except subprocess.CalledProcessError as error:
        fail(f"command failed with exit {error.returncode}: {error.cmd}")
