#!/usr/bin/env python3
"""Compare the vendored erasure forks with their published crates.io archives.

For each package in vendor/upstream.json this reads its `.crate` archive
(downloaded from crates.io, or from --archives DIR), requires the archive's
SHA-256 to be the recorded `crate_sha256`, every recorded upstream file to be
in the archive with its recorded hash, and every file of the archive to be
recorded either as an upstream file or as a patched one (vendor/patches.json).
It then prints Maki's patch of the package, a unified diff from the archive to
vendor/<package>, so a rebase can start from the patch, and a review of an
update can compare two patches. A patched file the archive does not have is
added whole; a binary one is named only.

The archive is never unpacked: its members are read in memory, by name.
This needs the network unless --archives names a directory that holds
<package>-<version>.crate files. It is not part of CI.
"""
import argparse
import difflib
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
DOWNLOAD = "https://static.crates.io/crates/{name}/{name}-{version}.crate"
# The largest published archive among the forks is below 1 MiB.
MAX_ARCHIVE = 16 << 20


def fetch(name, version, archives=None):
    """The bytes of <name>-<version>.crate, from `archives` or from crates.io."""
    if archives is not None:
        return (Path(archives) / f"{name}-{version}.crate").read_bytes()
    with urllib.request.urlopen(DOWNLOAD.format(name=name, version=version), timeout=60) as response:
        data = response.read(MAX_ARCHIVE + 1)
    if len(data) > MAX_ARCHIVE:
        raise ValueError(f"{name}: the archive exceeds {MAX_ARCHIVE} bytes")
    return data


def archive_files(name, version, data):
    """{relative path: bytes} of the regular files of a .crate archive."""
    prefix = f"{name}-{version}/"
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            if not member.name.startswith(prefix):
                raise ValueError(f"{name}: archive member {member.name!r} is outside {prefix}")
            files[member.name[len(prefix):]] = archive.extractfile(member).read()
    return files


def text(data):
    try:
        return data.decode("utf-8").splitlines(keepends=True)
    except UnicodeDecodeError:
        return None


def patch(name, upstream, vendored, patched):
    """The unified diff of the patched files, from the archive to the vendor tree."""
    parts = []
    for rel in sorted(patched):
        before = upstream.get(rel)
        after = vendored[rel]
        old = [] if before is None else text(before)
        new = text(after)
        source = "/dev/null" if before is None else f"a/vendor/{name}/{rel}"
        if old is None or new is None:
            parts.append(f"Binary file {source} and b/vendor/{name}/{rel} differ\n")
            continue
        diff = difflib.unified_diff(old, new, source, f"b/vendor/{name}/{rel}")
        for line in diff:
            parts.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(parts)


def compare(root, fetch_archive):
    """(errors, {package: patch}) of every recorded package."""
    errors, patches = [], {}
    upstream = json.loads((root / "vendor/upstream.json").read_text())
    recorded = json.loads((root / "vendor/patches.json").read_text())
    for name, record in sorted(upstream["packages"].items()):
        version = record["version"]
        data = fetch_archive(name, version)
        if hashlib.sha256(data).hexdigest() != record["crate_sha256"]:
            errors.append(f"{name}: the archive of {version} is not the recorded crate_sha256")
            continue
        files = archive_files(name, version, data)
        patched = recorded["packages"][name]["files"]
        for rel, sha in sorted(record["upstream_files"].items()):
            if rel not in files:
                errors.append(f"{name}: recorded upstream file {rel} is not in the archive")
            elif hashlib.sha256(files[rel]).hexdigest() != sha:
                errors.append(f"{name}: recorded upstream file {rel} differs from the archive")
        for rel in sorted(set(files) - set(record["upstream_files"]) - set(patched)):
            errors.append(f"{name}: archive file {rel} is recorded neither upstream nor patched")
        vendored = {}
        for rel in patched:
            path = root / "vendor" / name / rel
            if not path.is_file():
                errors.append(f"{name}: patched file {rel} is missing")
                continue
            vendored[rel] = path.read_bytes()
        patches[name] = patch(name, files, vendored, vendored.keys())
    return errors, patches


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--archives", type=Path,
                        help="a directory of <package>-<version>.crate files to use instead of "
                             "downloading them")
    parser.add_argument("--patch", metavar="PACKAGE",
                        help="print this package's patch on standard output")
    parser.add_argument("--write-patches", type=Path, metavar="DIRECTORY",
                        help="write each package's patch to DIRECTORY/<package>.patch")
    args = parser.parse_args(argv)
    errors, patches = compare(ROOT, lambda name, version: fetch(name, version, args.archives))
    for error in errors:
        print(error, file=sys.stderr)
    if args.patch is not None:
        if args.patch not in patches:
            parser.error(f"no compared package named {args.patch}")
        sys.stdout.write(patches[args.patch])
    if args.write_patches is not None:
        args.write_patches.mkdir(parents=True, exist_ok=True)
        for name, text_patch in patches.items():
            (args.write_patches / f"{name}.patch").write_text(text_patch)
    if not errors and args.patch is None:
        print("Every vendored package matches its published archive apart from its recorded patch.")
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
