#!/usr/bin/env python3
"""Refuse a change that edits or deletes a frozen golden format vector.

Every file under `crates/maki-format/tests/golden/` freezes an on-disk
encoding that existing volumes were written with (SPEC §43). A failing vector
test prints the value it found, so replacing the constant is a one-line edit
a review can miss. A format change adds a vector of its own (`<record>_vN`)
and leaves the earlier ones as they are, so this compares the files of the
base commit with the commit under test: a file the base has must be in the
new commit with the same content and mode; files the new commit adds are
accepted.

Both sides are read from git trees, never from the working directory, so a
checkout's line-end conversion does not matter.

    python3 -B scripts/check_golden_vectors.py --base HEAD^1 [--head HEAD]
"""

import argparse
from pathlib import Path
import subprocess
import sys


GOLDEN = "crates/maki-format/tests/golden/"


def tree(root: Path, revision: str) -> dict[str, tuple[str, str]]:
    """(mode, object) of every entry below GOLDEN in a commit, by path."""
    listing = subprocess.run(
        ["git", "ls-tree", "-r", "-z", "--full-tree", f"{revision}^{{commit}}", "--", GOLDEN],
        cwd=root, check=True, capture_output=True,
    ).stdout.decode()
    entries = {}
    for record in filter(None, listing.split("\0")):
        meta, path = record.split("\t", 1)
        mode, _kind, obj = meta.split()
        entries[path] = (mode, obj)
    return entries


def changes(root: Path, base: str, head: str) -> list[str]:
    """What the head commit did to the base commit's vectors: one line per
    deleted or changed file, none for an added one."""
    before, after = tree(root, base), tree(root, head)
    if not before:
        # A base without vectors means a wrong path or base, not a pass.
        raise LookupError(f"{base} has no file below {GOLDEN}")
    found = []
    for path, entry in sorted(before.items()):
        if path not in after:
            found.append(f"{path}: deleted")
        elif after[path] != entry:
            found.append(f"{path}: changed")
    return found


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--base", required=True, help="the commit the change is made on")
    parser.add_argument("--head", default="HEAD", help="the commit under test")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    try:
        found = changes(args.root, args.base, args.head)
    except subprocess.CalledProcessError as error:
        sys.stderr.write(error.stderr.decode(errors="replace"))
        print(f"cannot read the golden vectors of {args.base} and {args.head}", file=sys.stderr)
        return 2
    except LookupError as error:
        print(error, file=sys.stderr)
        return 2
    if found:
        for line in found:
            print(line, file=sys.stderr)
        print("golden vectors are frozen: an existing volume was written with this "
              "encoding. A format change bumps the format version and adds a new "
              "_vN vector beside the old one (CONTRIBUTING.md, On-disk format).",
              file=sys.stderr)
        return 1
    print(f"{len(tree(args.root, args.base))} golden vectors of {args.base} unchanged")
    return 0


if __name__ == "__main__":
    sys.exit(main())
