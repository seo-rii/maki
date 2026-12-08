#!/usr/bin/env python3
"""Checks and assembly for the release workflow (.github/workflows/release.yml).

check-tag      refuse a tag or ref the workflow must not publish
assemble       verify both bundles, give the assets their release names,
               write the combined SHA256SUMS and render the release notes
state          report whether a release (draft, pre-release, release) and a tag exist
uploaded       compare the draft's uploaded assets with the local ones

Both bundles are written by scripts/prepare_release.py (--package-format
deb or rpm). Requires Python 3.11 for check-tag and assemble, which read
Cargo.toml; the remaining commands run on Python 3.9. All commands use only
the standard library.
"""

import argparse
from contextlib import ExitStack
import gzip
import hashlib
import json
import os
import pathlib
import re
import shutil
import string
import subprocess
import sys
import tarfile
import tempfile


ROOT = pathlib.Path(__file__).resolve().parents[1]
# GitHub rewrites other characters in asset names (the candidate version's
# '~' and '+' among them), which would break the checksum list.
ASSET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
HASH_LINE = re.compile(r"([0-9a-f]{64})  ([^/\n]+)")
COMMIT = re.compile(r"[0-9a-f]{40}")


def fail(message):
    raise SystemExit(f"release-assets: {message}")


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def workspace_version(cargo_toml):
    try:
        import tomllib
    except ModuleNotFoundError:
        fail("check-tag and assemble require Python 3.11 or later to read Cargo.toml")

    try:
        version = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError) as error:
        fail(f"cannot read [workspace.package] version from {cargo_toml}: {error}")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        fail(f"the workspace version {version!r} is not major.minor.patch")
    return version


def check_tag(tag, ref, cargo_toml):
    """Return (workspace version, release candidate number) or refuse."""
    if ref != "refs/heads/main":
        fail(f"releases are made from main only; this run is for {ref!r}")
    version = workspace_version(cargo_toml)
    if tag == f"v{version}":
        fail(f"{tag} is a final release; production approval is pending (docs/status.md), so this "
             f"workflow publishes release candidates only: use v{version}-rc.<n>")
    match = re.fullmatch(r"v([0-9]+\.[0-9]+\.[0-9]+)-rc\.([1-9][0-9]{0,3})", tag)
    if match is None:
        fail(f"{tag!r} is not a release candidate tag v{version}-rc.<n> (n = 1, 2, ...)")
    if match.group(1) != version:
        fail(f"{tag} names version {match.group(1)}, but the workspace version in Cargo.toml is {version}")
    return version, int(match.group(2))


def read_checksums(bundle):
    """{name: sha256} from a bundle's SHA256SUMS, checked against its files."""
    listing = bundle / "SHA256SUMS"
    if not listing.is_file():
        fail(f"{bundle} has no SHA256SUMS")
    hashes = {}
    for line in listing.read_text(encoding="utf-8").splitlines():
        match = HASH_LINE.fullmatch(line)
        if match is None or match.group(2) in hashes:
            fail(f"malformed or repeated line in {listing}: {line!r}")
        hashes[match.group(2)] = match.group(1)
    present = sorted(path.name for path in bundle.iterdir() if path.name != "SHA256SUMS")
    if sorted(hashes) != present:
        fail(f"{listing} lists {sorted(hashes)}, but {bundle} holds {present}")
    for name, expected in hashes.items():
        path = bundle / name
        if not path.is_file() or path.is_symlink():
            fail(f"{path} is not a regular file")
        if sha256(path) != expected:
            fail(f"{path} does not match its SHA256SUMS entry")
    return hashes


def single(bundle, hashes, suffix):
    names = [name for name in hashes if name.endswith(suffix)]
    if len(names) != 1:
        fail(f"{bundle} must hold exactly one *{suffix}, found {names}")
    return names[0]


def load_manifest(bundle, digest):
    try:
        data = (bundle / "manifest.json").read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            fail(f"{bundle / 'manifest.json'} changed after checksum verification")
        return json.loads(data.decode("utf-8"))
    except (OSError, ValueError) as error:
        fail(f"cannot read {bundle / 'manifest.json'}: {error}")


def output_of(command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


def revision_count(checkout, commit):
    """Count the candidate's ancestors without modifying a shallow publish checkout."""
    def git(directory, *arguments):
        return subprocess.run(["git", "--no-replace-objects", "-C", directory, *arguments],
                              check=True, capture_output=True, text=True,
                              env={**os.environ, "GIT_GRAFT_FILE": os.devnull}).stdout.strip()

    if git(checkout, "rev-parse", "--is-shallow-repository") == "false":
        return git(checkout, "rev-list", "--count", commit)

    # The release publisher checks out only the tip. Fetch the commit graph
    # into a disposable repository, leaving the caller's clone untouched.
    origin = git(checkout, "remote", "get-url", "origin")
    if not pathlib.Path(origin).is_absolute() and (origin.startswith(".") or (checkout / origin).exists()):
        origin = str((checkout / origin).resolve())
    with tempfile.TemporaryDirectory(prefix="maki-release-history-") as directory:
        git(directory, "init", "--bare", "--quiet")
        git(directory, "fetch", "--no-tags", "--filter=tree:0", origin, commit)
        if git(directory, "rev-parse", "--is-shallow-repository") != "false":
            fail("candidate versions require complete Git history")
        return git(directory, "rev-list", "--count", commit)


def verify_source(path, checkout, commit, prefix):
    """Compare the archived paths, executable bits and blob contents with the commit."""
    listing = subprocess.check_output(["git", "--no-replace-objects", "-C", checkout,
                                       "ls-tree", "-rz", "-t", commit])
    expected = {prefix: (b"040000", None)}
    for entry in listing.rstrip(b"\0").split(b"\0"):
        metadata, name = entry.split(b"\t", 1)
        mode, _, oid = metadata.split()
        expected[prefix + "/" + name.decode("utf-8", "surrogateescape")] = mode, oid
    try:
        with gzip.open(path, "rb") as compressed, tarfile.open(fileobj=compressed, mode="r|") as archive:
            if archive.pax_headers.get("comment") != commit:
                fail("source archive does not identify the release commit")
            for member in archive:
                mode, oid = expected.pop(member.name, (None, None))
                if mode == b"040000" and member.isdir():
                    continue
                if mode == b"120000" and member.issym():
                    target = member.linkname.encode("utf-8", "surrogateescape")
                    digest = hashlib.sha1(f"blob {len(target)}\0".encode() + target)
                elif (mode in (b"100644", b"100755") and member.isfile()
                      and bool(member.mode & 0o100) == (mode == b"100755")):
                    digest = hashlib.sha1(f"blob {member.size}\0".encode())
                    with archive.extractfile(member) as contents:
                        for block in iter(lambda: contents.read(1 << 20), b""):
                            digest.update(block)
                else:
                    fail(f"unexpected source archive member or mode: {member.name}")
                if digest.hexdigest().encode() != oid:
                    fail(f"source archive member differs from the commit: {member.name}")
            # Consume the gzip trailer so a truncated checksum also fails.
            while compressed.read(1 << 20):
                pass
    except (OSError, EOFError, tarfile.TarError) as error:
        fail(f"invalid source archive: {error}")
    if expected:
        fail(f"source archive lacks {next(iter(expected))}")


def assemble(tag, commit, repository, deb_bundle, rpm_bundle, template, output, notes, cargo_toml):
    if not COMMIT.fullmatch(commit):
        fail(f"{commit!r} is not a full commit id")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        fail(f"{repository!r} is not owner/name")
    version, _ = check_tag(tag, "refs/heads/main", cargo_toml)
    if notes.resolve().is_relative_to(output.resolve()):
        fail("release notes must be outside the release asset directory")
    if output.exists() or notes.exists():
        fail(f"{output} or {notes} already exists")
    deb_hashes = read_checksums(deb_bundle)
    rpm_hashes = read_checksums(rpm_bundle)
    deb_manifest = load_manifest(deb_bundle, deb_hashes.get("manifest.json"))
    rpm_manifest_ = load_manifest(rpm_bundle, rpm_hashes.get("manifest.json"))
    deb = single(deb_bundle, deb_hashes, ".deb")
    source = single(deb_bundle, deb_hashes, "-source.tar.gz")
    rpm = single(rpm_bundle, rpm_hashes, ".rpm")
    if sorted(deb_hashes) != sorted([deb, source, "manifest.json"]) or \
            sorted(rpm_hashes) != sorted([rpm, "manifest.json"]):
        fail("a bundle holds files other than its package, source archive and manifest")
    try:
        package_version = deb_manifest["package"]["version"]
        checks = [
            (deb_manifest["source"]["commit"], commit, "the Debian bundle's commit"),
            (rpm_manifest_["source"]["commit"], commit, "the RPM bundle's commit"),
            (rpm_manifest_["source"]["tree"], deb_manifest["source"]["tree"], "the RPM bundle's source tree"),
            (deb_manifest["workspace_version"], version, "the Debian bundle's workspace version"),
            (rpm_manifest_["package"]["version"], package_version, "the RPM's version"),
            (deb_manifest["package"]["filename"], deb, "the Debian package's file name"),
            (deb_manifest["package"]["sha256"], deb_hashes[deb], "the Debian package's hash"),
            (deb_manifest["source"]["filename"], source, "the source archive's file name"),
            (deb_manifest["source"]["sha256"], deb_hashes[source], "the source archive's hash"),
            (rpm_manifest_["package"]["filename"], rpm, "the RPM's file name"),
            (rpm_manifest_["package"]["sha256"], rpm_hashes[rpm], "the RPM's hash"),
        ]
        distribution = deb_manifest["build_host"]["distribution"]
        deb_label = distribution["id"] + distribution["version_id"]
        deb_architecture = deb_manifest["build_host"]["architecture"]
        rpm_label = rpm_manifest_["build_host"]["dist"].lstrip(".")
        rpm_architecture = rpm_manifest_["build_host"]["architecture"]
        rpm_distribution = rpm_manifest_["build_host"]["distribution"]
    except (KeyError, TypeError) as error:
        fail(f"a manifest lacks {error}")
    for actual, expected, what in checks:
        if actual != expected:
            fail(f"{what} is {actual!r}, expected {expected!r}")
    expected_version = rf"{re.escape(version)}~rc\+rev[1-9][0-9]*\.git{commit[:12]}"
    if not isinstance(package_version, str) or not re.fullmatch(expected_version, package_version):
        fail(f"package version {package_version!r} does not identify {version} at {commit}")
    checkout = cargo_toml.resolve().parent
    tree = output_of(["git", "--no-replace-objects", "-C", str(checkout), "rev-parse", f"{commit}^{{tree}}"])
    if deb_manifest["source"]["tree"] != tree:
        fail("the manifest source tree differs from the release commit")
    expected_revision = revision_count(checkout, commit)
    if package_version != f"{version}~rc+rev{expected_revision}.git{commit[:12]}":
        fail(f"package version {package_version!r} does not identify revision {expected_revision} of {commit}")
    if distribution.get("id") != "debian" or distribution.get("version_id") != "12":
        fail("release notes require a Debian 12 package")
    if not rpm_label:
        fail("the RPM bundle does not record its distribution tag (%{dist})")
    if rpm_label != "el9" or str(rpm_distribution.get("version_id", "")).split(".")[0] != "9":
        fail("release notes require an Enterprise Linux 9 RPM")
    label = tag[1:]
    names = {
        "deb": f"maki-{label}-{deb_label}-{deb_architecture}.deb",
        "deb_manifest": f"maki-{label}-{deb_label}-{deb_architecture}-manifest.json",
        "rpm": f"maki-{label}-{rpm_label}-{rpm_architecture}.rpm",
        "rpm_manifest": f"maki-{label}-{rpm_label}-{rpm_architecture}-manifest.json",
        "source": f"maki-{label}-source.tar.gz",
    }
    for name in names.values():
        if not ASSET_NAME.fullmatch(name):
            fail(f"asset name {name!r} has characters GitHub would rewrite")
    sources = {"deb": deb_bundle / deb, "deb_manifest": deb_bundle / "manifest.json",
               "rpm": rpm_bundle / rpm, "rpm_manifest": rpm_bundle / "manifest.json",
               "source": deb_bundle / source}
    values = dict(
        names, tag=tag, label=label, commit=commit, repository=repository, version=package_version,
        rpm_release=rpm_manifest_["package"].get("release", ""),
        deb_platform="{} {} ({}), {}".format(
            distribution.get("id", "").capitalize(), distribution["version_id"],
            distribution.get("version_codename", ""), deb_architecture),
        rpm_platform="RHEL 9 and its rebuilds, {} (built on {} {})".format(
            rpm_architecture, rpm_distribution.get("name", rpm_distribution.get("id", "")),
            rpm_distribution.get("version_id", "")),
    )
    try:
        rendered = string.Template(template.read_text(encoding="utf-8")).substitute(values)
    except (KeyError, ValueError) as error:
        fail(f"cannot render {template}: {error}")
    # Claim each path exclusively and roll back our files on any publication error.
    with ExitStack() as rollback:
        output.mkdir(parents=True)
        rollback.callback(output.rmdir)
        hashes = {}
        for key, name in names.items():
            target = output / name
            with target.open("xb") as destination:
                rollback.callback(target.unlink)
                with sources[key].open("rb") as source_file:
                    shutil.copyfileobj(source_file, destination)
            source = sources[key]
            expected = (deb_hashes if source.parent == deb_bundle else rpm_hashes)[source.name]
            hashes[name] = sha256(target)
            if hashes[name] != expected:
                fail(f"{source} changed after checksum verification")
        fields = output_of(["dpkg-deb", "--show", "--showformat=${Package}\\n${Version}\\n${Architecture}\\n",
                            str(output / names["deb"])]).splitlines()
        if fields != ["maki", package_version, deb_architecture]:
            fail(f"Debian package header {fields!r} does not match maki {package_version} {deb_architecture}")
        subprocess.run(["dpkg-deb", "--contents", str(output / names["deb"])],
                       check=True, stdout=subprocess.DEVNULL)
        fields = output_of(["rpm", "-qp", "--queryformat", "%{NAME}\n%{VERSION}\n%{RELEASE}\n%{ARCH}\n",
                            str(output / names["rpm"])]).splitlines()
        if fields != ["maki", package_version, values["rpm_release"], rpm_architecture]:
            fail(f"RPM package header {fields!r} does not match its release manifest")
        verify_source(output / names["source"], checkout, commit, f"maki-{version}")
        sums = output / "SHA256SUMS"
        with sums.open("x", encoding="utf-8") as listing:
            rollback.callback(sums.unlink)
            listing.writelines(f"{hashes[name]}  {name}\n" for name in sorted(hashes))
        with notes.open("x", encoding="utf-8") as note_file:
            rollback.callback(notes.unlink)
            note_file.write(rendered)
        rollback.pop_all()
    try:
        for name in sorted(names.values()) + ["SHA256SUMS"]:
            print(output / name)
        sys.stdout.flush()
    except BrokenPipeError:
        # The files are already published. Discard further buffered writes at shutdown.
        with open(os.devnull, "wb") as sink:
            os.dup2(sink.fileno(), sys.stdout.fileno())


def answers(path, what):
    """Every JSON document in the file a `gh api` query wrote: at least one.

    gh writes nothing when it cannot reach GitHub, and "there are none" is the
    answer `[]`: an empty file is a query that was not answered, and must
    never be read as an empty answer."""
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as error:
        fail(f"{path} is not the JSON a {what} query answers with: {error}")
    found, position, decoder = [], 0, json.JSONDecoder()
    while position < len(text):
        if text[position].isspace():
            position += 1
            continue
        try:
            document, position = decoder.raw_decode(text, position)
        except ValueError as error:
            fail(f"{path} is not the JSON a {what} query answers with ({error}): the query did not complete")
        found.append(document)
    if not found:
        fail(f"{path} is empty: the {what} query was not answered, which does not show that there are none")
    return found


def releases_from(path):
    """Releases from `gh api --paginate` output: one JSON array per page."""
    releases = []
    for page in answers(path, "releases"):
        if not isinstance(page, list) or not all(isinstance(release, dict) for release in page):
            fail(f"{path} is not a list of releases")
        if any(not isinstance(release.get("tag_name"), str) or not release["tag_name"] for release in page):
            fail(f"{path} contains a release without a tag name")
        releases.extend(page)
    return releases


def refs_from(path):
    """Refs from one `gh api` answer: a JSON array of ref objects."""
    pages = answers(path, "tags")
    if len(pages) != 1 or not isinstance(pages[0], list) or not all(isinstance(ref, dict) for ref in pages[0]):
        fail(f"{path} is not one list of refs")
    if any(not isinstance(ref.get("ref"), str) or not ref["ref"] for ref in pages[0]):
        fail(f"{path} contains an unnamed ref")
    return pages[0]


def state(tag, releases, refs):
    """'release=none|draft|prerelease|release' and 'tag=none|<sha>' for one tag.

    A published release wins over drafts of the same name; 'release' is a
    published release that is not marked as a pre-release. Nothing is printed
    unless both files hold a complete answer."""
    matching = [release for release in releases_from(releases) if release.get("tag_name") == tag]
    if any(type(entry.get(key)) is not bool for entry in matching for key in ("draft", "prerelease")):
        fail(f"{releases} does not record the publication state of {tag}")
    published = [release for release in matching if not release["draft"]]
    if not matching:
        release = "none"
    elif not published:
        release = "draft"
    elif all(release.get("prerelease") for release in published):
        release = "prerelease"
    else:
        release = "release"
    exact = [ref for ref in refs_from(refs) if ref.get("ref") == f"refs/tags/{tag}"]
    tag_state = "none"
    if exact:
        target = exact[0].get("object")
        tag_state = target.get("sha") if isinstance(target, dict) else None
        if not isinstance(tag_state, str) or not COMMIT.fullmatch(tag_state):
            fail(f"{refs} does not name the object of refs/tags/{tag}")
    print(f"release={release}")
    print(f"tag={tag_state}")


def uploaded(view, assets):
    """Check the names, completion, sizes and SHA-256 digests of uploaded assets."""
    try:
        rows = json.loads(view.read_text(encoding="utf-8"))["assets"]
        listed = {asset["name"]: asset for asset in rows}
        if len(listed) != len(rows):
            fail("the release lists duplicate asset names")
    except (OSError, ValueError, KeyError, TypeError) as error:
        fail(f"cannot read the release's assets from {view}: {error}")
    local = {path.name: path.stat().st_size for path in assets.iterdir()}
    if sorted(listed) != sorted(local):
        fail(f"the release holds {sorted(listed)}, expected {sorted(local)}")
    for name, size in local.items():
        if (listed[name].get("size") != size or listed[name].get("state") != "uploaded"
                or listed[name].get("digest") != "sha256:" + sha256(assets / name)):
            fail(f"{name} was not uploaded completely: {listed[name]}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check-tag")
    check.add_argument("--tag", required=True)
    check.add_argument("--ref", required=True)
    check.add_argument("--cargo-toml", type=pathlib.Path, default=ROOT / "Cargo.toml")
    build = commands.add_parser("assemble")
    for name in ("--tag", "--commit", "--repository"):
        build.add_argument(name, required=True)
    for name in ("--deb-bundle", "--rpm-bundle", "--template", "--output", "--notes"):
        build.add_argument(name, required=True, type=pathlib.Path)
    build.add_argument("--cargo-toml", type=pathlib.Path, default=ROOT / "Cargo.toml")
    query = commands.add_parser("state")
    query.add_argument("--tag", required=True)
    query.add_argument("--releases", required=True, type=pathlib.Path)
    query.add_argument("--refs", required=True, type=pathlib.Path)
    upload = commands.add_parser("uploaded")
    upload.add_argument("--view", required=True, type=pathlib.Path)
    upload.add_argument("--assets", required=True, type=pathlib.Path)
    args = parser.parse_args()
    if args.command == "check-tag":
        version, candidate = check_tag(args.tag, args.ref, args.cargo_toml)
        print(f"workspace_version={version}")
        print(f"release_candidate={candidate}")
    elif args.command == "assemble":
        assemble(args.tag, args.commit, args.repository, args.deb_bundle, args.rpm_bundle,
                 args.template, args.output, args.notes, args.cargo_toml)
    elif args.command == "state":
        state(args.tag, args.releases, args.refs)
    else:
        uploaded(args.view, args.assets)


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError) as error:
        fail(str(error))
