"""The comparison of the vendored forks with their published archives, offline."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

try:
    import vendor_upstream
except ModuleNotFoundError:
    from scripts import vendor_upstream


def crate(name, version, files, prefix=None):
    """A .crate archive (a gzip tarball under <name>-<version>/) of `files`."""
    prefix = f"{name}-{version}/" if prefix is None else prefix
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for rel, data in files.items():
            member = tarfile.TarInfo(prefix + rel)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return buffer.getvalue()


def sha(data):
    return hashlib.sha256(data).hexdigest()


class PublishedArchive(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.upstream = {"Cargo.toml": b'[package]\nname = "demo"\n', "src/lib.rs": b"pub fn a() {}\n",
                         "src/buf.rs": b"fn grow() {\n    reserve();\n}\n"}
        self.vendored = {"Cargo.toml": self.upstream["Cargo.toml"],
                         "src/lib.rs": self.upstream["src/lib.rs"],
                         "src/buf.rs": b"fn grow() {\n    erase();\n    reserve();\n}\n",
                         "src/maki_erasure.rs": b"pub fn erase() {}",
                         "tests/key.der": b"\x30\x82\xff\xfe"}
        self.patched = ("src/buf.rs", "src/maki_erasure.rs", "tests/key.der")
        self.archive = crate("demo", "1.0.0", self.upstream)
        self.write()

    def write(self, crate_sha=None, upstream_files=None):
        vendor = self.root / "vendor"
        for rel, data in self.vendored.items():
            path = vendor / "demo" / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        if upstream_files is None:
            upstream_files = {rel: sha(data) for rel, data in self.upstream.items()
                              if rel not in self.patched}
        (vendor / "upstream.json").write_text(json.dumps({"schema": 1, "packages": {"demo": {
            "version": "1.0.0", "crate_sha256": crate_sha or sha(self.archive),
            "upstream_files": upstream_files}}}))
        (vendor / "patches.json").write_text(json.dumps({"schema": 1, "packages": {"demo": {
            "files": {rel: sha(self.vendored[rel]) for rel in self.patched}}}}))

    def compare(self):
        fetched = []

        def fetch(name, version):
            fetched.append((name, version))
            return self.archive

        result = vendor_upstream.compare(self.root, fetch)
        self.assertEqual(fetched, [("demo", "1.0.0")])
        return result

    def test_the_patch_is_the_diff_from_the_archive_to_the_vendor_tree(self):
        errors, patches = self.compare()
        self.assertEqual(errors, [])
        self.assertEqual(patches["demo"], (
            "--- a/vendor/demo/src/buf.rs\n"
            "+++ b/vendor/demo/src/buf.rs\n"
            "@@ -1,3 +1,4 @@\n"
            " fn grow() {\n"
            "+    erase();\n"
            "     reserve();\n"
            " }\n"
            "--- /dev/null\n"
            "+++ b/vendor/demo/src/maki_erasure.rs\n"
            "@@ -0,0 +1 @@\n"
            "+pub fn erase() {}\n"
            "\\ No newline at end of file\n"
            "Binary file /dev/null and b/vendor/demo/tests/key.der differ\n"))

    def test_an_archive_that_is_not_the_recorded_one_is_not_read(self):
        self.write(crate_sha="0" * 64)
        errors, patches = self.compare()
        self.assertEqual(errors, ["demo: the archive of 1.0.0 is not the recorded crate_sha256"])
        self.assertEqual(patches, {})

    def test_every_file_of_the_archive_is_recorded_with_its_hash(self):
        upstream_files = {"Cargo.toml": sha(self.upstream["Cargo.toml"]), "src/lib.rs": "1" * 64,
                          "src/gone.rs": sha(b"")}
        self.upstream["build.rs"] = b"fn main() {}\n"
        self.archive = crate("demo", "1.0.0", self.upstream)
        self.write(upstream_files=upstream_files)
        errors, _ = self.compare()
        self.assertEqual(errors, [
            "demo: recorded upstream file src/gone.rs is not in the archive",
            "demo: recorded upstream file src/lib.rs differs from the archive",
            "demo: archive file build.rs is recorded neither upstream nor patched",
        ])

    def test_a_member_outside_the_package_directory_is_refused(self):
        self.archive = crate("demo", "1.0.0", {"../escape": b"x"}, prefix="")
        self.write()
        with self.assertRaisesRegex(ValueError, "outside demo-1.0.0/"):
            self.compare()


if __name__ == "__main__":
    unittest.main()
