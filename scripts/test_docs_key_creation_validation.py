"""The guides create a key with `maki`, never with commands of their own,
and the wrapped-credential block runs against private synthetic credentials.

A key written by a guide's own shell or Python block was the procedure of
earlier releases: its contract (one complete `0400` file, published under a
name that did not exist, never replacing a file or a symlink, one winner
among concurrent runs) is now `maki key generate`'s and `maki volume
setup`'s, tested in bins/maki. For the wrapped credential only the secret
directory and, for unprivileged tests, install's requested owner are
changed. No host credential or service is read or modified.
"""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
# Each guide that creates a local-provider key, its key file and the one
# command, on a line of its own in a bash block, that creates it.
GUIDES = {
    "docs/getting-started/quickstart.md": ("demo.token", "maki volume setup demo --size 8GiB"),
    "docs/ko/quickstart.md": ("demo.token", "maki volume setup demo --size 8GiB"),
    "docs/getting-started/first-volume.md":
        ("demo.token", "maki key generate /etc/maki/secrets/demo.token"),
    "docs/deployment/postgres.md":
        ("postgres.token", "maki key generate /etc/maki/secrets/postgres.token"),
}
ENTRYPOINTS = {
    "README.md": ("docs/getting-started/first-volume.md", None, "maki volume setup demo --size 8GiB"),
    "examples/postgres-local/README.md": ("docs/deployment/postgres.md", "3-credential",
                                          "maki key generate"),
}
# What a block that makes key bytes itself would hold.
OWN_KEY_BYTES = r"/dev/u?random|os\.urandom\s*\(|openssl\s+rand|head\s+-c\s*32|\bdd\s+if="
SYNTHETIC_KEY = bytes(range(32))


def bash_blocks(text):
    return re.findall(r"```bash\n(.*?)```", text, re.S)


class KeyCreationEntrypoints(unittest.TestCase):
    def test_readmes_name_the_command_and_link_to_its_guide(self):
        for relative, (guide, anchor, command) in ENTRYPOINTS.items():
            with self.subTest(document=relative):
                document = ROOT / relative
                text = document.read_text(encoding="utf-8")
                self.assertIn(command, text)
                target = Path(os.path.relpath(ROOT / guide, document.parent)).as_posix()
                links = re.findall(r"\[[^\]]*\]\(([^)]+)\)", text)
                self.assertIn(target if anchor is None else f"{target}#{anchor}", links)
                if anchor is not None:
                    headings = re.findall(r"^#+\s+(.+)$", (ROOT / guide).read_text(encoding="utf-8"),
                                          re.M)
                    anchors = {re.sub(r"[^\w\s-]", "", heading).lower().replace(" ", "-")
                               for heading in headings}
                    self.assertIn(anchor, anchors, "the link must resolve to a section")

    def test_no_document_makes_key_bytes_itself(self):
        for relative in (*ENTRYPOINTS, *GUIDES):
            with self.subTest(document=relative):
                self.assertNotRegex(
                    (ROOT / relative).read_text(encoding="utf-8"), OWN_KEY_BYTES,
                    "a key is created with `maki key generate` or `maki volume setup`")


class KeyCreationCommand(unittest.TestCase):
    def test_each_guide_creates_its_key_with_one_maki_command(self):
        for relative, (filename, command) in GUIDES.items():
            with self.subTest(guide=relative):
                blocks = bash_blocks((ROOT / relative).read_text(encoding="utf-8"))
                lines = [line.strip() for block in blocks for line in block.splitlines()]
                self.assertEqual(lines.count(command), 1)
                # No other line that names the key file writes it.
                for line in lines:
                    if f"/etc/maki/secrets/{filename}" in line and line != command:
                        self.assertNotRegex(line, r">|\b(install|cp|mv|tee|dd|ln|cat)\b", line)

    def test_the_commands_are_the_ones_maki_offers(self):
        usage = (ROOT / "bins/maki/src/main.rs").read_text(encoding="utf-8")
        self.assertIn("maki volume setup <name> --size <size> [--backing-root <dir>] [--discard]", usage)
        self.assertIn("maki key generate <key-file> [--bytes 32|64]", usage)

    def test_the_documented_key_file_is_the_one_the_unit_loads_and_setup_writes(self):
        unit = (ROOT / "packaging/systemd/maki@.service").read_text(encoding="utf-8")
        self.assertIn("LoadCredential=crypto-token:/etc/maki/secrets/%i.token", unit)
        setup = (ROOT / "bins/maki/src/setup.rs").read_text(encoding="utf-8")
        self.assertIn('secrets: "/etc/maki/secrets".into()', setup)
        self.assertIn('self.secrets.join(format!("{volume}.token"))', setup)
        self.assertIn('key = {{ source = \\"credential\\", name = \\"crypto-token\\" }}', setup)


class WrappedVolumeCredential(unittest.TestCase):
    """Exercise the publication procedure without a host TPM or real credentials."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="maki-wrapped-key-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        guide = (ROOT / "docs/deployment/isolated-credentials.md").read_text()
        self.credential = self.root / "escrow"
        self.credential.write_bytes(SYNTHETIC_KEY)
        directory = self.root / "encrypted"
        self.wrapped = directory / "postgres.cred"
        blocks = [block for block in re.findall(r"```bash\n(.*?)```", guide, re.S)
                  if "systemd-creds encrypt" in block]
        self.assertEqual(len(blocks), 1)
        self.program = blocks[0].replace("/etc/maki/secrets", str(directory)).replace(
            "/run/key-escrow/postgres.dek", str(self.credential))
        if os.geteuid() != 0:
            self.program = self.program.replace("-o root -g root ", "")

        # A stand-in for both TPM calls. Check the credential name on each
        # operation and require explicit hardware selection when encrypting.
        self.wrapper = self.root / "systemd-creds"
        self.wrapper.write_text("""#!/bin/sh
set -eu
case "$1" in
    encrypt)
        [ "$2" = --with-key=tpm2 ] && [ "$3" = --name=postgres-dek ] || exit 8
        [ "$5" = - ] || exit 8
        printf 'wrapped:'
        case "${WRAP_FAULT:-}" in encryption) exit 3;; esac
        cat "$4"
        ;;
    decrypt)
        [ "$2" = --name=postgres-dek ] && [ "$4" = - ] || exit 8
        case "${WRAP_FAULT:-}" in mismatch) printf 'different'; exit;; esac
        tail -c +9 "$3"
        ;;
    *) exit 9;;
esac
""")
        self.wrapper.chmod(0o700)

    def run_block(self, fault=""):
        env = dict(os.environ, PATH=f"{self.root}:{os.environ['PATH']}", WRAP_FAULT=fault)
        return subprocess.run(["bash", "-c", self.program], env=env, capture_output=True,
                              timeout=15)

    def test_daemon_loads_only_the_volume_named_wrapped_key(self):
        path = ROOT / "examples/postgres-local/maki@postgres.service.d/30-isolation.conf"
        lines = path.read_text().splitlines()
        self.assertEqual([line for line in lines if line.startswith("LoadCredential")], [
            "LoadCredential=",  # clear the packaged plaintext source
            "LoadCredentialEncrypted=postgres-dek:/etc/maki/secrets/%i.cred",
        ])
        self.assertIn("User=maki-postgres", lines)
        self.assertIn("Group=maki-postgres", lines)
        self.assertIn("RuntimeDirectoryMode=0700", lines)

    def test_publishes_verified_wrapper_and_preserves_it_on_retry(self):
        result = self.run_block()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"")
        expected = b"wrapped:" + SYNTHETIC_KEY
        self.assertEqual(self.wrapped.read_bytes(), expected)
        self.assertEqual(self.wrapped.stat().st_mode & 0o777, 0o400)
        self.credential.write_bytes(SYNTHETIC_KEY[::-1])
        self.assertNotEqual(self.run_block().returncode, 0)
        self.assertEqual(self.wrapped.read_bytes(), expected)
        self.assertEqual(list(self.wrapped.parent.iterdir()), [self.wrapped])

    def test_wrong_size_encryption_failure_or_mismatch_cannot_publish(self):
        for fault in ["encryption", "mismatch", "wrong-size"]:
            with self.subTest(fault=fault):
                if fault == "wrong-size":
                    self.credential.write_bytes(b"short")
                result = self.run_block(fault)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(SYNTHETIC_KEY, result.stdout + result.stderr)
                self.assertFalse(self.wrapped.exists())
                self.assertFalse(list(self.wrapped.parent.glob("*")))


if __name__ == "__main__":
    unittest.main()
