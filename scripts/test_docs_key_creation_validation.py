"""Execute the documented key blocks against private synthetic credentials.

Only the secret directory and, for unprivileged tests, install's requested
owner are changed. No host credential or service is read or modified.
"""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
GUIDES = {
    "quickstart": ("docs/getting-started/quickstart.md", "demo.token"),
    "postgres": ("docs/deployment/postgres.md", "postgres.token"),
}
ENTRYPOINTS = {
    "README.md": ("quickstart", "1-create-the-key"),
    "examples/postgres-local/README.md": ("postgres", "3-credential"),
}
SYNTHETIC_KEY = bytes(range(32))

# The shell and the documentation's Python are unmodified. This private
# interpreter shim injects failures at entropy and persistence boundaries.
INJECTOR = r'''
import errno
import os
import sys

fault = os.environ["MAKI_KEY_TEST_FAULT"]
real_fsync = os.fsync
sync_calls = 0

def sync(fd):
    global sync_calls
    sync_calls += 1
    if sync_calls == (2 if fault == "directory-sync" else 1):
        raise OSError(errno.EIO, "synthetic key sync failure")
    return real_fsync(fd)

def random_bytes(count):
    raise OSError(errno.EIO, "synthetic key entropy failure")

if fault == "entropy":
    os.urandom = random_bytes
else:
    os.fsync = sync
exec(compile(sys.stdin.read(), "documented-key-creation", "exec"))
'''


class KeyCreationEntrypoints(unittest.TestCase):
    def test_readmes_link_to_the_validated_key_creation_procedure(self):
        for relative, (guide, anchor) in ENTRYPOINTS.items():
            with self.subTest(document=relative):
                document = ROOT / relative
                guide_path = ROOT / GUIDES[guide][0]
                target = Path(os.path.relpath(guide_path, document.parent)).as_posix()
                links = re.findall(r"\[[^\]]*\]\(([^)]+)\)", document.read_text())
                self.assertIn(f"{target}#{anchor}", links)
                headings = re.findall(r"^#+\s+(.+)$", guide_path.read_text(), re.M)
                anchors = {re.sub(r"[^\w\s-]", "", heading).lower().replace(" ", "-")
                           for heading in headings}
                self.assertIn(anchor, anchors, "key creation link must resolve to a section")

    def test_readmes_do_not_duplicate_key_generation_commands(self):
        for relative in ENTRYPOINTS:
            with self.subTest(document=relative):
                self.assertNotRegex(
                    (ROOT / relative).read_text(), r"/dev/u?random|os\.urandom\s*\(",
                    "README entry points must use the validated key creation procedure",
                )


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "requires POSIX Bash")
class KeyCreationContract(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="maki-key-contract-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def prepare(self, guide, variant="default"):
        relative, filename = GUIDES[guide]
        blocks = re.findall(r"```bash\n(.*?)```", (ROOT / relative).read_text(), re.S)
        selected = [block for block in blocks
                    if f"/etc/maki/secrets/{filename}" in block
                    and ("head -c 32" in block or "os.urandom(32)" in block)]
        self.assertEqual(len(selected), 1, "one self-contained key creation block")
        directory = self.root / f"{guide}-{variant}" / "secrets"
        directory.mkdir(parents=True, mode=0o700)
        program = selected[0].replace("/etc/maki/secrets", str(directory))
        if os.geteuid() != 0:
            program = program.replace("-o root -g root ", "")
        return directory, directory / filename, program

    def run_block(self, program, fault=None):
        environment = os.environ.copy()
        if fault:
            binaries = self.root / "bin"
            binaries.mkdir(exist_ok=True)
            interpreter = binaries / "python3"
            interpreter.write_text(f"#!{sys.executable}\n" + INJECTOR)
            interpreter.chmod(0o700)
            environment["PATH"] = str(binaries) + os.pathsep + environment["PATH"]
            environment["MAKI_KEY_TEST_FAULT"] = fault
        return subprocess.run(["bash", "-c", program], env=environment,
                              capture_output=True, text=True, timeout=15)

    def test_first_creation_publishes_one_complete_read_only_key(self):
        for guide in GUIDES:
            with self.subTest(guide=guide):
                directory, key, program = self.prepare(guide)
                result = self.run_block(program)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(len(key.read_bytes()), 32)
                self.assertEqual(key.stat().st_mode & 0o777, 0o400)
                self.assertEqual(key.stat().st_nlink, 1)
                self.assertEqual(set(directory.iterdir()), {key})

    def test_existing_writable_and_read_only_keys_are_preserved(self):
        for guide in GUIDES:
            for mode in [0o600, 0o400]:
                with self.subTest(guide=guide, mode=oct(mode)):
                    directory, key, program = self.prepare(guide, str(mode))
                    key.write_bytes(SYNTHETIC_KEY)
                    key.chmod(mode)
                    result = self.run_block(program)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(key.read_bytes(), SYNTHETIC_KEY)
                    self.assertEqual(key.stat().st_mode & 0o777, mode)
                    self.assertEqual(set(directory.iterdir()), {key})

    def test_existing_and_dangling_symlinks_are_preserved(self):
        for guide in GUIDES:
            for exists in [True, False]:
                with self.subTest(guide=guide, target_exists=exists):
                    directory, key, program = self.prepare(guide, str(exists))
                    target = directory.parent / "existing-key"
                    if exists:
                        target.write_bytes(SYNTHETIC_KEY)
                        target.chmod(0o400)
                    key.symlink_to(target)
                    result = self.run_block(program)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertTrue(key.is_symlink())
                    self.assertEqual(key.readlink(), target)
                    self.assertEqual(target.exists(), exists)
                    if exists:
                        self.assertEqual(target.read_bytes(), SYNTHETIC_KEY)
                        target.unlink()
                    self.assertEqual(set(directory.iterdir()), {key})
                    key.unlink()

    def test_concurrent_creation_has_one_winner(self):
        for guide in GUIDES:
            with self.subTest(guide=guide):
                directory, key, program = self.prepare(guide)
                with ThreadPoolExecutor(max_workers=4) as executor:
                    results = list(executor.map(self.run_block, [program] * 4))
                self.assertEqual(sum(result.returncode == 0 for result in results), 1)
                self.assertEqual(len(key.read_bytes()), 32)
                self.assertEqual(key.stat().st_mode & 0o777, 0o400)
                self.assertEqual(key.stat().st_nlink, 1)
                self.assertEqual(set(directory.iterdir()), {key})

    def test_entropy_and_file_sync_failures_do_not_publish_a_key(self):
        for guide in GUIDES:
            for fault in ["entropy", "file-sync"]:
                with self.subTest(guide=guide, fault=fault):
                    directory, key, program = self.prepare(guide, fault)
                    result = self.run_block(program, fault)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(key.exists())
                    self.assertEqual(list(directory.iterdir()), [])

    def test_directory_sync_failure_preserves_the_complete_published_key(self):
        for guide in GUIDES:
            with self.subTest(guide=guide):
                directory, key, program = self.prepare(guide)
                result = self.run_block(program, "directory-sync")
                self.assertNotEqual(result.returncode, 0)
                contents = key.read_bytes()
                self.assertEqual(len(contents), 32)
                self.assertEqual(key.stat().st_mode & 0o777, 0o400)
                self.assertEqual(set(directory.iterdir()), {key})
                retry = self.run_block(program)
                self.assertNotEqual(retry.returncode, 0)
                self.assertEqual(key.read_bytes(), contents)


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
