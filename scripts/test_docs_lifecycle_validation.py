"""Documented stop procedures must wait until every unit is really stopped.

`systemctl is-active` succeeds only for `active` and `reloading`, so a loop
that waits "while is-active" ends as soon as a unit is `deactivating` (nbdkit
is still flushing, checkpointing and holding the volume lock) or `failed`
(attach cleanup left a mount or mapping behind). An offline check, a
snapshot or `rm -rf` then runs too early. Waits must poll `ActiveState`
until `inactive` and stop on `failed`.
"""

from pathlib import Path
import os
import re
import shutil
import subprocess
import tempfile
import unittest

from scripts.fixtures import bash_blocks


ROOT = Path(__file__).parents[1]
STOP_GUIDES = [
    ROOT / "docs" / "operations.md",
    ROOT / "docs" / "getting-started" / "quickstart.md",
    ROOT / "docs" / "deployment" / "postgres.md",
    ROOT / "docs" / "ko" / "quickstart.md",
]


class StopWaitContract(unittest.TestCase):
    def test_demo_cleanup_preserves_backing_and_key_when_stop_or_rmdir_fails(self):
        guide = ROOT / "docs" / "ko" / "backup-removal.md"
        [cleanup] = [block for block in bash_blocks(guide.read_text()) if "shred -u" in block]
        # Run the documented commands against shell functions with no binaries on PATH.
        setup = """
PATH=/nonexistent
systemctl() {
    if [[ "$1" == disable ]]; then [[ "$failure" != disable ]]; return; fi
    [[ "$failure" != show ]] || return 1
    if [[ "$failure" == active && "${!#}" == maki-recover@demo.service ]]; then
        echo active
    else
        echo inactive
    fi
}
rmdir() { [[ "$failure" != rmdir ]]; }
rm() { echo "rm $*"; }
shred() { echo "shred $*"; }
"""
        for failure in ("disable", "show", "active", "rmdir", "success"):
            with self.subTest(failure=failure):
                result = subprocess.run(["bash", "-c", setup + cleanup],
                                        env={**os.environ, "failure": failure},
                                        text=True, capture_output=True, timeout=5)
                self.assertEqual(result.returncode == 0, failure == "success", result.stderr)
                expected = ["rm -r -- /var/lib/maki/demo",
                            "rm -- /etc/maki/attach/demo.toml /etc/maki/volumes/demo.toml",
                            "shred -u -- /etc/maki/secrets/demo.token"] if failure == "success" else []
                self.assertEqual(result.stdout.splitlines(), expected)

    @unittest.skipUnless(shutil.which("bash"), "requires Bash")
    def test_rechecks_units_while_others_stop(self):
        for path in STOP_GUIDES:
            definition = re.search(r"^wait_stopped\(\) \{.*?^\}", path.read_text(), re.M | re.S)[0]
            script = """
tick=0
sleep() { tick=1; }
systemctl() {
    case "$tick:$4" in
        0:first) echo inactive ;;
        0:second) echo deactivating ;;
        1:first) echo failed ;;
        1:second) echo inactive ;;
    esac
}
""" + definition + "\nwait_stopped first second"
            with self.subTest(path=path):
                self.assertEqual(subprocess.run(["bash", "-c", script], capture_output=True,
                                                timeout=5).returncode, 1)

    @unittest.skipUnless(shutil.which("bash"), "requires Bash")
    def test_quickstart_only_checks_an_explicitly_unmounted_volume(self):
        block, = (block for block in bash_blocks(STOP_GUIDES[1].read_text())
                  if "wait_stopped()" in block)
        stubs = """
maki-attach() { return 0; }
umount() { return 0; }
systemctl() { if [ "$1" = show ]; then echo inactive; fi; }
findmnt() { return "$PROBE_STATUS"; }
mountpoint() { return "$PROBE_STATUS"; }
maki() { if [ "$1" = check ]; then echo CHECKED; fi; }
"""
        for status in (0, 32, 1, 127):
            with self.subTest(status=status):
                result = subprocess.run(["bash", "-c", stubs + block],
                                        env={**os.environ, "PROBE_STATUS": str(status)},
                                        capture_output=True, text=True, timeout=5)
                self.assertEqual("CHECKED" in result.stdout.splitlines(), status == 32)
                self.assertEqual(result.returncode == 0, status == 32)

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("bash", "nbdkit", "nbdcopy", "nbdinfo")),
                         "requires local NBD userspace tools")
    def test_rootless_smoke_checks_only_tested_extent_and_propagates_failure(self):
        section = STOP_GUIDES[0].read_text().split("## Rootless userspace smoke test", 1)[1]
        block = bash_blocks(section)[0]
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            script = work / "smoke"
            script.write_text(block.replace("'nbd+unix:///?socket=/run/maki/example/nbd.sock'", '"$uri"'))
            # fio is independent of the byte comparison. A successful last step
            # must never turn a failed copy or comparison into a passing test.
            fio = work / "fio"
            fio.write_text("#!/bin/sh\nexit 0\n")
            fio.chmod(0o700)
            env = {**os.environ, "PATH": directory + os.pathsep + os.environ["PATH"], "TMPDIR": directory}
            for size, succeeds in [("12M", True), ("4M", False)]:
                result = subprocess.run(["nbdkit", "-U", "-", "memory", size, "--run", 'export uri; bash "$SMOKE"'],
                                        env={**env, "SMOKE": str(script)}, capture_output=True, timeout=30)
                with self.subTest(size=size):
                    self.assertEqual(result.returncode == 0, succeeds, result.stderr)
                    if succeeds:
                        self.assertNotIn(b"EOF on", result.stderr)

    def test_no_guide_waits_while_is_active(self):
        for path in [*STOP_GUIDES, *sorted((ROOT / "docs").rglob("*.md"))]:
            if "qualification" in path.parts:
                continue
            for block in bash_blocks(path.read_text()):
                self.assertNotRegex(
                    block,
                    r"while\s+systemctl\s+is-active",
                    f"{path.relative_to(ROOT)} waits while is-active",
                )

    def test_stop_guides_wait_for_inactive_and_stop_on_failed(self):
        for path in STOP_GUIDES:
            blocks = "\n".join(bash_blocks(path.read_text()))
            name = path.relative_to(ROOT)
            self.assertIn("systemctl show -P ActiveState", blocks, name)
            self.assertIn('!= inactive', blocks, name)
            self.assertIn('= failed', blocks, name)


if __name__ == "__main__":
    unittest.main()
