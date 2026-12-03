"""The privileged runner's exit trap against signals sent while it cleans up.

The runner's own finish() and traps run in Bash around a stand-in cleanup
that waits for the test. Nothing runs as root and no device is opened.
"""
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest


SCRIPT = Path(__file__).with_name("privileged-linux-validation.sh")
LAST_TRAP = "trap 'exit 129' HUP\n"


def wait_for(condition, seconds=10):
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError("the worker did not get there in time")
        time.sleep(0.01)


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("bash"), "Linux shell")
class SignalsDuringCleanup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = SCRIPT.read_text()
        start = source.index("finish() {\n")
        cls.traps = source[start:source.index(LAST_TRAP, start) + len(LAST_TRAP)]

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="maki-cleanup-signals-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def start_worker(self):
        worker = r'''set -Eeuo pipefail
status_path="$FIXTURE/status"
pass_count=2
log() { printf '%s\n' "$*" >>"$FIXTURE/log"; }
cleanup() {
    : >"$FIXTURE/cleaning"
    while [[ ! -e "$FIXTURE/release" ]]; do sleep 0.01; done
    : >"$FIXTURE/cleaned"
}
''' + self.traps + r'''
printf 'state=running\npid=%s\n' "$$" >"$status_path"
: >"$FIXTURE/running"
while :; do sleep 0.01; done
'''
        worker_process = subprocess.Popen(["bash", "-c", worker], env=dict(os.environ, FIXTURE=str(self.root)),
                                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                          stderr=subprocess.PIPE, text=True)
        try:
            wait_for((self.root / "running").exists)
        except BaseException:
            self.stop(worker_process)
            raise
        return worker_process

    @staticmethod
    def stop(worker):
        if worker.poll() is None:
            worker.kill()
        worker.communicate()

    def status(self):
        return (self.root / "status").read_text()

    def test_signals_during_cleanup_neither_stop_it_nor_change_its_verdict(self):
        cases = ((signal.SIGTERM, (signal.SIGTERM,), 143),
                 (signal.SIGINT, (signal.SIGINT, signal.SIGTERM), 130),
                 (signal.SIGHUP, (signal.SIGHUP, signal.SIGINT, signal.SIGTERM), 129))
        for first, later, code in cases:
            with self.subTest(first=first.name, later=[sent.name for sent in later]):
                for name in ("running", "cleaning", "cleaned", "release", "status"):
                    (self.root / name).unlink(missing_ok=True)
                worker = self.start_worker()
                try:
                    self.interrupt(worker, first, later, code)
                finally:
                    self.stop(worker)

    def interrupt(self, worker, first, later, code):
        worker.send_signal(first)
        wait_for((self.root / "cleaning").exists)
        # An interrupted cleanup is told from one that never began.
        self.assertEqual(self.status(), f"state=cleaning\npid={worker.pid}\n")
        for sent in later:
            # One whose action is the default would end the worker here,
            # before kill(2) returns to this test.
            worker.send_signal(sent)
        (self.root / "release").touch()
        _, errors = worker.communicate(timeout=10)
        self.assertEqual(worker.returncode, code, errors)
        self.assertTrue((self.root / "cleaned").exists())
        self.assertRegex(self.status(), rf"\Astate=failed\nexit_code={code}\nchecks=2\nfinished=")

    def test_a_status_that_cannot_be_written_does_not_keep_cleanup_from_running(self):
        worker = self.start_worker()
        try:
            # set -e would end the exit trap at a failed write of the status.
            (self.root / "status").unlink()
            (self.root / "status").mkdir()
            worker.send_signal(signal.SIGTERM)
            wait_for((self.root / "cleaning").exists)
            (self.root / "release").touch()
            worker.communicate(timeout=10)
            self.assertTrue((self.root / "cleaned").exists())
            self.assertIn("could not write state=cleaning", (self.root / "log").read_text())
        finally:
            self.stop(worker)


if __name__ == "__main__":
    unittest.main()
