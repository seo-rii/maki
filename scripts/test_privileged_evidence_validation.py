"""Exercise source and SQLite evidence without privileged host operations."""
import errno
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest


SCRIPT = Path(__file__).with_name("privileged-linux-validation.sh").read_text()


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("bash"), "Linux shell")
class PrivilegedEvidence(unittest.TestCase):
    def test_clean_shutdown_checks_exit_and_plugin_log_before_offline_check(self):
        stop = SCRIPT[SCRIPT.index("stop_process_normally() {"):SCRIPT.index("nbd_has_pid() {")]
        final = SCRIPT[SCRIPT.rindex('stop_process_normally "$nbdkit_pid"'):SCRIPT.index('pass "clean nbdkit')]
        setup = """
set -e
run_dir=$1
log() { :; }
die() { exit 1; }
maki_bin=true
config_path=unused
bash -c 'trap "exit $1" TERM; echo ready > "$2/ready"; while :; do sleep 0.05; done' bash "$2" "$1" &
nbdkit_pid=$!
while ! test -f "$run_dir/ready"; do sleep 0.01; done
"""
        for code, contents, ok in ((0, "", True), (42, "", False),
                                   (0, "maki-nbdkit: shutdown during unload failed: error", False)):
            with self.subTest(code=code, contents=contents), tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "nbdkit.log").write_text(contents)
                proc = subprocess.run(["bash", "-c", setup + stop + final, "bash", tmp, str(code)],
                                      capture_output=True, timeout=5)
                self.assertEqual(proc.returncode == 0, ok)
                self.assertEqual((Path(tmp) / "maki-check.txt").exists(), ok)

    def test_preflight_lists_missing_git_sudo_and_optional_trim(self):
        script = Path(__file__).with_name("privileged-linux-validation.sh")
        with tempfile.TemporaryDirectory() as tmp:
            inject = Path(tmp) / "lookup"
            inject.write_text('command() { if [[ $1 == -v ]]; then [[ $2 != "$ABSENT" ]]; else builtin command "$@"; fi; }\n')
            for tool, flags, missing in (("git", [], True), ("sudo", [], True),
                                         ("fstrim", [], False), ("fstrim", ["--discard"], True)):
                with self.subTest(tool=tool, flags=flags):
                    proc = subprocess.run(["bash", script, "--preflight", *flags],
                                          env=dict(os.environ, BASH_ENV=str(inject), ABSENT=tool),
                                          check=True, capture_output=True, text=True)
                    self.assertEqual("  " + tool in proc.stdout.splitlines(), missing)

    def test_wal_checkpoint_requires_mode_all_frames_and_integrity(self):
        check = SCRIPT[SCRIPT.index("verify_sqlite_result() {"):SCRIPT.index('log "running a safe SQLite')]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "database"
            writer = sqlite3.connect(path, timeout=0.01)
            reader = sqlite3.connect(path)
            try:
                mode = writer.execute("PRAGMA journal_mode=WAL").fetchone()[0]
                writer.execute("CREATE TABLE t(x)")
                writer.execute("INSERT INTO t VALUES(1)")
                writer.commit()
                reader.execute("BEGIN")
                reader.execute("SELECT * FROM t").fetchall()
                writer.execute("INSERT INTO t VALUES(2)")
                writer.commit()
                busy = writer.execute("PRAGMA wal_checkpoint(FULL)").fetchone()
                integrity = writer.execute("PRAGMA integrity_check").fetchone()[0]
                reader.rollback()
                done = writer.execute("PRAGMA wal_checkpoint(FULL)").fetchone()
            finally:
                reader.close()
                writer.close()
            self.assertEqual(busy[0], 1)
            self.assertNotEqual(busy[1], busy[2])
            for journal, fields, ok in [(mode, done, True), (mode, busy, False),
                                        ("delete", done, False), (mode, (0, 3, 2), False)]:
                report = Path(directory) / "sqlite.txt"
                report.write_text(f"{journal}\n{'|'.join(map(str, fields))}\n{integrity}\n")
                result = subprocess.run(["bash", "-c", check + '\nverify_sqlite_result "$1"',
                                         "bash", str(report)], check=False)
                self.assertEqual(result.returncode == 0, ok, (journal, fields))

    def test_foreground_and_background_workers_use_the_captured_commit(self):
        launcher = SCRIPT[SCRIPT.index("prepare_source_snapshot() {"):
                          SCRIPT.index('[[ "$background" == false ]] || die "--run-dir')]
        setup = """set -euo pipefail
run_dir=""
device=/dev/nbd0
confirmed_device="$device"
install_missing=false
discard=false
kill_daemon=false
prebuilt_dir=""
work_root=""
sudo() { echo later-edit > "$REPO_ROOT/version"; }
"""
        for mode in ["false", "true"]:
            with self.subTest(background=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                repo = root / "repo"
                repo.mkdir()
                def git(*arguments):
                    return subprocess.check_output(["git", "-C", str(repo), *arguments], text=True).strip()
                git("init", "-q")
                (repo / "scripts").mkdir()
                for name in ("qualification_source.py", "prepare_release.py"):
                    shutil.copyfile(Path(__file__).with_name(name), repo / "scripts" / name)
                worker = repo / "scripts/privileged-linux-validation.sh"
                worker.write_text('#!/bin/sh\ncd "$(dirname "$0")/.."\n'
                                  'test ! -e extra && cp version ../result.tmp && mv ../result.tmp ../worker-result\n')
                worker.chmod(0o755)
                (repo / "version").write_text("qualified $Format:%H$\n")
                (repo / "fixture-data").write_text("required\n")
                git("add", ".")
                git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
                (repo / ".git/info/attributes").write_text("version export-subst\nfixture-data export-ignore\n")
                (repo / "extra").touch()
                logs = root / "logs"
                result = subprocess.run(["bash", "-c", setup + launcher], capture_output=True,
                                        text=True, timeout=15, env=dict(os.environ, REPO_ROOT=str(repo),
                                        background=mode, log_root=str(logs)))
                self.assertEqual(result.returncode, 0, result.stderr)
                live = logs / "maki-privileged-validation.latest"
                output = live / "worker-result"
                deadline = time.monotonic() + 5
                while not output.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(output.read_text(), "qualified $Format:%H$\n")
                self.assertEqual((live / "source/fixture-data").read_text(), "required\n")
                self.assertEqual((live / "source").stat().st_mode & 0o777, 0o700)
                self.assertEqual((repo / "version").read_text(), "later-edit\n")
                # The shared clean-revision check also covers files omitted
                # from the default working-tree status.
                git("update-index", "--assume-unchanged", "version")
                second = root / "other-logs"
                rejected = subprocess.run(["bash", "-c", setup + launcher], capture_output=True,
                                          text=True, timeout=10, env=dict(os.environ, REPO_ROOT=str(repo),
                                          background=mode, log_root=str(second)))
                self.assertNotEqual(rejected.returncode, 0)
                self.assertIn("source-snapshot-failed", (second / "maki-privileged-validation.latest/status").read_text())

                self.assertEqual((live / "source-revision").read_text().strip(), git("rev-parse", "HEAD"))


def process_state(pid):
    """The state letter of a process, or None once it is gone."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return None
    return stat[stat.rindex(")") + 2]


def session_processes(name, session):
    """The PIDs of the processes called `name` in the session `session`."""
    found = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text()
        except (FileNotFoundError, ProcessLookupError):
            continue
        fields = stat[stat.rindex(")") + 2:].split()
        if stat[stat.index("(") + 1:stat.rindex(")")] == name and int(fields[3]) == session:
            found.append(int(entry.name))
    return found


def ignores(pid, number):
    try:
        status = Path(f"/proc/{pid}/status").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return False
    mask = next(line.split()[1] for line in status.splitlines() if line.startswith("SigIgn:"))
    return bool(int(mask, 16) >> (number - 1) & 1)


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("bash")
                     and shutil.which("tee"), "Linux shell")
class ForegroundInterrupt(unittest.TestCase):
    """A foreground run interrupted from its terminal or by `timeout`.

    The terminal's Ctrl-C and `timeout`'s signal reach the whole process
    group, the log's `tee` included. The launcher's own foreground lines start
    a stand-in worker that uses the runner's log(), finish() and traps, and
    cleanup must reach its end and record the failure after the group was
    interrupted, also when the log's reader is gone by then.
    """

    def run_interrupted(self, lose_reader, interrupt=signal.SIGINT):
        launcher = SCRIPT[SCRIPT.index('    if [[ "$background" == false ]]; then\n'):
                          SCRIPT.index('    nohup "$snapshot_runner"')]
        logging = SCRIPT[SCRIPT.index("log() {\n"):SCRIPT.index("pass_count=0\n")]
        finishing = SCRIPT[SCRIPT.index("finish() {\n"):SCRIPT.index("trap 'exit 129' HUP\n")]
        finishing += "trap 'exit 129' HUP\n"
        directory = tempfile.TemporaryDirectory(prefix="maki-interrupt-")
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        run_dir = root / "run"
        run_dir.mkdir()
        os.mkfifo(root / "go")
        worker = root / "worker.sh"
        worker.write_text("#!/usr/bin/env bash\nset -Eeuo pipefail\n"
                          f"run_dir={str(run_dir)!r}\nstatus_path=\"$run_dir/status\"\npass_count=0\n"
                          "printf 'state=running\\npid=%s\\n' \"$$\" >\"$status_path\"\n"
                          + logging +
                          "cleanup() {\n"
                          "    kill \"$sleeper\" 2>/dev/null || true\n"
                          "    read -r _ <\"$FIXTURE/go\"\n"
                          "    log 'cleanup begins'\n"
                          "    log 'cleanup ends'\n"
                          "}\n"
                          + finishing +
                          "log 'worker ready'\n"
                          "sleep 600 </dev/null >/dev/null 2>&1 &\nsleeper=$!\n"
                          ": >\"$FIXTURE/ready\"\n"
                          "wait \"$sleeper\"\n")
        worker.chmod(0o700)
        terminal = root / "terminal"
        with terminal.open("w") as output:
            process = subprocess.Popen(
                ["bash", "-c", "set -euo pipefail\nbackground=false\nchild_args=()\n" + launcher],
                stdin=subprocess.DEVNULL, stdout=output, stderr=output, start_new_session=True,
                env=dict(os.environ, FIXTURE=str(root), run_dir=str(run_dir), snapshot_runner=str(worker)))
        self.addCleanup(lambda: process.poll() is not None or os.killpg(process.pid, signal.SIGKILL))
        deadline = time.monotonic() + 10
        while not (root / "ready").exists():
            self.assertLess(time.monotonic(), deadline, "the worker did not start")
            self.assertIsNone(process.poll(), terminal.read_text())
            time.sleep(0.01)
        # The worker can be ready before the process substitution has become
        # `tee`: look again until it has.
        while len(readers := session_processes("tee", process.pid)) != 1:
            self.assertLess(time.monotonic(), deadline, f"the log's tee is not in the run's session: {readers}")
            time.sleep(0.01)
        reader = readers[0]
        # The reader has opened the log and copied the worker's first line,
        # so what a lost reader leaves behind does not depend on timing.
        log_path = run_dir / "run.log"
        while not (log_path.exists() and "worker ready" in log_path.read_text()):
            self.assertLess(time.monotonic(), deadline, "the log's tee did not copy the worker's line")
            time.sleep(0.01)

        os.killpg(process.pid, interrupt)
        if lose_reader:
            os.kill(reader, signal.SIGKILL)
        # Once the group was signalled, the reader either is dying of it or
        # ignored it: release cleanup only after its fate is settled.
        while not (process_state(reader) in (None, "Z") or ignores(reader, interrupt)):
            self.assertLess(time.monotonic(), deadline, f"the log's reader neither died nor ignored {interrupt.name}")
            time.sleep(0.01)
        # Opened without blocking, so a worker that never reaches cleanup
        # fails the test instead of hanging it.
        while True:
            try:
                go = os.open(root / "go", os.O_WRONLY | os.O_NONBLOCK)
                break
            except OSError as error:
                if error.errno != errno.ENXIO:
                    raise
            self.assertLess(time.monotonic(), deadline, "the worker's cleanup did not start")
            self.assertIsNone(process.poll(), log_path.read_text())
            time.sleep(0.01)
        try:
            os.write(go, b"\n")
        finally:
            os.close(go)
        returncode = process.wait(timeout=10)
        # The reader copies the worker's last lines after the worker is gone.
        deadline = time.monotonic() + 10
        while process_state(reader) not in (None, "Z"):
            self.assertLess(time.monotonic(), deadline, "the log's reader outlived the worker")
            time.sleep(0.01)
        log = log_path.read_text()
        status = (run_dir / "status").read_text()
        self.assertEqual(returncode, 128 + interrupt, f"{status}\n{log}")
        self.assertIn(f"state=failed\nexit_code={returncode}\n", status)
        return log

    def test_an_interrupted_foreground_run_cleans_up_and_logs_the_result(self):
        for interrupt in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(interrupt=interrupt.name):
                log = self.run_interrupted(lose_reader=False, interrupt=interrupt)
                self.assertIn("cleanup begins", log)
                self.assertIn("cleanup ends", log)
                self.assertIn(f"RESULT: FAIL (exit {128 + interrupt} after 0 checks)", log)

    def test_cleanup_outlives_a_lost_log_reader(self):
        log = self.run_interrupted(lose_reader=True)
        self.assertIn("worker ready", log)
