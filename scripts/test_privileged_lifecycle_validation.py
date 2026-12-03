"""The privileged runner's attach lifecycle: data written and fsynced, a detach
whose disconnect finds the device held open, a second attach that reads the
data back, and with --kill-daemon a cleanup after nbdkit was killed, a new
nbdkit, a third attach and a final detach.

Fragments of the runner run in Bash against mocked commands and a private
sysfs tree, and the opener runs against a scripted device and clock. No
kernel device is opened and nothing runs as root.
"""
import errno
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("privileged-linux-validation.sh")
OPENER = Path(__file__).with_name("privileged_validation_opener.py")
CAPTURE = Path(__file__).with_name("privileged_validation_capture.py")
PRIVILEGED = Path(__file__).resolve().parents[1] / "crates/maki-privileged/src"
# An attachment's connection identifier, as attach records hold it.
ATTACHMENT = "maki-0f7c2b1a-3d4e-4f5a-8b6c-7d8e9f0a1b2c"


def load_opener():
    spec = importlib.util.spec_from_file_location("privileged_validation_opener", OPENER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fragment(source, start, end):
    begin = source.index(start)
    return source[begin:source.index(end, begin)]


class LifecycleOrder(unittest.TestCase):
    """What the run does after the workload, in order."""

    @classmethod
    def setUpClass(cls):
        cls.source = SCRIPT.read_text()
        cls.lifecycle = fragment(cls.source, 'pass "workload gate still verifies the live attachment',
                                 'log "removing the disposable LVM metadata"')

    def assert_in_order(self, text, *needles):
        position = -1
        for needle in needles:
            with self.subTest(needle=needle):
                found = text.find(needle, position + 1)
                self.assertGreater(found, position, f"{needle!r} missing or out of order")
                position = found

    def test_every_run_detaches_with_an_opener_and_attaches_again(self):
        self.assert_in_order(
            self.lifecycle,
            # What the release checks look for is there before the detach.
            '\nrequire_attached "the first attach"\n',
            # What the helper's readers parse, from this attachment.
            '\ncapture_helper_outputs\n',
            # Written and fsynced, then hashed, while attached.
            'dd if=/dev/urandom of="$mountpoint/work/lifecycle.dat" bs=1M count=32 conv=fsync',
            'sync -f "$mountpoint/work"',
            '(cd "$mountpoint/work" && sha256sum lifecycle.dat smoke.db) >"$run_dir/lifecycle.sha256"',
            # The detach's disconnect finds the device held open.
            "\nhold_device_open\n",
            "\nrun_helper detach maki-detach ||",
            # The opener had closed the device when the detach returned.
            "if ! grep -q ' closing after holding it ' \"$run_dir/detach-opener.txt\"; then",
            "\nfinish_opener\n",
            '\nrequire_released "detach with an opener of $device"\n',
            # Later attaches no longer create the sentinel.
            "s/^init_sentinel = true$/init_sentinel = false/",
            'sudo -n install -m 0600 -o root -g root "$run_dir/attach-reattach.toml" "$attach_config_path"',
            "\nrun_helper attach maki-reattach ||",
            '\nrequire_attached "the second attach"\n',
            "\nrun_helper verify maki-verify-reattach ||",
            "\ncheck_lifecycle_data reattach\n",
            'if [[ "$kill_daemon" == true ]]; then\n',
        )

    def test_kill_daemon_cleans_up_after_a_killed_nbdkit_and_detaches_at_the_end(self):
        killed = fragment(self.lifecycle, 'if [[ "$kill_daemon" == true ]]; then\n', "\nelse\n")
        self.assert_in_order(
            killed,
            '\n    kill_nbdkit "after the second attach"\n',
            # What the device shows decides the path cleanup must take.
            '\n    shown="$(shown_backend)"\n',
            "\n    run_helper cleanup maki-cleanup-dead-daemon ||",
            '\n    require_cleanup_path maki-cleanup-dead-daemon "$shown"\n',
            '\n    require_released "cleanup after nbdkit was killed"\n',
            # The killed nbdkit left its socket; a new one is started on the
            # same configuration and must negotiate.
            '\n    start_nbdkit "after the first SIGKILL" nbdinfo-after-kill\n',
            "\n    run_helper attach maki-attach-after-kill ||",
            '\n    require_attached "the attach after nbdkit was killed"\n',
            "\n    run_helper verify maki-verify-after-kill ||",
            "\n    check_lifecycle_data restart\n",
            # Cleanup's path for a device that shows no connection: the
            # device of a killed nbdkit is released by hand first, its
            # attach record kept.
            '\n    kill_nbdkit "after the third attach"\n',
            "\n    release_by_hand\n",
            "\n    run_helper cleanup maki-cleanup-disconnected ||",
            '\n    require_cleanup_path maki-cleanup-disconnected ""\n',
            '\n    require_released "cleanup of the disconnected attachment"\n',
            '\n    start_nbdkit "after the second SIGKILL" nbdinfo-after-disconnect\n',
            "\n    run_helper attach maki-attach-after-disconnect ||",
            '\n    require_attached "the attach after disconnected recovery"\n',
            "\n    run_helper verify maki-verify-after-disconnect ||",
            "\n    check_lifecycle_data recovery\n",
            "\n    run_helper detach maki-detach-final ||",
            '\n    require_released "the final detach"',
        )
        # The cleanup trap must know whether storage is still attached.
        self.assert_in_order(killed, "run_helper cleanup", "mount_active=false",
                             "helper_cleanup_needed=false", "helper_cleanup_needed=true",
                             "run_helper attach", "mount_active=true", "release_by_hand",
                             "run_helper cleanup", "mount_active=false",
                             "helper_cleanup_needed=false", "helper_cleanup_needed=true",
                             "run_helper attach", "mount_active=true", "run_helper detach",
                             "mount_active=false", "helper_cleanup_needed=false")

    def test_a_kill_syncs_and_requires_sigkill_and_a_restart_negotiates(self):
        functions = fragment(self.source, "run_helper() {\n", '\nrequire_attached "the first attach"\n')
        kill = fragment(functions, "kill_nbdkit() {\n", "\n}\n")
        self.assert_in_order(kill, 'sync -f "$mountpoint/work"', 'kill -KILL "$nbdkit_pid"',
                             'wait "$nbdkit_pid" || killed_status=$?', 'nbdkit_pid=""',
                             '[[ "$killed_status" == 137 ]] ||')
        start = fragment(functions, "start_nbdkit() {\n", "\n}\n")
        self.assert_in_order(start, 'remove_stale_test_socket "$socket_path"',
                             'launch_nbdkit "the new nbdkit"', 'nbdinfo "$nbd_uri" >"$run_dir/$2.txt"')
        # The first nbdkit and every restart are launched alike.
        launch = fragment(self.source, "launch_nbdkit() {\n", "\n}\n")
        self.assert_in_order(launch,
                             '"${nbdkit_launcher[@]}" nbdkit --foreground -U "$socket_path" "$plugin_path"',
                             'config="$config_path" >>"$run_dir/nbdkit.log" 2>&1 &',
                             "nbdkit_pid=$!", '[[ -S "$socket_path" ]] || die')
        self.assert_in_order(self.source, "launch_nbdkit() {\n", ': >"$run_dir/nbdkit.log"\nlaunch_nbdkit nbdkit\n',
                             'nbdinfo "$nbd_uri" >"$run_dir/nbdinfo-userspace.txt"', "start_nbdkit() {\n")

    def test_without_kill_daemon_cleanup_ends_the_attachment(self):
        tail = self.lifecycle[self.lifecycle.index("\nelse\n"):]
        self.assert_in_order(
            tail,
            '"$attach_bin" cleanup --volume "$volume_name"',
            '>"$run_dir/maki-cleanup.txt" 2>&1',
            '\n    require_released "cleanup"\n',
            "\nfi\n",
            '>"$run_dir/maki-cleanup-idempotent.txt" 2>&1',
        )

    def test_the_cleanup_trap_releases_an_opener_before_any_helper_cleanup(self):
        cleanup = fragment(self.source, "cleanup() {\n", "\n}\n")
        self.assert_in_order(cleanup, 'if [[ -n "${opener_pid:-}" ]]; then',
                             ': >"$run_dir/stop-opener"', 'await_opener "$OPENER_WAIT"',
                             '"$attach_bin" cleanup --volume', 'await_opener "$OPENER_WAIT"',
                             'cleanup_safe=false')

    @unittest.skipUnless(shutil.which("bash"), "requires Bash")
    def test_preflight_states_whether_the_daemon_is_killed(self):
        for flags, killed in (([], False), (["--kill-daemon"], True)):
            with self.subTest(flags=flags):
                result = subprocess.run(["bash", str(SCRIPT), "--preflight", *flags],
                                        capture_output=True, text=True, check=True, timeout=10)
                self.assertIn("-> detach with an opener -> attach -> data read back", result.stdout)
                self.assertEqual("SIGKILL nbdkit -> cleanup" in result.stdout, killed)
                self.assertEqual("forced crash" in result.stdout, not killed)

    def test_usage_documents_kill_daemon(self):
        usage = fragment(self.source, "usage() {", "\n}\n")
        self.assertIn("[--kill-daemon]", usage)
        self.assertIn("  --kill-daemon ", usage)

    @unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("bash")
                         and shutil.which("git"), "Linux shell and git")
    def test_the_launcher_passes_kill_daemon_to_its_worker(self):
        launcher = fragment(self.source, "prepare_source_snapshot() {",
                            '[[ "$background" == false ]] || die "--run-dir')
        for killed in ("false", "true"):
            with self.subTest(kill_daemon=killed), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                repo = root / "repo"
                (repo / "scripts").mkdir(parents=True)
                for name in ("qualification_source.py", "prepare_release.py"):
                    shutil.copyfile(SCRIPT.with_name(name), repo / "scripts" / name)
                worker = repo / "scripts/privileged-linux-validation.sh"
                worker.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$(dirname "$0")/../../arguments"\n')
                worker.chmod(0o755)

                def git(*arguments):
                    subprocess.run(["git", "-C", str(repo), *arguments], check=True,
                                   capture_output=True)
                git("init", "-q")
                git("add", ".")
                git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                    "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
                setup = f"""set -euo pipefail
run_dir=""
device=/dev/nbd15
confirmed_device="$device"
install_missing=true
discard=false
kill_daemon={killed}
prebuilt_dir=""
work_root=""
background=false
sudo() {{ :; }}
"""
                result = subprocess.run(["bash", "-c", setup + launcher], capture_output=True,
                                        text=True, timeout=15,
                                        env=dict(os.environ, REPO_ROOT=str(repo),
                                                 log_root=str(root / "logs")))
                self.assertEqual(result.returncode, 0, result.stderr)
                arguments = (root / "logs/maki-privileged-validation.latest/arguments").read_text().split()
                self.assertEqual(arguments[:4], ["--device", "/dev/nbd15", "--confirm-wipe", "/dev/nbd15"])
                self.assertIn("--install-missing", arguments)
                self.assertEqual("--kill-daemon" in arguments, killed == "true")


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("bash"), "Linux shell")
class LifecycleFragments(unittest.TestCase):
    """The lifecycle's functions against mocked commands."""

    @classmethod
    def setUpClass(cls):
        source = SCRIPT.read_text()
        cls.functions = fragment(source, "run_helper() {\n", '\nrequire_attached "the first attach"\n')
        cls.nbd_has_pid = fragment(source, "nbd_has_pid() {\n", "\n}\n") + "\n}\n"
        cls.cleanup = "".join(fragment(source, f"{name}() {{\n", "\n}\n") + "\n}\n"
                              for name in ("stop_sudo_keeper", "report_left_behind", "cleanup"))
        cls.detach = fragment(source, 'log "detaching while another process holds $device open"\n',
                              "\n# The sentinel exists now.")

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="maki-lifecycle-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.sysfs = self.root / "sys/block/nbd15"
        (self.sysfs / "holders").mkdir(parents=True)
        (self.root / "run/maki-attach").mkdir(parents=True)
        (self.root / "size").write_text("0\n")
        (self.root / "mnt/work").mkdir(parents=True)
        self.run_dir = self.root / "logs"
        self.run_dir.mkdir()
        self.helper = self.root / "maki-attach"
        self.helper.write_text('#!/bin/sh\necho "helper $*"\necho "helper diagnostic" >&2\n'
                               'exit "${HELPER_STATUS:-0}"\n')
        self.helper.chmod(0o700)

    def run_fragment(self, body, **environment):
        setup = r'''set -Eeuo pipefail
device=/dev/nbd15
nbd_target=nbd15
volume_name=privval-1000-42
vg_name=maki_validation_1000_42
lv_name=data
mountpoint="$FIXTURE/mnt"
run_dir="$FIXTURE/logs"
attach_bin="$FIXTURE/maki-attach"
attach_config_path=/not-opened/attach.toml
REPO_ROOT=/not-opened
opener_pid=""
mount_active=true
RELEASE_LOOKS=3
# sleep returns at once here: the waits for an opener take 10,000 looks
# (about half a second) before they give up on a fixture opener that is
# about to exit.
OPENER_WAIT=1000
log() { printf 'LOG: %s\n' "$*"; }
pass() { printf 'PASS: %s\n' "$*"; }
die() { printf 'DIE: %s\n' "$*"; exit 1; }
basename() { printf '%s\n' "$nbd_target"; }
findmnt() { [[ -e "$FIXTURE/mounted" ]]; }
sleep() { :; }
sudo() {
    [[ "$1" == -n ]] || return 99
    shift
    case "$1" in
        env) shift 2; "$@" ;;
        blockdev) cat "$FIXTURE/size" ;;
        sh) shift; [[ -z "${SUDO_FAILS:-}" ]] || return 1; sh "$1" "$2" "$3" "$FIXTURE$4" ;;
        # A script of the run, by its name, from the fixture.
        python3) shift 2; script="${1##*/}"; shift; "$FIXTURE/$script" "$@" ;;
        umount|dmsetup) "$FIXTURE/root-command" "$@" ;;
        cat) shift; cat "$FIXTURE$1" ;;
        *) return 98 ;;
    esac
}
'''
        functions = (self.nbd_has_pid + self.functions).replace('"/sys/block/', f'"{self.root}/sys/block/')
        environment = dict(os.environ, FIXTURE=str(self.root), **environment)
        return subprocess.run(["bash", "-c", setup + functions + "\n" + body], env=environment,
                              capture_output=True, text=True, timeout=10)

    def test_run_helper_keeps_the_output_and_the_status_of_the_helper(self):
        for status in ("0", "3"):
            with self.subTest(status=status):
                result = self.run_fragment('run_helper detach maki-detach || '
                                           'printf "STATUS %s\\n" "$?"', HELPER_STATUS=status)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                evidence = (self.run_dir / "maki-detach.txt").read_text()
                self.assertIn("helper detach --volume privval-1000-42 --config /not-opened/attach.toml",
                              evidence)
                self.assertIn("helper diagnostic", evidence)
                self.assertIn("helper diagnostic", result.stdout)
                self.assertIn(f"exited with status {status} after", result.stdout)
                self.assertEqual("STATUS 3" in result.stdout, status == "3")

    def test_a_released_attachment_passes_and_each_leftover_fails(self):
        result = self.run_fragment('require_released detach')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("PASS: detach left no mount, holder, connection or attach record", result.stdout)
        leftovers = {
            "mounted": (lambda: (self.root / "mounted").touch(), "left $mountpoint mounted"),
            "holder": (lambda: (self.sysfs / "holders/dm-0").touch(), "left holders of /dev/nbd15: dm-0"),
            "backend": (lambda: (self.sysfs / "backend").write_text("maki-1\n"), "backend maki-1"),
            "pid": (lambda: (self.sysfs / "pid").write_text("123\n"), "connected (backend not shown)"),
            "size": (lambda: (self.root / "size").write_text("4096\n"), "exposing 4096 bytes"),
            "record": (lambda: (self.root / "run/maki-attach/privval-1000-42.nbd").touch(),
                       "left the attach record"),
        }
        for name, (make, message) in leftovers.items():
            with self.subTest(leftover=name):
                self.setUp()
                make()
                result = self.run_fragment('require_released detach')
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(message.replace("$mountpoint", str(self.root / "mnt")), result.stdout)
                self.assertNotIn("PASS:", result.stdout)

    def test_a_record_that_cannot_be_looked_for_fails_both_ways(self):
        # sudo failing is no proof that the record is gone, or that it exists.
        for check in ("require_released detach", "require_attached attach"):
            with self.subTest(check=check):
                self.setUp()
                if check.startswith("require_attached"):
                    self.attached()
                result = self.run_fragment(check, SUDO_FAILS="1")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("DIE: could not look for the attach record "
                              "/run/maki-attach/privval-1000-42.nbd", result.stdout)
                self.assertNotIn("PASS:", result.stdout)

    def attached(self):
        (self.root / "mounted").touch()
        (self.sysfs / "backend").write_text("maki-1529f24b\n")
        (self.sysfs / "pid").write_text("123\n")
        (self.root / "size").write_text("536870912\n")
        (self.root / "run/maki-attach/privval-1000-42.nbd").write_text("{}")

    def test_an_attachment_shows_what_a_teardown_must_remove(self):
        # The positive control of require_released: what it looks for is
        # there while attached, under the names it looks for.
        self.attached()
        result = self.run_fragment("require_attached attach")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("PASS: attach shows the mount, the connection maki-1529f24b and the attach "
                      "record", result.stdout)
        missing = {
            "mount": (lambda: (self.root / "mounted").unlink(), "left $mountpoint unmounted"),
            "backend": (lambda: (self.sysfs / "backend").unlink(),
                        "left /dev/nbd15 without the attachment's backend identifier (none)"),
            "foreign backend": (lambda: (self.sysfs / "backend").write_text("other\n"),
                                "without the attachment's backend identifier (other)"),
            "record": (lambda: (self.root / "run/maki-attach/privval-1000-42.nbd").unlink(),
                       "left no attach record at /run/maki-attach/privval-1000-42.nbd"),
        }
        for name, (remove, message) in missing.items():
            with self.subTest(missing=name):
                self.setUp()
                self.attached()
                remove()
                result = self.run_fragment("require_attached attach")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(message.replace("$mountpoint", str(self.root / "mnt")), result.stdout)
                self.assertNotIn("PASS:", result.stdout)

    def run_detach(self, helper):
        """The runner's detach section with an opener that closes the
        device half a second after it starts holding it."""
        self.opener('echo "  0.000s holding the device open; it shows backend \'maki-1\'"\n'
                    'sleep 0.5\n'
                    'echo "  0.500s closing after holding it 2.0 s more; the device shows backend \'maki-1\'"\n'
                    'touch "$FIXTURE/closed"\n'
                    'echo "  0.500s the connection\'s attributes outlived the acknowledged disconnect '
                    'until the close"\n')
        self.helper.write_text("#!/bin/sh\n" + helper)
        return self.run_fragment(self.detach)

    def test_a_detach_that_returns_before_the_opener_closed_the_device_fails(self):
        # The helper returned without waiting: the device was still held.
        result = self.run_detach('echo "detach returns at once"\n')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("DIE: maki-attach detach returned while the opener still held /dev/nbd15",
                      result.stdout)
        self.assertNotIn("PASS: detach waited", result.stdout)

    def test_a_detach_that_returns_once_the_opener_closed_the_device_passes(self):
        result = self.run_detach('for _ in $(seq 1 200); do [ -e "$FIXTURE/closed" ] && exit 0; '
                                 'sleep 0.02; done\nexit 9\n')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("PASS: detach with an opener of /dev/nbd15 left no mount, holder, connection "
                      "or attach record", result.stdout)
        self.assertIn("PASS: detach waited for the opener to close /dev/nbd15 and completed in one run",
                      result.stdout)

    def test_data_that_changed_after_the_detach_fails(self):
        work = self.root / "mnt/work"
        (work / "lifecycle.dat").write_bytes(os.urandom(4096))
        (work / "smoke.db").write_bytes(b"database")
        written = subprocess.run(["sha256sum", "lifecycle.dat", "smoke.db"], cwd=work,
                                 capture_output=True, text=True, check=True).stdout
        (self.run_dir / "lifecycle.sha256").write_text(written)
        result = self.run_fragment("check_lifecycle_data reattach")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("lifecycle.dat: OK", (self.run_dir / "lifecycle-check-reattach.txt").read_text())
        for changed in ("smoke.db", "lifecycle.dat"):
            with self.subTest(changed=changed):
                original = (work / changed).read_bytes()
                (work / changed).write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
                result = self.run_fragment("check_lifecycle_data restart")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("DIE: data written before the first detach changed after the restart",
                              result.stdout)
                (work / changed).write_bytes(original)
        (work / "smoke.db").unlink()
        result = self.run_fragment("check_lifecycle_data restart")
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def opener(self, script):
        self.script("privileged_validation_opener.py", script)

    def script(self, name, body):
        path = self.root / name
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o700)

    def test_the_detach_starts_only_once_the_opener_holds_the_device(self):
        self.opener('echo "  0.000s holding the device open; it shows backend \'maki-1\'"\n'
                    'test "$1 $2 $3 $4" = "--device /dev/nbd15 --stop-file $FIXTURE/logs/stop-opener"\n'
                    'while [ ! -e "$FIXTURE/release" ]; do sleep 0.01; done\nexit "$OPENER_STATUS"\n')
        for status, ok in (("0", True), ("8", False)):
            with self.subTest(status=status):
                result = self.run_fragment('hold_device_open\ntouch "$FIXTURE/release"\nfinish_opener\n'
                                           'test -z "$opener_pid"\necho FINISHED', OPENER_STATUS=status)
                self.assertEqual(result.returncode == 0, ok, result.stdout + result.stderr)
                self.assertIn("holding the device open", result.stdout)
                self.assertEqual("FINISHED" in result.stdout, ok)
                if not ok:
                    self.assertIn("DIE: the opener of /dev/nbd15 exited with status 8", result.stdout)
                (self.root / "release").unlink()

    def test_cleanup_must_take_the_path_for_what_the_device_showed(self):
        detach = "maki-attach: /dev/nbd15 shows the attachment's connection; cleanup follows the detach path"
        recovery = "maki-attach: /dev/nbd15 shows no connection; cleanup follows disconnected recovery"
        for shown, logged, ok in (("maki-1", detach, True), ("", recovery, True),
                                  ("maki-1", recovery, False), ("", detach, False), ("", "", False)):
            with self.subTest(shown=shown, logged=logged):
                (self.run_dir / "maki-cleanup.txt").write_text(f"# cleanup volume\n{logged}\n")
                result = self.run_fragment(f'require_cleanup_path maki-cleanup "{shown}"\necho CHECKED')
                self.assertEqual(result.returncode == 0, ok, result.stdout + result.stderr)
                self.assertEqual("CHECKED" in result.stdout, ok)
                if not ok:
                    self.assertIn("DIE: cleanup did not say it took the path", result.stdout)

    # The kernel keeps a connection's attributes until the last opener of
    # the device has closed it: which step of the release by hand they go
    # at, by what the device's openers are.
    RELEASES = {"mapping": ["kernel-disconnect", "umount", "dmsetup"],
                "mount": ["kernel-disconnect", "umount"], "disconnect": ["kernel-disconnect"]}

    def release(self, gone_at, *, disconnect_status=0, record="kept", recorded=None):
        """The runner's release by hand on a mounted, mapped device whose
        connection's attributes go at `gone_at` (or never, None). The
        attach record names `recorded` (device, identifier), the device and
        identifier the device shows by default; `record` is "kept",
        "missing" from the start or "gone" during the release."""
        self.attached()
        (self.sysfs / "backend").write_text(ATTACHMENT + "\n")
        path = self.root / "run/maki-attach/privval-1000-42.nbd"
        device, identifier = recorded or ("/dev/nbd15", ATTACHMENT)
        path.write_text(json.dumps({"version": 1, "volume": "privval-1000-42", "device": device,
                                    "connection_id": identifier}))
        if record == "missing":
            path.unlink()
        (self.sysfs / "holders/dm-0/dm").mkdir(parents=True)
        (self.sysfs / "holders/dm-0/dm/name").write_text("maki_validation_1000_42-data\n")
        gone = f'rm -f "{self.sysfs}/backend" "{self.sysfs}/pid"\n'
        calls = f'echo "$*" >> "{self.root}/root-calls"\n'
        self.script("privileged_validation_nbd.py", calls.replace("$*", "kernel-disconnect $*")
                    + 'echo "the kernel acknowledged NBD_CMD_DISCONNECT for nbd15"\n'
                    + (gone if gone_at == "disconnect" else "") + f"exit {disconnect_status}\n")
        self.script("root-command", calls + 'case "$1" in\n'
                    f'  umount) rm "{self.root}/mounted"; {gone if gone_at == "mount" else ":"} ;;\n'
                    f'  dmsetup) rm -r "{self.sysfs}/holders/dm-0"; {gone.strip() if gone_at == "mapping" else ":"}'
                    + (f'; rm "{path}"' if record == "gone" else "") + " ;;\n"
                    "esac\n")
        result = self.run_fragment("release_by_hand\necho RELEASED")
        root_calls = self.root / "root-calls"
        made = root_calls.read_text().splitlines() if root_calls.exists() else []
        return result, made

    def test_the_release_by_hand_stops_once_the_device_shows_no_connection(self):
        for gone_at, steps in self.RELEASES.items():
            with self.subTest(gone_at=gone_at):
                self.setUp()
                result, made = self.release(gone_at)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual([call.split()[0] for call in made], steps)
                disconnect = made[0].split()
                self.assertEqual(disconnect[1:], ["--device", "/dev/nbd15", "--identifier",
                                                  ATTACHMENT, "--helper",
                                                  str(self.root / "maki-attach"), "--volume",
                                                  "privval-1000-42", "kernel-disconnect"])
                if "umount" in steps:
                    self.assertEqual(made[1], f"umount {self.root}/mnt")
                if "dmsetup" in steps:
                    self.assertEqual(made[2], "dmsetup remove maki_validation_1000_42-data")
                # Each step says what the device showed after it.
                self.assertIn("LOG: after NBD_CMD_DISCONNECT, with XFS mounted, /dev/nbd15 shows backend "
                              + ("none" if gone_at == "disconnect" else ATTACHMENT), result.stdout)
                self.assertIn("PASS: /dev/nbd15 shows no connection while the attach record of its "
                              "killed nbdkit remains", result.stdout)
                self.assertIn("RELEASED", result.stdout)

    def test_a_release_by_hand_that_leaves_a_connection_or_no_record_stops_the_run(self):
        cases = {"never gone": ({"gone_at": None}, "/dev/nbd15 still shows a connection"),
                 "disconnect refused": ({"gone_at": "mapping", "disconnect_status": 1},
                                        "NBD_CMD_DISCONNECT of /dev/nbd15 failed"),
                 "no record": ({"gone_at": "mapping", "record": "gone"},
                               "the attach record went before cleanup ran")}
        for name, (options, message) in cases.items():
            with self.subTest(case=name):
                self.setUp()
                result, made = self.release(**options)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(f"DIE: {message}", result.stdout)
                self.assertNotIn("RELEASED", result.stdout)
                if name == "disconnect refused":
                    self.assertEqual([call.split()[0] for call in made], ["kernel-disconnect"])

    def test_only_the_connection_the_attach_record_names_is_released_by_hand(self):
        # The identifier the device shows is no proof of whose connection
        # it is: the attach record's must be the one shown, on its device.
        other = "maki-11111111-2222-3333-4444-555555555555"
        cases = {"another identifier": ({"recorded": ("/dev/nbd15", other)},
                                        f"names the connection {other} on /dev/nbd15, but "
                                        f"/dev/nbd15 shows {ATTACHMENT}"),
                 "another device": ({"recorded": ("/dev/nbd3", ATTACHMENT)},
                                    f"names the connection {ATTACHMENT} on /dev/nbd3, but "
                                    f"/dev/nbd15 shows {ATTACHMENT}"),
                 "no record": ({"record": "missing"}, "could not read the attach record")}
        for name, (options, message) in cases.items():
            with self.subTest(case=name):
                self.setUp()
                result, made = self.release("mapping", **options)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                [died] = [line for line in result.stdout.splitlines() if line.startswith("DIE: ")]
                self.assertIn(message, died)
                self.assertEqual(made, [])

    def test_no_release_by_hand_without_an_attachments_connection(self):
        for shown in ("maki-bootstrap-" + ATTACHMENT[5:], "maki-1", None):
            with self.subTest(shown=shown):
                self.setUp()
                self.attached()
                if shown is None:
                    (self.sysfs / "backend").unlink()
                else:
                    (self.sysfs / "backend").write_text(shown + "\n")
                self.script("privileged_validation_nbd.py", f'touch "{self.root}/root-calls"\n')
                result = self.run_fragment("release_by_hand\necho RELEASED")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("DIE: /dev/nbd15 shows no attachment's connection before the release "
                              f"by hand ({shown or 'none'})", result.stdout)
                self.assertFalse((self.root / "root-calls").exists())

    def test_the_helpers_outputs_are_captured_as_root_into_the_run_directory(self):
        self.script("privileged_validation_capture.py", 'printf "%s\\n" "$@"\n')
        result = self.run_fragment("capture_helper_outputs")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.run_dir / "helper-outputs.json").read_text().split(),
                         ["--device", "/dev/nbd15", "--vg", "maki_validation_1000_42", "--lv", "data",
                          "--mountpoint", str(self.root / "mnt")])
        self.assertIn("PASS: captured the outputs of the helper's probes", result.stdout)
        self.script("privileged_validation_capture.py", "exit 1\n")
        result = self.run_fragment("capture_helper_outputs")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("DIE: could not capture the helper's probe outputs", result.stdout)

    def test_an_opener_that_never_holds_the_device_stops_the_run(self):
        self.opener('echo "cannot open /dev/nbd15: Permission denied"\nexit 2\n')
        result = self.run_fragment("hold_device_open\necho STARTED")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("DIE: the opener did not start holding /dev/nbd15", result.stdout)
        self.assertIn("Permission denied", result.stderr)
        self.assertNotIn("STARTED", result.stdout)

    # sudo checks its policy with real, effective and saved uid 0, so for
    # that moment the invoking user's `kill -0` on its PID fails with EPERM.
    # In CI's first booted-host run (Debian 12) the wait's first look fell
    # there, before the opener had written that it held the device, and the
    # run stopped although the opener was starting.
    REFUSE_SIGNALS = ('kill() { if [ "$1" = -0 ]; then echo "kill: ($2) - Operation not permitted" >&2; '
                      'return 1; fi; builtin kill "$@"; }\n')
    # The harness's sleep returns at once, so the wait's 200 looks take only
    # as long as their greps (about 0.35 s on the development host, less on
    # CI's runner) and a deadline in seconds says nothing. These tests count
    # the looks instead: the wait sleeps once after each look that found the
    # opener running and its line not yet written.
    COUNT_LOOKS = 'sleep() { echo look >>"$FIXTURE/looks"; command sleep 0.005; }\n'
    # A fixture process ends once the test's directory is gone, also when the
    # fragment stopped before it let the process go: none is left behind.
    UNTIL = ('wait_until() { i=0; while [ -d "$FIXTURE" ] && [ "$i" -lt 2000 ] && ! eval "$1"; do '
             'sleep 0.005; i=$((i + 1)); done; }\n')

    def looks(self):
        path = self.root / "looks"
        return len(path.read_text().splitlines()) if path.exists() else 0

    def test_the_wait_does_not_signal_the_opener_that_sudo_started(self):
        # The opener writes its line only after the wait has looked three
        # times, with every kill -0 refused meanwhile.
        self.opener(self.UNTIL +
                    'wait_until \'[ "$(wc -l <"$FIXTURE/looks" 2>/dev/null || echo 0)" -ge 3 ]\'\n'
                    'echo "  0.000s holding the device open; it shows backend \'maki-1\'"\n'
                    'wait_until \'[ -e "$FIXTURE/release" ]\'\n')
        result = self.run_fragment(self.REFUSE_SIGNALS + self.COUNT_LOOKS + 'hold_device_open\necho HOLDING\n'
                                   'touch "$FIXTURE/release"\nfinish_opener\necho FINISHED')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("HOLDING", result.stdout)
        self.assertIn("FINISHED", result.stdout)
        self.assertNotIn("DIE:", result.stdout)
        self.assertGreaterEqual(self.looks(), 3)

    def test_an_opener_that_exits_before_holding_the_device_ends_the_wait_at_once(self):
        # Without signals the wait still sees the opener go, long before its
        # 200 looks are up.
        self.opener('echo "cannot open /dev/nbd15: No such device or address"\nexit 2\n')
        result = self.run_fragment(self.REFUSE_SIGNALS + self.COUNT_LOOKS + "hold_device_open\necho STARTED")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("DIE: the opener did not start holding /dev/nbd15", result.stdout)
        self.assertIn("No such device or address", result.stderr)
        self.assertNotIn("STARTED", result.stdout)
        self.assertLess(self.looks(), 100)

    def test_a_process_runs_until_it_exits_whoever_owns_it(self):
        # PID 1 belongs to root: a runner user cannot signal it, and it runs.
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        self.addCleanup(child.kill)
        zombie = subprocess.Popen([sys.executable, "-c", "pass"])
        deadline = time.monotonic() + 10
        while (Path(f"/proc/{zombie.pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
               and time.monotonic() < deadline):
            time.sleep(0.01)
        self.addCleanup(zombie.wait)
        script = "".join(f'if process_running {pid}; then echo "{pid} running"; else echo "{pid} gone"; fi\n'
                         for pid in (1, child.pid, zombie.pid, 2 ** 22 + 1))
        result = self.run_fragment(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "1 running", f"{child.pid} running", f"{zombie.pid} gone", f"{2 ** 22 + 1} gone"])
        if os.geteuid() != 0:
            # What the wait cannot rely on.
            self.assertNotEqual(subprocess.run(["bash", "-c", "kill -0 1"], capture_output=True).returncode, 0)

    # Every wait for the opener ends after OPENER_WAIT seconds, in looks
    # 0.1 s apart: here one second, each look 50 ms long. An opener's read
    # on a device whose daemon does not answer returns only once the device
    # is disconnected, and the opener checks its stop file only between reads.
    BOUNDED_WAIT = ('OPENER_WAIT=1\nsleep() { command sleep 0.05; }\n'
                    'die() { printf \'DIE: %s\\n\' "$*"; echo "OPENER ${opener_pid:-none}"; exit 1; }\n')
    HOLDING = 'echo "  0.000s holding the device open; it shows backend \'maki-1\'"\n'
    # cleanup() with nothing left to end but the helper's attachment.
    CLEANUP_STATE = """helper_cleanup_needed=true
mount_active=false
mountpoint=""
cleanup_safe=true
vg_created=false
lv_created=false
pv_created=false
nbd_connection_id=""
duplicate_pid=""
nbdkit_pid=""
runtime_dir=""
runtime_parent_created=false
control_runtime_dir=""
control_runtime_parent_created=false
attach_config_dir=""
work_dir=""
work_root=""
sudo_keeper_pid=""
stop_process_normally() { echo "STOP ${1:-none}"; }
disconnect_test_nbd() { :; }
"""

    def run_cleanup(self, opener):
        # The helper's cleanup disconnects the device, which ends a read
        # that its daemon never answered.
        self.script("maki-attach", 'echo "helper $*"\n'
                    '[ "$1" != cleanup ] || : >"$FIXTURE/disconnected"\n')
        self.opener(self.UNTIL + self.HOLDING + opener)
        return self.run_fragment(self.BOUNDED_WAIT + self.cleanup + self.CLEANUP_STATE +
                                 'hold_device_open\nif cleanup; then echo "CLEANUP 0"; '
                                 'else echo "CLEANUP $?"; fi\necho "OPENER ${opener_pid:-none}"')

    def test_the_wait_for_the_openers_verdict_is_bounded(self):
        self.opener(self.UNTIL + self.HOLDING + "wait_until false\n")
        result = self.run_fragment(self.BOUNDED_WAIT + "hold_device_open\nfinish_opener\necho FINISHED")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("DIE: the opener of /dev/nbd15 did not exit within 1 s", result.stdout)
        # Cleanup still knows that it runs.
        self.assertNotIn("OPENER none", result.stdout)
        self.assertNotIn("FINISHED", result.stdout)

    def test_cleanup_goes_on_to_the_helper_when_the_opener_does_not_let_go(self):
        result = self.run_cleanup("wait_until '[ -e \"$FIXTURE/disconnected\" ]'\n")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("LOG: cleanup warning: the opener of /dev/nbd15 did not exit within 1 s",
                      result.stdout)
        self.assertTrue((self.root / "disconnected").exists())
        # Once the helper had disconnected the device, the opener let go and
        # the rest of the cleanup ran.
        self.assertIn("STOP none", result.stdout)
        self.assertIn("CLEANUP 0", result.stdout)
        self.assertIn("OPENER none", result.stdout)
        self.assertLess(result.stdout.index("did not exit within"), result.stdout.index("STOP"))

    def test_cleanup_preserves_the_backing_while_the_opener_still_runs(self):
        result = self.run_cleanup("wait_until false\n")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((self.root / "disconnected").exists())
        self.assertIn("LOG: cleanup warning: the opener of /dev/nbd15 still runs after the helper's "
                      "cleanup; preserving nbdkit, the backing and the work tree", result.stdout)
        self.assertNotIn("STOP", result.stdout)
        self.assertIn("CLEANUP 1", result.stdout)
        self.assertNotIn("OPENER none", result.stdout)
        self.assertNotIn("command not found", result.stderr)


class ScriptedDevice:
    """A device whose reads follow a script: True serves a block, an int
    fails with that errno, ("bytes", n) returns n bytes."""

    def __init__(self, reads, on_close):
        self.reads = list(reads)
        self.on_close = on_close
        self.closed = False

    def read(self):
        outcome = self.reads.pop(0) if self.reads else True
        if outcome is True:
            return 4096
        if isinstance(outcome, tuple):
            return outcome[1]
        raise OSError(outcome, os.strerror(outcome))

    def close(self):
        self.closed = True
        self.on_close()


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class Opener(unittest.TestCase):
    """privileged_validation_opener.py's verdict on what it saw."""

    @classmethod
    def setUpClass(cls):
        cls.module = load_opener()

    def hold(self, reads, *, shown_at_failure="maki-1", gone_after_close=True, stop_after=None,
             hold_seconds=2.0, initial="maki-1", during_hold="maki-1", linger=0.0):
        """`linger`: how long after the close the device still shows the
        connection, when it goes at all (`gone_after_close`)."""
        state = {"backend": initial, "reads": 0, "closed": None}
        clock = Clock()

        def sleep(seconds):
            # The backend the device shows while it is held after the failure.
            if seconds == hold_seconds:
                state["backend"] = during_hold
            clock.sleep(seconds)
        output = []

        def on_close():
            if gone_after_close:
                state["closed"] = clock.now

        def shown():
            if state["closed"] is not None and clock.now - state["closed"] >= linger:
                state["backend"] = None
            return state["backend"]

        device = ScriptedDevice(reads, on_close)
        original_read = device.read

        def read():
            state["reads"] += 1
            try:
                return original_read()
            except OSError:
                state["backend"] = shown_at_failure
                raise

        device.read = read
        status = self.module.hold(
            device, shown,
            lambda: stop_after is not None and state["reads"] >= stop_after,
            clock=clock, sleep=sleep, say=output.append, hold_seconds=hold_seconds)
        return status, "\n".join(output), device, clock

    def test_an_acknowledged_disconnect_while_held_open_is_the_expected_case(self):
        status, output, device, clock = self.hold([True, True, True, errno.EIO])
        self.assertEqual(status, 0, output)
        self.assertTrue(device.closed)
        self.assertIn("holding the device open; it shows backend 'maki-1'", output)
        self.assertIn("read failed with EIO after 3 served reads: the kernel acknowledged the "
                      "disconnect; the device shows backend 'maki-1'", output)
        self.assertIn("the device shows no connection now that it is closed", output)
        # It held the device for the time it says after the failed read.
        self.assertGreaterEqual(clock.now, 3 * self.module.INTERVAL + 2.0)
        # The close is also given on its caller's clock (CLOCK_MONOTONIC in
        # production), which a stop's journal timestamps are compared with:
        # the time just before the close.
        closing = 3 * self.module.INTERVAL + 2.0
        self.assertIn(f"closing after holding it 2.0 s more at CLOCK_MONOTONIC {closing:.6f} s; "
                      "the device shows backend 'maki-1'", output)
        # The stop-together driver reads that time from this very output.
        spec = importlib.util.spec_from_file_location(
            "stop_together_validation", OPENER.with_name("stop-together-validation.py"))
        driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(driver)
        self.assertEqual(driver.opener_closed(output, 0.0), round(closing, 3))

    def test_late_read_failure_misses_the_disconnect_deadline(self):
        device = mock.Mock()
        device.read.side_effect = [self.module.BLOCK, OSError(errno.EIO, "disconnected")]
        now = [0.0]
        def sleep(_):
            now[0] = 100
        status = self.module.hold(device, lambda: "maki-1", lambda: False,
                                  clock=lambda: now[0], sleep=sleep, say=lambda _: None)
        self.assertEqual(status, 4)
        device.close.assert_called_once()

    def test_attributes_gone_while_held_open_are_refused(self):
        # The kernel would then not have kept the connection's attributes:
        # the detach's wait for its opener was not exercised.
        for case in ({"shown_at_failure": None, "during_hold": None},
                     {"shown_at_failure": "maki-2", "during_hold": "maki-2"},
                     # Gone or another at the failure, shown again at the close.
                     {"shown_at_failure": None}, {"shown_at_failure": "maki-2"},
                     # Shown at the failure, gone before the close.
                     {"during_hold": None}, {"during_hold": "maki-2"}):
            with self.subTest(**case):
                status, output, _, _ = self.hold([True, errno.EIO], **case)
                self.assertEqual(status, 8, output)
                self.assertIn("stopped showing the connection while it was held open", output)

    def test_no_readiness_signal_before_the_first_served_read(self):
        status, output, _, _ = self.hold([errno.EIO])
        self.assertEqual(status, 6)
        self.assertNotIn("holding the device open", output)

    def test_attributes_that_outlive_the_close_are_refused(self):
        status, output, _, clock = self.hold([True, errno.EIO], gone_after_close=False)
        self.assertEqual(status, 5, output)
        self.assertIn("still shows a connection 5 s after the close", output)

    def test_attributes_that_go_within_the_release_window_after_the_close_pass(self):
        # The kernel drops them when the last reference to the device goes,
        # which can be a moment after this opener's close: the opener waits
        # up to five seconds for that, and not longer.
        for linger, expected in ((0.2, 0), (4.9, 0), (5.2, 5)):
            with self.subTest(linger=linger):
                status, output, _, clock = self.hold([True, errno.EIO], linger=linger)
                self.assertEqual(status, expected, output)
                closed = self.module.INTERVAL + 2.0
                if expected == 0:
                    self.assertIn("the device shows no connection now that it is closed", output)
                    self.assertGreaterEqual(clock.now, closed + linger)
                else:
                    self.assertIn("still shows a connection 5 s after the close", output)
                    self.assertLess(clock.now, closed + linger)

    def test_a_failure_before_any_served_read_or_other_than_eio_is_refused(self):
        status, output, device, _ = self.hold([errno.EIO])
        self.assertEqual(status, 6, output)
        self.assertTrue(device.closed)
        # A device that showed no connection when it was opened proves
        # nothing about one, whatever its reads did.
        status, output, device, _ = self.hold([True, True, errno.EIO], initial=None)
        self.assertEqual(status, 6, output)
        self.assertTrue(device.closed)
        status, output, _, _ = self.hold([True, errno.EINVAL])
        self.assertEqual(status, 7, output)
        self.assertIn("reported EINVAL, not EIO", output)

    def test_a_short_read_is_not_a_served_read(self):
        for count in (0, 512):
            with self.subTest(count=count):
                status, output, device, _ = self.hold([True, ("bytes", count), errno.EIO])
                self.assertEqual(status, 9, output)
                self.assertIn(f"refused: a read returned {count} bytes, not 4096", output)
                self.assertTrue(device.closed)

    def test_the_device_reads_one_whole_block_directly(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "device"
            path.write_bytes(bytes(range(256)) * 32)
            try:
                device = self.module.Device(str(path))
            except OSError as error:
                if error.errno == errno.EINVAL:
                    self.skipTest(f"{directory} does not take O_DIRECT")
                raise
            try:
                self.assertEqual(device.read(), 4096)
                self.assertEqual(bytes(device.buffer[:4]), bytes([0, 1, 2, 3]))
            finally:
                device.close()
            path.write_bytes(b"")
            device = self.module.Device(str(path))
            try:
                self.assertEqual(device.read(), 0)
            finally:
                device.close()

    def test_a_stop_request_or_no_disconnect_ends_the_hold_without_a_verdict(self):
        status, output, device, _ = self.hold([], stop_after=2)
        self.assertEqual(status, 3, output)
        self.assertTrue(device.closed)
        status, output, device, clock = self.hold([])
        self.assertEqual(status, 4, output)
        self.assertTrue(device.closed)
        self.assertGreater(clock.now, self.module.DEADLINE)

    def test_the_hold_after_the_disconnect_is_chosen_by_the_caller(self):
        # Several volumes stopping together hold each device longer than
        # the lifecycle's detach does; the default stays two seconds.
        for arguments, seconds in (([], 2.0), (["--hold", "10"], 10.0)):
            with self.subTest(arguments=arguments), \
                    mock.patch.object(self.module, "Device"), \
                    mock.patch.object(self.module, "hold", return_value=0) as hold:
                self.assertEqual(self.module.main(["--device", "/dev/nbd2", "--stop-file",
                                                   "/nonexistent", *arguments]), 0)
                self.assertEqual(hold.call_args.kwargs["hold_seconds"], seconds)
        for value in ("0", "-1", "61", "nan"):
            with self.subTest(hold=value):
                with self.assertRaises(SystemExit), open(os.devnull, "w") as quiet, \
                        mock.patch("sys.stderr", quiet):
                    self.module.main(["--device", "/dev/nbd2", "--stop-file", "/nonexistent",
                                      "--hold", value])

    def test_only_a_canonical_nbd_device_is_opened(self):
        for device in ("/dev/sda", "/dev/nbd256", "/dev/nbd01", "nbd0"):
            with self.subTest(device=device):
                with self.assertRaises(SystemExit) as raised, \
                        open(os.devnull, "w") as quiet, \
                        mock.patch("sys.stderr", quiet):
                    self.module.main(["--device", device, "--stop-file", "/nonexistent"])
                self.assertEqual(raised.exception.code, 2)


def load_capture():
    spec = importlib.util.spec_from_file_location("privileged_validation_capture", CAPTURE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rust_literals(text):
    """The string literals of a span of Rust, in order, decoded."""
    found = []
    for raw, plain in re.findall(r'r#"(.*?)"#|"((?:[^"\\]|\\.)*)"', text, re.S):
        found.append(raw or plain.encode().decode("unicode_escape"))
    return found


def rust_span(name, start, end):
    source = (PRIVILEGED / name).read_text()
    begin = source.index(start)
    return source[begin:source.index(end, begin + len(start))]


class HelperOutputs(unittest.TestCase):
    """privileged_validation_capture.py runs each probe as the helper does:
    the commands are read from the helper's own sources here."""

    @classmethod
    def setUpClass(cls):
        cls.module = load_capture()

    def test_each_command_is_the_helpers(self):
        lvm = self.module.lvm_report(["/dev/nbd15", "/dev/nbd15p1"])
        devices = lvm.index("--devices") + 1
        # `device_list` joins the candidates with commas.
        self.assertEqual(lvm[devices], "/dev/nbd15,/dev/nbd15p1")
        self.assertEqual(lvm[:devices] + lvm[devices + 1:],
                         rust_literals(rust_span("lvm_preflight.rs", "fn report_command(",
                                                 "\n}\n")))
        self.assertEqual(self.module.label_probe("/proc/1/fd/3")[:-1],
                         rust_literals(rust_span("lvm_preflight.rs", 'controlled_command("blkid")',
                                                 "&pinned")))
        self.assertEqual(self.module.filesystem_probe("/dev/vg/lv")[:-1],
                         rust_literals(rust_span("exec.rs", "PlannedStep::VerifyFilesystemIdentity {",
                                                 "verify_filesystem_probe(")))
        self.assertEqual(self.module.uuid_value("/dev/mapper/vg-lv")[:-1],
                         rust_literals(rust_span("exec.rs", "fn blkid_uuid_command(", "\n}\n")))
        self.assertEqual(self.module.mapping_info("vg-lv"),
                         rust_literals(rust_span("recover.rs", "fn controlled_dmsetup(", "\n}\n"))
                         + rust_literals(rust_span("recover.rs", "fn dmsetup_info_command(", "\n}\n"))
                         + ["vg-lv"])
        size = rust_literals(rust_span("exec.rs", 'command::controlled("blockdev")', "\n"))
        self.assertEqual(size, ["blockdev", "--getsize64", "/dev/{vg}/{lv}"])
        self.assertEqual(self.module.lv_size("vg", "lv"), ["blockdev", "--getsize64", "/dev/vg/lv"])

    def test_the_environment_and_limits_are_the_helpers(self):
        pairs = rust_literals(rust_span("command.rs", "pub(crate) fn controlled(", "\n}\n"))
        self.assertEqual(self.module.ENVIRONMENT, dict(zip(pairs[::2], pairs[1::2])))
        policy = rust_span("command.rs", "pub(super) const STEP: Self", "\n}\n")
        self.assertIn("max_output_bytes: 64 * 1024,", policy)
        self.assertEqual(self.module.MAX_OUTPUT, 64 * 1024)
        self.assertIn("timeout: Duration::from_secs(15),", rust_span(
            "command.rs", "pub(super) const PROBE: Self", "};"))
        self.assertEqual(self.module.TIMEOUT, 15)
        probe = [sys.executable, "-c",
                 "import sys; print('out'); sys.stderr.write('x' * 131072); sys.exit(2)"]
        with mock.patch.object(subprocess, "Popen", wraps=subprocess.Popen) as popen:
            result = self.module.run(probe)
        popen.assert_called_once_with(probe, env=self.module.ENVIRONMENT,
                                      stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE)
        self.assertEqual(result, {"argv": probe, "status": 2, "stdout": "out\n",
                                  "stderr": "x" * self.module.MAX_OUTPUT, "truncated": True})

    def test_a_silent_probe_is_stopped_at_the_deadline(self):
        probe = [sys.executable, "-c", "import time; time.sleep(60)"]
        with mock.patch.object(self.module, "TIMEOUT", 0.1):
            result = self.module.run(probe)
        self.assertIn("timed out", result["error"])

    def test_the_attributes_are_the_ones_the_helpers_readers_open(self):
        opened = set()
        for name in ("allocation.rs", "detach.rs", "displaced.rs", "recover.rs", "lvm_preflight.rs",
                     "exec.rs", "probe.rs", "workload_verify.rs", "nbd_kernel.rs"):
            opened |= set(re.findall(r'join\("([a-z_/]+)"\)', (PRIVILEGED / name).read_text()))
        self.assertEqual(set(self.module.ATTRIBUTES) | {"holders", "slaves"}, opened)

    def sysfs(self, root):
        def node(name, **attributes):
            (root / name / "holders").mkdir(parents=True)
            (root / name / "slaves").mkdir()
            for attribute, value in attributes.items():
                path = root / name / attribute.replace("__", "/")
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(value + "\n")
        node("nbd15", dev="43:240", size="1048576", pid="1234", backend=ATTACHMENT)
        node("nbd15p1", dev="43:241", size="2048", partition="1", start="2048")
        node("dm-0", dev="252:0", size="786432", dm__name="vg-data", dm__uuid="LVM-abc")
        node("dm-1", dev="252:1", dm__name="other-data", dm__uuid="LVM-def")
        node("nbd1", dev="43:16")
        node("dm-5", dev="252:5", dm__name="unrelated")
        (root / "nbd15/holders/dm-0").symlink_to("../../dm-0")
        (root / "dm-0/slaves/nbd15").symlink_to("../../nbd15")
        (root / "dm-0/holders/dm-1").symlink_to("../../dm-1")
        (root / "dm-1/slaves/dm-0").symlink_to("../../dm-0")

    def test_the_tree_is_the_devices_nodes_in_the_fuzz_inputs_format(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.sysfs(root)
            self.assertEqual(self.module.tree(root, "nbd15"), [
                "nbd15/", "nbd15/dev=43:240", "nbd15/size=1048576", "nbd15/pid=1234",
                f"nbd15/backend={ATTACHMENT}", "nbd15/holders/", "nbd15/holders/dm-0>dm-0",
                "nbd15/slaves/",
                "nbd15p1/", "nbd15p1/dev=43:241", "nbd15p1/size=2048", "nbd15p1/partition=1",
                "nbd15p1/start=2048", "nbd15p1/holders/", "nbd15p1/slaves/",
                "dm-0/", "dm-0/dev=252:0", "dm-0/size=786432", "dm-0/dm/name=vg-data",
                "dm-0/dm/uuid=LVM-abc", "dm-0/holders/", "dm-0/holders/dm-1>dm-1", "dm-0/slaves/",
                "dm-0/slaves/nbd15>nbd15",
                "dm-1/", "dm-1/dev=252:1", "dm-1/dm/name=other-data", "dm-1/dm/uuid=LVM-def",
                "dm-1/holders/", "dm-1/slaves/", "dm-1/slaves/dm-0>dm-0",
            ])

    def test_a_capture_holds_each_probe_the_tree_and_the_mount_table(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.sysfs(root / "sys")
            device = root / "nbd15"
            device.write_bytes(bytes(4096))
            mountinfo = root / "mountinfo"
            mountinfo.write_text("22 1 0:21 / /proc rw - proc proc rw\n"
                                 "90 22 252:0 / /srv/maki rw,nosuid,nodev - xfs /dev/mapper/vg-data rw\n")
            ran = []

            def execute(argv):
                ran.append(argv)
                return {"argv": argv, "status": 0, "stdout": "", "stderr": "", "truncated": False}
            with mock.patch.object(self.module.os, "open", wraps=os.open) as opened:
                captured = self.module.capture(str(device), "vg", "data", "/srv/maki",
                                               sysfs=root / "sys", mountinfo=mountinfo,
                                               execute=execute)
            self.assertEqual(list(captured["commands"]),
                             ["lvm_report", "pv_label", "filesystem", "dm_info", "lv_size", "blkid_value"])
            label = captured["commands"]["pv_label"]["argv"]
            self.assertRegex(label[-1], rf"^/proc/{os.getpid()}/fd/\d+$")
            # The probe read the device through a descriptor opened for it.
            self.assertEqual(opened.call_args.args[0], str(device))
            lvm = captured["commands"]["lvm_report"]["argv"]
            self.assertEqual(lvm[lvm.index("--devices") + 1], f"{device},/dev/nbd15p1")
            self.assertEqual(captured["commands"]["filesystem"]["argv"][-1], "/dev/vg/data")
            self.assertEqual(captured["commands"]["dm_info"]["argv"][-1], "vg-data")
            self.assertEqual(captured["commands"]["blkid_value"]["argv"][-1], "/dev/mapper/vg-data")
            self.assertTrue(captured["sysfs"].startswith("nbd15/\nnbd15/dev=43:240\n"))
            self.assertEqual(captured["mountinfo"], mountinfo.read_text())
            json.dumps(captured)

    def run_main(self, commands):
        captured = {"device": "/dev/nbd15", "commands": commands}
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(self.module, "capture", return_value=captured), \
                mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            status = self.module.main(["--device", "/dev/nbd15", "--vg", "vg", "--lv", "data",
                                       "--mountpoint", "/srv/maki"])
        # The capture is kept whatever the verdict: it is the evidence.
        self.assertEqual(json.loads(out.getvalue()), captured)
        return status, err.getvalue()

    def test_a_probe_that_did_not_answer_fails_the_capture(self):
        def answered(status=0, truncated=False):
            return {"argv": ["probe"], "status": status, "stdout": "", "stderr": "",
                    "truncated": truncated}

        names = ("lvm_report", "pv_label", "filesystem", "dm_info", "lv_size", "blkid_value")
        status, err = self.run_main({name: answered() for name in names})
        self.assertEqual((status, err), (0, ""))
        # Another probe's nonzero status is evidence, not a failure.
        status, err = self.run_main({**{name: answered() for name in names},
                                     "blkid_value": answered(2)})
        self.assertEqual((status, err), (0, ""))
        for name in names:
            for entry, reason in (({"argv": ["probe"], "error": "timed out"},
                                   "could not be run: timed out"),
                                  (answered(truncated=True), "output was truncated at 65536 bytes"),
                                  (answered(5), "exit status 5")):
                if reason == "exit status 5" and name == "blkid_value":
                    continue
                with self.subTest(name=name, reason=reason):
                    status, err = self.run_main({**{other: answered() for other in names},
                                                 name: entry})
                    self.assertEqual(status, 1)
                    self.assertIn(f"{name}: {reason}", err)

    def test_only_a_canonical_nbd_device_is_captured(self):
        for device in ("/dev/sda", "/dev/nbd256", "/dev/nbd01", "nbd0"):
            with self.subTest(device=device):
                with self.assertRaises(SystemExit) as raised, \
                        open(os.devnull, "w") as quiet, mock.patch("sys.stderr", quiet):
                    self.module.main(["--device", device, "--vg", "vg", "--lv", "lv",
                                      "--mountpoint", "/srv/maki"])
                self.assertEqual(raised.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
