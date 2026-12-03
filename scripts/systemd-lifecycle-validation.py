#!/usr/bin/env python3
"""Exercise the packaged dependency graph with private simulated resources.

This opt-in test creates randomly named instance units on a disposable systemd
host. The real maki-attach failed-start hook runs; NBD, LVM, mounts, credentials
and application data are never used. It is a service-manager regression, not
storage or deployment qualification.
"""

import argparse
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time
import uuid

try:
    from campaign_io import save_json
except ModuleNotFoundError:
    from scripts.campaign_io import save_json


ROOT = Path(__file__).resolve().parents[1]
SYSTEMCTL = "/usr/bin/systemctl"
CASES = (
    "exit-once", "timeout-once", "kill-once", "cleanup-failure",
    "foreign-resource", "repeated-failure", "normal-stop", "failed-stop",
    "timeout-stop", "kill-stop", "retry-failed-stop", "target-restart",
    "stop-start", "active-recovery", "cancel-start",
)
STOP_REQUEST = ("ExecStop=-/usr/bin/systemctl --no-ask-password --no-block "
                "--job-mode=fail stop maki@%i.service")
# The ActiveStates of a unit that is not between states. A service waiting
# to restart shows activating with no job queued.
SETTLED = ("active", "inactive", "failed")


def require(condition, message):
    # Campaign oracles must remain enabled even with PYTHONOPTIMIZE set.
    if not condition:
        raise AssertionError(message)


def unit_argument(value, *, executable=False):
    value = str(value)
    if any(ord(character) < 32 for character in value):
        raise ValueError("control character in unit argument")
    if not executable:
        value = value.replace("$", "$$")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace(
        "%", "%%") + '"'


def names(volume):
    if not volume.startswith("mkci_") or not volume[5:].isalnum():
        raise ValueError("fixture instances require a private generated name")
    return {
        "daemon": f"maki@{volume}.service",
        "attach": f"maki-attach@{volume}.service",
        "recovery": f"maki-recover@{volume}.service",
        "target": f"maki-workload@{volume}.target",
        "workload": f"maki-fixture-workload@{volume}.service",
    }


def packaged_unit_section(template, volume):
    """Preserve lifecycle relationships; omit actual host/config prerequisites."""
    section = None
    result = ["[Unit]"]
    for line in (ROOT / "packaging/systemd" / template).read_text().splitlines():
        if line.startswith("["):
            section = line
        elif section == "[Unit]" and line and not line.startswith("#"):
            if line.startswith(("AssertPathExists=", "JobTimeoutSec=")):
                continue
            if line in ("After=network-online.target", "Wants=network-online.target"):
                continue
            result.append(line.replace("%i", volume))
    return "\n".join(result) + "\n"


def fixture_units(volume, directory, helper):
    units = names(volume)
    actor_command = " ".join((unit_argument(sys.executable, executable=True),
                              unit_argument(Path(__file__).resolve()), unit_argument("actor"), unit_argument(directory)))
    daemon = packaged_unit_section("maki@.service", volume)
    daemon += ("\n[Service]\nType=notify\nNotifyAccess=main\n"
               "TimeoutStartSec=3\nTimeoutStopSec=3\n"
               f"ExecStart={actor_command} daemon\n"
               # Type=notify runs this after the manager receives READY=1 and
               # completes it before any service ordered After= the daemon.
               f"ExecStartPost={actor_command} daemon-ready\n")
    attach = packaged_unit_section("maki-attach@.service", volume)
    attach += ("\n[Service]\nType=oneshot\nRemainAfterExit=yes\n"
               "TimeoutStartSec=2\nTimeoutStopSec=3\n"
               f"ExecStart={actor_command} attach\n")
    # Replace storage cleanup only. Keep the actual success-dependent stop
    # request, its failure policy and command order from the shipped unit.
    stops = [line for line in (ROOT / "packaging/systemd/maki-attach@.service").read_text().splitlines()
             if line.startswith("ExecStop=")]
    if stops != ["ExecStop=/usr/bin/maki-attach cleanup --volume %i", STOP_REQUEST]:
        raise ValueError("unexpected cleanup/daemon-stop command contract")
    attach += f"ExecStop={actor_command} cleanup-stop\n" + stops[1].replace("%i", volume) + "\n"
    # Exercise the actual packaged hook command, including any future changes.
    hooks = [line for line in (ROOT / "packaging/systemd/maki-attach@.service").read_text().splitlines()
             if line.startswith("ExecStopPost=")]
    if hooks != ["ExecStopPost=/usr/bin/maki-attach recover-failed-start --volume %i"]:
        raise ValueError("unexpected failed-start hook contract")
    attach += hooks[0].replace("%i", volume).replace("/usr/bin/maki-attach", unit_argument(helper, executable=True)) + "\n"
    # After queueing the coordinator the hook still rolls back an interrupted
    # activation, which needs the daemon. Mark the end of the unit's stop
    # phase: no daemon stop may precede it.
    attach += f"ExecStopPost={actor_command} stop-post-end\n"
    recovery = packaged_unit_section("maki-recover@.service", volume)
    recovery += ("JobTimeoutSec=12\n\n[Service]\nType=oneshot\nTimeoutStartSec=3\n"
                 f"ExecStart={actor_command} cleanup-recover\n")
    target = packaged_unit_section("maki-workload@.target", volume)
    # RequiredBy= from the shipped workload drop-in becomes this dependency
    # when installed. No enable operation or boot target is needed here.
    target += f"Requires={units['workload']}\n"
    workload = ("[Unit]\nDescription=Private Maki lifecycle fixture workload\n"
                f"BindsTo={units['attach']}\nAfter={units['attach']}\n"
                f"PartOf={units['target']}\nConflicts={units['recovery']}\n"
                "\n[Service]\nType=simple\nTimeoutStopSec=3\n"
                f"ExecStart={actor_command} workload\n")
    rendered = dict(zip(units.values(), (daemon, attach, recovery, target, workload)))
    relationship_keys = {"After", "Before", "Wants", "Requires", "BindsTo", "PartOf", "Conflicts",
                         "OnSuccess", "OnFailure"}
    for content in rendered.values():
        for line in content.splitlines():
            key, _, value = line.partition("=")
            if key in relationship_keys and not set(value.split()).issubset(rendered):
                raise ValueError("fixture dependency escaped its private unit set")
    return rendered


def event(directory, name, **fields):
    record = {"event": name, "monotonic_ns": time.monotonic_ns(), **fields}
    descriptor = os.open(directory / "events.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        line = (json.dumps(record) + "\n").encode()
        if os.write(descriptor, line) != len(line):
            raise OSError("short write to systemd event log")
    finally:
        os.close(descriptor)


def actor(directory, action):
    mode = (directory / "mode").read_text().strip()
    resource = directory / "resource"
    workload = directory / "workload-running"
    if action in ("daemon-ready", "stop-post-end"):
        event(directory, action)
        return 0
    if action == "attach":
        attempts = directory / "attempts"
        attempt = int(attempts.read_text()) + 1 if attempts.exists() else 1
        attempts.write_text(str(attempt))
        event(directory, "attach-start", attempt=attempt)
        try:
            with resource.open("x") as handle:
                handle.write("foreign" if mode == "foreign-resource" else "owned")
        except FileExistsError:
            event(directory, "unsafe-attach-existing-resource")
            return 44
        if mode == "repeated-failure" or (attempt == 1 and mode in
                ("exit-once", "cleanup-failure", "foreign-resource")):
            return 1
        if attempt == 1 and mode in ("timeout-once", "cancel-start"):
            time.sleep(60)
            return 1
        if attempt == 1 and mode == "kill-once":
            os.kill(os.getpid(), signal.SIGKILL)
        event(directory, "attach-ready", attempt=attempt)
        return 0
    if action in ("cleanup-stop", "cleanup-recover", "cleanup-manual"):
        event(directory, action)
        if workload.exists():
            event(directory, "unsafe-cleanup-before-workload-stop")
            return 40
        if resource.exists() and resource.read_text() != "owned":
            event(directory, "foreign-resource-preserved")
            return 41
        if action == "cleanup-stop" and mode == "timeout-stop":
            time.sleep(60)
            return 42
        if action == "cleanup-stop" and mode == "kill-stop":
            os.kill(os.getpid(), signal.SIGKILL)
        if ((action == "cleanup-recover" and mode == "cleanup-failure")
                or (action == "cleanup-stop" and mode == "failed-stop")
                or (mode == "retry-failed-stop" and not (directory / "allow-cleanup").exists())):
            event(directory, "cleanup-refused")
            return 42
        resource.unlink(missing_ok=True)
        event(directory, "cleanup-complete")
        return 0
    if action in ("daemon", "workload"):
        def stop(_number, _frame):
            if action == "workload":
                workload.unlink(missing_ok=True)
            event(directory, action + "-stop")
            raise SystemExit(0)

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        if action == "workload":
            if not resource.exists() or resource.read_text() != "owned":
                event(directory, "unsafe-workload-start")
                return 43
            workload.write_text("running")
        event(directory, action + "-start")
        if action == "daemon":
            destination = os.environ["NOTIFY_SOCKET"]
            if destination.startswith("@"):
                destination = "\0" + destination[1:]
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
                notify.sendto(b"READY=1", destination)
        while True:
            signal.pause()
    raise ValueError("unknown fixture actor")


class Fixture:
    def __init__(self, output, helper, mode):
        self.directory = output / mode
        self.directory.mkdir(mode=0o700)
        (self.directory / "mode").write_text(mode)
        self.volume = "mkci_" + uuid.uuid4().hex
        self.units = names(self.volume)
        self.files = fixture_units(self.volume, self.directory, helper)
        self.linked = []
        self.reload_pending = False
        self.wait_deadline = None

    def ctl(self, *arguments, check=True, timeout=20):
        if self.wait_deadline is not None:
            timeout = min(timeout, self.wait_deadline - time.monotonic())
            if timeout <= 0:
                raise AssertionError("timed out waiting for unit state")
        result = subprocess.run([SYSTEMCTL, "--no-ask-password", *arguments],
                                capture_output=True, text=True, timeout=timeout)
        if check and result.returncode:
            raise RuntimeError(f"systemctl {arguments[0]} failed: {result.stderr[-2000:]}")
        return result

    def state(self, which):
        output = self.ctl("show", "--property=ActiveState", self.units[which]).stdout
        return output.strip().removeprefix("ActiveState=")

    def events(self, *, final=False):
        path = self.directory / "events.jsonl"
        if not path.exists():
            return []
        text = path.read_text()
        if final and text and not text.endswith("\n"):
            raise ValueError("incomplete final record in systemd event log")
        return [json.loads(line) for line in text.splitlines(keepends=True) if line.endswith("\n")]

    def count(self, name):
        return sum(record["event"] == name for record in self.events())

    def wait(self, condition, label, timeout=18):
        self.wait_deadline = time.monotonic() + timeout
        try:
            while time.monotonic() < self.wait_deadline:
                ready = condition()
                remaining = self.wait_deadline - time.monotonic()
                if remaining <= 0:
                    break
                if ready:
                    return
                time.sleep(min(0.1, remaining))
        finally:
            self.wait_deadline = None
        raise AssertionError(f"timed out: {label}")

    def quiescent(self):
        """Whether systemd has nothing left to do for the fixture's units:
        every unit settled, and no job queued or running for any of them,
        the same before and after the look at the jobs.

        systemd queues a job a unit's state change triggers (OnFailure=,
        OnSuccess=, a conflict) in the change itself, and a oneshot or
        notify start job ends only after the actor has written its event,
        so once this holds no event is still to come but a simple
        service's start, which its ActiveState shows."""
        before = {which: self.state(which) for which in self.units}
        if any(state not in SETTLED for state in before.values()):
            return False
        units = set(self.units.values())
        jobs = self.ctl("list-jobs", "--no-legend", *sorted(units)).stdout
        if any(units.intersection(line.split()) for line in jobs.splitlines()):
            return False
        return {which: self.state(which) for which in self.units} == before

    def settle(self, label):
        """Wait until quiescent: a negative check made after a fixed pause
        passes while a forbidden job is still queued or starting."""
        self.wait(self.quiescent, label)

    def install(self):
        # Keep the units as executed alongside the case evidence. Only runtime
        # copies are rewritten to disable automatic transitions during cleanup.
        runtime_units = self.directory / "runtime-units"
        runtime_units.mkdir(mode=0o700)
        for name, content in self.files.items():
            destination = Path("/run/systemd/system") / name
            if destination.exists() or destination.is_symlink():
                raise RuntimeError("generated fixture instance already exists")
            evidence = self.directory / name
            evidence.write_text(content)
            evidence.chmod(0o600)
            source = runtime_units / name
            source.write_text(content)
            source.chmod(0o600)
            try:
                self.ctl("link", "--runtime", str(source))
            finally:
                # systemctl can create the link and then fail during reload.
                installed = destination.is_symlink() and destination.resolve() == source.resolve()
                if installed:
                    self.linked.append((destination, source))
            if not installed:
                raise RuntimeError("systemctl did not install the expected fixture link")
        self.ctl("daemon-reload")

    def cleanup(self):
        if self.linked and not self.reload_pending:
            self.stop_units()
            self.reload_pending = True
        while self.linked:
            destination, source = self.linked[0]
            if not destination.is_symlink() or destination.resolve() != source.resolve():
                raise RuntimeError("fixture link identity changed; refusing removal")
            destination.unlink()
            self.linked.pop(0)
        if self.reload_pending:
            self.ctl("daemon-reload")
            self.reload_pending = False

    def stop_units(self):
        # Remove automatic transitions before stopping these exact instances.
        # Otherwise a still-running failure scenario could restart itself while
        # the test removes its files. Nothing outside this owned list is touched.
        for _, source in self.linked:
            content = source.read_text()
            lines = [line for line in content.splitlines()
                     if not line.startswith(("OnSuccess=", "OnFailure=", "ExecStopPost=", "ExecStop="))]
            source.write_text("\n".join(lines) + "\n")
        self.ctl("daemon-reload")
        installed = [destination.name for destination, _ in self.linked]
        result = self.ctl("stop", *installed, check=False)
        remaining = [name for name in self.units if self.units[name] in installed
                     and self.state(name) not in ("inactive", "failed")]
        if remaining:
            raise RuntimeError(f"fixture units did not stop: {remaining}; {result.stderr[-1000:]}")
        self.ctl("reset-failed", *installed, check=False)

    def diagnostics(self):
        status = self.ctl("show", "--property=ActiveState", "--property=Result",
                          "--property=ExecMainCode", "--property=ExecMainStatus",
                          *self.units.values(), check=False)
        (self.directory / "unit-states.txt").write_text(status.stdout[-16000:])
        command = ["/usr/bin/journalctl", "--no-pager", "--lines=120"]
        for unit in self.units.values():
            command += ["--unit", unit]
        journal = subprocess.run(command, capture_output=True, text=True, timeout=10)
        (self.directory / "journal.txt").write_text(journal.stdout[-32000:])

    def stop_normally(self):
        self.ctl("stop", self.units["target"], check=False)
        # An accepted target stop is not proof that the later stop request was
        # accepted, or that asynchronous daemon shutdown has completed.
        self.wait(lambda: all(self.state(which) == "inactive"
                              for which in ("target", "workload", "attach", "daemon")),
                  "lifecycle including daemon stopped")
        require(not (self.directory / "resource").exists(), "normal stop did not clean up")

    def manual_cleanup(self):
        return subprocess.run([sys.executable, str(Path(__file__).resolve()), "actor",
                               str(self.directory), "cleanup-manual"], timeout=10)

    def verify(self, mode):
        self.ctl("start", "--no-block", self.units["target"])
        if mode == "cancel-start":
            resource = self.directory / "resource"
            self.wait(lambda: self.count("attach-start") == 1 and resource.is_file()
                      and resource.read_bytes() == b"owned", "partial attachment created")
            self.ctl("stop", self.units["target"])
            # A cancelled start skips ExecStop. Its partial attachment is not
            # evidence that shutting down the still-healthy daemon is safe.
            self.wait(lambda: self.state("attach") in ("inactive", "failed"),
                      "cancelled attach stopped")
            self.settle("units settled after the cancelled start")
            require(self.state("daemon") == "active", "cancelled start stopped daemon")
            require(self.state("recovery") == "inactive", "operator cancellation started recovery")
            require(self.state("workload") != "active", "cancelled start left a workload")
            require((self.directory / "resource").exists(), "cancelled start lost recovery state")
            require(self.count("cleanup-recover") == 0, "operator cancellation restarted recovery")
            require(self.count("attach-start") == 1, "cancelled start was retried")
            require(self.count("workload-start") == 0, "cancelled start ran a workload")
            require(self.state("target") == "inactive", "cancelled target did not stop")
        elif mode in ("exit-once", "timeout-once", "kill-once"):
            self.wait(lambda: self.count("attach-ready") == 1 and self.count("workload-start") == 1
                      and self.state("target") == "active", "failed target start recovered")
            require(self.state("daemon") == "active", "recovered workload lost its daemon")
            require(self.count("attach-start") == 2, "unexpected attach attempt count")
            require(self.count("cleanup-recover") == 1, "failed start did not recover exactly once")
        elif mode in ("cleanup-failure", "foreign-resource"):
            self.wait(lambda: self.state("recovery") == "failed", "coordinator refusal")
            events = [record["event"] for record in self.events()]
            refusal = "foreign-resource-preserved" if mode == "foreign-resource" else "cleanup-refused"
            require(events.count("cleanup-recover") == 1 and
                    refusal in events[events.index("cleanup-recover") + 1:],
                    "recovery did not reject cleanup for the expected reason")
            self.settle("units settled after the refused cleanup")
            require(self.state("workload") != "active", "failed cleanup left a workload")
            require(self.count("attach-start") == 1, "failed cleanup allowed a new attach")
            require(self.count("workload-start") == 0, "failed cleanup started the workload")
            resource = self.directory / "resource"
            require(resource.exists(), "refused resource was discarded")
            expected = "foreign" if mode == "foreign-resource" else "owned"
            require(resource.read_text() == expected, "refused resource was replaced")
            require(self.state("target") != "active", "refused cleanup activated target")
        elif mode == "repeated-failure":
            self.wait(lambda: self.count("attach-start") >= 3, "bounded retry attempts")
            self.settle("retry loop settled")
            count = self.count("attach-start")
            require(count == 3, f"start limit failed: {count} attempts")
            recoveries = self.count("cleanup-recover")
            require(recoveries <= 3, "coordinator start limit failed")
            # Look again: a loop that was still going would have gone on.
            self.settle("retry loop still settled")
            require(self.count("cleanup-recover") == recoveries, "recovery loop did not settle")
            require(self.count("attach-start") == 3, "attachment retry loop did not settle")
            require(self.state("workload") != "active", "failed attach left a workload")
            require(self.count("workload-start") == 0, "failed attach started the workload")
            require(self.state("target") != "active", "failed attach activated target")
        else:
            self.wait(lambda: self.count("workload-start") == 1, "workload start")
            self.ctl("start", self.units["target"], self.units["attach"])
            require(self.count("attach-start") == 1, "duplicate start reran attachment")
            if mode in ("failed-stop", "timeout-stop", "kill-stop", "retry-failed-stop"):
                self.ctl("stop", self.units["target"], check=False)
                self.wait(lambda: self.state("attach") == "failed", "failed cleanup reported")
                self.settle("units settled after the failed cleanup")
                require(self.state("daemon") == "active", "failed cleanup stopped daemon")
                require(self.state("attach") == "failed", "failed stop was not reported")
                require((self.directory / "resource").exists(), "failed stop lost recovery state")
                require(self.state("target") == "inactive", "failed stop left target active")
                require(self.state("workload") == "inactive", "failed stop left workload active")
                if mode == "retry-failed-stop":
                    require(self.manual_cleanup().returncode != 0, "blocked manual cleanup succeeded")
                    require(self.state("daemon") == "active", "refused manual cleanup stopped daemon")
                    require((self.directory / "resource").exists(), "refused manual cleanup lost state")
                    (self.directory / "allow-cleanup").touch()
                    require(self.manual_cleanup().returncode == 0, "released manual cleanup failed")
                    require(not (self.directory / "resource").exists(), "manual cleanup left resource")
                    self.ctl("stop", self.units["daemon"])
                    self.wait(lambda: self.state("daemon") == "inactive", "explicit daemon stop")
            elif mode in ("target-restart", "stop-start", "active-recovery"):
                if mode == "stop-start":
                    self.stop_normally()
                    self.ctl("start", self.units["target"])
                elif mode == "target-restart":
                    self.ctl("restart", self.units["target"])
                else:
                    self.ctl("start", self.units["recovery"])
                self.wait(lambda: self.count("workload-start") == 2
                          and self.state("target") == "active", "second workload start")
                require(self.count("attach-start") == 2, "restart did not reattach exactly once")
                require(self.state("attach") == "active", "restart marked attachment failed")
                require(self.state("daemon") == "active", "restart stopped daemon")
                expected_daemon_starts = 1 if mode == "target-restart" else 2
                require(self.count("daemon-start") == expected_daemon_starts,
                        "unexpected daemon restart; only a completed stop/start reloads it")
                require(self.count("daemon-stop") == expected_daemon_starts - 1,
                        "target restart interrupted the daemon")
                self.stop_normally()
            else:
                self.stop_normally()
            self.settle("units settled after the stop")
            for which in ("target", "workload", "attach", "recovery"):
                require(self.state(which) != "active", f"the stop left {which} running")
            expected_recoveries = 1 if mode == "active-recovery" else 0
            require(self.count("cleanup-recover") == expected_recoveries, "unexpected recovery count")
            expected_cycles = 2 if mode in ("target-restart", "stop-start", "active-recovery") else 1
            require(self.count("attach-start") == expected_cycles, "planned stop allowed a new attach")
            require(self.count("workload-stop") == expected_cycles, "planned stop did not quiesce workload")
        daemon = "stopped"
        attachment = "absent"
        daemon_stopped_since_attach = False
        for record in self.events():
            name = record["event"]
            require(not name.startswith("unsafe-"), "unsafe ordering in simulated lifecycle")
            if name == "daemon-start":
                daemon = "starting"
            elif name == "daemon-ready":
                require(daemon == "starting", "daemon became ready outside a start")
                daemon = "ready"
            elif name == "attach-start":
                require(daemon == "ready", "attachment began before its daemon was ready")
                require(attachment == "absent", "reattach began before previous cleanup completed")
                attachment = "starting"
                daemon_stopped_since_attach = False
            elif name == "attach-ready":
                require(attachment == "starting", "attachment became ready outside a start attempt")
                attachment = "ready"
            elif name == "workload-start":
                require(daemon == "ready", "workload started without a ready daemon")
                require(attachment == "ready", "workload started before its attachment was ready")
            elif name == "cleanup-complete":
                attachment = "absent"
            elif name == "stop-post-end":
                # The coordinator's daemon stop is ordered after the attach
                # unit's stop job, which ends after its last ExecStopPost.
                require(not daemon_stopped_since_attach,
                        "daemon stopped before the attach unit's stop phase ended")
            elif name == "daemon-stop":
                daemon = "stopped"
                daemon_stopped_since_attach = True
                if mode in ("normal-stop", "failed-stop", "timeout-stop", "kill-stop",
                            "retry-failed-stop", "target-restart", "stop-start", "active-recovery", "cancel-start"):
                    require(attachment == "absent", "daemon stopped before successful cleanup")


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "actor":
        return actor(Path(sys.argv[2]), sys.argv[3])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-host", action="store_true", required=True,
                        help="acknowledge that this is an isolated systemd test host")
    parser.add_argument("--helper-binary", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:
        parser.error("the service-manager fixture requires Linux and root on a disposable host")
    helper = arguments.helper_binary.resolve(strict=True)
    if not helper.is_file() or not os.access(helper, os.X_OK):
        parser.error("helper binary must be an executable file")
    output = arguments.output.absolute()
    output.mkdir(mode=0o700)
    results = []
    for mode in CASES:
        result = {"case": mode, "status": "failed"}
        results.append(result)
        try:
            fixture = Fixture(output, helper, mode)
        except Exception as error:
            result["error"] = str(error)
            save_json(output / "results.json", results)
            print(f"FAIL {mode}: {error}", flush=True)
            return 1
        result["volume"] = fixture.volume
        try:
            fixture.install()
            fixture.verify(mode)
            result["status"] = "passed"
        except Exception as error:
            result["error"] = str(error)
            print(f"FAIL {mode}: {error}", flush=True)
            try:
                fixture.diagnostics()
            except Exception as diagnostic_error:
                result["diagnostic_error"] = str(diagnostic_error)
        finally:
            try:
                fixture.cleanup()
            except Exception as error:
                result["status"] = "failed"
                result["cleanup_error"] = str(error)
                if fixture.reload_pending:
                    # Stopping succeeded. Retry the remaining links and final reload once.
                    try:
                        fixture.cleanup()
                    except Exception as retry_error:
                        result["cleanup_retry_error"] = str(retry_error)
            try:
                result["events"] = fixture.events(final=True)
            except (OSError, ValueError) as error:
                result["status"] = "failed"
                result["events_error"] = str(error)
            save_json(output / "results.json", results)
        print(f"{result['status'].upper()} {mode}", flush=True)
        if result["status"] != "passed":
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
