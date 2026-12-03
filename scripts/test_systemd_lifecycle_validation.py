"""Private-unit fixture contracts; these tests never talk to systemd."""

import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch


SCRIPT = Path(__file__).with_name("systemd-lifecycle-validation.py")
SPEC = importlib.util.spec_from_file_location("maki_systemd_fixture", SCRIPT)
fixture = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fixture)
READY_DAEMON = ("daemon-start", "daemon-ready")


class SystemdLifecycleFixtureTests(unittest.TestCase):
    def verify_events(self, mode, events, target_state, *, states=None, resource=False):
        """Run the campaign oracle against a trace without using a service manager."""
        with tempfile.TemporaryDirectory() as temporary:
            case = fixture.Fixture(Path(temporary), Path("/tmp/helper"), mode)
            records = [{"event": name} for name in events]
            if resource:
                (case.directory / "resource").write_text("foreign" if mode == "foreign-resource" else "owned")
            with (patch.object(case, "ctl", return_value=subprocess.CompletedProcess([], 0, "", "")),
                  patch.object(case, "events", return_value=records),
                  patch.object(case, "state", side_effect=lambda which: (states or {}).get(which, target_state)),
                  patch.object(case, "wait", side_effect=lambda condition, label:
                               fixture.require(condition(), "timed out: " + label)),
                  patch.object(fixture.time, "sleep")):
                case.verify(mode)

    def test_recovered_workload_requires_a_live_ready_daemon(self):
        events = (*READY_DAEMON, "attach-start", "cleanup-recover", "cleanup-complete",
                  "daemon-stop", *READY_DAEMON, "attach-start", "attach-ready")
        for mode in ("exit-once", "timeout-once", "kill-once"):
            with self.subTest(mode=mode), self.assertRaisesRegex(AssertionError, "daemon"):
                self.verify_events(mode, (*events, "daemon-stop", "workload-start"), "active")
            with self.subTest(mode=mode), self.assertRaisesRegex(AssertionError, "daemon|timed out"):
                self.verify_events(mode, (*events, "workload-start"), "active", states={"daemon": "inactive"})

    def test_failed_recovery_requires_its_specific_cleanup_event(self):
        for mode, refusal in (("foreign-resource", "foreign-resource-preserved"),
                              ("cleanup-failure", "cleanup-refused")):
            base = (*READY_DAEMON, "attach-start")
            self.verify_events(mode, (*base, "cleanup-recover", refusal), "inactive",
                               states={"recovery": "failed"}, resource=True)
            for suffix in ((), ("cleanup-recover",), (refusal, "cleanup-recover")):
                with self.subTest(mode=mode, suffix=suffix), self.assertRaises(AssertionError):
                    self.verify_events(mode, (*base, *suffix), "inactive",
                                       states={"recovery": "failed"}, resource=True)

    def test_command_name_preserves_dollar_while_arguments_are_escaped(self):
        volume = "mkci_dollar"
        with patch.object(fixture.sys, "executable", "/tmp/python$build"):
            units = fixture.fixture_units(volume, Path("/tmp/dir$build"), Path("/tmp/helper$build"))
        attach = units[fixture.names(volume)["attach"]]
        self.assertIn('ExecStopPost="/tmp/helper$build"', attach)
        self.assertIn('ExecStart="/tmp/python$build"', attach)
        self.assertIn('"/tmp/dir$$build" attach', attach)

    def test_partial_event_fails_both_the_writer_and_final_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            case = fixture.Fixture(Path(temporary), Path("/tmp/helper"), "normal-stop")
            fixture.event(case.directory, "started")
            write = fixture.os.write
            with patch.object(fixture.os, "write", side_effect=lambda fd, line: write(fd, line[:11])):
                with self.assertRaisesRegex(OSError, "short write"):
                    fixture.event(case.directory, "finished")
            self.assertEqual([record["event"] for record in case.events()], ["started"])
            with self.assertRaisesRegex(ValueError, "incomplete final record"):
                case.events(final=True)

    def test_failed_cleanup_trace_requires_live_daemon(self):
        with self.assertRaisesRegex(AssertionError, "daemon"):
            self.verify_events("failed-stop", (
                *READY_DAEMON, "attach-start", "attach-ready", "workload-start",
                "workload-stop", "cleanup-stop", "cleanup-refused", "daemon-stop",
            ), "inactive", states={"attach": "failed"}, resource=True)

    def test_cancelled_start_cannot_stop_daemon_with_resource(self):
        with self.assertRaisesRegex(AssertionError, "daemon"):
            self.verify_events("cancel-start", (
                *READY_DAEMON, "attach-start", "daemon-stop",
            ), "inactive", resource=True)

    def test_failed_or_interrupted_cleanup_preserves_live_daemon(self):
        for mode in ("failed-stop", "timeout-stop", "kill-stop"):
            with self.subTest(mode=mode):
                self.verify_events(mode, (
                    *READY_DAEMON, "attach-start", "attach-ready", "workload-start",
                    "workload-stop", "cleanup-stop", "cleanup-refused",
                ), "inactive", states={"attach": "failed", "daemon": "active"}, resource=True)

    def test_wait_rejects_a_late_success_and_bounds_each_systemctl_probe(self):
        with tempfile.TemporaryDirectory() as temporary:
            case = fixture.Fixture(Path(temporary), Path("/tmp/helper"), "normal-stop")
            now = [0.0]
            budgets = []

            def slow_show(command, **kwargs):
                budgets.append(kwargs["timeout"])
                now[0] += 10
                return subprocess.CompletedProcess(command, 0, "ActiveState=active", "")

            with patch.object(fixture.time, "monotonic", side_effect=lambda: now[0]), \
                    patch.object(subprocess, "run", side_effect=slow_show):
                with self.assertRaisesRegex(AssertionError, "timed out"):
                    case.wait(lambda: all(case.state(unit) == "active" for unit in ("target", "workload")),
                              "both units active", timeout=18)
                case.state("daemon")
            self.assertEqual(budgets, [18, 8, 20])

    def test_fixture_construction_failure_preserves_completed_case_results(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helper = root / "helper"
            helper.touch(mode=0o700)
            output = root / "results"
            first = Mock(volume="mkci_first", events=Mock(return_value=[]))
            with (patch.object(fixture.sys, "argv", ["fixture", "--disposable-host", "--helper-binary",
                                                     str(helper), "--output", str(output)]),
                  patch.object(fixture.os, "geteuid", return_value=0, create=True),
                  patch.object(fixture.sys, "platform", "linux"),
                  patch.object(fixture, "CASES", ("first", "second")),
                  patch.object(fixture, "Fixture", side_effect=[first, ValueError("unit contract changed")])):
                self.assertEqual(fixture.main(), 1)
            previous, failed = fixture.json.loads((output / "results.json").read_text())
            self.assertEqual(previous["status"], "passed")
            self.assertEqual(failed, {"case": "second", "status": "failed", "error": "unit contract changed"})

    def test_corrupt_events_are_reported_even_if_verification_already_failed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "output"
            helper = root / "helper"
            helper.touch(mode=0o700)

            def install(case):
                (case.directory / "events.jsonl").write_text('{"event":\n')

            with (patch.object(fixture.sys, "argv", ["fixture", "--disposable-host", "--helper-binary",
                                                      str(helper), "--output", str(output)]),
                  patch.object(fixture.os, "geteuid", return_value=0, create=True),
                  patch.object(fixture.sys, "platform", "linux"),
                  patch.object(fixture, "CASES", ("normal-stop",)),
                  patch.object(fixture.Fixture, "install", install),
                  patch.object(fixture.Fixture, "verify", side_effect=RuntimeError("verification failed")),
                  patch.object(fixture.Fixture, "diagnostics")):
                self.assertEqual(fixture.main(), 1)
            result, = fixture.json.loads((output / "results.json").read_text())
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["error"], "verification failed")
            self.assertIn("Expecting value", result["events_error"])

    def test_normal_stop_requires_cleanup_before_daemon_stop(self):
        prefix = (*READY_DAEMON, "attach-start", "attach-ready", "workload-start",
                  "workload-stop", "cleanup-stop")
        self.verify_events("normal-stop", (*prefix, "cleanup-complete", "daemon-stop"), "inactive")
        with self.assertRaisesRegex(AssertionError, "daemon stopped before"):
            self.verify_events("normal-stop", (*prefix, "daemon-stop", "cleanup-complete"), "inactive")

    def test_attach_requires_readiness_from_the_running_daemon(self):
        tail = ("attach-ready", "workload-start", "workload-stop", "cleanup-stop", "cleanup-complete", "daemon-stop")
        for prefix in (("attach-start", *READY_DAEMON), ("daemon-start", "attach-start", "daemon-ready"),
                       ("daemon-ready", "attach-start"), (*READY_DAEMON, "daemon-stop", "attach-start")):
            with self.subTest(prefix=prefix), self.assertRaisesRegex(AssertionError, "daemon"):
                self.verify_events("normal-stop", (*prefix, *tail), "inactive")

        first = (*READY_DAEMON, "attach-start", "cleanup-recover", "cleanup-complete", "daemon-stop", "daemon-start")
        retry = ("attach-start", "attach-ready", "workload-start")
        with self.assertRaisesRegex(AssertionError, "daemon"):
            self.verify_events("exit-once", (*first, *retry), "active")
        self.verify_events("exit-once", (*first, "daemon-ready", *retry), "active")

    def test_daemon_outlives_the_attach_units_stop_phase(self):
        # The failed-start hook queues the coordinator and then rolls back an
        # interrupted activation, for which LVM needs the daemon serving.
        failed = (*READY_DAEMON, "attach-start")
        recovered = ("cleanup-recover", "cleanup-complete", *READY_DAEMON,
                     "attach-start", "attach-ready", "workload-start")
        for mode in ("exit-once", "timeout-once", "kill-once"):
            with self.subTest(mode=mode):
                self.verify_events(mode, (*failed, "stop-post-end", "daemon-stop", *recovered), "active")
                with self.assertRaisesRegex(AssertionError, "stop phase"):
                    self.verify_events(mode, (*failed, "daemon-stop", "stop-post-end", *recovered), "active")
        stopped = (*READY_DAEMON, "attach-start", "attach-ready", "workload-start",
                   "workload-stop", "cleanup-stop", "cleanup-complete")
        self.verify_events("normal-stop", (*stopped, "stop-post-end", "daemon-stop"), "inactive")
        with self.assertRaisesRegex(AssertionError, "stop phase"):
            self.verify_events("normal-stop", (*stopped, "daemon-stop", "stop-post-end"), "inactive")

    def test_stop_phase_marker_follows_the_real_hook(self):
        units = fixture.fixture_units("mkci_fixture", Path("/tmp/private"), Path("/tmp/helper"))
        post = [line for line in units[fixture.names("mkci_fixture")["attach"]].splitlines()
                if line.startswith("ExecStopPost=")]
        self.assertEqual(len(post), 2)
        self.assertIn("recover-failed-start --volume mkci_fixture", post[0])
        self.assertTrue(post[1].endswith(' "actor" "/tmp/private" stop-post-end'), post[1])
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "mode").write_text("exit-once")
            self.assertEqual(fixture.actor(directory, "stop-post-end"), 0)
            self.assertEqual([record["event"] for record in
                              fixture.Fixture.events(Mock(directory=directory))], ["stop-post-end"])

    def test_workload_requires_readiness_from_its_own_attachment(self):
        for trace in (
            ("attach-start", "cleanup-recover", "cleanup-complete",
             "attach-start", "workload-start", "attach-ready"),
            ("attach-start", "attach-ready", "cleanup-recover", "cleanup-complete",
             "attach-start", "workload-start"),
        ):
            with self.subTest(trace=trace), self.assertRaisesRegex(AssertionError, "workload.*ready"):
                self.verify_events("exit-once", (*READY_DAEMON, *trace), "active")

    def test_normal_stop_waits_for_the_actual_daemon_shutdown(self):
        with self.assertRaisesRegex(AssertionError, "daemon"):
            self.verify_events("normal-stop", (
                *READY_DAEMON, "attach-start", "attach-ready", "workload-start",
                "workload-stop", "cleanup-stop", "cleanup-complete",
            ), "inactive", states={"daemon": "active"})

    def test_recovery_oracle_accepts_cleanup_before_each_reattach(self):
        self.verify_events("exit-once", (
            *READY_DAEMON, "attach-start", "cleanup-recover", "cleanup-complete",
            "attach-start", "attach-ready", "workload-start",
        ), "active")
        self.verify_events("repeated-failure", (
            *READY_DAEMON, "attach-start", "cleanup-recover", "cleanup-complete",
            "attach-start", "cleanup-recover", "cleanup-complete",
            "attach-start", "cleanup-recover", "cleanup-complete",
        ), "failed")

    def test_recovery_oracle_rejects_reattach_before_cleanup_completion(self):
        for completion in ((), ("cleanup-complete",)):
            with self.subTest(completion=completion):
                with self.assertRaisesRegex(AssertionError, "reattach"):
                    self.verify_events("exit-once", (
                        *READY_DAEMON, "attach-start", "cleanup-recover",
                        "attach-start", "attach-ready", "workload-start",
                        *completion,
                    ), "active")

    def test_recovery_oracle_rejects_stale_cleanup_completion(self):
        with self.assertRaisesRegex(AssertionError, "reattach"):
            self.verify_events("repeated-failure", (
                *READY_DAEMON, "attach-start", "cleanup-recover", "cleanup-complete",
                "attach-start", "cleanup-recover",
                "attach-start", "cleanup-complete",
            ), "failed")

    def test_cancellation_oracle_rejects_unsafe_events(self):
        self.verify_events("cancel-start", (*READY_DAEMON, "attach-start"), "inactive",
                           states={"daemon": "active"}, resource=True)
        for event in ("unsafe-workload-start", "unsafe-cleanup-before-workload-stop"):
            with self.subTest(event=event):
                with self.assertRaisesRegex(AssertionError, "unsafe"):
                    self.verify_events("cancel-start", (*READY_DAEMON, "attach-start", event), "inactive",
                                       states={"daemon": "active"}, resource=True)

    def test_cancellation_waits_for_the_partial_attachment_before_stop(self):
        with tempfile.TemporaryDirectory() as temporary:
            case = fixture.Fixture(Path(temporary), Path("/tmp/helper"), "cancel-start")
            for event in (*READY_DAEMON, "attach-start"):
                fixture.event(case.directory, event)
            resource = case.directory / "resource"

            def wait(condition, label):
                if label == "partial attachment created":
                    self.assertFalse(condition())
                    resource.touch()
                    self.assertFalse(condition())
                    resource.write_bytes(b"owned")
                self.assertTrue(condition())

            def ctl(action, *_args):
                if action == "stop":
                    self.assertEqual(resource.read_bytes(), b"owned")
                return subprocess.CompletedProcess([], 0, "", "")

            with (patch.object(case, "wait", side_effect=wait), patch.object(case, "ctl", side_effect=ctl),
                  patch.object(case, "state", side_effect=lambda unit: "active" if unit == "daemon" else "inactive"),
                  patch.object(fixture.time, "sleep")):
                case.verify("cancel-start")

    def test_cancellation_waits_for_service_stop_jobs_before_checking_safety(self):
        for terminal_state in ("inactive", "failed"):
            with self.subTest(terminal_state=terminal_state), tempfile.TemporaryDirectory() as temporary:
                case = fixture.Fixture(Path(temporary), Path("/tmp/helper"), "cancel-start")
                (case.directory / "resource").write_text("owned")
                records = [{"event": name} for name in (*READY_DAEMON, "attach-start")]
                stopping = iter(("deactivating", terminal_state))

                def state(which):
                    if which in ("target", "recovery", "workload"):
                        return "inactive"
                    if which == "daemon":
                        return "active"
                    result = next(stopping, terminal_state)
                    if result == terminal_state:
                        records.append({"event": "unsafe-workload-start"})
                    return result

                with (patch.object(case, "ctl", return_value=subprocess.CompletedProcess([], 0, "", "")),
                      patch.object(case, "events", return_value=records),
                      patch.object(case, "state", side_effect=state),
                      patch.object(fixture.time, "sleep")):
                    with self.assertRaisesRegex(AssertionError, "unsafe"):
                        case.verify("cancel-start")

    def late_job(self, mode, events, states, job, late_events, *, transitional=(), resource=True):
        """Verify `mode` against a service manager that still has `job`
        queued for the first three looks at its jobs (none if `job` is
        None), and whose units are each in their `transitional` states
        before they settle: only once the job has run, or the last unit has
        settled, do `late_events` appear. A fixed pause would look before."""
        with tempfile.TemporaryDirectory() as temporary:
            case = fixture.Fixture(Path(temporary), Path("/tmp/helper"), mode)
            if resource:
                (case.directory / "resource").write_text("owned")
            records = [{"event": name} for name in events]
            pending = {"looks": 0 if job is None else 3}
            between = {case.units[which]: list(shown) for which, shown in transitional}

            def late():
                records.extend({"event": name} for name in late_events)

            def ctl(action, *arguments, **_kwargs):
                if action == "list-jobs":
                    self.assertIn("--no-legend", arguments)
                    if pending["looks"] == 0:
                        return subprocess.CompletedProcess([], 0, "", "")
                    pending["looks"] -= 1
                    if pending["looks"] == 0:
                        late()
                    return subprocess.CompletedProcess(
                        [], 0, f"123 {case.units[job]} start waiting\n", "")
                if action == "show":
                    unit = arguments[-1]
                    which = next(name for name, value in case.units.items() if value == unit)
                    shown = between.get(unit)
                    state = shown.pop(0) if shown else states[which]
                    if shown is not None and not shown and job is None:
                        del between[unit]
                        if not between:
                            late()
                    return subprocess.CompletedProcess([], 0, f"ActiveState={state}\n", "")
                return subprocess.CompletedProcess([], 0, "", "")

            with (patch.object(case, "ctl", side_effect=ctl),
                  patch.object(case, "events", side_effect=lambda: list(records)),
                  patch.object(fixture.time, "sleep")):
                case.verify(mode)
            return pending

    def test_negative_checks_wait_for_queued_jobs_to_run(self):
        # A job the case forbids, queued but not yet run when the case looks:
        # its actor's event appears only once the job has run, so a check
        # after a fixed pause passes on a loaded host.
        cancelled = {"daemon": "active", "attach": "failed", "recovery": "inactive",
                     "target": "inactive", "workload": "inactive"}
        with self.assertRaisesRegex(AssertionError, "operator cancellation restarted recovery"):
            self.late_job("cancel-start", (*READY_DAEMON, "attach-start"), cancelled,
                          "recovery", ("cleanup-recover",))
        stopped = dict.fromkeys(("daemon", "attach", "recovery", "target", "workload"), "inactive")
        trace = (*READY_DAEMON, "attach-start", "attach-ready", "workload-start", "workload-stop",
                 "cleanup-stop", "cleanup-complete", "stop-post-end", "daemon-stop")
        with self.assertRaisesRegex(AssertionError, "planned stop allowed a new attach"):
            self.late_job("normal-stop", trace, stopped, "attach",
                          (*READY_DAEMON, "attach-start"), resource=False)
        refused = {"daemon": "inactive", "attach": "failed", "recovery": "failed",
                   "target": "inactive", "workload": "inactive"}
        with self.assertRaisesRegex(AssertionError, "failed cleanup allowed a new attach"):
            self.late_job("cleanup-failure", (*READY_DAEMON, "attach-start", "cleanup-recover",
                                              "cleanup-refused"), refused, "attach",
                          (*READY_DAEMON, "attach-start"))
        # Without the late job's events the same runs pass, once its job is gone.
        pending = self.late_job("normal-stop", trace, stopped, "attach", (), resource=False)
        self.assertEqual(pending["looks"], 0)

    def test_negative_checks_wait_for_units_between_states(self):
        # A unit between states (a service waiting to restart shows
        # activating with no job) is not settled; the late events of its
        # job appear while it is.
        cancelled = {"daemon": "active", "attach": "failed", "recovery": "inactive",
                     "target": "inactive", "workload": "inactive"}
        with self.assertRaisesRegex(AssertionError, "operator cancellation restarted recovery"):
            self.late_job("cancel-start", (*READY_DAEMON, "attach-start"), cancelled,
                          None, ("cleanup-recover",),
                          transitional=(("recovery", ["activating"] * 20),))

    def test_negative_checks_require_the_states_the_case_implies(self):
        # After a cancelled start nothing may have started the coordinator
        # or the workload, whatever the events say.
        for which, state in (("recovery", "failed"), ("workload", "active")):
            with self.subTest(which=which):
                cancelled = {"daemon": "active", "attach": "failed", "recovery": "inactive",
                             "target": "inactive", "workload": "inactive", which: state}
                with self.assertRaisesRegex(AssertionError, "cancel"):
                    self.late_job("cancel-start", (*READY_DAEMON, "attach-start"), cancelled,
                                  "recovery", ())

    def test_attach_refuses_to_overwrite_an_existing_resource(self):
        for contents in ("owned", "foreign"):
            with self.subTest(contents=contents), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                (directory / "mode").write_text("normal-stop")
                resource = directory / "resource"
                resource.write_text(contents)
                self.assertNotEqual(fixture.actor(directory, "attach"), 0)
                self.assertEqual(resource.read_text(), contents)
                self.assertIn("unsafe-attach-existing-resource",
                              (directory / "events.jsonl").read_text())

    def test_graph_uses_only_private_instances_and_the_real_hook(self):
        volume = "mkci_fixture123"
        units = fixture.names(volume)
        files = fixture.fixture_units(volume, Path("/tmp/private fixture"), Path("/tmp/real helper"))
        self.assertEqual(set(files), set(units.values()))
        daemon = files[units["daemon"]].splitlines()
        self.assertIn("Type=notify", daemon)
        start = next(line for line in daemon if line.startswith("ExecStart="))
        self.assertIn(start.replace("ExecStart=", "ExecStartPost=") + "-ready", daemon)
        for content in files.values():
            self.assertNotIn("%i", content)
            self.assertNotIn("AssertPathExists=", content)
            self.assertNotIn("network-online.target", content)
            self.assertNotIn("/dev/nbd", content)
            self.assertNotIn("WantedBy=multi-user.target", content)
        attach = files[units["attach"]]
        self.assertIn('ExecStopPost="/tmp/real helper" recover-failed-start --volume mkci_fixture123', attach)
        self.assertIn("StartLimitIntervalSec=300", attach)
        self.assertIn("StartLimitBurst=3", attach)
        self.assertNotIn("PartOf=", files[units["daemon"]])
        stop_commands = [line for line in attach.splitlines() if line.startswith("ExecStop=")]
        self.assertEqual(len(stop_commands), 2)
        self.assertIn("cleanup-stop", stop_commands[0])
        self.assertFalse(stop_commands[0].startswith("ExecStop=-"))
        self.assertEqual(stop_commands[1], fixture.STOP_REQUEST.replace("%i", volume))
        recovery = files[units["recovery"]]
        self.assertIn(f"OnSuccess={units['target']}", recovery)
        self.assertIn(f"After={units['target']} {units['attach']} {units['daemon']}", recovery)
        self.assertIn("StartLimitBurst=3", recovery)

    def test_instance_substitution_preserves_literal_helper_path(self):
        volume = "mkci_fixture"
        units = fixture.fixture_units(volume, Path("/tmp/private"), Path("/tmp/%images/helper"))
        self.assertIn('ExecStopPost="/tmp/%%images/helper" recover-failed-start --volume mkci_fixture',
                      units[fixture.names(volume)["attach"]].splitlines())

    def test_unexpected_hook_or_external_dependency_is_refused(self):
        read_text = Path.read_text
        for replacement in ("OnFailure=foreign.service\n", "ExecStopPost=/bin/false\n"):
            def changed(path, *args, **kwargs):
                text = read_text(path, *args, **kwargs)
                if path.name == "maki-attach@.service":
                    if replacement.startswith("OnFailure"):
                        return text.replace("[Unit]\n", "[Unit]\n" + replacement)
                    return text.replace("ExecStopPost=/usr/bin/maki-attach recover-failed-start --volume %i\n", replacement)
                return text
            with self.subTest(replacement=replacement), patch.object(Path, "read_text", changed):
                with self.assertRaises(ValueError):
                    fixture.fixture_units("mkci_fixture", Path("/tmp/private"), Path("/tmp/helper"))

    def test_fixture_refuses_changed_or_missing_daemon_stop_request(self):
        read_text = Path.read_text
        for replacement in ("", fixture.STOP_REQUEST.replace("--job-mode=fail", "--job-mode=replace"),
                            fixture.STOP_REQUEST.replace("ExecStop=-", "ExecStop=")):
            def changed(path, *args, **kwargs):
                text = read_text(path, *args, **kwargs)
                if path.name == "maki-attach@.service":
                    return text.replace(fixture.STOP_REQUEST, replacement)
                return text
            with self.subTest(replacement=replacement), patch.object(Path, "read_text", changed):
                with self.assertRaisesRegex(ValueError, "cleanup/daemon-stop"):
                    fixture.fixture_units("mkci_fixture", Path("/tmp/private"), Path("/tmp/helper"))

    def test_manual_cleanup_retries_only_after_the_blocker_is_removed(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "mode").write_text("retry-failed-stop")
            self.assertEqual(fixture.actor(directory, "attach"), 0)
            self.assertNotEqual(fixture.actor(directory, "cleanup-stop"), 0)
            self.assertNotEqual(fixture.actor(directory, "cleanup-manual"), 0)
            self.assertTrue((directory / "resource").exists())
            (directory / "allow-cleanup").touch()
            self.assertEqual(fixture.actor(directory, "cleanup-manual"), 0)
            self.assertFalse((directory / "resource").exists())

    def test_instance_and_argument_boundaries(self):
        for volume in ("production", "mkci_../production", "mkci_name.service", "mkci_"):
            with self.assertRaises(ValueError):
                fixture.names(volume)
        self.assertEqual(fixture.unit_argument('a "$b" %i \\'), '"a \\"$$b\\" %%i \\\\"')
        with self.assertRaises(ValueError):
            fixture.unit_argument("path\ninjection")

    def test_simulated_cleanup_preserves_live_workload_foreign_resource_and_failure(self):
        for mode in ("exit-once", "foreign-resource", "cleanup-failure"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                (directory / "mode").write_text(mode)
                self.assertEqual(fixture.actor(directory, "attach"), 1)
                if mode == "exit-once":
                    (directory / "workload-running").touch()
                    self.assertNotEqual(fixture.actor(directory, "cleanup-recover"), 0)
                    self.assertTrue((directory / "resource").exists())
                    (directory / "workload-running").unlink()
                    self.assertEqual(fixture.actor(directory, "cleanup-recover"), 0)
                    self.assertFalse((directory / "resource").exists())
                    self.assertEqual(fixture.actor(directory, "attach"), 0)
                else:
                    self.assertNotEqual(fixture.actor(directory, "cleanup-recover"), 0)
                    self.assertTrue((directory / "resource").exists())

    def test_cleanup_preserves_the_units_as_executed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            case = fixture.Fixture(root, Path("/tmp/helper"), "normal-stop")
            runtime = root / "systemd"
            runtime.mkdir()

            def systemctl(action, *args, **_kwargs):
                if action == "link":
                    source = Path(args[-1])
                    (runtime / source.name).symlink_to(source)
                return subprocess.CompletedProcess([], 0, "ActiveState=inactive", "")

            with patch.object(fixture, "Path", return_value=runtime), patch.object(case, "ctl", systemctl):
                case.install()
                for installed, source in case.linked:
                    self.assertEqual(installed.read_text(), case.files[installed.name])
                case.cleanup()
            for name, original in case.files.items():
                self.assertEqual((case.directory / name).read_text(), original)
                self.assertFalse((runtime / name).is_symlink())
            rewritten = case.directory / "runtime-units" / case.units["attach"]
            self.assertNotIn("ExecStop=", rewritten.read_text())

    def test_install_remembers_link_created_before_systemctl_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            case = fixture.Fixture(root, Path("/tmp/helper"), "normal-stop")
            runtime = root / "runtime"
            runtime.mkdir()

            def partially_link(_verb, _runtime, filename):
                source = Path(filename)
                (runtime / source.name).symlink_to(source)
                raise TimeoutError("reload timed out")

            with patch.object(fixture, "Path", return_value=runtime), patch.object(case, "ctl", partially_link):
                with self.assertRaises(TimeoutError):
                    case.install()
            self.assertEqual(len(case.linked), 1)
            destination, source = case.linked[0]
            self.assertEqual(destination.resolve(), source.resolve())

    def test_cleanup_retries_after_a_partial_unlink_and_failed_final_reload(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            case = fixture.Fixture(root, Path("/tmp/helper"), "normal-stop")
            for name in (case.units["attach"], case.units["recovery"]):
                source = case.directory / name
                source.write_text(case.files[name])
                link = root / name
                link.symlink_to(source)
                case.linked.append((link, source))
            remaining = case.linked[1]
            unlink = Path.unlink

            def fail_second(link):
                if link == remaining[0]:
                    raise PermissionError("interrupted unlink")
                unlink(link)

            ctl = Mock(return_value=subprocess.CompletedProcess([], 0, "ActiveState=inactive", ""))
            with patch.object(case, "ctl", ctl), patch.object(Path, "unlink", fail_second):
                with self.assertRaisesRegex(PermissionError, "interrupted"):
                    case.cleanup()
            self.assertEqual(case.linked, [remaining])

            def fail_reload(*args, **kwargs):
                if not case.linked:
                    raise RuntimeError("reload failed")
                return ctl.return_value

            with patch.object(case, "ctl", fail_reload):
                with self.assertRaisesRegex(RuntimeError, "reload failed"):
                    case.cleanup()
            self.assertFalse(remaining[0].is_symlink())
            ctl.reset_mock()
            with patch.object(case, "ctl", ctl):
                case.cleanup()
                case.cleanup()
            ctl.assert_called_once_with("daemon-reload")

    def test_failed_report_replacement_preserves_completed_case(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "evidence"
            helper = root / "helper"
            helper.touch(mode=0o700)
            replacement = fixture.os.replace
            case = Mock(volume="fixture")
            case.events.return_value = []

            def publish(source, destination):
                if destination.exists():
                    raise OSError("publication failed")
                replacement(source, destination)

            with patch.object(fixture.sys, "argv", ["validation", "--disposable-host", "--helper-binary", str(helper),
                                                    "--output", str(output)]), \
                    patch.object(fixture.os, "geteuid", return_value=0, create=True), \
                    patch.object(fixture.sys, "platform", "linux"), \
                    patch.object(fixture, "CASES", ("first", "second")), \
                    patch.object(fixture, "Fixture", return_value=case), \
                    patch.object(fixture.os, "replace", publish):
                with self.assertRaisesRegex(OSError, "publication failed"):
                    fixture.main()
            results = fixture.json.loads((output / "results.json").read_text())
            self.assertEqual([row["case"] for row in results], ["first"])

    def test_cli_retries_partial_cleanup_before_discarding_fixture(self):
        for persistent in (False, True):
            with self.subTest(persistent=persistent), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                output = root / "evidence"
                helper = root / "helper"
                helper.touch(mode=0o700)
                case = fixture.Fixture(root, helper, "normal-stop")
                for name in (case.units["attach"], case.units["recovery"]):
                    source = case.directory / name
                    source.write_text(case.files[name])
                    link = root / name
                    link.symlink_to(source)
                    case.linked.append((link, source))
                last = case.linked[-1][0]
                attempts = []
                unlink = Path.unlink

                def fail_unlink(path, *args, **kwargs):
                    if path == last:
                        attempts.append(path)
                        if persistent or len(attempts) == 1:
                            raise PermissionError("unit link busy")
                    return unlink(path, *args, **kwargs)

                with (patch.object(fixture.sys, "argv", ["validation", "--disposable-host",
                                  "--helper-binary", str(helper), "--output", str(output)]),
                      patch.object(fixture.sys, "platform", "linux"),
                      patch.object(fixture.os, "geteuid", return_value=0, create=True),
                      patch.object(fixture, "CASES", ("normal-stop",)),
                      patch.object(fixture, "Fixture", return_value=case),
                      patch.object(case, "install"), patch.object(case, "verify"),
                      patch.object(case, "ctl", return_value=subprocess.CompletedProcess(
                          [], 0, "ActiveState=inactive", "")) as ctl,
                      patch.object(Path, "unlink", fail_unlink)):
                    self.assertEqual(fixture.main(), 1)
                result, = fixture.json.loads((output / "results.json").read_text())
                self.assertEqual(result["cleanup_error"], "unit link busy")
                self.assertEqual(len(attempts), 2)
                self.assertEqual(last.is_symlink(), persistent)
                self.assertEqual(result.get("cleanup_retry_error"), "unit link busy" if persistent else None)
                self.assertEqual(sum(call.args[0] == "stop" for call in ctl.call_args_list), 1)

    def test_cleanup_disables_hooks_and_removes_only_its_recorded_links(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            case = fixture.Fixture(root, Path("/tmp/helper"), "normal-stop")
            runtime = root / "runtime"
            runtime.mkdir()
            unrelated = runtime / "unrelated.service"
            unrelated.write_text("preserve")
            for name in (case.units["attach"], case.units["recovery"]):
                source = case.directory / name
                source.write_text(case.files[name])
                destination = runtime / name
                destination.symlink_to(source)
                case.linked.append((destination, source))
            commands = []

            def control(*arguments, **kwargs):
                commands.append(arguments)
                return subprocess.CompletedProcess(arguments, 0, "ActiveState=inactive\n", "")

            owned = case.linked.copy()
            with patch.object(case, "ctl", control):
                case.cleanup()
            self.assertEqual(unrelated.read_text(), "preserve")
            expected = tuple(destination.name for destination, _ in owned)
            self.assertIn(("stop", *expected), commands)
            self.assertFalse(case.linked)
            for destination, source in owned:
                self.assertFalse(destination.exists())
                text = source.read_text()
                self.assertNotIn("OnFailure=", text)
                self.assertNotIn("OnSuccess=", text)
                self.assertNotIn("ExecStopPost=", text)


if __name__ == "__main__":
    unittest.main()
