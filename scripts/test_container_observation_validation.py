"""What the container observation reports must come from the disk, not from
the tool: its settings, its look at files and copies, its reading of strace
and its load generator."""
import argparse
import os
import pathlib
import signal
import tempfile
import time
import tomllib
import unittest
from unittest import mock

from scripts import fixtures

SCRIPT = pathlib.Path(__file__).with_name("container-observation.py")
observation = fixtures.load_script(SCRIPT, "container_observation")
PAGE = observation.PAGE


class SettingsTests(unittest.TestCase):
    def test_a_case_names_its_layout_and_settings(self):
        case = "oblivious:batch_pages=16,write_interval_ms=100,write_buffer_bytes=1MiB"
        self.assertEqual(
            tomllib.loads(observation.settings(case)),
            {"backing": {"container": {
                "layout": "oblivious", "batch_pages": 16,
                "write_interval_ms": 100, "write_buffer_bytes": "1MiB"}}})
        self.assertEqual(observation.settings("sealed"), "")

    def test_a_volume_is_filled_without_its_pace(self):
        case = "oblivious:batch_pages=16,write_interval_ms=100,batches_per_interval=2"
        self.assertEqual(observation.unpaced(case), "oblivious:batch_pages=16")
        self.assertEqual(observation.unpaced("fixed"), "fixed")
        self.assertEqual(observation.unpaced("sealed"), "sealed")

    def test_the_whole_configuration_is_valid_toml(self):
        text = observation.configuration(
            pathlib.Path("/v"), observation.SMALL, "write-oblivious:batch_pages=8")
        parsed = tomllib.loads(text)
        self.assertEqual(parsed["backing"]["root"], "/v/volume")
        self.assertEqual(parsed["backing"]["container"]["batch_pages"], 8)
        self.assertEqual(parsed["control"]["socket"], "/v/control.sock")


class CopyTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)

    def test_one_copy_shows_holes_zeros_and_bytes(self):
        (self.root / "random").write_bytes(os.urandom(64 * PAGE))
        with open(self.root / "sparse", "wb") as file:
            file.truncate(1 << 20)
            file.seek(512 << 10)
            file.write(b"\x01" * PAGE)
        seen = observation.look(self.root)
        self.assertEqual(seen["files"], 2)
        self.assertEqual(seen["bytes"], (1 << 20) + 64 * PAGE)
        self.assertEqual(seen["zero_pages"], 255)
        self.assertLess(seen["bits_per_byte"], 7)
        # A filesystem may allocate more than the one page that was written.
        self.assertGreater(seen["bytes_in_holes"], 512 << 10)
        self.assertLess(seen["bytes_in_holes"], 1 << 20)
        self.assertLess(seen["allocated"], seen["bytes"])

    def test_random_bytes_look_random(self):
        (self.root / "container").write_bytes(os.urandom(4 << 20))
        seen = observation.look(self.root)
        self.assertGreater(seen["bits_per_byte"], 7.9999)
        self.assertEqual((seen["bytes_in_holes"], seen["zero_pages"]), (0, 0))

    def test_two_copies_show_the_pages_that_differ(self):
        before = {"a": bytes(8 * PAGE), "b": bytes(PAGE)}
        after = dict(before, a=bytearray(before["a"]), c=b"\x01" * (2 * PAGE))
        for page in (1, 2, 5):
            after["a"][page * PAGE] = 1
        after["a"] = bytes(after["a"])
        self.assertEqual(
            observation.changed_pages(before, after),
            [("a", 1), ("a", 2), ("a", 5), ("c", 0), ("c", 1)])
        self.assertEqual(
            observation.runs([("a", 1), ("a", 2), ("a", 5), ("c", 0), ("c", 1)]), 3)
        # A file that is gone, or that became shorter, changed there.
        self.assertEqual(
            observation.changed_pages(before, {"a": bytes(7 * PAGE)}),
            [("a", 7), ("b", 0)])


class TraceTests(unittest.TestCase):
    FILE = "/v/volume/container"

    def test_calls_are_read_from_strace(self):
        lines = [
            f'7 10.000100 pwrite64(12<{self.FILE}>, ""..., 135168, 4096) = 135168 <0.000020>',
            f"7 10.000200 fdatasync(12<{self.FILE}> <unfinished ...>",
            f'8 10.000300 pread64(12<{self.FILE}>, ""..., 8192, 0) = 8192 <0.000010>',
            "7 10.000400 <... fdatasync resumed>) = 0 <0.000250>",
            '8 10.000500 read(5</v/volume/other>, ""..., 100) = 100 <0.000010>',
            '8 10.000600 write(1<socket:[12]>, ""..., 100) = 100 <0.000010>',
            f'8 10.000700 pread64(12<{self.FILE}>,  <unfinished ...>',
            '8 10.000800 <... pread64 resumed>""..., 4096, 8192) = 4096 <0.000120>',
            f"8 10.000900 fadvise64(12<{self.FILE}>, 8192, 4096, POSIX_FADV_WILLNEED) = 0 <0.000001>",
        ]
        self.assertEqual(observation.calls(lines, self.FILE, 0, 99), [
            (10.0001, "W", 135168, 4096, 0.00002), (10.0002, "S", 0, 0, 0.00025),
            (10.0003, "R", 8192, 0, 0.00001), (10.0007, "R", 4096, 8192, 0.00012),
            (10.0009, "H", 4096, 8192, 0.000001)])

    def test_a_call_that_is_not_understood_is_refused(self):
        for line in (
                f'7 1.0 pwrite64(12<{self.FILE}>, ""..., 4096, 0) = 512 <0.1>',
                f'7 1.0 pwrite64(12<{self.FILE}>, ""..., 4096, 0) = -1 EIO (Input/output error) <0.1>',
                f"7 1.0 fallocate(12<{self.FILE}>, 0, 0, 4096) = 0 <0.1>",
                f"7 1.0 fdatasync(12<{self.FILE}>) = -1 EIO (Input/output error) <0.1>",
                f"7 1.0 mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED, 12<{self.FILE}>, 0) = 0x7f <0.1>",
                f"7 1.0 copy_file_range(5</v/a>, NULL, 12<{self.FILE}>, NULL, 4096, 0) = 4096 <0.1>",
                # What had not returned when the trace ended.
                f"7 1.0 fdatasync(12<{self.FILE}> <unfinished ...>",
                f"7 1.0 fdatasync(12<{self.FILE}> <detached ...>",
                # Reads and writes that strace does not see.
                "7 1.0 io_uring_setup(8, {flags=0}) = 5<anon_inode:[io_uring]> <0.1>"):
            with self.subTest(line), self.assertRaises(ValueError):
                observation.calls([line], self.FILE, 0, 99)
        # An attach may do what a beat must not.
        line = f"7 1.0 fallocate(12<{self.FILE}>, 0, 0, 4096) = 0 <0.1>"
        self.assertEqual(observation.calls([line], self.FILE, 1.5, 99), [])
        self.assertEqual(observation.calls([line], self.FILE, 0, 0.5), [])

    BEAT = (("W", 135168), ("S", 0), ("W", 4096), ("W", 4096), ("S", 0),
            ("R", 16384), ("R", 4096))

    def trace(self, beats, beat=BEAT):
        """Beats at these times. Each of their calls takes half a millisecond."""
        return [(at + i / 1000, kind, size, i, 0.0005)
                for at in beats for i, (kind, size) in enumerate(beat)]

    def test_a_beat_goes_from_its_batches_to_the_last_read_after_its_roots(self):
        # The trace itself may begin and end within a beat.
        trace = self.trace(k / 10 for k in range(8))[3:-2]
        beats = observation.beats(trace)
        self.assertEqual([round(b[0][0], 3) for b in beats], [0.2, 0.3, 0.4, 0.5, 0.6])
        trace = self.trace(k / 10 for k in range(8))
        seen = observation.describe(trace, 100, 0.25, 0.55)
        self.assertEqual(seen["beats"], 3)
        self.assertEqual(seen["shapes"], {"W33 S W1 W1 S R4 R1": 3})
        self.assertEqual(seen["missed"], 0)
        self.assertEqual(seen["ms_between_beats"]["median"], 100)
        self.assertEqual(seen["ms_of_a_beat"]["median"], 6.5)
        self.assertEqual(seen["bytes_a_beat"], {"written": 143360, "read": 20480})

    def test_beats_that_are_missed_count_wherever_they_are(self):
        for absent, missed in (({4}, 1), ({4, 5}, 2), ({3, 6}, 2), ({2}, 1), ({7}, 1)):
            trace = self.trace(k / 10 for k in range(10) if k not in absent)
            with self.subTest(absent):
                seen = observation.describe(trace, 100, 0.25, 0.75)
                self.assertEqual(seen["missed"], missed)

    def test_a_trace_that_does_not_cover_its_time_is_refused(self):
        """A daemon that stopped writing after some seconds is not one that
        missed nothing."""
        for beats in (range(5), range(4, 10)):
            trace = self.trace(k / 10 for k in beats)
            with self.subTest(beats), self.assertRaises(ValueError):
                observation.describe(trace, 100, 0.25, 0.75)
        # Nor is one whose calls no longer look like beats.
        trace = self.trace(k / 10 for k in range(5)) + self.trace(
            (k / 10 for k in range(5, 10)), self.BEAT[:1])
        with self.assertRaises(ValueError):
            observation.describe(trace, 100, 0.25, 0.75)

    def test_a_different_beat_shows(self):
        trace = self.trace(k / 10 for k in range(5)) + self.trace(
            [0.5], (*self.BEAT, ("R", 4096))) + self.trace([0.6, 0.7, 0.8])
        seen = observation.describe(trace, 100, 0.15, 0.65)
        self.assertEqual(seen["shapes"], {
            "W33 S W1 W1 S R4 R1": 4, "W33 S W1 W1 S R4 R1 R1": 1})

    def test_beats_of_several_steps_are_refused(self):
        """Each step of an `oblivious` container ends as a beat does."""
        for case in ("oblivious:write_interval_ms=100,batches_per_interval=2",
                     "oblivious:batch_pages=16", "fixed", "sealed"):
            with self.subTest(case), self.assertRaises(ValueError):
                observation.interval_ms(case)
        for case in ("oblivious:write_interval_ms=100",
                     "write-oblivious:write_interval_ms=100,batches_per_interval=4"):
            self.assertEqual(observation.interval_ms(case), 100)

    def test_repeated_calls_are_counted(self):
        beat = [(0.0, "W", 4096, 0, 0.0)] + [(0.0, "R", 8192, 0, 0.0)] * 12
        self.assertEqual(observation.shape(beat), "W1 12xR2")


class LoadTests(unittest.TestCase):
    def test_a_load_uses_as_many_buffers_as_requests_at_a_time(self):
        """libnbd's Python binding never frees a buffer it was given: a new
        one for each request took 12 GiB from the page cache of the volumes
        that were measured after the first ones."""
        class Client:
            def __init__(self):
                self.buffers, self.offsets, self.waiting = {}, [], []

            def submit(self, kind, buffer, offset):
                self.buffers[id(buffer)] = buffer
                self.offsets.append(offset)
                self.waiting.append(len(self.offsets))
                return self.waiting[-1]

            def finished(self, requests):
                done = self.waiting.pop(0)
                return [r for r in requests if r == done]

        for depth in (1, 16):
            for seconds, all_of_it in ((200, False), (10**6, True)):
                client, now = Client(), iter(range(10**7))
                latencies = observation.load(
                    client, observation.Load("random read", 4096, depth), 1 << 20,
                    [bytearray(4096) for _ in range(depth)], seconds,
                    clock=lambda now=now: next(now))
                self.assertEqual(len(client.buffers), depth)
                self.assertEqual(len(latencies), len(client.offsets))
                self.assertFalse(client.waiting)
                # Never a place again: it would come from memory.
                self.assertEqual(len(set(client.offsets)), len(client.offsets))
                self.assertLessEqual(set(client.offsets), set(range(0, 1 << 20, 4096)))
                self.assertEqual(len(client.offsets) == 256, all_of_it)

    def test_a_sequential_load_goes_through_once(self):
        load = observation.Load("sequential read", 131072, 4)
        self.assertEqual([p // 131072 for p in observation.places(load, 1 << 20)],
                         list(range(8)))

    def test_percentiles(self):
        values = [k / 1000 for k in range(1, 101)]
        self.assertEqual(observation.percentile_ms(values, 50), 51.0)
        self.assertEqual(observation.percentile_ms(values, 99), 100.0)
        self.assertEqual(observation.percentile_ms([0.002], 99), 2.0)

    def test_the_middle_of_several_rounds(self):
        rounds = [{"case": "fixed", "attach_s": 3, "random read": {"per_second": 10}},
                  {"case": "fixed", "attach_s": 1, "random read": {"per_second": 30}},
                  {"case": "fixed", "attach_s": 2, "random read": {"per_second": 20}}]
        self.assertEqual(
            observation.middle(rounds),
            {"case": "fixed", "attach_s": 2, "random read": {"per_second": 20}})

    def test_only_speed_has_medians(self):
        """The median of what an observer saw hides what they saw once."""
        for what in ("copies", "trace"):
            with self.subTest(what), self.assertRaises(SystemExit), \
                    mock.patch("sys.stderr"):
                observation.arguments([what, "--work", "/w", "--case", "fixed", "--rounds", "3"])
        self.assertEqual(observation.arguments(
            ["speed", "--work", "/w", "--case", "fixed", "--rounds", "3"]).rounds, 3)

    def test_disk_traffic_is_read_from_its_own_line(self):
        text = ("   7       0 loop0 1 2 3 4 5 6 7 8 9 10 11\n"
                " 254       0 vda 100 1 2000 5 300 2 4000 6 0 7 8 0 0 0 0 9 10\n"
                " 254       1 vda1 1 1 8 5 3 2 16 6 0 7 8 0 0 0 0 9 10\n")
        self.assertEqual(observation.disk_bytes(text, 254, 0), (2000 * 512, 4000 * 512))
        self.assertEqual(observation.disk_bytes(text, 254, 1), (8 * 512, 16 * 512))
        with self.assertRaises(ValueError):
            observation.disk_bytes(text, 8, 0)


class VolumeTests(unittest.TestCase):
    """Whatever fails, no daemon and no key is left."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        self.work = self.root / "work"
        self.work.mkdir()
        self.program("maki", "exit 0")
        self.program("nbdkit", f'echo $$ > "{self.root}/pid"; exec sleep 600')
        # Like strace, it stays the parent of what it starts.
        self.program("strace", 'while [ "$1" != nbdkit ]; do shift; done; "$@" & wait')
        path = mock.patch.dict(os.environ, PATH=f"{self.root}:{os.environ['PATH']}")
        path.start()
        self.addCleanup(path.stop)

    def program(self, name, script):
        (self.root / name).write_text(f"#!/bin/sh\n{script}\n")
        (self.root / name).chmod(0o755)

    def volume(self):
        return observation.Volume(self.root, self.work, observation.SMALL, "fixed")

    def daemon(self):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            with_pid = self.root / "pid"
            if with_pid.exists() and (pid := with_pid.read_text().strip()):
                return int(pid)
            time.sleep(0.01)
        self.fail("the daemon did not start")

    def gone(self, pid):
        """A process whose parent has died may wait for init as a zombie."""
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                stat = pathlib.Path(f"/proc/{pid}/stat").read_text()
            except FileNotFoundError:
                return True
            if stat.rsplit(")", 1)[1].split()[0] == "Z":
                return True
            time.sleep(0.01)
        os.kill(pid, signal.SIGKILL)
        return False

    def test_a_volume_that_cannot_be_created_leaves_nothing(self):
        self.program("maki", "exit 1")
        with self.assertRaises(Exception), self.volume():
            self.fail("it was created")
        self.assertEqual(list(self.work.iterdir()), [])

    def test_a_failure_while_attached_ends_the_daemon(self):
        for trace in (None, self.root / "trace"):
            def client(socket, alive):
                self.daemon()
                return argparse.Namespace()
            with self.subTest(trace), mock.patch.object(observation, "Client", client):
                with self.assertRaisesRegex(RuntimeError, "in between"):
                    with self.volume() as volume, volume.attached(trace=trace):
                        pid = self.daemon()
                        raise RuntimeError("in between")
                self.assertTrue(self.gone(pid))
                self.assertEqual(list(self.work.iterdir()), [])
            (self.root / "pid").unlink()

    def test_a_client_that_does_not_connect_ends_the_daemon(self):
        for trace in (None, self.root / "trace"):
            def client(socket, alive):
                self.daemon()
                raise RuntimeError("no connection")
            with self.subTest(trace), mock.patch.object(observation, "Client", client):
                with self.assertRaisesRegex(RuntimeError, "no connection"):
                    with self.volume() as volume, volume.attached(trace=trace):
                        self.fail("it was attached")
                self.assertTrue(self.gone(self.daemon()))
            (self.root / "pid").unlink()


if __name__ == "__main__":
    unittest.main()
