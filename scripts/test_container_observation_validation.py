"""What the container observation reports must come from the disk, not from
the tool: its settings, its look at files and copies, its reading of strace
and its load generator."""
import argparse
import contextlib
import errno
import itertools
import json
import os
import pathlib
import signal
import subprocess
import sys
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

    def test_spaces_around_each_separator_do_not_change_the_case(self):
        spaced = " oblivious : batch_pages = 16 , write_interval_ms = 100 , batches_per_interval = 1 "
        compact = "oblivious:batch_pages=16,write_interval_ms=100,batches_per_interval=1"
        self.assertEqual(observation.settings(spaced), observation.settings(compact))
        self.assertEqual(observation.unpaced(spaced), "oblivious:batch_pages=16")
        self.assertEqual(observation.interval_ms(spaced), 100)

    def test_review_sealed_cannot_claim_container_settings(self):
        for option in ("batch_pages=16", "write_interval_ms=100"):
            with self.subTest(option), self.assertRaisesRegex(ValueError, "sealed"):
                observation.configuration(pathlib.Path("/v"), observation.SMALL, f"sealed:{option}")

    def test_a_volume_is_filled_without_its_pace(self):
        case = "oblivious:batch_pages=16,write_interval_ms=100,batches_per_interval=2"
        self.assertEqual(observation.unpaced(case), "oblivious:batch_pages=16")
        self.assertEqual(observation.unpaced("fixed"), "fixed")
        self.assertEqual(observation.unpaced("sealed"), "sealed")

    def test_review_seconds_are_positive_and_finite(self):
        for what, seconds in itertools.product(("speed", "trace"), ("0", "-1", "nan", "inf")):
            with self.subTest((what, seconds)), self.assertRaises(SystemExit), mock.patch("sys.stderr"):
                observation.arguments(
                    [what, "--work", "/w", "--case", "fixed", "--seconds", seconds])

    def test_review_observation_paths_survive_toml_roundtrip(self):
        for work in ('/mnt/test"one', r"/mnt/test\new", "/mnt/\U0001f4be\x7fline\nbreak"):
            with self.subTest(work):
                path = pathlib.Path(work)
                parsed = tomllib.loads(observation.configuration(path, observation.SMALL, "fixed"))
                self.assertEqual(parsed["backing"]["root"], str(path / "volume"))
                self.assertEqual(parsed["crypto"]["key"]["name"], str(path / "key"))
                self.assertEqual(parsed["backing"]["metadata_key"]["name"], str(path / "key"))
                self.assertEqual(parsed["control"]["socket"], str(path / "control.sock"))

    def test_the_whole_configuration_is_valid_toml(self):
        text = observation.configuration(
            pathlib.Path("/v"), observation.SMALL, "write-oblivious:batch_pages=8")
        parsed = tomllib.loads(text)
        self.assertEqual(parsed["backing"]["root"], "/v/volume")
        # Without one, no metadata would be sealed, and `sealed` a wrong name.
        self.assertEqual(parsed["backing"]["metadata_key"],
                         {"source": "file", "name": "/v/key"})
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

    def test_review_seek_data_propagates_io_failures(self):
        path = self.root / "container"
        path.write_bytes(bytes(2 * PAGE))
        replies = [PAGE, OSError(errno.EIO, "failed to find the next data")]
        with mock.patch.object(observation.os, "lseek", side_effect=replies):
            with self.assertRaises(OSError) as error:
                observation.bytes_in_holes(path)
        self.assertEqual(error.exception.errno, errno.EIO)
        replies = [PAGE, OSError(errno.ENXIO, "no more data")]
        with mock.patch.object(observation.os, "lseek", side_effect=replies):
            self.assertEqual(observation.bytes_in_holes(path), PAGE)

    def test_a_single_page_that_is_not_random_stands_out(self):
        """In 160 MiB, one page of anything does not change the mean."""
        content = bytearray(os.urandom(4 << 20))
        text = (b"a word and another " * PAGE)[:PAGE]
        half = os.urandom(PAGE // 2) + bytes(PAGE // 2)
        for page, bad in ((3, b"\x01" * PAGE), (9, text), (20, half)):
            content[page * PAGE:(page + 1) * PAGE] = bad
        content[30 * PAGE:30 * PAGE + 8] = b"MAKICTR1"
        content[40 * PAGE + 100:40 * PAGE + 108] = b"MAKIMET1"
        (self.root / "container").write_bytes(content)
        seen = observation.look(self.root)
        self.assertEqual(seen["uneven_pages"], 3)
        self.assertEqual(seen["marked_pages"], 2)
        (self.root / "container").write_bytes(os.urandom(4 << 20))
        seen = observation.look(self.root)
        self.assertEqual((seen["uneven_pages"], seen["marked_pages"]), (0, 0))

    def test_a_page_is_uneven_above_a_chi_square_of_500(self):
        """One value k times more, and k others once less: k * (k + 1) / 16."""
        for often, stands_out in ((88, False), (89, True)):
            page = bytearray(range(256)) * 16
            page[1:often + 1] = bytes(often)
            self.assertEqual(observation.uneven(page), stands_out, often)

    def test_short_files_are_not_uneven_for_their_length(self):
        for size in (1, 16, 100, 700, PAGE + 40):
            (self.root / "short").write_bytes(os.urandom(size))
            self.assertEqual(observation.look(self.root)["uneven_pages"], 0, size)

    def test_a_copy_has_all_of_every_file(self):
        (self.root / "shards").mkdir()
        contents = {"container": os.urandom(3 * PAGE + 5), "shards/0": os.urandom(2 * PAGE)}
        for name, content in contents.items():
            (self.root / name).write_bytes(content)
        self.assertEqual(observation.copy(self.root), contents)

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
            observation.stretches([("a", 1), ("a", 2), ("a", 5), ("c", 0), ("c", 1)]),
            [["a", 1, 2], ["a", 5, 1], ["c", 0, 2]])
        self.assertEqual(observation.stretches([]), [])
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
        # At any time: what a mapping reads later is no call.
        for call in (f"mmap(NULL, 4096, PROT_READ, MAP_SHARED, 12<{self.FILE}>, 0) = 0x7f",
                     "io_setup(128, [0x7f]) = 0", "io_uring_setup(8, {flags=0}) = 5"):
            with self.subTest(call), self.assertRaises(ValueError):
                observation.calls([f"7 1.0 {call} <0.1>"], self.FILE, 1.5, 99)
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

    def test_a_short_gap_cannot_cancel_a_missed_beat(self):
        # Two writes began late, then the next was back on schedule.
        starts = [0, 100, 235, 360, 400, 500, 600, 700, 800, 900]
        for skip, missed in ((None, 0), (500, 1), (600, 1)):
            with self.subTest(skip=skip):
                trace = self.trace(t / 1000 for t in starts if t != skip)
                seen = observation.describe(trace, 100, 0.15, 0.65)
                self.assertEqual(seen["ms_between_beats"]["min"], 40)
                self.assertEqual(seen["missed"], missed)

    def test_a_late_beat_does_not_count_as_a_missed_beat(self):
        # The beat due at 300 ms ran 60 ms late. Both the long gap
        # before it and the short gap after it belong to that delay.
        starts = [0, 100, 200, 360, 400, 500, 600, 700, 800, 900]
        for skip, missed in ((None, 0), (500, 1)):
            with self.subTest(skip=skip):
                trace = self.trace(t / 1000 for t in starts if t != skip)
                seen = observation.describe(trace, 100, 0.15, 0.65)
                self.assertEqual(seen["missed"], missed)

    def test_review_delayed_beats_at_the_measurement_boundaries(self):
        cases = [
            ([0, 100, 200, 300, 400, 500, 660, 700, 800, 900], 0.15, 0.59, 0),
            ([0, 100, 260, 300, 400, 600, 700, 800, 900], 0.27, 0.65, 1),
        ]
        for starts, begin, end, missed in cases:
            with self.subTest(starts=starts):
                trace = self.trace(t / 1000 for t in starts)
                self.assertEqual(observation.describe(trace, 100, begin, end)["missed"], missed)

    def test_review_a_delayed_start_does_not_hide_the_next_missed_beat(self):
        # The first three beats are on time. The 300 ms beat starts 60 ms
        # late, the 400 ms beat is missing, and 500 ms is on schedule.
        for late in (0, 60):
            starts = [0, 100, 200, 300 + late, 500, 600, 700, 800, 900, 1000]
            trace = self.trace(t / 1000 for t in starts)
            with self.subTest(late=late):
                self.assertEqual(observation.describe(trace, 100, 0.37, 0.75)["missed"], 1)

    def test_skips_outside_late_bounding_beats_are_excluded(self):
        # 200 and 900 ms are missing outside the brackets. Both bounding
        # beats (300 and 800 ms) are delayed with no immediate catch-up.
        epoch = 1700000000.0123
        for before, after in ((60, 0), (0, 60), (60, 80)):
            starts = [0, 100, 300 + before, 500, 600, 700, 800 + after, 1000, 1100]
            trace = self.trace(epoch + t / 1000 for t in starts)
            with self.subTest(before=before, after=after):
                seen = observation.describe(trace, 100, epoch + 0.37, epoch + 0.75)
                self.assertEqual(seen["missed"], 1)

    def test_timing_jitter_across_a_skip_does_not_move_the_brackets(self):
        for skipped, missed in ((200, 0), (400, 1)):
            # The calls before the skip are half a millisecond later.
            starts = [t + (0.5 if t < skipped else 0)
                      for t in range(0, 1100, 100) if t != skipped]
            trace = self.trace(t / 1000 for t in starts)
            with self.subTest(skipped=skipped):
                self.assertEqual(observation.describe(trace, 100, 0.37, 0.75)["missed"], missed)

    def test_only_gaps_inside_the_brackets_contribute_to_misses(self):
        # Two successive late starts after the window, then a gap outside.
        # Neither the delay nor the gap is a missed beat in the window.
        starts = [0, 100, 200, 300, 400, 500, 660, 740, 800, 1000, 1100]
        epoch = 1700000000.0123
        for skip, missed in ((None, 0), (300, 1)):
            with self.subTest(skip=skip):
                trace = self.trace(epoch + t / 1000 for t in starts if t != skip)
                seen = observation.describe(trace, 100, epoch + 0.15, epoch + 0.59)
                self.assertEqual(seen["missed"], missed)
                self.assertEqual(seen["ms_between_beats"]["min"], 100)
                self.assertEqual(seen["ms_between_beats"]["max"], 200 if skip else 160)

    def test_review_a_beat_ends_when_the_last_parallel_read_finishes(self):
        trace = self.trace(k / 10 for k in range(8))
        # One read runs from 5 to 25 ms and another from 6 to 6.5 ms.
        trace = [(at, kind, size, i, 0.020 if i == 5 else took)
                 for at, kind, size, i, took in trace]
        seen = observation.describe(trace, 100, 0.25, 0.55)
        self.assertEqual(seen["ms_of_a_beat"]["median"], 25.0)

    def test_review_different_transfer_sizes_are_distinct(self):
        observed = {}
        for kind, size in zip(observation.KINDS, (4096, 4097, 8191), strict=True):
            beat = (*self.BEAT[:-1], ("R", size))
            trace = self.trace((k / 10 for k in range(8)), beat)
            observed[kind] = observation.describe(trace, 100, 0.25, 0.55)
        self.assertEqual(len({v["bytes_a_beat"]["read"] for v in observed.values()}), 3)
        self.assertFalse(observation.one_shape([observed]))
        self.assertEqual([next(iter(v["shapes"])).split()[-1] for v in observed.values()],
                         ["R1", "R4097B", "R8191B"])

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
                one = observation.Load("random read", 4096, depth)
                latencies = observation.load(
                    client, one, observation.places(one, 1 << 20),
                    [bytearray(4096) for _ in range(depth)], seconds,
                    clock=lambda now=now: next(now))
                self.assertEqual(len(client.buffers), depth)
                self.assertEqual(len(latencies), len(client.offsets))
                self.assertFalse(client.waiting)
                # Never a place again: it would come from memory.
                self.assertEqual(len(set(client.offsets)), len(client.offsets))
                self.assertLessEqual(set(client.offsets), set(range(0, 1 << 20, 4096)))
                self.assertEqual(len(client.offsets) == 256, all_of_it)

    def test_a_random_load_jumps(self):
        load = observation.Load("random read", 4096, 1)
        blocks = [p // 4096 for p in observation.places(load, 1 << 24)]
        self.assertEqual(sorted(blocks), list(range(4096)))
        near = sum(abs(b - a) < 100 for a, b in itertools.pairwise(blocks))
        self.assertLess(near, 400)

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

    def printed(self, what, measure, second="sealed", rounds=3):
        """Results and summaries for two cases."""
        printed = []
        names = dict.fromkeys(("observe_copies", "observe_trace", "measure_speed"), measure)
        argv = ["tool", what, "--work", "/w", "--case", "fixed", "--case", second,
                "--rounds", str(rounds)]
        with mock.patch.multiple(observation, **names), \
                mock.patch.object(sys, "argv", argv), \
                mock.patch.object(observation.signal, "signal"), \
                mock.patch("builtins.print", lambda text, **_: printed.append(json.loads(text))):
            observation.main()
        return printed

    def test_review_round_summary_counts_repeated_cases(self):
        samples = iter([1, 2, 100, 101])

        def speed(_, case, turn):
            return {"case": case, "seconds": next(samples)}

        def trace(_, case, turn):
            return {kind: {"shapes": {str(turn): 1}} for kind in observation.KINDS}

        self.assertEqual(self.printed("speed", speed, second="fixed", rounds=2)[-1],
                         {"case": "fixed", "seconds": 51, "median_of": 4})
        self.assertEqual(self.printed("trace", trace, second="fixed", rounds=2)[-1],
                         {"case": "fixed", "one_shape": False, "all_of": 4})

    def test_only_speed_has_medians(self):
        """The median of what an observer saw hides what they saw once."""
        for what in ("copies", "speed"):
            with self.subTest(what):
                printed = self.printed(what, lambda _, case, turn: {"case": case, "turn": turn})
                each = [{"case": c, "turn": t} for t in range(3) for c in ("fixed", "sealed")]
                medians = [{"median_of": 3, "case": c, "turn": 1} for c in ("fixed", "sealed")]
                self.assertEqual(printed, each + medians * (what == "speed"))

    def test_the_shapes_of_all_rounds_are_compared(self):
        """Each round can have one shape, and each another."""
        for other, one_shape in (("a", True), ("b", False)):
            def measure(_, case, turn, other=other):
                shape = other if (case, turn) == ("sealed", 2) else "a"
                return {"case": case, "one_shape": True,
                        **{kind: {"shapes": {shape: 9}} for kind in observation.KINDS}}
            with self.subTest(other):
                self.assertEqual(self.printed("trace", measure)[6:], [
                    {"case": "fixed", "all_of": 3, "one_shape": True},
                    {"case": "sealed", "all_of": 3, "one_shape": one_shape}])

    def test_no_round_is_no_measurement(self):
        for rounds in ("0", "-1"):
            with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
                observation.arguments(
                    ["speed", "--work", "/w", "--case", "fixed", "--rounds", rounds])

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
        self.program("strace", f'echo "$@" > "{self.root}/strace-arguments"\n'
                     'while [ "$1" != nbdkit ]; do shift; done; "$@" & wait')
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

    def test_a_volume_is_created_with_discards(self):
        self.program("maki", f'echo "$@" > "{self.root}/maki-arguments"')
        with self.volume() as volume:
            self.assertEqual((self.root / "maki-arguments").read_text().split(),
                             ["volume", "create", str(volume.config), "--discard"])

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

    def end_the_tool(self, *endings, ignored=()):
        """Its status after these signals, while a client waits for its daemon."""
        traces = self.root / "traces"
        traces.mkdir(exist_ok=True)
        tool = subprocess.Popen(
            [sys.executable, "-B", "-c",
             "import os, signal, sys, time, types\n"
             f"for one in {[int(s) for s in ignored]}: signal.signal(one, signal.SIG_IGN)\n"
             "sys.modules['nbd'] = types.SimpleNamespace(\n"
             "    Error=OSError, NBD=lambda: types.SimpleNamespace(\n"
             f"        connect_unix=lambda _: os.stat({str(self.root / 'pid')!r}),\n"
             "        get_size=lambda: 1 << 26,\n"
             "        pwrite=lambda *_: None, flush=lambda: time.sleep(600)))\n"
             f"sys.path.insert(0, {str(SCRIPT.parent.parent)!r})\n"
             "from scripts import fixtures\n"
             "import pathlib\n"
             f"tool = fixtures.load_script(pathlib.Path({str(SCRIPT)!r}), 'tool')\n"
             "tool.Volume.fill = lambda self: None\n"
             "tool.main()", "trace", "--work", self.work, "--binaries", self.root,
             "--traces", traces, "--case", "write-oblivious:write_interval_ms=100"],
            stderr=subprocess.PIPE)
        self.addCleanup(tool.stderr.close)
        try:
            daemon = self.daemon()
        finally:
            for ending in endings:
                tool.send_signal(ending)
                time.sleep(0.3)
            said = tool.communicate(timeout=60)[1].decode()
        # It kills one that is left, which would else outlive the test.
        self.assertTrue(self.gone(daemon), said)
        self.assertEqual([*self.work.iterdir(), *traces.iterdir()], [], said)
        (self.root / "pid").unlink()
        return tool.returncode

    def test_a_tool_that_is_ended_leaves_nothing(self):
        """Not a daemon that writes at its pace, nor the key, nor the trace."""
        self.assertEqual(self.end_the_tool(signal.SIGTERM), 128 + signal.SIGTERM)
        self.assertEqual(self.end_the_tool(signal.SIGHUP), 128 + signal.SIGHUP)

    def test_nohup_keeps_it_running(self):
        """A campaign of hours may outlive its terminal."""
        self.assertEqual(
            self.end_the_tool(signal.SIGHUP, signal.SIGTERM, ignored=[signal.SIGHUP]),
            128 + signal.SIGTERM)

    def test_the_pages_of_every_file_are_forgotten(self):
        with self.volume() as volume:
            (volume.root / "shards").mkdir(parents=True)
            for name in ("container", "shards/0"):
                (volume.root / name).write_bytes(b"x")
            forgotten = []

            def advise(number, start, length, advice):
                forgotten.append((os.readlink(f"/proc/self/fd/{number}"), start, length, advice))
            with mock.patch.object(observation.os, "posix_fadvise", advise), \
                    mock.patch.object(observation.os, "sync") as sync:
                volume.forget()
            # A page that is not written yet stays.
            sync.assert_called()
            self.assertEqual(forgotten, [
                (str(volume.root / name), 0, 0, os.POSIX_FADV_DONTNEED)
                for name in ("container", "shards/0")])

    def test_strace_sees_every_thread_and_stops_only_the_traced_calls(self):
        """A paced daemon that stops at every call misses beats."""
        def client(socket, alive):
            self.daemon()
            raise RuntimeError("no connection")
        with mock.patch.object(observation, "Client", client), \
                self.assertRaises(RuntimeError), self.volume() as volume, \
                volume.attached(trace=self.root / "trace"):
            self.fail("it was attached")
        given = (self.root / "strace-arguments").read_text().split()
        given = given[:given.index("nbdkit")]
        self.assertLessEqual({"-f", "--seccomp-bpf", "-T", "-y", "-ttt"}, set(given))
        self.assertNotIn("-p", given)
        calls = given[given.index("-e") + 1].removeprefix("trace=").split(",")
        for name in ("pread64", "preadv", "preadv2", "pwrite64", "pwritev", "pwritev2", "read",
                     "readv", "write", "writev", "fsync", "fdatasync", "syncfs",
                     "sync_file_range", "fallocate", "ftruncate", "fadvise64", "readahead",
                     "mmap", "copy_file_range", "sendfile", "splice", "io_uring_setup",
                     "io_setup"):
            self.assertIn(name, calls)

    def test_a_daemon_that_fails_at_its_end_is_an_error(self):
        self.program("nbdkit", f'echo $$ > "{self.root}/pid"; trap "exit 1" TERM; '
                     "while :; do sleep 0.01; done")

        def client(socket, alive):
            self.daemon()
            return argparse.Namespace(handle=argparse.Namespace(shutdown=lambda: None))
        with mock.patch.object(observation, "Client", client), \
                self.assertRaises(RuntimeError), self.volume() as volume, volume.attached():
            time.sleep(0.2)

    def test_review_unload_failure_is_an_error_even_with_clean_exit(self):
        def client(socket, alive):
            self.daemon()
            (self.root / "pid").unlink()
            return argparse.Namespace(handle=argparse.Namespace(shutdown=lambda: None))

        def daemon(on_stop):
            self.program("nbdkit", f'trap "{on_stop}exit 0" TERM; echo $$ > "{self.root}/pid"; '
                         "while :; do sleep 0.01; done")

        with mock.patch.object(observation, "Client", client), self.volume() as volume:
            for trace in (None, self.root / "trace"):
                with self.subTest(trace):
                    # Later log messages can push the failure out of the last 2000 bytes.
                    daemon("echo maki-nbdkit: shutdown during unload failed: flush >&2; "
                           "echo " + "x" * 2100 + "; ")
                    with self.assertRaisesRegex(RuntimeError, "shutdown during unload failed"), \
                            volume.attached(trace=trace):
                        pass
                    # The next attachment must see only its own log.
                    daemon("")
                    with volume.attached(trace=trace):
                        pass

    def test_all_of_a_volume_is_filled_without_its_pace(self):
        self.program("nbdkit", f'echo $$ > "{self.root}/pid"; cat "{self.work}"/*/config.toml '
                     f'> "{self.root}/configured"; trap "exit 0" TERM; '
                     "while :; do sleep 0.01; done")
        written = []

        def client(socket, alive):
            deadline = time.monotonic() + 30
            while not (self.root / "configured").exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            time.sleep(0.2)
            return argparse.Namespace(bytes=4 << 20, handle=argparse.Namespace(
                shutdown=lambda: None, flush=lambda: None,
                pwrite=lambda data, at: written.append((len(data), at))))
        case = "write-oblivious:batch_pages=8,write_interval_ms=100"
        with mock.patch.object(observation, "Client", client), \
                observation.Volume(self.root, self.work, observation.SMALL, case) as volume:
            volume.fill()
            after = tomllib.loads(volume.config.read_text())
        filled = tomllib.loads((self.root / "configured").read_text())
        self.assertEqual(filled["backing"]["container"],
                         {"layout": "write-oblivious", "batch_pages": 8})
        self.assertEqual(after["backing"]["container"]["write_interval_ms"], 100)
        self.assertEqual(written, [(1 << 20, at << 20) for at in range(4)])

    def test_the_memory_of_a_daemon_includes_its_end(self):
        """A checkpoint in the detach may need the most of it."""
        self.program("nbdkit", f'echo $$ > "{self.root}/pid"; exec "{sys.executable}" -c "\n'
                     "import signal, sys, time\n"
                     "def end(*_):\n"
                     "    held = b'x' * (100 << 20); time.sleep(0.5); sys.exit()\n"
                     'signal.signal(signal.SIGTERM, end)\nopen(\'ready\', \'w\')\n'
                     'while True: time.sleep(1)"')

        def client(socket, alive):
            deadline = time.monotonic() + 30
            while not (self.work / "ready").exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            time.sleep(0.4)
            return argparse.Namespace(handle=argparse.Namespace(shutdown=lambda: None))
        there = os.getcwd()
        os.chdir(self.work)
        self.addCleanup(os.chdir, there)
        times = {}
        with mock.patch.object(observation, "Client", client), \
                self.volume() as volume, volume.attached(times):
            pass
        self.assertGreater(times["peak_rss_mib"], 100)
        self.assertLess(times["peak_rss_mib"], 200)
        self.assertGreaterEqual(times["attach_s"], 0.4)
        self.assertGreaterEqual(times["detach_s"], 0.5)


class Disk:
    """What the disk was asked for so far, in bytes."""

    def __init__(self):
        self.read = self.written = 0


class FakeVolume:
    """It notes in which order it is used and what the disk does for it."""
    log, places, disk = [], [], Disk()

    def __init__(self, binaries, work, size, case):
        self.case, self.root, self.loads = case, work, 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.log.append("removed")

    def fill(self, times=None):
        self.log.append("fill")
        self.disk.written += 1 << 30
        if times is not None:
            times["peak_rss_mib"] = 77

    def forget(self):
        self.log.append("forget")

    @contextlib.contextmanager
    def attached(self, times=None, trace=None):
        self.log.append("attach")
        self.disk.read += 1000 << 20
        times = {} if times is None else times
        times["attach_s"] = len(self.log)

        def noted(what, place):
            self.log.append(what)
            self.places.append(place)
        yield argparse.Namespace(
            bytes=1 << 28, buffer=bytearray, handle=argparse.Namespace(
                get_size=lambda: 1 << 28, pwrite=lambda _, at: noted("write", at),
                pread=lambda _, at: noted("read", at), trim=lambda _, at: noted("trim", at),
                flush=lambda: self.log.append("flush")))
        self.log.append("detach")
        self.disk.written += 3 << 20
        times.update(detach_s=1.5, peak_rss_mib=50)


class MeasureTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        FakeVolume.log, FakeVolume.places, FakeVolume.disk = [], [], Disk()
        self.volume = FakeVolume
        for name, fake in (("Volume", FakeVolume),
                           ("disk_traffic", lambda _: (FakeVolume.disk.read, FakeVolume.disk.written))):
            patch = mock.patch.object(observation, name, fake)
            patch.start()
            self.addCleanup(patch.stop)

    def arguments(self, what, *more):
        return observation.arguments([what, "--work", str(self.root), "--traces", str(self.root),
                                      "--case", "fixed", *more])

    def test_review_a_nonempty_trace_requires_client_requests(self):
        # Time elapses between the start of each workload and its first request.
        clock = itertools.count(100.0, 0.3)
        trace = TraceTests().trace(k / 10 for k in range(980, 1050))
        args = self.arguments("trace", "--seconds", "0.25")
        with mock.patch.object(observation, "calls", return_value=trace), \
                mock.patch.object(observation.os, "sync"), \
                mock.patch.object(observation.time, "sleep"), \
                mock.patch.object(observation.time, "time", side_effect=clock), \
                mock.patch("builtins.open", mock.mock_open()):
            for turn, kind in ((2, "random write"), (4, "random read")):
                with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, f"no requests for {kind}"):
                    observation.observe_trace(args, "write-oblivious:write_interval_ms=100", turn)

    def test_a_duration_shorter_than_a_clock_tick_yields_no_measurement(self):
        with mock.patch.object(observation.os, "sync"), \
                mock.patch.object(observation.time, "sleep"), \
                mock.patch.object(observation.time, "time", return_value=100.0):
            with self.assertRaises(ValueError):
                observation.measure_speed(self.arguments("speed", "--seconds", "1e-50"), "fixed", 0)
            with mock.patch("builtins.open", mock.mock_open()), self.assertRaises(ValueError):
                observation.observe_trace(self.arguments("trace", "--seconds", "1e-50"),
                                          "write-oblivious:write_interval_ms=100", 0)

    def test_review_preparing_a_random_order_does_not_slow_the_measured_io(self):
        clock = [0.0]
        load, sample = observation.load, observation.random.Random.sample

        def prepare(*args, **kwargs):
            clock[0] += 0.5
            return sample(*args, **kwargs)

        def finish(requests):
            clock[0] += 0.25
            return requests

        def workload(client, one, where, buffers, seconds):
            client.submit = lambda *_: 1
            client.finished = finish
            return load(client, one, where, buffers, seconds, lambda: clock[0])

        loads = (observation.Load("random read", PAGE, 1),
                 observation.Load("sequential read", PAGE, 1))
        with mock.patch.object(observation.os, "sync"), \
                mock.patch.object(observation, "LOADS", loads), \
                mock.patch.object(observation.random.Random, "sample", prepare), \
                mock.patch.object(observation.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(observation, "load", workload):
            report = observation.measure_speed(self.arguments("speed", "--seconds", "1"),
                                               "fixed", 0)
        for kind in ("sequential", "random"):
            seen = report[f"4 KiB {kind} read, 1 at a time"]
            self.assertEqual(seen["p50_ms"], 250.0)
            self.assertEqual(seen["per_second"], 4.0)

    def test_review_speed_rejects_a_disk_counter_reset(self):
        # Sample before and after the fill, before and after a load, and
        # after its detach. The last counter can fall but still exceed the
        # one before the load.
        for at, reset in ((1, (0, 0)), (3, (2, 20)), (4, (9, 17))):
            samples = [(0, 1), (2, 15), (4, 16), (8, 20), (9, 25)]
            samples[at] = reset
            with self.subTest(at), mock.patch.object(observation.os, "sync"), \
                    mock.patch.object(observation, "disk_traffic", side_effect=samples), \
                    mock.patch.object(observation, "LOADS", observation.LOADS[:1]), \
                    mock.patch.object(observation, "load", return_value=[0.001]), \
                    mock.patch.object(observation.time, "monotonic", side_effect=itertools.count()), \
                    self.assertRaisesRegex(ValueError, "disk"):
                observation.measure_speed(self.arguments("speed"), "fixed", 0)

    def test_each_load_is_counted_from_its_attach_to_its_detach(self):
        clock = [0.0]

        def load(client, one, where, buffers, seconds):
            clock[0] += 20
            self.assertEqual(len(buffers), one.depth)
            FakeVolume.log.append(one.name)
            FakeVolume.disk.read += 200 * one.size
            FakeVolume.disk.written += 500 * one.size
            return [0.001] * 95 + [0.009] * 5
        with mock.patch.object(observation, "load", load), \
                mock.patch.object(observation.time, "monotonic", lambda: clock[0]):
            seen = observation.measure_speed(self.arguments("speed"), "fixed", 0)
        # Pages are dropped after the attach, too: it reads some of them.
        self.assertEqual(self.volume.log, ["fill"] + [
            step for one in observation.LOADS
            for step in ("forget", "attach", "forget", one.name, "detach")] + ["removed"])
        one = seen["4 KiB random FUA write, 1 at a time"]
        # It took longer than it was asked for.
        self.assertEqual((one["seconds"], one["per_second"]), (20, 5))
        self.assertEqual(one["mib_per_second"], round(5 * 4096 / 2**20, 2))
        self.assertEqual((one["p50_ms"], one["p99_ms"]), (1, 9))
        self.assertEqual(one["read_per_byte"], 2)
        self.assertEqual(one["written_per_byte"], round((500 * 4096 + (3 << 20)) / 409600, 1))
        self.assertEqual((one["attach_s"], one["detach_s"], one["peak_rss_mib"]), (18, 1.5, 50))
        self.assertEqual(seen["fill_peak_rss_mib"], 77)
        self.assertEqual(seen["fill_written_per_byte"], 4)

    def trace_of(self, beat_of, disk_bytes_a_second=None, turn=0):
        """A trace whose beats depend on what the client does."""
        clock = [100.0]

        def sleep(seconds):
            clock[0] += seconds

        def calls(lines, path, began, end):
            self.assertEqual(FakeVolume.log[0], "fill")
            kind = next((w for w in reversed(FakeVolume.log) if w in ("write", "read", "attach")))
            beat = beat_of({"attach": "idle"}.get(kind, kind))
            return [(at / 10 + i / 1000, name, size, i, 0.0005)
                    for at in range(int(began * 10) - 3, int(end * 10) + 4)
                    for i, (name, size) in enumerate(beat)]

        def tick(*_):
            clock[0] += 0.01
            FakeVolume.disk.written += round(0.01 * (disk_bytes_a_second or 0))
            FakeVolume.disk.read += 5 << 20
            return clock[0]
        with mock.patch.object(observation, "calls", calls), \
                mock.patch.object(observation.time, "sleep", sleep), \
                mock.patch.object(observation.time, "time", tick), \
                mock.patch("builtins.open", mock.mock_open()):
            return observation.observe_trace(
                self.arguments("trace", "--seconds", "2"),
                "write-oblivious:write_interval_ms=100", turn)

    def test_a_beat_that_tells_what_the_client_does_is_not_one_shape(self):
        for told, one_shape in (("nothing", True), ("read", False), ("write", False)):
            def beat(kind, told=told):
                return (*TraceTests.BEAT, *[("R", 4096)] * (kind == told))
            with self.subTest(told):
                seen = self.trace_of(beat)
                self.assertEqual(seen["one_shape"], one_shape)
                self.assertGreater(seen["random write"]["client_requests"], 10)
                self.assertGreater(seen["random read"]["client_requests"], 10)
                self.assertEqual(seen["idle"]["client_requests"], 0)
                self.assertGreater(len(set(FakeVolume.places)), len(FakeVolume.places) * 0.9)

    def test_review_trace_flushes_after_each_sixteen_writes(self):
        with mock.patch.object(observation.os, "sync"):
            seen = self.trace_of(lambda _: TraceTests.BEAT)
        writes, flushed = 0, []
        for action in FakeVolume.log:
            if action == "write":
                writes += 1
            if action == "flush":
                flushed.append(writes)
        self.assertGreater(writes, 32)
        self.assertEqual(seen["random write"]["client_requests"], writes)
        self.assertEqual(flushed, list(range(16, writes + 1, 16)))

    def test_each_round_has_another_order(self):
        """What the first one leaves behind must not look like idleness."""
        orders = {tuple(k for k in self.trace_of(lambda _: TraceTests.BEAT, turn=turn)
                        if k in ("idle", "random write", "random read")) for turn in range(6)}
        self.assertEqual(len(orders), 6)

    def test_review_trace_rejects_a_disk_counter_reset(self):
        samples = itertools.chain([(1000, 1000)], itertools.repeat((1000, 0)))
        with mock.patch.object(observation.os, "sync"), \
                mock.patch.object(observation, "disk_traffic", side_effect=samples), \
                self.assertRaisesRegex(ValueError, "disk"):
            self.trace_of(lambda _: TraceTests.BEAT)

    def test_review_disk_traffic_compares_writes_in_the_same_window(self):
        beat = (("W", 33 * PAGE),) * 4 + (("S", 0), ("W", PAGE), ("W", PAGE), ("S", 0))
        case = "write-oblivious:batch_pages=16,write_interval_ms=100,batches_per_interval=4,write_buffer_bytes=1MiB"
        trace = TraceTests().trace((k / 10 for k in range(11)), beat)

        def measure(begin, end, pages, other=0):
            traffic = [(0, 0), (0, (pages + other) * PAGE)] * 3
            clock = [begin, end] + [begin, begin + 0.0001, end, end] * 2
            with mock.patch.object(observation, "calls", return_value=trace), \
                    mock.patch.object(observation, "disk_traffic", side_effect=traffic), \
                    mock.patch.object(observation.os, "sync"), \
                    mock.patch.object(observation.time, "sleep"), \
                    mock.patch.object(observation.time, "time", side_effect=clock), \
                    mock.patch("builtins.open", mock.mock_open()):
                args = self.arguments("trace", "--seconds", str(end - begin))
                return observation.observe_trace(args, case, 0)

        self.assertTrue(measure(0.35, 0.45, 134)["one_shape"])
        with self.subTest("the first beat started earlier"):
            seen = measure(0.3008, 0.45, 101 + 134)
            self.assertEqual(seen["idle"]["beats"], 1)
            self.assertEqual(seen["idle"]["bytes_a_beat"]["written"], 134 * PAGE)
        with self.subTest("the last beat finishes later"), self.assertRaisesRegex(ValueError, "other programs"):
            measure(0.35, 0.4008, 33, other=80)
        with self.subTest("the write at the end belongs to the next window"), \
                self.assertRaisesRegex(ValueError, "other programs"):
            measure(0.35, 0.401, 33, other=25)

    def test_a_disk_that_others_write_to_is_refused(self):
        """Its beats write 1.4 MiB/s; another 1.4 is no noise."""
        seen = self.trace_of(lambda _: TraceTests.BEAT, 1_600_000)
        self.assertAlmostEqual(seen["random read"]["disk_mib_per_second"]["written"], 1.5, 0)
        self.assertGreater(seen["random read"]["disk_mib_per_second"]["read"], 400)
        with self.assertRaisesRegex(ValueError, "other"):
            self.trace_of(lambda _: TraceTests.BEAT, 2_900_000)

    def copies(self, copy, *more, case="write-oblivious:write_interval_ms=100"):
        slept = []

        def look(_):
            FakeVolume.log.append("look")
            return {"files": len(FakeVolume.log)}
        with mock.patch.object(observation, "copy", copy), \
                mock.patch.object(observation, "look", look), \
                mock.patch.object(observation.time, "sleep", slept.append):
            seen = observation.observe_copies(self.arguments("copies", *more), case, 0)
        return seen, slept

    def test_review_spaces_in_a_case_preserve_the_configured_pace(self):
        case = "oblivious:batch_pages=16, write_interval_ms=100"
        container = tomllib.loads(observation.settings(case))["backing"]["container"]
        self.assertEqual(container["write_interval_ms"], 100)
        with self.subTest("fill"):
            self.assertEqual(observation.unpaced(case), "oblivious:batch_pages=16")
        with self.subTest("copies"):
            contents = itertools.count()
            _, slept = self.copies(lambda _: {"container": bytes([next(contents)]) * PAGE},
                                   "--requests", "1", case=case)
            self.assertEqual([round(s) for s in slept], [50] * 6)
        with self.subTest("one step"):
            self.assertEqual(observation.interval_ms(case), 100)
        with self.subTest("two steps"), self.assertRaises(ValueError):
            observation.interval_ms("oblivious:write_interval_ms=100, batches_per_interval=2")

    def test_review_copies_can_use_two_steps_per_beat(self):
        case = ("oblivious:batch_pages=16,write_interval_ms=100,"
                "batches_per_interval=2,write_buffer_bytes=1MiB")
        contents = itertools.count()
        seen, slept = self.copies(lambda _: {"container": bytes([next(contents)]) * PAGE},
                                  "--requests", "1", case=case)
        self.assertEqual(len(seen["changed_by"]), 6)
        self.assertEqual([round(s) for s in slept], [50] * 6)

    def test_review_unchanged_copies_are_reported_without_dividing_by_zero(self):
        seen, _ = self.copies(lambda _: {"container": bytes(PAGE)}, "--requests", "1", case="fixed")
        self.assertEqual([c["pages"] for c in seen["changed_by"]], [0] * 6)
        for change in seen["changed_by"]:
            self.assertNotIn("changed_the_last_time_too", change)

        contents = iter([0, 0, 1, 2, 2, 2, 2])
        seen, _ = self.copies(lambda _: {"container": bytes([next(contents)]) * PAGE},
                              "--requests", "1", case="fixed")
        self.assertEqual(seen["changed_by"][2]["changed_the_last_time_too"], 0)
        self.assertNotIn("changed_the_last_time_too", seen["changed_by"][3])

    def test_copies_are_compared_with_the_one_before(self):
        contents = iter(range(100))

        def copy(_):
            number = next(contents)
            # Each copy differs from the one before in its own page.
            return {"container": b"".join(
                bytes([page < number]) * PAGE for page in range(10))}
        seen, slept = self.copies(copy, "--requests", "20")
        changes = seen["changed_by"]
        self.assertEqual([c["pages"] for c in changes], [1] * 6)
        self.assertEqual([c["stretches"] for c in changes],
                         [[["container", page, 1]] for page in range(6)])
        self.assertEqual([c.get("changed_the_last_time_too") for c in changes],
                         [None, None, 0, 0, None, None])
        self.assertEqual([c["work"] for c in changes],
                         ["one_place", "many_places", "one_place", "many_places",
                          "reads", "discards"])
        # A steady pace is watched equally long whatever is done.
        self.assertEqual([round(s) for s in slept], [50] * 6)
        self.assertEqual(changes[0]["detach_s"], 1.5)

    def test_a_page_that_changes_every_time_is_seen_again(self):
        contents = iter(range(100))
        seen, _ = self.copies(lambda _: {"container": bytes([next(contents)]) * PAGE})
        self.assertEqual([c.get("changed_the_last_time_too") for c in seen["changed_by"]],
                         [None, None, 1, 1, None, None])

    def test_the_copies_are_of_what_they_say(self):
        """A full volume that was looked at before the fill, or writes to many
        places that went to one, would show that everything is hidden."""
        contents = iter(range(100))
        seen, _ = self.copies(lambda _: {"container": bytes([next(contents)]) * PAGE},
                              "--requests", "20")
        self.assertEqual(FakeVolume.log[:4], ["look", "fill", "look", "attach"])
        self.assertEqual((seen["empty"], seen["full"]), ({"files": 1}, {"files": 3}))
        works = " ".join(FakeVolume.log[3:]).split("attach ")[1:]
        self.assertEqual([w.split()[:-1] for w in works[:5]],
                         [["write", "flush"] * 20] * 4 + [["read"] * 20])
        self.assertEqual(works[5].split()[:40], ["trim", "flush"] * 20)
        places = [FakeVolume.places[k:k + 20] for k in range(0, 120, 20)]
        self.assertEqual([len(set(p)) for p in places], [1, 20, 1, 20, 20, 20])
        self.assertGreater(max(places[1]) - min(places[1]), 1 << 27)
        self.assertEqual([places[0], places[1]], [places[2], places[3]])

    def test_the_longest_stretches_are_printed_and_all_counted(self):
        """Fifteen of them, of 1 to 15 pages, with one page in between."""
        pages = [bool(k) for length in range(1, 16) for k in [1] * length + [0]]
        contents = iter(range(100))

        def copy(_):
            number = next(contents)
            return {"container": b"".join(bytes([number * page]) * PAGE for page in pages)}
        seen, _ = self.copies(copy)
        places = [["container", sum(range(1, k)) + k - 1, k] for k in range(1, 16)]
        for change in seen["changed_by"]:
            self.assertEqual((change["pages"], change["runs"]), (120, 15))
            self.assertEqual(change["stretches"], places[-observation.MOST_PLACES:])

    def test_work_that_outlasts_the_steady_pace_is_refused(self):
        """It would be attached longer than the others."""
        now = itertools.count(0, 60)
        contents = iter(range(100))
        with mock.patch.object(observation.time, "monotonic", lambda: next(now)), \
                self.assertRaisesRegex(ValueError, "beats"):
            self.copies(lambda _: {"container": bytes([next(contents)]) * PAGE})


class ClientTests(unittest.TestCase):
    def client(self, **handle):
        client = observation.Client.__new__(observation.Client)
        client.nbd = argparse.Namespace(CMD_FLAG_FUA=1)
        client.handle = argparse.Namespace(**handle)
        return client

    def test_only_a_fua_write_has_the_flag(self):
        sent = []
        client = self.client(
            aio_pread=lambda buffer, at: sent.append(("read", at)) or 7,
            aio_pwrite=lambda buffer, at, flags: sent.append(("write", at, flags)) or 8)
        self.assertEqual([client.submit(kind, None, 4096) for kind in (
            "random read", "sequential read", "random FUA write", "random write")], [7, 7, 8, 8])
        self.assertEqual(sent, [("read", 4096), ("read", 4096), ("write", 4096, 1),
                                ("write", 4096, 0)])

    def test_only_what_is_complete_is_finished(self):
        client = self.client(poll=lambda _: None, aio_command_completed=lambda r: r == 2)
        self.assertEqual(client.finished([1, 2, 3]), [2])

        def failed(_):
            raise OSError("EIO")
        client = self.client(poll=lambda _: None, aio_command_completed=failed)
        with self.assertRaises(OSError):
            client.finished([1])

    def test_a_daemon_that_never_listens_is_given_up(self):
        class Refused(Exception):
            pass

        def refuse(_):
            raise Refused
        nbd = argparse.Namespace(
            Error=Refused, NBD=lambda: argparse.Namespace(connect_unix=refuse))
        now = iter(range(0, 10**6, 60))
        with mock.patch.dict(sys.modules, nbd=nbd), \
                mock.patch.object(observation.time, "sleep"), \
                mock.patch.object(observation.time, "monotonic", lambda: next(now)), \
                self.assertRaisesRegex(RuntimeError, "socket"):
            observation.Client("/s", lambda: None)


if __name__ == "__main__":
    unittest.main()
