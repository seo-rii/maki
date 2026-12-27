#!/usr/bin/env python3
"""What a container shows and costs, measured on volumes that a real nbdkit
serves to libnbd. It creates its own volumes below --work and removes them; it
attaches no block device and needs no root, except where strace does.

    copies  What someone sees who gets one or several copies of the backing
            directory: files, space, holes, bytes, pages that stand out, and
            the pages that changed. At a steady pace, the daemon stays
            attached equally long after each kind of work.
    trace   Every system call on the container's file while a client does
            nothing, writes, and reads (needs strace and a write_interval_ms).
            It compares their kinds, sizes and order, and shows their times. It
            does not look at the places. Each round has another order. It is
            an error if others write much to the same disk; the other two do
            not look for that.
    speed   Requests a second, latency, disk traffic for each byte, space,
            memory, and the time to attach. Each load has an attach of its own,
            after which the page cache is emptied, and uses no place twice, so
            that reads come from the disk unless the daemon itself was there
            before. What is written for a load includes the detach. Volumes
            are filled without a pace.

A case is a layout and its settings, as in `fixed`,
`oblivious:batch_pages=16,write_interval_ms=100`, or `sealed` for a volume
with sealed metadata and no container. Each result is one line of JSON.
The host needs nbdkit and libnbd's Python binding (python3-libnbd).
"""
import argparse
import collections
import contextlib
import errno
import itertools
import json
import math
import os
import pathlib
import random
import re
import secrets
import shutil
import signal
import statistics
import subprocess
import sys
import time

PAGE = 4096
PACE = ("write_interval_ms", "batches_per_interval")
# For how long a paced volume is attached for each of the `copies`: longer
# than any of the works takes.
BEATS_ATTACHED = 500
# How many stretches of changed pages are printed, the longest ones.
MOST_PLACES = 12
KINDS = ("idle", "random write", "random read")
Size = collections.namedtuple("Size", "volume shard segment journal")
SMALL = Size("64MiB", "16MiB", "4MiB", "32MiB")
LARGE = Size("256MiB", "1GiB", "64MiB", "256MiB")
Load = collections.namedtuple("Load", "name size depth")
LOADS = (Load("random read", 4096, 1), Load("random read", 4096, 16),
         Load("sequential read", 131072, 4),
         Load("random FUA write", 4096, 1), Load("random FUA write", 4096, 16))


# ------------------------------------------------------------- the volumes

def parts(case):
    layout, _, settings = case.partition(":")
    layout = layout.strip()
    pairs = []
    for setting in settings.split(","):
        if setting.strip():
            name, value = setting.split("=", 1)
            pairs.append((name.strip(), value.strip()))
    if layout == "sealed" and pairs:
        raise ValueError(f"{case}: a sealed directory has no container settings")
    return layout, pairs


def settings(case):
    """The [backing.container] table of a case."""
    layout, pairs = parts(case)
    if layout == "sealed":
        return ""
    lines = ["[backing.container]", f'layout = "{layout}"']
    lines += [f"{k} = {v if v.isdigit() else json.dumps(v)}" for k, v in pairs]
    return "\n".join(lines) + "\n"


def unpaced(case):
    layout, pairs = parts(case)
    kept = ",".join(f"{k}={v}" for k, v in pairs if k not in PACE)
    return f"{layout}:{kept}" if kept else layout


def interval_ms(case):
    """How far apart the beats distinguished in a trace are."""
    layout, pairs = parts(case)
    pace = dict(pairs)
    if "write_interval_ms" not in pace:
        raise ValueError(f"{case} has no steady pace")
    # Each of its steps is written, synced and read for as a beat is.
    if layout == "oblivious" and pace.get("batches_per_interval", "1") != "1":
        raise ValueError(f"{case}: the steps of one beat are not told apart")
    return int(pace["write_interval_ms"])


def configuration(directory, size, case):
    def path(name):
        # TOML basic strings accept JSON's escapes, except surrogate pairs.
        # DEL must also be escaped.
        return json.dumps(str(directory / name), ensure_ascii=False).replace("\x7f", r"\u007f")

    return f'''config_schema_version = 1
[volume]
name = "observed"
max_virtual_size = "{size.volume}"
device_block_size = 4096
crypto_unit_size = 4096
shard_logical_size = "{size.shard}"
[crypto]
provider = "local-aes-gcm-siv"
crypto_compatibility_id = "local-aes-gcm-siv-v1"
key = {{ source = "file", name = {path("key")} }}
[crypto.capabilities]
supported_plaintext_sizes = [4096]
max_ciphertext_size = 4384
[backing]
root = {path("volume")}
metadata_key = {{ source = "file", name = {path("key")} }}
journal_segment_size = "{size.segment}"
journal_max_bytes = "{size.journal}"
checkpoint_reserve_bytes = "0B"
journal_emergency_reserve_bytes = "0B"
{settings(case)}[control]
socket = {path("control.sock")}
'''


class Client:
    """One libnbd connection, with some requests at a time."""

    def __init__(self, socket, alive):
        # Not at the top: the tests of the other parts need no libnbd.
        import nbd
        self.nbd = nbd
        end = time.monotonic() + 600
        while True:
            alive()
            if time.monotonic() > end:
                raise RuntimeError(f"nothing answers at the socket {socket}")
            self.handle = nbd.NBD()
            try:
                self.handle.connect_unix(str(socket))
                break
            except nbd.Error:
                time.sleep(0.02)
        self.bytes = self.handle.get_size()

    def buffer(self, size):
        return self.nbd.Buffer.from_bytearray(bytearray(os.urandom(size)))

    def submit(self, kind, buffer, offset):
        if "read" in kind:
            return self.handle.aio_pread(buffer, offset)
        flags = self.nbd.CMD_FLAG_FUA if "FUA" in kind else 0
        return self.handle.aio_pwrite(buffer, offset, flags=flags)

    def finished(self, requests):
        self.handle.poll(-1)
        return [r for r in requests if self.handle.aio_command_completed(r)]


def peak_kib(pid):
    """The most memory a process had so far, or 0 if it is gone."""
    with contextlib.suppress(OSError):
        status = pathlib.Path(f"/proc/{pid}/status").read_text()
        if found := re.search(r"VmHWM:\s+(\d+)", status):
            return int(found[1])
    return 0


class Volume:
    def __init__(self, binaries, work, size, case):
        self.binaries, self.size, self.case = binaries, size, case
        self.directory = work / f"observed-{os.getpid()}"
        self.root = self.directory / "volume"

    def __enter__(self):
        self.directory.mkdir(mode=0o700)
        try:
            (self.directory / "key").write_bytes(secrets.token_bytes(32))
            (self.directory / "key").chmod(0o600)
            self.configure(self.case)
            subprocess.run(
                [self.binaries / "maki", "volume", "create", self.config, "--discard"],
                check=True, stdout=subprocess.DEVNULL)
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        shutil.rmtree(self.directory)

    def configure(self, case):
        self.config = self.directory / "config.toml"
        self.config.write_text(configuration(self.directory, self.size, case), encoding="utf-8")
        self.config.chmod(0o600)

    @contextlib.contextmanager
    def attached(self, times=None, trace=None):
        """A daemon and its client. A clean stop is part of it. `trace` is the
        file for its system calls."""
        socket, log = self.directory / "nbd.sock", self.directory / "log"
        socket.unlink(missing_ok=True)
        began = time.monotonic()
        command = ["nbdkit", "-f", "-U", socket, "--threads", "16",
                   self.binaries / "libmaki_nbdkit.so", f"config={self.config}"]
        if trace:
            # Only a program that strace starts can have --seccomp-bpf.
            # Without it, every call of the daemon stops for strace, and those
            # that lock each page of plaintext in memory make it miss beats.
            command = ["strace", "-f", "--seccomp-bpf", "-q", "-ttt", "-T", "-y", "-s", "0",
                       "-o", trace, "-e", "trace=" + ",".join(CALLS), *command]
        # Each attachment is checked against its own shutdown log.
        with open(log, "wb") as output:
            daemon = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)

        def traced():
            """strace's one child."""
            children = pathlib.Path(f"/proc/{daemon.pid}/task/{daemon.pid}/children")
            return int(children.read_text())

        try:
            def alive():
                if daemon.poll() is not None:
                    raise RuntimeError(log.read_text()[-2000:])
            client = Client(socket, alive)
            if times is not None:
                times["attach_s"] = round(time.monotonic() - began, 2)
            client.pid = traced() if trace else daemon.pid
            yield client
            began = time.monotonic()
            client.handle.shutdown()
            peak = peak_kib(client.pid)
            os.kill(client.pid, signal.SIGTERM)
            while daemon.poll() is None:
                peak = max(peak, peak_kib(client.pid))
                time.sleep(0.005)
            if daemon.returncode != 0:
                raise RuntimeError(log.read_text()[-2000:])
            if times is not None:
                times["detach_s"] = round(time.monotonic() - began, 2)
                times["peak_rss_mib"] = peak // 1024
            # nbdkit's unload callback can report a failed final flush only
            # in the log, even if the process exits successfully.
            with log.open(errors="replace") as lines:
                for line in lines:
                    if "maki-nbdkit: shutdown during unload failed" in line:
                        raise RuntimeError(line.strip()[:2000])
        finally:
            if daemon.poll() is None:
                # What strace started would outlive it.
                if trace:
                    with contextlib.suppress(OSError, ValueError):
                        os.kill(traced(), signal.SIGKILL)
                daemon.kill()
                daemon.wait()

    def fill(self, times=None):
        """Write all of it once, without a pace."""
        self.configure(unpaced(self.case))
        with self.attached(times) as client:
            for offset in range(0, client.bytes, 1 << 20):
                client.handle.pwrite(os.urandom(1 << 20), offset)
            client.handle.flush()
        self.configure(self.case)

    def forget(self):
        """Take its pages out of memory, so that reads come from the disk."""
        os.sync()
        for path in files(self.root):
            with open(path, "rb") as file:
                os.posix_fadvise(file.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)


def disk_bytes(diskstats, major, minor):
    """What one disk read and wrote so far."""
    for fields in map(str.split, diskstats.splitlines()):
        if fields[:2] == [str(major), str(minor)]:
            return int(fields[5]) * 512, int(fields[9]) * 512
    raise ValueError(f"/proc/diskstats has no disk {major}:{minor}")


def disk_traffic(path):
    """That of the disk below a path."""
    device = os.stat(path).st_dev
    return disk_bytes(pathlib.Path("/proc/diskstats").read_text(),
                      os.major(device), os.minor(device))


def disk_delta(before, after):
    """Bytes read and written between two consecutive samples."""
    read, written = after[0] - before[0], after[1] - before[1]
    if read < 0 or written < 0:
        raise ValueError("a disk counter decreased during the measurement")
    return read, written


# ------------------------------------------------------------------ copies

def files(root):
    return sorted(p for p in root.rglob("*") if p.is_file())


def bytes_in_holes(path):
    total, at, end = 0, 0, path.stat().st_size
    with open(path, "rb") as file:
        while at < end:
            hole = os.lseek(file.fileno(), at, os.SEEK_HOLE)
            if hole >= end:
                break
            try:
                at = os.lseek(file.fileno(), hole, os.SEEK_DATA)
            except OSError as error:
                if error.errno != errno.ENXIO:
                    raise
                at = end
            total += at - hole
    return total


MARK = re.compile(rb"MAKI[A-Z0-9]{4}")


def uneven(page):
    """Whether its bytes are spread as those of no random page are: the chi
    square of 256 values is 255 on average, and above 500 once in 10^17."""
    counts = collections.Counter(page)
    return (len(page) >= 64
            and sum(n * n for n in counts.values()) * 256 / len(page) - len(page) > 500)


def look(root):
    """One copy."""
    paths, counts, zero, strange, marked = files(root), collections.Counter(), 0, 0, 0
    for path in paths:
        content = path.read_bytes()
        counts.update(content)
        for at in range(0, len(content), PAGE):
            page = content[at:at + PAGE]
            zero += not any(page)
            strange += uneven(page)
            marked += bool(MARK.search(page))
    total = sum(counts.values())
    entropy = -sum(n / total * math.log2(n / total) for n in counts.values())
    return {"files": len(paths), "bytes": total,
            "allocated": sum(p.stat().st_blocks * 512 for p in paths),
            "bytes_in_holes": sum(map(bytes_in_holes, paths)),
            "zero_pages": zero, "uneven_pages": strange, "marked_pages": marked,
            "bits_per_byte": round(entropy, 6)}


def copy(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in files(root)}


def changed_pages(before, after):
    """Of two copies."""
    changed = []
    for name in sorted(before.keys() | after.keys()):
        old, new = before.get(name, b""), after.get(name, b"")
        changed += [(name, at // PAGE) for at in range(0, max(len(old), len(new)), PAGE)
                    if old[at:at + PAGE] != new[at:at + PAGE]]
    return changed


def stretches(changed):
    """The unbroken ones that the changed pages form: file, first page, length."""
    found = []
    for name, page in changed:
        if found and found[-1][0] == name and sum(found[-1][1:]) == page:
            found[-1][2] += 1
        else:
            found.append([name, page, 1])
    return found


def one_place(handle, requests):
    for _ in range(requests):
        handle.pwrite(os.urandom(PAGE), 10 * PAGE)
        handle.flush()


def spread(handle, requests):
    return [k * 7919 % (handle.get_size() // PAGE) * PAGE for k in range(requests)]


def many_places(handle, requests):
    for offset in spread(handle, requests):
        handle.pwrite(os.urandom(PAGE), offset)
        handle.flush()


def discards(handle, requests):
    for offset in spread(handle, requests):
        handle.trim(PAGE, offset)
        handle.flush()


def reads(handle, requests):
    for offset in spread(handle, requests):
        handle.pread(PAGE, offset)


def observe_copies(args, case, _turn):
    result = {"case": case, "requests": args.requests}
    interval = dict(parts(case)[1]).get("write_interval_ms")
    least = BEATS_ATTACHED * int(interval) / 1000 if interval is not None else 0
    with Volume(args.binaries, args.work, SMALL, case) as volume:
        result["empty"] = look(volume.root)
        volume.fill()
        result["full"] = look(volume.root)
        before, earlier, result["changed_by"] = copy(volume.root), {}, []
        # The reads come before the discards: they are of the same blocks, and
        # a discarded one is not read.
        for work in (one_place, many_places, one_place, many_places, reads, discards):
            times = {}
            with volume.attached(times) as client:
                began = time.monotonic()
                work(client.handle, args.requests)
                worked = time.monotonic() - began
                if interval is not None and worked > least:
                    raise ValueError(f"{work.__name__} took longer than {BEATS_ATTACHED} beats: "
                                     "ask for fewer --requests")
                time.sleep(max(0, least - worked))
            after = copy(volume.root)
            changed = changed_pages(before, after)
            places = stretches(changed)
            longest = sorted(places, key=lambda place: place[2])[-MOST_PLACES:]
            seen = {"work": work.__name__, "pages": len(changed), "runs": len(places),
                    "stretches": sorted(longest),
                    "attach_s": times["attach_s"], "worked_s": round(worked, 1),
                    "detach_s": times["detach_s"]}
            # The overlap fraction needs at least one changed page in this copy.
            pages = set(changed)
            if pages and work in earlier:
                again = earlier[work] & pages
                seen["changed_the_last_time_too"] = round(len(again) / len(changed), 3)
            earlier[work], before = pages, after
            result["changed_by"].append(seen)
    return result


# ------------------------------------------------------------------- trace

CALLS = ("read", "write", "readv", "writev", "pread64", "pwrite64", "preadv", "pwritev",
         "preadv2", "pwritev2", "fsync", "fdatasync", "sync_file_range", "syncfs", "fallocate",
         "ftruncate", "fadvise64", "readahead", "mmap", "copy_file_range", "sendfile", "splice",
         "io_uring_setup", "io_setup")
_UNFINISHED = re.compile(r"(\d+)\s+[\d.]+ .*?(?=\s*<unfinished \.\.\.>)")
_RESUMED = re.compile(r"(\d+)\s+[\d.]+ <\.\.\. \w+ resumed>(.*)")
_CALL = re.compile(r"\d+\s+([\d.]+) (\w+)\((.*)")
_KINDS = {
    ("pwrite64", "W"): r'\d+<PATH>,\s*""(?:\.\.\.)?, (?P<size>\d+), (?P<at>\d+)\)\s+= (?P=size)',
    ("pread64", "R"): r'\d+<PATH>,\s*""(?:\.\.\.)?, (?P<size>\d+), (?P<at>\d+)\)\s+= (?P=size)',
    ("fadvise64", "H"): r"\d+<PATH>, (?P<at>\d+), (?P<size>\d+), POSIX_FADV_WILLNEED\)\s+= 0",
    ("fdatasync", "S"): r"\d+<PATH>\)\s+= 0",
}


def calls(lines, path, began, end):
    """(time, kind, bytes, offset, seconds) of every call on one file that
    began in that time: Writes, Reads, Syncs and Hints of reads to come.
    Anything else on it is refused, and so is one that did not return. What
    would hide later reads and writes is refused at any time."""
    whole, open_calls = [], {}
    for line in lines:
        line = line.rstrip("\n")
        if begun := _UNFINISHED.match(line):
            open_calls[begun[1]] = len(whole)
            whole.append(begun[0])
        elif (ended := _RESUMED.match(line)) and ended[1] in open_calls:
            whole[open_calls.pop(ended[1])] += ended[2]
        else:
            whole.append(line)
    forms = {name: (kind, re.compile(form.replace("PATH", re.escape(path))
                                     + r" <(?P<took>[\d.]+)>"))
             for (name, kind), form in _KINDS.items()}
    found = []
    for line in whole:
        call = _CALL.match(line)
        here = f"<{path}>" in line
        if call and (call[2] in ("io_uring_setup", "io_setup") or here and call[2] == "mmap"):
            raise ValueError(f"reads and writes that strace does not see: {line}")
        if not here or call and not began <= float(call[1]) <= end:
            continue
        kind, form = forms.get(call[2], (None, None)) if call else (None, None)
        if not form or not (seen := form.fullmatch(call[3])):
            raise ValueError(f"an unexpected call on the container: {line}")
        size, at = (int(seen.groupdict().get(name, 0)) for name in ("size", "at"))
        found.append((float(call[1]), kind, size, at, float(seen["took"])))
    return found


def beats(trace):
    """Each beat writes its batches, syncs, writes two roots, syncs, and may
    read then. The incomplete ones at both ends are left out."""
    root = ("W", PAGE)
    ending, words, found = [("S", 0), root, root, ("S", 0)], [], []
    ended = False
    for call in trace:
        if call[1] == "W" and ended:
            found.append([])
            ended = False
        if found:
            found[-1].append(call)
        if call[1] in "WS":
            words = [*words[-3:], call[1:3]]
            ended = words == ending
    return found[:-1]


def shape(beat):
    """Kinds and sizes in order. Use bytes for a non-integral number of pages."""
    words = []
    for _, kind, size, *_ in beat:
        if kind == "S":
            words.append(kind)
        elif size % PAGE:
            words.append(f"{kind}{size}B")
        else:
            words.append(f"{kind}{size // PAGE}")
    counted = [(word, len(list(same))) for word, same in itertools.groupby(words)]
    return " ".join(f"{n}x{word}" if n > 2 else " ".join([word] * n) for word, n in counted)


def describe(trace, interval, began, end):
    """The beats that began in that time. The trace has more on both sides."""
    found = beats(trace)
    earlier = [beat for beat in found if beat[0][0] < began]
    later = [beat for beat in found if beat[0][0] >= end]
    inside = found[len(earlier):len(found) - len(later)]
    if not earlier or not later or not inside:
        raise ValueError("the trace does not have beats all of the time")
    starts = [beat[0][0] for beat in (earlier[-1], *inside, later[0])]
    gaps = [(b - a) * 1e3 for a, b in itertools.pairwise(starts)]

    def due(beats):
        # The first beat was due at least i intervals before the ith
        # one started. Take the tightest bound as the pace catches up.
        # A skipped beat can only make later bounds looser.
        return min(beat[0][0] - i * interval / 1000 for i, beat in enumerate(beats))

    # A delayed bounding beat may be followed by a skipped one, so the
    # starts after it need never catch up. Use the same schedule for both
    # bounds. Subtracting their positions excludes earlier skips.
    first = due(found)

    def position(beats):
        # Starts can be a little earlier than the estimated schedule
        # after a skip. Allow 1% of an interval for timing jitter.
        return math.floor((due(beats) - first) * 1e3 / interval + 0.01)

    expected = position(later) - position(found[len(earlier) - 1:])
    # Parallel reads can finish in a different order from their starts.
    lengths = [(max(call[0] + call[4] for call in beat) - beat[0][0]) * 1e3
               for beat in inside]

    def spread_of(values):
        return {"min": round(min(values), 2), "median": round(statistics.median(values), 2),
                "mean": round(statistics.fmean(values), 2), "max": round(max(values), 2)}

    return {"beats": len(inside),
            "shapes": dict(collections.Counter(map(shape, inside))),
            "missed": max(0, expected - len(gaps)),
            "ms_between_beats": spread_of(gaps), "ms_of_a_beat": spread_of(lengths),
            "bytes_a_beat": {
                name: round(sum(c[2] for b in inside for c in b if c[1] == kind) / len(inside))
                for name, kind in (("written", "W"), ("read", "R"))}}


def observe_trace(args, case, turn):
    interval, orders = interval_ms(case), list(itertools.permutations(KINDS))
    margin, result = 3 * interval / 1000, {"case": case}
    with Volume(args.binaries, args.work, SMALL, case) as volume:
        volume.fill()
        path = str(volume.root / "container")
        for kind in orders[turn % len(orders)]:
            log = args.traces / f"container-{os.getpid()}-{next(args.count)}.strace"
            try:
                with volume.attached(trace=log) as client:
                    os.sync()
                    time.sleep(max(1, 2 * margin))
                    number, before, began = 0, disk_traffic(args.work), time.time()
                    if kind == "idle":
                        time.sleep(args.seconds)
                    while kind != "idle" and time.time() < began + args.seconds:
                        offset = random.randrange(client.bytes // PAGE) * PAGE
                        if kind == "random read":
                            client.handle.pread(PAGE, offset)
                        else:
                            client.handle.pwrite(os.urandom(PAGE), offset)
                            if (number + 1) % 16 == 0:
                                client.handle.flush()
                        number += 1
                    end, after = time.time(), disk_traffic(args.work)
                    if kind != "idle" and not number:
                        raise ValueError(f"no requests for {kind}, increase --seconds")
                    time.sleep(2 * margin)
                with open(log) as lines:
                    trace = calls(lines, path, began - margin, end + margin)
            finally:
                if not args.keep_traces:
                    log.unlink(missing_ok=True)
            seen = describe(trace, interval, began, end)
            read, written = (n / (end - began) / 2**20 for n in disk_delta(before, after))
            # A beat can straddle either sample. Count individual writes
            # that started in the window, keeping whole beats for describe.
            window_bytes = sum(size for at, op, size, *_ in trace
                               if op == "W" and began <= at < end)
            traced = window_bytes / (end - began) / 2**20
            if written > 1.2 * traced + 0.5:
                raise ValueError(f"other programs write to the disk: {written:.1f} MiB/s of it, "
                                 f"{traced:.1f} of the container")
            result[kind] = {
                "client_requests": number, "seconds": round(end - began, 1), **seen,
                "disk_mib_per_second": {"written": round(written, 1), "read": round(read, 1)}}
    result["one_shape"] = one_shape([result])
    return result


def one_shape(results):
    """Whether all beats of these traces had it."""
    return len(set().union(*(result[kind]["shapes"] for result in results for kind in KINDS))) == 1


# ------------------------------------------------------------------- speed

def places(load, volume_bytes, seed=1):
    """Every place of the volume once."""
    blocks = range(volume_bytes // load.size)
    if "random" in load.name:
        blocks = random.Random(seed).sample(blocks, len(blocks))
    return (block * load.size for block in blocks)


def load(client, load, where, buffers, seconds, clock=time.monotonic):
    """Keep `load.depth` requests waiting until the time or the volume is at
    its end. Each buffer is used again: libnbd's Python binding never frees one
    that it was given, and memory lost to that is missing in the page cache of
    what is measured."""
    waiting, latencies = {}, []
    free, end = list(buffers), clock() + seconds
    while True:
        while free and (now := clock()) < end and (place := next(where, None)) is not None:
            buffer = free.pop()
            waiting[client.submit(load.name, buffer, place)] = now, buffer
        if not waiting:
            return latencies
        done = client.finished(list(waiting))
        now = clock()
        for request in done:
            began, buffer = waiting.pop(request)
            latencies.append(now - began)
            free.append(buffer)


def percentile_ms(latencies, percent):
    ordered = sorted(latencies)
    at = min(len(ordered) * percent // 100, len(ordered) - 1)
    return round(ordered[at] * 1e3, 2)


def middle(rounds):
    """The median of every number of several rounds of the same."""
    first = rounds[0]
    if isinstance(first, dict):
        return {key: middle([r[key] for r in rounds]) for key in first}
    return statistics.median(rounds) if isinstance(first, (int, float)) else first


def measure_speed(args, case, _turn):
    result = {"case": case}
    began = time.monotonic()
    with Volume(args.binaries, args.work, LARGE, case) as volume:
        result["create_s"] = round(time.monotonic() - began, 1)
        os.sync()
        times, before, began = {}, disk_traffic(args.work), time.monotonic()
        volume.fill(times)
        result["fill_s"] = round(time.monotonic() - began, 1)
        result["fill_peak_rss_mib"] = times["peak_rss_mib"]
        os.sync()
        _, written = disk_delta(before, disk_traffic(args.work))
        result["fill_written_per_byte"] = round(written / (256 << 20), 1)
        result["disk_mib"] = sum(p.stat().st_blocks for p in files(volume.root)) // 2048
        for one in LOADS:
            # Before the attach for its own time, and after it for the reads
            # of the load: an attach may read half of the container.
            volume.forget()
            times = {}
            with volume.attached(times) as client:
                volume.forget()
                where = places(one, client.bytes)
                buffers = [client.buffer(one.size) for _ in range(one.depth)]
                attached = disk_traffic(args.work)
                began = time.monotonic()
                latencies = load(client, one, where, buffers, args.seconds)
                took = time.monotonic() - began
                loaded = disk_traffic(args.work)
            if not latencies or took <= 0:
                raise ValueError(f"no timing samples for {one.name}, increase --seconds")
            os.sync()
            read, written = disk_delta(attached, loaded)
            _, written_at_detach = disk_delta(loaded, disk_traffic(args.work))
            moved = len(latencies) * one.size
            result[f"{one.size // 1024} KiB {one.name}, {one.depth} at a time"] = {
                "seconds": round(took, 1),
                "per_second": round(len(latencies) / took, 1),
                "mib_per_second": round(moved / took / 2**20, 2),
                "p50_ms": percentile_ms(latencies, 50),
                "p99_ms": percentile_ms(latencies, 99),
                "read_per_byte": round(read / moved, 1),
                "written_per_byte": round((written + written_at_detach) / moved, 1),
                **times}
    return result


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("what", choices=("copies", "trace", "speed"))
    parser.add_argument("--binaries", type=pathlib.Path, default=pathlib.Path("target/release"),
                        help="where maki and libmaki_nbdkit.so are")
    parser.add_argument("--work", type=pathlib.Path, required=True,
                        help="a directory on the disk to measure, with room for the volumes")
    parser.add_argument("--case", action="append", required=True)
    parser.add_argument("--seconds", type=float, default=12, help="trace, speed: for each load")
    parser.add_argument("--requests", type=int, default=200, help="copies: of each kind of work")
    # The median of what an observer sees would hide what they saw once.
    parser.add_argument("--rounds", type=int, default=1,
                        help="measure every case so often, in turns; speed adds the medians, "
                             "trace whether all rounds had one shape")
    shm = pathlib.Path("/dev/shm")
    parser.add_argument("--traces", type=pathlib.Path, default=shm if shm.is_dir() else None,
                        help="where strace writes; not on the disk to measure, if possible")
    parser.add_argument("--keep-traces", action="store_true")
    args = parser.parse_args(argv)
    if not math.isfinite(args.seconds) or args.seconds <= 0:
        parser.error("--seconds must be finite and positive")
    if args.rounds < 1 or args.requests < 1:
        parser.error("at least one")
    args.binaries, args.work = args.binaries.resolve(), args.work.resolve()
    args.traces, args.count = args.traces or args.work, itertools.count(1)
    return args


def main():
    args = arguments()
    # As with Ctrl-C: the daemon, the volume, its key and the trace are removed.
    for ending in (signal.SIGTERM, signal.SIGHUP):
        # Below nohup, the end of the terminal is not the end of a campaign.
        if signal.getsignal(ending) != signal.SIG_IGN:
            signal.signal(ending, lambda number, _: sys.exit(128 + number))
    measure = {"copies": observe_copies, "trace": observe_trace, "speed": measure_speed}[args.what]
    seen = collections.defaultdict(list)
    for turn in range(args.rounds):
        for case in args.case:
            result = measure(args, case, turn)
            seen[case].append(result)
            print(json.dumps(result), flush=True)
    for case, results in seen.items() if args.rounds > 1 else ():
        if args.what == "speed":
            print(json.dumps({"median_of": len(results), **middle(results)}), flush=True)
        elif args.what == "trace":
            print(json.dumps({"case": case, "all_of": len(results),
                              "one_shape": one_shape(results)}), flush=True)


if __name__ == "__main__":
    sys.exit(main())
