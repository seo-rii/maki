#!/usr/bin/env python3
"""The parser fuzz qualification (.github/workflows/fuzz-qualification.yml).

SPEC §56 asks for 24 CPU-hours of coverage-guided fuzzing per parser target
(docs/testing.md, "Fuzz qualification"). A hosted runner has 4 vCPUs and a
job may run 6 hours, so a target's CPU-hours are split over shards: jobs of
one libFuzzer process per vCPU on one shared corpus, all fuzzing the same
build. The shards' corpora are then merged per target. Subcommands, in the
order the workflow runs them:

plan      the shards of the selected targets, as the fuzzing job's matrix
max-len   a target's -max_len (also used by the fuzz job of ci.yml)
run       one shard: run each of its libFuzzer processes until the kernel
          has charged it its share of CPU time, and record that time, its
          executions and coverage, and the inputs it failed on
merge     unpack the archive of each of a target's planned shards, merge
          the seeds, the kept corpus and those corpora into one corpus, and
          record the shards it merged, the coverage that corpus reaches and
          the inputs the merge failed on
summary   every target's evidence and verdict; fails unless every target
          qualified

and, by hand after a campaign:

keep      take a target's merged corpus from the merge's archive into
          fuzz/corpus-min/<target>, the kept corpus that the fuzz job of
          ci.yml, every later campaign and the stable replay
          (fuzz/harness/tests/review_fuzz_corpus.rs) read beside the seeds

Only the standard library; Linux (os.waitid, os.wait4).
"""

import argparse
from contextlib import contextmanager
import hashlib
import io
import json
import math
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "fuzz" / "Cargo.toml"
SEEDS = ROOT / "fuzz" / "seeds"
# What a campaign's merge kept, one directory per target (`keep`): read
# after the seeds, never written by a run.
KEPT = ROOT / "fuzz" / "corpus-min"

# libFuzzer's own limit when -max_len is not given.
LIBFUZZER_MAX_LEN = 4096
# Targets whose readers check a bound on a longer input: each length lies
# beyond that bound, so a run can reach both sides of it, and is at least
# the target's largest committed seed (libFuzzer cuts a longer input it
# reads to -max_len).
MAX_LEN = {
    # A superblock is a 4096-byte frame after the byte that selects the
    # decoder.
    "format_decoders": 8192,
    "format_records": 8192,
    # The journal scanner reads a payload in chunks of 64 KiB: the target's
    # 18 bytes and one record whose payload is one byte longer.
    "journal_scan": 70000,
    # A gRPC method path is at most 65,534 bytes long.
    "config_parse": 70000,
    # The handshake client reads at most 64 KiB.
    "nbd_handshake": 70000,
    # The reader takes up to eight datagrams of up to 16 KiB each.
    "nbd_netlink": 140000,
    # A rollback manifest lists at most 4096 files, and one more takes
    # about 171,000 bytes; the remote witness state is at most 64 KiB long.
    "backing_records": 180000,
    # A frame carries at most 64 KiB.
    "witness_rpc": 70000,
    # etcd's answer is at most 256 KiB long, the witness state in it at
    # most 64 KiB.
    "witness_etcd": 270000,
    # The helper reads at most 64 KiB of a command's output.
    "helper_reports": 70000,
}
# The fuzz job of ci.yml uses the same limits per input.
TIMEOUT_SECONDS = 25
RSS_LIMIT_MB = 2048
# A process is not charged all of its wall time: a target that waits for a
# thread of its own (nbd_handshake's server) or for the filesystem
# (helper_sysfs on a disk, below) is charged less. So each process fuzzes in
# rounds on the
# shard's corpus until it has been charged its share, within the shard's
# wall time, which is this many times the share. A round after the first
# lasts what is missing, and at least a minute.
HEADROOM = 1.5
MIN_ROUND_SECONDS = 60
# A hosted runner has 4 vCPUs; a job may run 6 hours (360 minutes),
# checkout, download and uploads included.
WORKERS = 4
MAX_SHARD_HOURS = 5
JOB_MINUTES = 360
# GitHub runs at most 20 of an account's jobs at once and at most 256 jobs
# of one matrix.
MAX_PARALLEL = 20
MAX_JOBS = 256
# A process that has not ended this long after its time limit is
# interrupted (libFuzzer then prints its final statistics), and killed a
# minute later.
GRACE_SECONDS = 600
KILL_AFTER_SECONDS = 60
# When GitHub interrupts the step (its time limit, a cancelled run), the
# runner sends the step's process SIGINT, then SIGTERM 7.5 s later and kills
# it 2.5 s after that (actions/runner, ProcessInvoker.cs). The workflow
# execs this script as the step's process. It then interrupts every
# libFuzzer process at once, kills one still running this long after, and
# writes its record well before the SIGTERM.
INTERRUPT_KILL_AFTER_SECONDS = 2
# A round that exits 0 before half of its time (libFuzzer runs to
# -max_total_time) is not followed by more than this many such rounds.
MAX_EARLY_ROUNDS = 3
# The prefixes of the inputs libFuzzer writes when it stops on one: a crash
# (a panic, an abort or a sanitizer report), an input that ran longer than
# -timeout, one that took more memory than -rss_limit_mb, a leak.
# `slow-unit-` inputs are only reported.
FAILING_ARTIFACTS = ("crash", "timeout", "oom", "leak")
# libFuzzer's -merge=1 runs an inner process over the inputs and prints
# this line before each run of it. An input that fails the inner process is
# written to -artifact_prefix as above and left out, and the inner process
# runs again: the merge still exits 0, so a second attempt is a failure.
MERGE_ATTEMPT = re.compile(r"^MERGE-OUTER: attempt (\d+)$", re.MULTILINE)
# The processes' temporary directory goes on this memory filesystem where
# there is one: helper_sysfs builds a directory tree for every input. In a
# run on the host this was written on, a process was charged 36 % of its
# wall time with its trees on the disk and 91 % on /dev/shm, with twelve
# times the executions; a runner's disk was not measured.
MEMORY_TEMP = Path("/dev/shm")
TARGET_NAME = re.compile(r"[a-z0-9_]+")
# The fuzz job uploads its shard's output directory (`shard`, as `run`
# writes it) as this one tar archive in the artifact shard_artifact(target,
# shard), and the merge job the merged corpus as one archive too:
# upload-artifact@v4 lists a directory's files with @actions/glob, which
# spreads each directory's entries into one call and fails with "Maximum
# call stack size exceeded" beyond about 123,000 of them (measured on Node
# 22; the action declares node20), and a 24 CPU-hour shard's corpus held up
# to 405,750 inputs. The merge job downloads each shard's artifact to a
# directory named after it.
SHARD_ARCHIVE = "shard.tar"
# PEP 706's filter for archives of plain data, where this Python has it
# (3.12, and 3.11.4 and the other backports); unpack checks the members
# before either way.
EXTRACT = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}

STATUS = re.compile(
    r"^#(\d+)\s+(INITED|NEW|REDUCE|pulse|RELOAD|DONE)\s+cov: (\d+) ft: (\d+) corp: (\d+)/(\S+)",
    re.MULTILINE)
FINAL_STATS = {
    "executions": "number_of_executed_units",
    "exec_per_second": "average_exec_per_sec",
    "new_units": "new_units_added",
    "slowest_unit_seconds": "slowest_unit_time_sec",
    "peak_rss_mb": "peak_rss_mb",
}
ERROR = re.compile(r"^(==\d+== ?ERROR: .*|.*panicked at .*|ALARM: working on the last Unit.*)$",
                   re.MULTILINE)


def fail(message):
    raise SystemExit(f"fuzz-campaign: {message}")


def manifest_targets(text):
    """The [[bin]] names of fuzz/Cargo.toml, in order, read line by line: a
    Windows checkout may end its lines with CRLF."""
    lines = [line.strip() for line in text.splitlines()]
    names = []
    for index, line in enumerate(lines):
        if line != "[[bin]]":
            continue
        for following in lines[index + 1:]:
            if following.startswith("["):
                break
            match = re.fullmatch(r'name = "([^"]+)"', following)
            if match:
                names.append(match.group(1))
                break
    return names


def max_len(target):
    return MAX_LEN.get(target, LIBFUZZER_MAX_LEN)


def positive(text, name, highest, integer=False):
    try:
        value = int(text) if integer else float(text)
    except (TypeError, ValueError):
        fail(f"{name} must be a {'whole ' if integer else ''}number, not {text!r}")
    if not math.isfinite(value) or value <= 0 or value > highest:
        fail(f"{name} must be above 0 and at most {highest}, not {text!r}")
    return value


def select(selection, available):
    """The targets `selection` names ("all", or names separated by spaces or
    commas), in the manifest's order."""
    words = [word for word in re.split(r"[\s,]+", selection.strip()) if word]
    if not words:
        fail("no target selected")
    if words == ["all"]:
        return list(available)
    unknown = [word for word in words if word not in available]
    if unknown:
        fail(f"fuzz/Cargo.toml has no target {', '.join(unknown)} "
             f"(it has {', '.join(available)})")
    return [target for target in available if target in words]


def step_minutes(seconds):
    """The fuzzing step's time limit: the shard's wall time, the grace
    before a process is interrupted, the minute before it is killed, and ten
    minutes to record and upload."""
    return math.ceil((seconds + GRACE_SECONDS + KILL_AFTER_SECONDS) / 60) + 10


def plan(selection, cpu_hours, shard_hours, max_parallel, workers=WORKERS, available=None):
    """Split each selected target's CPU-hours into equal shares of the
    processes of equal shards: `workers` processes a shard, each with at
    most `shard_hours` of wall time and a share of CPU time HEADROOM times
    smaller."""
    if available is None:
        available = manifest_targets(MANIFEST.read_text(encoding="utf-8"))
    for target in available:
        if not TARGET_NAME.fullmatch(target):
            fail(f"target name {target!r} is not lower-case letters, digits and underscores")
    cpu_hours = positive(cpu_hours, "cpu_hours", 1000)
    shard_hours = positive(shard_hours, "shard_hours", MAX_SHARD_HOURS)
    max_parallel = positive(max_parallel, "max_parallel", MAX_PARALLEL, integer=True)
    workers = positive(workers, "workers", 64, integer=True)
    targets = select(selection, available)
    wall_seconds = math.floor(shard_hours * 3600)
    if wall_seconds < 1:
        fail("shard_hours must cover at least one whole second")
    per_worker = cpu_hours * 3600 / workers
    shards = math.ceil(per_worker * HEADROOM / wall_seconds)
    cpu_seconds = max(1, math.ceil(per_worker / shards))
    minutes = step_minutes(wall_seconds)
    if minutes > JOB_MINUTES - 20:
        fail(f"a shard of {wall_seconds} s needs a {minutes}-minute step, "
             f"beyond a {JOB_MINUTES}-minute job")
    jobs = len(targets) * shards
    if jobs > MAX_JOBS:
        fail(f"{jobs} shards, beyond the {MAX_JOBS} jobs of one matrix: "
             "select fewer targets or raise shard_hours")
    matrix = [{"target": target, "shard": shard, "shards": shards, "cpu_seconds": cpu_seconds,
               "wall_seconds": wall_seconds, "workers": workers, "max_len": max_len(target),
               "minutes": minutes}
              for target in targets for shard in range(1, shards + 1)]
    return {"targets": targets, "cpu_hours": cpu_hours, "shard_hours": shard_hours,
            "workers": workers, "shards": shards, "cpu_seconds": cpu_seconds,
            "wall_seconds": wall_seconds, "max_parallel": max_parallel, "matrix": matrix}


def compact(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


@contextmanager
def snapshot_binary(binary, out):
    """Keep the image executed and hashed throughout a shard or merge."""
    with tempfile.TemporaryDirectory(prefix=".fuzzer-", dir=out) as directory:
        copy = Path(directory) / Path(binary).name
        shutil.copy2(binary, copy)
        yield copy


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def files_in(directory, *, recursive=False):
    """Count regular corpus files, including subdirectories when counting libFuzzer seeds."""
    count = size = 0
    if directory.is_dir():
        entries = directory.rglob("*") if recursive else directory.iterdir()
        for entry in entries:
            if entry.is_file():
                count += 1
                size += entry.stat().st_size
    return count, size


def kept_corpus(kept):
    """(directory, inputs, bytes) of the kept corpus `kept`, which a run and
    a merge read after the seeds; directory is None, and nothing is read,
    without one (no campaign's corpus has been kept for the target)."""
    if kept is None or not os.path.lexists(kept):
        return None, 0, 0
    kept = Path(kept)
    if not kept.is_dir():
        fail(f"the kept corpus {kept} is not a directory")
    inputs, size = files_in(kept, recursive=True)
    return kept, inputs, size


def corpus_hashes(directory):
    """A content identity independent of input names and directory iteration order."""
    if directory is None or not directory.exists():
        return []
    return sorted(bytes.fromhex(sha256(path)) for path in directory.rglob("*") if path.is_file())


def corpus_digest(hashes):
    return hashlib.sha256(b"".join(hashes)).hexdigest()


def shard_corpus(directory, interrupted):
    """Count and fingerprint the input files libFuzzer reads from a corpus."""
    hashes = []
    size = 0
    pending = [directory]
    while pending:
        with os.scandir(pending.pop()) as entries:
            for entry in entries:
                if interrupted.is_set():
                    return None
                if entry.is_dir(follow_symlinks=False):
                    # ListFilesInDirRecursive skips dot directories but reads dot files.
                    if not entry.name.startswith("."):
                        pending.append(entry.path)
                elif entry.is_file():
                    hashes.append(bytes.fromhex(sha256(Path(entry.path))))
                    size += entry.stat().st_size
    return {"inputs": len(hashes), "bytes": size, "sha256": corpus_digest(sorted(hashes))}


def asan_environment():
    """The environment `cargo fuzz run` gives an AddressSanitizer target."""
    environment = dict(os.environ)
    options = environment.get("ASAN_OPTIONS", "")
    environment["ASAN_OPTIONS"] = (options + ":" if options else "") + "detect_odr_violation=0"
    return environment


def parse_log(lines):
    """Read a worker log once, keeping its last status and first seed, INITED,
    error and final statistics."""
    found = dict.fromkeys(("seed", "last_status", "runs", "cov", "ft", "corpus_inputs",
                           "corpus_size", "inited_cov", "inited_ft", "error", *FINAL_STATS))
    if isinstance(lines, str):
        lines = io.StringIO(lines)
    for line in lines:
        if line.startswith("#"):
            status = STATUS.match(line)
            if status:
                runs, event, cov, ft, inputs, size = status.groups()
                found.update(last_status=event, runs=int(runs), cov=int(cov), ft=int(ft),
                             corpus_inputs=int(inputs), corpus_size=size)
                if event == "INITED" and found["inited_cov"] is None:
                    found.update(inited_cov=int(cov), inited_ft=int(ft))
        if found["seed"] is None and line.startswith("INFO: Seed: "):
            seed = re.match(r"^INFO: Seed: (\d+)$", line)
            if seed:
                found["seed"] = int(seed.group(1))
        if line.startswith("stat::"):
            for key, stat in FINAL_STATS.items():
                if found[key] is None:
                    value = re.match(rf"^stat::{stat}:\s+(\d+)$", line)
                    if value:
                        found[key] = int(value.group(1))
        if found["error"] is None:
            error = ERROR.match(line)
            if error:
                found["error"] = error.group(1).strip()
    return found


def artifacts_in(directory):
    """Each input libFuzzer wrote to `directory` (its -artifact_prefix),
    with its kind: the prefix of its name."""
    found = []
    for entry in sorted(Path(directory).iterdir()):
        if entry.is_file():
            kind = entry.name.split("-", 1)[0] if "-" in entry.name else entry.name
            if entry.name.startswith("slow-unit-"):
                kind = "slow-unit"
            found.append({"name": entry.name, "kind": kind, "bytes": entry.stat().st_size})
    return found


def host():
    model = None
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                model = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    return {"vcpus": os.cpu_count(), "cpu": model, "kernel": platform.release(),
            "image": " ".join(filter(None, (os.environ.get("ImageOS"),
                                            os.environ.get("ImageVersion")))) or None}


def temporary_root():
    if MEMORY_TEMP.is_dir() and os.access(MEMORY_TEMP, os.W_OK | os.X_OK):
        return MEMORY_TEMP
    return Path(tempfile.gettempdir())


def run(binary, target, shard, cpu_seconds, wall_seconds, workers, seeds, out,
        grace=GRACE_SECONDS, kill_after=KILL_AFTER_SECONDS, temp=None,
        min_round=MIN_ROUND_SECONDS, poll=1.0, kept=None):
    """Fuzz one shard: `workers` libFuzzer processes on one corpus, from
    `seeds` and the `kept` corpus where there is one, each in rounds until
    the kernel has charged it `cpu_seconds`, none started once
    `wall_seconds` are spent, with a temporary directory of the shard's own
    below `temp` (by default /dev/shm where it can be written). Returns the
    shard's record."""
    workers = positive(workers, "workers", 64, integer=True)
    for name, seconds in (("cpu_seconds", cpu_seconds), ("wall_seconds", wall_seconds)):
        if not math.isfinite(seconds) or seconds <= 0:
            fail(f"{name} must be finite and positive")
    if not TARGET_NAME.fullmatch(target):
        fail(f"target name {target!r} is not lower-case letters, digits and underscores")
    seeds = Path(seeds)
    seed_inputs, seed_bytes = files_in(seeds, recursive=True)
    if not seed_inputs:
        fail(f"{seeds} holds no seeds")
    kept, kept_inputs, kept_bytes = kept_corpus(kept)
    # libFuzzer writes new inputs to the first directory only.
    inputs_read = [str(seeds)] + ([str(kept)] if kept is not None else [])
    out = Path(out)
    corpus, artifacts, logs = out / "corpus", out / "artifacts", out / "logs"
    if any(path.exists() for path in (corpus, artifacts, logs, out / "shard.json")):
        fail(f"{out} already holds shard output; choose a fresh output directory")
    logs.mkdir(parents=True, exist_ok=False)
    corpus.mkdir()
    artifacts.mkdir()
    length = max_len(target)
    options = [f"-max_len={length}", f"-timeout={TIMEOUT_SECONDS}",
               f"-rss_limit_mb={RSS_LIMIT_MB}", "-print_final_stats=1",
               f"-artifact_prefix={artifacts}/"]
    environment = asan_environment()
    shard_temp = Path(tempfile.mkdtemp(prefix=f"maki-fuzz-{target}-{shard}-",
                                       dir=temp if temp is not None else temporary_root()))
    environment["TMPDIR"] = str(shard_temp)
    lock = threading.Lock()
    # pid: [worker, round, deadline, interrupted]
    live = {}
    # Held until every process is reaped here: a Popen object collected
    # while its process runs is reaped by the next Popen's cleanup.
    processes = {}
    # `wake` wakes the watchdog at once when the step is interrupted.
    finished, interrupted, wake = threading.Event(), threading.Event(), threading.Event()
    began = time.monotonic()
    workers_records = {worker: {"worker": worker, "rounds": [], "ended_early": False}
                       for worker in range(1, workers + 1)}
    early = dict.fromkeys(workers_records, 0)

    def start(worker, seconds):
        rounds = workers_records[worker]["rounds"]
        log = logs / f"worker-{worker}-round-{len(rounds) + 1}.log"
        with open(log, "wb") as handle:
            process = subprocess.Popen(
                [str(executable), f"-max_total_time={seconds}", *options, str(corpus), *inputs_read],
                stdin=subprocess.DEVNULL, stdout=handle, stderr=subprocess.STDOUT,
                env=environment)
        processes[process.pid] = process
        record = {"round": len(rounds) + 1, "seconds": seconds, "stopped": False,
                  "log": str(log.relative_to(out)), "started": time.monotonic()}
        rounds.append(record)
        with lock:
            live[process.pid] = [worker, record, record["started"] + seconds + grace, False]

    def charged(worker):
        return sum(record["cpu_seconds"] for record in workers_records[worker]["rounds"]
                   if "cpu_seconds" in record)

    def next_round(worker, record):
        """The seconds of the worker's next round, or None."""
        if interrupted.is_set() or record["stopped"] or record["exit"] != 0:
            return None
        missing = cpu_seconds - charged(worker)
        if missing <= 0:
            return None
        early[worker] = early[worker] + 1 if record["wall_seconds"] < record["seconds"] / 2 else 0
        if early[worker] >= MAX_EARLY_ROUNDS:
            workers_records[worker]["ended_early"] = True
            return None
        left = math.floor(wall_seconds - (time.monotonic() - began))
        seconds = min(max(math.ceil(missing), min_round), left)
        return seconds if seconds >= min_round else None

    def watchdog():
        # Interrupt a process past its deadline, and kill one that outlives
        # that by kill_after; when the step is interrupted, interrupt every
        # process at once and kill one that outlives that by
        # INTERRUPT_KILL_AFTER_SECONDS.
        hurried = set()
        while not finished.is_set():
            if interrupted.is_set():
                finished.wait(0.05)
            else:
                wake.wait(poll)
            now = time.monotonic()
            with lock:
                for pid, entry in live.items():
                    if not entry[3] and (interrupted.is_set() or now >= entry[2]):
                        entry[1]["stopped"] = True
                        entry[1]["stop"] = "interrupted" if interrupted.is_set() else "deadline"
                        entry[2] = now + (INTERRUPT_KILL_AFTER_SECONDS if interrupted.is_set()
                                          else kill_after)
                        entry[3] = True
                        os.kill(pid, signal.SIGINT)
                    elif entry[3] and now >= entry[2]:
                        os.kill(pid, signal.SIGKILL)
                    if interrupted.is_set() and pid not in hurried:
                        hurried.add(pid)
                        entry[2] = min(entry[2], now + INTERRUPT_KILL_AFTER_SECONDS)

    def interrupt(*_):
        interrupted.set()
        wake.set()

    def reap():
        while True:
            with lock:
                if not live:
                    return
                for pid in live:
                    ended, status, usage = os.wait4(pid, os.WNOHANG)
                    if ended:
                        break
                else:
                    ended = 0
                if ended:
                    entry = live.pop(ended)
                    processes[ended].returncode = os.waitstatus_to_exitcode(status)
            if not ended:
                time.sleep(min(poll, 0.05))
                continue
            worker, record = entry[0], entry[1]
            record["wall_seconds"] = round(time.monotonic() - record.pop("started"), 3)
            record["exit"] = os.WEXITSTATUS(status) if os.WIFEXITED(status) else None
            record["signal"] = os.WTERMSIG(status) if os.WIFSIGNALED(status) else None
            record["user_seconds"] = round(usage.ru_utime, 3)
            record["system_seconds"] = round(usage.ru_stime, 3)
            record["cpu_seconds"] = round(usage.ru_utime + usage.ru_stime, 3)
            with (out / record["log"]).open(errors="replace") as lines:
                record.update(parse_log(lines))
            seconds = next_round(worker, record)
            if seconds is not None:
                start(worker, seconds)

    def write():
        for record in workers_records.values():
            rounds = record["rounds"]
            last = rounds[-1]
            record.update({
                "rounds_run": len(rounds),
                "cpu_seconds": round(sum(entry["cpu_seconds"] for entry in rounds), 3),
                "user_seconds": round(sum(entry["user_seconds"] for entry in rounds), 3),
                "system_seconds": round(sum(entry["system_seconds"] for entry in rounds), 3),
                "wall_seconds": round(sum(entry["wall_seconds"] for entry in rounds), 3),
                "executions": sum(entry["executions"] or 0 for entry in rounds),
                "exit": last["exit"], "signal": last["signal"],
                "stopped": any(entry["stopped"] for entry in rounds),
                "stop": last.get("stop"),
                "error": next((entry["error"] for entry in rounds if entry["error"]), None),
                "seeds": [entry["seed"] for entry in rounds],
                "cov": last["cov"], "ft": last["ft"],
            })
        found = artifacts_in(artifacts)
        # What the processes left in their temporary directory, two levels
        # deep: helper_sysfs removes its trees (docs/testing.md, "Fuzzing"),
        # but a process interrupted or killed leaves its directory and the
        # tree of the input it was reading.
        everything = list(shard_temp.rglob("*"))
        left = sorted(str(path.relative_to(shard_temp)) for path in everything
                      if len(path.relative_to(shard_temp).parts) <= 2)
        evidence = shard_corpus(corpus, interrupted)
        record = {"target": target, "shard": shard, "cpu_seconds": cpu_seconds,
                  "wall_seconds": wall_seconds, "max_len": length,
                  "temporary_directory": str(shard_temp), "left_in_temporary_directory": left,
                  "paths_left_in_temporary_directory": len(everything),
                  "timeout_seconds": TIMEOUT_SECONDS, "rss_limit_mb": RSS_LIMIT_MB,
                  "command": [Path(binary).name, "-max_total_time=<round>", *options,
                              "corpus/", "seeds/", *(["kept/"] if kept is not None else [])],
                  "binary_sha256": sha256(executable),
                  "seeds": {"inputs": seed_inputs, "bytes": seed_bytes},
                  "kept": {"inputs": kept_inputs, "bytes": kept_bytes},
                  "corpus": evidence, "artifacts": found,
                  "interrupted": interrupted.is_set(),
                  "workers": list(workers_records.values()), "host": host()}
        record["failures"] = shard_failures(record, cpu_seconds)
        (out / "shard.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
        return record

    # Kept until the record is written: the runner's SIGTERM follows its
    # SIGINT and must not end this process before then.
    previous = {sig: signal.signal(sig, interrupt) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        with snapshot_binary(binary, out) as executable:
            for worker in workers_records:
                start(worker, max(1, min(math.ceil(cpu_seconds), wall_seconds)))
            guard = threading.Thread(target=watchdog, daemon=True)
            guard.start()
            try:
                reap()
            finally:
                finished.set()
                wake.set()
                guard.join()
            return write()
    finally:
        # A later start or a log read can fail while another child is live.
        remaining = [process for process in processes.values() if process.returncode is None]
        for process in remaining:
            process.kill()
        for process in remaining:
            process.wait()
        shutil.rmtree(shard_temp, ignore_errors=True)
        for sig, handler in previous.items():
            signal.signal(sig, handler)

def shard_failures(record, cpu_share):
    """Why a shard did not qualify: the step or a process was interrupted
    or stopped at its deadline, a process exited nonzero, ended
    MAX_EARLY_ROUNDS rounds in a row early or was not charged its share, a
    round that exited 0 printed no executed inputs in its final statistics,
    or a process wrote a failing input."""
    reasons = ["the step was interrupted"] if record.get("interrupted") else []
    seeds = record.get("seeds")
    if not isinstance(seeds, dict) or type(seeds.get("inputs")) is not int or seeds["inputs"] <= 0:
        reasons.append("the shard had no seed inputs")
    for worker in record["workers"]:
        if worker.get("stopped") and worker.get("stop") == "interrupted":
            reasons.append(f"process {worker['worker']} was interrupted with the step")
        elif worker.get("stopped"):
            reasons.append(f"process {worker['worker']} was stopped at its deadline")
        elif worker.get("exit") != 0:
            how = (f"signal {worker['signal']}" if worker.get("signal") is not None
                   else f"status {worker.get('exit')}")
            reasons.append(f"process {worker['worker']} ended with {how}"
                           + (f": {worker['error']}" if worker.get("error") else ""))
        elif worker.get("ended_early"):
            reasons.append(f"process {worker['worker']} ended {MAX_EARLY_ROUNDS} rounds in a row "
                           "before half of their time")
        elif (worker.get("cpu_seconds") or 0) < cpu_share:
            reasons.append(f"process {worker['worker']} was charged {worker['cpu_seconds']:.0f} "
                           f"of its {cpu_share:g} CPU seconds "
                           f"in {record.get('wall_seconds'):g} s")
        elif type(worker.get("executions")) is not int or worker["executions"] <= 0:
            reasons.append(f"process {worker['worker']} has no executed inputs")
        if worker.get("exit") == 0 and not worker.get("stopped"):
            rounds = worker.get("rounds")
            if (not isinstance(rounds, list) or not rounds or type(worker.get("rounds_run")) is not int
                    or len(rounds) != worker["rounds_run"]):
                reasons.append(f"process {worker['worker']} has incomplete round evidence")
            else:
                for index, entry in enumerate(rounds, 1):
                    if (not isinstance(entry, dict) or type(entry.get("round")) is not int
                            or entry["round"] != index or type(entry.get("exit")) is not int
                            or entry["exit"] != 0 or "signal" not in entry or entry["signal"] is not None
                            or entry.get("stopped") is not False):
                        reasons.append(f"process {worker['worker']} round {index} did not complete normally")
                    elif type(entry.get("executions")) is not int or entry["executions"] <= 0:
                        # Exit status and CPU time are not the evidence: a
                        # round without libFuzzer's final statistics (a
                        # format that changed, none printed) is no proof
                        # that it fuzzed, whatever the other rounds executed.
                        reasons.append(f"process {worker['worker']} round {index} printed no executed inputs")
    for artifact in record["artifacts"]:
        if artifact["kind"] in FAILING_ARTIFACTS:
            reasons.append(f"{artifact['kind']} input {artifact['name']}")
    return reasons


def run_group(command, log_path, environment, interrupted):
    """Run `command` in a process group of its own (libFuzzer's merge runs
    an inner process), and when `interrupted` is set, interrupt the group
    and kill it INTERRUPT_KILL_AFTER_SECONDS later. Returns its status."""
    with open(log_path, "wb") as log:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log,
                                   stderr=subprocess.STDOUT, env=environment,
                                   start_new_session=True)
    signalled = None
    while True:
        try:
            status = process.wait(timeout=0.05)
            break
        except subprocess.TimeoutExpired:
            pass
        if interrupted.is_set():
            now = time.monotonic()
            if signalled is None:
                signalled = now
                os.killpg(process.pid, signal.SIGINT)
            elif now - signalled >= INTERRUPT_KILL_AFTER_SECONDS:
                os.killpg(process.pid, signal.SIGKILL)
    if interrupted.is_set():
        # What the group's leader left of it.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    return status


def shard_artifact(target, shard):
    return f"fuzz-shard-{target}-{shard}"


def remove(tree, interrupted):
    """Remove the file or directory tree `tree`, looking at `interrupted`
    before each entry: shutil.rmtree took 46.4 s for an unpacked corpus of
    405,750 inputs on the host this was written on. Returns whether it
    removed it all; at an interrupt, what is left stays."""
    tree = Path(tree)
    if not os.path.lexists(tree):
        return True
    if tree.is_symlink() or not tree.is_dir():
        tree.unlink()
        return True
    for directory, subdirectories, files in os.walk(tree, topdown=False):
        for name in files + subdirectories:
            if interrupted.is_set():
                return False
            path = os.path.join(directory, name)
            if os.path.isdir(path) and not os.path.islink(path):
                os.rmdir(path)
            else:
                os.unlink(path)
    os.rmdir(tree)
    return True


def unpack(archive, directory, interrupted):
    """Unpack the shard archive `archive` into `directory`, replacing an
    earlier unpacking there. Returns None, or why it did not. It looks at
    `interrupted` before each member it reads and each it unpacks: the
    runner kills the step 10 s after its interrupt, and listing an archive
    of 405,755 members took 9.8 s on the host this was written on. What an
    interrupted unpacking left stays where it is, unmerged, as removing it
    could take as long."""
    name = f"{directory.name}/{archive.name}"
    if not archive.is_file():
        return f"no {name}"
    unpacked = directory / "shard"
    stopped = "the merge was interrupted while it unpacked it"
    try:
        if not remove(unpacked, interrupted):
            return stopped
    except OSError as error:
        return f"{name}: an earlier unpacking of it could not be removed: {error}"
    try:
        with tarfile.open(archive, "r:") as handle:
            members = []
            for member in handle:
                if interrupted.is_set():
                    return stopped
                parts = PurePosixPath(member.name).parts
                if parts[:1] != ("shard",) or ".." in parts or not (member.isfile() or member.isdir()):
                    return (f"{name} holds {member.name!r}, which is not a file or directory "
                            "below shard/")
                members.append(member)
            # An archive ends with two zero blocks after its last member;
            # tarfile reads one cut in a member's header as a shorter one.
            with open(archive, "rb") as raw:
                raw.seek(handle.offset)
                if raw.read(2 * tarfile.BLOCKSIZE) != bytes(2 * tarfile.BLOCKSIZE):
                    return f"{name} does not unpack: it ends before its end-of-archive marker"
            for member in members:
                if interrupted.is_set():
                    return stopped
                handle.extract(member, directory, **EXTRACT)
    except (tarfile.TarError, OSError) as error:
        try:
            remove(unpacked, interrupted)
        except OSError:
            pass
        return f"{name} does not unpack: {error}"
    return None


def shard_corpora(shards, target, planned, interrupted=None, receipts=None):
    """Unpack the archive of each of the `planned` shards of `target`, which
    the merge job downloads to shards/<shard_artifact>/SHARD_ARCHIVE, into
    the directory it was downloaded to, and remove each archive it unpacked:
    a shard of 405,750 inputs takes 657 MB packed beside its 1.69 GB
    unpacked on the runner's disk. An archive it did not unpack is kept, to
    be looked at. Returns (sources, unmerged): the corpus of each shard
    unpacked (its shard, artifact, path, and its inputs and bytes as `run`
    counts them in the shard's record), and each planned shard without one,
    with why."""
    interrupted = interrupted or threading.Event()
    sources, unmerged = [], []
    for shard in range(1, planned + 1):
        artifact = shard_artifact(target, shard)
        directory = Path(shards) / artifact
        archive = directory / SHARD_ARCHIVE
        receipt = receipts / artifact if receipts is not None else None
        if interrupted.is_set():
            why = "the merge was interrupted before it unpacked it"
        elif (not archive.exists() and receipt is not None and receipt.is_file()
              and receipt.read_text() == str(directory.resolve())):
            why = None
        else:
            if receipt is not None:
                receipt.unlink(missing_ok=True)
            why = unpack(archive, directory, interrupted)
        corpus = directory / "shard" / "corpus"
        if why is None and not corpus.is_dir():
            why = f"{artifact}/{SHARD_ARCHIVE} holds no shard/corpus"
        if why is None:
            evidence = shard_corpus(corpus, interrupted)
            if evidence is None:
                why = "the merge was interrupted while checking the corpus"
        if why is None:
            if archive.exists():
                # Keep a receipt so a failed launch can retry from this
                # extraction while still freeing each large archive promptly.
                if receipt is not None:
                    receipts.mkdir(exist_ok=True)
                    receipt.write_text(str(directory.resolve()))
                archive.unlink()
            sources.append({"shard": shard, "artifact": artifact, "path": corpus, **evidence})
        else:
            unmerged.append({"shard": shard, "artifact": artifact, "why": why})
    return sources, unmerged


def merge(binary, target, seeds, shards, out, planned, temp=None, kept=None):
    """Unpack the archive of each of the `planned` shards below `shards`
    (shard_corpora), merge `seeds`, the `kept` corpus where there is one and
    their corpora into one corpus (libFuzzer's -merge=1 keeps the inputs
    that add coverage), then run that corpus once to read the coverage it
    reaches. Returns the record, with the shards whose corpus it merged and
    those it had none of, every input the merge wrote to its artifacts and
    the attempts it took."""
    planned = positive(planned, "planned_shards", MAX_JOBS, integer=True)
    kept = kept_corpus(kept)
    out = Path(out)
    corpus = out / "corpus"
    corpus.mkdir(parents=True, exist_ok=False)
    (out / "artifacts").mkdir(exist_ok=True)
    length = max_len(target)
    limits = [f"-max_len={length}", f"-timeout={TIMEOUT_SECONDS}", f"-rss_limit_mb={RSS_LIMIT_MB}"]
    environment = asan_environment()
    merge_temp = Path(tempfile.mkdtemp(prefix=f"maki-fuzz-merge-{target}-",
                                       dir=temp if temp is not None else temporary_root()))
    environment["TMPDIR"] = str(merge_temp)
    # As for a shard: the runner's SIGINT interrupts the merge, also while
    # it unpacks the archives, and its record is written before its SIGTERM.
    interrupted = threading.Event()
    previous = {sig: signal.signal(sig, lambda *_: interrupted.set())
                for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        receipts = out / ".unpacked-shards"
        sources, unmerged = shard_corpora(shards, target, planned, interrupted, receipts)
        with snapshot_binary(binary, out) as executable:
            record = merge_and_record(executable, target, seeds, out, corpus, sources, unmerged, planned,
                                      limits, environment, merge_temp, interrupted, kept)
        shutil.rmtree(receipts, ignore_errors=True)
        return record
    except OSError:
        if not any(corpus.iterdir()):
            corpus.rmdir()
        raise
    finally:
        shutil.rmtree(merge_temp, ignore_errors=True)
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def merge_and_record(binary, target, seeds, out, corpus, sources, unmerged, planned, limits,
                     environment, merge_temp, interrupted, kept=(None, 0, 0)):
    length = max_len(target)
    kept_directory, _, _ = kept
    with tempfile.TemporaryDirectory(dir=out, prefix=".merge-inputs-") as temporary:
        snapshot = Path(temporary) / "kept" if kept_directory is not None else None
        if snapshot is not None:
            shutil.copytree(kept_directory, snapshot)
        kept_hashes = corpus_hashes(snapshot)
        merged = run_group([str(binary), "-merge=1", *limits, f"-artifact_prefix={out / 'artifacts'}/",
                            str(corpus), str(seeds),
                            *([str(snapshot)] if snapshot is not None else []),
                            *(str(source["path"]) for source in sources)],
                           out / "merge.log", environment, interrupted)
    measured = None
    (out / "coverage.log").write_bytes(b"")
    if not interrupted.is_set():
        measured = run_group([str(binary), "-runs=0", *limits, str(corpus)],
                             out / "coverage.log", environment, interrupted)
    with (out / "merge.log").open(errors="replace") as lines:
        attempts = sum(1 for line in lines if MERGE_ATTEMPT.match(line))
    with (out / "coverage.log").open(errors="replace") as lines:
        found = parse_log(lines)
    inputs, size = files_in(corpus)
    seed_inputs, _ = files_in(Path(seeds), recursive=True)
    record = {"target": target, "max_len": length, "binary_sha256": sha256(binary),
              "seeds": seed_inputs, "kept": len(kept_hashes), "kept_sha256": corpus_digest(kept_hashes),
              "planned_shards": planned,
              "sources": [{key: source[key] for key in ("shard", "artifact", "inputs", "bytes", "sha256")}
                          for source in sources],
              "unmerged": unmerged,
              "merge_exit": merged, "attempts": attempts,
              "artifacts": artifacts_in(out / "artifacts"),
              "coverage_exit": measured, "inputs": inputs, "bytes": size,
              "cov": found["inited_cov"], "ft": found["inited_ft"], "error": found["error"],
              "interrupted": interrupted.is_set()}
    record["failures"] = merge_failures(record, planned)
    (out / "coverage.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    return record


@contextmanager
def corpus_lock(into, target):
    """Serialize recovery and publication, releasing the lock even if the process exits."""
    if os.name == "nt":
        # Windows removes a temporary file at the last close, including process exit.
        marker = into / f".{target}.lock"
        try:
            descriptor = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_TEMPORARY)
        except FileExistsError:
            fail(f"another keep is publishing {target}")
    else:
        import fcntl
        descriptor = os.open(into, os.O_RDONLY | os.O_DIRECTORY)
    try:
        if os.name != "nt":
            fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def merged_entries(archive, target, length):
    """Yield the coverage record and each size-bounded input while the archive is open."""
    try:
        with tarfile.open(archive, "r:") as handle:
            for member in handle:
                parts = PurePosixPath(member.name).parts
                if parts[:1] != ("merged",) or ".." in parts:
                    fail(f"{archive} holds {member.name!r}, which is not below merged/")
                if parts == ("merged", "coverage.json") and member.isfile():
                    try:
                        record = json.loads(handle.extractfile(member).read())
                    except ValueError as error:
                        fail(f"{archive}: merged/coverage.json is not JSON: {error}")
                    yield None, record
                    continue
                if parts[1:2] != ("corpus",) or parts == ("merged", "corpus") and member.isdir():
                    continue
                if len(parts) != 3 or not member.isfile():
                    fail(f"{archive} holds {member.name!r}, which is not a file of merged/corpus/")
                if member.size > length:
                    fail(f"{archive}: {member.name} is {member.size} bytes long, longer than "
                         f"{target}'s -max_len of {length}")
                yield member.name, handle.extractfile(member).read()
    except (tarfile.TarError, OSError) as error:
        fail(f"{archive} does not unpack: {error}")


def stage_merged(archive, target, length, seeds, staged):
    """Write kept inputs as they arrive. Retain only content identities in memory."""
    seeded = set()
    if seeds.is_dir():
        for path in seeds.rglob("*"):
            if path.is_file():
                seeded.add(hashlib.sha1(path.read_bytes()).hexdigest())
    record, inputs = None, {}
    received_bytes = kept_count = kept_bytes = 0
    for name, data in merged_entries(archive, target, length):
        if name is None:
            record = data
            continue
        digest = hashlib.sha1(data).hexdigest()
        if digest in inputs:
            fail(f"{archive} repeats a corpus input: {name}")
        inputs[digest] = hashlib.sha256(data).digest()
        received_bytes += len(data)
        if digest not in seeded:
            (staged / digest).write_bytes(data)
            kept_count += 1
            kept_bytes += len(data)
    if record is None:
        fail(f"{archive} holds no merged/coverage.json, the merge's record")
    if not isinstance(record, dict):
        fail(f"{archive}: merged/coverage.json is not a merge record")
    if record.get("target") != target:
        fail(f"{archive} is the merge of {record.get('target')!r}, not of {target}")
    if record.get("failures") != [] or record.get("interrupted") is not False:
        fail(f"{archive}: the merge of {target} did not pass: {record.get('failures')!r}")
    received = len(inputs)
    if [record.get("inputs"), record.get("bytes")] != [received, received_bytes]:
        fail(f"{archive} holds {received} inputs of {received_bytes} bytes in merged/corpus/, "
             f"but the merge recorded {record.get('inputs')!r} of {record.get('bytes')!r}")
    return record, inputs, kept_count, kept_bytes


def keep(archive, target, seeds=None, into=None):
    """Take the merged corpus of `target` from `archive` (merged.tar of the
    merge job's fuzz-corpus-<target> artifact) into `into`/<target> (by
    default fuzz/corpus-min/<target>), replacing what was kept there: the
    merge read that corpus too, so the new one holds every input of it that
    still adds coverage. Only a merge whose own record (coverage.json in the
    archive) names the target and lists no failure is taken, and only when
    the archive holds the inputs and bytes that record counts. Each input is
    named by its SHA-1, as libFuzzer names it, and none may be longer than
    the target's -max_len, to which libFuzzer cuts what it reads; inputs
    equal to one of the target's seeds are left out, as they are committed
    already. Returns what was kept."""
    if not TARGET_NAME.fullmatch(target):
        fail(f"target name {target!r} is not lower-case letters, digits and underscores")
    seeds = Path(seeds) if seeds is not None else SEEDS / target
    into = Path(into) if into is not None else KEPT
    length = max_len(target)
    into.mkdir(parents=True, exist_ok=True)
    directory, staged, earlier = into / target, into / f".{target}.next", into / f".{target}.old"
    with corpus_lock(into, target):
        if earlier.exists():
            if directory.exists():
                shutil.rmtree(earlier)  # Publication completed before cleanup was interrupted.
            else:
                earlier.rename(directory)
        if staged.exists():
            shutil.rmtree(staged)
        staged.mkdir()
        try:
            record, inputs, kept_count, kept_bytes = stage_merged(archive, target, length, seeds, staged)
            current = corpus_hashes(directory)
            if current and record.get("kept_sha256") != corpus_digest(current):
                # Historical merges can replace a corpus when every existing input survives.
                if not set(current).issubset(inputs.values()):
                    fail(f"{archive}: the merge did not use the current kept corpus of {target}; "
                         "merge it with the current corpus before replacing it")
            if directory.exists():
                directory.rename(earlier)
            try:
                staged.rename(directory)
            except BaseException:
                if earlier.exists() and not directory.exists():
                    earlier.rename(directory)
                raise
            if earlier.exists():
                shutil.rmtree(earlier)
            if kept_count == 0:
                directory.rmdir()
        finally:
            if staged.exists():
                shutil.rmtree(staged)
    return {"target": target, "inputs": kept_count, "bytes": kept_bytes, "seeds": len(inputs) - kept_count}


def numbered(entry):
    """Whether `entry` is a dict whose shard is a number (JSON's true is
    not, though Python's True == 1)."""
    return isinstance(entry, dict) and type(entry.get("shard")) is int


def counted(inputs, size):
    if type(inputs) is not int or type(size) is not int:
        return "no count"
    return f"{inputs:,} inputs of {size:,} bytes"


def corpus_mismatches(result, records):
    """Compare a merged source with the independent receipt saved by its shard."""
    reasons = []
    for source in result.get("sources") or []:
        record = records.get(source["shard"]) if numbered(source) else None
        if record is None:
            continue
        corpus = record.get("corpus") if isinstance(record.get("corpus"), dict) else {}
        held = (source.get("inputs"), source.get("bytes"))
        recorded = (corpus.get("inputs"), corpus.get("bytes"))
        if held != recorded or counted(*recorded) == "no count":
            theirs = ("has no count" if counted(*recorded) == "no count"
                      else f"counted {counted(*recorded)}")
            reasons.append(f"the merge's corpus of shard {source['shard']} held {counted(*held)}, "
                           f"its record {theirs}")
            continue
        digest = corpus.get("sha256")
        if (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or source.get("sha256") != digest):
            reasons.append(f"the merge's corpus of shard {source['shard']} has no matching SHA-256 digest")
    return reasons


def merge_failures(record, planned):
    """Why a merge did not qualify. `planned` is the plan's number of
    shards: the merge must have merged a corpus of each of them, whatever
    the shards' records and its own say."""
    if record.get("interrupted"):
        return ["the merge was interrupted"]
    source_ids = [source["shard"] for source in record.get("sources") or [] if numbered(source)]
    merged = set(source_ids)
    why = {entry["shard"]: entry.get("why") for entry in record.get("unmerged") or []
           if numbered(entry)}
    reasons = [f"the merge had no corpus of shard {shard}"
               + (f" ({why[shard]})" if isinstance(why.get(shard), str) else "")
               for shard in range(1, planned + 1) if shard not in merged]
    if len(source_ids) != len(merged):
        reasons.append("the merge lists a shard corpus more than once")
    if any(shard < 1 or shard > planned for shard in merged | why.keys()):
        reasons.append("the merge lists an unplanned shard")
    if merged & why.keys():
        reasons.append("the merge lists a shard as both merged and missing")
    if record["merge_exit"] != 0:
        reasons.append(f"the merge ended with status {record['merge_exit']}")
    # A record without the attempts fails too: the merge's success is read
    # from its log, not only from its status.
    attempts = record.get("attempts")
    if type(attempts) is not int or attempts < 1:
        reasons.append("the merge's log shows no attempt of its inner process")
    elif attempts > 1:
        reasons.append(f"the merge took {attempts} attempts: an input failed its inner process "
                       "and was left out")
    for artifact in record.get("artifacts") or []:
        if artifact["kind"] in FAILING_ARTIFACTS:
            reasons.append(f"the merge wrote the {artifact['kind']} input {artifact['name']}")
    if record["coverage_exit"] != 0:
        reasons.append(f"the coverage run ended with status {record['coverage_exit']}")
    if record["cov"] is None:
        reasons.append("the coverage run printed no INITED line")
    return reasons


def finite_int(text):
    number = int(text)
    if abs(number) > sys.float_info.max:
        raise ValueError("evidence integer exceeds the range of finite measurements")
    return number


def finite_float(text):
    number = float(text)
    if not math.isfinite(number):
        raise ValueError(f"non-finite evidence value: {text}")
    return number


def require_fields(record, fields):
    if not isinstance(record, dict):
        raise ValueError("expected a JSON object")
    missing = [field for field in fields if field not in record]
    if missing:
        raise ValueError("missing " + ", ".join(missing))


def validate_evidence(record, name):
    """Check the fields consumed by the report before it indexes this artifact."""
    require_fields(record, ("target", "binary_sha256"))
    if not isinstance(record["target"], str) or not isinstance(record["binary_sha256"], str):
        raise ValueError("expected string target and binary_sha256")
    if name == "shard.json":
        require_fields(record, ("shard", "workers", "artifacts", "cpu_seconds", "wall_seconds"))
        if record.get("host") is not None and not isinstance(record["host"], dict):
            raise ValueError("expected a host object")
        if not isinstance(record["workers"], list):
            raise ValueError("expected a workers array")
        for worker in record["workers"]:
            require_fields(worker, ("worker", "cpu_seconds"))
            for field in ("cpu_seconds", "wall_seconds"):
                if type(worker.get(field)) not in (int, float):
                    raise ValueError(f"expected a number for worker {field}")
            if type(worker.get("executions")) is not int:
                raise ValueError("expected an integer for worker executions")
    else:
        require_fields(record, ("merge_exit", "coverage_exit", "cov"))
        for field in ("inputs", "bytes", "cov", "ft"):
            value = record.get(field)
            if value is None and field in ("cov", "ft"):
                continue  # A failed coverage run may have no INITED line.
            if type(value) is not int or value < 0:
                raise ValueError(f"expected a nonnegative integer for {field}")
        if (record["cov"] is None) != (record.get("ft") is None):
            raise ValueError("coverage edges and features must come from the same INITED line")
    artifacts = record.get("artifacts", [])
    if not isinstance(artifacts, list):
        raise ValueError("expected an artifacts array")
    for artifact in artifacts:
        require_fields(artifact, ("name", "kind"))


def load(directory, name):
    """Every JSON file called `name` below `directory`."""
    found = []
    if directory and Path(directory).is_dir():
        for path in sorted(Path(directory).rglob(name)):
            try:
                record = json.loads(path.read_text(), parse_int=finite_int, parse_float=finite_float,
                                    parse_constant=finite_float)
                validate_evidence(record, name)
                found.append(record)
            except (OSError, ValueError) as error:
                found.append({"unreadable": f"{path}: {error}"})
    return found


def build_record(directory):
    """The build job's SHA256SUMS ({binary: digest}) and versions."""
    digests, versions = {}, None
    if directory and Path(directory).is_dir():
        sums = Path(directory) / "SHA256SUMS"
        if sums.is_file():
            for line in sums.read_text().splitlines():
                match = re.fullmatch(r"([0-9a-f]{64})  (\S+)", line.strip())
                if match:
                    digest, target = match.groups()
                    if digests.setdefault(target, digest) != digest:
                        digests[target] = None
        info = Path(directory) / "versions.txt"
        if info.is_file():
            versions = info.read_text().strip()
    return digests, versions


def hours(seconds):
    return f"{seconds / 3600:,.2f}"


def summarize(plan_record, stats, coverage, build=None, environment=None):
    """Each planned target's evidence and verdict."""
    environment = os.environ if environment is None else environment
    digests, versions = build_record(build)
    shards = {}
    duplicate_targets = set()
    unreadable = [] if digests else ["the build job's record (SHA256SUMS) is missing"]
    for record in load(stats, "shard.json"):
        if "unreadable" in record:
            unreadable.append(record["unreadable"])
        elif not numbered(record):
            unreadable.append(f"{record.get('target')}: expected an integer shard ID")
        else:
            key = (record.get("target"), record["shard"])
            if key in shards:
                duplicate_targets.add(key[0])
                unreadable.append(f"duplicate shard record for {key[0]} shard {key[1]}")
            else:
                shards[key] = record
    merged = {}
    for record in load(coverage, "coverage.json"):
        if "unreadable" in record:
            unreadable.append(record["unreadable"])
        else:
            target = record.get("target")
            if target in merged:
                duplicate_targets.add(target)
                unreadable.append(f"duplicate merge record for {target}")
            else:
                merged[target] = record
    revision = environment.get("GITHUB_SHA")
    if revision and digests:
        build_revisions = [line for line in (versions or "").splitlines() if line.startswith("revision ")]
        if build_revisions != [f"revision {revision}"]:
            unreadable.append("the build job's revision does not match the run")
    planned_lengths = {entry["target"]: entry["max_len"] for entry in plan_record["matrix"]}
    requested = plan_record["cpu_hours"] * 3600
    rows = []
    for target in plan_record["targets"]:
        found = [shards.get((target, shard)) for shard in range(1, plan_record["shards"] + 1)]
        missing = [shard for shard, record in enumerate(found, 1) if record is None]
        found = [record for record in found if record is not None]
        workers = [worker for record in found for worker in record["workers"]]
        cpu = sum((worker.get("cpu_seconds") or 0 for worker in workers), 0.0)
        wall = sum((worker.get("wall_seconds") or 0 for worker in workers), 0.0)
        executions = sum(worker.get("executions") or 0 for worker in workers)
        artifacts = [dict(artifact, shard=record["shard"]) for record in found
                     for artifact in record["artifacts"]]
        result = merged.get(target)
        if result is not None:
            artifacts += [dict(artifact, merge=True) for artifact in result.get("artifacts") or []]
        reasons = []
        length = planned_lengths[target]
        evidence = [(f"shard {record['shard']}", record) for record in found]
        if result is not None:
            evidence.append(("merge", result))
        for label, record in evidence:
            observed = record.get("max_len")
            if type(observed) is not int or observed != length:
                reasons.append(f"{label}: max_len {observed} does not match the planned {length}")
        if target in duplicate_targets:
            reasons.append("multiple evidence records identify the same shard or merge")
        if missing:
            reasons.append("no record of shard " + ", ".join(map(str, missing)))
        for record in found:
            wall_budget = plan_record["wall_seconds"]
            if record.get("wall_seconds") != wall_budget:
                reasons.append(f"shard {record['shard']}: wall time limit does not match the planned {wall_budget} s")
            for worker in record["workers"]:
                duration = worker.get("wall_seconds")
                if type(duration) not in (int, float) or not 0 <= duration <= wall_budget:
                    reasons.append(f"shard {record['shard']}: process {worker['worker']} wall time "
                                   f"is outside the planned {wall_budget} s")
            ids = [worker.get("worker") for worker in record["workers"]]
            if (any(type(number) is not int for number in ids)
                    or sorted(ids) != list(range(1, plan_record["workers"] + 1))):
                reasons.append(f"shard {record['shard']}: worker IDs do not match the plan")
            reasons.extend(f"shard {record['shard']}: {reason}"
                           for reason in shard_failures(record, plan_record["cpu_seconds"]))
        if not math.isfinite(cpu) or not math.isfinite(wall):
            reasons.append("total worker time exceeds the range of finite measurements")
            cpu = cpu if math.isfinite(cpu) else 0
            wall = wall if math.isfinite(wall) else 0
        if cpu < requested:
            reasons.append(f"{hours(cpu)} of {plan_record['cpu_hours']:g} CPU-hours")
        if result is None:
            reasons.append("no merged corpus")
        else:
            reasons.extend(merge_failures(result, plan_record["shards"]))
            reasons.extend(corpus_mismatches(result, {record["shard"]: record for record in found}))
        used = {record["binary_sha256"] for record in found}
        if result is not None:
            used.add(result["binary_sha256"])
        if len(used) > 1:
            reasons.append("the shards and the merge fuzzed different binaries")
        if target in digests and digests[target] is None:
            reasons.append("the build job lists conflicting checksums for this target")
        elif digests and used and used != {digests.get(target)}:
            reasons.append("a binary that is not the build job's")
        rows.append({"target": target, "max_len": length,
                     "shards": len(found), "processes": len(workers),
                     "cpu_seconds": round(cpu, 3), "process_seconds": round(wall, 3),
                     "executions": executions,
                     "cov": result.get("cov") if result else None,
                     "ft": result.get("ft") if result else None,
                     "corpus_inputs": result.get("inputs") if result else None,
                     "corpus_bytes": result.get("bytes") if result else None,
                     "seeds": result.get("seeds") if result else None,
                     "artifacts": artifacts, "binary_sha256": sorted(used),
                     "qualified": not reasons, "reasons": reasons})
    server = environment.get("GITHUB_SERVER_URL", "")
    repository = environment.get("GITHUB_REPOSITORY", "")
    run_id = environment.get("GITHUB_RUN_ID", "")
    hosts = sorted({json.dumps(record.get("host"), sort_keys=True) for record in shards.values()})
    return {"revision": environment.get("GITHUB_SHA"), "ref": environment.get("GITHUB_REF"),
            "run": f"{server}/{repository}/actions/runs/{run_id}" if run_id else None,
            "requested_cpu_hours": plan_record["cpu_hours"], "shards": plan_record["shards"],
            "workers": plan_record["workers"], "cpu_seconds": plan_record["cpu_seconds"],
            "wall_seconds": plan_record["wall_seconds"],
            "versions": versions, "hosts": [json.loads(entry) for entry in hosts],
            "unreadable": unreadable, "targets": rows,
            "qualified": bool(rows) and not unreadable and all(row["qualified"] for row in rows)}


def markdown(summary):
    lines = ["# Fuzz qualification", ""]
    lines.append(f"Revision `{summary['revision']}` ({summary['ref']}), "
                 f"run {summary['run'] or '(not on GitHub)'}.")
    lines.append(f"{summary['requested_cpu_hours']:g} CPU-hours requested per target: "
                 f"{summary['shards']} shard(s) of {summary['workers']} libFuzzer processes, "
                 f"each charged {summary['cpu_seconds']} CPU seconds within "
                 f"{summary['wall_seconds']} s.")
    lines.append("")
    if summary["versions"]:
        lines += ["```text", summary["versions"], "```", ""]
    for entry in summary["hosts"]:
        entry = entry or {}
        lines.append(f"Runner: {entry.get('vcpus')} vCPUs ({entry.get('cpu')}), "
                     f"kernel {entry.get('kernel')}, image {entry.get('image')}.")
    if summary["hosts"]:
        lines.append("")
    lines.append("| Target | Planned -max_len | CPU-hours | Process-hours | Executions | Edges | Features "
                 "| Corpus | Inputs it stopped on | Verdict |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---|---|")
    for row in summary["targets"]:
        stopped = ", ".join(f"`{artifact['name']}` "
                            + ("(merge)" if artifact.get("merge") else f"(shard {artifact['shard']})")
                            for artifact in row["artifacts"]
                            if artifact["kind"] in FAILING_ARTIFACTS) or "none"
        verdict = "qualified" if row["qualified"] else "not qualified: " + "; ".join(row["reasons"])
        corpus = ("-" if row["corpus_inputs"] is None
                  else f"{row['corpus_inputs']:,} inputs, {row['corpus_bytes']:,} bytes")
        lines.append(" | ".join([
            f"| `{row['target']}`", f"{row['max_len']:,}", hours(row["cpu_seconds"]),
            hours(row["process_seconds"]), f"{row['executions']:,}",
            "-" if row["cov"] is None else f"{row['cov']:,}",
            "-" if row["ft"] is None else f"{row['ft']:,}", corpus, stopped,
            verdict + " |"]))
    for entry in summary["unreadable"]:
        lines.append(f"\nUnreadable record: {entry}")
    lines.append("")
    lines.append("Qualified: " + ("every target" if summary["qualified"] else "no, see the verdicts"))
    return "\n".join(lines) + "\n"


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    planned = commands.add_parser("plan", help="print the plan as GitHub step outputs")
    planned.add_argument("--targets", required=True)
    planned.add_argument("--cpu-hours", required=True)
    planned.add_argument("--shard-hours", required=True)
    planned.add_argument("--max-parallel", required=True)
    planned.add_argument("--workers", default=str(WORKERS))
    length = commands.add_parser("max-len", help="print a target's -max_len")
    length.add_argument("target")
    running = commands.add_parser("run", help="fuzz one shard")
    running.add_argument("--binary", required=True, type=Path)
    running.add_argument("--target", required=True)
    running.add_argument("--shard", required=True, type=int)
    running.add_argument("--cpu-seconds", required=True, type=float)
    running.add_argument("--wall-seconds", required=True, type=int)
    running.add_argument("--workers", required=True, type=int)
    running.add_argument("--seeds", required=True, type=Path)
    running.add_argument("--kept", type=Path,
                         help="the target's kept corpus, read after the seeds where it exists")
    running.add_argument("--out", required=True, type=Path)
    running.add_argument("--temp", type=Path,
                         help="where the shard's temporary directory goes (default: /dev/shm "
                              "where it can be written)")
    merging = commands.add_parser("merge", help="merge a target's shard corpora")
    merging.add_argument("--binary", required=True, type=Path)
    merging.add_argument("--target", required=True)
    merging.add_argument("--seeds", required=True, type=Path)
    merging.add_argument("--kept", type=Path,
                         help="the target's kept corpus, merged too where it exists")
    merging.add_argument("--shards", required=True, type=Path,
                         help="where each shard's artifact was downloaded, one directory each")
    merging.add_argument("--planned-shards", required=True,
                         help="the plan's number of shards, each of which the merge needs")
    merging.add_argument("--out", required=True, type=Path)
    keeping = commands.add_parser("keep", help="keep a merged corpus in fuzz/corpus-min")
    keeping.add_argument("--archive", required=True, type=Path,
                         help="merged.tar of the target's fuzz-corpus-<target> artifact")
    keeping.add_argument("--target", required=True)
    keeping.add_argument("--seeds", type=Path, help="default: fuzz/seeds/<target>")
    keeping.add_argument("--into", type=Path, help="default: fuzz/corpus-min")
    summarizing = commands.add_parser("summary", help="every target's evidence and verdict")
    summarizing.add_argument("--plan", required=True, help="the plan step's `plan` output (JSON)")
    summarizing.add_argument("--stats", required=True, type=Path)
    summarizing.add_argument("--coverage", required=True, type=Path)
    summarizing.add_argument("--build", type=Path)
    summarizing.add_argument("--out", required=True, type=Path)
    options = parser.parse_args(arguments)
    if options.command == "plan":
        record = plan(options.targets, options.cpu_hours, options.shard_hours,
                      options.max_parallel, options.workers)
        print(f"{len(record['targets'])} target(s), {record['shards']} shard(s) each of "
              f"{record['workers']} processes charged {record['cpu_seconds']} CPU s within "
              f"{record['wall_seconds']} s", file=sys.stderr)
        print(f"plan={compact(record)}")
        print(f"matrix={compact(record['matrix'])}")
        print(f"targets={compact(record['targets'])}")
        print(f"max_parallel={record['max_parallel']}")
        return 0
    if options.command == "max-len":
        print(max_len(options.target))
        return 0
    if options.command == "run":
        record = run(options.binary, options.target, options.shard, options.cpu_seconds,
                     options.wall_seconds, options.workers, options.seeds, options.out,
                     temp=options.temp, kept=options.kept)
        for worker in record["workers"]:
            print(f"process {worker['worker']}: {worker['cpu_seconds']} CPU s in "
                  f"{worker['wall_seconds']} s over {worker['rounds_run']} round(s), "
                  f"{worker['executions']} executions, cov {worker['cov']}, exit {worker['exit']}")
        for reason in record["failures"]:
            print(f"failure: {reason}", file=sys.stderr)
        return 1 if record["failures"] else 0
    if options.command == "merge":
        record = merge(options.binary, options.target, options.seeds, options.shards, options.out,
                       options.planned_shards, kept=options.kept)
        print(f"{options.target}: {record['inputs']} inputs from {len(record['sources'])} of "
              f"{record['planned_shards']} shard corpora and {record['seeds']} seeds, "
              f"cov {record['cov']}, ft {record['ft']}")
        for reason in record["failures"]:
            print(f"failure: {reason}", file=sys.stderr)
        return 1 if record["failures"] else 0
    if options.command == "keep":
        record = keep(options.archive, options.target, options.seeds, options.into)
        print(f"{record['target']}: kept {record['inputs']} inputs of {record['bytes']} bytes "
              f"(and {record['seeds']} equal to seeds)")
        return 0
    try:
        plan_record = json.loads(options.plan)
    except ValueError as error:
        fail(f"the plan is not JSON: {error}")
    summary = summarize(plan_record, options.stats, options.coverage, options.build)
    options.out.mkdir(parents=True, exist_ok=True)
    (options.out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    (options.out / "summary.md").write_text(markdown(summary))
    print(markdown(summary))
    return 0 if summary["qualified"] else 1


if __name__ == "__main__":
    sys.exit(main())
