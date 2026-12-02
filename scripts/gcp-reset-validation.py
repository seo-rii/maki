#!/usr/bin/env python3
"""Qualify Maki durability across whole Google Compute Engine instance resets.

Run this from a machine outside the disposable instance. The script treats a
complete guest ACK as durable only after it validates the manifest and fsyncs a
local ledger plus its parent directory. It then invokes `gcloud compute
instances reset`, waits for that operation to finish and for its owned SSH
child to die, and verifies the data from a new boot with an independent hash
oracle. It never asks the guest to sync, unmount, drain, reboot, or power off
after ACK.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import selectors
import shlex
import signal
import subprocess
import time
import uuid

try:
    from campaign_io import (CURRENT_BLOCK_PATTERN, DiagnosticLog, block_digest, check_termination,
                             handle_termination, ledger_block_pattern, save_json)
except ModuleNotFoundError:
    from scripts.campaign_io import (CURRENT_BLOCK_PATTERN, DiagnosticLog, block_digest, check_termination,
                                     handle_termination, ledger_block_pattern, save_json)


PREFIX = b"MAKI_GCP_RESET_V1 "
MAX_FRAME = 16384
MAX_OUTPUT = 8 << 20
BOOT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ZERO_SHA256 = hashlib.sha256(bytes(4096)).hexdigest()


def mode_for_cycle(cycle):
    if type(cycle) is not int or not 0 <= cycle < 64:
        raise ValueError("invalid cycle")
    return "flush" if cycle % 2 == 0 else "fua"


def expected_records(cycle, token=None, pattern=CURRENT_BLOCK_PATTERN):
    mode_for_cycle(cycle)
    prefix = "maki-gcp-reset-v1" if token is None else f"maki-gcp-reset-v2:{token}"
    records = []
    for index in range(16):
        offset = (index % 8) * (16 << 20) + (index // 8) * 4096
        records.append({"offset": offset, "length": 4096,
                        "sha256": block_digest(f"{prefix}:{cycle}:{index}", pattern)})
    return records


def expected_discard_manifest(cycle, token=None, pattern=CURRENT_BLOCK_PATTERN):
    writes = expected_records(cycle, token, pattern)
    prefix = "maki-gcp-reset-v3-rewrite" if token is None else f"maki-gcp-reset-v3-rewrite:{token}"
    rewrite = {"offset": 0, "length": 4096,
               "sha256": block_digest(f"{prefix}:{cycle}", pattern)}
    final = [dict(row) for row in writes]
    final[0] = rewrite
    final[8] = {"offset": 4096, "length": 4096, "sha256": ZERO_SHA256}
    return {"write": writes,
            "trim": [{"offset": 0, "length": 4096},
                     {"offset": 4096, "length": 4096}],
            "rewrite": rewrite, "final": final}


def validate_boot_id(value):
    if not isinstance(value, str) or BOOT_ID.fullmatch(value) is None:
        raise ValueError("invalid boot identity")
    return value


def require_new_boot(previous, current):
    validate_boot_id(current)
    if previous is not None:
        validate_boot_id(previous)
        if previous == current:
            raise ValueError("boot ID did not change after reset")


def require_unique_boot(seen, current):
    validate_boot_id(current)
    if current in seen:
        raise ValueError("boot ID was reused during reset campaign")
    seen.add(current)


def validate_ready(ready, expected_fs_uuid, profile="v2"):
    if (not isinstance(ready, dict) or ready.get("event") != "ready"
            or ready.get("provider") != "local-aes-gcm-siv"
            or ready.get("can_flush") is not True or ready.get("can_fua") is not True
            or ready.get("native_fua") is not True):
        raise ValueError("guest did not prove native provider FLUSH and FUA support")
    if ready.get("can_trim") is not (profile == "v3-discard"):
        raise ValueError("guest TRIM capability does not match the qualification profile")
    if (ready.get("witness_service") != "active"
            or ready.get("graceful_stop_witness") != "absent"):
        raise ValueError("graceful shutdown witness invalidated hard-reset evidence")
    fs_uuid = ready.get("fs_uuid")
    validate_boot_id(fs_uuid)
    if expected_fs_uuid is not None and fs_uuid != expected_fs_uuid:
        raise ValueError("persistent data filesystem UUID changed")
    return fs_uuid


def decode_frame(line, token, cycle):
    if len(line) > MAX_FRAME:
        raise ValueError("oversized SSH control line")
    if not line.startswith(PREFIX):
        return None
    try:
        value = json.loads(line[len(PREFIX):])
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("invalid SSH control frame") from error
    if not isinstance(value, dict):
        raise ValueError("control frame must be an object")
    if (value.get("token") != token or type(value.get("cycle")) is not int
            or value["cycle"] != cycle):
        raise ValueError("SSH frame identity mismatch")
    validate_boot_id(value.get("boot_id"))
    if not isinstance(value.get("event"), str):
        raise ValueError("missing event")
    return value


def same_manifest(actual, expected):
    # Python equality treats False, 0 and 0.0 as equal; the wire types matter.
    return json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)


def validate_records(records, expected):
    if not same_manifest(records, expected):
        raise ValueError("record manifest mismatch, missing, reordered, or duplicated")


def validate_ack(event, cycle, profile="v2", token=None, *, pattern=CURRENT_BLOCK_PATTERN):
    if not isinstance(event, dict):
        raise ValueError("ACK must be an object")
    if event.get("token") != token or (token is not None and (
            not isinstance(token, str) or not re.fullmatch("[0-9a-f]{32}", token))):
        raise ValueError("ACK campaign identity mismatch")
    validate_boot_id(event.get("boot_id"))
    command = f"discard-{cycle}" if profile == "v3-discard" else f"write-{cycle}"
    if (event.get("event") != "ack" or event.get("command") != command
            or type(event.get("cycle")) is not int or event["cycle"] != cycle
            or event.get("mode") != mode_for_cycle(cycle)):
        raise ValueError("false, incomplete, or unexpected durable ACK")
    if profile == "v3-discard":
        expected = expected_discard_manifest(cycle, token, pattern)
        if event.get("profile") != profile or not same_manifest(event.get("manifest"), expected):
            raise ValueError("discard manifest mismatch, missing, reordered, or duplicated")
    else:
        validate_records(event.get("records"), expected_records(cycle, token, pattern))


def record_ack(ledger, event, cycle, profile="v2", *, token):
    if token is None:
        raise ValueError("new ACKs require a campaign token")
    validate_ack(event, cycle, profile, token)
    keys = ("event", "command", "cycle", "mode", "boot_id", "profile", "manifest") \
        if profile == "v3-discard" else ("event", "command", "cycle", "mode", "boot_id", "records")
    record = {key: event[key] for key in (*keys, "token")}
    record["block_pattern"] = CURRENT_BLOCK_PATTERN
    descriptor = os.open(ledger, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    parent = os.open(ledger.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def load_ledger(ledger, profile="v2", *, token=None, require_current=False):
    if ledger.stat().st_size > (1 << 20):
        raise ValueError("oversized ACK ledger")
    raw = ledger.read_text(encoding="utf-8")
    if not raw or not raw.endswith("\n"):
        raise ValueError("empty or truncated ACK ledger")
    latest = None
    seen_boots = set()
    pattern = CURRENT_BLOCK_PATTERN if require_current else None
    for cycle, line in enumerate(raw.splitlines()):
        try:
            event = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError("invalid ACK ledger") from error
        # Older archived ledgers have neither a token nor run-specific payloads.
        if cycle == 0 and token is None and isinstance(event, dict):
            token = event.get("token")
        pattern = ledger_block_pattern(event, pattern)
        validate_ack(event, cycle, profile, token, pattern=pattern)
        require_unique_boot(seen_boots, event["boot_id"])
        latest = event
    return latest


def verify_readbacks(expected, actual):
    validate_records(actual, expected)


def bounded_run(command, timeout, *, include_stdout_on_error=False):
    check_termination()
    stdout, stderr = bytearray(), bytearray()
    total = 0
    leader_exited = False
    child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, start_new_session=True, bufsize=0)
    try:
        until = time.monotonic() + timeout
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ, stdout)
            selector.register(child.stderr, selectors.EVENT_READ, stderr)
            while True:
                check_termination()
                if not leader_exited:
                    # Do not reap (including via poll/communicate) before the
                    # final group signal: the retained leader pins its PGID.
                    status = os.waitid(os.P_PID, child.pid,
                                       os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    if status is not None:
                        # Descendants may still hold either output pipe open.
                        try:
                            os.killpg(child.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        leader_exited = True
                remaining = until - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout,
                                                    output=bytes(stdout), stderr=bytes(stderr))
                if leader_exited and not selector.get_map():
                    break
                for key, _ in selector.select(min(.05, remaining)):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    total += len(chunk)
                    if total > (1 << 20):
                        raise ValueError("gcloud output limit exceeded")
                    key.data.extend(chunk)
    except subprocess.TimeoutExpired as error:
        raise TimeoutError(f"command deadline: {command[0]}") from error
    finally:
        try:
            if not leader_exited:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            child.wait(timeout=5)
        finally:
            child.stdout.close()
            child.stderr.close()
    result = subprocess.CompletedProcess(command, child.returncode, bytes(stdout), bytes(stderr))
    if result.returncode != 0:
        detail = result.stderr[-4096:].decode(errors="replace")
        if include_stdout_on_error:
            detail = f"stdout: {result.stdout[-4096:].decode(errors='replace')}\nstderr: {detail}"
        raise RuntimeError(f"gcloud exited {result.returncode}: {detail}")
    return result


def decode_json_result(result, what):
    try:
        value = json.loads(result.stdout)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"invalid {what} JSON") from error
    if not isinstance(value, dict):
        raise ValueError(f"invalid {what} response")
    return value


def canonical_disk_reference(value):
    # gcloud/API responses can use a resource path or either Google API host.
    # Compare the complete resource, never just the basename or device alias.
    pattern = (r"(?:https://(?:www|compute)\.googleapis\.com/compute/v1/)?"
               r"(projects/[a-z][a-z0-9-]*/zones/[a-z0-9-]+/disks/"
               r"[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?)")
    match = re.fullmatch(pattern, value) if isinstance(value, str) else None
    if match is None:
        raise ValueError("invalid GCE disk resource reference")
    return match.group(1)


def resource_id(value, resource):
    # Compute IDs are uint64 values, normally encoded as decimal JSON strings.
    # Do not turn null, booleans or rounded floating-point IDs into evidence.
    if type(value) is int:
        number = value
    elif isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]{0,19}", value):
        number = int(value)
    else:
        raise ValueError(f"invalid {resource} resource ID")
    if not 0 <= number < 1 << 64:
        raise ValueError(f"invalid {resource} resource ID")
    return str(number)


def resource_identity(args, timeout):
    # Both describes and their response processing share this lookup's budget.
    until = time.monotonic() + timeout
    remaining = until - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("resource identity deadline")
    expected_disk = canonical_disk_reference(
        f"projects/{args.project}/zones/{args.zone}/disks/{args.data_disk}")
    instance_result = bounded_run(
        [args.gcloud, "compute", "instances", "describe", args.instance,
         "--project", args.project, "--zone", args.zone, "--format=json"], remaining)
    instance = decode_json_result(instance_result, "instance describe")
    instance_id = resource_id(instance.get("id"), "instance")
    attachments = instance.get("disks")
    if not isinstance(attachments, list):
        raise ValueError("instance disk attachments missing")
    matches = []
    for attachment in attachments:
        if not isinstance(attachment, dict) or attachment.get("boot") is not False:
            continue
        try:
            source = canonical_disk_reference(attachment.get("source"))
        except ValueError:
            # Local SSDs and regional disks do not have a zonal persistent-disk URL.
            continue
        if source == expected_disk:
            matches.append(attachment)
    if len(matches) != 1:
        raise ValueError("expected one attached persistent data disk")
    attachment = matches[0]
    device_name = attachment.get("deviceName")
    if sum(isinstance(other, dict) and other.get("deviceName") == device_name
           for other in attachments) != 1:
        raise ValueError("ambiguous attachment device name")
    attached_disk = expected_disk
    remaining = until - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("resource identity deadline")
    disk_result = bounded_run(
        [args.gcloud, "compute", "disks", "describe", args.data_disk,
         "--project", args.project, "--zone", args.zone, "--format=json"], remaining)
    disk = decode_json_result(disk_result, "disk describe")
    described_disk = canonical_disk_reference(disk.get("selfLink"))
    if described_disk != attached_disk:
        raise ValueError("described data disk does not match the attached resource")
    values = {
        "instance_id": instance_id,
        "data_disk_id": resource_id(disk.get("id"), "disk"),
        "data_disk_self_link": described_disk,
        "attachment_source": attached_disk,
        "attachment_device_name": attachment.get("deviceName"),
        "status": instance.get("status"),
    }
    for field in ("instance_id", "data_disk_id", "data_disk_self_link",
                  "attachment_source", "attachment_device_name", "status"):
        if not isinstance(values[field], str) or not values[field]:
            raise ValueError(f"missing resource identity field: {field}")
    if time.monotonic() >= until:
        raise TimeoutError("resource identity deadline")
    return values


def validate_resource_identity(baseline, current, require_running=True):
    for field in ("instance_id", "data_disk_id", "data_disk_self_link",
                  "attachment_source", "attachment_device_name"):
        if baseline.get(field) != current.get(field):
            raise ValueError(f"GCE resource identity changed: {field}")
    if require_running and current.get("status") != "RUNNING":
        raise ValueError("GCE instance is not RUNNING")


def wait_for_running(args, timeout, baseline):
    until = time.monotonic() + timeout
    last_status = None
    while True:
        remaining = until - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"instance did not return to RUNNING state: {last_status}")
        current = resource_identity(args, min(remaining, 30))
        validate_resource_identity(baseline, current, require_running=False)
        last_status = current["status"]
        if time.monotonic() >= until:
            raise TimeoutError(f"instance did not return to RUNNING state: {last_status}")
        if last_status == "RUNNING":
            return current
        time.sleep(min(2, max(0, until - time.monotonic())))


def reset_and_wait(args, command, baseline):
    result = bounded_run(command, args.timeout)
    wait_for_running(args, args.timeout, baseline)
    return result


def ssh_command(args, token, cycle, verify_only, device_name):
    guest = ["sudo", "-n", getattr(args, "guest_python", "python3"), args.guest_agent,
             "--token", token, "--cycle", str(cycle), "--config", args.guest_config,
             "--plugin", args.guest_plugin, "--device-name", device_name,
             "--ready-timeout", str(args.timeout)]
    profile = getattr(args, "profile", "v2")
    if profile != "v2":
        guest.extend(["--profile", profile])
    if verify_only:
        guest.append("--verify-only")
    return [args.gcloud, "compute", "ssh", args.instance,
            "--project", args.project, "--zone", args.zone, "--quiet",
            "--command", shlex.join(guest),
            "--ssh-flag=-oBatchMode=yes",
            f"--ssh-flag=-oConnectTimeout={args.connect_timeout}",
            "--ssh-flag=-oServerAliveInterval=5", "--ssh-flag=-oServerAliveCountMax=3"]


def reset_instance(args, timeout):
    command = [args.gcloud, "compute", "instances", "reset", args.instance,
               "--project", args.project, "--zone", args.zone, "--quiet", "--format=json"]
    return bounded_run(command, timeout)


def offline_check_command(args):
    remote = shlex.join(["sudo", "-n", args.guest_maki, "check", args.guest_config, "--deep"])
    return [args.gcloud, "compute", "ssh", args.instance,
            "--project", args.project, "--zone", args.zone, "--quiet",
            "--command", remote, "--ssh-flag=-oBatchMode=yes",
            f"--ssh-flag=-oConnectTimeout={args.connect_timeout}"]


def run_offline_check(args, timeout):
    result = bounded_run(offline_check_command(args), timeout, include_stdout_on_error=True)
    return {"returncode": result.returncode,
            "stdout": result.stdout.decode(errors="replace"),
            "stderr": result.stderr.decode(errors="replace")}


class SSHClosedError(RuntimeError):
    """The transport ended before the guest produced a complete event."""


class RemoteProcess:
    def __init__(self, command, directory, token, cycle):
        directory.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.token, self.cycle = token, cycle
        self.ready_boot_id = None
        self.buffer, self.total = bytearray(), 0
        self.stdout_log = open(directory / "stdout.log", "xb")
        self.stderr_log = open(directory / "stderr.log", "xb")
        os.chmod(directory / "stdout.log", 0o600)
        os.chmod(directory / "stderr.log", 0o600)
        self.selector = selectors.DefaultSelector()
        self.child = None
        self.diagnostics_reader = None
        try:
            self.child = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                          start_new_session=True, bufsize=0)
            self.diagnostics_reader = DiagnosticLog(self.child.stderr, self.stderr_log, MAX_OUTPUT)
            self.selector.register(self.child.stdout, selectors.EVENT_READ)
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def event(self, timeout):
        until = time.monotonic() + timeout
        while True:
            check_termination()
            newline = self.buffer.find(b"\n")
            if newline >= 0:
                line = bytes(self.buffer[:newline]).rstrip(b"\r")
                del self.buffer[:newline + 1]
                frame = decode_frame(line, self.token, self.cycle)
                if frame is not None:
                    if time.monotonic() >= until:
                        raise TimeoutError("guest SSH event deadline")
                    return frame
                continue
            if len(self.buffer) > MAX_FRAME:
                raise ValueError("unterminated oversized SSH control line")
            remaining = until - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("guest SSH event deadline")
            if not self.selector.select(min(0.1, remaining)):
                continue
            chunk = self._read_stdout()
            if not chunk:
                status = self.poll()
                raise SSHClosedError(f"guest SSH closed before expected event: {status}")
            self.buffer.extend(chunk)

    def _read_stdout(self):
        chunk = os.read(self.child.stdout.fileno(), 4096)
        if chunk:
            self.total += len(chunk)
            if self.total > MAX_OUTPUT:
                raise ValueError("SSH output limit exceeded")
            self.stdout_log.write(chunk)
            self.stdout_log.flush()
        return chunk

    def expect(self, event, timeout):
        frame = self.event(timeout)
        if self.ready_boot_id is not None and frame["boot_id"] != self.ready_boot_id:
            raise ValueError("guest SSH boot identity changed after READY")
        if frame["event"] == "error":
            raise RuntimeError("guest failed: " + str(frame.get("message", "unknown"))[:2048])
        if frame["event"] != event:
            raise ValueError(f"expected {event}, received {frame['event']}")
        if event == "ready":
            self.ready_boot_id = frame["boot_id"]
        return frame

    def wait_after_reset(self, timeout):
        try:
            status = self._wait_owned(timeout)
        except subprocess.TimeoutExpired as error:
            self._kill_owned()
            raise TimeoutError("old guest SSH remained alive after reset") from error
        return status

    def wait_clean(self, timeout):
        try:
            status = self._wait_owned(timeout)
        except subprocess.TimeoutExpired as error:
            self._kill_owned()
            raise TimeoutError("verification SSH did not exit") from error
        if status != 0:
            raise RuntimeError(f"verification SSH exited {status}")

    def poll(self):
        if self.child.returncode is not None:
            return self.child.returncode
        # Retain the leader, including a zombie, until group cleanup. Reaping
        # it here could let the PID/PGID be reused before close().
        status = os.waitid(os.P_PID, self.child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if status is None:
            return None
        return status.si_status if status.si_code == os.CLD_EXITED else -status.si_status

    def _wait_owned(self, timeout):
        stdout_open = True
        until = time.monotonic() + timeout
        while True:
            check_termination()
            status = self.poll()
            remaining = until - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(self.child.args, timeout)
            if status is not None:
                # Stop inherited writers before draining the final pipe contents.
                self._kill_owned()
            if stdout_open:
                wait = 0 if status is not None else min(.05, remaining)
                if self.selector.select(wait):
                    if self._read_stdout():
                        continue
                    stdout_open = False
            elif status is None:
                time.sleep(min(.05, remaining))
            if status is not None:
                return self.child.returncode

    def _kill_owned(self):
        if self.child is not None and self.child.returncode is None:
            # The leader is still ours even if it exited before its children.
            try:
                os.killpg(self.child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.child.wait(timeout=5)

    def close(self):
        self._kill_owned()
        if self.child is not None and self.child.stdout is not None:
            self.child.stdout.close()
        self.selector.close()
        self.stdout_log.close()
        try:
            if self.diagnostics_reader is not None:
                self.diagnostics_reader.finish()
            elif self.child is not None:
                self.child.stderr.close()
        finally:
            self.stderr_log.close()


def cut_instance(args, process, baseline=None):
    if process.poll() is not None:
        raise RuntimeError("guest SSH exited before reset was invoked")
    reset_result = reset_instance(args, args.timeout)
    running = None
    if baseline is not None:
        running = wait_for_running(args, args.timeout, baseline)
    ssh_status = process.wait_after_reset(args.timeout)
    return {"reset_returncode": reset_result.returncode, "ssh_returncode": ssh_status,
            "post_reset_status": None if running is None else running["status"]}


def launch_guest(args, token, cycle, verify_only, output, device_name):
    until = time.monotonic() + args.timeout
    attempt = 0
    errors = []
    while True:
        check_termination()
        remaining = until - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("instance did not accept a guest qualification SSH session: " + "; ".join(errors[-3:]))
        process = RemoteProcess(ssh_command(args, token, cycle, verify_only, device_name),
                                output / f"attempt-{attempt}", token, cycle)
        try:
            # SSH enforces ConnectTimeout itself; recovery after connection can
            # legitimately consume the remaining guest startup budget.
            ready = process.expect("ready", max(0, until - time.monotonic()))
            return process, ready
        except (SSHClosedError, TimeoutError) as error:
            errors.append(str(error))
            process.close()
            attempt += 1
            time.sleep(min(2, max(0, until - time.monotonic())))
        except BaseException:
            process.close()
            raise


def campaign(args):
    os.umask(0o077)
    if not 2 <= args.cycles <= 64:
        raise ValueError("cycles must be 2..64")
    if not 10 <= args.timeout <= 900 or not 1 <= args.connect_timeout <= 60:
        raise ValueError("invalid timeout")
    for name, value, pattern in (
            ("project", args.project, r"[a-z][a-z0-9-]{4,61}[a-z0-9]"),
            ("zone", args.zone, r"[a-z0-9-]{3,63}"),
            ("instance", args.instance, r"[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?")):
        if not isinstance(value, str) or re.fullmatch(pattern, value) is None:
            raise ValueError(f"invalid {name}")
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    token = uuid.uuid4().hex
    ledger = args.output / "host-acks.jsonl"
    result = {"passed": False, "fault_scope": "whole GCE instance reset",
              "instance": args.instance, "project": args.project, "zone": args.zone,
              "data_disk": args.data_disk, "resource_identity": None,
              "cycles": args.cycles, "profile": args.profile, "token": token, "boots": []}
    seen_boots = set()
    fs_uuid = None
    try:
        baseline = resource_identity(args, args.timeout)
        result["resource_identity"] = baseline
        validate_resource_identity(baseline, baseline)
        for cycle in range(args.cycles + 1):
            verify_only = cycle == args.cycles
            entry = {"cycle": cycle, "verify_only": verify_only}
            result["boots"].append(entry)
            process, ready = launch_guest(args, token, cycle, verify_only,
                                          args.output / f"cycle-{cycle}", baseline["attachment_device_name"])
            try:
                entry["ready"] = ready
                current_boot = ready["boot_id"]
                require_unique_boot(seen_boots, current_boot)
                fs_uuid = validate_ready(ready, fs_uuid, args.profile)
                if ready.get("data_device") != baseline["attachment_device_name"]:
                    raise ValueError("guest backing device differs from GCE attachment")
                current_resources = resource_identity(args, args.timeout)
                validate_resource_identity(baseline, current_resources)
                if cycle:
                    readback = process.expect("readback", args.timeout)
                    if type(readback.get("generation")) is not int or readback["generation"] != cycle - 1:
                        raise ValueError("guest read back the wrong generation")
                    expected = (expected_discard_manifest(cycle - 1, token)["final"]
                                if args.profile == "v3-discard" else expected_records(cycle - 1, token))
                    actual = readback.get("manifest") if args.profile == "v3-discard" else readback.get("records")
                    verify_readbacks(expected, actual)
                    verified = process.expect("verified", args.timeout)
                    if (type(verified.get("generation")) is not int or verified["generation"] != cycle - 1
                            or type(verified.get("count")) is not int or verified["count"] != 16):
                        raise ValueError("incomplete readback verification")
                    entry["verified_generation"] = cycle - 1
                    entry["verified_units"] = 16
                if verify_only:
                    process.wait_clean(args.timeout)
                else:
                    ack = process.expect("ack", args.timeout)
                    record_ack(ledger, ack, cycle, args.profile, token=token)
                    entry["acked_units"] = 16
                    entry["mode"] = mode_for_cycle(cycle)
                    entry["reset_ssh_status"] = cut_instance(args, process, baseline)
            finally:
                process.close()
            save_json(args.output / "results.json", result)
        latest = load_ledger(ledger, args.profile, token=token, require_current=True)
        if latest["cycle"] != args.cycles - 1:
            raise ValueError("ACK ledger did not cover every reset cycle")
        result["offline_deep_check"] = run_offline_check(args, args.timeout)
        final_resources = resource_identity(args, args.timeout)
        validate_resource_identity(baseline, final_resources)
        result["fs_uuid"] = fs_uuid
        check_termination()
        result["passed"] = True
    except BaseException as error:
        result["error"] = f"{type(error).__name__}: {error}"
        raise
    finally:
        save_json(args.output / "results.json", result)
    print(json.dumps({"passed": True, "cycles": args.cycles, "output": str(args.output)}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True)
    parser.add_argument("--zone", required=True)
    parser.add_argument("--instance", required=True)
    parser.add_argument("--data-disk", required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--cycles", type=int, default=4)
    parser.add_argument("--profile", choices=("v2", "v3-discard"), default="v2")
    parser.add_argument("--timeout", type=float, default=180)
    parser.add_argument("--connect-timeout", type=int, default=10)
    parser.add_argument("--gcloud", default="gcloud")
    parser.add_argument("--guest-python", default="python3")
    parser.add_argument("--guest-agent", default="/opt/maki/gcp-reset-guest.py")
    parser.add_argument("--guest-config", default="/mnt/maki-data/config.toml")
    parser.add_argument("--guest-plugin", default="/opt/maki/libmaki_nbdkit.so")
    parser.add_argument("--guest-maki", default="/opt/maki/maki")
    args = parser.parse_args()
    with handle_termination():
        campaign(args)


if __name__ == "__main__":
    main()
