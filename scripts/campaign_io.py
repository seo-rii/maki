"""Process and evidence I/O for the Linux reset qualification campaigns."""

from contextlib import contextmanager
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import subprocess
import tempfile
import threading
import time


_termination_requested = None

# The campaign's children run in sessions of their own, so a closed terminal
# (SIGHUP) or a Ctrl-C (SIGINT) reaches only the controller. Each of these
# stops it like SIGTERM, through the close paths that kill those children.
STOP_SIGNALS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)


class CampaignTerminated(SystemExit):
    def __init__(self, number):
        super().__init__(128 + number)
        self.number = signal.Signals(number)

    def __str__(self):
        return f"received {self.number.name}"


@contextmanager
def handle_termination():
    # An exception from the signal handler can interrupt Popen before the
    # caller owns the child, or interrupt the final cleanup and report.
    global _termination_requested

    def request_stop(number, _frame):
        global _termination_requested
        if _termination_requested is None:
            _termination_requested = number

    previous = {}
    try:
        for number in STOP_SIGNALS:
            previous[number] = signal.signal(number, request_stop)
        yield
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)
        _termination_requested = None


def check_termination():
    if _termination_requested is not None:
        raise CampaignTerminated(_termination_requested)


def save_json(path, value):
    """Publish a complete private report while preserving the previous snapshot on write failure."""
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}-")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        Path(name).unlink(missing_ok=True)


CURRENT_BLOCK_PATTERN = "shake256-4096"
ARCHIVED_BLOCK_PATTERN = "repeated-sha256"


def block_digest(seed, pattern):
    """Compute the controller's expected digest for a recorded 4 KiB block."""
    if pattern == CURRENT_BLOCK_PATTERN:
        block = hashlib.shake_256(seed.encode()).digest(4096)
    elif pattern == ARCHIVED_BLOCK_PATTERN:
        block = hashlib.sha256(seed.encode()).digest() * 128
    else:
        raise ValueError("unknown ACK block pattern")
    return hashlib.sha256(block).hexdigest()


def ledger_block_pattern(record, expected):
    """Read host-only format metadata. Older ledgers have no pattern field."""
    if not isinstance(record, dict):
        raise ValueError("ACK ledger record must be an object")
    pattern = record.pop("block_pattern", ARCHIVED_BLOCK_PATTERN)
    if pattern not in (CURRENT_BLOCK_PATTERN, ARCHIVED_BLOCK_PATTERN):
        raise ValueError("unknown ACK block pattern")
    if expected is not None and pattern != expected:
        raise ValueError("ACK ledger block pattern changed")
    return pattern


def guest_command_output(command, *, timeout, search_path):
    """Capture a setup command with a shared 64 KiB stdout/stderr budget."""
    limit = 65536
    deadline = time.monotonic() + timeout
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True,
                          env=dict(os.environ, PATH=search_path)) as child:
        stdout, stderr = bytearray(), bytearray()
        try:
            with selectors.DefaultSelector() as ready:
                ready.register(child.stdout, selectors.EVENT_READ, stdout)
                ready.register(child.stderr, selectors.EVENT_READ, stderr)
                while True:
                    draining = bool(ready.get_map())
                    # Both pipes can close before the command exits. Keep the
                    # leader unreaped until timeout cleanup can no longer run.
                    exited = not draining and os.waitid(
                        os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(command, timeout)
                    if exited:
                        break
                    if not draining:
                        time.sleep(min(0.01, remaining))
                        continue
                    for key, _ in ready.select(remaining):
                        budget = limit - len(stdout) - len(stderr)
                        chunk = os.read(key.fd, min(8192, budget + 1))
                        if len(chunk) > budget:
                            raise ValueError("setup output limit exceeded")
                        if chunk:
                            key.data.extend(chunk)
                        else:
                            ready.unregister(key.fd)
        except BaseException:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise
        status = child.wait()
    if status:
        raise RuntimeError(f"{command[0]} exited {status}: " + stderr[-2048:].decode(errors="replace"))
    return stdout.decode().strip()


class DiagnosticLog:
    """Continuously drain diagnostics even while the controller waits on another process."""
    def __init__(self, pipe, log, limit):
        self.pipe = pipe
        self.log = log
        self.limit = limit
        self.stopped = threading.Event()
        self.error = None
        self.thread = threading.Thread(target=self._drain, name="campaign-stderr", daemon=True)
        self.thread.start()

    def _drain(self):
        remaining = self.limit
        marker = b"\n[stderr truncated]\n"
        try:
            with selectors.DefaultSelector() as readable:
                readable.register(self.pipe, selectors.EVENT_READ)
                while True:
                    stopping = self.stopped.is_set()
                    if not readable.select(0 if stopping else 0.1):
                        if stopping:
                            break
                        continue
                    data = os.read(self.pipe.fileno(), 65536)
                    if not data:
                        break
                    if remaining >= 0:
                        self.log.write(data[:remaining])
                        remaining -= len(data)
                        if remaining < 0:
                            self.log.seek(self.limit - len(marker))
                            self.log.write(marker)
                    if stopping and remaining < 0:
                        break
            self.log.flush()
        except (OSError, ValueError) as error:
            self.error = error
        finally:
            self.pipe.close()

    def finish(self):
        self.stopped.set()
        self.thread.join()
        if self.error is not None:
            raise self.error


def append_ledger_line(ledger, line):
    """Append one record line to an ACK ledger and make it durable before any later step.

    The file is synced, and so is its directory, which makes the ledger's first
    creation durable too. Nothing here ever syncs the storage under test.
    """
    descriptor = os.open(ledger, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(line + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    parent = os.open(ledger.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def read_ledger_lines(ledger, limit=1 << 20):
    """The record lines of a complete ACK ledger: bounded, not empty, ending with a newline."""
    if ledger.stat().st_size > limit:
        raise ValueError("oversized ACK ledger")
    raw = ledger.read_text(encoding="utf-8")
    if not raw or not raw.endswith("\n"):
        raise ValueError("empty or truncated ACK ledger")
    return raw.splitlines()


class FramedChild:
    """A child process whose stdout carries newline-framed control events.

    The child runs in a session of its own. Every stdout byte is written to a
    private transcript as it is read, and stderr is drained into a bounded
    private log meanwhile, so it can never block the control channel. The
    leader is never reaped before close() has killed its whole process group,
    so its PID cannot be reused for another group by then. A subclass names
    the channel for messages, decodes lines (None for a line that is not a
    frame) and says what a closed channel means.
    """
    channel = "control"
    max_frame = 16384
    max_output = 8 << 20

    def __init__(self, command, directory, stdout_name, *, stdin=subprocess.DEVNULL, parents=False):
        directory.mkdir(mode=0o700, parents=parents)
        self.buffer, self.total = bytearray(), 0
        self.stdout_log = open(directory / stdout_name, "xb")
        self.stderr_log = open(directory / "stderr.log", "xb")
        os.chmod(directory / stdout_name, 0o600)
        os.chmod(directory / "stderr.log", 0o600)
        self.selector = selectors.DefaultSelector()
        self.child = None
        self.diagnostics_reader = None
        try:
            self.child = subprocess.Popen(command, stdin=stdin, stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE, start_new_session=True, bufsize=0)
            self.diagnostics_reader = DiagnosticLog(self.child.stderr, self.stderr_log, self.max_output)
            self.selector.register(self.child.stdout, selectors.EVENT_READ)
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def decode_line(self, line):
        raise NotImplementedError

    def closed_error(self):
        return RuntimeError(f"{self.channel} closed before expected event")

    def event(self, timeout):
        until = time.monotonic() + timeout
        while True:
            check_termination()
            newline = self.buffer.find(b"\n")
            if newline >= 0:
                line = bytes(self.buffer[:newline]).rstrip(b"\r")
                del self.buffer[:newline + 1]
                frame = self.decode_line(line)
                if frame is not None:
                    if time.monotonic() >= until:
                        raise TimeoutError(f"guest {self.channel} event deadline")
                    return frame
                continue
            if len(self.buffer) > self.max_frame:
                raise ValueError(f"unterminated oversized {self.channel} line")
            remaining = until - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"guest {self.channel} event deadline")
            if not self.selector.select(min(0.1, remaining)):
                continue
            chunk = self._read_stdout()
            if not chunk:
                raise self.closed_error()
            self.buffer.extend(chunk)

    def _read_stdout(self):
        chunk = os.read(self.child.stdout.fileno(), 4096)
        if chunk:
            self.total += len(chunk)
            if self.total > self.max_output:
                raise ValueError(f"{self.channel} output limit exceeded")
            self.stdout_log.write(chunk)
            self.stdout_log.flush()
        return chunk

    def poll(self):
        if self.child.returncode is not None:
            return self.child.returncode
        # Retain the leader, including a zombie, until group cleanup. Reaping
        # it here could let the PID/PGID be reused before close().
        status = os.waitid(os.P_PID, self.child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if status is None:
            return None
        return status.si_status if status.si_code == os.CLD_EXITED else -status.si_status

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
        if self.child is not None:
            for stream in (self.child.stdin, self.child.stdout):
                if stream is not None:
                    stream.close()
        self.selector.close()
        self.stdout_log.close()
        try:
            if self.diagnostics_reader is not None:
                self.diagnostics_reader.finish()
            elif self.child is not None:
                self.child.stderr.close()
        finally:
            self.stderr_log.close()


NBD_DEFAULT_EXPORT_CONNECT = re.compile(rb' connection=\d+ Connect export="" ')


def require_native_fua(connections_log, offset=0):
    """Require nbdkit's native FUA in the first default-export negotiation logged at or after offset.

    The NBD handshake advertises one FUA bit for both emulated and native
    operation. nbdkit's log filter records the plugin's capability value
    (fua=2 for native) during negotiation, before the client has connected.
    A daemon serving several clients is read from the offset its log had
    before the client connected.
    """
    with open(connections_log, "rb") as log:
        log.seek(offset)
        for line in log:
            if NBD_DEFAULT_EXPORT_CONNECT.search(line):
                if b"fua=2" not in line.split():
                    raise ValueError("plugin does not provide native FUA")
                return
    raise ValueError("no nbdkit connection record for native FUA")


def wait_ready(notify, deadline, check_alive, timeout_message="nbdkit READY deadline"):
    """Wait for the READY=1 datagram that nbdkit sends to its NOTIFY_SOCKET.

    A datagram received at or after `deadline` (a time.monotonic() value) does
    not count. Between receives, check_alive(remaining) raises if the server
    is gone; it may raise TimeoutError itself when it cannot tell in time.
    """
    while (remaining := deadline - time.monotonic()) > 0:
        notify.settimeout(min(0.1, remaining))
        try:
            if b"READY=1" in notify.recv(4096).splitlines() and time.monotonic() < deadline:
                return
        except socket.timeout:
            pass
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        check_alive(remaining)
    raise TimeoutError(timeout_message)


class Nbd:
    """Synchronous libnbd client; LIBNBD_CMD_FLAG_FUA is 1 (nbdkit's own FUA flag is 2).

    It connects to the Unix socket `address`, or negotiates on
    `connected_socket`, a socket already connected to the server, which libnbd
    owns once it has connected. FUA and FLUSH are required. With
    `connections_log` (nbdkit's log filter file), the plugin's native FUA is
    required too, from the negotiation logged at or after `log_offset`.
    """
    SIGNATURES = {
        "create": (ctypes.c_void_p, []),
        "get_error": (ctypes.c_char_p, []),
        "connect_unix": (ctypes.c_int, [ctypes.c_void_p, ctypes.c_char_p]),
        "connect_socket": (ctypes.c_int, [ctypes.c_void_p, ctypes.c_int]),
        "can_fua": (ctypes.c_int, [ctypes.c_void_p]),
        "can_flush": (ctypes.c_int, [ctypes.c_void_p]),
        "can_trim": (ctypes.c_int, [ctypes.c_void_p]),
        "pwrite": (ctypes.c_int, [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                  ctypes.c_uint64, ctypes.c_uint32]),
        "pread": (ctypes.c_int, [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                 ctypes.c_uint64, ctypes.c_uint32]),
        "trim": (ctypes.c_int, [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32]),
        "flush": (ctypes.c_int, [ctypes.c_void_p, ctypes.c_uint32]),
        "close": (None, [ctypes.c_void_p]),
    }

    def __init__(self, address=None, *, connected_socket=None, connections_log=None, log_offset=0):
        self.handle = None
        self.lib = ctypes.CDLL("libnbd.so.0")
        for name, (result, arguments) in self.SIGNATURES.items():
            function = getattr(self.lib, "nbd_" + name)
            function.restype, function.argtypes = result, arguments
        self.handle = self.lib.nbd_create()
        if not self.handle:
            raise RuntimeError("libnbd handle allocation failed")
        try:
            if connected_socket is None:
                self.check(self.lib.nbd_connect_unix(self.handle, os.fsencode(address)))
            else:
                self.check(self.lib.nbd_connect_socket(self.handle, connected_socket.fileno()))
                connected_socket.detach()  # libnbd owns the descriptor on success
            self.can_fua = self.lib.nbd_can_fua(self.handle) == 1
            self.can_flush = self.lib.nbd_can_flush(self.handle) == 1
            trim = self.lib.nbd_can_trim(self.handle)
            self.check(trim)
            self.can_trim = trim == 1
            if not self.can_fua:
                raise ValueError("FUA unavailable on the NBD connection")
            if not self.can_flush:
                raise ValueError("FLUSH unavailable on the NBD connection")
            if connections_log is not None:
                require_native_fua(connections_log, log_offset)
        except BaseException:
            self.close()
            raise

    def check(self, result):
        if result < 0:
            raise RuntimeError(self.lib.nbd_get_error().decode(errors="replace"))

    def write(self, offset, data, fua=False):
        buffer = ctypes.create_string_buffer(data, len(data))
        self.check(self.lib.nbd_pwrite(self.handle, buffer, len(data), offset, int(fua)))

    def read(self, offset, length=4096):
        buffer = ctypes.create_string_buffer(length)
        self.check(self.lib.nbd_pread(self.handle, buffer, length, offset, 0))
        return buffer.raw

    def trim(self, offset, length, fua=False):
        self.check(self.lib.nbd_trim(self.handle, length, offset, int(fua)))

    def flush(self):
        self.check(self.lib.nbd_flush(self.handle, 0))

    def close(self):
        if self.handle:
            self.lib.nbd_close(self.handle)
            self.handle = None
