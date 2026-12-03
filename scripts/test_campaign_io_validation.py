"""The shared pieces of the reset campaigns, without libnbd, nbdkit or a guest."""
import ctypes
import json
import os
import pathlib
import socket
import sys
import tempfile
import unittest
from unittest import mock

try:
    import campaign_io
except ModuleNotFoundError:
    from scripts import campaign_io


def library(**results):
    """A libnbd stand-in whose capability queries answer as given."""
    nbd = mock.Mock()
    nbd.nbd_create.return_value = 1
    for name in ("connect_unix", "connect_socket", "pwrite", "pread", "trim", "flush"):
        getattr(nbd, "nbd_" + name).return_value = 0
    nbd.nbd_can_fua.return_value = results.get("fua", 1)
    nbd.nbd_can_flush.return_value = results.get("flush", 1)
    nbd.nbd_can_trim.return_value = results.get("trim", 0)
    nbd.nbd_get_error.return_value = b"injected libnbd error"
    return nbd


class NativeFua(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.log = pathlib.Path(directory.name) / "connections.log"

    def test_only_the_default_export_negotiation_with_native_fua_qualifies(self):
        for record in ('Connect export="" fua=0', 'Connect export="" fua=1', 'Connect export="" fua=20',
                       'Write id=1 fua=2', 'Connect export="other" fua=2', ''):
            with self.subTest(record=record):
                self.log.write_text(f"2026-01-01 00:00:00 connection=1 {record}\n")
                with self.assertRaisesRegex(ValueError, "native FUA"):
                    campaign_io.require_native_fua(self.log)
        self.log.write_text('2026-01-01 00:00:00 connection=1 Connect export="" flush=1 fua=2 trim=1\n')
        campaign_io.require_native_fua(self.log)

    def test_the_first_negotiation_from_the_offset_decides(self):
        stale = b'old connection=1 Connect export="" fua=2\n'
        self.log.write_bytes(stale + b'new connection=2 Connect export="" fua=1\n'
                             + b'later connection=3 Connect export="" fua=2\n')
        campaign_io.require_native_fua(self.log)
        with self.assertRaisesRegex(ValueError, "does not provide native FUA"):
            campaign_io.require_native_fua(self.log, len(stale))
        self.log.write_bytes(stale)
        with self.assertRaisesRegex(ValueError, "no nbdkit connection record"):
            campaign_io.require_native_fua(self.log, len(stale))


class ReadyWait(unittest.TestCase):
    def wait(self, datagrams, alive=lambda _remaining: None, message="nbdkit READY deadline"):
        now = [0.0]
        received = iter(datagrams)

        def receive(_size):
            elapsed, value = next(received)
            now[0] = elapsed
            if value is None:
                raise socket.timeout()
            return value

        notify = mock.Mock()
        notify.recv.side_effect = receive
        with mock.patch.object(campaign_io.time, "monotonic", side_effect=lambda: now[0]):
            campaign_io.wait_ready(notify, 30, alive, message)
        return notify

    def test_ready_before_the_deadline_returns(self):
        notify = self.wait([(1, None), (2, b"STATUS=x\nREADY=1")])
        self.assertLessEqual(max(call.args[0] for call in notify.settimeout.call_args_list), 0.1)

    def test_ready_at_or_after_the_deadline_does_not_count(self):
        for elapsed in (30, 31):
            with self.subTest(elapsed=elapsed), self.assertRaisesRegex(TimeoutError, "did not announce"):
                self.wait([(elapsed, b"READY=1")], message="did not announce READY")

    def test_a_server_gone_before_ready_ends_the_wait_with_the_remaining_budget(self):
        alive = mock.Mock(side_effect=RuntimeError("nbdkit exited before READY: 1"))
        with self.assertRaisesRegex(RuntimeError, "exited before READY"):
            self.wait([(0.5, b"WATCHDOG=1")], alive)
        alive.assert_called_once_with(29.5)


class LibnbdClient(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        self.connections = self.root / "connections.log"
        self.connections.write_text('t connection=1 Connect export="" fua=2\n')

    def test_capabilities_are_read_at_connection_and_close_is_idempotent(self):
        for trim in (0, 1):
            nbd = library(trim=trim)
            with self.subTest(trim=trim), mock.patch.object(ctypes, "CDLL", return_value=nbd):
                client = campaign_io.Nbd(self.root / "nbd.sock", connections_log=self.connections)
                self.assertEqual((client.can_fua, client.can_flush, client.can_trim), (True, True, trim == 1))
                client.close()
                client.close()
                nbd.nbd_close.assert_called_once_with(1)

    def test_a_missing_capability_or_native_fua_closes_the_handle(self):
        self.connections.write_text('t connection=1 Connect export="" fua=1\n')
        for nbd, log, message in ((library(fua=0), None, "FUA unavailable"),
                                  (library(flush=0), None, "FLUSH unavailable"),
                                  (library(trim=-1), None, "injected libnbd error"),
                                  (library(), self.connections, "native FUA")):
            with self.subTest(message=message), mock.patch.object(ctypes, "CDLL", return_value=nbd):
                with self.assertRaisesRegex((ValueError, RuntimeError), message):
                    campaign_io.Nbd(self.root / "nbd.sock", connections_log=log)
                nbd.nbd_close.assert_called_once_with(1)

    def test_a_connected_socket_is_owned_by_libnbd_only_once_it_has_connected(self):
        for result in (0, -1):
            nbd = library()
            nbd.nbd_connect_socket.return_value = result
            ours, theirs = socket.socketpair()
            self.addCleanup(theirs.close)
            descriptor = ours.fileno()
            with self.subTest(result=result), ours, mock.patch.object(ctypes, "CDLL", return_value=nbd):
                if result == 0:
                    campaign_io.Nbd(connected_socket=ours).close()
                    self.assertEqual(ours.fileno(), -1)
                    os.close(descriptor)  # what libnbd's close does
                else:
                    with self.assertRaisesRegex(RuntimeError, "injected libnbd error"):
                        campaign_io.Nbd(connected_socket=ours)
                    self.assertEqual(ours.fileno(), descriptor)
                nbd.nbd_connect_socket.assert_called_once_with(1, descriptor)
                nbd.nbd_connect_unix.assert_not_called()

    def test_io_passes_libnbd_its_arguments_in_its_order(self):
        nbd = library(trim=1)
        with mock.patch.object(ctypes, "CDLL", return_value=nbd):
            client = campaign_io.Nbd(self.root / "nbd.sock")
        client.write(8192, b"x" * 4096, fua=True)
        self.assertEqual(nbd.nbd_pwrite.call_args.args[2:], (4096, 8192, 1))
        self.assertEqual(len(client.read(4096, 512)), 512)
        self.assertEqual(nbd.nbd_pread.call_args.args[2:], (512, 4096, 0))
        client.trim(0, 4096, fua=True)
        nbd.nbd_trim.assert_called_once_with(1, 4096, 0, 1)
        client.flush()
        nbd.nbd_flush.assert_called_once_with(1, 0)
        nbd.nbd_flush.return_value = -1
        with self.assertRaisesRegex(RuntimeError, "injected libnbd error"):
            client.flush()


class Ledger(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.ledger = pathlib.Path(directory.name) / "acks.jsonl"

    def test_each_line_is_synced_with_its_directory_before_the_append_returns(self):
        synced = []
        real = os.fsync

        def record(descriptor):
            synced.append(os.path.isdir(f"/proc/self/fd/{descriptor}") if sys.platform == "linux" else None)
            real(descriptor)

        with mock.patch.object(campaign_io.os, "fsync", side_effect=record):
            campaign_io.append_ledger_line(self.ledger, json.dumps({"cycle": 0}))
            campaign_io.append_ledger_line(self.ledger, json.dumps({"cycle": 1}))
        if sys.platform == "linux":
            self.assertEqual(synced, [False, True, False, True])
        self.assertEqual(self.ledger.stat().st_mode & 0o777, 0o600)
        self.assertEqual([json.loads(line) for line in campaign_io.read_ledger_lines(self.ledger)],
                         [{"cycle": 0}, {"cycle": 1}])

    def test_an_empty_truncated_or_oversized_ledger_is_refused(self):
        for raw, message in ((b"", "empty or truncated"), (b'{"cycle":0}', "empty or truncated"),
                             (b"x" * 17 + b"\n", "oversized")):
            with self.subTest(raw=raw[:12]):
                self.ledger.write_bytes(raw)
                with self.assertRaisesRegex(ValueError, message):
                    campaign_io.read_ledger_lines(self.ledger, limit=16)


if __name__ == "__main__":
    unittest.main()
