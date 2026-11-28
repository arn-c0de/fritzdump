import io
import os
from pathlib import Path
import shutil
import signal
import struct
import subprocess
import sys
from contextlib import ExitStack, redirect_stderr
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.request import Request

import fritzdump as fd


class CaptureTests(unittest.TestCase):
    def redact(self, link, packet):
        sink = io.BytesIO()
        parser = fd.PcapRedactor(sink.write)
        header = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, link)
        record = struct.pack("<IIII", 0, 0, len(packet), len(packet))
        for chunk in (header[:10], header[10:] + record, packet):
            parser.feed(chunk)
        parser.finish()
        data = sink.getvalue()
        self.assertEqual(struct.unpack("<II", data[32:40]), (len(data) - 40, len(packet)))
        return data[40:]

    def test_raw_response_rejected_before_output(self):
        for data in (b"", b"<html>Session expired</html>"):
            sink = io.BytesIO()
            with self.assertRaisesRegex(RuntimeError, "capture header"):
                fd.stream_capture(io.BytesIO(data), sink.write, sink.flush, False)
            self.assertEqual(sink.getvalue(), b"")

    def test_raw_passthrough(self):
        for magic in (*fd.PcapRedactor.MAGIC, bytes.fromhex("0a0d0d0a")):
            data = magic + bytes(100)
            sink = io.BytesIO()
            fd.stream_capture(io.BytesIO(data), sink.write, sink.flush, False)
            self.assertEqual(sink.getvalue(), data)

    def test_router_eof_reports_failure_and_stops_capture(self):
        header = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        for flags in ([], ["--redact"]):
            with self.subTest(flags=flags), ExitStack() as stack:
                stack.enter_context(patch.dict(os.environ, {"FRITZ_USER": "test",
                                                            "FRITZ_PW": "dummy"}, clear=True))
                stack.enter_context(patch.object(sys, "argv", ["fritzdump", "--iface", "lan", *flags]))
                stack.enter_context(patch.object(fd, "load_dotenv", return_value={}))
                stack.enter_context(patch.object(fd.signal, "signal"))
                stack.enter_context(patch.object(fd, "build_opener"))
                stack.enter_context(patch.object(fd, "get_challenge", return_value=("test", 0)))
                stack.enter_context(patch.object(fd, "solve_challenge"))
                stack.enter_context(patch.object(fd, "get_sid", return_value="1" * 16))
                fetch = stack.enter_context(patch.object(fd, "http_get", side_effect=[
                    io.BytesIO(header), io.BytesIO()]))
                output = io.BytesIO()
                stack.enter_context(patch.object(fd, "open_target", return_value=(
                    output.write, output.flush, lambda: None, None)))
                log = stack.enter_context(redirect_stderr(io.StringIO()))
                with self.assertRaises(SystemExit) as error:
                    fd.main()
                self.assertEqual(error.exception.code, 1)
                self.assertIn("ended the live capture unexpectedly", log.getvalue())
                self.assertEqual(output.getvalue(), header)
                self.assertIn("capture=Stop", fetch.call_args.args[1])

    def test_launcher_accepts_environment_without_dotenv(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copy(fd.BASE_DIR / "run.sh", root)
            shutil.copy(fd.BASE_DIR / "fritzdump.py", root)
            # Invalid interface stops before any network request. Reaching that
            # check also confirms Python received the exported username.
            env = {"PATH": os.environ["PATH"], "FRITZ_USER": "example"}
            result = subprocess.run(["bash", "run.sh", "raw", "invalid/iface"], cwd=root,
                                    env=env, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 1)
            self.assertIn("Invalid interface ID", result.stderr)

    def test_consumer_finishes_pending_output_after_eof(self):
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "received"
            script = ("import pathlib, sys; data = sys.stdin.buffer.read(); "
                      "pathlib.Path(sys.argv[1]).write_bytes(data)")
            with subprocess.Popen([sys.executable, "-c", script, str(destination)],
                                  stdin=subprocess.PIPE) as proc:
                proc.stdin.write(b"final record")
                proc.stdin.close()
                fd.finish_consumer(proc)
            self.assertEqual(destination.read_bytes(), b"final record")

    def test_independent_consumer_signal_is_an_error(self):
        proc = Mock()
        proc.wait.return_value = -signal.SIGTERM
        with self.assertRaisesRegex(RuntimeError, "status"):
            fd.finish_consumer(proc)
        proc.terminate.assert_not_called()

    def test_unresponsive_consumer_is_reaped(self):
        proc = Mock()
        timeout = subprocess.TimeoutExpired("consumer", 5)
        proc.wait.side_effect = [timeout, timeout, -signal.SIGKILL]
        with self.assertRaisesRegex(RuntimeError, "did not stop"):
            fd.finish_consumer(proc)
        proc.terminate.assert_called_once()
        proc.kill.assert_called_once()
        self.assertEqual(proc.wait.call_count, 3)

    def test_unknown_link(self):
        self.assertEqual(self.redact(999, b"private data"), b"")

    def test_wifi_management(self):
        header = b"\x80" + bytes(23)
        self.assertEqual(self.redact(105, header + b"private SSID"), header)

    def test_unknown_ethernet_protocol(self):
        header = bytes(12) + b"\x88\xb5"
        self.assertEqual(self.redact(1, header + b"private data"), header)

    def test_ipv4_fragments(self):
        ethernet = bytes(12) + bytes.fromhex("0800")
        for offset, retained in [(0, 8), (1, 0)]:
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 36, 1, offset, 64, 17,
                             0, bytes(4), bytes(4))
            header = ethernet + ip
            payload = bytes(range(16))
            self.assertEqual(self.redact(1, header + payload), header + payload[:retained])

    def test_truncated_pcap(self):
        parser = fd.PcapRedactor(lambda data: None)
        parser.feed(bytes(12))
        with self.assertRaises(RuntimeError):
            parser.finish()

    def test_output_paths(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(fd, "BASE_DIR", Path(tmp)):
            with fd.open_capture_file("new.pcap") as output:
                output.write(b"saved")
            path = Path(tmp) / "new.pcap"
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                fd.open_capture_file(path)
            self.assertEqual(path.read_bytes(), b"saved")
            (Path(tmp) / "alias").symlink_to(tmp)
            with self.assertRaises(OSError):
                fd.open_capture_file("alias/other.pcap")

    def test_private_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".env"
            path.write_text('DEMO="value"\n')
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                fd.load_dotenv(path)
            path.chmod(0o600)
            self.assertEqual(fd.load_dotenv(path), {"DEMO": "value"})

    def test_origin_restrictions(self):
        req = Request("https://router.invalid/path")
        handler = fd.RestrictedRedirectHandler()
        for url in ("http://router.invalid/", "https://other.invalid/"):
            with self.assertRaises(HTTPError):
                handler.redirect_request(req, None, 302, "Found", {}, url)
        redirect = handler.redirect_request(req, None, 302, "Found", {}, "https://router.invalid/new")
        self.assertEqual(redirect.full_url, "https://router.invalid/new")
