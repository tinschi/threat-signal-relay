# SPDX-License-Identifier: AGPL-3.0-only
"""Fault injection and local HTTP fixtures for the reporter input boundary."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request

from reporter import collector, fileio, inputs
from reporter.policy import HOLD, SECOND, review
from test_reporter import AUTH, T, pulse, scan_pair


class Snapshots(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.file = self.root / "events.jsonl"

    @patch.dict(os.environ, TSR_COLLECTED="1")
    def test_collector_boundaries_and_invalidation_failure(self):
        raw = json.dumps(dict(labels={}, time_ns=T, line="synthetic")).encode() + b"\n"
        collector.publish(self.root, raw, T)
        self.assertEqual(len(list(inputs.file_rows(self.root, T + 90 * SECOND))), 1)
        for now in (T - 1, T + 91 * SECOND):
            with self.assertRaises(inputs.FeedError):
                list(inputs.file_rows(self.root, now))
        self.file.write_bytes(self.file.read_bytes().splitlines(keepends=True)[0])
        with self.assertRaises(inputs.FeedError):
            list(inputs.file_rows(self.root, T))
        with patch("reporter.fileio.os.replace", side_effect=OSError):
            self.assertTrue(fileio.invalidate(self.file))
        self.assertFalse(list(self.root.iterdir()))
        with patch("reporter.fileio.write_snapshot", side_effect=OSError), patch.object(Path, "unlink", side_effect=OSError):
            self.assertFalse(fileio.invalidate(self.file))
        collector.publish(self.root, raw, T)
        self.assertEqual(len(list(inputs.file_rows(self.root, T))), 1)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX special files")
    def test_non_regular_files_and_swapped_inputs_are_rejected(self):
        os.mkfifo(self.file)
        with self.assertRaises(OSError):
            list(inputs.file_rows(self.root))
        self.file.unlink()
        target = self.root / "regular"
        target.write_text("{}\n")
        self.file.symlink_to(target)
        with self.assertRaises(OSError):
            list(collector.records(self.file))
        self.file.unlink()
        self.file.touch()
        real_open = os.open

        def swapped(path, flags):
            os.replace(target, path)
            return real_open(path, flags)

        with patch("reporter.fileio.os.open", side_effect=swapped), self.assertRaises(OSError):
            fileio.regular(self.file)

    def test_recent_outage_is_not_hidden_by_a_newer_heartbeat(self):
        now = T + HOLD + 30 * SECOND
        for offset, ok in ((HOLD - SECOND, False), (HOLD, True)):
            bad = now - offset
            rows = dict(auth=[pulse(now, True), pulse(bad, False)], **scan_pair())
            result = review(AUTH, rows, now)
            self.assertEqual(bool(result.candidates), ok)
            self.assertEqual(collector.merge_pulses(None, now, False, {bad: False, now: True})["ready"], ok)


class LocalHTTP(unittest.TestCase):
    def setUp(self):
        class Fixture(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == "/slow":
                    self.send_response(200)
                    self.end_headers()
                    try:
                        for _ in range(100):
                            self.wfile.write(b"x")
                            time.sleep(0.05)
                    except OSError:
                        pass
                    return
                self.send_response(302 if self.path == "/redirect" else 429)
                self.send_header("Location", "/slow")
                self.send_header("Retry-After", "900")
                self.end_headers()

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        self.addCleanup(httpd.server_close)
        threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(httpd.shutdown)
        self.url = "http://127.0.0.1:" + str(httpd.server_port)

    def test_transport_stops_a_continuously_dripping_response(self):
        start = time.monotonic()
        with self.assertRaises(TimeoutError):
            inputs.request(Request(self.url + "/slow"), 128, timeout=0.6)
        self.assertLess(time.monotonic() - start, 3)

    def test_transport_preserves_post_limits_redirect_refusal_and_retry_after(self):
        req = Request(self.url, data=b'{"synthetic":true}')
        self.assertEqual(inputs.request(req, 32), req.data)
        with self.assertRaises(ValueError):
            inputs.request(req, 2)
        for path, code in (("/redirect", 302), ("/limit", 429)):
            with self.assertRaises(HTTPError) as err:
                inputs.request(Request(self.url + path), 32)
            self.assertEqual(err.exception.code, code)
            self.assertEqual(err.exception.headers["Retry-After"], "900")
            err.exception.close()
