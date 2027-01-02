# SPDX-License-Identifier: AGPL-3.0-only
"""Loopback HTTP policy and bounded polls with synthetic input only."""
from dataclasses import asdict, replace
from io import BytesIO, StringIO
from itertools import repeat
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from reporter import inputs, server
from reporter.diagnostics import diagnose
from test_reporter import BASE, SRC, DST, T, SECOND, packet


class ConsoleAccess(unittest.TestCase):
    def request(self, path, *hosts, origin=None, peer="127.0.0.1"):
        method = "POST" if origin else "GET"
        lines = [f"{method} {path} HTTP/1.1", *("Host: " + h for h in hosts)]
        if origin:
            lines += ["Origin: " + origin, "Content-Type: application/json", "Content-Length: 2",
                      "Authorization: Bearer synthetic"]
        wire = "\r\n".join(lines) + "\r\n\r\n" + ("{}" if origin else "")
        connection = Mock()
        connection.makefile.return_value = BytesIO(wire.encode("ascii"))
        output = BytesIO()
        connection.sendall.side_effect = output.write
        server.Handler(connection, (peer, 1), Mock())
        return int(output.getvalue().split()[1])

    def test_local_host_required_on_all_reads(self):
        for path in ("/status.json", "/health", "/metrics", "/", "/setup/", "/tools/", "/test/examples.json",
                     "/setup/log-guide.html", "/setup/log-guide.js", "/setup/log-guide.css",
                     "/src/theme.css", "/src/theme.js", "/tools/src/theme.js", "/tools/src/theme.css",
                     "/tools/src/reportstyle.js"):
            for hosts in ((), ("example.invalid",), ("localhost", "localhost"), ("localhost.example.invalid",),
                          ("127.0.0.1:0",), ("[::1]:65536",), ("127.0.0.1:8787", "example.invalid")):
                with self.subTest(path=path, hosts=hosts):
                    self.assertEqual(self.request(path, *hosts), 403)
            for host in ("127.0.0.1:8787", "localhost", "LOCALHOST:4567", "[::1]:8787"):
                self.assertEqual(self.request(path, host), 200)

    def test_console_checks_the_actual_peer_on_reads_and_writes(self):
        for path in ("/", "/metrics", "/status.json", "/health"):
            self.assertEqual(self.request(path, "localhost", peer="192.0.2.2"), 403)
        with patch.object(server.wizard, "handle") as handle:
            self.assertEqual(self.request("/setup/api", "localhost", peer="192.0.2.2", origin="http://localhost"), 403)
            handle.assert_not_called()
        routes = "Iface Destination Gateway Flags\neth0 00000000 010200C0 0003\n"
        with patch.dict("os.environ", TSR_BIND="all", TSR_CONSOLE_PEERS="192.0.2.3"), \
                patch.object(Path, "read_text", return_value=routes), patch.object(server.sys, "byteorder", "little"):
            self.assertEqual(server.console_peers(), {"127.0.0.1", "::1", "192.0.2.1", "192.0.2.3"})
        with patch.dict("os.environ", TSR_BIND="all", TSR_CONSOLE_PEERS="192.0.2.0/24"), self.assertRaises(ValueError):
            server.console_peers()

    def test_monitoring_only_cannot_access_setup_guide_or_helpers(self):
        with patch.object(server, "perimeter", server.Perimeter("inside", "lan")):
            for ext in ("html", "css", "js"):
                self.assertEqual(self.request("/setup/log-guide." + ext, "localhost"), 403)

    @patch.object(server.wizard, "handle", return_value={"ok": True})
    def test_setup_still_requires_matching_origin(self, handle):
        for host, origin in (("example.invalid", "http://example.invalid"), ("localhost:8787", "http://localhost"),
                             ("127.0.0.1", "http://example.invalid")):
            self.assertEqual(self.request("/setup/api", host, origin=origin), 403)
        handle.assert_not_called()
        self.assertEqual(self.request("/setup/api", "localhost:4567", origin="http://localhost:4567"), 200)
        handle.assert_called_once()


class PollLimits(unittest.TestCase):
    def setUp(self):
        self.now = T + 30 * SECOND
        self.row = (BASE.streams()["packet"], T, packet()[1])

    def test_matched_record_cap_and_utf8_byte_cap(self):
        with patch("reporter.inputs.file_rows", return_value=repeat(self.row, 50_000)):
            self.assertEqual(len(inputs.receive(BASE, self.now)["packet"]), 50_000)
        for n, body, expected in ((50_001, "x", "50,000 matched records"),
                                  (1025, "é" * 16384, "32 MiB"), (1, "x" * 16385, "16,384 characters")):
            with patch("reporter.inputs.file_rows", return_value=repeat((*self.row[:2], body), n)):
                result = diagnose(BASE, self.now)
                self.assertEqual(result["rows"][0]["level"], "error")
                self.assertIn(expected, result["rows"][0]["detail"])
                self.assertNotIn("counts", result)

    def test_expired_input_budget_does_not_start_another_loki_query(self):
        cfg = replace(BASE, source="loki", loki="http://loki:3100")
        empty = json.dumps(dict(status="success", data=dict(resultType="streams", result=[])))
        with patch("reporter.server.request", return_value=empty) as read, \
                patch("reporter.server.time.monotonic", side_effect=[59, 61, 61]):
            with self.assertRaisesRegex(inputs.FeedError, "60 seconds"):
                server.read_window(cfg, self.now, 60)
            read.assert_called_once()
            self.assertEqual(read.call_args.kwargs["timeout"], 1)

    def test_worker_retries_a_complete_window_without_processing_partial_input(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "settings.json").write_text(json.dumps(asdict(BASE)), encoding="utf-8")
        for target in ("reporter.config.STATE", "reporter.server.STATE"):
            self.enterContext(patch(target, root))
        self.enterContext(patch.object(server, "status", {}))
        open_ledger = server.ledger

        def ledger(path):
            db = open_ledger(path)
            self.addCleanup(db.close)
            return db

        self.enterContext(patch.object(server, "ledger", ledger))
        self.enterContext(patch.object(server, "request", side_effect=AssertionError))
        output = self.enterContext(patch("sys.stdout", new_callable=StringIO))
        with patch.object(server, "time") as clock, patch.object(server, "evaluate", wraps=server.evaluate) as evaluate, \
                patch("reporter.inputs.file_rows", side_effect=[repeat(self.row, 50_001), [self.row]]):
            clock.time_ns.return_value = self.now
            clock.monotonic.return_value = 0
            clock.sleep.side_effect = [None, StopIteration]
            with self.assertRaises(StopIteration):
                server.poll()
            evaluate.assert_called_once()
            self.assertEqual([c.args for c in clock.sleep.call_args_list], [(30,), (30,)])
        paused, running = map(json.loads, output.getvalue().splitlines())
        self.assertEqual(paused["state"], "paused")
        self.assertIn("50,000 matched records", paused["reason"])
        self.assertEqual((running["state"], running["dshield_ready"]), ("running", 1))
        self.assertNotIn(SRC, output.getvalue())
        self.assertNotIn(DST, output.getvalue())
