# SPDX-License-Identifier: AGPL-3.0-only
"""Isolated health snapshots, adapters and named projects. No external traffic."""
import base64
from dataclasses import replace
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request
from zipfile import ZipFile

from reporter import server, setup, telemetry
from reporter.delivery import delivery_status, ledger, process, transmit
from reporter.firewalls import DECODERS, filterlog
from reporter.kit import kit
from reporter.perimeters import Perimeter
from reporter.providers import DESTINATIONS
from reporter.wizard import Problem
from test_reporter import AUTH, BASE, DAY, DST, KEYS, LIVE, SRC, T, SECOND, evidence, failed, packet, pulse

NOW = T // SECOND


class Snapshots(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def write(self, name, *lines, modified=NOW):
        path = self.root / name
        path.write_text("".join((s if isinstance(s, str) else json.dumps(s)) + "\n" for s in lines), encoding="utf-8")
        os.utime(path, (modified, modified))

    def test_health_distinguishes_silence_from_expired_or_negative_heartbeat(self):
        db = ledger(":memory:")
        self.addCleanup(db.close)
        now = T + 151 * SECOND
        streams = dict(auth=[pulse(T)], alert=[], packet=[packet(now)], flow=[], sensor_cowrie=[])
        def check(*records):
            streams["auth"] = records
            return server.evaluate(db, AUTH, now, 0, streams, {})["source_health"]

        self.assertEqual(check(pulse(T), failed(150)), dict(auth="stale", alert="quiet", packet="current",
                                                             flow="quiet", sensor_cowrie="quiet"))
        self.assertEqual(check(pulse(now))["auth"], "quiet")
        self.assertEqual(check(pulse(now), failed(150))["auth"], "current")
        self.assertEqual(check(pulse(now, False))["auth"], "unavailable")
        self.assertEqual(check()["auth"], "unavailable")

    def test_health_metrics_include_only_known_feeds(self):
        status = dict(source_health=dict(flow="current", auth="quiet", private="current"))
        snapshot = dict(sources=dict(dnsbl=dict(state="stale"), dns=dict(state="missing")))
        metrics = telemetry.metrics(status, snapshot).decode()
        for key, value in (("flow", 3), ("auth", 2), ("dnsbl", 1), ("dns", 0)):
            self.assertIn(f"tsr_feed_{key}_health {value}\n", metrics)
        self.assertNotIn("private", metrics)

    def test_only_aggregates_leave_the_reader(self):
        self.write("dns.log", dict(ts=NOW, query="private.invalid", rcode_name="NXDOMAIN"))
        self.write("ssl.log", dict(ts=NOW, established=True, server_name="private.invalid"))
        self.write("notice.log", dict(ts=NOW, note="private", src=SRC))
        self.write("weird.log", dict(ts=NOW, name="private", uid="private"))
        self.write("capture_loss.log", dict(ts=NOW - 30, percent_lost=0.25), dict(ts=NOW, percent_lost=0.125))
        self.write("dnsbl.log", f"DNSBL-python,time,private.invalid,{SRC},Python,DNSBL,private",
                   f"DNSBL-HTTPS,time,private.invalid,{SRC},Python,DNSBL,private")
        self.write("ip_block.log", f"time,123,ext,private,block,6,6,TCP,{SRC},{DST},51234,443,in")
        self.write("haproxy.prom", "# HELP ignored", 'haproxy_frontend_current_sessions{proxy="private"} 5',
                   'haproxy_frontend_current_sessions{proxy="private2"} 4', 'haproxy_frontend_http_requests_total 2.5e2',
                   'haproxy_backend_bytes_out_total{proxy="private"} 123456')
        snapshot = telemetry.collect(NOW, self.root)
        rows = snapshot["sources"]
        self.assertEqual(set(rows), set(telemetry.FILES))
        self.assertEqual({row["state"] for row in rows.values()}, {"current"})
        for key, field, value in (("loss", "peak_loss_pct", 0.25), ("dns", "nxdomain", 1), ("tls", "established", 1),
                                  ("dnsbl", "groups", 1), ("ip_blocks", "ipv6", 1),
                                  ("haproxy", "sessions", 9), ("haproxy", "requests", 250)):
            self.assertEqual(rows[key]["values"][field], value)
        metrics = telemetry.metrics(dict(state="running", wan_ready=True, secret="private"), snapshot).decode()
        self.assertIn("tsr_haproxy_sessions 9\n", metrics)
        self.assertIn("tsr_loss_peak_loss_pct 0.25\n", metrics)
        self.assertIn("tsr_wan_ready 1\n", metrics)
        for text in ("private", SRC, DST, "51234", "123456", "proxy="):
            self.assertNotIn(text, metrics + json.dumps(snapshot))

    def test_stale_missing_invalid_and_clock_ahead(self):
        self.write("dns.log", dict(ts=NOW - 1801, query="ignored"))
        self.write("ssl.log", dict(ts=NOW + 60, established=True))
        self.write("capture_loss.log", dict(ts=NOW, percent_lost=101), "bad", dict(ts=NOW, percent_lost=True))
        self.write("haproxy.prom", "haproxy_frontend_current_sessions 4", "haproxy_frontend_current_sessions NaN")
        self.write("dnsbl.log", "DNSBL-Full,time,x,y,z,other,test", modified=NOW - 1801)
        (self.root / "notice.log").mkdir()
        rows = telemetry.collect(NOW, self.root, known=["weird"])["sources"]
        self.assertEqual(rows["dns"]["state"], "stale")
        self.assertEqual(rows["dns"]["values"]["records"], 0)
        self.assertEqual(rows["tls"]["state"], "clock")
        self.assertEqual(rows["tls"]["ahead"], 1)
        self.assertEqual(rows["loss"]["invalid"], 3)
        self.assertEqual(rows["dnsbl"]["state"], "stale")
        self.assertEqual(rows["haproxy"]["state"], "partial")
        self.assertFalse(rows["haproxy"]["values"])
        self.assertEqual(rows["notices"]["state"], "unavailable")
        self.assertEqual(rows["weird"]["state"], "missing")
        self.assertNotIn("ip_blocks", rows)

    def test_bounded_tail_and_partial_export(self):
        self.write("dns.log", *[dict(ts=NOW, query="discard") for _ in range(8)])
        (self.root / "haproxy.prom").write_text("haproxy_frontend_current_sessions 4\nunfinished")
        with patch.object(telemetry, "MAX_LINES", 3):
            rows = telemetry.collect(NOW, self.root)["sources"]
        self.assertEqual(rows["dns"]["state"], "partial")
        self.assertEqual(rows["dns"]["values"]["records"], 3)
        self.assertFalse(rows["haproxy"]["values"])
        with patch.object(telemetry, "MAX_BYTES", 8):
            rows = telemetry.collect(NOW, self.root)["sources"]
        self.assertEqual(rows["dns"]["values"]["records"], 0)
        self.assertEqual(rows["dns"]["state"], "partial")

    def test_future_file_rows_ignored_and_counted(self):
        observed = {"future_rows": 0}
        raw = [(BASE.streams()["packet"], T + 6 * SECOND, packet()[1])]
        with patch("reporter.inputs.file_rows", return_value=raw):
            streams = server.read_window(BASE, T, float("inf"), observed)
        self.assertEqual(streams["packet"], [])
        self.assertEqual(observed["future_rows"], 1)


class Perimeters(unittest.TestCase):
    def test_distinct_projects_and_no_overwrite(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for i, zone in enumerate(("wan", "wan", "lan", "dmz", "other")):
            profile = Perimeter("edge-" + str(i), zone, 8800 + i)
            profile.create(root)
            path = root / profile.name / "profile.env"
            env = dict(row.split("=", 1) for row in path.read_text().splitlines())
            with patch.dict(os.environ, env | {"TSR_PROJECT": env["COMPOSE_PROJECT_NAME"]}):
                self.assertEqual(Perimeter.current(), profile)
            self.assertEqual(env["COMPOSE_PROJECT_NAME"], profile.project)
            self.assertEqual((path.parent / "input").exists(), zone == "wan")
            with self.assertRaises(FileExistsError):
                replace(profile, port=8890).create(root)
            with self.assertRaises(ValueError):
                replace(profile, name="different").create(root)
        for name in ("../escape", "-option", "a b", "aux", "input", "monitor", "a/b"):
            with self.assertRaises(ValueError):
                Perimeter(name)
        with self.assertRaises(ValueError):
            Perimeter("valid", "typo", 9000)

    def test_project_mismatch_is_rejected(self):
        for env in (dict(TSR_PROFILE="west", TSR_PROJECT="tsr-wan-east", TSR_ZONE="wan"),
                    dict(TSR_PROFILE="east", TSR_PROJECT="tsr-lan-east", TSR_ZONE="wan"),
                    dict(TSR_PROFILE="", TSR_ZONE="wan", TSR_PROJECT="tsr-wan-east")):
            with patch.dict(os.environ, env), self.assertRaises(ValueError):
                Perimeter.current()

    def test_monitor_never_reads_or_delivers(self):
        profile = Perimeter("internal", "dmz", 8802)
        self.enterContext(patch.object(server, "perimeter", profile))
        self.enterContext(patch.object(server, "status", {}))
        self.enterContext(patch.object(Perimeter, "current", return_value=profile))
        for name in ("reporter.server.request", "reporter.server.ledger", "reporter.server.load", "reporter.setup.load"):
            mock = self.enterContext(patch(name, side_effect=AssertionError))
            self.addCleanup(mock.assert_not_called)
        server.poll()
        self.assertEqual(server.status["state"], "monitor")
        self.assertEqual(server.status["abuseipdb"], "off")
        self.assertEqual(server.status["dshield"], "off")
        with self.assertRaisesRegex(Problem, "Monitoring only"):
            server.Handler.setup_request(None)
        with self.assertRaisesRegex(setup.SetupError, "Monitoring only"):
            setup.main(["enable", "abuseipdb"])
        with self.assertRaisesRegex(setup.SetupError, "Monitoring only"):
            setup.change("dshield", "report")

    def test_named_wan_kit_and_link(self):
        profile = Perimeter("west", "wan", 8803)
        with patch.object(Perimeter, "current", return_value=profile):
            with ZipFile(BytesIO(base64.b64decode(kit(BASE)["archive"]))) as archive:
                start = archive.read("START.md").decode()
                self.assertIn("local/west/collector", start)
                self.assertIn(profile.command, start)
            with patch("reporter.setup.issue", return_value="example"), patch("builtins.input", return_value=""), \
                    patch.object(setup, "STATE", Path(self.enterContext(tempfile.TemporaryDirectory()))), \
                    patch("sys.stdout", new_callable=StringIO) as out:
                setup.grant()
                self.assertIn("127.0.0.1:8803/setup/#", out.getvalue())


class Adapters(unittest.TestCase):
    def test_outcome_summary_has_no_body_or_address(self):
        db = ledger(":memory:")
        self.addCleanup(db.close)
        now = T + 310 * SECOND

        def reject(req, limit):
            raise HTTPError(req.full_url, 429, "private", {}, BytesIO(b"private"))
        process(db, LIVE, evidence(), now, KEYS, reject)
        states = delivery_status(db, now)
        self.assertEqual(states["dshield"]["state"], "retry")
        self.assertEqual(states["abuseipdb"]["state"], "failed")
        self.assertEqual(states["dshield"]["code"], 429)
        for raw in (SRC, DST, "private", "mock-only"):
            self.assertNotIn(raw, json.dumps(states))
        self.assertFalse(delivery_status(db, now + DAY))

    def test_unregistered_adapters_and_wrong_endpoint_fail_closed(self):
        self.assertEqual(set(DECODERS), {"filterlog"})
        self.assertEqual(set(DESTINATIONS), {"abuseipdb", "dshield"})
        self.assertEqual(filterlog(packet()[1]).dport, 443)
        with self.assertRaises(ValueError):
            replace(BASE, packet_format="arbitrary")
        def forbidden(*_):
            self.fail("Unexpected send")
        with patch("reporter.delivery.require", wraps=server.require) as check:
            result = transmit(DESTINATIONS["dshield"], Request("https://example.invalid", data=b"x"), forbidden, T)
            self.assertEqual(result[0], "uncertain")
            check.assert_called_once_with(False)
