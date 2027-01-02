# SPDX-License-Identifier: AGPL-3.0-only
"""Isolated configuration and synthetic evidence. No external API or real keys."""
from dataclasses import asdict, replace
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

from reporter import setup
from reporter.config import load, loki_url
from reporter.diagnostics import APPLICATIONS, diagnose, inventory
from reporter.wizard import Problem, Wizard, authorize
from test_reporter import AUTH, BASE, LIVE, SRC, DST, T, SECOND, failed, flow, observations, packet, pulse

NOW = T + 310 * SECOND
APPS = {key: getattr(BASE, key) for key in APPLICATIONS}
URL = "http://loki:3100"


class Sources(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.file = self.root / "events.jsonl"

    def feed(self, cfg=BASE, **changes):
        rows = observations() | changes
        with self.file.open("w", encoding="utf-8") as file:
            for kind, entries in rows.items():
                for ts, line in entries:
                    print(json.dumps(dict(time_ns=ts, labels=cfg.streams()[kind], line=line)), file=file)

    def titles(self, cfg=BASE):
        return {r["title"] for r in diagnose(cfg, NOW, self.root)["rows"]}

    def test_inventory_and_checks_never_echo_raw_data(self):
        self.feed()
        found = inventory("files", "", APPS, NOW, self.root)
        self.assertEqual(len(found["suggestions"]), 3)
        self.assertEqual({s["interface"] for s in found["suggestions"]}, {"external", "outside", ""})
        result = diagnose(BASE, NOW, self.root)
        self.assertEqual(result["counts"], dict(records=3, packets=1, abuse=0, waiting=0))
        self.assertIn("Below scan threshold", self.titles())
        self.assertEqual(diagnose(replace(BASE, scan_ports=1), NOW, self.root)["counts"]["abuse"], 1)
        for value in (SRC, DST, "Synthetic", "50001", "3000::", "history"):
            self.assertNotIn(value, json.dumps([found, result]))

    def test_missing_sensor_is_not_reported_as_an_ownership_failure(self):
        cfg = replace(BASE, sensor_ports={"cowrie": [22]})
        self.feed(cfg)
        titles = self.titles(cfg)
        self.assertIn("Missing sensor confirmation", titles)
        self.assertNotIn("Alert ownership", titles)

    def test_missing_truncated_empty_and_stale(self):
        self.assertIn("Input unavailable", self.titles())
        self.file.write_bytes(b'{"private":"discard"}')
        report = diagnose(BASE, NOW, self.root)
        self.assertEqual(report["rows"][0]["level"], "error")
        self.assertNotIn("discard", str(report))
        self.file.write_bytes(b"")
        self.assertIn("No current matches", self.titles())
        self.feed(packet=[packet(T // SECOND)], flow=[], alert=[])
        self.assertIn("Timestamp units", self.titles())
        self.feed(packet=[packet(T + 500 * SECOND)], flow=[], alert=[])
        self.assertIn("Clock ahead", self.titles())
        self.feed(packet=[packet(T - 3000 * SECOND)], flow=[], alert=[])
        self.assertIn("Stale file", self.titles())

    def test_diagnose_mismatched_labels_interface_and_handshake(self):
        self.feed()
        self.assertIn("Firewall labels", self.titles(replace(BASE, firewall_host="other")))
        self.assertIn("WAN interface mismatch", self.titles(replace(BASE, wan_interface="inside")))
        self.assertIn("Zeek capture mismatch", self.titles(replace(BASE, zeek_node="other")))
        self.feed(flow=[flow(history="ShR")])
        self.assertIn("No completed handshake", self.titles())
        self.assertIn("Missing matching flow", self.titles())
        self.feed(flow=[flow(), flow(uid="second")])
        self.assertIn("Ambiguous connections", self.titles())
        self.feed(flow=[flow(), flow(dport=1234)])
        self.assertIn("Conflicting evidence", self.titles())

    def test_wan_freshness_and_correlation(self):
        cfg = replace(BASE, wan_addresses=())
        entry = "WAN_TARGETS_V1 " + DST
        self.feed(cfg, wan=[(T - SECOND, entry), (T + SECOND, entry)])
        self.assertIn("Stale WAN snapshot", self.titles(cfg))
        self.feed(cfg, wan=[(NOW - SECOND, entry)])
        self.assertIn("No stable WAN interval", self.titles(cfg))
        self.feed(cfg, wan=[(T - SECOND, entry), (T + SECOND, entry), (NOW - SECOND, entry)])
        self.assertIn("WAN snapshots", self.titles(cfg))
        self.assertEqual(diagnose(cfg, NOW, self.root)["counts"]["packets"], 1)

    def test_missing_snapshots_do_not_create_cascading_failures(self):
        cfg = replace(AUTH, wan_addresses=())
        self.feed(cfg)
        result = diagnose(cfg, NOW, self.root)
        warnings = [row["title"] for row in result["rows"] if row["level"] == "warn"]
        self.assertEqual(warnings, ["No WAN snapshots", "Cowrie heartbeat missing"])
        self.assertEqual(result["counts"], dict(records=3, packets=0, abuse=0, waiting=0))
        self.file.write_bytes(b"")
        limited = diagnose(cfg, NOW, self.root)
        self.assertEqual([r["title"] for r in limited["rows"] if r["level"] == "warn"], ["No current matches"])

    def test_auth_priority_stale_heartbeat_and_rejected_fields(self):
        self.feed(AUTH, auth=[pulse(T), failed(1, username="discard")])
        result = diagnose(AUTH, NOW, self.root)
        self.assertEqual(result["counts"]["abuse"], 0)
        self.assertNotIn("discard", str(result))
        self.assertIn("Cowrie heartbeat missing", self.titles(AUTH))
        self.assertIn("Unusable login evidence", self.titles(AUTH))
        self.feed(AUTH, auth=[pulse(NOW - SECOND)] + [failed(i) for i in (1, 2, 3)])
        self.assertEqual(diagnose(AUTH, NOW, self.root)["counts"]["abuse"], 1)

    def test_loki_discovery_scoped_to_applications_then_worker_queries(self):
        cfg = replace(BASE, source="loki", loki=URL)
        seen = []

        def simulated(req, limit):
            self.assertEqual(req.get_method(), "GET")
            self.assertTrue(req.full_url.startswith(URL + "/loki/api/v1/query_range?"))
            args = parse_qs(urlsplit(req.full_url).query)
            selector = args["query"][0]
            seen.append(selector)
            streams = []
            for kind, labels in cfg.streams().items():
                if 'application="' + labels["application"] + '"' in selector:
                    t, line = observations()[kind][0]
                    streams.append(dict(stream=labels, values=[[str(t), line]]))
            return json.dumps(dict(status="success", data=dict(resultType="streams", result=streams)))

        found = inventory("loki", URL, APPS, NOW, get=simulated)
        self.assertEqual(len(found["suggestions"]), 3)
        self.assertEqual(len(seen), 5)
        self.assertEqual(diagnose(cfg, NOW, get=simulated)["counts"]["abuse"], 0)
        self.assertEqual(diagnose(replace(cfg, scan_ports=1), NOW, get=simulated)["counts"]["abuse"], 1)
        self.assertTrue(all('hostname="' in s for s in seen[5:]))

    def test_service_errors_are_actionable_and_redacted(self):
        cfg = replace(BASE, source="loki", loki=URL)
        for status, hint in ((401, "denied"), (404, "path"), (302, "redirect"), (429, "rate limit")):
            def bad(req, limit):
                raise HTTPError(URL, status, "private", {}, io.BytesIO(b"private"))
            result = diagnose(cfg, NOW, get=bad)
            self.assertEqual(result["rows"][0]["level"], "error")
            self.assertIn(hint, result["rows"][0]["detail"].lower())
            self.assertNotIn("private", str(result))


class Session(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for module in ("reporter.config", "reporter.setup"):
            p = patch(module + ".STATE", self.root)
            p.start()
            self.addCleanup(p.stop)
        self.wizard = Wizard()
        self.code = setup.issue("")
        self.draft = self.call("open")["values"] | dict(firewall_host="edge", wan_interface="outside")

    def call(self, action, **kwargs):
        return self.wizard.handle(self.code, dict(action=action, values=getattr(self, "draft", None)) | kwargs)

    def test_codes_expire_rotate_and_revoke(self):
        first = self.code
        self.code = setup.issue(URL)
        self.assertNotIn(self.code, (self.root / setup.ACCESS).read_text())
        with self.assertRaises(Problem):
            authorize(first)
        self.assertEqual(self.call("open")["loki"], URL)
        with patch("reporter.wizard.time.time", return_value=authorize(self.code)["expires"]):
            with self.assertRaises(Problem):
                self.call("open")
        self.call("close")
        with self.assertRaises(Problem):
            self.call("open")

    def test_simulation_never_grants_save_access_or_opens_a_real_input(self):
        self.draft.update(scan_ports=3, source="files")
        with patch("reporter.inputs.file_rows", side_effect=AssertionError):
            trial = self.call("simulate")
        self.assertEqual(trial["ports"], 3)
        self.assertNotIn("receipt", trial)
        with self.assertRaises(Problem):
            self.call("save")
        with self.assertRaises(Problem):
            self.call("simulate", values=self.draft | {"events": []})
        self.assertFalse((self.root / "settings.json").exists())
        self.assertFalse((self.root / "reporter.sqlite").exists())
        self.call("close")
        with self.assertRaises(Problem):
            self.call("simulate")

    def test_invalid_or_unapproved_fields(self):
        for value in ("file:///tmp", "http://user@example.invalid", "https://loki/?query", "https://loki/#part",
                      "http://loki:0", "https://loki/../api", "http://loki\\@example.invalid"):
            with self.assertRaises(ValueError):
                loki_url(value)
        for changes in (dict(source="loki"), dict(loki=URL), dict(abuseipdb="report"), dict(key="discard"),
                        dict(filter_app="x\""), dict(firewall_host=""), dict(exclusions=["bad"]),
                        dict(zeek=True), dict(dynamic=False, wan_addresses=["192.0.2.1"]), dict(daily_limit=0),
                        dict(scan_ports=0), dict(scan_ports=65536), dict(scan_ports=False)):
            with self.assertRaises(Problem):
                self.call("check", values=self.draft | changes)

    @patch("reporter.wizard.diagnose", return_value=dict(rows=[dict(level="pass")]))
    def test_save_uses_checked_settings_and_never_arms(self, _):
        self.assertEqual(self.draft["scan_ports"], 2)
        with self.assertRaises(Problem):
            self.call("save")
        result = self.call("check")
        receipt = result["receipt"]
        self.assertFalse((self.root / "settings.json").exists())
        with self.assertRaises(Problem):
            self.call("save", values=self.draft | {"firewall_job": "different"}, receipt=receipt)
        with self.assertRaises(Problem):
            self.call("save", values=self.draft | {"scan_ports": 1}, receipt=receipt)
        with patch("reporter.wizard.time.monotonic", return_value=10**14):
            with self.assertRaises(Problem):
                self.call("save", receipt=receipt)
        self.call("save", receipt=receipt)
        self.assertEqual((load().abuseipdb, load().dshield), ("preview", "preview"))
        self.assertEqual(load().scan_ports, 2)
        self.assertEqual([p.name for p in self.root.glob("*.key")], [])
        with self.assertRaises(Problem):
            self.call("save", receipt=receipt)

    @patch("reporter.wizard.diagnose")
    def test_warning_requires_consent_and_errors_block_save(self, inspect):
        inspect.return_value = dict(rows=[dict(level="warn")])
        receipt = self.call("check")["receipt"]
        with self.assertRaises(Problem):
            self.call("save", receipt=receipt)
        inspect.return_value = dict(rows=[dict(level="error")])
        self.assertNotIn("receipt", self.call("check"))
        with self.assertRaises(Problem):
            self.call("save", receipt=receipt, acknowledge=True)

    @patch("reporter.wizard.diagnose", return_value=dict(rows=[]))
    def test_external_changes_invalidate_setup_and_active_delivery_is_read_only(self, _):
        receipt = self.call("check")["receipt"]
        setup.store("settings.json", asdict(LIVE))
        with self.assertRaises(Problem):
            self.call("save", receipt=receipt)
        self.code = setup.issue("")
        initial = self.call("open")
        self.assertTrue(initial["locked"])
        self.assertNotIn("receipt", self.call("check"))
        with self.assertRaises(Problem):
            self.call("save", acknowledge=True)
        self.assertEqual(load(), LIVE)

    @patch("reporter.wizard.diagnose", return_value=dict(rows=[]))
    def test_off_stays_off(self, _):
        setup.store("settings.json", asdict(replace(BASE, dshield="off")))
        self.code = setup.issue("")
        checked = self.call("check")
        self.call("save", receipt=checked["receipt"])
        self.assertEqual(load().dshield, "off")
