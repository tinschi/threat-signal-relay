# SPDX-License-Identifier: AGPL-3.0-only
"""Fictional WAN evidence, no real feeds, devices or requests."""
from dataclasses import replace
from datetime import datetime, timezone
from io import BytesIO, StringIO
import base64
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from reporter import folder, setup
from reporter.config import Settings
from reporter.cowrie_health import publish as heartbeat
from reporter.diagnostics import diagnose
from reporter.inputs import FeedError, receive
from reporter.kit import kit
from reporter.native import timestamp
from reporter.policy import review
from reporter.wizard import draft, initial
from test_reporter import BASE, DST, SRC, T, SECOND, failed, flow, packet, pulse
from test_sensors import CASES, COW

NOW = T + 400 * SECOND
CFG = replace(BASE, source="folder")


def iso(at):
    return datetime.fromtimestamp(at // SECOND, timezone.utc).isoformat()


def native_files(root, when=T):
    stamp = iso(when)
    (root / "filter.log").write_text(f"<134>1 {stamp} edge filterlog 321 - - {packet()[1]}\n", encoding="utf-8")
    with (root / "conn.log").open("w") as conn, (root / "eve.json").open("w") as eve:
        for i in range(2):
            row = json.loads(flow(when, dport=22 + i, uid="flow" + str(i))[1])
            row["service"] = "private"
            print(json.dumps(row), file=conn)
            alert = dict(timestamp=stamp, event_type="alert", proto="TCP", src_ip=SRC, src_port=50001,
                         dest_ip=DST, dest_port=22 + i, payload="private",
                         alert=dict(gid=1, signature_id=110 + i, rev=2, signature="ET SCAN private", severity=2))
            print(json.dumps(alert), file=eve)


class Folder(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.dest = self.root / "prepared"
        self.dest.mkdir()
        self.enterContext(patch.object(folder, "ROOT", self.dest))
        native_files(self.root)

    def publish(self, now=NOW):
        data = folder.snapshot(self.root, now)
        folder.publish(self.dest, data)
        return data

    def test_native_traffic_to_preview_without_a_plan_or_manual_labels(self):
        data = self.publish()
        self.assertNotIn(b"private", data)
        info = folder.inspect(NOW)
        self.assertEqual(info["interfaces"], ["outside"])
        self.assertEqual(info["captures"], [["capture", "external"]])
        self.assertEqual(len(info["files"]), 3)
        self.assertNotIn(SRC, str(info))
        self.assertNotIn(DST, str(info))
        result = diagnose(CFG, NOW, explain=True)
        self.assertEqual(result["counts"], dict(records=5, packets=1, abuse=1, waiting=0))
        self.assertNotIn(SRC, json.dumps(result))
        self.assertEqual(result["inspector"]["sources"][0]["findings"][0]["ports"], 2)

    def test_iso_syslog_ipv4_and_timestamp_precision(self):
        self.assertEqual(timestamp(iso(T).replace("+00:00", ".123456789Z")), T + 123456789)
        self.assertEqual(timestamp(iso(T).replace("+00:00", "+0000")), T)
        for text in ("Jan 20 08:10:20", iso(T)[:-6], "invalid"):
            with self.assertRaises(ValueError):
                timestamp(text)
        src, dst = (".".join(map(str, (n, 0, 0, 1))) for n in (40, 50))
        body = f"1,,,0,outside,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,{src},{dst},50001,80,0,S"
        path = self.root / "filter.log"
        path.write_text(f"{iso(T)} edge filterlog[123]: {body}\n")
        cfg = replace(CFG, wan_addresses=[dst])
        self.publish()
        self.assertEqual(diagnose(cfg, NOW)["counts"]["packets"], 1)
        path.write_text(f"{iso(T)} edge filterlog: {body}A\n")
        self.publish()
        self.assertEqual(diagnose(cfg, NOW)["counts"]["packets"], 0)

    def test_stale_partial_missing_and_conflicting_inputs_stop_a_selected_feed(self):
        with self.assertRaisesRegex(FeedError, "No fresh"):
            receive(CFG, NOW)
        self.publish()
        with self.assertRaisesRegex(FeedError, "No fresh"):
            receive(CFG, NOW + 91 * SECOND)
        self.assertIn("error", folder.inspect(NOW + 100 * SECOND))
        path = self.root / "filter.log"
        for bad, hint in [("Jan 1 04:32:10 edge filterlog: private\n", "RFC 5424"),
                          ("private", "Incomplete"), ("", "Missing filter.log")]:
            if bad:
                path.write_text(bad)
            else:
                path.unlink()
            self.publish()
            with self.assertRaisesRegex(FeedError, hint):
                receive(CFG, NOW)
            self.assertNotIn("private", str(folder.inspect(NOW)))
            self.assertEqual(diagnose(replace(CFG, folder_packets=False), NOW)["counts"]["abuse"], 1)
        native_files(self.root)
        (self.root / "filterlog.jsonl").touch()
        self.publish()
        with self.assertRaisesRegex(FeedError, "Multiple names"):
            receive(CFG, NOW)
        with self.assertRaises(ValueError):
            replace(CFG, dshield="report", folder_packets=False)
        with self.assertRaises(ValueError):
            replace(CFG, abuseipdb="report", folder_alerts=False)

    def test_ownership_capture_mismatch_and_dynamic_targets(self):
        cfg = replace(CFG, wan_addresses=[])
        with (self.root / "wan.jsonl").open("w") as out:
            for delta in (-10, 10, 300):
                print(json.dumps(dict(time_ns=T + delta * SECOND, line="WAN_TARGETS_V1 " + DST)), file=out)
        self.publish()
        self.assertEqual(diagnose(cfg, NOW)["counts"]["abuse"], 1)
        self.assertEqual(diagnose(replace(cfg, zeek_interface="wrong"), NOW)["counts"]["abuse"], 0)
        self.assertEqual(diagnose(replace(cfg, wan_interface="wrong"), NOW)["counts"]["packets"], 0)
        with (self.root / "wan.jsonl").open("a") as out:
            print(json.dumps(dict(time_ns=T, line="WAN_TARGETS_V1 NONE")), file=out)
        self.publish()
        self.assertEqual(diagnose(cfg, NOW)["counts"]["abuse"], 0)
        self.assertEqual(diagnose(cfg, NOW)["counts"]["packets"], 0)

    def test_offline_decoys_and_explicit_failures_only(self):
        for name, (_, row) in CASES.items():
            (self.root / (name + ".json")).write_text(json.dumps(row | dict(password="private")) + "\n")
        self.assertNotIn(b"private", self.publish())
        info = folder.inspect(NOW)
        self.assertEqual(len(info["files"]), 9)
        self.assertTrue(all(f["count"] > 0 for f in info["files"]))
        cfg = replace(CFG, sensor_ports={"cowrie": [22]}, auth_ports=[22], auth_host="auth")
        self.assertFalse(review(cfg, receive(cfg, NOW), NOW).candidates)
        heartbeat(self.root, True, NOW - SECOND)
        self.publish()
        self.assertEqual(review(cfg, receive(cfg, NOW), NOW).candidates[0].kind, "scan")
        heartbeat(self.root, False, NOW - SECOND)
        with (self.root / "cowrie.json").open("a") as out:
            for index in (1, 2, 3):
                print(json.dumps(COW | dict(eventid="cowrie.login.failed", timestamp=T // SECOND + index,
                                             username="private", password="private")), file=out)
        self.assertNotIn(b"private", self.publish())
        result = review(cfg, receive(cfg, NOW), NOW)
        self.assertFalse(result.auth_ready)
        self.assertEqual([c.kind for c in result.candidates], ["failed logins"])

    def test_preserve_original_capture_and_drop_unsupported_signatures(self):
        (self.root / "eve.json").write_text((self.root / "eve.json").read_text().replace("ET SCAN", "ET SCAN REPUTATION"))
        self.publish()
        self.assertFalse(receive(CFG, NOW)["alert"])
        row = json.loads(flow()[1])
        for field in ("capture_node", "capture_interface"):
            del row[field]
        (self.root / "conn.log").write_text(json.dumps(row) + "\n")
        self.publish()
        stored = json.loads(receive(CFG, NOW)["flow"][0][1])
        self.assertEqual((stored["capture_interface"], stored["capture_node"]), ("external", "capture"))

    def test_sanitized_feed_and_incomplete_snapshot(self):
        cfg = replace(CFG, auth_host="decoy", auth_ports=[22])
        (self.root / "auth.jsonl").write_text("\n".join([failed(i)[1] for i in (1, 2, 3)] + [pulse(NOW - SECOND)[1]]) + "\n")
        data = self.publish()
        result = review(cfg, receive(cfg, NOW), NOW)
        self.assertTrue(result.auth_ready)
        self.assertEqual(result.candidates[0].kind, "failed logins")
        folder.publish(self.dest, b"\n".join(data.splitlines()[:-1]) + b"\n")
        with self.assertRaises(ValueError):
            receive(cfg, NOW)

    def test_folder_wizard_and_kit(self):
        self.publish()
        ticket = dict(loki="", expires=0)
        with patch("reporter.wizard.time.time_ns", return_value=NOW):
            data = initial(ticket, None)
        self.assertEqual(data["values"]["source"], "folder")
        values = data["values"] | dict(wan_interface="outside", zeek=True, zeek_interface="external", zeek_node="capture")
        cfg = draft(values, ticket, None)
        self.assertEqual(cfg.firewall_host, "local-edge")
        with ZipFile(BytesIO(base64.b64decode(kit(cfg)["archive"]))) as z:
            self.assertNotIn("plan.json", z.namelist())
            self.assertIn("wan-snapshot.sh", z.namelist())
            start = z.read("START.md").decode()
            for word in ("filter.log", "eve.json", "conn.log", "--profile sources", "local/sources"):
                self.assertIn(word, start)

    def test_terminal_folder_setup(self):
        answers = ["", "outside", DST, "", "y", "y", "", "external", "n", "", "", "y"]
        with patch("builtins.input", side_effect=answers), patch("sys.stdout", new_callable=StringIO), \
                patch.object(setup, "store") as store:
            setup.wizard(folder=True)
        cfg = Settings(**store.call_args.args[1])
        self.assertEqual(cfg.source, "folder")
        self.assertEqual((cfg.abuseipdb, cfg.dshield), ("preview", "preview"))
        self.assertEqual(cfg.zeek_host, "local-zeek")

    def test_error_lists_all_missing_selected_feeds(self):
        for path in ("conn.log", "eve.json"):
            (self.root / path).unlink()
        self.publish()
        with self.assertRaises(FeedError) as problem:
            receive(CFG, NOW)
        self.assertIn("conn.log", str(problem.exception))
        self.assertIn("eve.json", str(problem.exception))
        error = diagnose(CFG, NOW, explain=True)["rows"][0]
        self.assertEqual(error["level"], "error")
        self.assertCountEqual(error["feeds"], ["flow", "alert"])
        self.assertEqual(diagnose(replace(CFG, abuseipdb="off"), NOW)["counts"]["packets"], 1)

    def test_setup_can_link_to_a_missing_firewall_export_without_disclosing_log_data(self):
        (self.root / "filter.log").unlink()
        self.publish()
        row = diagnose(CFG, NOW, explain=True)["rows"][0]
        self.assertEqual(row["feeds"], ["packet"])
        self.assertIn("filter.log", row["detail"])
        self.assertNotIn(SRC, str(row))
        self.assertNotIn("feeds", diagnose(CFG, NOW)["rows"][0])

    def test_quiet_inputs_point_to_the_files_and_leave_dshield_available(self):
        for path in ("conn.log", "eve.json"):
            (self.root / path).write_text("")
        self.publish()
        checks = diagnose(CFG, NOW)
        self.assertEqual(checks["counts"]["packets"], 1)
        details = " ".join(row["detail"] for row in checks["rows"])
        self.assertIn("conn.log", details)
        self.assertIn("eve.json", details)
        self.assertNotIn("hostname", details)
        (self.root / "filter.log").write_text("")
        self.publish()
        self.assertIn("WAN log folder", diagnose(CFG, NOW)["rows"][-1]["detail"])

    def test_monitor_profile_cannot_read_wan_logs(self):
        with patch.object(folder.Perimeter, "current", return_value=folder.Perimeter("inside", "lan")), \
                patch.object(folder, "snapshot") as read:
            with self.assertRaisesRegex(SystemExit, "Monitoring only"):
                folder.main()
            read.assert_not_called()

    def test_overlong_line_and_failed_replacement_never_publish_partial_data(self):
        previous = self.publish()
        (self.root / "eve.json").write_bytes(b"x" * 262144 + b"\n")
        with patch.object(folder.os, "fsync", side_effect=OSError):
            with self.assertRaises(OSError):
                self.publish()
        self.assertEqual(list(self.dest.iterdir()), [self.dest / folder.NAME])
        self.assertEqual((self.dest / folder.NAME).read_bytes(), previous)
        self.publish()
        with self.assertRaisesRegex(FeedError, "eve.json .*folder limit"):
            receive(CFG, NOW)
