# SPDX-License-Identifier: AGPL-3.0-only
"""Documented event shapes, fictional endpoints and no network traffic."""
import base64
from dataclasses import replace
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from reporter.collector import build, plan, publish
from reporter.config import SENSORS
from reporter.inputs import receive
from reporter.kit import kit
from reporter.policy import review
from reporter.sensors import normalize
from reporter.setup import assignments
from test_reporter import BASE, SINGLE, SRC, DST, T, SECOND, flow, evidence, pulse

NOW = T + 310 * SECOND
WHEN = datetime.fromtimestamp(T // SECOND, timezone.utc).isoformat()
PEER = dict(src_ip=SRC, src_port=50001)
COW = PEER | dict(eventid="cowrie.session.connect", dst_port=22, timestamp=WHEN, session="test", protocol="ssh")
CASES = {
    "cowrie": (22, COW),
    "opencanary": (8080, dict(utc_time=WHEN, logtype=3000, src_host=SRC, src_port=50001, dst_port=8080)),
    "heralding": (21, dict(timestamp=WHEN, protocol="ftp", source_ip=SRC, source_port=50001, destination_port=21)),
    "dionaea": (445, dict(timestamp=WHEN, connection=dict(transport="tcp", type="accepted",
                        remote=dict(address=SRC, port=50001), local=dict(port=445)))),
    "conpot": (502, PEER | dict(timestamp=WHEN, data_type="modbus", dst_port=502)),
    "tpot": (2222, {"_source": PEER | {"@timestamp": WHEN, "type": "Heralding", "dest_port": 2222}}),
}


class Sensors(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def write(self, name, rows):
        (self.root / name).write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    def test_all_sensors_require_matching_zeek_evidence_and_drop_payloads(self):
        self.assertEqual(set(CASES), set(SENSORS))
        for name, (port, raw) in CASES.items():
            with self.subTest(name=name):
                cfg = replace(SINGLE, sensor_ports={name: [port]})
                rows, auth, skipped = normalize(name, [raw | {"logdata": "discard", "payload": "discard"}], [port], NOW)
                self.assertEqual((auth, skipped, len(rows)), ([], 0, 1))
                self.assertNotIn("discard", str(rows))
                observation = {"sensor_" + name: [(ts, json.dumps(value)) for ts, value in rows]}
                stream = {"flow": [flow(dport=port)]}
                self.assertFalse(review(cfg, observation, NOW).candidates)
                self.assertFalse(review(cfg, stream, NOW).candidates)
                result = review(cfg, stream | observation, NOW)
                self.assertEqual([x.kind for x in result.candidates], ["decoy connection"])
                stream["flow"].append(flow(dport=port, uid="different"))
                self.assertFalse(review(cfg, stream | observation, NOW).candidates)
                self.assertFalse(review(cfg, observation | {"flow": [flow(dport=port, history="S")]}, NOW).candidates)

    def test_generic_ports_and_login_ports_are_independent(self):
        cfg = replace(SINGLE, decoy_ports=(8080,), auth_host="decoy", auth_ports=(22,))
        result = evidence(cfg, flow=[flow(dport=8080)], alert=[])
        self.assertEqual(result.candidates[0].ports, (8080,))
        self.assertFalse(evidence(cfg, alert=[]).candidates)
        self.assertTrue(evidence(cfg, alert=[], auth=[pulse(NOW - SECOND)]).candidates)
        old = replace(BASE, auth_host="old", decoy_ports=[22, 23])
        self.assertEqual(old.auth_ports, (22, 23))
        self.assertEqual(old.dedicated, {22, 23})
        self.assertFalse(replace(old, auth_host="", auth_ports=()).dedicated)
        pair = replace(BASE, decoy_ports=(22, 8080))
        self.assertTrue(evidence(pair, alert=[], flow=[flow(), flow(dport=8080, uid="web")]).candidates)
        for kwargs in [dict(sensor_ports={"bad": [8080]}), dict(decoy_ports=[0]), dict(auth_ports=[8080]),
                       dict(sensor_ports={"cowrie": [22], "tpot": [22]}), dict(decoy_ports=[22], sensor_ports={"cowrie": [22]})]:
            with self.assertRaises(ValueError):
                replace(BASE, **kwargs)
        self.assertEqual(assignments("zeek=8080 cowrie=22,23", (22,)), ((8080,), {"cowrie": (22, 23)}))

    def test_explicit_cowrie_failures_only_with_session_proof(self):
        failures = [COW | dict(eventid="cowrie.login.failed", timestamp=T // SECOND + n, username="discard",
                                password="discard") for n in (1, 2, 3)]
        for kind in ("cowrie", "tpot"):
            def native(row):
                return row if kind == "cowrie" else row | {"type": "Cowrie", "dest_port": 22, "@timestamp": row["timestamp"]}
            rows = list(map(native, failures))
            self.assertFalse(normalize(kind, rows, [22], NOW, [22])[1])
            rows.extend([native(COW), rows[0], native(COW | dict(eventid="cowrie.login.success"))])
            observed, auth, _ = normalize(kind, rows, [22], NOW, [22])
            self.assertEqual(len(auth), 3)
            self.assertNotIn("discard", str(auth))
            self.assertEqual(len(observed), 1)
        self.assertFalse(normalize("opencanary", [CASES["opencanary"][1] | dict(logtype=4002, dst_port=22)],
                                   [22], NOW, [22])[1])

    @patch.dict(os.environ, TSR_COLLECTED="1")
    def test_collector_to_reporter_uses_whitelisted_fields_and_an_independent_heartbeat(self):
        cfg = replace(BASE, sensor_ports={"cowrie": [22]}, auth_host="decoy", auth_ports=[22])
        self.write("plan.json", [plan(cfg)])
        self.write("filterlog.jsonl", [])
        self.write("suricata.jsonl", [])
        self.write("zeek.jsonl", [json.loads(flow()[1]) | dict(payload="discard")])
        self.write("cowrie.jsonl", [COW] + [COW | dict(eventid="cowrie.login.failed", timestamp=T // SECOND + n,
                                                       username="discard") for n in (1, 2, 3)])
        data, dropped = build(self.root, NOW)
        self.assertEqual(dropped, 0)
        self.assertNotIn(b"discard", data)
        publish(self.root, data, NOW)
        result = review(cfg, receive(cfg, NOW, self.root), NOW)
        self.assertFalse(result.auth_ready)
        self.assertEqual([c.rank for c in result.candidates], [2])
        self.write("cowrie.jsonl", [])
        publish(self.root, build(self.root, NOW)[0], NOW)
        self.assertFalse(review(cfg, receive(cfg, NOW, self.root), NOW).candidates)

    def test_kit_excludes_addresses_credentials_and_remote_endpoints(self):
        cfg = replace(BASE, source="loki", loki="http://private.invalid", sensor_ports={"dionaea": [445]})
        for dynamic in (False, True):
            with ZipFile(io.BytesIO(base64.b64decode(kit(replace(cfg, wan_addresses=() if dynamic else (DST,)))["archive"]))) as z:
                self.assertEqual("wan-snapshot.sh" in z.namelist(), dynamic)
                self.assertIn(b"dionaea.jsonl", z.read("START.md"))
                for f in z.namelist():
                    self.assertNotIn(b"private.invalid", z.read(f))
                    self.assertNotIn(DST.encode(), z.read(f))
