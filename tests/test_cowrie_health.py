# SPDX-License-Identifier: AGPL-3.0-only
"""No real systemd or Cowrie instances. All service responses and clocks are simulated."""
import base64
from dataclasses import replace
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from reporter.collector import build, combined_health, health_marker, plan
from reporter.cowrie_health import Health, identity, publish
from reporter.inputs import receive
from reporter.kit import kit
from reporter.policy import review
from test_reporter import AUTH, BASE, SECOND, T, alert, evidence, flow, pulse

NOW = T + 310 * SECOND


class CowrieHealth(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_service_identity_requires_running_unit_and_readable_log(self):
        log = self.root / "cowrie.json"
        instance = "a" * 32
        good = "ActiveState=active\nSubState=running\nInvocationID=" + instance + "\n"
        with patch("reporter.cowrie_health.subprocess.run") as run:
            self.assertIsNone(identity("cowrie.service", log))
            log.touch()
            self.assertIsNone(identity("*.service", log))
            run.assert_not_called()
            for code, output in [(1, good), (0, good.replace("=active", "=inactive")),
                                 (0, good.replace("running", "auto-restart")), (0, good.replace(instance, ""))]:
                run.return_value = subprocess.CompletedProcess([], code, stdout=output)
                self.assertIsNone(identity("cowrie.service", log))
            run.return_value = subprocess.CompletedProcess([], 0, stdout=good)
            self.assertEqual(identity("cowrie.service", log), instance)
            self.assertEqual(run.call_args.kwargs["timeout"], 3)
            for problem in (OSError(), subprocess.TimeoutExpired("unit", 3)):
                run.side_effect = problem
                self.assertIsNone(identity("cowrie.service", log))

    def test_warmup_after_start_restart_unknown_or_missed_probe(self):
        health = Health()
        self.assertFalse(any(health.observe("one", t) for t in range(0, 300, 30)))
        self.assertTrue(health.observe("one", 300))
        self.assertFalse(health.observe("two", 330))
        self.assertFalse(health.observe(None, 360))
        self.assertFalse(any(health.observe("three", t) for t in range(390, 690, 30)))
        self.assertFalse(health.observe("three", 689))
        self.assertTrue(health.observe("three", 690))
        self.assertFalse(health.observe("three", 790))

    def test_marker_time_cannot_be_forged_by_touching_a_file(self):
        marker = self.root / "auth.ready"
        marker.touch()
        self.assertIsNone(health_marker(self.root, NOW))
        publish(self.root, True, NOW - 151 * SECOND)
        os.utime(marker, ns=(NOW, NOW))
        self.assertIsNone(health_marker(self.root, NOW))
        for raw in (b"{}", b"bad", b" " * 2048, pulse(NOW, 1)[1].encode(), pulse(NOW + SECOND)[1].encode()):
            marker.write_bytes(raw)
            self.assertIsNone(health_marker(self.root, NOW))
        publish(self.root, True, NOW)
        self.assertTrue(health_marker(self.root, NOW)["ready"])
        publish(self.root, False, NOW)
        self.assertFalse(health_marker(self.root, NOW)["ready"])
        self.assertFalse(combined_health(self.root, NOW, {22}, {NOW: True})["ready"])
        publish(self.root, True, NOW)
        self.assertFalse(combined_health(self.root, NOW, {22}, {NOW: False})["ready"])

    def test_sanitized_heartbeat_from_existing_relay(self):
        (self.root / "plan.json").write_text(json.dumps(plan(AUTH)))
        for f in ("filterlog", "suricata", "zeek"):
            (self.root / (f + ".jsonl")).touch()
        path = self.root / "auth.jsonl"
        for state in (True, False):
            path.write_text(pulse(NOW - 90 * SECOND)[1] + "\n" + pulse(NOW - SECOND, state)[1] + "\n")
            data, _ = build(self.root, NOW)
            (self.root / "events.jsonl").write_bytes(data)
            self.assertEqual(review(AUTH, receive(AUTH, NOW, self.root), NOW).auth_ready, state)

    def test_one_decoy_below_threshold_can_still_escalate_a_scan(self):
        rows = dict(flow=[flow(), flow(dport=80, uid="a"), flow(dport=443, uid="b")],
                    alert=[alert(port=80), alert(port=443)])
        self.assertTrue(evidence(BASE, **rows).candidates)
        self.assertFalse(evidence(AUTH, auth=[pulse(NOW, False)], **rows).candidates)
        self.assertTrue(evidence(AUTH, auth=[pulse(NOW)], **rows).candidates)
        self.assertFalse(evidence(AUTH, auth=[pulse(NOW - SECOND), pulse(NOW, False)], **rows).candidates)
        self.assertTrue(evidence(replace(AUTH, auth_ports=(23,)), **rows).candidates)

    def test_health_utility_is_only_in_login_kits(self):
        for cfg in (AUTH, BASE):
            with ZipFile(BytesIO(base64.b64decode(kit(cfg)["archive"]))) as archive:
                self.assertEqual("cowrie-health.py" in archive.namelist(), bool(cfg.auth_host))
                if cfg.auth_host:
                    compile(archive.read("cowrie-health.py"), "cowrie-health.py", "exec")
