# SPDX-License-Identifier: AGPL-3.0-only
"""Each scenario starts with an empty ledger. No live transport, feed or credentials."""
from dataclasses import replace
import json
import unittest
from unittest.mock import patch

from reporter.config import Settings
from reporter.simulation import simulate
from test_reporter import AUTH, BASE, LIVE


class Examples(unittest.TestCase):
    def setUp(self):
        for target in ("reporter.inputs.file_rows", "reporter.transport.subprocess.run", "reporter.server.request",
                       "reporter.setup.credentials", "reporter.server.credentials", "socket.socket.connect"):
            guard = self.enterContext(patch(target, side_effect=AssertionError))
            self.addCleanup(guard.assert_not_called)

    def test_examples_are_repeatable_and_use_only_memory(self):
        import sqlite3
        with patch("reporter.delivery.sqlite3.connect", wraps=sqlite3.connect) as connect:
            first = simulate()
            self.assertEqual(simulate(), first)
            self.assertTrue(connect.call_args_list)
            self.assertTrue(all(call.args == (":memory:",) for call in connect.call_args_list))
        self.assertEqual(first["ports"], 2)
        self.assertEqual(set(first["variants"]), {1, 2})
        for minimum, cases in first["variants"].items():
            self.assertEqual(len(cases), 6)
            self.assertEqual([x["reports"] for x in cases["single"]], [0, 0, int(minimum == 1)])
            self.assertEqual([x["ports"] for x in cases["single"]], [1, 1, 1])
            self.assertEqual([x["reports"] for x in cases["scan"]], [0, 0, 1])
            self.assertEqual(cases["scan"][-1]["abuse"]["categories"], [14])
            self.assertTrue(all(frames[-1]["elapsed"] == 300 for frames in cases.values()))
            self.assertEqual([x["packets"] for x in cases["block"]], [1, 1, 1])
            self.assertEqual(cases["block"][-1]["reports"], 0)
            for name in ("incomplete", "ownership"):
                self.assertTrue(all(x["reports"] == x["packets"] == 0 for x in cases[name]))

    def test_delayed_failures_replace_the_scan_exactly_once(self):
        frames = simulate(AUTH)["variants"][2]["logins"]
        self.assertEqual([x["elapsed"] for x in frames], [30, 90, 120, 300])
        self.assertEqual([x["logins"] for x in frames], [0, 2, 3, 3])
        self.assertEqual([x["reports"] for x in frames], [0, 0, 1, 1])
        self.assertEqual([x["abuse"]["categories"] for x in frames], [[], [], [18, 22], []])
        scan = simulate(BASE)["variants"][2]["logins"]
        self.assertTrue(all(x["logins"] == 0 for x in scan))
        self.assertEqual(scan[-1]["abuse"]["categories"], [14])

    def test_draft_respects_missing_sensors_disabled_destinations_and_telnet(self):
        only_sans = Settings(firewall_host="example", wan_interface="example")
        data = simulate(only_sans)["variants"][2]
        self.assertEqual(data["scan"][1]["abuse"]["title"], "Zeek required")
        self.assertEqual(data["block"][0]["packets"], 1)
        off = simulate(replace(AUTH, dshield="off", abuseipdb="off"))["variants"][2]
        self.assertTrue(all(f["reports"] == f["packets"] == 0 for frames in off.values() for f in frames))
        telnet = simulate(replace(AUTH, decoy_ports=(23,), auth_ports=(23,), scan_ports=5))
        self.assertEqual(telnet["ports"], 5)
        self.assertEqual(telnet["service"], 23)
        self.assertEqual(telnet["variants"][5]["scan"][1]["reports"], 0)
        self.assertEqual(telnet["variants"][5]["logins"][2]["abuse"]["categories"], [18])
        self.assertIn("independently", telnet["variants"][5]["logins"][2]["abuse"]["detail"])

    def test_real_sources_settings_and_synthetic_addresses_are_never_returned(self):
        cfg = replace(LIVE, source="loki", loki="http://private.invalid:3100", firewall_host="private-router",
                      wan_addresses=("3000::c",), exclusions=("3000::b",))
        result = simulate(cfg)
        self.assertEqual(result["ports"], 1)
        self.assertFalse(result["dynamic"])
        self.assertEqual(result["variants"][1]["single"][-1]["reports"], 1)
        for value in ("private", "3000::", "authheader", "capture_node", "api_key", "id.orig_h", "mock-only"):
            self.assertNotIn(value, json.dumps(result))
