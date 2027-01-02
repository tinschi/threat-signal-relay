# SPDX-License-Identifier: AGPL-3.0-only
"""Support output is a projection onto a fixed catalog, even on failures."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from reporter import doctor

BASE = dict(state="running", schema="tsr_reporter", time="2027-01-15T08:00:00+00:00",
            source="files", wan_ready=True, zeek=True, abuseipdb="preview", dshield="preview")


def codes(**changes):
    return [row["code"] for row in doctor.report(BASE | changes, 1800000000)["findings"]]


class Doctor(unittest.TestCase):
    def test_support_output_is_allowlisted(self):
        private = "private.invalid"
        sample = BASE | dict(profile=private, time=private, zone=private, source=private, abuseipdb=private,
                             reason=private, examples=[private], rows={private: 1}, reasons={private: 2},
                             monitoring={"sources": {private: {}}}, delivery={"dshield": dict(state="failed",
                             code=403, message=private, account=private)})
        result = doctor.report(sample)
        self.assertNotIn(private, json.dumps(result))
        self.assertNotIn("abuseipdb", result)
        self.assertNotIn("input", result)
        self.assertEqual(result["findings"][1]["provider"], "dshield")
        self.assertEqual(result["findings"][1]["code"], "TSR-301")
        for reason in ("Missing ", "No fresh folder snapshot.", "Loki denied", "Unexpected "):
            data = doctor.report(BASE | dict(state="paused", reason=reason + private))
            self.assertNotIn(private, json.dumps(data))

    def test_unsaved_setup_excludes_evidence_and_deduplicates_codes(self):
        rows = [dict(code=code, detail="private.invalid") for code in ("TSR-201", "TSR-201", "unexpected")]
        data = doctor.draft_report("files", rows)
        self.assertEqual(data["state"], "draft")
        self.assertEqual([row["code"] for row in data["findings"]], ["TSR-201"])
        self.assertNotIn("private.invalid", json.dumps(data))

    def test_health_quiet_periods_outages_and_policy_holds(self):
        self.assertEqual(codes(), [])
        self.assertEqual(codes(state="setup"), ["TSR-002"])
        self.assertEqual(codes(state="monitor"), ["TSR-005"])
        self.assertEqual(codes(time="2020-01-01T00:00:00Z"), ["TSR-004"])
        self.assertEqual(codes(abuseipdb="off", dshield="off", wan_ready=False, zeek=False), [])
        self.assertEqual(codes(zeek=False, rows={"packet": 0}), ["TSR-202", "TSR-203"])
        self.assertEqual(codes(zeek=False, abuseipdb="off"), [])
        self.assertEqual(codes(wan_ready=False, auth_enabled=True, auth_ready=False), ["TSR-201", "TSR-206"])
        self.assertEqual(codes(reasons={"Awaiting matching decoy observation": 1,
                                       "Waiting five minutes for stronger evidence": 2}), ["TSR-205", "TSR-207"])
        for why, code in (("More than 50,000 matched records", "TSR-105"), ("Loki denied access", "TSR-111"),
                          ("No fresh folder snapshot.", "TSR-101"), ("No fresh collector snapshot.", "TSR-107")):
            self.assertEqual(codes(state="paused", reason=why), [code])
        self.assertEqual(codes(delivery={"abuseipdb": dict(state="uncertain", code=0),
                                         "dshield": dict(state="retry", code=429)}), ["TSR-303", "TSR-302"])

    def test_cli_local_only_and_catalog_works_offline(self):
        book = (Path(doctor.__file__).parent / "log-guide.html").read_text(encoding="utf-8")
        out = StringIO()
        with patch.object(doctor, "request") as get, redirect_stdout(out):
            self.assertEqual(doctor.main(["--catalog"]), 0)
            get.assert_not_called()
        catalog = json.loads(out.getvalue())["checks"]
        self.assertEqual({row["code"] for row in catalog}, set(doctor.CHECKS))
        for row in catalog:
            self.assertIn('id="' + row["guide"] + '"', book)
        from reporter.folder import PROBLEMS
        for key, code in {"access": "TSR-103", "format": "TSR-104", "limit": "TSR-105", "partial": "TSR-104",
                          "syslog": "TSR-116", "health": "TSR-206", "duplicate": "TSR-115", "future": "TSR-108"}.items():
            self.assertEqual(doctor.pause_code("example.log · " + PROBLEMS[key]), code)
        for status, exit_code in ((dict(state="setup"), 0), (dict(state="paused"), 1), (None, 2)):
            out = StringIO()
            with patch.object(doctor, "request") as get, redirect_stdout(out):
                if status:
                    get.return_value = json.dumps(BASE | status).encode()
                else:
                    get.side_effect = TimeoutError("private.invalid")
                self.assertEqual(doctor.main(["--json"]), exit_code)
                get.assert_called_once()
                self.assertEqual(get.call_args.args[0].full_url, "http://127.0.0.1:8787/status.json")
                self.assertEqual(get.call_args.args[0].get_method(), "GET")
            self.assertEqual(json.loads(out.getvalue())["schema"], "tsr.doctor.v1")
            self.assertNotIn("private.invalid", out.getvalue())
