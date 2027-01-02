# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic provider responses, private scratch database and no real network."""
from dataclasses import replace
import ipaddress
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit, parse_qs

from reporter.config import ip
from reporter.diagnostics import inspect_evidence
from reporter.intelligence import (CHECK, INFOCON, INFO_TTL, TTL, cache, import_asn,
                                   infocon, network_context, read_context, reputation)
from reporter.policy import review
from test_reporter import AUTH, BASE, DST, SRC, SECOND, T, failed, observations, pulse, scan_pair

NOW = T // SECOND
HEADER = "network,autonomous_system_number,autonomous_system_organization\n"


def forbidden(*_):
    raise AssertionError("Unexpected provider or credential access")


class Intelligence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = cache(self.root)
        self.addCleanup(self.db.close)

    def test_explicit_reputation_and_expiry(self):
        def get(req, limit):
            self.assertEqual(req.full_url.split("?")[0], CHECK)
            self.assertEqual(req.get_method(), "GET")
            self.assertEqual(parse_qs(urlsplit(req.full_url).query), dict(ipAddress=[SRC], maxAgeInDays=["30"]))
            self.assertEqual(req.get_header("Key"), "mock-only")
            self.assertLessEqual(limit, 32768)
            return json.dumps(dict(data=dict(ipAddress=SRC, countryCode="DE", abuseConfidenceScore=97,
                                             isp="Discard", reports=["private"]))).encode()
        self.assertEqual(reputation(self.db, SRC, NOW, lambda: "mock-only", get), (97, "DE", False))
        self.assertEqual(reputation(self.db, SRC, NOW + TTL - 1, forbidden, forbidden), (97, "DE", True))
        self.assertEqual(read_context([SRC], NOW + 100, self.root)[1][SRC], dict(score=97, country="DE", age=100))
        for at in (NOW - 1, NOW + TTL):
            self.assertFalse(read_context([SRC], at, self.root)[1][SRC])
        data = (self.root / "context.db").read_bytes()
        for value in (SRC, "mock-only", "Discard", "private"):
            self.assertNotIn(value.encode(), data)

    def test_reject_wrong_source_or_malformed_result(self):
        for changes in (dict(ipAddress=DST), dict(countryCode="DE!"), dict(abuseConfidenceScore=True),
                        dict(abuseConfidenceScore=-1), dict(abuseConfidenceScore=101)):
            data = dict(ipAddress=SRC, countryCode="DE", abuseConfidenceScore=1) | changes
            with self.assertRaises(ValueError):
                reputation(self.db, SRC, NOW, lambda: "mock-only", lambda *_: json.dumps(dict(data=data)))
        for text in ("192.0.2.1", "localhost", "127.0.0.1"):
            with self.assertRaises(ValueError):
                reputation(self.db, text, NOW, forbidden, forbidden)
        self.assertFalse(self.db.execute("SELECT * FROM reputation").fetchall())

    def test_infocon_is_global_and_fresh(self):
        def get(req, limit):
            self.assertEqual(req.full_url, INFOCON)
            self.assertIsNone(req.get_header("Key"))
            return b"Green\n"
        self.assertEqual(infocon(self.db, NOW, get), "green")
        self.assertEqual(infocon(self.db, NOW + 1, forbidden), "green")
        self.assertEqual(read_context([], NOW, self.root), ({"infocon": "green"}, {}))
        self.assertEqual(read_context([], NOW + INFO_TTL, self.root), ({}, {}))
        with self.assertRaises(ValueError):
            infocon(self.db, NOW + INFO_TTL, lambda *_: b"<html>green</html>")

    def test_asn_longest_prefix_and_atomic_import(self):
        v4 = self.root / "GeoLite2-ASN-Blocks-IPv4.csv"
        v6 = self.root / "GeoLite2-ASN-Blocks-IPv6.csv"
        v4.write_text(HEADER + "192.0.2.0/24,64502,Documentation\n")
        v6.write_text(HEADER + '3000::/32,64500,Wide\n3000::/64,64501,"Nested, Inc."\n')
        self.assertEqual(import_asn(self.db, self.root), 3)
        v6.write_text(HEADER + "invalid\n")
        with self.assertRaises(ValueError):
            import_asn(self.db, self.root)
        self.assertEqual(read_context([SRC], NOW, self.root)[1][SRC], dict(asn=64501, organization="Nested, Inc."))
        self.assertEqual(network_context(self.db, ip("3000:0:1::1"))["asn"], 64500)
        self.assertEqual(network_context(self.db, ipaddress.ip_address("192.0.2.1"))["asn"], 64502)
        self.assertFalse(network_context(self.db, ip("3001::1")))

    def test_missing_and_damaged_cache(self):
        self.assertEqual(read_context([SRC], NOW, self.root / "empty"), ({}, {}))
        self.db.close()
        (self.root / "context.db").write_bytes(b"damaged")
        self.assertEqual(read_context([SRC], NOW, self.root), ({"unavailable": True}, {}))


class Inspector(unittest.TestCase):
    def explain(self, cfg, streams, elapsed=310):
        now = T + elapsed * SECOND
        trace = []
        result = review(cfg, streams, now, trace=trace)
        usual = review(cfg, streams, now)
        self.assertEqual(result.reasons, usual.reasons)
        self.assertEqual([replace(c, proofs=()) for c in result.candidates], usual.candidates)
        with patch("reporter.diagnostics.read_context", return_value=({}, {SRC: dict(score=100)})):
            data = inspect_evidence(trace, result, cfg, now)
        for raw in (SRC, DST, "Synthetic", "50001", "ABC", "history", "auth_host"):
            self.assertNotIn(raw, json.dumps(data))
        return result, data

    def test_context_cannot_override_threshold_or_hold(self):
        for streams, elapsed, reason in ((observations(), 310, "Below distinct port threshold"),
                                         (scan_pair(), 299, "Waiting five minutes for stronger evidence")):
            result, data = self.explain(BASE, streams, elapsed)
            self.assertEqual(result.candidates, [])
            self.assertEqual(data["sources"][0]["findings"][0]["reason"], reason)
            self.assertEqual(data["packets"][0]["port"], 443)
        self.assertEqual(self.explain(BASE, observations() | {"flow": []})[1]["sources"], [])

    def test_stronger_evidence_and_prior_scan(self):
        streams = scan_pair() | dict(auth=[failed(i) for i in range(1, 4)] + [pulse(T + 310 * SECOND)])
        result, data = self.explain(AUTH, streams)
        self.assertEqual(len(result.candidates), 1)
        findings = data["sources"][0]["findings"]
        self.assertEqual(findings[0]["kind"], "failed logins")
        self.assertEqual(len(findings[0]["events"]), 3)
        scan = next(row for row in findings if row["kind"] == "scan")
        self.assertIn("Stronger", scan["reason"])
        self.assertEqual(scan["events"][0]["label"], "Suricata SID 100")
