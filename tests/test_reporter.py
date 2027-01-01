# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic evidence only. Tests have no live service credentials or real HTTP transport."""
from dataclasses import replace
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs

from reporter.config import Settings, ip
from reporter.delivery import ABUSE, DSHIELD, check_queue, eligible, ledger, process, totals
from reporter.inputs import receive
from reporter.policy import APPROVED, DAY, ESCALATE, SECOND, WINDOW, review
from reporter.server import evaluate
from reporter.setup import wizard, change

T = 1800000000 * SECOND
SRC, DST, OTHER = "3000::1", "3000::2", "3000::3"
BASE = Settings(firewall_host="edge", wan_interface="outside", wan_addresses=(DST,),
                zeek_host="probe", zeek_interface="external", zeek_node="capture")
AUTH = replace(BASE, auth_host="decoy", decoy_ports=(22, 23))
LIVE = replace(BASE, abuseipdb="report", dshield="report")
KEYS = {"abuseipdb": {"key": "mock-only"}, "dshield": {"key": "mock-only", "user": "1"}}


def flow(start=T, dport=22, uid="ABC", duration=10, **extra):
    row = {"ts": start // SECOND, "duration": duration, "uid": uid, "id.orig_h": SRC, "id.orig_p": 50001,
           "id.resp_h": DST, "id.resp_p": dport, "proto": "tcp", "history": "ShADadFf", "missed_bytes": 0,
           "conn_state": "SF", "capture_node": "capture", "capture_interface": "external"}
    return start + duration * SECOND, json.dumps(row | extra)


def alert(at=T, sid=100, port=22, signature="ET SCAN Synthetic"):
    return at, f"[1:{sid}:1] {signature} [Classification: Test] [Priority: 2] {{TCP}} [{SRC}]:50001 -> [{DST}]:{port}"


def packet(at=T, flags="S", proto="tcp", sport=50001):
    return at, ",".join(["1", "", "", "0", "outside", "match", "block", "in", "6", "0", "0", "64", proto,
                         "6" if proto == "tcp" else "17", "60", SRC, DST, str(sport), "443", "0", flags])


def failed(index, port=22, start=T, **extra):
    at = start + index * SECOND
    return at, json.dumps(dict(v=1, kind="login_failed", ts=at, session_start=start, ip=SRC, sport=50001,
                               dport=port, id=f"{index:064x}") | extra)


def pulse(at, ready=True):
    return at, json.dumps(dict(v=1, kind="heartbeat", ts=at, ready=ready))


def observations():
    return dict(flow=[flow()], alert=[alert()], packet=[packet()])


def evidence(cfg=BASE, when=T + 310 * SECOND, **kwargs):
    return review(cfg, observations() | kwargs, when)


def confirmed(req, _limit):
    if req.full_url == ABUSE:
        return json.dumps({"data": {"ipAddress": SRC}}).encode()
    assert req.full_url == DSHIELD
    return b"transport only"


class Rules(unittest.TestCase):
    def test_setup_defaults_and_exclusions(self):
        self.assertEqual((BASE.abuseipdb, BASE.dshield, BASE.decoy_ports), ("preview", "preview", ()))
        for fields in [dict(wan_addresses=("3000::/64",)), dict(wan_addresses=("192.0.2.1",)),
                       dict(auth_host="decoy"), dict(scan_ports=0), dict(daily_limit=1001), dict(dshield="live"),
                       dict(firewall_host=""), dict(zeek_host=""), dict(exclusions=("broken",))]:
            with self.assertRaises(ValueError):
                replace(BASE, **fields)
        for value in ("192.0.2.1", "203.0.113.1", "127.0.0.1", "2001:db8::1", "::ffff:192.0.2.1",
                      "ff00::1", "::1", "fe80::1", "fc00::1", "3fff::2"):
            with self.assertRaises(ValueError):
                ip(value)
        for cfg in [replace(BASE, exclusions=(SRC,)), replace(BASE, wan_addresses=(SRC, DST)),
                    replace(BASE, wan_addresses=(OTHER,))]:
            result = evidence(cfg)
            self.assertFalse(result.packets or result.candidates)

    def test_wan_requires_bracketing_and_freshness(self):
        cfg = replace(BASE, wan_addresses=())
        wan = "WAN_TARGETS_V1 " + DST
        a, b, last = (T - SECOND, wan), (T + SECOND, wan), (T + 300 * SECOND, wan)
        r = evidence(cfg, wan=[a, b, last])
        self.assertEqual((len(r.packets), len(r.candidates)), (1, 1))
        for points in [[], [a], [b], [a, (b[0], "WAN_TARGETS_V1 NONE"), last],
                       [a, b, (b[0], "WAN_TARGETS_V1 " + OTHER), last],
                       [a, (T + 200 * SECOND, wan), last], [a, (T, "invalid"), b, last]]:
            result = evidence(cfg, wan=points)
            self.assertFalse(result.candidates or result.packets)
        self.assertFalse(evidence(cfg, wan=[a, b]).fresh)

    def test_firewall_never_proves_handshake(self):
        r = evidence(flow=[])
        self.assertTrue(r.packets)
        self.assertFalse(r.candidates)
        for changes in [dict(capture_node="another"), dict(capture_interface="inside"), dict(missed_bytes=1),
                        dict(history="ShR"), dict(history="ShA^"), dict(history="ShAG"), dict(history="S"),
                        dict(conn_state="S0"), dict(proto="udp"), dict(duration=-1), dict(duration=9999),
                        dict(id_orig_h=OTHER), {"id.orig_p": 50002}, {"id.resp_h": OTHER}, {"uid": ""}]:
            self.assertFalse(evidence(flow=[flow(**changes)]).candidates)
        for flows in [[flow(), flow(uid="DEF")], [flow(start=T + 2 * SECOND)], [flow(dport=23)]]:
            self.assertFalse(evidence(flow=flows).candidates)
        self.assertEqual(len(evidence(flow=[flow(), flow()]).candidates), 1)
        self.assertFalse(evidence(when=T + 299 * SECOND).candidates)
        self.assertEqual(evidence(when=T + 300 * SECOND).candidates[0].rank, 1)
        self.assertFalse(evidence(when=T + WINDOW + SECOND).candidates)
        self.assertFalse(evidence(replace(BASE, scan_ports=2)).candidates)

    def test_sans_only_inbound_wan_syn_or_eligible_udp(self):
        for altered in [packet(flags="RA"), packet(flags="SA"), packet(proto="udp", sport=53),
                        packet(proto="udp", sport=123), packet(sport=0),
                        (T, packet()[1].replace("outside", "inside")), (T, packet()[1].replace("block", "pass")),
                        (T, packet()[1].replace(",in,", ",out,"))]:
            self.assertFalse(evidence(packet=[altered]).packets)
        self.assertEqual(len(evidence(packet=[packet(), packet(), packet(proto="udp")]).packets), 2)
        a, b = (".".join(map(str, (n, 0, 0, 1))) for n in (40, 50))
        cfg = replace(BASE, wan_addresses=(b,))
        line = f"1,,,0,outside,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,{a},{b},50001,80,0,S"
        self.assertEqual(len(evidence(cfg, packet=[(T, line)]).packets), 1)

    def test_sid_and_category(self):
        for message in ["ET SCAN REPUTATION", "ET MALWARE Example", "ET EXPLOIT Unknown", "ET SCAN BLACKLIST"]:
            self.assertFalse(evidence(alert=[alert(signature=message)]).candidates)
        self.assertFalse(evidence(alert=[alert(signature=APPROVED[2044008])]).candidates)
        exploit = alert(sid=2044008, signature=APPROVED[2044008])
        result = evidence(AUTH, when=T + 15 * SECOND, alert=[alert(), exploit],
                          auth=[failed(n) for n in (1, 2, 3)])
        self.assertEqual((result.candidates[0].rank, result.candidates[0].categories), (3, (15,)))

    def test_delayed_cowrie_displaces_waiting_scan(self):
        self.assertFalse(evidence(AUTH, when=T + 20 * SECOND).candidates)
        self.assertFalse(evidence(AUTH).candidates)
        self.assertFalse(evidence(AUTH, auth=[pulse(T)]).candidates)
        beat = pulse(T + 300 * SECOND)
        self.assertFalse(evidence(AUTH, auth=[beat, pulse(beat[0], False)]).candidates)
        self.assertEqual(evidence(AUTH, auth=[beat]).candidates[0].rank, 1)
        failures = [failed(i) for i in (2, 3, 4)]
        c = evidence(AUTH, when=T + 120 * SECOND, auth=failures + failures).candidates
        self.assertEqual(len(c), 1)
        self.assertEqual((c[0].rank, c[0].hits, c[0].categories), (2, 3, (18, 22)))
        self.assertFalse(evidence(AUTH, auth=[failed(2), failed(2), failed(4)]).candidates)
        self.assertFalse(evidence(AUTH, auth=failures, flow=[]).candidates)
        self.assertFalse(evidence(AUTH, auth=failures, flow=[flow(), flow(uid="second")]).candidates)
        self.assertFalse(evidence(AUTH, auth=[failed(1), failed(2), failed(3, username="discard")]).candidates)
        self.assertFalse(evidence(AUTH, auth=[failed(1), failed(2), failed(3, sport=50002)]).candidates)
        self.assertFalse(evidence(AUTH, when=T + 500 * SECOND, flow=[flow(duration=400)],
                                  auth=[failed(1), failed(2), failed(302)]).candidates)

    def test_do_not_mix_protocol_thresholds(self):
        flows = [flow(), flow(dport=23, uid="telnet")]
        cross = [failed(1), failed(2), failed(3, port=23)]
        self.assertFalse(evidence(AUTH, flow=flows, auth=cross).candidates)
        telnet = [failed(n, port=23) for n in (4, 5, 6)]
        self.assertEqual(evidence(AUTH, flow=flows, auth=telnet).candidates[0].categories, (18,))
        both = telnet + [failed(n) for n in (1, 2, 3)]
        self.assertEqual(evidence(AUTH, flow=flows, auth=both).candidates[0].ports, (22, 23))
        self.assertFalse(evidence(BASE, alert=[], flow=flows, auth=both).candidates)


class Dispatch(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "state.sqlite"
        self.db = ledger(self.path)
        self.now = T + 310 * SECOND

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def test_preview_off_and_start_boundary(self):
        for cfg in (BASE, replace(BASE, dshield="off", abuseipdb="off"), LIVE):
            with patch("reporter.server.request", side_effect=AssertionError) as send:
                result = evaluate(self.db, cfg, self.now, self.now if cfg == LIVE else 0, observations(), {}, send)
                send.assert_not_called()
                self.assertEqual(result["abuse_ready"], int(cfg == BASE))
                self.assertEqual(result["dshield_ready"], int(cfg == BASE))
                self.assertNotIn(SRC, json.dumps(result))
        self.assertEqual(sum(totals(self.db, self.now).values()), 0)

    def test_destinations_independent_and_persist_before_post(self):
        received = []

        def send(req, limit):
            other = ledger_read(self.path)
            received.append((req, other))
            return confirmed(req, limit)

        def ledger_read(path):
            import sqlite3
            db = sqlite3.connect(path)
            status = [db.execute("SELECT state FROM " + table).fetchone() for table in ("attempts", "packets")]
            db.close()
            return status

        process(self.db, replace(LIVE, dshield="preview"), evidence(), self.now, KEYS, send)
        process(self.db, replace(LIVE, abuseipdb="preview"), evidence(), self.now, KEYS, send)
        process(self.db, LIVE, evidence(), self.now, KEYS, send)
        self.assertEqual(len(received), 2)
        (a, a_before), (b, b_before) = received
        self.assertEqual(a_before, [("pending",), None])
        self.assertEqual(b_before, [("confirmed",), ("pending",)])
        form = parse_qs(a.data.decode())
        self.assertEqual(form["categories"], ["14"])
        self.assertNotIn(DST, str(form))
        self.assertNotIn(SRC, form["comment"][0])
        batch = json.loads(b.data)
        self.assertEqual(batch["logs"][0]["dip"], DST)
        self.assertEqual(b.get_header("X-isc-authorization"), batch["authheader"])
        summary = totals(self.db, self.now)
        self.assertEqual((summary["confirmed"], summary["transported"]), (1, 1))
        self.assertIsNone(self.db.execute("SELECT body FROM packets").fetchone()[0])

    def test_only_confirmed_weaker_evidence_can_escalate(self):
        old = evidence().candidates[0]
        new = replace(old, rank=2)
        process(self.db, LIVE, evidence(), self.now, KEYS, confirmed)
        self.assertFalse(eligible(self.db, new, self.now + ESCALATE - 1))
        self.assertTrue(eligible(self.db, new, self.now + ESCALATE))
        self.assertFalse(eligible(self.db, old, self.now + DAY - 1))
        self.assertTrue(eligible(self.db, old, self.now + DAY))
        with self.db:
            self.db.execute("UPDATE attempts SET state='pending'")
            self.db.execute("UPDATE packets SET state='pending'")
        self.db.close()
        self.db = ledger(self.path)
        self.assertEqual(totals(self.db, self.now)["uncertain"], 2)
        self.assertFalse(eligible(self.db, new, self.now + ESCALATE))

    def test_mismatch_and_throttle(self):
        def fake(req, limit):
            if req.full_url == ABUSE:
                return json.dumps({"data": {"ipAddress": OTHER}}).encode()
            raise HTTPError(DSHIELD, 429, "", {"Retry-After": "2400"}, io.BytesIO())
        process(self.db, LIVE, evidence(), self.now, KEYS, fake)
        result = totals(self.db, self.now)
        self.assertEqual((result["uncertain"], result["failed"]), (1, 1))
        self.assertEqual(dict(self.db.execute("SELECT * FROM pause"))["dshield"], self.now + 2400 * SECOND)
        self.assertFalse(eligible(self.db, replace(evidence().candidates[0], rank=3), self.now + ESCALATE))

    def test_daily_cap_and_sans_batch(self):
        cfg = replace(LIVE, daily_limit=1)
        process(self.db, cfg, evidence(), self.now, KEYS, confirmed)
        new = evidence(packet=[packet(T + SECOND)])
        new.candidates = [replace(new.candidates[0], src=OTHER)]
        process(self.db, cfg, new, self.now + SECOND, KEYS, confirmed)
        self.assertEqual(totals(self.db, self.now)["queued"], 1)
        self.assertEqual(new.reasons["AbuseIPDB limit or backoff"], 1)
        process(self.db, cfg, review(cfg, {}, self.now + WINDOW), self.now + WINDOW, KEYS, confirmed)
        self.assertEqual(totals(self.db, self.now + WINDOW)["transported"], 2)

    def test_restart_preserves_only_unsent_work_with_the_same_boundary(self):
        check_queue(self.db, LIVE)
        process(self.db, LIVE, evidence(), self.now, KEYS, confirmed)
        process(self.db, LIVE, evidence(packet=[packet(T + SECOND)]), self.now + SECOND, KEYS, confirmed)
        self.db.close()
        self.db = ledger(self.path)
        check_queue(self.db, LIVE)
        self.assertEqual(totals(self.db, self.now)["queued"], 1)
        check_queue(self.db, replace(LIVE, wan_interface="replacement"))
        self.assertEqual(totals(self.db, self.now)["queued"], 0)
        self.assertFalse(self.db.execute("SELECT body FROM packets WHERE body IS NOT NULL").fetchone())

    def test_stronger_delayed_candidate_and_24_hour_suppression(self):
        process(self.db, LIVE, evidence(), self.now, KEYS, confirmed)
        later = self.now + 900 * SECOND
        failures = [failed(i, start=later) for i in (1, 2, 3)]
        cfg = replace(AUTH, abuseipdb="report")
        for offset in (920, 930, 960):
            now = self.now + offset * SECOND
            result = review(cfg, dict(flow=[flow(later)], auth=failures), now)
            process(self.db, cfg, result, now, KEYS, confirmed)
            self.assertEqual(totals(self.db, now)["confirmed"], 1 if offset < 930 else 2)
        self.assertEqual(self.db.execute("SELECT rank FROM attempts ORDER BY at").fetchall(), [(1,), (2,)])


class DataSources(unittest.TestCase):
    def test_only_exact_labels_and_complete_files(self):
        entry = dict(time_ns=T, labels=BASE.streams()["flow"], line=flow()[1])
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            path = directory / "events.jsonl"
            path.write_text(json.dumps(entry) + "\n" + json.dumps(entry | {"labels": entry["labels"] | {"hostname": "wrong"}}) + "\n")
            self.assertEqual(len(receive(BASE, T + SECOND, directory)["flow"]), 1)
            path.write_text(json.dumps(entry))
            with self.assertRaises(ValueError):
                receive(BASE, T + SECOND, directory)

    def test_loki_fails_closed_on_wrong_labels_or_unavailable_backend(self):
        cfg = replace(BASE, source="loki", loki="http://loki:3100")
        def wrong(req, limit):
            return json.dumps({"status": "success", "data": {"resultType": "streams",
                                "result": [{"stream": {"job": "other"}, "values": [[str(T), "test"]]}]}})
        with self.assertRaises(ValueError):
            receive(cfg, T + SECOND, get=wrong)
        with self.assertRaises(TimeoutError):
            receive(cfg, T + SECOND, get=lambda *_: (_ for _ in ()).throw(TimeoutError()))

    def test_setup_preview_and_separate_explicit_confirmation(self):
        with tempfile.TemporaryDirectory() as root, patch("reporter.setup.STATE", Path(root)), \
                patch("reporter.config.STATE", Path(root)), patch("builtins.print"):
            from reporter.config import load
            answers = ["n", "", "edge", "outside", "", DST, "", "n", "y"]
            with patch("builtins.input", side_effect=answers):
                wizard()
            self.assertEqual(load().dshield, "preview")
            with self.assertRaises(ValueError):
                change("abuseipdb", "report")
            with patch("builtins.input", side_effect=["y", "1", "ENABLE DSHIELD"]), \
                    patch("reporter.setup.getpass", return_value="example-only"):
                change("dshield", "report")
            self.assertEqual((load().abuseipdb, load().dshield), ("preview", "report"))
            self.assertNotIn("example-only", (Path(root) / "settings.json").read_text())
            change("dshield", "preview")
            self.assertFalse((Path(root) / "dshield.key").exists())
