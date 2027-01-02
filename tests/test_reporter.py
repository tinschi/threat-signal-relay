# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic evidence only. Tests have no live service credentials or real HTTP transport."""
from collections import Counter
from dataclasses import asdict, replace
from email.utils import formatdate
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs

from reporter.config import Settings, ip, load
from reporter.delivery import ABUSE, DSHIELD, check_queue, eligible, ledger, process, totals
from reporter.inputs import receive
from reporter.policy import APPROVED, DAY, ESCALATE, SECOND, WINDOW, review
from reporter.providers import comment
from reporter.server import evaluate
from reporter.setup import SetupError, change, grant, main, settings_lock, store, wizard

T = 1800000000 * SECOND
SRC, DST, OTHER = "3000::1", "3000::2", "3000::3"
BASE = Settings(firewall_host="edge", wan_interface="outside", wan_addresses=(DST,),
                zeek_host="probe", zeek_interface="external", zeek_node="capture")
AUTH = replace(BASE, auth_host="decoy", decoy_ports=(22, 23))
# The original one-port fixtures exercise the operator override and existing installations.
SINGLE = replace(BASE, scan_ports=1)
LIVE = replace(SINGLE, abuseipdb="report", dshield="report")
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


def scan_pair(start=T):
    return dict(flow=[flow(start), flow(start + SECOND, dport=23, uid="second")],
                alert=[alert(start), alert(start + SECOND, port=23)], packet=[packet(start)])


def evidence(cfg=SINGLE, when=T + 310 * SECOND, **kwargs):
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
                       dict(auth_host="decoy"), dict(scan_ports=0), dict(scan_ports=True), dict(scan_ports=65536),
                       dict(daily_limit=1001), dict(dshield="live"),
                       dict(firewall_host=""), dict(zeek_host=""), dict(exclusions=("broken",))]:
            with self.assertRaises(ValueError):
                replace(BASE, **fields)
        for value in ("192.0.2.1", "203.0.113.1", "127.0.0.1", "2001:db8::1", "::ffff:192.0.2.1",
                      "ff00::1", "::1", "fe80::1", "fc00::1", "3fff::2"):
            with self.assertRaises(ValueError):
                ip(value)
        for cfg in [replace(SINGLE, exclusions=(SRC,)), replace(SINGLE, wan_addresses=(SRC, DST)),
                    replace(SINGLE, wan_addresses=(OTHER,))]:
            result = evidence(cfg)
            self.assertFalse(result.packets or result.candidates)

    def test_wan_requires_bracketing_and_freshness(self):
        cfg = replace(SINGLE, wan_addresses=())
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

    def test_zeek_start_end_and_collector_timestamps(self):
        end, body = flow(duration=45)
        for stamp in (T, T + 500_000, end, end + SECOND):
            self.assertEqual(len(evidence(flow=[(stamp, body)]).candidates), 1)
        for stamp in (T - SECOND, T + 6 * SECOND, end - 3 * SECOND, T + 400 * SECOND):
            self.assertFalse(evidence(flow=[(stamp, body)]).candidates)
        self.assertFalse(evidence(flow=[(T, flow(duration=340)[1])]).candidates)
        self.assertFalse(evidence(flow=[(T, flow(history="S")[1])]).candidates)

    def test_default_counts_distinct_verified_ports_per_source_and_target(self):
        self.assertEqual(BASE.scan_ports, 2)
        repeat = evidence(BASE, alert=[alert(), alert(T + SECOND, sid=101)])
        self.assertFalse(repeat.candidates)
        self.assertEqual(repeat.reasons["Below distinct port threshold"], 1)
        self.assertEqual(len(repeat.packets), 1)
        self.assertFalse(evidence(BASE, alert=scan_pair()["alert"]).candidates)
        self.assertFalse(evidence(BASE, when=T + 299 * SECOND, **scan_pair()).candidates)
        pair = evidence(BASE, when=T + 300 * SECOND, **scan_pair()).candidates
        self.assertEqual([(c.rank, c.ports) for c in pair], [(1, (22, 23))])
        self.assertFalse(evidence(replace(BASE, scan_ports=3), **scan_pair()).candidates)
        for key, original in (("id.orig_h", SRC), ("id.resp_h", DST)):
            different = scan_pair()
            different["flow"][1] = flow(T + SECOND, dport=23, uid="other", **{key: OTHER})
            at, text = different["alert"][1]
            different["alert"][1] = at, text.replace(original, OTHER)
            cfg = replace(BASE, wan_addresses=(DST, OTHER)) if original == DST else BASE
            self.assertEqual(evidence(cfg, **different).reasons["Below distinct port threshold"], 2)
        self.assertEqual(len(evidence(SINGLE).candidates), 1)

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
        self.assertFalse(evidence(AUTH, auth=[beat]).candidates)
        single = replace(AUTH, scan_ports=1)
        self.assertFalse(evidence(single, auth=[pulse(T)]).candidates)
        self.assertEqual(evidence(single, auth=[beat]).candidates[0].rank, 1)
        self.assertEqual(evidence(AUTH, auth=[beat], **scan_pair()).candidates[0].rank, 1)
        self.assertFalse(evidence(AUTH, auth=[beat], alert=[], flow=[flow(), flow(dport=23, uid="other",
                                  start=T + 121 * SECOND)]).candidates)
        self.assertFalse(evidence(AUTH, auth=[beat], flow=[flow(dport=80), flow(uid="decoy")],
                                  alert=[alert(port=80)]).candidates)
        failures = [failed(i) for i in (2, 3, 4)]
        for cfg in (single, AUTH):
            stronger = evidence(cfg, when=T + 120 * SECOND, auth=failures, **scan_pair())
            self.assertEqual([c.rank for c in stronger.candidates], [2])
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

    def test_bound_ports_need_the_matching_session_for_every_alert(self):
        cfg = replace(BASE, sensor_ports={"cowrie": [22, 23]})

        def seen(port, sport=50001):
            at = T + SECOND
            return at, json.dumps(dict(v=1, kind="observation", ts=at, ip=SRC, sport=sport, dport=port))

        for rows in ([], [seen(22)], [seen(22), seen(23, 50002)]):
            held = evidence(cfg, sensor_cowrie=rows, **scan_pair())
            self.assertFalse(held.candidates)
            self.assertGreater(held.reasons["Awaiting matching decoy observation"], 0)
        checks = Counter()
        review(cfg, scan_pair() | {"sensor_cowrie": [seen(22), seen(23)]}, T + 310 * SECOND, checks=checks)
        self.assertEqual(checks["correlated"], 2)
        self.assertFalse(evidence(replace(cfg, scan_ports=1)).candidates)
        sid = next(iter(APPROVED))
        strong = [alert(sid=sid, signature=APPROVED[sid])]
        self.assertFalse(evidence(cfg, alert=strong).candidates)
        self.assertEqual(evidence(cfg, alert=strong, sensor_cowrie=[seen(22)]).candidates[0].rank, 3)
        self.assertEqual(evidence(SINGLE).candidates[0].kind, "scan")

    def test_logins_are_never_combined_across_owned_targets(self):
        cfg = replace(AUTH, wan_addresses=(DST, OTHER))
        flows = [flow(), flow(dport=23, uid="second", **{"id.resp_h": OTHER})]
        ssh = [failed(i) for i in (1, 2, 3)]
        telnet = [failed(i, port=23) for i in (4, 5, 6)]
        self.assertFalse(evidence(cfg, flow=flows, auth=ssh[:2] + telnet[:1]).candidates)
        trace = []
        result = review(cfg, dict(flow=flows, auth=ssh + telnet), T + 45 * SECOND, trace=trace)
        self.assertEqual([(c.ports, c.hits) for c in result.candidates], [((23,), 3)])
        self.assertEqual({(c.dst, c.ports, c.hits) for c, _ in trace if c.kind == "failed logins"},
                         {(DST, (22,), 3), (OTHER, (23,), 3)})
        self.assertNotIn(OTHER, comment(result.candidates[0]))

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
        for cfg in (SINGLE, replace(BASE, dshield="off", abuseipdb="off"), LIVE):
            with patch("reporter.server.request", side_effect=AssertionError) as send:
                result = evaluate(self.db, cfg, self.now, self.now if cfg == LIVE else 0, observations(), {}, send)
                send.assert_not_called()
                self.assertEqual(result["abuse_ready"], int(cfg == SINGLE))
                self.assertEqual(result["dshield_ready"], int(cfg == SINGLE))
                self.assertEqual(result["scan_ports"], cfg.scan_ports)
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
        self.assertEqual((result["uncertain"], result["failed"], result["queued"]), (1, 0, 1))
        self.assertEqual(dict(self.db.execute("SELECT * FROM pause"))["dshield"], self.now + 2400 * SECOND)
        self.assertFalse(eligible(self.db, replace(evidence().candidates[0], rank=3), self.now + ESCALATE))

    def test_only_explicit_dshield_refusals_are_requeued(self):
        cfg = replace(LIVE, abuseipdb="off")
        for code in (401, 403, 429, 400, 500, None):
            with self.subTest(code=code):
                db = ledger(":memory:")
                self.addCleanup(db.close)
                def refuse(*_):
                    if code is None:
                        raise TimeoutError
                    retry = formatdate(self.now // SECOND + 2600, usegmt=True)
                    raise HTTPError(DSHIELD, code, "", {"Retry-After": retry}, io.BytesIO())
                process(db, cfg, evidence(cfg), self.now, KEYS, refuse)
                state, body = db.execute("SELECT state,body FROM packets").fetchone()
                again = code in (401, 403, 429)
                self.assertEqual(state, "queued" if again else "failed" if code == 400 else "uncertain")
                self.assertEqual(body is not None, again)
                empty = review(cfg, {}, self.now)
                process(db, cfg, empty, self.now + 2599 * SECOND, KEYS, lambda *_: self.fail())
                self.assertEqual(totals(db, self.now)["queued"], int(again))
                process(db, cfg, empty, self.now + 2600 * SECOND, KEYS, confirmed)
                self.assertEqual(totals(db, self.now)["transported"], int(again))
                self.assertIsNone(db.execute("SELECT body FROM packets").fetchone()[0])

    def test_retry_expires_and_rejection_does_not_change_abuseipdb_policy(self):
        def refuse(req, _limit):
            raise HTTPError(req.full_url, 429, "", {"Retry-After": "90000"}, io.BytesIO())
        process(self.db, LIVE, evidence(), self.now, KEYS, refuse)
        self.assertEqual(totals(self.db, self.now)["failed"], 1)
        self.assertEqual(totals(self.db, self.now)["queued"], 1)
        process(self.db, LIVE, review(LIVE, {}, self.now + DAY), self.now + DAY, KEYS, confirmed)
        self.assertEqual(sum(totals(self.db, self.now + DAY).values()), 0)

    def test_packet_replays_are_suppressed_but_same_second_packets_survive(self):
        cfg = replace(LIVE, abuseipdb="off")
        sent = []

        def fake(req, limit):
            sent.extend(json.loads(req.data)["logs"])
            return confirmed(req, limit)

        events = {"packet": [packet(), packet(T + 1), packet()]}
        for now in (self.now, self.now + SECOND):
            process(self.db, cfg, review(cfg, events, now), now, KEYS, fake)
        self.assertEqual(len(sent), 2)
        self.assertEqual(sent[0], sent[1])
        self.assertEqual(totals(self.db, self.now)["queued"], 0)

    def test_queued_dynamic_packet_keeps_event_time_proof_across_restart_and_lease_change(self):
        cfg = replace(LIVE, abuseipdb="off", wan_addresses=())
        check_queue(self.db, cfg)
        now = T + 30 * SECOND
        wan = [(t, "WAN_TARGETS_V1 " + DST) for t in (T - SECOND, T + SECOND, now)]
        streams = dict(wan=wan, packet=[packet(sport=s) for s in (50001, 50002, 50003)])
        with self.db:
            self.db.execute("INSERT INTO pause VALUES ('dshield',?)", (now + WINDOW,))
        process(self.db, cfg, review(cfg, streams, now), now, KEYS, confirmed)
        with self.db:
            self.db.execute("UPDATE packets SET wan_left=NULL WHERE rowid=2")
            self.db.execute("UPDATE packets SET body=replace(body,'50003','50004') WHERE rowid=3")
        self.db.close()
        self.db = ledger(self.path)
        check_queue(self.db, cfg)
        later = now + WINDOW
        current = [(later, "WAN_TARGETS_V1 " + OTHER)]
        result = review(cfg, {"wan": current}, later)
        sent = []

        def fake(req, limit):
            sent.extend(json.loads(req.data)["logs"])
            return confirmed(req, limit)

        process(self.db, cfg, result, later, KEYS, fake)
        self.assertEqual([(p["dip"], p["sport"]) for p in sent], [(DST, "50001")])
        self.assertNotIn("wan_left", sent[0])
        self.assertEqual(result.reasons["Missing or conflicting queued WAN evidence"], 2)
        self.assertFalse(self.db.execute("SELECT body FROM packets WHERE body IS NOT NULL").fetchone())
        conflict = review(cfg, {"wan": current + [(T, "WAN_TARGETS_V1 " + OTHER)]}, later)
        self.assertFalse(conflict.wan.accepts_saved(DST, T, T - SECOND, T + SECOND))

    def test_ledger_upgrade_keeps_historical_attempts_and_clears_interrupted_bodies(self):
        import sqlite3
        path = self.path.with_suffix(".old")
        db = sqlite3.connect(path)
        db.execute("CREATE TABLE packets (id TEXT PRIMARY KEY, at INTEGER, body TEXT, state TEXT, attempted INTEGER)")
        db.execute("INSERT INTO packets VALUES ('old', 1, '{}', 'pending', 2)")
        db.commit()
        db.close()
        db = ledger(path)
        try:
            self.assertEqual(db.execute("SELECT state,body,wan_left,wan_right FROM packets").fetchone(),
                             ("uncertain", None, None, None))
        finally:
            db.close()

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


class Terminal(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for module in ("reporter.config", "reporter.setup"):
            p = patch(module + ".STATE", self.root)
            p.start()
            self.addCleanup(p.stop)
        self.output = io.StringIO()
        output = patch("sys.stdout", self.output)
        output.start()
        self.addCleanup(output.stop)

    def test_missing_zeek_and_dshield_enable_only_asks_for_credentials(self):
        answers = ["n", "", "edge", "outside", "", DST, "", "n", "y"]
        with patch("builtins.input", side_effect=answers):
            wizard()
        self.assertEqual(load().scan_ports, 2)
        with patch("reporter.setup.getpass", side_effect=AssertionError):
            with self.assertRaisesRegex(SetupError, "Zeek is not configured"):
                change("abuseipdb", "report")
        with patch("builtins.input", side_effect=["1"]) as ask, \
                patch("reporter.setup.getpass", return_value="example-only") as secret:
            change("dshield", "report")
        self.assertEqual(ask.call_count, 1)
        self.assertIn("numeric user ID", ask.call_args.args[0])
        secret.assert_called_once()
        self.assertEqual((load().abuseipdb, load().dshield), ("preview", "report"))
        self.assertNotIn("example-only", (self.root / "settings.json").read_text() + self.output.getvalue())
        change("dshield", "preview")
        self.assertFalse((self.root / "dshield.key").exists())

    def test_enable_abuseipdb_needs_only_a_hidden_key_and_still_requires_preview(self):
        store("settings.json", asdict(replace(BASE, dshield="off")))
        with patch("builtins.input", side_effect=AssertionError), patch("reporter.setup.getpass", return_value="fake-only") as secret:
            with self.assertRaisesRegex(SetupError, "setup preview dshield"):
                change("dshield", "report")
            change("abuseipdb", "report")
            with self.assertRaisesRegex(SetupError, "already enabled"):
                change("abuseipdb", "report")
            secret.assert_called_once()
        self.assertEqual((load().abuseipdb, load().dshield), ("report", "off"))
        self.assertNotIn("fake-only", self.output.getvalue())

    def test_failed_setup_writes_leave_no_staged_secrets(self):
        store("settings.json", asdict(BASE))
        for operation in ("fsync", "replace"):
            for fail_at in (1, 2):
                real = getattr(os, operation)
                calls = 0

                def fail(*args):
                    nonlocal calls
                    calls += 1
                    if calls == fail_at:
                        raise OSError("simulated storage error")
                    return real(*args)

                with patch("reporter.setup.getpass", return_value="example-only"), \
                        patch("reporter.setup.os." + operation, side_effect=fail), self.assertRaises(OSError):
                    change("abuseipdb", "report")
                self.assertEqual(load(), BASE)
                self.assertEqual([p.name for p in self.root.iterdir()], ["settings.json"])

    def test_inactive_key_cleanup_recovers_under_writer_lock_without_restoring_live_mode(self):
        store("settings.json", asdict(LIVE))
        for name, value in KEYS.items():
            store(name + ".key", value)
        with patch.object(Path, "unlink", side_effect=OSError), self.assertRaises(OSError):
            change("abuseipdb", "preview")
        self.assertEqual(load().abuseipdb, "preview")
        staged = self.root / ".tsr-write-interrupted"
        staged.write_text("test")
        with settings_lock():
            self.assertFalse(staged.exists())
            self.assertFalse((self.root / "abuseipdb.key").exists())
            self.assertTrue((self.root / "dshield.key").exists())

    def test_non_interactive_enable_and_cancel_leave_settings_untouched(self):
        store("settings.json", asdict(BASE))
        with patch("reporter.setup.os.umask"), patch("reporter.setup.sys.stdin.isatty", return_value=False):
            with self.assertRaisesRegex(SetupError, "interactive terminal"):
                main(["enable", "abuseipdb"])
        with patch("reporter.setup.getpass", side_effect=["short", KeyboardInterrupt]):
            with self.assertRaises(KeyboardInterrupt):
                change("abuseipdb", "report")
        self.assertEqual(load(), BASE)
        self.assertFalse(list(self.root.glob("*.key")))
        self.assertNotIn("short", self.output.getvalue())

    def test_guided_setup_retries_only_the_invalid_field(self):
        answers = ["y", "file:///tmp", "http://loki:3100", "", "bad host", "edge", "outside", "",
                   "192.0.2.1", DST, "192.0.2.2/24", "192.0.2.0/24", "y", "probe", "capture", "external",
                   "y", "decoy", "22,22", "80", "22", "none", "0", "65536", "1", "y"]
        with patch("builtins.input", side_effect=answers) as prompts:
            wizard()
        self.assertEqual(prompts.call_count, len(answers))
        self.assertEqual(load(), replace(SINGLE, source="loki", loki="http://loki:3100", exclusions=("192.0.2.0/24",),
                                         auth_host="decoy", auth_ports=(22,)))
        self.assertIn("single verified scan", self.output.getvalue())
        with patch("builtins.input", side_effect=["not a url", "-"]) as prompts:
            grant()
        self.assertEqual(prompts.call_count, 2)

    def test_setup_preserves_off_and_saved_threshold_and_resets_live_only_on_save(self):
        for provider in ("abuseipdb", "dshield"):
            old = replace(LIVE, **{provider: "off"})
            store("settings.json", asdict(old))
            store("dshield.key", {"key": "mock-only"})
            with patch("builtins.input", side_effect=[""] * 14 + ["n"]):
                wizard(old)
            self.assertEqual(load(), old)
            self.assertTrue((self.root / "dshield.key").exists())
            with patch("builtins.input", side_effect=[""] * 15):
                wizard(old)
            self.assertEqual(load(), replace(SINGLE, **{provider: "off"}))
            self.assertFalse((self.root / "dshield.key").exists())
