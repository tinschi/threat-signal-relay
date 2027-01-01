# SPDX-License-Identifier: AGPL-3.0-only
"""Replay fixed examples using the reporter policy and a fresh in-memory ledger per case."""
from collections import Counter
from contextlib import closing
from dataclasses import replace
import json
from urllib.parse import parse_qs

from .config import Settings, require
from .delivery import ABUSE, DSHIELD, ledger, process, totals
from .inputs import receive
from .policy import SECOND, review

# These placeholders only exist inside the simulator. No data comes from a worker or a feed.
START = 1_800_000_000 * SECOND
SOURCE, TARGET, OTHER = "3000::1", "3000::2", "3000::3"
DUMMY = {"abuseipdb": {"key": "simulation"}, "dshield": {"key": "simulation", "user": "1"}}


def profile(draft):
    """Project only policy choices onto fictional sensors, addresses and destinations."""
    zeek = draft is None or bool(draft.zeek_host)
    auth_ports = draft.auth_ports if draft else (22,)
    dynamic = draft is None or not draft.wan_addresses
    return Settings(firewall_host="example", wan_interface="wan0", wan_addresses=() if dynamic else (TARGET,),
                    zeek_host="sensor" if zeek else "", zeek_node="probe" if zeek else "",
                    zeek_interface="tap" if zeek else "", auth_host="decoy" if auth_ports else "",
                    auth_ports=auth_ports, decoy_ports=draft.decoy_ports if draft else (),
                    sensor_ports=draft.sensor_ports if draft else {},
                    scan_ports=draft.scan_ports if draft else Settings.scan_ports,
                    daily_limit=draft.daily_limit if draft else Settings.daily_limit,
                    abuseipdb="off" if draft and draft.abuseipdb == "off" else ("report" if zeek else "preview"),
                    dshield="off" if draft and draft.dshield == "off" else "report")


def timestamp(offset):
    return START + offset * SECOND


def events(cfg, case, elapsed, service):
    """Generate only records available by this checkpoint, including late login evidence."""
    labels = cfg.streams()

    def row(kind, seen, body):
        if kind in labels and seen < elapsed:
            yield labels[kind], timestamp(seen), body if isinstance(body, str) else json.dumps(body)

    for offset in range(-1, elapsed, 20):
        yield from row("wan", offset, "WAN_TARGETS_V1 " + TARGET)
    target = OTHER if case == "ownership" else TARGET
    if case in ("block", "ownership"):
        yield from row("packet", 0, f"1,,,0,wan0,match,block,in,6,0,0,64,tcp,6,60,{SOURCE},{target},50010,443,0,S")
        if case == "block":
            return

    ports = (service,) if case == "single" else (service, 443)
    for i, dport in enumerate(ports):
        complete = case != "incomplete"
        flow = {"ts": timestamp(i) // SECOND, "duration": 12, "uid": f"example{i}", "id.orig_h": SOURCE,
                "id.orig_p": 50001 + i, "id.resp_h": target, "id.resp_p": dport, "proto": "tcp",
                "history": "ShADadFf" if complete else "S", "conn_state": "SF" if complete else "S0",
                "missed_bytes": 0, "capture_node": "probe", "capture_interface": "tap"}
        yield from row("flow", i + 12, flow)
        for name, assigned in cfg.sensor_ports.items():
            if dport in assigned:
                yield from row("sensor_" + name, i, dict(v=1, ts=timestamp(i), ip=SOURCE, kind="observation",
                                                         sport=50001 + i, dport=dport))
        alert = (f"[1:100:1] ET SCAN Synthetic [Classification: Test] [Priority: 2] "
                 f"{{TCP}} [{SOURCE}]:{50001 + i} -> [{target}]:{dport}")
        yield from row("alert", i, alert)
        if case == "single":
            yield from row("alert", i + 2, alert)
    yield from row("auth", elapsed - 1, dict(v=1, ts=timestamp(elapsed - 1), kind="heartbeat", ready=True))
    if case == "logins":
        for i, seen in enumerate((45, 70, 100), 1):
            yield from row("auth", seen, dict(v=1, kind="login_failed", ts=timestamp(i * 3), session_start=START,
                                              ip=SOURCE, sport=50001, dport=service, id=f"{i:064x}"))


def simulated_response(req, _limit):
    """Consume the normal request locally. Never open a socket or return raw request data."""
    if req.full_url == ABUSE:
        source = parse_qs(req.data.decode())["ip"]
        require(source == [SOURCE])
        return json.dumps({"data": {"ipAddress": SOURCE}}).encode()
    require(req.full_url == DSHIELD and json.loads(req.data)["logs"][0]["sip"] == SOURCE)
    return b"simulated transport"


def decision(cfg, result, ready, checks, case):
    def item(state, title, detail):
        return dict(state=state, title=title, detail=detail)

    if cfg.abuseipdb == "off":
        return item("off", "Disabled", "AbuseIPDB is switched off in this setup.")
    if not cfg.zeek_host:
        return item("held", "Zeek required", "Connect a trusted WAN sensor to verify TCP handshakes.")
    if ready:
        c = ready[0]
        if c.kind == "failed logins":
            protocol = "SSH" if c.ports == (22,) else "Telnet"
            detail = ("Stronger evidence replaces the waiting scan." if checks["scan_ports"] >= cfg.scan_ports
                      else "Login failures qualify independently of the scan minimum.")
            return item("ready", "Would report failed logins",
                        f"Three {protocol} failures matched a single WAN session. {detail}")
        return item("ready", "Would report a scan",
                    "The distinct port minimum and five-minute wait are satisfied. Each port has a verified handshake.")
    if result.reasons["Daily duplicate or escalation cooldown"]:
        return item("off", "Duplicate suppressed", "An earlier step already simulated this report. The 24-hour cooldown applies.")
    if result.reasons["Waiting five minutes for stronger evidence"]:
        return item("held", "Waiting for stronger evidence",
                    "The minimum is met. A stronger finding can replace the scan during the five-minute wait.")
    if case == "ownership":
        return item("held", "WAN target mismatch", "The observed destination is outside the configured WAN addresses.")
    if case == "block":
        return item("off", "No completed connection", "A blocked SYN alone cannot establish a completed TCP handshake.")
    if not checks["handshakes"]:
        return item("held", "Handshake missing", "The alert has no matching completed TCP handshake on the WAN sensor.")
    if result.reasons["Below distinct port threshold"]:
        return item("held", "Below scan threshold",
                    f"This policy requires {cfg.scan_ports} different destination ports. Repeated hits on one port count once.")
    return item("off", "No qualifying evidence", "The current observations do not meet the reporting policy.")


def replay(cfg, case, service):
    frames = []
    times = (30, 90, 120, 300) if case == "logins" else (30, 150, 300)
    with closing(ledger(":memory:")) as db:
        for elapsed in times:
            now = timestamp(elapsed)
            rows = events(cfg, case, elapsed, service)
            streams = receive(cfg, now, records=rows)
            checks = Counter()
            result = review(cfg, streams, now, checks=checks)
            before = totals(db, now)
            ready, packets = process(db, cfg, result, now, DUMMY, send=simulated_response)
            after = totals(db, now)
            require(after["confirmed"] - before["confirmed"] == len(ready))
            require(after["transported"] - before["transported"] == packets)
            abuse = decision(cfg, result, ready, checks, case)
            abuse["categories"] = list(ready[0].categories) if ready else []
            if cfg.dshield == "off":
                sans = ("off", "Disabled", "DShield is switched off in this setup.")
            elif packets:
                sans = ("ready", "Would include one packet", "The inbound SYN was blocked on the owned WAN interface.")
            elif after["transported"]:
                sans = ("off", "Duplicate suppressed", "This packet was included in an earlier simulated batch.")
            elif result.reasons["Excluded firewall packets"]:
                sans = ("held", "Packet excluded", "The blocked packet targets an address outside the owned WAN boundary.")
            else:
                sans = ("off", "No inbound block", "This case has no qualifying firewall block for DShield.")
            frames.append(dict(elapsed=elapsed, handshakes=checks["owned_flows"], ports=checks["scan_ports"],
                               logins=checks["matched_logins"], blocks=len(result.packets), abuse=abuse,
                               dshield=dict(state=sans[0], title=sans[1], detail=sans[2]),
                               reports=after["confirmed"], packets=after["transported"]))
    return frames


def simulate(draft=None):
    """Run a bounded set of scenarios, with no operator-controlled input records."""
    cfg = profile(draft)
    service = 22 if 22 in cfg.auth_ports or not cfg.auth_ports else 23
    cases = ("logins", "single", "scan", "block", "incomplete", "ownership")
    variants = {}
    for minimum in sorted({1, 2, cfg.scan_ports}):
        trial = replace(cfg, scan_ports=minimum)
        variants[minimum] = {name: replay(trial, name, service) for name in cases}
    return dict(ports=cfg.scan_ports, zeek=bool(cfg.zeek_host), cowrie=bool(cfg.auth_host),
                service=service, dynamic=not cfg.wan_addresses,
                variants=variants)
