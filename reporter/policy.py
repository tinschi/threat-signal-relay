# SPDX-License-Identifier: AGPL-3.0-only
"""Pure checks on trusted, source-labelled observations. All times are UTC nanoseconds."""
from bisect import bisect_right
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from decimal import Decimal
import ipaddress
from itertools import islice
import re

from .config import decode, ip, port, require
from .firewalls import DECODERS

SECOND = 1_000_000_000
DAY = 86400 * SECOND
WINDOW = 1800 * SECOND
HOLD = 300 * SECOND
HEARTBEAT = 150 * SECOND
WAN_GAP = 180 * SECOND
ESCALATE = 930 * SECOND
FAST = re.compile(
    r"^\[1:([0-9]{1,10}):[0-9]+\]\s+(.{1,250}?)\s+\[Classification:\s*[^\]]+\]"
    r"\s+\[Priority:\s*([1-3])\]\s+\{TCP\}\s+(\S+)\s+->\s+(\S+)$"
)
# Match an operator-reviewed identifier AND signature family. No rule payloads.
APPROVED = {2044008: "ET EXPLOIT Realtek SDK - Command Execution/Backdoor Access Inbound"}


@dataclass(frozen=True)
class Flow:
    src: str
    sport: int
    dst: str
    dport: int
    start: int
    end: int
    uid: str


@dataclass(frozen=True)
class Candidate:
    src: str
    dst: str  # Local grouping only. Never include the target in an AbuseIPDB report.
    kind: str
    rank: int
    categories: tuple
    ports: tuple
    first: int
    last: int
    hits: int
    sid: int = 0
    proofs: tuple = ()


@dataclass
class Review:
    candidates: list
    packets: dict
    reasons: Counter
    owned: set
    fresh: bool
    auth_ready: bool
    wan: "Wan"
    last_heartbeat: int | None = None
    login_count: int = 0


def targets(line):
    require(line.startswith("WAN_TARGETS_V1 "))
    values = line.removeprefix("WAN_TARGETS_V1 ").strip().split(",")
    require(1 <= len(values) <= 16)
    return frozenset(str(ip(v.strip())) for v in values)


class Wan:
    def __init__(self, cfg, snapshots, now):
        self.fixed = {str(ip(a)) for a in cfg.wan_addresses}
        self.own = set(self.fixed)
        self.exclude = [ipaddress.ip_network(s) for s in cfg.exclusions]
        points = {}
        for at, line in snapshots:
            if at > now:
                continue
            try:
                current = targets(line)
                self.own.update(current)
            except ValueError:
                current = None
            points[at] = current if points.get(at, current) == current else None
        self.times = sorted(points)
        self.points = points
        self.fresh = bool(self.fixed or (self.times and now - self.times[-1] <= WAN_GAP and points[self.times[-1]]))

    def bracket(self, at):
        """Return the two agreeing snapshot times around an event, never the current lease."""
        i = bisect_right(self.times, at)
        if i == 0 or i == len(self.times):
            return None
        left, right = self.times[i - 1:i + 1]
        before = self.points[left]
        if before and right - left <= WAN_GAP and before == self.points[right]:
            return left, right
        return None

    def at(self, at):
        if self.fixed:
            return self.fixed
        bracket = self.bracket(at)
        return self.points[bracket[0]] if bracket else ()

    def accepts_saved(self, dst, at, left, right):
        if self.fixed:
            return dst in self.fixed and left is None and right is None
        if not (type(left) is int and type(right) is int and left <= at < right and right - left <= WAN_GAP):
            return False
        # A newer lease is unrelated. Only conflicting evidence inside the saved
        # interval can invalidate the original ownership check.
        index = bisect_right(self.times, left - 1)
        while index < len(self.times) and self.times[index] <= right:
            if dst not in (self.points[self.times[index]] or ()):
                return False
            index += 1
        return True

    def allows(self, src, dst, at):
        a, b = ip(src), ip(dst)
        if a.version != b.version or str(a) in self.own or any(a in net for net in self.exclude):
            return False
        return str(b) in self.at(at)


def endpoint(row, side):
    nested = row.get("id", {})
    require(isinstance(nested, dict))

    def unique(suffix, parse):
        key = side + "_" + suffix
        found = [parse(row[p + key]) for p in ("id.", "id_") if p + key in row]
        if key in nested:
            found.append(parse(nested[key]))
        require(len(set(found)) == 1)
        return found[0]
    return str(unique("h", ip)), unique("p", port)


def seconds(value):
    require(type(value) in (float, int, str) and re.fullmatch(r"[0-9]{1,11}(?:\.[0-9]{1,12})?", str(value)))
    return int(Decimal(str(value)) * SECOND)


def parse_flow(line, cfg, now):
    row = decode(line)
    require(isinstance(row, dict) and row.get("proto") == "tcp")
    require(row.get("capture_node") == cfg.zeek_node and row.get("capture_interface") == cfg.zeek_interface)
    hist = row["history"]
    require(isinstance(hist, str) and re.fullmatch(r"S+h+A[a-zA-Z]*", hist) and not re.search("[cCgGiIqQ]", hist))
    require(type(row["missed_bytes"]) is int and row["missed_bytes"] == 0)
    require(row["conn_state"] in ("SF", "S1", "S2", "S3", "RSTO", "RSTR"))
    uid = row["uid"]
    require(isinstance(uid, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", uid))
    start, duration = seconds(row["ts"]), seconds(row["duration"])
    require(start > 0 and duration <= 3600 * SECOND and start + duration <= now + SECOND)
    return Flow(*endpoint(row, "orig"), *endpoint(row, "resp"), start, start + duration, uid)


def parse_alert(line):
    match = FAST.fullmatch(line)
    require(match)
    sid, signature, priority, source, target = match.groups()
    sid = int(sid)
    require(sid > 0 and not any(s in signature.upper() for s in
                               ("COMPROMISED", "REPUTATION", "BLACKLIST", "KNOWN HOSTILE", "KNOWN BAD")))
    if signature.startswith("ET SCAN "):
        kind = "scan"
    else:
        require(int(priority) <= 2 and sid in APPROVED and signature.startswith(APPROVED[sid]))
        kind = "exploit"

    def split(text):
        host, number = text.rsplit(":", 1)
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        return str(ip(host)), port(number)
    return (*split(source), *split(target)), kind, sid


def parse_packet(line, cfg, at, wan):
    packet = DECODERS[cfg.packet_format][1](line)
    require(packet.interface == cfg.wan_interface)
    require((packet.reason, packet.action, packet.direction) == ("match", "block", "in"))
    src, dst = str(packet.src), str(packet.dst)
    require(wan.allows(src, dst, at) and packet.proto in (6, 17))
    if packet.proto == 6:
        require("S" in packet.flags and set(packet.flags) <= set("SEW"))
    else:
        require(packet.sport not in (53, 67, 68, 123, 443, 546, 547, 1900, 5353))
    return dict(time=at // SECOND, sip=src, dip=dst, sport=str(port(packet.sport)), dport=str(port(packet.dport)),
                proto=packet.proto, version=packet.src.version, flags="S" if packet.proto == 6 else "")


def parse_auth(line, seen, now, since, cfg):
    row = decode(line)
    require(isinstance(row, dict) and type(row["v"]) is int and row["v"] == 1)
    at = row["ts"]
    require(type(at) is int and since <= at <= min(now, seen + 2 * SECOND) and seen - at <= HOLD)
    if row["kind"] == "heartbeat":
        require(set(row) == {"v", "ts", "kind", "ready"} and type(row["ready"]) is bool)
    else:
        require(set(row) == {"v", "ts", "kind", "id", "session_start", "ip", "sport", "dport"})
        require(row["kind"] == "login_failed" and isinstance(row["id"], str) and re.fullmatch("[0-9a-f]{64}", row["id"]))
        require(type(row["sport"]) is int and port(row["sport"]))
        require(type(row["dport"]) is int and row["dport"] in cfg.auth_ports)
        start = row["session_start"]
        require(type(start) is int and since <= start <= at and at - start <= 3600 * SECOND)
        row["ip"] = str(ip(row["ip"]))
    return row


def heartbeat_ready(pulses, now):
    """Keep outages visible throughout the correlation hold, even after recovery."""
    return bool(pulses and 0 <= now - max(pulses) <= HEARTBEAT and
                all(ready for at, ready in pulses.items() if at > now - HOLD))


def auth_candidates(groups, explain=False):
    by_endpoint = defaultdict(dict)
    for (src, dst, service), times in groups.items():
        window, best = deque(), None
        for ts in sorted(times):
            window.append(ts)
            while ts - window[0] > HOLD:
                window.popleft()
            if len(window) >= 3:
                best = Candidate(src, dst, "failed logins", 2, (18, 22) if service == 22 else (18,),
                                 (service,), window[0], ts, len(window),
                                 proofs=tuple((at, service, 0) for at in islice(window, 10)) if explain else ())
        if best:
            by_endpoint[src, dst][service] = best
    for (src, dst), best in by_endpoint.items():
        if len(best) == 1:
            yield next(iter(best.values()))
        else:
            yield Candidate(src, dst, "failed logins", 2, (18, 22), (22, 23), min(c.first for c in best.values()),
                            max(c.last for c in best.values()), sum(c.hits for c in best.values()),
                            proofs=tuple(sorted(e for c in best.values() for e in c.proofs)))


BAD_ROW = (KeyError, ValueError, IndexError, TypeError, RecursionError)


def review(cfg, streams, now, since=0, checks=None, trace=None):
    """Recompute the evidence window on each poll so late connections can qualify."""
    reasons = Counter()
    if checks is None:
        checks = Counter()
    wan = Wan(cfg, streams.get("wan", []), now)
    cutoff = max(now - WINDOW, since)
    packets, auth, pulses = {}, {}, {}
    flows = defaultdict(set)
    by_uid = {}
    groups = defaultdict(list)
    sessions = defaultdict(list)
    auth_groups = defaultdict(list)
    require(now >= since)

    for at, line in streams.get("packet", []):
        if cfg.dshield == "off" or not max(since, now - 900 * SECOND) <= at <= now:
            continue
        try:
            packet = parse_packet(line, cfg, at, wan)
            packets[(at, *packet.values())] = packet
        except BAD_ROW:
            reasons["Excluded firewall packets"] += 1
    if cfg.abuseipdb == "off":
        return Review([], packets, reasons, wan.own, wan.fresh, False, wan)

    for seen, line in streams.get("flow", []):
        try:
            f = parse_flow(line, cfg, now)
            # Collectors can timestamp conn.log with Zeek's ts or with log completion.
            # Only tolerate sub-millisecond rounding around ts, never an arbitrary mid-flow time.
            stamped_start = abs(seen - f.start) <= SECOND // 1000
            require(seen <= now and f.end <= now)
            if not stamped_start and (seen < f.start or f.end > seen + 2 * SECOND):
                checks["bad_flow_time"] += 1
                continue
            checks["start_stamped" if stamped_start else "end_stamped"] += 1
            checks["handshakes"] += 1
            require(f.start >= cutoff and wan.allows(f.src, f.dst, f.start))
        except BAD_ROW:
            continue
        # A conflicting UID makes the batch unsafe even if one of the records looks valid.
        require(f.uid not in by_uid or by_uid[f.uid] == f)
        by_uid[f.uid] = f
        flows[(f.src, f.sport, f.dst, f.dport)].add(f)
    dedicated = cfg.dedicated
    bound = {p for ports in cfg.sensor_ports.values() for p in ports}
    for f in by_uid.values():
        checks["owned_flows"] += 1
        if f.dport in dedicated:
            sessions[(f.src, f.sport, f.dport)].append(f)
    verified = set()
    for name, assigned in cfg.sensor_ports.items():
        for seen, line in streams.get("sensor_" + name, []):
            try:
                row = decode(line)
                require(isinstance(row, dict) and set(row) == {"v", "kind", "ip", "ts", "sport", "dport"})
                require(type(row["v"]) is int and row["v"] == 1 and row["kind"] == "observation")
                at = row["ts"]
                require(type(at) is int and cutoff <= at <= now and abs(seen - at) <= 2 * SECOND)
                require(type(row["dport"]) is int and row["dport"] in assigned and type(row["sport"]) is int)
                key = (str(ip(row["ip"])), port(row["sport"]), row["dport"])
                matched = [f for f in sessions.get(key, ()) if f.start - SECOND <= at <= f.end + SECOND]
                require(len(matched) == 1 and wan.allows(key[0], matched[0].dst, at))
                verified.add(matched[0].uid)
            except BAD_ROW:
                reasons["Unmatched or invalid decoy observations"] += 1
    for f in by_uid.values():
        if f.dport in dedicated and (f.dport not in bound or f.uid in verified):
            checks["decoy_connections"] += 1
            groups[(f.src, f.dst, "decoy connection", 0)].append((f.start, f.dport, 0))
        elif f.dport in bound:
            reasons["Awaiting matching decoy observation"] += 1

    for at, line in set(streams.get("alert", [])):
        if not cutoff <= at <= now - 10 * SECOND:
            continue
        try:
            key, kind, sid = parse_alert(line)
            checks["approved_alerts"] += 1
            src, _, dst, dport = key
            require(wan.allows(src, dst, at))
        except BAD_ROW:
            reasons["Unapproved signature or WAN target"] += 1
            continue
        matches = [f for f in flows.get(key, ()) if f.start - SECOND <= at <= f.end + SECOND]
        if len(matches) != 1:
            checks["ambiguous" if matches else "unmatched"] += 1
            reasons["No unique Zeek WAN handshake"] += 1
            continue
        # A required sensor applies to every path, including strong IDS signatures.
        # The unmatched flow has already been counted above.
        if dport in bound and matches[0].uid not in verified:
            checks["awaiting_sensor"] += 1
            continue
        checks["correlated"] += 1
        groups[(src, dst, kind, sid if kind == "exploit" else 0)].append((at, dport, sid))

    if cfg.auth_host:
        for seen, line in streams.get("auth", []):
            try:
                entry = parse_auth(line, seen, now, cutoff, cfg)
            except BAD_ROW:
                reasons["Rejected authentication records"] += 1
                continue
            if entry["kind"] == "heartbeat":
                at = entry["ts"]
                pulses[at] = pulses.get(at, True) and entry["ready"]
            else:
                key = entry["id"]
                require(key not in auth or auth[key] == entry)
                auth[key] = entry
    fresh_auth = heartbeat_ready(pulses, now)
    for entry in auth.values():
        key = entry["ip"], entry["sport"], entry["dport"]
        start, at = entry["session_start"], entry["ts"]
        matches = [f for f in sessions.get(key, ()) if start - 5 * SECOND <= f.start <= start + 2 * SECOND
                   and f.end >= at - 2 * SECOND and f.start <= at]
        if (len(matches) != 1 or not wan.allows(key[0], matches[0].dst, at)
                or (key[2] in bound and matches[0].uid not in verified)):
            reasons["Unmatched authentication events"] += 1
            continue
        auth_groups[(key[0], matches[0].dst, key[2])].append(at)
        checks["matched_logins"] += 1

    eligible = list(auth_candidates(auth_groups, trace is not None))
    # A missing login feed can hide an escalation even if the decoy group alone is below threshold.
    watch = {f.src for f in by_uid.values() if f.dport in cfg.auth_ports}
    for (src, dst, kind, sid), hits in groups.items():
        hits.sort()
        if kind == "decoy connection":
            hits = [h for h in hits if h[0] >= hits[-1][0] - 120 * SECOND]
        ports = tuple(sorted({p for _, p, _ in hits}))
        if kind == "scan":
            checks["scan_ports"] += len(ports)
        strong = kind == "exploit"
        candidate = Candidate(src, dst, kind, 3 if strong else 1, (15,) if strong else (14,),
                              ports, hits[0][0], hits[-1][0], len(hits), sid,
                              tuple(hits[:20]) if trace is not None else ())
        if not strong:
            if len(ports) < cfg.scan_ports:
                reasons["Below distinct port threshold"] += 1
                if trace is not None:
                    trace.append((candidate, "Below distinct port threshold"))
                continue
        eligible.append(candidate)
    best = {}
    for c in sorted(eligible, key=lambda x: (x.rank, x.last, x.hits, x.ports, x.sid, x.dst)):
        best[c.src] = c
    if trace is not None:
        trace.extend((c, "Stronger or more recent evidence selected") for c in eligible if best[c.src] is not c)
    ready = []
    for c in best.values():
        if not wan.fresh:
            hold = "Stale WAN snapshots"
        elif c.rank == 1 and now - c.first < HOLD:
            hold = "Waiting five minutes for stronger evidence"
        elif c.rank == 1 and c.src in watch and not fresh_auth:
            hold = "Waiting for a fresh authentication feed"
        else:
            hold = ""
            ready.append(c)
        if hold:
            reasons[hold] += 1
        if trace is not None:
            trace.append((c, hold))
    return Review(sorted(ready, key=lambda c: (-c.rank, c.first, c.src)), packets, reasons, wan.own, wan.fresh, fresh_auth, wan,
                  max(pulses, default=None), len(auth))
