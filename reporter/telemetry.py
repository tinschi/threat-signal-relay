# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded local monitoring. No evidence or delivery interfaces."""
from collections import Counter
import csv
import math
import os
from pathlib import Path
import re

from .config import SENSORS, decode, require
from .fileio import regular

ROOT = Path(os.environ.get("TSR_MONITOR", "local/monitor"))
MAX_BYTES = 2 * 1024 * 1024
MAX_LINES = 10000
WINDOW = 1800
FILES = {
    "dns": "dns.log", "tls": "ssl.log", "notices": "notice.log", "weird": "weird.log",
    "loss": "capture_loss.log", "dnsbl": "dnsbl.log", "ip_blocks": "ip_block.log", "haproxy": "haproxy.prom"
}
SAMPLES = {"haproxy_frontend_current_sessions": "sessions", "haproxy_frontend_http_requests_total": "requests"}
METRICS = ("records", "nxdomain", "established", "peak_loss_pct", "groups", "ipv6", "sessions", "requests")
PROM = re.compile(r'(haproxy_frontend_[a-z_]+)(?:\{[^\r\n]*\})?\s+(\S+)(?:\s+[0-9]+)?')


def tail(path):
    """Bound disk work as well as output. Refuse symlinks, pipes and non-regular files."""
    with regular(path) as source:
        info = os.fstat(source.fileno())
        start = max(0, info.st_size - MAX_BYTES)
        source.seek(start)
        data = source.read(MAX_BYTES)
    if start:
        data = data.partition(b"\n")[2]
    data, _, remainder = data.rpartition(b"\n")
    lines = data.rsplit(b"\n", MAX_LINES)
    partial = bool(start or len(lines) > MAX_LINES or remainder)
    return lines[-MAX_LINES:], int(info.st_mtime), partial


def zeek(key, line, values, now):
    row = decode(line)
    require(isinstance(row, dict))
    ts = row["ts"]
    require(type(ts) in (float, int) and math.isfinite(ts) and ts > 0)
    if ts > now + 5 or ts < now - WINDOW:
        return ts
    if key == "dns":
        require(isinstance(row.get("query"), str))
        values["nxdomain"] += int(row.get("rcode_name") == "NXDOMAIN" or row.get("rcode") == 3)
    elif key == "tls":
        require(type(row.get("established")) is bool)
        values["established"] += int(row["established"])
    elif key == "loss":
        loss = row["percent_lost"]
        require(type(loss) in (int, float) and 0 <= loss <= 100)
        values["peak_loss_pct"] = max(values["peak_loss_pct"], round(loss, 4))
    else:
        require(isinstance(row.get("note" if key == "notices" else "name"), str))
    values["records"] += 1
    return ts


def pfblocker(key, line, values, groups):
    fields = next(csv.reader([line], strict=True))
    if key == "dnsbl":
        require(len(fields) >= 7 and fields[0].lower().startswith("dnsbl-") and fields[2])
        if fields[6]:
            groups.add(fields[6])
        values["groups"] = len(groups)
    else:
        require(len(fields) >= 13 and fields[4].lower() == "block" and fields[5] in ("4", "6"))
        values["ipv6"] += int(fields[5] == "6")
    values["records"] += 1


def haproxy(line, values):
    name = line.split("{", 1)[0].split()[0]
    if name not in SAMPLES:
        return
    match = PROM.fullmatch(line)
    require(match and match[1] == name)
    value = float(match[2])
    require(value.is_integer() and 0 <= value < 2**64)
    values[SAMPLES[name]] += int(value)
    values["records"] += 1


def analyze(key, lines, modified, partial, now):
    values, groups = Counter(records=0), set()
    invalid = ahead = 0
    latest = None
    for raw in lines:
        if not raw.strip() or raw.startswith(b"#"):
            continue
        try:
            require(len(raw) <= 16384)
            line = raw.decode("utf-8").strip()
            if key == "haproxy":
                haproxy(line, values)
            elif key in ("dnsbl", "ip_blocks"):
                pfblocker(key, line, values, groups)
            else:
                ts = zeek(key, line, values, now)
                if ts > now + 5:
                    ahead += 1
                else:
                    latest = max(latest or 0, int(ts))
        except (ValueError, KeyError, TypeError, RecursionError, IndexError, OverflowError, csv.Error, StopIteration):
            invalid += 1
    if key == "haproxy" and (partial or invalid):
        # A partial scrape could understate concurrent sessions and lifetime totals.
        values.clear()
    age = max(0, now - (latest if latest is not None else modified))
    if ahead or modified > now + 5:
        state = "clock"
    elif partial or invalid:
        state = "partial"
    elif age > (300 if key == "haproxy" else WINDOW):
        state = "stale"
    elif not values["records"]:
        state = "quiet"
    else:
        state = "current"
    return dict(state=state, age=age, invalid=invalid, ahead=ahead, values=dict(values))


def collect(now, root=ROOT, known=()):
    sources = {}
    for key, name in FILES.items():
        try:
            sources[key] = analyze(key, *tail(root / name), now)
        except FileNotFoundError:
            if key in known:
                sources[key] = dict(state="missing")
        except (ValueError, OSError):
            sources[key] = dict(state="unavailable")
    return dict(checked=now, sources=sources)


FEEDS = ("input", "wan", "packet", "flow", "alert", "auth", *("sensor_" + name for name in SENSORS))
HEALTH = {"unavailable": 0, "stale": 1, "quiet": 2, "current": 3}


def health(status, snapshot):
    """Combine fixed source names while keeping detailed snapshot reasons separately."""
    states = {k: v for k, v in status.get("source_health", {}).items() if k in FEEDS and v in HEALTH}
    for key, item in snapshot.get("sources", {}).items():
        if key in FILES:
            state = item["state"]
            states[key] = state if state in HEALTH else "unavailable"
    return states


def metrics(status, snapshot):
    """Only numeric gauges with fixed names. No user labels or raw lines."""
    result = {"worker_running": int(status.get("state") == "running"),
              "monitor_only": int(status.get("state") == "monitor"),
              "monitor_timestamp_seconds": snapshot.get("checked", 0)}
    for key, state in health(status, snapshot).items():
        result["feed_" + key + "_health"] = HEALTH[state]
    for key in ("wan_ready", "auth_ready", "abuse_ready", "dshield_ready", "confirmed", "transported",
                "queued", "uncertain", "failed", "abuse_paused", "dshield_paused", "future_rows"):
        if key in status:
            result[key] = int(status[key])
    for key in FILES:
        item = snapshot.get("sources", {}).get(key)
        if item is None:
            continue
        result[key + "_current"] = int(item["state"] == "current")
        for field in ("invalid", "ahead", "age"):
            if field in item:
                result[key + ("_age_seconds" if field == "age" else "_" + field)] = item[field]
        for field in METRICS:
            if field in item.get("values", {}):
                result[key + "_" + field] = item["values"][field]
    return "".join(f"# TYPE tsr_{k} gauge\ntsr_{k} {v}\n" for k, v in result.items()).encode("ascii")
