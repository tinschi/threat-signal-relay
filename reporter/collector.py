# SPDX-License-Identifier: AGPL-3.0-only
"""Optional isolated reader for rolling sensor files. No provider credentials or network access."""
from dataclasses import asdict, fields
import json
import os
from pathlib import Path
import time

from .config import SENSORS, Settings, decode, require
from .fileio import invalidate, read_small, regular, write_snapshot
from .inputs import MAX_FILE_BYTES
from .policy import HEARTBEAT, SECOND, WINDOW, WAN_GAP, heartbeat_ready, parse_auth, seconds
from .sensors import normalize

PLAN_FIELDS = {f.name for f in fields(Settings) if f.name.endswith(("_job", "_app", "_host", "_node", "_interface"))}
PLAN_FIELDS.update(("facility", "sensor_ports", "auth_ports", "decoy_ports"))
FLOW_FIELDS = {"ts", "duration", "uid", "proto", "history", "missed_bytes", "conn_state", "id",
               "capture_interface", "capture_node"} | {p + h + "_" + k for p in ("id_", "id.")
                                                     for h in ("orig", "resp") for k in ("h", "p")}


def plan(cfg):
    fields = {k: v for k, v in asdict(cfg).items() if k in PLAN_FIELDS}
    return dict(schema=1, dynamic=not cfg.wan_addresses, packet=cfg.dshield != "off",
                evidence=cfg.abuseipdb != "off", labels=fields)


def read_plan(raw):
    obj = decode(raw)
    require(obj["schema"] == 1 and set(obj["labels"]) == PLAN_FIELDS)
    require(all(type(obj[k]) is bool for k in ("dynamic", "packet", "evidence")))
    cfg = Settings(**obj["labels"], dshield="preview" if obj["packet"] else "off",
                   abuseipdb="preview" if obj["evidence"] else "off")
    return cfg, obj["dynamic"]


def records(path):
    with regular(path) as f:
        size = os.fstat(f.fileno()).st_size
        require(size <= MAX_FILE_BYTES)
        while f.tell() < size:
            raw = f.readline(262145)
            require(len(raw) <= 262144 and raw.endswith(b"\n"))
            row = decode(raw)
            require(isinstance(row, dict))
            yield row
        require(f.tell() == size and os.fstat(f.fileno()).st_size == size)


def health_marker(root, now):
    """A fresh file mtime cannot establish that the source service is running."""
    path = root / "auth.ready"
    try:
        row = decode(read_small(path, 1024))
        require(isinstance(row, dict) and set(row) == {"v", "kind", "ts", "ready"})
        require(type(row["v"]) is int and row["v"] == 1 and row["kind"] == "heartbeat")
        require(type(row["ready"]) is bool and type(row["ts"]) is int and 0 <= now - row["ts"] <= HEARTBEAT)
        return row
    except (ValueError, TypeError, RecursionError, OSError):
        return None


def build(root, now):
    cfg, dynamic = read_plan(read_small(root / "plan.json", 65536))
    labels = cfg.streams()
    output = []
    skipped = 0

    def add(kind, at, body):
        require(type(at) is int and at > 0 and at <= now + SECOND)
        if at < now - WINDOW - WAN_GAP:
            return
        line = body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))
        require(len(line) <= 16384 and "\n" not in line and "\r" not in line)
        entry = json.dumps(dict(time_ns=at, labels=labels[kind], line=line), separators=(",", ":"))
        require(len(entry) < 32768 and len(output) < 100000)
        output.append(entry)

    for kind, name in (("wan", "wan"), ("packet", "filterlog"), ("alert", "suricata")):
        if kind not in labels or (kind == "wan" and not dynamic):
            continue
        for row in records(root / (name + ".jsonl")):
            require(set(row) == {"time_ns", "line"} and isinstance(row["line"], str))
            add(kind, row["time_ns"], row["line"])

    if "flow" in labels:
        for event in records(root / "zeek.jsonl"):
            row = {k: v for k, v in event.items() if k in FLOW_FIELDS}
            if "id" in row:
                require(isinstance(row["id"], dict))
                row["id"] = {k: v for k, v in row["id"].items() if k in ("orig_h", "orig_p", "resp_h", "resp_p")}
            require(all(not isinstance(v, (dict, list)) for k, v in row.items() if k != "id"))
            row.setdefault("capture_node", cfg.zeek_node)
            row.setdefault("capture_interface", cfg.zeek_interface)
            add("flow", seconds(row["ts"]), row)

    native = set()
    for name in SENSORS:
        kind = "sensor_" + name
        if kind not in labels:
            continue
        ports = cfg.sensor_ports[name]
        login = set(cfg.auth_ports).intersection(ports)
        native.update(login)
        events, failures, rejected = normalize(name, records(root / (name + ".jsonl")), ports, now, login)
        skipped += rejected
        for ts, row in events:
            add(kind, ts, row)
        for ts, row in failures:
            add("auth", ts, row)

    if "auth" in labels:
        pulses = {}
        sanitized = set(cfg.auth_ports) - native
        if sanitized:
            for row in records(root / "auth.jsonl"):
                at = row["ts"]
                if at < now - WINDOW:
                    continue
                parse_auth(json.dumps(row), at, now, now - WINDOW, cfg)
                if row["kind"] == "heartbeat":
                    pulses[at] = pulses.get(at, True) and row["ready"]
                    continue
                require(row["dport"] not in native)
                add("auth", at, row)
        pulse = combined_health(root, now, native, pulses) if pulses or not sanitized else None
        if pulse:
            add("auth", pulse["ts"], pulse)
    data = "".join(line + "\n" for line in output).encode()
    require(len(data) <= MAX_FILE_BYTES)
    return data, skipped


def combined_health(root, now, native, pulses):
    """Do not let one healthy feed override a second feed reporting an outage."""
    marker = health_marker(root, now)
    return merge_pulses(marker, now, native or (root / "auth.ready").exists(), pulses)


def merge_pulses(marker, now, require_marker, pulses):
    if marker is None and require_marker:
        return None
    if pulses:
        latest = max(pulses)
        if not 0 <= now - latest <= HEARTBEAT:
            return None
        ready = heartbeat_ready(pulses, now)
        if not marker:
            return dict(v=1, ts=latest, kind="heartbeat", ready=ready)
        marker["ts"] = min(marker["ts"], latest)
        marker["ready"] &= ready
    return marker


def publish(dest, data, generated=None):
    header = json.dumps(dict(generated=time.time_ns() if generated is None else generated, bytes=len(data))).encode() + b"\n"
    require(len(header) + len(data) <= MAX_FILE_BYTES)
    write_snapshot(dest / "events.jsonl", header + data)


def main():
    os.umask(0o077)
    root, dest = Path("/sources"), Path("/collected")
    while True:
        try:
            generated = time.time_ns()
            data, skipped = build(root, generated)
            publish(dest, data, generated)
            print(json.dumps({"schema": "tsr_collector", "rows": data.count(b"\n"), "skipped": skipped}), flush=True)
        except Exception as exc:
            # Atomically invalidate stale evidence. The reporter rejects incomplete snapshots.
            if not invalidate(dest / "events.jsonl"):
                print("Cannot invalidate the collector snapshot. Check shared volume access.", flush=True)
            name = Path(exc.filename).name if isinstance(exc, FileNotFoundError) and exc.filename else ""
            print("Collector paused. Check plan, complete UTC snapshots and read permissions.", name, flush=True)
        time.sleep(30)


if __name__ == "__main__":
    main()
