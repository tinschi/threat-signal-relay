# SPDX-License-Identifier: AGPL-3.0-only
"""Network-isolated folder adapter and the read-only, time-bounded snapshot interface."""
from collections import Counter
import json
import os
from pathlib import Path
import stat
import tempfile
import time
from types import SimpleNamespace

from .collector import health_marker, merge_pulses
from .config import SENSORS, decode, require
from .firewalls import filterlog_header
from .inputs import FeedError, MAX_FILE_BYTES
from .native import decode_record, label
from .perimeters import Perimeter
from .policy import BAD_ROW, SECOND, WINDOW, WAN_GAP, parse_auth
from .sensors import normalize

ROOT = Path(os.environ.get("TSR_PREPARED", "local/prepared"))
NAME = "sources.jsonl"
MAX_AGE = 90 * SECOND
FILENAMES = {
    "packet": ("filter.log", "filterlog.jsonl"),
    "wan": ("wan.jsonl",),
    "flow": ("conn.log", "zeek.jsonl"),
    "alert": ("eve.json", "suricata.jsonl"),
    "auth": ("auth.jsonl",),
    "marker": ("auth.ready",),
    **{"sensor_" + name: (name + ".jsonl", name + ".json") for name in SENSORS},
}
FILENAMES["sensor_opencanary"] += ("opencanary.log",)
MISSING = "No fresh folder snapshot. Start the sources profile and check the read-only folder. Allow up to 30 seconds."
LIMIT = "Input exceeds the folder limit. Rotate to a complete 33-minute window."
PROBLEMS = {
    "duplicate": "Multiple names for the same feed. Keep one file per source.",
    "access": "Use a readable regular file. Check permissions for UID 10001.",
    "limit": LIMIT,
    "partial": "Incomplete line. Finish the write and try again.",
    "format": "Invalid format. Check the source type, UTF-8 and event timestamps.",
    "syslog": "Use RFC 5424 filterlog with a full year and UTC offset, or a time_ns envelope.",
    "health": "Supply a fresh v1 heartbeat. Empty markers and file modification times cannot indicate readiness.",
    "future": "Event time ahead of the collector clock. Check clock synchronization.",
}


class Invalid(Exception):
    pass


def lines(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise Invalid("access")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise Invalid("access")
        if info.st_size > MAX_FILE_BYTES:
            raise Invalid("limit")
        left = info.st_size
        count = 0
        while left > 0:
            raw = source.readline(min(left, 262145))
            count += 1
            if len(raw) > 262144 or count > 100000:
                raise Invalid("limit")
            if not raw.endswith(b"\n"):
                raise Invalid("partial")
            left -= len(raw)
            if raw.strip():
                yield raw.decode("utf-8").rstrip("\r\n")


def source_rows(kind, path, now, report):
    if kind == "marker":
        marker = health_marker(path.parent, now)
        if not marker:
            raise Invalid("health")
        yield marker["ts"], marker
        return
    if kind.startswith("sensor_"):
        sensor = kind.removeprefix("sensor_")
        events, failures, skipped = normalize(sensor, (decode(line) for line in lines(path)),
                                               range(1, 65536), now, (22, 23))
        report["ignored"] += skipped
        yield from events
        yield from failures
        return
    for line in lines(path):
        if kind == "auth":
            row = decode(line)
            at = row["ts"]
            require(type(at) is int)
            if at < now - WINDOW:
                continue
            yield at, parse_auth(line, at, now, now - WINDOW, SimpleNamespace(auth_ports=(22, 23)))
        else:
            yield decode_record(kind, path.name, line)


def snapshot(root, now):
    """Build each feed separately so an unselected source cannot veto a selected one."""
    meta = dict(v=1, generated=now, files={}, interfaces=[], captures=[])
    output = bytearray()
    interfaces, captures = set(), set()
    for kind, choices in FILENAMES.items():
        report = dict(file=choices[0], records=0, ignored=0, problem="")
        start = len(output)
        try:
            paths = [root / name for name in choices if (root / name).exists() or (root / name).is_symlink()]
            if not paths:
                continue
            if len(paths) != 1:
                raise Invalid("duplicate")
            report["file"] = paths[0].name
            for at, row in source_rows(kind, paths[0], now, report):
                if row is None:
                    report["ignored"] += 1
                    continue
                require(type(at) is int and at > 0)
                if at < now - WINDOW - WAN_GAP:
                    report["ignored"] += 1
                    continue
                if at > now + 5 * SECOND:
                    raise Invalid("future")
                if kind == "packet":
                    interface = label(filterlog_header(row)[0])
                    if interface and len(interfaces) < 16:
                        interfaces.add(interface)
                if kind == "flow":
                    node, interface = label(row.get("capture_node")), label(row.get("capture_interface"))
                    if node and interface and len(captures) < 16:
                        captures.add((node, interface))
                data = json.dumps([kind, at, row], separators=(",", ":"), allow_nan=False).encode() + b"\n"
                if len(data) > 32768 or len(output) + len(data) > MAX_FILE_BYTES - 32768:
                    raise Invalid("limit")
                output.extend(data)
                report["records"] += 1
        except Invalid as exc:
            report["problem"] = str(exc)
        except OSError:
            report["problem"] = "access"
        except BAD_ROW + (OverflowError, AttributeError):
            report["problem"] = "syslog" if report["file"] == "filter.log" else "format"
        if report["problem"]:
            del output[start:]
            report["records"] = 0
            if kind == "packet":
                interfaces.clear()
            if kind == "flow":
                captures.clear()
        meta["files"][kind] = report
    meta.update(interfaces=sorted(interfaces), captures=sorted(captures))
    header = json.dumps(meta, separators=(",", ":")).encode() + b"\n"
    require(len(header) <= 32768)
    return header + output


def publish(dest, data):
    temp = tempfile.NamedTemporaryFile(dir=dest, delete=False)
    path = Path(temp.name)
    try:
        with temp as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(path, dest / NAME)
    finally:
        path.unlink(missing_ok=True)


def header(file, now):
    require(os.fstat(file.fileno()).st_size <= MAX_FILE_BYTES)
    raw = file.readline(32769)
    require(len(raw) <= 32768 and raw.endswith(b"\n"))
    meta = decode(raw)
    require(meta["v"] == 1 and type(meta["generated"]) is int)
    if not 0 <= now - meta["generated"] <= MAX_AGE:
        raise FeedError(MISSING)
    for key, info in meta["files"].items():
        require(info["file"] in FILENAMES[key] and info["problem"] in ("", *PROBLEMS))
        require(all(type(info[k]) is int and info[k] >= 0 for k in ("records", "ignored")))
    return meta


def inspect(now):
    try:
        with (ROOT / NAME).open("rb") as file:
            meta = header(file, now)
        return dict(age=(now - meta["generated"]) // SECOND,
                    interfaces=[x for x in meta["interfaces"] if label(x)],
                    captures=[pair for pair in meta["captures"] if len(pair) == 2 and all(label(x) for x in pair)],
                    files=[dict(kind=k, file=v["file"], count=v["records"], ignored=v["ignored"],
                                issue=PROBLEMS.get(v["problem"], "")) for k, v in meta["files"].items()])
    except BAD_ROW + (OSError, AttributeError):
        return dict(error=MISSING, files=[], interfaces=[], captures=[])


def selected(cfg):
    keys = list(cfg.streams())
    bound = {p for ports in cfg.sensor_ports.values() for p in ports}
    native = set(cfg.auth_ports) & bound
    if "auth" in keys and not (set(cfg.auth_ports) - native):
        keys.remove("auth")
    return keys, native


def feed(cfg, now):
    labels = cfg.streams()
    required, native = selected(cfg)
    try:
        stream = (ROOT / NAME).open("rb")
    except OSError:
        raise FeedError(MISSING) from None
    with stream:
        meta = header(stream, now)
        files = meta["files"]
        issues = {}
        for key in required:
            if key not in files:
                issues[key] = "Missing " + " or ".join(FILENAMES[key]) + "."
            elif files[key]["problem"]:
                info = files[key]
                issues[key] = info["file"] + " · " + PROBLEMS[info["problem"]]
        if issues:
            raise FeedError(" ".join(issues.values()) + " Check the selected files in the WAN log folder.", feeds=issues)
        marker, pulses, seen = None, {}, Counter()
        for raw in stream:
            require(len(raw) <= 32768 and raw.endswith(b"\n"))
            kind, at, row = decode(raw)
            require(kind in files and type(at) is int)
            seen[kind] += 1
            if kind == "marker":
                marker = row
                continue
            if kind not in required:
                continue
            if kind == "flow":
                row.setdefault("capture_node", cfg.zeek_node)
                row.setdefault("capture_interface", cfg.zeek_interface)
            elif kind.startswith("sensor_"):
                if row["dport"] not in cfg.sensor_ports[kind.removeprefix("sensor_")]:
                    continue
                if row["kind"] == "login_failed":
                    if row["dport"] not in native:
                        continue
                    kind = "auth"
            elif kind == "auth":
                if row["kind"] == "heartbeat":
                    pulses[at] = pulses.get(at, True) and row["ready"]
                    continue
                if row["dport"] in native or row["dport"] not in cfg.auth_ports:
                    continue
            yield labels[kind], at, row if isinstance(row, str) else json.dumps(row, separators=(",", ":"))
        require(all(seen[key] == info["records"] for key, info in files.items()))
        if "auth" in labels:
            marker = merge_pulses(marker, now, native or "marker" in files, pulses)
            if marker and marker["ts"] <= now:
                yield labels["auth"], marker["ts"], json.dumps(marker)


def main():
    if Perimeter.current().monitor:
        raise SystemExit("Monitoring only. The log folder reader requires a WAN profile.")
    os.umask(0o077)
    previous = None
    while True:
        try:
            data = snapshot(Path("/sources"), time.time_ns())
            publish(ROOT, data)
            message = "Source reader running. Use Inspect source to review file status."
        except Exception:
            publish(ROOT, b"{}\n")
            message = "Source snapshot unavailable. Check storage permissions and file sizes."
        if message != previous:
            print(message, flush=True)
            previous = message
        time.sleep(30)


if __name__ == "__main__":
    main()
