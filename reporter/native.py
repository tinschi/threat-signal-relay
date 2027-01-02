# SPDX-License-Identifier: AGPL-3.0-only
"""Read trusted native files. Keep only the fields used for evidence and diagnostics."""
from datetime import datetime, timezone
import ipaddress
import re

from .config import LABEL, decode, ip, port, require
from .firewalls import filterlog, filterlog_header
from .policy import APPROVED, BAD_ROW, FAST, SECOND, parse_alert, seconds, targets

STAMP = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:?\d\d)")
RFC = re.compile(r"(?:<[0-9]{1,3}>)?1 (\S+) (\S+) filterlog (?:[0-9]+|-) \S+ - (.+)")
PLAIN = re.compile(r"(\S+) (\S+) filterlog(?:\[\d+\])?:\s+(.+)")
FIELDS = ("orig_h", "orig_p", "resp_h", "resp_p")


def timestamp(text):
    match = STAMP.fullmatch(text)
    require(match)
    when = datetime.fromisoformat(match[1] + match[3])
    return int(when.astimezone(timezone.utc).timestamp()) * SECOND + int((match[2] or "").ljust(9, "0"))


def label(value):
    if not isinstance(value, str) or not LABEL.fullmatch(value):
        return ""
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    return ""


def envelope(line):
    row = decode(line)
    require(set(row) == {"time_ns", "line"} and type(row["time_ns"]) is int and isinstance(row["line"], str))
    require("\n" not in row["line"] and "\r" not in row["line"])
    return row["time_ns"], row["line"]


def packet(line, wrapped):
    if wrapped:
        at, body = envelope(line)
    else:
        match = RFC.fullmatch(line) or PLAIN.fullmatch(line)
        require(match)
        at, body = timestamp(match[1]), match[3]
    header = filterlog_header(body)
    require(header)
    if header[1:] != ("match", "block", "in"):
        return at, None
    try:
        p = filterlog(body)
    except BAD_ROW:
        # Non-TCP/UDP, private, incomplete and unsupported packets cannot qualify.
        return at, None
    require(label(p.interface) and re.fullmatch("[A-Za-z.]{0,16}", p.flags))
    # Rebuild a minimal filterlog row with the original protocol, tuple and flags.
    version = p.src.version
    protocol = "tcp" if p.proto == 6 else "udp"
    cols = ["", "", "", "", *header, str(version)]
    cols += ([""] * 6 + [str(p.proto), protocol] if version == 4 else [""] * 3 + [protocol, str(p.proto)])
    cols += ["", str(p.src), str(p.dst), str(p.sport), str(p.dport), "", p.flags]
    return at, ",".join(cols)


def alert(line, wrapped):
    if wrapped:
        at, body = envelope(line)
    else:
        row = decode(line)
        if row.get("event_type") != "alert" or row.get("proto") != "TCP":
            return None, None
        if row.get("direction", "to_server") != "to_server":
            return None, None
        at = timestamp(row["timestamp"])
        item = row["alert"]
        gid, sid, rev, severity = (item[k] for k in ("gid", "signature_id", "rev", "severity"))
        require(all(type(v) is int and 0 <= v < 2**32 for v in (gid, sid, rev, severity)))
        name = item["signature"]
        require(isinstance(name, str) and "\n" not in name and "\r" not in name and len(name) <= 512)
        try:
            src, dst = ip(row["src_ip"]), ip(row["dest_ip"])
            sport, dport = port(row["src_port"]), port(row["dest_port"])
        except BAD_ROW:
            return at, None
        body = (f"[{gid}:{sid}:{rev}] {name} [Classification: Local] [Priority: {severity}] "
                f"{{TCP}} [{src}]:{sport} -> [{dst}]:{dport}")
    try:
        (src, sport, dst, dport), kind, sid = parse_alert(body)
    except BAD_ROW:
        return at, None
    # Retain only the reviewed family, numeric ID and endpoints. The policy checks it again.
    family = "ET SCAN Local" if kind == "scan" else APPROVED[sid]
    priority = FAST.fullmatch(body)[3]
    return at, (f"[1:{sid}:1] {family} [Classification: Local] [Priority: {priority}] "
                f"{{TCP}} [{src}]:{sport} -> [{dst}]:{dport}")


def connection(line):
    row = decode(line)
    at = seconds(row["ts"])
    if row["proto"] != "tcp":
        return at, None
    result = {k: row[k] for k in ("ts", "duration", "uid", "proto", "history", "conn_state", "missed_bytes",
                                   "capture_interface", "capture_node") if k in row}
    nested = row.get("id", {})
    require(isinstance(nested, dict))
    for k in FIELDS:
        for prefix in ("id_", "id."):
            if prefix + k in row:
                result[prefix + k] = row[prefix + k]
    if nested:
        result["id"] = {key: nested[key] for key in FIELDS if key in nested}
    for key, value in result.items():
        if key == "id":
            require(all(type(v) in (str, int) for v in value.values()))
        else:
            require(type(value) in (str, int, float) and len(str(value)) <= 256)
    return at, result


def decode_record(kind, filename, line):
    if kind == "packet":
        return packet(line, filename.endswith(".jsonl"))
    if kind == "alert":
        return alert(line, filename.endswith(".jsonl"))
    if kind == "flow":
        return connection(line)
    require(kind == "wan")
    at, body = envelope(line)
    try:
        targets(body)
    except ValueError:
        body = "WAN_TARGETS_V1 NONE"
    return at, body
