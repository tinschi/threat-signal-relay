# SPDX-License-Identifier: AGPL-3.0-only
"""Allowlisted metadata from locally owned decoys. Never copy session contents."""
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import json

from .config import ip, port, require
from .policy import BAD_ROW, SECOND, WINDOW, seconds


def stamp(value):
    if isinstance(value, (int, float)):
        return seconds(value)
    require(isinstance(value, str) and len(value) <= 48)
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(Decimal(str(dt.timestamp())) * SECOND)


def fields(kind, row):
    """Return original UTC time, remote peer, source port and dedicated target port."""
    require(isinstance(row, dict))
    if kind == "cowrie":
        require(row["eventid"] in ("cowrie.session.connect", "cowrie.login.failed"))
        return row["timestamp"], row["src_ip"], row["src_port"], row["dst_port"]
    if kind == "opencanary":
        require(row["logtype"] in (2000, 3000, 3001, 4000, 4001, 4002, 6001, 6002, 7001, 8001, 9001, 9002))
        return row["utc_time"], row["src_host"], row["src_port"], row["dst_port"]
    if kind == "heralding":
        require(row["protocol"].lower() in ("ssh", "telnet", "ftp", "http", "https", "imap", "pop3", "smtp", "rdp", "vnc"))
        return row["timestamp"], row["source_ip"], row["source_port"], row["destination_port"]
    if kind == "dionaea":
        conn = row["connection"]
        require(conn["transport"].lower() == "tcp" and conn["type"] in ("accept", "accepted"))
        return row["timestamp"], conn["remote"]["address"], conn["remote"]["port"], conn["local"]["port"]
    if kind == "conpot":
        require(row["data_type"].lower() in ("modbus", "http", "s7comm", "s7", "bacnet-tcp", "kamstrup_management", "ipmi-tcp", "iec104"))
        return row["timestamp"], row["src_ip"], row["src_port"], row["dst_port"]
    require(kind == "tpot")
    if "_source" in row:
        row = row["_source"]
    require(row["type"].lower() in ("cowrie", "heralding", "dionaea", "conpot", "opencanary", "endlessh",
                                    "elasticpot", "mailoney", "redishoneypot", "tanner", "rdphoneypot"))
    require(str(row.get("transport", "tcp")).lower() == "tcp" and row.get("protocol") not in ("udp", "UDP"))
    return row["@timestamp"], row["src_ip"], row["src_port"], row["dest_port"]


def normalize(kind, records, assigned, now, login_ports=()):
    """Translate a bounded rolling snapshot. Authentication requires explicit failure and session start."""
    observations, sessions, failures = set(), {}, set()
    skipped = 0
    for raw in records:
        try:
            when, host, sport, dport = fields(kind, raw)
            at, peer, sport, dport = stamp(when), str(ip(host)), port(sport), port(dport)
            if dport not in assigned or not now - WINDOW <= at < now:
                continue
            row = raw.get("_source", raw) if kind == "tpot" else raw
            cowrie = kind == "cowrie" or (kind == "tpot" and row["type"].lower() == "cowrie")
            if cowrie:
                require(row["eventid"] in ("cowrie.session.connect", "cowrie.login.failed"))
            if not cowrie or row["eventid"] == "cowrie.session.connect":
                observations.add((at, peer, sport, dport))
            if not cowrie or dport not in login_ports:
                continue
            session = row["session"]
            require(isinstance(session, str) and 1 <= len(session) <= 128)
            protocol = {22: "ssh", 23: "telnet"}[dport]
            require(row.get("protocol", protocol).lower() == protocol)
            key = (peer, sport, dport, session)
            if row["eventid"] == "cowrie.session.connect":
                sessions[key] = at if sessions.get(key, at) == at else None
            else:
                failures.add((key, at))
        except BAD_ROW + (OverflowError, OSError, AttributeError):
            skipped += 1
    events = [(at, dict(v=1, kind="observation", ts=at, ip=host, sport=sp, dport=dp))
              for at, host, sp, dp in sorted(observations)]
    auth = []
    for (peer, sport, dport, session), at in sorted(failures):
        start = sessions.get((peer, sport, dport, session))
        if not start or not start <= at <= start + 3600 * SECOND:
            skipped += 1
            continue
        identity = hashlib.sha256(json.dumps([peer, sport, dport, start, at]).encode()).hexdigest()
        auth.append((at, dict(v=1, ts=at, kind="login_failed", id=identity, session_start=start,
                              ip=peer, sport=sport, dport=dport)))
    return events, auth, skipped
