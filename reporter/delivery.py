# SPDX-License-Identifier: AGPL-3.0-only
"""Separate, opt-in transports and a persist-before-send ledger."""
from email.utils import parsedate_to_datetime
import hashlib
import ipaddress
import json
import sqlite3
from urllib.error import HTTPError

from .config import decode, ip, require
from .policy import DAY, ESCALATE, SECOND, WINDOW
from .providers import ABUSE, DSHIELD, DESTINATIONS, utc

BATCH_SIZE = 1000


def ledger(path):
    db = sqlite3.connect(path)
    db.executescript("""
        PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS attempts (
            ip TEXT, at INTEGER, rank INTEGER, state TEXT NOT NULL, PRIMARY KEY (ip, at)
        );
        CREATE TABLE IF NOT EXISTS packets (
            id TEXT PRIMARY KEY, at INTEGER, body TEXT, state TEXT NOT NULL, attempted INTEGER,
            wan_left INTEGER, wan_right INTEGER
        );
        CREATE TABLE IF NOT EXISTS pause (name TEXT PRIMARY KEY, until INTEGER);
        CREATE TABLE IF NOT EXISTS outcomes (name TEXT PRIMARY KEY, at INTEGER, state TEXT, code INTEGER);
        CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT);
        CREATE INDEX IF NOT EXISTS packets_state_time ON packets(state, at);
        CREATE INDEX IF NOT EXISTS attempts_time ON attempts(at);
    """)
    # An interrupted attempt has an unknown outcome. Never resubmit it on restart.
    with db:
        columns = {row[1] for row in db.execute("PRAGMA table_info(packets)")}
        for column in ("wan_left", "wan_right"):
            if column not in columns:
                db.execute("ALTER TABLE packets ADD COLUMN " + column + " INTEGER")
        db.execute("UPDATE attempts SET state='uncertain' WHERE state='pending'")
        db.execute("UPDATE packets SET state='uncertain', body=NULL WHERE state='pending'")
    return db


def check_queue(db, cfg):
    # Keep unsent work on an ordinary restart. Invalidate it on changes to its trust boundary.
    scope = (cfg.dshield, cfg.source, cfg.loki, cfg.firewall_host, cfg.firewall_job, cfg.wan_interface,
             cfg.wan_addresses, cfg.exclusions, cfg.filter_app, cfg.wan_app, cfg.facility)
    if cfg.packet_format != "filterlog":
        scope += (cfg.packet_format,)
    if cfg.source == "folder":
        scope += (cfg.folder_packets,)
    digest = hashlib.sha256(json.dumps(scope).encode()).hexdigest()
    previous = db.execute("SELECT value FROM settings WHERE name='scope'").fetchone()
    if not previous or previous[0] != digest:
        with db:
            db.execute("UPDATE packets SET state='expired', body=NULL WHERE state='queued'")
            db.execute("INSERT OR REPLACE INTO settings VALUES ('scope', ?)", (digest,))


def eligible(db, c, now):
    past = db.execute("SELECT at,rank,state FROM attempts WHERE ip=? AND at>? ORDER BY at DESC",
                      (c.src, now - DAY)).fetchall()
    return not past or (now - past[0][0] >= ESCALATE and
                        all(state == "confirmed" and rank < c.rank for _, rank, state in past))


def hold(db, name, until):
    db.execute("INSERT OR REPLACE INTO pause VALUES (?, ?)", (name, until))


def paused(db, name, now):
    row = db.execute("SELECT until FROM pause WHERE name=?", (name,)).fetchone()
    return bool(row and row[0] > now)


def retry_delay(value, now):
    """Honor both Retry-After formats. Data expires before a delay longer than a day."""
    try:
        text = value.strip()
        if text.isascii() and text.isdecimal():
            return min(int(text), 86400) * SECOND if len(text) <= 10 else DAY
        when = parsedate_to_datetime(text)
        if when.tzinfo is not None:
            return min(DAY, max(0, int(when.timestamp()) * SECOND - now))
    except (AttributeError, ValueError, TypeError, OverflowError, OSError):
        pass
    return 3600 * SECOND


def delivery_status(db, now):
    """Keep only the latest disposition and HTTP code per provider, never the body."""
    snapshot = {}
    for name, at, state, code in db.execute("SELECT name,at,state,code FROM outcomes WHERE at>?", (now - DAY,)):
        if name in DESTINATIONS and state in ("confirmed", "transported", "retry", "failed", "uncertain"):
            snapshot[name] = dict(time=utc(at), state=state, code=code if type(code) is int else 0)
    return snapshot


def transmit(adapter, req, send, now, source=None):
    """The SANS response confirms HTTP transport only. Never log response bodies."""
    try:
        require(req.full_url == adapter.url and req.get_method() == "POST")
        body = send(req, 65536)
        return adapter.result(body, source), 0, 200
    except HTTPError as exc:
        delay = 300 * SECOND
        state = "failed" if 400 <= exc.code < 500 else "uncertain"
        if exc.code in (401, 403, 429):
            value = (exc.headers or {}).get("Retry-After", "")
            delay = max(930 * SECOND, retry_delay(value, now))
            if exc.code in adapter.retry_codes and exc.url == adapter.url:
                state = "retry"
        exc.close()
        return state, delay, exc.code
    except Exception:
        return "uncertain", 300 * SECOND, 0


def packet_id(identity):
    # Keep the original nanoseconds for replay detection. Two real observations
    # can have the same seconds-only SANS representation.
    return hashlib.sha256(json.dumps(identity).encode()).hexdigest()


def process(db, cfg, review, now, secrets, send, *, clock=None):
    """Only trusted, freshly reviewed data reaches this boundary. Preview never queues."""
    reasons = review.reasons
    with db:
        db.execute("DELETE FROM attempts WHERE at<=?", (now - DAY,))
        db.execute("DELETE FROM outcomes WHERE at<=?", (now - DAY,))
        db.execute("DELETE FROM packets WHERE coalesce(attempted,at)<=?", (now - DAY,))
    quota = cfg.daily_limit - db.execute("SELECT count(*) FROM attempts").fetchone()[0]
    active = cfg.abuseipdb == "report"
    ready = []
    for c in review.candidates:
        if cfg.abuseipdb == "off" or not review.fresh or c.src in review.owned:
            continue
        if not eligible(db, c, now):
            reasons["Daily duplicate or escalation cooldown"] += 1
            continue
        if quota <= 0 or paused(db, "abuseipdb", now):
            reasons["AbuseIPDB limit or backoff"] += 1
            continue
        quota -= 1
        ready.append(c)
        if active:
            adapter = DESTINATIONS["abuseipdb"]
            req = adapter.build(c, secrets["abuseipdb"])
            with db:
                db.execute("INSERT INTO attempts VALUES (?, ?, ?, 'pending')", (c.src, now, c.rank))
            state, delay, code = transmit(adapter, req, send, now, c.src)
            with db:
                db.execute("INSERT OR REPLACE INTO outcomes VALUES ('abuseipdb',?,?,?)", (now, state, code))
                db.execute("UPDATE attempts SET state=? WHERE ip=? AND at=?", (state, c.src, now))
                if delay:
                    hold(db, "abuseipdb", now + delay)

    d_ready = 0
    if cfg.dshield != "off" and review.fresh:
        with db:
            for identity, packet in review.packets.items():
                digest = packet_id(identity)
                if db.execute("SELECT 1 FROM packets WHERE id=?", (digest,)).fetchone():
                    continue
                d_ready += 1
                if cfg.dshield == "report":
                    at = identity[0]
                    bounds = (None, None) if cfg.wan_addresses else review.wan.bracket(at)
                    require(bounds and review.wan.accepts_saved(packet["dip"], at, *bounds))
                    db.execute("INSERT INTO packets (id,at,body,state,wan_left,wan_right) VALUES (?,?,?,'queued',?,?)",
                               (digest, at, json.dumps(packet), *bounds))
    if cfg.dshield == "report" and review.fresh and not paused(db, "dshield", now):
        data, ids = [], []
        exclude = [ipaddress.ip_network(s) for s in cfg.exclusions]
        with db:
            rows = db.execute("SELECT id,body,at,wan_left,wan_right FROM packets "
                              "WHERE state='queued' ORDER BY at LIMIT ?", (BATCH_SIZE,)).fetchall()
            for key, raw, at, left, right in rows:
                packet = decode(raw)
                if (packet_id((at, *packet.values())) != key or packet["time"] != at // SECOND or
                        not review.wan.accepts_saved(packet["dip"], at, left, right)):
                    reasons["Missing or conflicting queued WAN evidence"] += 1
                    db.execute("UPDATE packets SET state='excluded', body=NULL WHERE id=?", (key,))
                    continue
                source = ip(packet["sip"])
                if str(source) in review.owned or any(source in net for net in exclude):
                    db.execute("UPDATE packets SET state='excluded', body=NULL WHERE id=?", (key,))
                    continue
                ids.append((key,))
                data.append(packet)
            if data:
                adapter = DESTINATIONS["dshield"]
                req = adapter.build(data, secrets["dshield"])
                db.executemany("UPDATE packets SET state='pending', attempted=?, body=NULL WHERE id=?",
                               [(now, key) for key, in ids])
                hold(db, "dshield", now + WINDOW)
        if data:
            state, delay, code = transmit(adapter, req, send, now)
            received = max(now, clock()) if clock else now
            with db:
                db.execute("INSERT OR REPLACE INTO outcomes VALUES ('dshield',?,?,?)", (received, state, code))
                if state == "retry":
                    # Keep pending rows body-free until the provider has definitively refused the batch.
                    db.executemany("UPDATE packets SET state='queued', body=?, attempted=NULL WHERE id=? AND state='pending'",
                                   [(json.dumps(packet), key) for packet, (key,) in zip(data, ids, strict=True)])
                    reasons["DShield rejected batch, retry queued"] += len(ids)
                else:
                    db.executemany("UPDATE packets SET state=? WHERE id=?", [(state, key) for key, in ids])
                hold(db, "dshield", received + max(WINDOW, delay))
    return ready, d_ready


def totals(db, now):
    abuse = dict(db.execute("SELECT state,count(*) FROM attempts WHERE at>? GROUP BY state", (now - DAY,)))
    sans = dict(db.execute("SELECT state,count(*) FROM packets WHERE coalesce(attempted,at)>? GROUP BY state", (now - DAY,)))
    return dict(confirmed=abuse.get("confirmed", 0), transported=sans.get("transported", 0),
                queued=sans.get("queued", 0), uncertain=sum(d.get("uncertain", 0) for d in (abuse, sans)),
                failed=sum(d.get("failed", 0) for d in (abuse, sans)))
