# SPDX-License-Identifier: AGPL-3.0-only
"""Optional context. Only an explicit operator command may contact an external service."""
import argparse
from contextlib import closing
import csv
from getpass import GetPassWarning, getpass
import hashlib
import ipaddress
import io
import os
from pathlib import Path
import re
import sqlite3
import sys
import time
import warnings
from urllib.parse import urlencode
from urllib.request import Request

from .config import decode, ip, require
from .fileio import regular
from .inputs import request

ROOT = Path(os.environ.get("TSR_INTEL", "local/intel"))
CONTEXT = Path(os.environ.get("TSR_CONTEXT", "local/context"))
CHECK = "https://api.abuseipdb.com/api/v2/check"
INFOCON = "https://isc.sans.edu/infocon.txt"
AGENT = "ThreatSignalRelay (+https://github.com/tinschi/threat-signal-relay)"
LEVELS = ("green", "yellow", "orange", "red")
TTL = 86400
INFO_TTL = 3600


def cache(root):
    root.mkdir(mode=0o700, exist_ok=True, parents=True)
    db = sqlite3.connect(root / "context.db", timeout=2)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS reputation (
            digest TEXT PRIMARY KEY, at INTEGER, score INTEGER, country TEXT);
        CREATE TABLE IF NOT EXISTS isc (id INTEGER PRIMARY KEY, at INTEGER, level TEXT);
        CREATE TABLE IF NOT EXISTS networks (
            family INTEGER, bits INTEGER, network BLOB, asn INTEGER, organization TEXT,
            PRIMARY KEY (family, bits, network)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS prefixes (family INTEGER, bits INTEGER, PRIMARY KEY (family, bits));
    """)
    return db


def digest(address):
    return hashlib.sha256(address.packed).hexdigest()


def prompt_key():
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        return getpass("AbuseIPDB API key (hidden): ").strip()


def reputation(db, address, now, ask, get=request):
    address = ip(address)
    key = digest(address)
    row = db.execute("SELECT score, country FROM reputation WHERE digest=? AND at>? AND at<=?",
                     (key, now - TTL, now)).fetchone()
    if row:
        return (*row, True)
    secret = ask()
    require(isinstance(secret, str) and re.fullmatch(r"[a-zA-Z0-9._-]{8,256}", secret))
    url = CHECK + "?" + urlencode(dict(ipAddress=str(address), maxAgeInDays=30))
    req = Request(url, headers={"Accept": "application/json", "Key": secret, "User-Agent": AGENT})
    result = decode(get(req, 32768))["data"]
    require(ip(result["ipAddress"]) == address)
    score = result["abuseConfidenceScore"]
    require(type(score) is int and 0 <= score <= 100)
    country = result.get("countryCode") or ""
    require(isinstance(country, str) and re.fullmatch(r"(?:[A-Z]{2})?", country))
    with db:
        db.execute("DELETE FROM reputation WHERE at<=? OR at>?", (now - TTL, now))
        db.execute("INSERT OR REPLACE INTO reputation VALUES(?,?,?,?)", (key, now, score, country))
        db.execute("DELETE FROM reputation WHERE rowid IN (SELECT rowid FROM reputation ORDER BY at DESC LIMIT -1 OFFSET 10000)")
    return score, country, False


def infocon(db, now, get=request):
    row = db.execute("SELECT level FROM isc WHERE id=1 AND at>? AND at<=?", (now - INFO_TTL, now)).fetchone()
    if row:
        return row[0]
    level = get(Request(INFOCON, headers={"User-Agent": AGENT}), 128).decode("ascii").strip().lower()
    require(level in LEVELS)
    with db:
        db.execute("INSERT OR REPLACE INTO isc VALUES(1,?,?)", (now, level))
    return level


def import_asn(db, source):
    """Replace the entire prefix set atomically. Accept either family or both."""
    count = 0
    with db:
        db.execute("DELETE FROM networks")
        db.execute("DELETE FROM prefixes")
        for family in (4, 6):
            path = source / f"GeoLite2-ASN-Blocks-IPv{family}.csv"
            if not path.is_file():
                continue
            before = count
            with io.TextIOWrapper(regular(path), encoding="utf-8-sig", newline="") as file:
                for row in csv.DictReader(file):
                    network = ipaddress.ip_network(row["network"])
                    asn = int(row["autonomous_system_number"])
                    org = row["autonomous_system_organization"].strip()
                    require(network.version == family and 0 < asn < 2**32 and len(org) <= 512)
                    org = "".join(c for c in org if c.isprintable())[:100]
                    db.execute("INSERT INTO networks VALUES(?,?,?,?,?)",
                               (family, network.prefixlen, network.network_address.packed, asn, org))
                    count += 1
            require(count > before)
        require(count)
        db.execute("INSERT INTO prefixes SELECT DISTINCT family,bits FROM networks")
    return count


def network_context(db, address):
    width = 32 if address.version == 4 else 128
    query = "SELECT bits FROM prefixes WHERE family=? ORDER BY bits DESC"
    for bits, in db.execute(query, (address.version,)):
        require(type(bits) is int and 0 <= bits <= width)
        shift = width - bits
        base = (int(address) >> shift << shift).to_bytes(width // 8, "big")
        row = db.execute("SELECT asn,organization FROM networks WHERE family=? AND bits=? AND network=?",
                         (address.version, bits, base)).fetchone()
        if row:
            return dict(asn=row[0], organization=row[1])
    return {}


def read_context(sources, now, root=ROOT):
    """Read the private cache only. A missing, locked or corrupt cache cannot block review."""
    path = root / "context.db"
    try:
        if not path.is_file():
            return {}, {}
        uri = path.resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=0.1)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.set_progress_handler(lambda: 1, 200000)
            summary, details = {}, {}
            row = db.execute("SELECT level,at FROM isc WHERE id=1").fetchone()
            if row and row[0] in LEVELS and 0 <= now - row[1] < INFO_TTL:
                summary["infocon"] = row[0]
            for source in sources:
                address = ip(source)
                details[source] = network_context(db, address)
                row = db.execute("SELECT at,score,country FROM reputation WHERE digest=?", (digest(address),)).fetchone()
                if row and 0 <= now - row[0] < TTL and type(row[1]) is int and 0 <= row[1] <= 100:
                    details[source].update(score=row[1], country=row[2], age=now - row[0])
            return summary, details
    except (OSError, sqlite3.Error, TypeError, ValueError, OverflowError):
        return {"unavailable": True}, {}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["reputation", "infocon", "import-asn", "clear"])
    args = parser.parse_args()
    os.umask(0o077)
    now = int(time.time())
    with closing(cache(ROOT)) as db:
        if args.command == "reputation":
            print("A cache miss sends the entered public IP to AbuseIPDB for a read-only check.")
            address = input("Public source IP: ").strip()
            score, country, hit = reputation(db, address, now, prompt_key)
            print(f"{'Cached' if hit else 'Retrieved'} · confidence {score}/100 · {country or 'country unknown'}")
        elif args.command == "infocon":
            print("ISC Global INFOCon · " + infocon(db, now).upper())
        elif args.command == "import-asn":
            print(f"Imported {import_asn(db, CONTEXT):,} ASN prefixes.")
        else:
            with db:
                db.execute("DELETE FROM reputation")
                db.execute("DELETE FROM isc")
            print("Cleared cached API results. Local ASN data retained.")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        sys.exit("Context update cancelled.")
    except Exception:
        sys.exit("Context update failed. Check the input, volume permissions or provider access. No automatic retry.")
