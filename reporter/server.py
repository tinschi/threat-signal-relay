# SPDX-License-Identifier: AGPL-3.0-only
"""Local console, temporary setup access and single-writer reporter worker."""
from functools import cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import threading
import time

from . import doctor, telemetry
from .config import STATE, PROVIDERS, decode, load, require
from .delivery import check_queue, delivery_status, ledger, process, totals, utc, paused
from .diagnostics import failure
from .inputs import FeedError, receive, request
from .perimeters import Perimeter
from .policy import review, SECOND, HEARTBEAT, WAN_GAP, WINDOW
from .setup import credentials
from .simulation import simulate
from .wizard import Problem, Wizard

ROOT = Path(__file__).resolve().parents[1]
ASSETS = {"/": "reporter/index.html", "/console.css": "reporter/console.css", "/console.js": "reporter/console.js",
          "/src/theme.css": "src/theme.css", "/src/theme.js": "src/theme.js",
          "/test.css": "reporter/test.css", "/test.js": "reporter/test.js",
          "/setup/": "reporter/wizard.html", "/setup/wizard.css": "reporter/wizard.css", "/setup/wizard.js": "reporter/wizard.js",
          "/setup/log-guide.html": "reporter/log-guide.html", "/setup/log-guide.css": "reporter/log-guide.css",
          "/setup/log-guide.js": "reporter/log-guide.js",
          "/tools/": "index.html", "/LICENSE": "LICENSE"}
for filename in ("app.js", "core.js", "demo.js", "geo.js", "map.js", "reports.js", "reportstyle.js",
                 "world.js", "mark.svg", "ui.css", "theme.css", "theme.js"):
    ASSETS["/tools/src/" + filename] = "src/" + filename
MIME = {".html": "text/html", ".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml"}
status = {"state": "starting"}
perimeter = Perimeter.current()
monitoring = {"sources": {}}
wizard = Wizard()
POLL_BUDGET = 60
SLOW_INPUT = "Input exceeded 60 seconds. Check collector load, Loki query latency and duplicate feeds."


@cache
def example():
    return json.dumps(simulate()).encode()


def source_health(latest_times, result, now):
    """Observe the completed poll without changing any reporting decision."""
    states = {}
    for key, latest in latest_times.items():
        if key == "auth":
            if result.last_heartbeat is not None and now - result.last_heartbeat > HEARTBEAT:
                states[key] = "stale"
            elif not result.auth_ready:
                states[key] = "unavailable"
            else:
                states[key] = "current" if result.login_count else "quiet"
        elif key == "wan":
            if latest is not None and now - latest > WAN_GAP:
                states[key] = "stale"
            else:
                states[key] = "current" if result.fresh else "unavailable"
        elif latest is None:
            states[key] = "quiet"
        else:
            window = 900 * SECOND if key == "packet" else WINDOW
            states[key] = "stale" if now - latest > window else "current"
    return states


def evaluate(db, cfg, now, since, streams, keys, send=request, *, clock=None):
    result = review(cfg, streams, now, since)
    abuse, packets = process(db, cfg, result, now, keys, send, clock=clock)
    latest = {k: max((at for at, _ in v), default=None) for k, v in streams.items()}
    return dict(state="running", abuseipdb=cfg.abuseipdb, dshield=cfg.dshield, source=cfg.source,
                wan_ready=result.fresh, dynamic=not cfg.wan_addresses, zeek=bool(cfg.zeek_host), scan_ports=cfg.scan_ports,
                auth_enabled=bool(cfg.auth_host), auth_ready=result.auth_ready,
                abuse_ready=len(abuse), dshield_ready=packets,
                abuse_paused=paused(db, "abuseipdb", now), dshield_paused=paused(db, "dshield", now),
                rows={k: len(v) for k, v in streams.items()}, reasons=dict(result.reasons),
                source_health=source_health(latest, result, now),
                ages={k: (now - at) // SECOND for k, at in latest.items() if at is not None},
                delivery=delivery_status(db, now),
                examples=[dict(kind=c.kind, categories=list(c.categories), hits=c.hits, time=utc(c.last))
                          for c in abuse[:5]])


def read_window(cfg, now, deadline, observations=None):
    """A slow backend must not keep starting new pages after the poll budget expires."""
    def remaining():
        left = deadline - time.monotonic()
        if left <= 0:
            raise FeedError(SLOW_INPUT)
        return left

    def get(req, limit):
        return request(req, limit, timeout=min(20, remaining()))

    def observe(labels, stamp, line):
        remaining()
        if observations is not None and stamp > now + 5 * SECOND:
            observations["future_rows"] += 1

    try:
        streams = receive(cfg, now, get=get, observe=observe)
        remaining()
        return streams
    except Exception as error:
        if time.monotonic() >= deadline:
            raise FeedError(SLOW_INPUT) from None
        raise FeedError(failure(error, cfg.source), feeds=getattr(error, "feeds", ())) from None


def monitor():
    global monitoring
    while True:
        try:
            monitoring = telemetry.collect(int(time.time()), known=monitoring["sources"])
        except Exception:
            monitoring = dict(error=True, sources={key: {"state": "unavailable"} for key in monitoring["sources"]})
        time.sleep(30)


def poll():
    global status
    if perimeter.monitor:
        status = dict(state="monitor", abuseipdb="off", dshield="off", schema="tsr_reporter")
        return
    previous, db, since = None, None, 0
    while True:
        now = time.time_ns()
        deadline = time.monotonic() + POLL_BUDGET
        snapshot = {"state": "setup"}
        reason = "Cannot open the ledger. Check state volume permissions and available space."
        try:
            if db is None:
                db = ledger(STATE / "reporter.sqlite")
            if (STATE / "settings.json").is_file():
                reason = "Cannot load the saved settings. Check the configuration and the reporter version."
                cfg = load()
                if cfg != previous:
                    # Any mode, source or policy change creates a new live boundary.
                    since = now if any(getattr(cfg, p) == "report" for p in PROVIDERS) else 0
                    reason = "Cannot update the delivery queue. Check the state volume and available space."
                    check_queue(db, cfg)
                    previous = cfg
                keys = {}
                for provider in PROVIDERS:
                    if getattr(cfg, provider) == "report":
                        reason = f"Cannot load {provider} credentials. Check the state volume and return this destination to preview."
                        keys[provider] = credentials(provider)
                observations = {"future_rows": 0}
                streams = read_window(cfg, now, deadline, observations) if cfg.abuseipdb != "off" or cfg.dshield != "off" else {}
                reason = "Settings changed during the poll. The worker will reload them."
                require(load() == cfg)
                reason = "The system clock moved backwards. Check clock synchronization."
                elapsed = time.time_ns() - now
                require(elapsed >= 0)
                reason = SLOW_INPUT
                require(elapsed <= POLL_BUDGET * SECOND)

                def checked_send(req, limit):
                    require(load() == cfg and all(credentials(p) == key for p, key in keys.items())
                            and 0 <= time.time_ns() - now <= 90 * SECOND)
                    return request(req, limit)

                reason = "Cannot evaluate this poll. Check for conflicting sensor IDs and ledger errors."
                snapshot = evaluate(db, cfg, now, since, streams, keys, checked_send, clock=time.time_ns)
                snapshot.update(observations)
            else:
                previous = None
            reason = "Cannot read the ledger. Check the state volume and available space."
            snapshot.update(totals(db, now))
        except Exception as error:
            previous = None
            snapshot = {"state": "paused", "reason": str(error) if isinstance(error, FeedError) else reason}
            if isinstance(error, FeedError):
                snapshot["source_health"] = dict.fromkeys(error.feeds or ("input",), "unavailable")
            if db is not None:
                db.close()
                db = None
        snapshot.update(time=utc(now), schema="tsr_reporter")
        status = snapshot
        # Flat counters only. No raw submissions, addresses, dynamic labels or API responses.
        print(json.dumps({k: v for k, v in snapshot.items() if isinstance(v, (int, str))}), flush=True)
        time.sleep(30)


def console_peers():
    """Only trust loopback, the container's host gateway and explicitly named peers."""
    peers = {"127.0.0.1", "::1"}
    if os.environ.get("TSR_BIND") != "all":
        return peers
    try:
        routes = Path("/proc/net/route").read_text(encoding="ascii").splitlines()[1:]
        for line in routes:
            fields = line.split()
            if fields[1] == "00000000" and int(fields[3], 16) & 2:
                addr = ipaddress.IPv4Address(int(fields[2], 16).to_bytes(4, sys.byteorder))
                if not addr.is_unspecified:
                    peers.add(str(addr))
    except (OSError, ValueError, IndexError, OverflowError):
        pass
    for token in os.environ.get("TSR_CONSOLE_PEERS", "").split(","):
        if token.strip():
            peer = ipaddress.ip_address(token.strip())
            require(not peer.is_unspecified and not peer.is_multicast)
            peers.add(str(peer))
    return peers


PEERS = console_peers()


class Handler(BaseHTTPRequestHandler):
    timeout = 8

    def log_message(self, *args):
        pass

    def local_host(self):
        if self.client_address[0] not in PEERS:
            return None
        hosts = self.headers.get_all("Host", [])
        if len(hosts) != 1:
            return None
        match = re.fullmatch(r"(?:127\.0\.0\.1|localhost|\[::1\])(?::([0-9]{1,5}))?", hosts[0], re.I | re.ASCII)
        if not match or (match[1] and not 1 <= int(match[1]) <= 65535):
            return None
        return hosts[0].lower()

    def setup_request(self):
        if perimeter.monitor:
            raise Problem("Monitoring only. Reporter setup is available on WAN profiles.", 403)
        host = self.local_host()
        origins = self.headers.get_all("Origin", [])
        if (not host or origins not in (["http://" + host], ["https://" + host])
                or self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin"):
            raise Problem("Use the local setup page on the Docker host or through a loopback tunnel.", 403)
        if self.headers.get_content_type() != "application/json" or "Transfer-Encoding" in self.headers:
            raise Problem("The wizard requires a JSON request.", 415)
        if len(self.headers.get_all("Content-Length", [])) != 1:
            raise Problem("A single request length is required.")
        length = int(self.headers["Content-Length"])
        if not 0 < length <= 32768:
            raise Problem("Setup request is too large.", 413)
        self.connection.settimeout(8)
        payload = decode(self.rfile.read(length))
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            raise Problem("Open the private setup link from your terminal.", 403)
        return wizard.handle(auth[7:], payload)

    def do_POST(self):
        if self.path != "/setup/api":
            self.send_error(404)
            return
        try:
            result, code = self.setup_request(), 200
        except Problem as exc:
            result, code = {"message": str(exc), "field": exc.field}, exc.status
        except (ValueError, KeyError, TypeError, RecursionError):
            result, code = {"message": "Invalid setup data. Check the configuration and field values."}, 400
        except OSError:
            result, code = {"message": "Settings unavailable. Close other setup sessions and check storage permissions."}, 503
        except Exception:
            result, code = {"message": "Unable to complete setup. Check the local service."}, 500
        self.respond(json.dumps(result).encode(), "application/json", code)

    def do_GET(self):
        if not self.local_host():
            self.respond(b"Use a local loopback address.", "text/plain", 403)
            return
        path = self.path.split("?", 1)[0]
        if perimeter.monitor and path.startswith("/setup/"):
            self.respond(b"Monitoring only. Reporter setup is available on WAN profiles.", "text/plain", 403)
            return
        if path == "/test/examples.json":
            response = example()
            mime = "application/json"
        elif path == "/metrics":
            response = telemetry.metrics(status, monitoring)
            mime = "text/plain; version=0.0.4"
        elif path in ("/status.json", "/health"):
            current = status
            observed = monitoring
            value = dict(current, monitoring=observed, source_health=telemetry.health(current, observed),
                         zone=perimeter.zone, diagnostics=doctor.report(current),
                         profile=perimeter.name) if path == "/status.json" else {"state": current["state"]}
            response = json.dumps(value).encode()
            mime = "application/json"
        elif path in ASSETS:
            asset = ROOT / ASSETS[path]
            response = asset.read_bytes()
            if perimeter.name and path in ("/", "/setup/", "/setup/log-guide.html"):
                for folder in ("input", "sources", "collector"):
                    response = response.replace(("local/" + folder + "/").encode("ascii"),
                                                f"local/{perimeter.name}/{folder}/".encode("ascii"))
                response = response.replace(b"docker compose ", (perimeter.command + " ").encode("ascii"))
            mime = MIME.get(asset.suffix, "text/plain")
        else:
            self.send_error(404)
            return
        self.respond(response, mime)

    def respond(self, response, mime, code=200):
        self.send_response(code)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(response)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(response)


def main():
    os.umask(0o077)
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    # The container uses one writer per volume. Prevent two workers sharing a ledger.
    guard = (STATE / "worker.lock").open("a+b")
    if os.name == "posix":
        import fcntl
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
    else:
        import msvcrt
        msvcrt.locking(guard.fileno(), msvcrt.LK_NBLCK, 1)
    host = "" if os.environ.get("TSR_BIND") == "all" else "127.0.0.1"
    with ThreadingHTTPServer((host, 8787), Handler) as server:
        threading.Thread(target=monitor, daemon=True).start()
        threading.Thread(target=poll, daemon=True).start()
        server.serve_forever()


if __name__ == "__main__":
    main()
