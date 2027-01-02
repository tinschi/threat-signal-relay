# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only checks on the same inputs and evidence rules used by the worker."""
from collections import Counter
from datetime import datetime, timezone
import ipaddress
import socket
import ssl
import time
from urllib.error import HTTPError, URLError

from .config import INPUT, LABEL, decode, require
from .doctor import pause_code
from .firewalls import DECODERS, filterlog_header
from .inputs import FeedError, file_rows, loki_page, receive, request
from .intelligence import read_context
from .policy import BAD_ROW, HEARTBEAT, SECOND, WAN_GAP, WINDOW, Wan, review

APPLICATIONS = {"filter_app": "packet", "wan_app": "wan", "alert_app": "alert",
                "zeek_app": "flow", "auth_app": "auth"}


def bounded_reader():
    # Keep a slow or very busy backend from monopolizing setup. Never fetch partial results as evidence.
    deadline = time.monotonic() + 40
    calls = 0

    def get(req, limit):
        nonlocal calls
        calls += 1
        left = deadline - time.monotonic()
        if left <= 0 or calls > 200:
            raise FeedError("Loki could not return a complete window in time. Check query load and narrow the feed labels.")
        return request(req, limit, timeout=min(8, left))
    return get


def failure(error, source):
    if isinstance(error, FeedError):
        return str(error)
    if source == "folder":
        return "Cannot read the complete snapshot. Check the sources service and run Inspect source again."
    if source == "files":
        if isinstance(error, FileNotFoundError):
            return "Missing events.jsonl. Place the labelled feed in local/input on the Docker host. Check the read-only mount."
        if isinstance(error, PermissionError):
            return "The worker cannot read events.jsonl. Give UID 10001 read access to the file and search access to its directory."
        return "Cannot read the complete snapshot. Check UTF-8, line lengths and the 50,000 matched record limit."
    if isinstance(error, HTTPError):
        code = error.code
        error.close()
        if code in (401, 403):
            return "Loki denied access. Connect a trusted read-only proxy and check its tenant and access policy."
        if code == 404:
            return "Loki query path missing. Use the base URL without /loki/api/v1/query_range."
        if code == 429:
            return "Loki rate limit reached. Wait before checking again."
        if 300 <= code < 400:
            return "Redirects are disabled. Authorize the final Loki base URL in the terminal."
        return f"Loki returned HTTP {code}. Check the range query endpoint and service logs."
    cause = error.reason if isinstance(error, URLError) else error
    if isinstance(cause, ssl.SSLError):
        return "TLS verification failed. Check the Loki hostname, certificate chain and trust store."
    if isinstance(cause, socket.gaierror):
        return "The Loki name does not resolve from the reporter. Check service names and the Docker network."
    if isinstance(cause, TimeoutError):
        return "Loki did not respond in time. Check routing, query load and the configured endpoint."
    if isinstance(cause, OSError):
        return "Cannot connect to Loki. Check the port and Docker network. Container loopback reaches the container itself."
    return "Incomplete Loki response. Check the query path, returned labels, timestamps and stream limits."


def safe_label(value):
    if not isinstance(value, str) or not LABEL.fullmatch(value):
        return ""
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    return ""


def inventory(source, url, apps, now, directory=INPUT, get=None):
    """Offer labelled matches, never raw lines, IPs or automatic WAN assignments."""
    counts = Counter()
    seen = Counter()
    kinds = {v: APPLICATIONS[k] for k, v in apps.items()}
    lower = now - WINDOW - WAN_GAP

    def observe(labels, stamp, body):
        seen["read"] += 1
        if not lower <= stamp < now:
            seen["future" if stamp >= now else "old"] += 1
            return
        job, host, app, facility = (safe_label(labels.get(k)) for k in ("job", "hostname", "application", "facility"))
        kind = kinds.get(app)
        if not (job and host and kind):
            seen["other"] += 1
            return
        interface = node = ""
        if isinstance(body, str) and kind == "packet":
            header = filterlog_header(body)
            if header and header[1:] == ("match", "block", "in"):
                interface = safe_label(header[0])
        elif isinstance(body, str) and kind == "flow":
            try:
                row = decode(body)
                if isinstance(row, dict):
                    interface = safe_label(row.get("capture_interface"))
                    node = safe_label(row.get("capture_node"))
            except BAD_ROW:
                pass
        key = (kind, job, host, app, facility if kind in ("alert", "wan") else "", interface, node)
        if len(counts) < 128 or key in counts:
            counts[key] += 1

    if source == "files":
        for row in file_rows(directory, now):
            observe(*row)
    else:
        get = get or bounded_reader()
        for app in kinds:
            selector = '{application="' + app + '"}'
            for stream in loki_page(url, selector, lower, now, get, limit=60, direction="backward"):
                require(stream["stream"].get("application") == app)
                for stamp, line, *_ in stream["values"]:
                    observe(stream["stream"], int(stamp), line)
    names = ("kind", "job", "host", "app", "facility", "interface", "node")
    return dict(counts=dict(seen), suggestions=[dict(zip(names, key), count=n) for key, n in counts.most_common(24)])


def quantity(n, singular, plural=None):
    word = singular if n == 1 else plural or singular + "s"
    return f"{n:,} {word}"


def inspect_evidence(trace, result, cfg, now):
    """Produce a bounded, redacted view after the evidence decision."""
    def stamp(seconds):
        return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    def proof(event, kind):
        at, port, sid = event
        if sid:
            label = f"Suricata SID {sid}"
        elif kind == "failed logins":
            label = "Verified login failure"
        else:
            label = next((name + " observation" for name, ports in cfg.sensor_ports.items()
                          if port in ports), "Dedicated decoy")
        return dict(time=stamp(at // SECOND), port=port, label=label)

    cases = {}
    # Show selected and pending evidence first. Retain up to two alternative findings per source.
    for candidate, hold in sorted(trace, key=lambda x: (
            x[1] in ("Below distinct port threshold", "Stronger or more recent evidence selected"),
            -x[0].rank, -x[0].last, x[0].src)):
        if candidate.src not in cases and len(cases) >= 20:
            continue
        rows = cases.setdefault(candidate.src, [])
        if len(rows) < 3:
            rows.append(dict(kind=candidate.kind, reason=hold, categories=candidate.categories,
                             hits=candidate.hits, ports=len(candidate.ports),
                             events=[proof(e, candidate.kind) for e in candidate.proofs]))
    summary, context = read_context(cases, now // SECOND)
    sources = [dict(findings=rows, context=context.get(src, {})) for src, rows in cases.items()]
    packets = [dict(time=stamp(p["time"]), port=int(p["dport"]), version=p["version"],
                    protocol="TCP" if p["proto"] == 6 else "UDP")
               for p in sorted(result.packets.values(), key=lambda p: -p["time"])[:10]]
    return dict(sources=sources, packets=packets, fresh=result.fresh, **summary)


def diagnose(cfg, now, directory=INPUT, get=None, *, explain=False):
    rows = []
    summary = Counter()
    checks = Counter()

    def add(level, title, detail, step=1, *, feeds=(), code=None):
        row = dict(level=level, title=title, detail=detail, step=step)
        if explain and code:
            row["code"] = code
        if explain and feeds:
            row["feeds"] = list(feeds)
        rows.append(row)

    def observe(labels, stamp, line):
        summary["read"] += 1
        if stamp < now - WINDOW - WAN_GAP:
            summary["old"] += 1
            if stamp < 10**17:
                summary["unit"] += 1
        elif stamp >= now:
            summary["future"] += 1
        elif labels.get("job") == cfg.firewall_job:
            summary["job"] += 1
            if labels.get("hostname") == cfg.firewall_host:
                summary["host"] += 1

    try:
        streams = receive(cfg, now, directory, get or bounded_reader(), observe)
    except Exception as exc:
        message = failure(exc, cfg.source)
        add("error", "Input unavailable", message, code=pause_code(message),
            feeds=exc.feeds if isinstance(exc, FeedError) else ())
        return dict(rows=rows)
    matched = sum(map(len, streams.values()))
    if cfg.source == "folder":
        add("pass", "Log folder connected", quantity(summary["read"], "selected record") +
            " read from a fresh snapshot. Only the selected feeds are used.")
        if summary["future"]:
            add("warn", "Clock skew", "Check time synchronization between the source and Docker host.", code="TSR-108")
    elif cfg.source == "files":
        add("pass", "Local input readable", quantity(summary["read"], "complete line") + " read from events.jsonl.")
        if summary["unit"]:
            add("error", "Timestamp units", "time_ns looks too small. Convert the source timestamp to integer UTC nanoseconds.", code="TSR-114")
        elif summary["read"] and summary["future"] == summary["read"]:
            add("error", "Clock ahead", "All input timestamps are in the future. Compare the collector and Docker host clocks in UTC.", code="TSR-108")
        elif summary["read"] and summary["old"] == summary["read"]:
            add("warn", "Stale file", "The newest record is older than 33 minutes. Check the collector and file rotation.", code="TSR-109")
        elif summary["future"]:
            add("warn", "Clock skew", quantity(summary["future"], "future row") + " ignored. Check UTC clock synchronization.", code="TSR-108")
        if summary["read"] > summary["old"] + summary["future"] and not summary["host"]:
            hint = "hostname" if summary["job"] else "job"
            add("warn", "Firewall labels", f"No matching firewall {hint} label. Inspect the source and compare exact spelling and case.", code="TSR-109")
    else:
        add("pass", "Loki queries complete", quantity(len(streams), "configured stream") + " checked through the reporter network.")
    if not matched:
        if not any(row["level"] in ("error", "warn") for row in rows):
            hint = ("Check file updates and event times in the WAN log folder." if cfg.source == "folder"
                    else "Check job, application, hostname and facility.")
            add("warn", "No current matches", hint + " A quiet source can also be empty.", code="TSR-109")
        return dict(rows=rows, counts=dict(records=0, packets=0, abuse=0, waiting=0))
    try:
        trace = [] if explain else None
        result = review(cfg, streams, now, checks=checks, trace=trace)
    except BAD_ROW:
        add("error", "Conflicting evidence", "Check for conflicting Zeek UIDs or reused Cowrie event IDs. Resolve duplicate feeds before continuing.", 3, feeds=("flow", "auth"), code="TSR-113")
        return dict(rows=rows)
    wan = Wan(cfg, streams.get("wan", []), now)
    # One missing prerequisite should not look like several independent sensor faults.
    can_verify = bool(wan.fixed)
    if cfg.wan_addresses:
        add("pass", "Static WAN targets", quantity(len(wan.fixed), "public address", "public addresses") + " accepted. Confirm ownership independently.", 2)
    elif not wan.times:
        hint = ("Check wan.jsonl and the firewall snapshot job." if cfg.source == "folder"
                else "Check the WAN application, hostname and facility.")
        add("warn", "No WAN snapshots", hint + " Send WAN_TARGETS_V1 before and after each event.", 2, code="TSR-201")
    elif not wan.points[wan.times[-1]]:
        add("warn", "Unusable WAN snapshot", "The latest snapshot is empty, invalid or conflicting. Check the publisher and public address format.", 2, code="TSR-201")
    elif not wan.fresh:
        age = (now - wan.times[-1]) // SECOND
        add("warn", "Stale WAN snapshot", f"Newest update is {age} seconds old. Send snapshots at least every {WAN_GAP // SECOND} seconds.", 2, code="TSR-201")
    else:
        pairs = sum(bool(wan.at(t)) for t in wan.times[:-1])
        can_verify = pairs > 0
        if pairs:
            add("pass", "WAN snapshots", quantity(pairs, "stable interval") + " found. Each event still needs matching snapshots on both sides.", 2)
        else:
            add("warn", "No stable WAN interval", "Check for address changes, conflicting values or gaps over 180 seconds. A single snapshot is insufficient.", 2, code="TSR-201")
    if not can_verify:
        rows[-1]["detail"] += " Delivery waits for verified WAN ownership."

    packets = [line for stamp, line in streams.get("packet", []) if stamp >= now - 900 * SECOND]
    if cfg.dshield == "off":
        add("info", "SANS DShield disabled", "The existing off setting will be preserved.")
    elif cfg.source == "folder" and not cfg.folder_packets:
        add("info", "Firewall input excluded", "DShield requires firewall blocks. Select filter.log to include them.")
    elif not packets:
        hint = ("Check filter.log or filterlog.jsonl for inbound blocks" if cfg.source == "folder"
                else "Check the packet application, job and hostname")
        add("warn", "No recent firewall packets", "No filterlog rows in the last 15 minutes. " + hint + " or wait for traffic.", feeds=("packet",), code="TSR-202")
    else:
        header = DECODERS[cfg.packet_format][0]
        valid = [fields for line in packets if (fields := header(line))]
        inbound = [f for f in valid if f[1:] == ("match", "block", "in")]
        count = sum(f[0] == cfg.wan_interface for f in inbound)
        if not valid:
            add("warn", "Unexpected packet format", "Use raw pfSense-compatible filterlog CSV without the syslog envelope.", feeds=("packet",), code="TSR-104")
        elif not inbound:
            add("info", "No inbound blocks", "Firewall records arrived, but none have match, block and in. Keep existing protections in place.", code="TSR-209")
        elif not count:
            add("warn", "WAN interface mismatch", "Inbound blocks use a different interface. Compare the fifth CSV column with the configured WAN interface.", feeds=("packet",), code="TSR-211")
        else:
            add("pass", "Firewall interface", quantity(count, "inbound block") + " matched the selected WAN interface.")
            if can_verify and not result.packets:
                add("warn", "No eligible DShield packets", "Verify WAN ownership, timestamps and exclusions. Non-initial TCP packets and common UDP replies are filtered.", 2, code="TSR-209")

    if cfg.abuseipdb == "off" or not cfg.zeek_host:
        add("info", "AbuseIPDB unavailable", "Zeek is optional for DShield. AbuseIPDB needs an enabled source and verified WAN handshakes.", 3)
    else:
        flows = streams.get("flow", [])
        alerts = streams.get("alert", [])
        selected = 0
        for _, line in flows:
            try:
                row = decode(line)
                if isinstance(row, dict) and row.get("capture_node") == cfg.zeek_node and row.get("capture_interface") == cfg.zeek_interface:
                    selected += 1
            except BAD_ROW:
                continue
        if not flows:
            hint = ("Check conn.log or zeek.jsonl for TCP connections." if cfg.source == "folder"
                    else "Check the Zeek job, application and hostname.")
            add("warn", "No Zeek records", hint + " The reporter looks back 30 minutes.", 3, code="TSR-208")
        elif not selected:
            add("warn", "Zeek capture mismatch", "No conn JSON matches capture_node and capture_interface. Check the trusted WAN sensor and field names.", 3, code="TSR-212")
        elif not checks["handshakes"]:
            add("warn", "No completed handshake", quantity(selected, "matching record") + ". Check TCP history, state, missed bytes and timing. A blocked SYN alone cannot qualify.", 3, code="TSR-204")
        elif not can_verify:
            add("info", "Zeek handshakes observed", quantity(checks["handshakes"], "complete handshake") +
                " found. The reporter still needs WAN evidence for correlation.", 3)
        elif not checks["owned_flows"]:
            add("warn", "No owned Zeek flows", "Handshakes arrived. Check WAN addresses at flow start, exclusions, capture location and the 30-minute window.", 2, code="TSR-201")
        else:
            add("pass", "Zeek WAN handshakes", quantity(checks["owned_flows"], "distinct qualifying connection") + " with matching WAN ownership.", 3)
        if checks["bad_flow_time"]:
            add("warn", "Zeek timestamp mismatch", "Use the Zeek start time (ts) within 1 ms or the completion time. "
                "Intermediate timestamps are rejected.", 3, code="TSR-212")
        if checks["handshakes"]:
            add("info", "Zeek timestamps", f'{checks["start_stamped"]} start-stamped and {checks["end_stamped"]} '
                "completion-stamped records passed the time check.", 3)
        if cfg.source == "folder" and not cfg.folder_alerts:
            add("info" if cfg.dedicated else "warn", "Suricata input excluded",
                "Only dedicated decoys can contribute AbuseIPDB evidence without IDS alerts.", 3, feeds=("alert", "auth"),
                code=None if cfg.dedicated else "TSR-215")
        elif not alerts:
            hint = ("Check eve.json or suricata.jsonl for supported TCP alerts" if cfg.source == "folder"
                    else "Check alert application and facility")
            add("info" if cfg.auth_host else "warn", "No Suricata alerts",
                hint + " or wait for an alert. Dedicated decoy evidence is independent.", 1, feeds=("alert",), code="TSR-210")
        elif not checks["approved_alerts"]:
            add("warn", "No supported alerts", "Check Suricata fast format, signature and priority. Alerts less than ten seconds old wait for the next poll.", 3, feeds=("alert",), code="TSR-213")
        else:
            if checks["correlated"]:
                add("pass", "Exact alert correlation", quantity(checks["correlated"], "alert") + " matched by addresses, ports, direction and time.", 3)
            if checks["ambiguous"]:
                add("warn", "Ambiguous connections", quantity(checks["ambiguous"], "alert") + " with multiple matching connections. Check duplicate Zeek sources.", 3, code="TSR-204")
            if checks["unmatched"]:
                add("warn", "Missing matching flow", quantity(checks["unmatched"], "alert") + " without a match. Compare capture times and pre-NAT tuples. Zeek can log at connection close.", 3, code="TSR-204")
            if checks["awaiting_sensor"]:
                add("warn", "Missing sensor confirmation", "Match each alert to its assigned honeypot and Zeek session.", 3,
                    feeds=tuple("sensor_" + name for name in cfg.sensor_ports), code="TSR-205")
            accounted = sum(checks[k] for k in ("correlated", "ambiguous", "unmatched", "awaiting_sensor"))
            if can_verify and checks["approved_alerts"] > accounted:
                add("warn", "Alert ownership", "Some supported alerts failed the WAN or exclusion checks. Verify addresses at the event time.", 2, code="TSR-201")
        if result.reasons["Below distinct port threshold"]:
            add("info", "Below scan threshold", f"Scan or decoy evidence covered fewer than {cfg.scan_ports} distinct "
                "destination ports for the same source and WAN target. Repeated hits on one port count once.", 3, code="TSR-207")
        if cfg.dedicated:
            add("info", "Dedicated decoys", quantity(len(cfg.dedicated), "TCP port") + " configured. " +
                quantity(checks["decoy_connections"], "verified decoy connection") + " in this window.", 3)
            for name in cfg.sensor_ports:
                if not streams.get("sensor_" + name):
                    add("warn", name + " feed quiet", "No sensor observations matched. Check the collector and assigned TCP ports.", 3, feeds=("sensor_" + name,), code="TSR-205")
            if result.reasons["Unmatched or invalid decoy observations"]:
                add("warn", "Decoy correlation", "Check public ports, peer addresses, timing and duplicate Zeek connections.", 3, feeds=("auth",), code="TSR-205")
        if cfg.auth_host:
            if result.auth_ready:
                add("pass", "Cowrie heartbeat", f"Ready within {HEARTBEAT // SECOND} seconds. " +
                    quantity(checks["matched_logins"], "failed login") + " matched a unique WAN session.", 3)
            else:
                add("warn", "Cowrie heartbeat missing", "Check the service and its five-minute warm-up. Use a fresh v1 "
                    "heartbeat with ready=true. A timestamp on an empty auth.ready file is insufficient. Weak probes wait.", 3, feeds=("auth",), code="TSR-206")
            if result.reasons["Rejected authentication records"] or (can_verify and result.reasons["Unmatched authentication events"]):
                add("warn", "Unusable login evidence", "Check the strict v1 schema, dedicated ports, session start and source port. Never forward credentials.", 3, feeds=("auth",), code="TSR-214")
        else:
            add("info", "Login correlation off", "Dedicated decoy ports can still contribute verified connections.", 3)
    detail = dict(inspector=inspect_evidence(trace, result, cfg, now)) if explain else {}
    return dict(rows=rows, **detail, counts=dict(records=matched, abuse=len(result.candidates),
                                      packets=len(result.packets) if result.fresh else 0,
                                      waiting=result.reasons["Waiting five minutes for stronger evidence"]))
