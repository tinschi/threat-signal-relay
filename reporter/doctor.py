# SPDX-License-Identifier: AGPL-3.0-only
"""Read the local worker's last poll. No log access, configuration writes or provider calls."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import time
from urllib.request import Request

from .transport import request

VERSION = (Path(__file__).resolve().parents[1] / "VERSION").read_text(encoding="ascii").strip()
SCHEMA = "tsr.doctor.v1"
# Only these locally defined strings can enter the support report.
CHECKS = {
    "TSR-001": ("error", "Reporter unavailable", "Check the Compose project and reporter service, then retry.", "doctor"),
    "TSR-002": ("info", "Setup required", "Connect one trusted feed, run setup checks and save preview.", "start"),
    "TSR-003": ("info", "Starting", "Allow one poll, then check again.", "doctor"),
    "TSR-004": ("error", "Poll is stale", "Check the reporter clock, process and input latency.", "doctor"),
    "TSR-005": ("info", "Monitoring only", "Use a separate WAN profile for reporting.", "checks"),
    "TSR-006": ("error", "Worker paused", "Check the local status message and storage before retrying.", "doctor"),
    "TSR-007": ("error", "State unavailable", "Check free space and state volume permissions. Preserve the ledger.", "doctor"),
    "TSR-008": ("error", "Settings unavailable", "Verify the installed version and configuration. Keep delivery paused.", "doctor"),
    "TSR-101": ("error", "Folder snapshot unavailable", "Check the sources service and selected filenames. Allow 30 seconds.", "folder"),
    "TSR-102": ("error", "Input missing", "Check the active profile and input mount. Confirm the selected file exists.", "files"),
    "TSR-103": ("error", "Input unreadable", "Verify directory traversal and file read access for UID 10001 after rotation.", "checks"),
    "TSR-104": ("error", "Invalid input", "Inspect the source locally. Check timestamps, line endings and field layout.", "checks"),
    "TSR-105": ("error", "Input limit reached", "Remove duplicate feeds and preserve the complete observation window.", "checks"),
    "TSR-106": ("error", "Read deadline exceeded", "Check storage or Loki latency. A partial window is discarded.", "checks"),
    "TSR-107": ("error", "Collector snapshot unavailable", "Check the collector override, matching versions and shared volume.", "files"),
    "TSR-108": ("warning", "Clock mismatch", "Compare UTC time on the exporter, sensors and Docker host.", "checks"),
    "TSR-109": ("warning", "No current matches", "Check the selected feed, rotation, timestamps and exact labels.", "checks"),
    "TSR-110": ("error", "Loki unavailable", "Check the base URL, DNS, network and TLS from the reporter.", "loki"),
    "TSR-111": ("error", "Loki access denied", "Check the read-only proxy and tenant. Keep credentials out of the URL.", "loki"),
    "TSR-112": ("error", "Loki throttled", "Wait for recovery and scope the selectors to the intended feeds.", "loki"),
    "TSR-113": ("error", "Conflicting evidence", "Check duplicate feeds and conflicting sensor event identifiers.", "checks"),
    "TSR-114": ("error", "Timestamp units", "Use the original UTC timestamp in integer nanoseconds.", "files"),
    "TSR-115": ("error", "Duplicate input", "Choose a single supported filename for each source in this folder.", "folder"),
    "TSR-116": ("error", "Firewall log format", "Preserve the filterlog CSV and the original timestamp with year and zone.", "firewall"),
    "TSR-201": ("warning", "WAN evidence missing", "Check snapshots around the event and the latest update. Preserve ownership checks.", "wan"),
    "TSR-202": ("info", "DShield input quiet", "Check WAN block logging, routing and labels. A quiet window can be normal.", "firewall"),
    "TSR-203": ("warning", "Zeek not configured", "Connect a trusted WAN capture for AbuseIPDB. DShield works independently.", "zeek"),
    "TSR-204": ("info", "No unique handshake", "Check capture location, timing and duplicate feeds. A blocked SYN alone cannot qualify.", "zeek"),
    "TSR-205": ("warning", "Decoy evidence missing", "Match the assigned sensor to the exact Zeek session on the public port.", "honeypots"),
    "TSR-206": ("warning", "Login feed not ready", "Check the heartbeat and allow five minutes after an outage.", "honeypots"),
    "TSR-207": ("info", "Evidence held", "Wait for stronger evidence. Keep the port threshold and five-minute hold intact.", "checks"),
    "TSR-208": ("info", "Zeek input quiet", "Check capture visibility and labels. Allow connections time to close.", "zeek"),
    "TSR-209": ("info", "Firewall packets excluded", "Check the WAN interface, direction and eligibility of blocked traffic.", "firewall"),
    "TSR-210": ("info", "Suricata input quiet", "Check alert export and labels. A quiet period can be normal.", "suricata"),
    "TSR-211": ("warning", "WAN interface mismatch", "Verify the device in the fifth filterlog column against the WAN interface.", "firewall"),
    "TSR-212": ("warning", "Capture mismatch", "Verify the Zeek capture node, interface and timestamp convention.", "zeek"),
    "TSR-213": ("warning", "No supported alerts", "Check the selected Suricata feed, format, priority and timing.", "suricata"),
    "TSR-214": ("warning", "Unusable login evidence", "Check the v1 feed, ports and session start. Keep credentials private.", "honeypots"),
    "TSR-215": ("warning", "No alert or decoy source", "Select Suricata or verify dedicated decoy ports to use AbuseIPDB.", "suricata"),
    "TSR-301": ("error", "Provider credentials or access", "Verify account access locally. Never share keys or setup links.", "doctor"),
    "TSR-302": ("warning", "Provider rate limit", "Respect the retry interval. Do not start another reporter.", "doctor"),
    "TSR-303": ("warning", "Delivery uncertain", "Check provider history. Do not replay a submission or clear the ledger.", "doctor"),
    "TSR-304": ("warning", "Delivery failed", "Review the last provider outcome locally. Preserve the ledger.", "doctor"),
    "TSR-305": ("warning", "Queue evidence missing", "Review the event-time WAN history. Do not resubmit excluded packets.", "wan"),
}
PAUSES = (
    (("Cannot open the ledger", "Cannot read the ledger", "Cannot update the delivery queue"), "TSR-007"),
    (("Cannot load the saved settings",), "TSR-008"),
    (("Cannot load abuseipdb credentials", "Cannot load dshield credentials"), "TSR-301"),
    (("No fresh folder snapshot",), "TSR-101"),
    (("No fresh collector snapshot",), "TSR-107"),
    (("Missing ",), "TSR-102"),
    (("The worker cannot read",), "TSR-103"),
    (("More than 50,000", "Matched message bodies", "The input exceeds", "Input exceeds"), "TSR-105"),
    (("Input exceeded", "Loki did not respond", "Loki could not return"), "TSR-106"),
    (("The system clock",), "TSR-108"),
    (("Loki denied",), "TSR-111"),
    (("Loki rate limit",), "TSR-112"),
    (("Loki ", "TLS verification", "Cannot connect to Loki", "Incomplete Loki", "Redirects are disabled"), "TSR-110"),
    (("Line ", "Invalid message", "Cannot read the complete snapshot"), "TSR-104"),
)


def finding(code, provider=None):
    level, title, action, guide = CHECKS[code]
    row = dict(code=code, level=level, title=title, action=action, guide=guide)
    if provider:
        row["provider"] = provider
    return row


def pause_code(why):
    # Folder reader errors start with the affected file's name. Do not copy it.
    if " · " in why and not why.startswith("Missing "):
        detail = why.split(" · ", 1)[1]
        for prefix, code in (("Multiple names", "TSR-115"), ("Use a readable", "TSR-103"),
                             ("Use RFC 5424", "TSR-116"), ("Supply a fresh", "TSR-206"),
                             ("Event time ahead", "TSR-108"), ("Input exceeds", "TSR-105"),
                             ("Incomplete line", "TSR-104"), ("Invalid format", "TSR-104")):
            if detail.startswith(prefix):
                return code
    return next((code for prefixes, code in PAUSES if why.startswith(prefixes)), "TSR-006")


def draft_report(source, rows):
    """Keep setup details, receipts and evidence out of the copyable draft."""
    issues = {}
    for row in rows:
        code = row.get("code")
        if code in CHECKS:
            item = finding(code)
            item["level"] = {"error": "error", "warn": "warning", "info": "info"}.get(row.get("level"), item["level"])
            issues.setdefault(code, item)
    data = dict(schema=SCHEMA, version=VERSION, state="draft", findings=list(issues.values()))
    if source in ("files", "folder", "loki"):
        data["input"] = source
    return data


def report(status, now=None):
    """Allowlist the output. Never forward a reason, exception, label or profile name."""
    now = time.time() if now is None else now
    state = status.get("state")
    if state not in ("setup", "starting", "running", "paused", "monitor"):
        state = "unavailable"
    issues = []
    result = dict(schema=SCHEMA, version=VERSION, state=state, findings=issues)
    if state in ("setup", "starting", "monitor", "unavailable"):
        code = {"setup": "TSR-002", "starting": "TSR-003", "monitor": "TSR-005", "unavailable": "TSR-001"}[state]
        issues.append(finding(code))
        return result
    try:
        age = now - datetime.fromisoformat(status["time"]).timestamp()
        if age > 150 or age < -5:
            issues.append(finding("TSR-004"))
    except (ValueError, KeyError, TypeError, OverflowError, OSError):
        issues.append(finding("TSR-004"))
    if state == "paused":
        why = str(status.get("reason", ""))
        issues.append(finding(pause_code(why)))
        return result
    if status.get("source") in ("files", "folder", "loki"):
        result["input"] = status["source"]
    for provider in ("abuseipdb", "dshield"):
        if status.get(provider) in ("preview", "report", "off"):
            result[provider] = status[provider]
        delivery = status.get("delivery", {}).get(provider, {})
        if delivery.get("state") in ("uncertain", "retry", "failed"):
            http = delivery.get("code")
            code = ("TSR-301" if http in (401, 403) else "TSR-302" if http == 429 else
                    "TSR-303" if delivery["state"] == "uncertain" else "TSR-304")
            issues.append(finding(code, provider))
    rows = status.get("rows", {})
    reasons = status.get("reasons", {})

    def check(code, condition):
        if condition:
            issues.append(finding(code))

    check("TSR-108", status.get("future_rows"))
    check("TSR-201", not status.get("wan_ready") and any(result.get(p) in ("report", "preview")
                                                        for p in ("abuseipdb", "dshield")))
    check("TSR-202", rows.get("packet") == 0)
    check("TSR-203", result.get("abuseipdb") in ("report", "preview") and not status.get("zeek"))
    check("TSR-204", reasons.get("No unique Zeek WAN handshake"))
    check("TSR-205", reasons.get("Awaiting matching decoy observation") or reasons.get("Unmatched or invalid decoy observations"))
    check("TSR-206", status.get("auth_enabled") and not status.get("auth_ready"))
    check("TSR-207", reasons.get("Below distinct port threshold") or reasons.get("Waiting five minutes for stronger evidence"))
    check("TSR-208", rows.get("flow") == 0)
    check("TSR-209", reasons.get("Excluded firewall packets") and not status.get("dshield_ready"))
    check("TSR-210", rows.get("alert") == 0)
    check("TSR-305", reasons.get("Missing or conflicting queued WAN evidence"))
    return result


def main(args=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print the support report as JSON")
    parser.add_argument("--catalog", action="store_true", help="print all known codes as JSON without contacting the worker")
    options = parser.parse_args(args)
    if options.catalog:
        print(json.dumps(dict(schema=SCHEMA, version=VERSION, checks=[finding(code) for code in CHECKS]), indent=2))
        return 0
    try:
        status = json.loads(request(Request("http://127.0.0.1:8787/status.json"), 256 * 1024, timeout=5))
        if status.get("schema") != "tsr_reporter":
            raise ValueError("Unexpected status format")
        data = report(status)
    except Exception:
        data = report({})
    if options.json:
        print(json.dumps(data, indent=2))
    else:
        print("ThreatSignalRelay", VERSION, "·", data["state"])
        for row in data["findings"]:
            label = row["provider"] + " · " if "provider" in row else ""
            print(row["code"], row["level"].upper(), label + row["title"])
            print("  " + row["action"])
        if not data["findings"]:
            print("No known issue in the latest poll. Provider acceptance is unverified.")
    if data["state"] == "unavailable":
        return 2
    return int(any(row["level"] in ("error", "warning") for row in data["findings"]))


if __name__ == "__main__":
    raise SystemExit(main())
