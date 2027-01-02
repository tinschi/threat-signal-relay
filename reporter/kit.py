# SPDX-License-Identifier: AGPL-3.0-only
"""Render a private collector starter kit from a validated wizard draft."""
import base64
import io
import json
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

from .collector import plan
from .folder import FILENAMES, selected
from .perimeters import Perimeter

ALLOY = r'''// Use an append-only, normalized input. Never point this at raw honeypot logs.
loki.source.file "tsr_evidence" {
  targets = [{ __path__ = sys.env("TSR_EVIDENCE_FILE"), job = "tsr-evidence" }]
  forward_to = [loki.process.tsr_evidence.receiver]
}
loki.process "tsr_evidence" {
  stage.json {
    expressions = { job = "labels.job", application = "labels.application", hostname = "labels.hostname", facility = "labels.facility", body = "line" }
  }
  stage.regex {
    expression = `^\{"time_ns":(?P<event_ns>[0-9]{18,19}),`
  }
  stage.timestamp {
    source = "event_ns"
    format = "UnixNs"
  }
  stage.labels {
    values = { job = "", application = "", hostname = "", facility = "" }
  }
  stage.output {
    source = "body"
  }
  forward_to = [loki.write.tsr_evidence.receiver]
}
loki.write "tsr_evidence" {
  endpoint {
    url = sys.env("TSR_LOKI_PUSH_URL")
  }
}
'''

WAN = r'''#!/bin/sh
# Run locally on the trusted BSD firewall. Print one observation to the collector.
set -eu
iface='__IFACE__'
case "$iface" in -*) exit 2 ;; esac
ts=$(date +%s)
addresses=$(ifconfig "$iface" | awk '
    $1 == "inet" { print $2 }
    $1 == "inet6" && $2 ~ /^[23]/ { print $2 }
' | sort -u | paste -sd, -)
printf '{"time_ns":%s000000000,"line":"WAN_TARGETS_V1 %s"}\n' "$ts" "${addresses:-NONE}"
'''


def kit(cfg):
    profile = Perimeter.current()
    root = "local/" + profile.name if profile.name else "local"
    files = {"plan.json": json.dumps(plan(cfg), indent=2, sort_keys=True) + "\n", "tsr-evidence.alloy": ALLOY}
    names = []
    streams = cfg.streams()
    for tag, filename in (("packet", "filterlog"), ("flow", "zeek"), ("alert", "suricata"), ("wan", "wan")):
        if tag in streams:
            names.append(filename + ".jsonl")
    if "wan" in streams:
        files["wan-snapshot.sh"] = WAN.replace("__IFACE__", cfg.wan_interface)
    if "flow" in streams:
        names.extend(name + ".jsonl" for name in cfg.sensor_ports)
    if "auth" in streams:
        native = {p for ports in cfg.sensor_ports.values() for p in ports}
        if set(cfg.auth_ports) - native:
            names.append("auth.jsonl")
        files["cowrie-health.py"] = Path(__file__).with_name("cowrie_health.py").read_text(encoding="utf-8")
        names.append("auth.ready (v1 heartbeat from the trusted supervisor, see docs/collector.md)")
    files["START.md"] = (
        "# Private collector kit\n\n"
        "Review the labels and WAN interface in plan.json. Keep this directory private.\n"
        f"Use the reporter guide in docs/collector.md. Put plan.json and trusted snapshots in {root}/collector.\n"
        "Choose Local file for the bundled collector. The Alloy configuration is optional for existing append-only pipelines.\n\n"
        "## Required inputs for this draft\n\n" + "".join("- " + name + "\n" for name in names) +
        "\nStart the isolated local collector and reporter from the project directory.\n\n"
        f"```sh\n{profile.command} -f compose.yaml -f compose.collector.yaml up -d --build\n```\n"
    )
    if cfg.source == "folder":
        files.pop("plan.json")
        files.pop("tsr-evidence.alloy")
        keys, login_ports = selected(cfg)
        if "auth" in streams and login_ports:
            keys.append("marker")
        files["START.md"] = (
            "# Private log folder\n\n"
            f"Place these files from one trusted WAN in {root}/sources on the Docker host.\n\n" +
            "".join("- " + " or ".join(FILENAMES[k]) + "\n" for k in keys) +
            "\nUse one filename per feed. Keep this folder private. See docs/sources.md for supported formats.\n\n"
            f"```sh\n{profile.command} --profile sources up -d --build\n```\n"
            "Choose Log folder in setup and verify your WAN before saving a preview.\n")
    if "auth" in streams:
        files["START.md"] += (
            "\n## Cowrie health\n\n"
            "Run cowrie-health.py on the Cowrie systemd host with --log and --output-dir. "
            "Transport the resulting auth.ready JSON privately, preserving its embedded timestamp. "
            "For a sanitized-only feed you can supply v1 heartbeats in auth.jsonl instead. "
            "See docs/collector.md for warm-up and multi-feed requirements.\n"
        )
    out = io.BytesIO()
    with ZipFile(out, "w", compression=ZIP_DEFLATED) as z:
        for name, value in files.items():
            z.writestr(name, value)
    return dict(archive=base64.b64encode(out.getvalue()).decode())
