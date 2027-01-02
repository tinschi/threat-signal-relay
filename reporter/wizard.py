# SPDX-License-Identifier: AGPL-3.0-only
"""Terminal-authorized setup. No delivery functions or access to provider credentials."""
from dataclasses import asdict, fields
import hashlib
import hmac
import ipaddress
import re
import secrets
from threading import Lock
import time

from . import doctor, folder, setup
from .config import LABEL, PROVIDERS, SENSORS, Settings, decode, ip, load
from .diagnostics import APPLICATIONS, diagnose, failure, inventory
from .fileio import read_small
from .kit import kit
from .perimeters import Perimeter
from .simulation import simulate

LABELS = {f.name for f in fields(Settings) if f.name.endswith(("_host", "_job", "_app", "_interface", "_node"))}
LABELS.add("facility")
EDITABLE = LABELS | {"source", "wan_addresses", "exclusions", "decoy_ports", "scan_ports", "daily_limit",
                     "dynamic", "zeek", "cowrie", "sensor_ports", "auth_ports", "folder_packets", "folder_alerts"}


class Problem(Exception):
    def __init__(self, message, status=400, field=None):
        super().__init__(message)
        self.status = status
        self.field = field


def authorize(code):
    invalid = Problem("Setup access expired or invalid. Run the web setup command again.", 403)
    if not re.fullmatch(r"[a-zA-Z0-9_-]{32}", code):
        raise invalid
    try:
        ticket = decode(read_small(setup.STATE / setup.ACCESS, 8192))
    except FileNotFoundError:
        raise invalid from None
    if not hmac.compare_digest(ticket["digest"], hashlib.sha256(code.encode()).hexdigest()):
        raise invalid
    if ticket["expires"] <= time.time():
        raise invalid
    if ticket["revision"] != setup.revision():
        raise Problem("Configuration changed. Request a new link to reload current settings.", 409)
    return ticket


def current(ticket):
    return load() if ticket["revision"] != "empty" else None


def locked(cfg):
    return bool(cfg and any(getattr(cfg, p) == "report" for p in PROVIDERS))


def initial(ticket, old):
    defaults = asdict(old) if old else {f.name: f.default for f in fields(Settings)}
    if not old:
        defaults["sensor_ports"] = {}
    discovery = None
    if not ticket["loki"] and (not old or old.source == "folder"):
        discovery = folder.inspect(time.time_ns())
        if not old and not discovery.get("error"):
            defaults["source"] = "folder"
    if not ticket["loki"] and defaults["source"] != "folder":
        defaults["source"] = "files"
    elif ticket["loki"] and (not old or old.loki != ticket["loki"]):
        defaults["source"] = "loki"
    values = {k: list(v) if isinstance(v, tuple) else v for k, v in defaults.items() if k in EDITABLE}
    values.update(dynamic=not defaults["wan_addresses"], zeek=bool(defaults["zeek_host"]),
                  cowrie=bool(defaults["auth_host"]))
    profile = Perimeter.current()
    return dict(values=values, loki=ticket["loki"], profile=profile.name, fresh_setup=old is None,
                folder=discovery, folder_command=profile.command + " --profile sources up -d --build",
                locked=locked(old), remaining=ticket["expires"] - int(time.time()),
                off=[p for p in PROVIDERS if defaults[p] == "off"])


def validate_input(data, ticket):
    if not isinstance(data, dict) or set(data) - EDITABLE:
        raise Problem("Unexpected fields. Reload the wizard.")
    source = data.get("source")
    if source not in ("loki", "files", "folder") or (source == "loki" and not ticket["loki"]):
        raise Problem("Choose a local source or authorize Loki in the terminal.", field="source")
    apps = {}
    for key in APPLICATIONS:
        value = getattr(Settings, key) if source == "folder" else data.get(key)
        if not isinstance(value, str) or not LABEL.fullmatch(value):
            raise Problem("Enter a valid application label.", field=key)
        if value in apps.values():
            raise Problem("Use a distinct application label for each stream.", field=key)
        apps[key] = value
    return source, apps


def draft(data, ticket, old):
    source, apps = validate_input(data, ticket)
    if set(data) != EDITABLE or not all(type(data[k]) is bool for k in
                                        ("dynamic", "zeek", "cowrie", "folder_packets", "folder_alerts")):
        raise Problem("Incomplete setup. Reload the page and check all steps.")
    values = dict(data)
    if old:
        values["packet_format"] = old.packet_format
    zeek, cowrie = values.pop("zeek"), values.pop("cowrie")
    if source == "folder":
        values.update(apps, firewall_host="local-edge", zeek_host="local-zeek", auth_host="local-auth",
                      firewall_job=Settings.firewall_job, zeek_job=Settings.zeek_job, auth_job=Settings.auth_job,
                      facility=Settings.facility)
    if not zeek:
        values.update(zeek_host="", zeek_node="", zeek_interface="", sensor_ports={}, decoy_ports=[])
    if not cowrie:
        values.update(auth_host="", auth_ports=[])
    if cowrie and not zeek:
        raise Problem("Set up the WAN sensor before enabling Cowrie.", field="zeek")
    for key in sorted(LABELS):
        value = values[key]
        if (key in ("zeek_host", "zeek_node", "zeek_interface") and not zeek) or (key == "auth_host" and not cowrie):
            continue
        if not isinstance(value, str) or not LABEL.fullmatch(value):
            raise Problem("Use 1–128 letters, digits, dots, underscores, colons or hyphens.", field=key)
    for name in ("wan_addresses", "exclusions", "decoy_ports"):
        if not isinstance(values[name], list):
            raise Problem("Enter a list of values.", field=name)
    if values.pop("dynamic"):
        values["wan_addresses"] = []
    else:
        addresses = values["wan_addresses"]
        if not 1 <= len(addresses) <= 16:
            raise Problem("Enter 1–16 individual WAN addresses you control.", field="wan_addresses")
        try:
            values["wan_addresses"] = [str(ip(a)) for a in addresses]
        except ValueError:
            raise Problem("Use exact public IP addresses. Private addresses, documentation ranges and CIDRs cannot be WAN targets.",
                          field="wan_addresses") from None
    if len(values["exclusions"]) > 256:
        raise Problem("Use at most 256 exclusions.", field="exclusions")
    for net in values["exclusions"]:
        try:
            if not isinstance(net, str) or "%" in net:
                raise ValueError
            ipaddress.ip_network(net)
        except ValueError:
            raise Problem("Use an address or CIDR network. A subnet must start at its network address.", field="exclusions") from None
    ports = values["auth_ports"]
    if cowrie and (not isinstance(ports, list) or not 1 <= len(ports) <= 2 or any(type(p) is not int or p not in (22, 23) for p in ports)
                   or len(set(ports)) != len(ports)):
        raise Problem("Select only dedicated authentication ports 22 or 23.", field="ssh")
    mapping = values["sensor_ports"]
    if not isinstance(mapping, dict) or set(mapping) - set(SENSORS):
        raise Problem("Choose a supported sensor.", field="decoy_ports")
    claimed = set()
    for kind, group in [("decoy_ports", values["decoy_ports"]), *mapping.items()]:
        if not isinstance(group, list) or (kind != "decoy_ports" and not group):
            raise Problem("Enter a list of dedicated ports.", field=kind)
        for n in group:
            if type(n) is not int or not 1 <= n <= 65535 or n in claimed or len(claimed) >= 256:
                raise Problem("Use up to 256 different TCP ports from 1 to 65535. Assign each port only once.", field=kind)
            if n in ports and kind not in ("decoy_ports", "cowrie", "tpot"):
                raise Problem("Only the Cowrie and T-Pot adapters support verified login failures.", field=kind)
            claimed.add(n)
    if len(claimed.union(ports)) > 256:
        raise Problem("Choose up to 256 dedicated ports in total.", field="decoy_ports")
    for key, maximum in (("scan_ports", 65535), ("daily_limit", 1000)):
        if type(values[key]) is not int or not 1 <= values[key] <= maximum:
            raise Problem(f"Enter a whole number between 1 and {maximum}.", field=key)
    for provider in PROVIDERS:
        values[provider] = "off" if old and getattr(old, provider) == "off" else "preview"
    values["loki"] = ticket["loki"] if source == "loki" else ""
    cfg = Settings(**values)
    if source == "folder" and not (set(cfg.streams()) & {"packet", "flow"}):
        raise Problem("Select firewall blocks or enable a Zeek WAN capture on Evidence.", field="folder_packets")
    return cfg


class Wizard:
    def __init__(self):
        self.lock = Lock()
        self.checked = None

    def handle(self, code, payload):
        if not isinstance(payload, dict):
            raise Problem("Expected a JSON object.")
        if not self.lock.acquire(blocking=False):
            raise Problem("A source check is already running. Wait for it to finish.", 429)
        try:
            return self.run(code, payload)
        finally:
            self.lock.release()

    def run(self, code, payload):
        ticket = authorize(code)
        old = current(ticket)
        action = payload.get("action")
        data = payload.get("values")
        if action == "open":
            return initial(ticket, old)
        if action == "close":
            with setup.settings_lock():
                authorize(code)
                (setup.STATE / setup.ACCESS).unlink()
                self.checked = None
                return dict(closed=True)
        if action == "inspect":
            source, apps = validate_input(data, ticket)
            if source == "folder":
                result = folder.inspect(time.time_ns())
                authorize(code)
                return result
            try:
                result = inventory(source, ticket["loki"], apps, time.time_ns())
            except Exception as exc:
                raise Problem(failure(exc, source), 422) from None
            authorize(code)
            return result
        cfg = draft(data, ticket, old)
        if action == "collector":
            result = kit(cfg)
            authorize(code)
            return result
        if action == "simulate":
            result = simulate(cfg)
            authorize(code)
            return result
        fingerprint = hashlib.sha256(repr(cfg).encode()).digest()
        if action == "check":
            self.checked = None
            result = dict(diagnose(cfg, time.time_ns(), explain=True))
            result["diagnostics"] = doctor.draft_report(cfg.source, result["rows"])
            authorize(code)
            levels = {row["level"] for row in result["rows"]}
            if not locked(old) and "error" not in levels:
                receipt = secrets.token_urlsafe(18)
                self.checked = (ticket["digest"], receipt, fingerprint, time.monotonic() + 300, "warn" in levels)
                result["receipt"] = receipt
            return result
        if action == "save":
            if locked(old):
                raise Problem("Live delivery is active. Return both destinations to preview or off in the terminal first.", 409)
            if (not self.checked or self.checked[:3] != (ticket["digest"], payload.get("receipt"), fingerprint)
                    or time.monotonic() >= self.checked[3]):
                raise Problem("Your settings changed or the check expired. Run the checks again.", 409)
            if self.checked[4] and payload.get("acknowledge") is not True:
                raise Problem("Review the warnings before saving.")
            with setup.settings_lock():
                authorize(code)
                setup.save_settings(cfg)
                (setup.STATE / setup.ACCESS).unlink(missing_ok=True)
                self.checked = None
            return dict(saved=True)
        raise Problem("Unknown setup step.")
