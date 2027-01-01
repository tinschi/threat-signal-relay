# SPDX-License-Identifier: AGPL-3.0-only
"""Interactive configuration. The web service never accepts keys or changes delivery modes."""
from contextlib import contextmanager
from dataclasses import asdict, replace
from getpass import getpass
import hashlib
import json
import os
import re
import secrets
import sys
import tempfile
import time

from .config import STATE, PROVIDERS, Settings, decode, load, loki_url, port, require

ACCESS = "setup-access.json"
ACCESS_SECONDS = 1200


@contextmanager
def settings_lock():
    """Serialize setup writers in the terminal and the web process, including separate containers."""
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (STATE / "configuration.lock").open("a+b") as guard:
        if os.name == "posix":
            import fcntl
            fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        else:
            import msvcrt
            msvcrt.locking(guard.fileno(), msvcrt.LK_NBLCK, 1)
        yield


def revision():
    path = STATE / "settings.json"
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "empty"


def issue(url):
    code = secrets.token_urlsafe(24)
    store(ACCESS, dict(digest=hashlib.sha256(code.encode()).hexdigest(), expires=int(time.time()) + ACCESS_SECONDS,
                       revision=revision(), loki=loki_url(url) if url else ""))
    return code


def grant():
    old = load() if (STATE / "settings.json").is_file() else None
    print("Unlock the local setup wizard for 20 minutes. This replaces any previous link.")
    print("Authorize a trusted Loki base URL reachable from the reporter, without credentials.")
    current = old.loki if old and old.source == "loki" else ""
    url = ask("Loki URL (Enter keeps the current URL, - for local files only)" if current else
              "Loki URL (Enter for local files only)", current)
    code = issue("" if url == "-" else url)
    print("\nPrivate setup link. Open on the Docker host. Never share this link or code.")
    print("http://127.0.0.1:8787/setup/#" + code)
    print("Or paste this code on the local Setup page: " + code)
    print("The wizard cannot activate submissions. Run setup revoke to cancel access.")


def store(name, values):
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=STATE, mode="w", encoding="utf-8", delete=False) as file:
        json.dump(values, file, indent=2)
        file.write("\n")
        file.flush()
        os.fsync(file.fileno())
    os.replace(file.name, STATE / name)


def credentials(name):
    require(name in PROVIDERS)
    value = decode((STATE / (name + ".key")).read_text(encoding="utf-8"))
    require(isinstance(value["key"], str) and re.fullmatch(r"[a-zA-Z0-9._-]{8,256}", value["key"]))
    if name == "dshield":
        require(re.fullmatch(r"[0-9]{1,16}", value["user"]) and int(value["user"]) > 0)
    return value


def ask(label, default=""):
    suffix = f" [{default}]" if default else ""
    return input(label + suffix + ": ").strip() or default


def yes(label, default=False):
    while True:
        reply = ask(label + " (y/n)", "y" if default else "n").lower()
        if reply in ("y", "yes", "n", "no"):
            return reply.startswith("y")


def items(text):
    return tuple(s.strip() for s in text.split(",") if s.strip())


def wizard(old=None):
    original = asdict(old) if old else {}
    get = lambda key, fallback="": original.get(key, fallback)
    print("\nThreatSignalRelay · Guided setup\nBoth destinations will start in preview. No keys required.")
    print("\n1 / 4   Trusted input")
    loki = yes("Read an existing Loki instance", get("source") == "loki")
    url = ask("Loki base URL reachable from Docker", get("loki")) if loki else ""
    if not loki:
        print("Place a rolling, trusted events.jsonl in local/input. See docs/reporter.md for the format.")
    job = ask("Firewall job label", get("firewall_job", "firewall"))
    host = ask("Firewall hostname label", get("firewall_host"))
    iface = ask("WAN interface in filterlog", get("wan_interface"))
    facility = ask("WAN and Suricata facility label", get("facility", "local0"))
    print("\n2 / 4   Owned addresses and exclusions")
    print("Use dynamic only if you collect WAN_TARGETS_V1 snapshots.")
    addresses = ask("Own public WAN addresses, comma-separated", ", ".join(get("wan_addresses", ())) or "dynamic")
    fixed = () if addresses == "dynamic" else items(addresses)
    require(fixed or addresses == "dynamic")
    print("Exclude your other addresses, providers, test systems and authorized scanners.")
    excluded = ask("Excluded addresses or networks, comma-separated", ", ".join(get("exclusions", ())) or "none")
    exclusions = () if excluded == "none" else items(excluded)
    print("\n3 / 4   AbuseIPDB evidence")
    print("A blocked SYN alone cannot qualify. Use a trusted Zeek WAN capture for complete TCP handshakes.")
    use_zeek = yes("Connect Zeek now", bool(get("zeek_host")))
    zeek_host = ask("Zeek hostname label", get("zeek_host")) if use_zeek else ""
    zeek_node = ask("Zeek capture_node", get("zeek_node")) if use_zeek else ""
    zeek_interface = ask("Zeek capture_interface", get("zeek_interface") or iface) if use_zeek else ""
    if use_zeek:
        require(zeek_host and zeek_node and zeek_interface)
    auth_host, ports = "", ()
    if use_zeek and yes("Use an existing sanitized Cowrie feed on dedicated decoy ports", bool(get("auth_host"))):
        auth_host = ask("Sanitized feed hostname label", get("auth_host"))
        ports = tuple(port(p) for p in items(ask("Dedicated WAN decoy ports only (22, 23 or both)",
                                                ",".join(map(str, get("decoy_ports", ()))))))
        require(auth_host and ports)
    print("\n4 / 4   Review")
    cfg = Settings(**(original | dict(source="loki" if loki else "files", loki=url, firewall_job=job,
                                     firewall_host=host, wan_interface=iface, facility=facility,
                                     wan_addresses=fixed, exclusions=exclusions, zeek_host=zeek_host,
                                     zeek_node=zeek_node, zeek_interface=zeek_interface,
                                     auth_host=auth_host, decoy_ports=ports, abuseipdb="preview", dshield="preview")))
    print("Input", cfg.source, "· WAN", "fixed" if fixed else "dynamic", "· exclusions", len(exclusions))
    print("Zeek", "configured" if use_zeek else "missing", "· sanitized feed", "enabled" if ports else "off")
    print("AbuseIPDB preview · SANS DShield preview · daily AbuseIPDB limit", cfg.daily_limit)
    if yes("Save and put both reporters in preview", True):
        store("settings.json", asdict(cfg))
        for name in PROVIDERS:
            (STATE / (name + ".key")).unlink(missing_ok=True)
        print("Saved. Check the reporter page after the next poll.")


def change(name, mode):
    require(name in PROVIDERS and mode in ("preview", "report", "off"))
    cfg = load()
    updated = replace(cfg, **{name: mode})
    if mode == "report":
        require(getattr(cfg, name) == "preview")
        print("This enables real submissions after the service picks up the change.")
        if name == "abuseipdb":
            print("AbuseIPDB receives source addresses, categories, times and generated evidence summaries.")
        else:
            print("SANS DShield receives source AND destination IPs, ports, protocol, flags and times.")
        if not yes("Have you verified the preview, WAN ownership, feed integrity, exclusions and consent"):
            return
        values = {}
        if name == "dshield":
            values["user"] = ask("DShield numeric user ID")
            require(re.fullmatch(r"[0-9]{1,16}", values["user"]) and int(values["user"]) > 0)
        values["key"] = getpass("API key (hidden): ").strip()
        require(re.fullmatch(r"[a-zA-Z0-9._-]{8,256}", values["key"]))
        phrase = "ENABLE " + name.upper()
        if ask("Type " + phrase + " to enable this destination") != phrase:
            print("Cancelled. Mode unchanged.")
            return
        store(name + ".key", values)
    store("settings.json", asdict(updated))
    if mode != "report":
        (STATE / (name + ".key")).unlink(missing_ok=True)
    print(name, "→", mode, "· effective on the next poll. Stop the service for an immediate stop.")


def main(args):
    os.umask(0o077)
    with settings_lock():
        if args == ["web"]:
            require(sys.stdin.isatty())
            grant()
            return
        if args == ["revoke"]:
            (STATE / ACCESS).unlink(missing_ok=True)
            print("Web setup access revoked.")
            return
        if not args:
            require(sys.stdin.isatty())
            (STATE / ACCESS).unlink(missing_ok=True)
            wizard(load() if (STATE / "settings.json").exists() else None)
        elif len(args) == 2 and args[0] in ("enable", "preview", "off"):
            require(args[0] != "enable" or sys.stdin.isatty())
            (STATE / ACCESS).unlink(missing_ok=True)
            change(args[1], "report" if args[0] == "enable" else args[0])
        else:
            sys.exit("Use setup, setup web, setup revoke or setup [enable|preview|off] [abuseipdb|dshield].")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (Exception, KeyboardInterrupt):
        sys.exit("Setup stopped. Check input, permissions and the required preview mode. No keys are printed.")
