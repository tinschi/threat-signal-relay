# SPDX-License-Identifier: AGPL-3.0-only
"""Interactive configuration. The web service never accepts keys or changes delivery modes."""
from contextlib import contextmanager
from dataclasses import asdict, replace
from getpass import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
import time

from .config import LABEL, STATE, PROVIDERS, SENSORS, Settings, decode, ip, load, loki_url, port, require
from .fileio import read_small
from .perimeters import Perimeter

ACCESS = "setup-access.json"
ACCESS_SECONDS = 1200
STAGING = ".tsr-write-"
KEY = re.compile(r"[a-zA-Z0-9._-]{8,256}")
LOKI_HINT = "Use an HTTP or HTTPS base URL without credentials, query parameters or fragments."


class SetupError(ValueError):
    """Only explicit operator guidance may be shown in the terminal."""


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
        # A previous process may have stopped between staging a file and
        # committing settings. Only the writer holding this lock can clean up.
        for path in STATE.glob(STAGING + "*"):
            path.unlink(missing_ok=True)
        if (STATE / "settings.json").is_file():
            remove_inactive(load())
        yield


def revision():
    path = STATE / "settings.json"
    return hashlib.sha256(read_small(path, 65536)).hexdigest() if path.is_file() else "empty"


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
    prompt = "Loki URL (Enter keeps the current URL, - for local files only)" if current else "Loki URL (Enter for local files only)"
    url = checked(prompt, current, lambda s: "" if s in ("", "-") else loki_url(s), LOKI_HINT)
    code = issue(url)
    print("\nPrivate setup link. Open on the Docker host. Never share this link or code.")
    print(f"http://127.0.0.1:{Perimeter.current().port}/setup/#" + code)
    print("Or paste this code on the local Setup page: " + code)
    print("The wizard cannot activate submissions. Run setup revoke to cancel access.")


def store(name, values):
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    staged = None
    try:
        with tempfile.NamedTemporaryFile(dir=STATE, prefix=STAGING, mode="w", encoding="utf-8", delete=False) as file:
            staged = Path(file.name)
            json.dump(values, file, indent=2)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(staged, STATE / name)
        staged = None
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)


def remove_inactive(cfg):
    for provider in PROVIDERS:
        if getattr(cfg, provider) != "report":
            (STATE / (provider + ".key")).unlink(missing_ok=True)


def save_settings(cfg, *, enable=None, values=None):
    """Commit modes last on enable and first on disable. Call under settings_lock."""
    if enable:
        require(enable in PROVIDERS and getattr(cfg, enable) == "report" and values)
        path = STATE / (enable + ".key")
        # An active provider cannot be re-keyed. No previous live key is overwritten.
        require(not path.exists())
        store(path.name, values)
    try:
        store("settings.json", asdict(cfg))
    except BaseException:
        if enable:
            path.unlink(missing_ok=True)
        raise
    # Never restore a live mode on a failed credential deletion. The next
    # locked setup invocation retries cleanup using the committed modes.
    remove_inactive(cfg)


def credentials(name):
    require(name in PROVIDERS)
    value = decode(read_small(STATE / (name + ".key"), 4096))
    require(isinstance(value["key"], str) and KEY.fullmatch(value["key"]))
    if name == "dshield":
        user_id(value["user"])
    return value


def ask(label, default=""):
    suffix = f" [{default}]" if default else ""
    return input(label + suffix + ": ").strip() or default


def yes(label, default=False):
    while True:
        reply = ask(label + " (y/n)", "y" if default else "n").lower()
        if reply in ("y", "yes", "n", "no"):
            return reply.startswith("y")
        print("Enter y or n.")


def checked(label, default, parse, hint):
    while True:
        value = ask(label, default)
        try:
            return parse(value)
        except ValueError:
            print(hint)


def label_value(prompt, default):
    def parse(value):
        require(LABEL.fullmatch(value))
        return value
    return checked(prompt, default, parse, "Use 1–128 letters, digits, dots, underscores, colons or hyphens.")


def user_id(text):
    require(isinstance(text, str) and re.fullmatch(r"[0-9]{1,16}", text) and int(text) > 0)
    return text


def items(text):
    values = tuple(s.strip() for s in text.split(","))
    require(all(values))
    return values


def wan_addresses(text):
    if text == "dynamic":
        return ()
    addresses = items(text)
    require(len(addresses) <= 16)
    return tuple(str(ip(addr)) for addr in addresses)


def networks(text):
    if text == "none":
        return ()
    values = items(text)
    require(len(values) <= 256)
    for value in values:
        require("%" not in value)
        ipaddress.ip_network(value)
    return values


def decoys(text):
    ports = tuple(port(p) for p in items(text))
    require(set(ports) <= {22, 23} and len(ports) == len(set(ports)))
    return ports


def assignments(text, auth_ports):
    seen, groups = set(), {}
    for spec in [] if text == "none" else text.split():
        name, sep, values = spec.partition("=")
        require(sep and name in ("zeek", *SENSORS) and name not in groups)
        ports = tuple(port(p) for p in items(values))
        require(len(set(ports)) == len(ports) and not seen.intersection(ports))
        require(not set(auth_ports).intersection(ports) or name in ("zeek", "cowrie", "tpot"))
        groups[name] = ports
        seen.update(ports)
    require(len(seen.union(auth_ports)) <= 256)
    return groups.pop("zeek", ()), groups


def wizard(old=None, *, folder=False):
    original = asdict(old) if old else {}
    get = lambda key, fallback="": original.get(key, fallback)
    print("\nThreatSignalRelay · Guided setup\nDisabled destinations stay off. Others start in preview. No keys required.")
    print("\n1 / 4   Trusted input")
    folder = folder or get("source") == "folder"
    loki = not folder and yes("Read an existing Loki instance", get("source") == "loki")
    url = checked("Loki base URL reachable from Docker", get("loki"), loki_url, LOKI_HINT) if loki else ""
    if folder:
        print("Use the profile's sources directory. Review file status and verify the WAN capture in setup web.")
        print(Perimeter.current().command + " --profile sources up -d --build")
    elif not loki:
        print("Place a rolling, trusted events.jsonl in local/input. See docs/reporter.md for the format.")
    packets = not folder or yes("Use firewall blocks from filter.log", get("folder_packets", True))
    job = "firewall" if folder else label_value("Firewall job label", get("firewall_job", "firewall"))
    host = "local-edge" if folder else label_value("Firewall hostname label", get("firewall_host"))
    iface = label_value("WAN interface in filterlog", get("wan_interface"))
    facility = "local0" if folder else label_value("WAN and Suricata facility label", get("facility", "local0"))
    print("\n2 / 4   Owned addresses and exclusions")
    print("Use dynamic only if you collect WAN_TARGETS_V1 snapshots.")
    fixed = checked("Own public WAN addresses, comma-separated", ", ".join(get("wan_addresses", ())) or "dynamic",
                    wan_addresses, "Enter up to 16 public IP addresses you control, or dynamic for snapshots.")
    print("Exclude your other addresses, providers, test systems and authorized scanners.")
    exclusions = checked("Excluded addresses or networks, comma-separated", ", ".join(get("exclusions", ())) or "none",
                         networks, "Enter up to 256 IPs or CIDR networks starting at the network address, or none.")
    print("\n3 / 4   AbuseIPDB evidence")
    print("A blocked SYN alone cannot qualify. Use a trusted Zeek WAN capture for complete TCP handshakes.")
    use_zeek = yes("Connect Zeek now", bool(get("zeek_host")))
    if folder and not packets and not use_zeek:
        raise SetupError("Select firewall blocks or a Zeek WAN capture. No settings have been saved.")
    alerts = not folder or not use_zeek or yes("Use Suricata eve.json", get("folder_alerts", True))
    zeek_host = ("local-zeek" if folder else label_value("Zeek hostname label", get("zeek_host"))) if use_zeek else ""
    zeek_node = label_value("Zeek capture_node", get("zeek_node") or ("wan" if folder else "")) if use_zeek else ""
    zeek_interface = label_value("Zeek capture_interface", get("zeek_interface") or iface) if use_zeek else ""
    auth_host, ports = "", ()
    if use_zeek and yes("Use an existing sanitized Cowrie feed on dedicated decoy ports", bool(get("auth_host"))):
        auth_host = "local-auth" if folder else label_value("Sanitized feed hostname label", get("auth_host"))
        ports = checked("Dedicated authentication ports", ",".join(map(str, get("auth_ports", ()))), decoys,
                        "Enter 22, 23 or 22,23. Only select dedicated decoys.")
    scan_ports = get("scan_ports", Settings.scan_ports)
    general, sensors = (), {}
    if use_zeek:
        current = {"zeek": get("decoy_ports", ()), **get("sensor_ports", {})}
        current = " ".join(name + "=" + ",".join(map(str, ps)) for name, ps in current.items() if ps)
        print("Dedicated TCP decoys only. Use zeek=8080 for any honeypot or require matching logs from")
        print(", ".join(SENSORS) + ". Example: cowrie=22,23 opencanary=8080")
        general, sensors = checked("Optional decoy assignments", current or "none", lambda text: assignments(text, ports),
                                   "Use unique dedicated ports. Only Cowrie or T-Pot can also supply failed logins.")
        print("Repeated hits on one port count once per source and WAN target. Login and exploit rules are separate.")
        scan_ports = checked("Minimum distinct destination ports for scans and decoy probes", str(scan_ports),
                             port, "Enter a whole number from 1 to 65535. The default is 2.")
        if scan_ports == 1:
            print("A single verified scan alert or decoy connection can qualify after the five-minute wait.")
    print("\n4 / 4   Review")
    modes = {p: "off" if get(p) == "off" else "preview" for p in PROVIDERS}
    cfg = Settings(**(original | dict(source="folder" if folder else "loki" if loki else "files", loki=url, firewall_job=job,
                                     folder_packets=packets, folder_alerts=alerts,
                                     firewall_host=host, wan_interface=iface, facility=facility,
                                     wan_addresses=fixed, exclusions=exclusions, zeek_host=zeek_host,
                                     zeek_node=zeek_node, zeek_interface=zeek_interface,
                                     auth_host=auth_host, auth_ports=ports, decoy_ports=general, sensor_ports=sensors,
                                     scan_ports=scan_ports) | modes))
    print("Input", cfg.source, "· WAN", "fixed" if fixed else "dynamic", "· exclusions", len(exclusions))
    print("Zeek", "configured" if use_zeek else "missing", "· sanitized feed", "enabled" if ports else "off")
    print("AbuseIPDB", cfg.abuseipdb, "· SANS DShield", cfg.dshield, "· daily AbuseIPDB limit", cfg.daily_limit)
    if use_zeek:
        print("Dedicated TCP ports", len(cfg.dedicated), "· log adapters", len(cfg.sensor_ports))
        print("Minimum distinct destination ports", cfg.scan_ports)
    if old and any(getattr(old, p) == "report" for p in PROVIDERS):
        print("Saving returns active destinations to preview and removes their saved keys.")
    if yes("Save these settings", True):
        save_settings(cfg)
        print("Saved. Check the reporter page after the next poll.")


def change(name, mode):
    if Perimeter.current().monitor:
        raise SetupError("Monitoring only. Delivery settings are available on WAN profiles.")
    if name not in PROVIDERS or mode not in ("preview", "report", "off"):
        raise SetupError("Choose abuseipdb or dshield and use enable, preview or off.")
    try:
        cfg = load()
    except FileNotFoundError:
        raise SetupError("No settings found. Run setup web or setup first.") from None
    if mode == "report":
        if getattr(cfg, name) == "report":
            raise SetupError(f"{name} is already enabled. Use setup preview {name} before changing credentials.")
        if getattr(cfg, name) != "preview":
            raise SetupError(f"{name} is off. Run setup preview {name} and check the preview first.")
        if name == "abuseipdb" and not cfg.zeek_host:
            raise SetupError("Zeek is not configured. Set up a trusted Zeek WAN capture before enabling AbuseIPDB.")
        if cfg.source == "folder":
            if name == "dshield" and not cfg.folder_packets:
                raise SetupError("Select firewall blocks in the log folder before enabling DShield.")
            if name == "abuseipdb" and not cfg.folder_alerts and not cfg.dedicated:
                raise SetupError("Select Suricata or dedicated decoy ports before enabling AbuseIPDB.")
    updated = replace(cfg, **{name: mode})
    if mode == "report":
        print("Entering credentials enables real submissions on the next poll. Press Ctrl+C to cancel.")
        if name == "abuseipdb":
            print("AbuseIPDB receives source addresses, categories, times and generated evidence summaries.")
        else:
            print("SANS DShield receives source AND destination IPs, ports, protocol, flags and times.")
        values = {}
        if name == "dshield":
            values["user"] = checked("DShield numeric user ID", "", user_id, "Enter a positive ID of 1–16 digits.")
        while True:
            values["key"] = getpass("API key (hidden): ").strip()
            if KEY.fullmatch(values["key"]):
                break
            print("Unsupported key format. TSR accepts 8–256 letters, digits, dots, underscores or hyphens.")
            print("Keep the original provider key intact. Press Ctrl+C to cancel.")
        save_settings(updated, enable=name, values=values)
    else:
        save_settings(updated)
    print(name, "→", mode, "· effective on the next poll. Stop the service for an immediate stop.")


def main(args):
    os.umask(0o077)
    if Perimeter.current().monitor:
        raise SetupError("Monitoring only. Place local snapshots in the profile's monitor directory.")
    if (args in ([], ["web"], ["folder"]) or args[:1] == ["enable"]) and not sys.stdin.isatty():
        raise SetupError("Use an interactive terminal. Run docker compose run --rm setup without -T.")
    with settings_lock():
        if args == ["web"]:
            grant()
            return
        if args == ["revoke"]:
            (STATE / ACCESS).unlink(missing_ok=True)
            print("Web setup access revoked.")
            return
        if not args or args == ["folder"]:
            (STATE / ACCESS).unlink(missing_ok=True)
            wizard(load() if (STATE / "settings.json").exists() else None, folder=bool(args))
        elif len(args) == 2 and args[0] in ("enable", "preview", "off"):
            (STATE / ACCESS).unlink(missing_ok=True)
            change(args[1], "report" if args[0] == "enable" else args[0])
        else:
            sys.exit("Use setup, setup web, setup folder, setup revoke or setup [enable|preview|off] [abuseipdb|dshield].")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except SetupError as exc:
        sys.exit(str(exc))
    except (KeyboardInterrupt, EOFError):
        sys.exit("Setup cancelled.")
    except BlockingIOError:
        sys.exit("Another setup session is writing settings. Try again when it finishes.")
    except OSError:
        sys.exit("Cannot access the state volume. Check storage space and permissions for UID 10001.")
    except Exception:
        sys.exit("Setup stopped. Check the saved settings and the reporter version. No keys are printed.")
