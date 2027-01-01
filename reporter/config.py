# SPDX-License-Identifier: AGPL-3.0-only
"""Configuration is local. No secrets or personal identifiers in the source tree."""
from dataclasses import dataclass, fields
import ipaddress
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

STATE = Path(os.environ.get("TSR_STATE", "local/state"))
INPUT = Path(os.environ.get("TSR_INPUT", "local/input"))
MODES = ("off", "preview", "report")
PROVIDERS = ("abuseipdb", "dshield")
LABEL = re.compile(r"[a-zA-Z0-9_.:-]{1,128}")


def require(ok):
    if not ok:
        raise ValueError("Invalid input")


def unique(pairs):
    row = dict(pairs)
    require(len(pairs) == len(row))
    return row


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


def ip(value):
    require(isinstance(value, str) and "%" not in value)
    addr = ipaddress.ip_address(value)
    require(addr.is_global and not addr.is_multicast and not addr.is_reserved and not addr.is_unspecified)
    if addr.version == 6:
        require(addr in ipaddress.ip_network("2000::/3") and not addr.sixtofour and not addr.teredo)
        require(addr not in ipaddress.ip_network("3fff::/20"))
    return addr


def port(n):
    if isinstance(n, str) and re.fullmatch(r"[0-9]{1,5}", n):
        n = int(n)
    require(type(n) is int and 1 <= n <= 65535)
    return n


def loki_url(value):
    require(isinstance(value, str) and 0 < len(value) <= 1024 and value.isascii())
    require(not re.search(r"[\s\\?#@%\x00-\x1f\x7f]", value))
    u = urlsplit(value)
    require(u.scheme in ("https", "http") and u.hostname and u.port != 0)
    require(re.fullmatch(r"[a-zA-Z0-9._:/-]*", u.path) and ".." not in u.path.split("/"))
    require(re.fullmatch(r"(?:[a-zA-Z0-9_.-]+|\[[0-9a-fA-F:]+\])(?::[0-9]{1,5})?", u.netloc))
    return value.rstrip("/")


@dataclass(frozen=True)
class Settings:
    source: str = "files"
    loki: str = ""
    firewall_job: str = "firewall"
    firewall_host: str = ""
    wan_interface: str = ""
    wan_addresses: tuple = ()  # Empty means dynamic, requiring bracketing WAN snapshots.
    exclusions: tuple = ()
    zeek_job: str = "zeek"
    zeek_host: str = ""
    zeek_interface: str = ""
    zeek_node: str = ""
    auth_host: str = ""
    auth_job: str = "cowrie-auth"
    decoy_ports: tuple = ()
    scan_ports: int = 2
    daily_limit: int = 100
    abuseipdb: str = "preview"
    dshield: str = "preview"
    facility: str = "local0"
    filter_app: str = "filterlog"
    alert_app: str = "suricata"
    zeek_app: str = "zeek_conn"
    wan_app: str = "wan-addresses"
    auth_app: str = "auth"

    def __post_init__(self):
        require(self.source in ("files", "loki") and isinstance(self.loki, str))
        if self.source == "loki":
            loki_url(self.loki)
        for f in fields(self):
            if f.name.endswith(("_host", "_job", "_app", "_interface", "_node")) or f.name == "facility":
                value = getattr(self, f.name)
                if f.name in ("auth_host", "zeek_host", "zeek_node", "zeek_interface") and value == "":
                    continue
                require(isinstance(value, str) and LABEL.fullmatch(value))
        require(bool(self.zeek_host) == bool(self.zeek_node) == bool(self.zeek_interface))
        require(self.zeek_host or (not self.auth_host and self.abuseipdb != "report"))
        require(all(getattr(self, name) in MODES for name in PROVIDERS))
        require(len({self.filter_app, self.alert_app, self.zeek_app, self.wan_app, self.auth_app}) == 5)
        require(type(self.daily_limit) is int and 1 <= self.daily_limit <= 1000)
        require(type(self.scan_ports) is int and 1 <= self.scan_ports <= 65535)
        for key in ("wan_addresses", "exclusions", "decoy_ports"):
            values = getattr(self, key)
            require(isinstance(values, (tuple, list)) and len(values) <= 256)
            object.__setattr__(self, key, tuple(values))
        require(len(self.wan_addresses) <= 16)
        for addr in self.wan_addresses:
            ip(addr)
        for addr in self.exclusions:
            require(isinstance(addr, str))
            ipaddress.ip_network(addr)
        for n in self.decoy_ports:
            require(type(n) is int and port(n) in (22, 23))
        require(bool(self.auth_host) == bool(self.decoy_ports))

    def streams(self):
        def firewall(app):
            return dict(job=self.firewall_job, application=app, hostname=self.firewall_host)
        result = {}
        if not self.wan_addresses:
            result["wan"] = firewall(self.wan_app) | {"facility": self.facility}
        if self.dshield != "off":
            result["packet"] = firewall(self.filter_app)
        if self.abuseipdb != "off" and self.zeek_host:
            result["alert"] = firewall(self.alert_app) | {"facility": self.facility}
            result["flow"] = dict(job=self.zeek_job, application=self.zeek_app, hostname=self.zeek_host)
            if self.auth_host:
                result["auth"] = dict(job=self.auth_job, application=self.auth_app, hostname=self.auth_host)
        return result


def load():
    return Settings(**decode((STATE / "settings.json").read_text(encoding="utf-8")))
