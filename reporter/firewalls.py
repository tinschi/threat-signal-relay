# SPDX-License-Identifier: AGPL-3.0-only
"""Reviewed wire decoders for the reporter. Policy checks remain in policy.py."""
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address

from .config import ip, port, require


@dataclass(frozen=True)
class Packet:
    interface: str
    reason: str
    action: str
    direction: str
    src: IPv4Address | IPv6Address
    dst: IPv4Address | IPv6Address
    sport: int
    dport: int
    proto: int
    flags: str


def filterlog_header(line):
    """Allow diagnostics to explain wrong interfaces and direction even on a partial record."""
    values = line.split(",", 8)
    if len(values) == 9 and values[7] in ("in", "out"):
        return tuple(values[4:8])
    return None


def filterlog(line):
    """Parse raw pfSense-compatible filterlog without guessing fields from log text."""
    header = filterlog_header(line)
    require(header)
    cols = line.split(",")
    require(cols[8] in ("4", "6"))
    version = int(cols[8])
    number, name, i = (15, 16, 18) if version == 4 else (13, 12, 15)
    require((cols[number], cols[name].lower()) in (("6", "tcp"), ("17", "udp")))
    proto = int(cols[number])
    src, dst = ip(cols[i]), ip(cols[i + 1])
    require(src.version == dst.version == version)
    return Packet(*header, src, dst, port(cols[i + 2]), port(cols[i + 3]), proto, cols[i + 5] if proto == 6 else "")


# Explicit pairing prevents diagnostics and reporting from silently selecting different formats.
DECODERS = {"filterlog": (filterlog_header, filterlog)}
