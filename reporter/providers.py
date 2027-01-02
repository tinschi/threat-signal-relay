# SPDX-License-Identifier: AGPL-3.0-only
"""Reviewed wire formats and success criteria. Providers never read files or send requests here."""
import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hmac
import json
import os
from typing import Callable
from urllib.parse import urlencode
from urllib.request import Request

from .config import decode, ip, require
from .policy import SECOND

ABUSE = "https://api.abuseipdb.com/api/v2/report"
DSHIELD = "https://www.dshield.org/submitapi/"


def utc(t):
    return datetime.fromtimestamp(t // SECOND, timezone.utc).isoformat()


def comment(candidate):
    c = candidate
    if c.kind == "failed logins":
        name = {22: "SSH", 23: "Telnet"}
        protocols = " and ".join(name[n] for n in c.ports)
        text = f"Dedicated decoy recorded {c.hits} failed {protocols} logins. At least three per protocol within five minutes."
    elif c.kind == "exploit":
        text = f"Possible exploit attempt matched reviewed IDS signature {c.sid}. Compromise unconfirmed."
    elif c.kind == "decoy connection":
        text = "Unsolicited TCP connection to a dedicated decoy. Intent unknown."
    else:
        text = "Suspected inbound TCP probe matching a scan signature. Intent unknown."
    ports = ", ".join(map(str, c.ports[:20]))
    return f"{text} Zeek verified the WAN TCP handshake. Destination ports {ports}. Observed {utc(c.last)}."


def abuse_request(c, credentials):
    body = urlencode(dict(ip=c.src, categories=",".join(map(str, c.categories)), comment=comment(c),
                          timestamp=utc(c.last))).encode()
    return Request(ABUSE, data=body, headers={"Key": credentials["key"], "Accept": "application/json",
                                              "Content-Type": "application/x-www-form-urlencoded"})


def dshield_request(packets, credentials):
    user = credentials["user"]
    nonce = base64.b64encode(os.urandom(8)).decode()
    digest = hmac.digest((nonce + user).encode(), credentials["key"].encode(), "sha256")
    signature = base64.b64encode(digest).decode()
    auth = f"ISC-HMAC-SHA256 Credentials={signature} Userid={user} Nonce={nonce}"
    body = json.dumps(dict(type="firewall", logs=packets, authheader=auth), separators=(",", ":")).encode()
    return Request(DSHIELD, data=body, headers={"Content-Type": "application/json", "User-Agent": "ThreatSignalRelay/0.20",
                                                "X-ISC-Authorization": auth, "X-ISC-LogType": "firewall"})


def abuse_result(body, source):
    require(ip(decode(body)["data"]["ipAddress"]) == ip(source))
    return "confirmed"


def transport_only(body, source):
    return "transported"


@dataclass(frozen=True)
class Destination:
    url: str
    build: Callable
    result: Callable
    retry_codes: tuple = ()


DESTINATIONS = {
    "abuseipdb": Destination(ABUSE, abuse_request, abuse_result),
    "dshield": Destination(DSHIELD, dshield_request, transport_only, (401, 403, 429)),
}
