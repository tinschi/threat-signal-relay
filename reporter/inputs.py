# SPDX-License-Identifier: AGPL-3.0-only
"""Read only explicitly configured streams. Never trust a label inside log text."""
from urllib.parse import urlencode
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler, Request

from .config import INPUT, decode, require
from .policy import SECOND, WINDOW, WAN_GAP


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request(req, limit):
    with build_opener(ProxyHandler({}), NoRedirect()).open(req, timeout=20) as resp:
        body = resp.read(limit + 1)
        require(resp.status == 200 and len(body) <= limit)
        return body


def matches(labels, wanted):
    return isinstance(labels, dict) and all(labels.get(k) == v for k, v in wanted.items())


def receive(cfg, now, directory=INPUT, get=request):
    selectors = cfg.streams()
    rows = {kind: [] for kind in selectors}
    count = size = 0

    def append(kind, stamp, line):
        nonlocal count, size
        require(isinstance(line, str) and len(line) <= 16384 and "\n" not in line and "\r" not in line)
        size += len(line)
        count += 1
        require(count <= 50000 and size <= 32 * 1024 * 1024)
        rows[kind].append((stamp, line))

    def scan(kind, wanted, start, end, depth=0):
        require(depth < 42 and start < end)
        selector = "{" + ",".join(k + '="' + v + '"' for k, v in wanted.items()) + "}"
        params = urlencode(dict(query=selector, start=start, end=end, direction="forward", limit=500))
        req = Request(cfg.loki.rstrip("/") + "/loki/api/v1/query_range?" + params)
        reply = decode(get(req, 12 * 1024 * 1024))
        data = reply["data"]
        require(reply["status"] == "success" and data["resultType"] == "streams" and isinstance(data["result"], list))
        if sum(len(stream["values"]) for stream in data["result"]) >= 500:
            require(end - start > 1)
            mid = (start + end) // 2
            scan(kind, wanted, start, mid, depth + 1)
            scan(kind, wanted, mid, end, depth + 1)
            return
        for stream in data["result"]:
            require(matches(stream["stream"], wanted))
            for values in stream["values"]:
                stamp = int(values[0])
                require(isinstance(values[0], str) and values[0].isdecimal() and start <= stamp < end)
                append(kind, stamp, values[1])

    if cfg.source == "loki":
        for kind, wanted in selectors.items():
            span = {"wan": WINDOW + WAN_GAP, "packet": 900 * SECOND}.get(kind, WINDOW)
            scan(kind, wanted, now - span, now)
    else:
        with (directory / "events.jsonl").open("rb") as source:
            require(source.seek(0, 2) <= 64 * 1024 * 1024)
            source.seek(0)
            for raw in source:
                require(len(raw) <= 32768 and raw.endswith(b"\n"))
                record = decode(raw)
                stamp = record["time_ns"]
                require(type(stamp) is int and stamp > 0)
                if now - WINDOW - WAN_GAP <= stamp < now:
                    for kind, wanted in selectors.items():
                        if matches(record["labels"], wanted):
                            append(kind, stamp, record["line"])
    return rows
