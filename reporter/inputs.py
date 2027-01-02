# SPDX-License-Identifier: AGPL-3.0-only
"""Read only explicitly configured streams. Never trust a label inside log text."""
from urllib.parse import urlencode
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler, Request

from .config import INPUT, decode, require
from .policy import SECOND, WINDOW, WAN_GAP

MAX_RECORDS = 50_000
MAX_BODY_BYTES = 32 * 1024 * 1024
MAX_FILE_BYTES = 64 * 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request(req, limit, timeout=20):
    with build_opener(ProxyHandler({}), NoRedirect()).open(req, timeout=timeout) as resp:
        body = resp.read(limit + 1)
        require(resp.status == 200 and len(body) <= limit)
        return body


def matches(labels, wanted):
    return isinstance(labels, dict) and all(labels.get(k) == v for k, v in wanted.items())


class FeedError(ValueError):
    """Only redacted operator guidance and line numbers can appear in the console."""

    def __init__(self, message, *, feeds=()):
        super().__init__(message)
        self.feeds = tuple(feeds)


def file_rows(directory):
    with (directory / "events.jsonl").open("rb") as source:
        if source.seek(0, 2) > MAX_FILE_BYTES:
            raise FeedError("The input exceeds 64 MiB. Rotate events.jsonl to a rolling 33-minute snapshot.")
        source.seek(0)
        for index, raw in enumerate(source, 1):
            if len(raw) > 32768 or not raw.endswith(b"\n"):
                raise FeedError(f"Line {index} exceeds 32 KiB or lacks a final newline. Publish complete lines atomically.")
            try:
                record = decode(raw)
                labels, stamp, body = record["labels"], record["time_ns"], record["line"]
                require(isinstance(labels, dict) and type(stamp) is int and stamp > 0 and isinstance(body, str))
            except (TypeError, KeyError, ValueError, RecursionError):
                raise FeedError(f"Line {index} needs a JSON object with labels, an integer time_ns and a string line.") from None
            yield labels, stamp, body


def loki_page(url, selector, start, end, get, limit=500, direction="forward"):
    params = urlencode(dict(query=selector, start=start, end=end, direction=direction, limit=limit))
    req = Request(url.rstrip("/") + "/loki/api/v1/query_range?" + params)
    reply = decode(get(req, 12 * 1024 * 1024))
    data = reply["data"]
    require(reply["status"] == "success" and data["resultType"] == "streams" and isinstance(data["result"], list))
    return data["result"]


def receive(cfg, now, directory=INPUT, get=request, observe=None, *, records=None):
    selectors = cfg.streams()
    rows = {kind: [] for kind in selectors}
    count = size = 0

    def append(kind, stamp, line):
        nonlocal count, size
        if not isinstance(line, str) or len(line) > 16384 or "\n" in line or "\r" in line:
            raise FeedError("Invalid message body. Use a single line of up to 16,384 characters per record.")
        size += len(line.encode("utf-8"))
        count += 1
        if count > MAX_RECORDS:
            raise FeedError("More than 50,000 matched records in one poll. Check for duplicate feeds and narrow "
                            "the collector labels to the required WAN streams.")
        if size > MAX_BODY_BYTES:
            raise FeedError("Matched message bodies exceed 32 MiB in one poll. Check for duplicate streams and "
                            "remove unrelated records at the collector.")
        rows[kind].append((stamp, line))

    def scan(kind, wanted, start, end, depth=0):
        require(depth < 42 and start < end)
        selector = "{" + ",".join(k + '="' + v + '"' for k, v in wanted.items()) + "}"
        streams = loki_page(cfg.loki, selector, start, end, get)
        if sum(len(stream["values"]) for stream in streams) >= 500:
            if end - start <= 1:
                raise FeedError("Loki returned a full page at one timestamp. Preserve nanosecond event times "
                                "and check for duplicate ingestion.")
            mid = (start + end) // 2
            scan(kind, wanted, start, mid, depth + 1)
            scan(kind, wanted, mid, end, depth + 1)
            return
        for stream in streams:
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
        if records is None and cfg.source == "folder":
            from .folder import feed
            records = feed(cfg, now)
        source = file_rows(directory) if records is None else records
        for labels, stamp, line in source:
            if observe:
                observe(labels, stamp, line)
            if now - WINDOW - WAN_GAP <= stamp < now:
                for kind, wanted in selectors.items():
                    if matches(labels, wanted):
                        append(kind, stamp, line)
    return rows
