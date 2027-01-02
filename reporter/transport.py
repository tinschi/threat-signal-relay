# SPDX-License-Identifier: AGPL-3.0-only
"""One HTTP request per bounded child. Secrets travel through pipes, never argv."""
import json
import socket
import ssl
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler, Request


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def exchange():
    url, method, headers, limit, timeout = json.loads(sys.stdin.buffer.readline())
    if not url.lower().startswith(("https://", "http://")) or method not in ("GET", "POST"):
        raise ValueError("Invalid request")
    data = sys.stdin.buffer.read() if method == "POST" else None
    req = Request(url, data=data, headers=headers, method=method)
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(req, timeout=timeout) as response:
            body = response.read(limit + 1)
            if response.status != 200 or len(body) > limit:
                return ["invalid"], b""
            return ["ok"], body
    except HTTPError as exc:
        with exc:
            return ["http", exc.code, exc.headers.get("Retry-After", "")[:128]], b""
    except OSError as exc:
        cause = exc.reason if isinstance(exc, URLError) else exc
        for cls, kind in ((ssl.SSLError, "tls"), (socket.gaierror, "dns"), (TimeoutError, "timeout")):
            if isinstance(cause, cls):
                return [kind], b""
        return ["connection"], b""


def request(req, limit, timeout=20):
    """Bound DNS, TLS, headers and body together, even if bytes keep arriving."""
    deadline = time.monotonic() + timeout
    meta = [req.full_url, req.get_method(), dict(req.header_items()), limit, timeout]
    wire = json.dumps(meta).encode() + b"\n" + (req.data or b"")
    if timeout <= 0:
        raise TimeoutError
    try:
        result = subprocess.run([sys.executable, "-I", __file__], input=wire, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=timeout, check=True)
    except subprocess.TimeoutExpired:
        raise TimeoutError from None
    if time.monotonic() >= deadline:
        raise TimeoutError
    header, _, body = result.stdout.partition(b"\n")
    status, *details = json.loads(header)
    if status == "ok" and len(body) <= limit:
        return body
    if status == "http":
        code, retry = details
        raise HTTPError(req.full_url, code, "HTTP error", {"Retry-After": retry}, None)
    if status == "invalid":
        raise ValueError("Invalid HTTP response")
    raise {"timeout": TimeoutError, "dns": socket.gaierror, "tls": ssl.SSLError}.get(status, OSError)


if __name__ == "__main__":
    result, body = exchange()
    sys.stdout.buffer.write(json.dumps(result).encode() + b"\n" + body)
