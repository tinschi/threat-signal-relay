#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Optional interactive GeoLite2 City download. The dashboard needs no credentials."""
import base64
import getpass
import io
import os
from pathlib import Path
import re
import sys
import tarfile
import tempfile
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request

URL = "https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz"
STORAGE = "mm-prod-geoip-databases.a2649acb697e2c09b632799562c076f2.r2.cloudflarestorage.com"
NAME = "GeoLite2-City.mmdb"
LIMIT = 192 * 1024 * 1024


class DownloadRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        dest = urlsplit(newurl)
        if req.full_url != URL or dest.scheme != "https" or dest.netloc != STORAGE:
            raise ValueError("Unexpected database download host")
        return Request(newurl)  # Do not forward Basic credentials to object storage.


def download(account, license_key, directory, opener=None):
    if not re.fullmatch(r"[0-9]{1,16}", account) or not re.fullmatch(r"[A-Za-z0-9_-]{8,160}", license_key):
        raise ValueError("Invalid credentials")
    auth = base64.b64encode(f"{account}:{license_key}".encode()).decode()
    request = Request(URL)
    request.add_unredirected_header("Authorization", "Basic " + auth)
    opener = opener or build_opener(DownloadRedirect())
    with opener.open(request, timeout=60) as response:
        payload = response.read(LIMIT + 1)
    if len(payload) > LIMIT:
        raise ValueError("Archive too large")
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r|gz") as archive:
        for member in archive:
            if not member.isfile() or not re.fullmatch(r"GeoLite2-City_[0-9]{8}/GeoLite2-City\.mmdb", member.name):
                continue
            if not 0 < member.size <= LIMIT:
                raise ValueError("Invalid database size")
            data = archive.extractfile(member).read(LIMIT + 1)
            if len(data) != member.size or b"\xab\xcd\xefMaxMind.com" not in data[-131072:] or b"GeoLite2-City" not in data[-131072:]:
                raise ValueError("Invalid City file")
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            out = directory / NAME
            with tempfile.NamedTemporaryFile(dir=directory, delete=False) as temp:
                tmp = Path(temp.name)
                try:
                    temp.write(data)
                    temp.close()
                    os.replace(tmp, out)
                finally:
                    tmp.unlink(missing_ok=True)
            return out
    raise ValueError("Missing City file")


def main():
    if not sys.stdin.isatty() or len(sys.argv) != 1:
        sys.exit("Use an interactive terminal. Do not pass keys as arguments.")
    print("Download GeoLite2 City from MaxMind. This replaces the previous copy in local/.")
    try:
        account = input("MaxMind account ID: ").strip()
        key = getpass.getpass("MaxMind license key (hidden): ").strip()
        result = download(account, key, Path("local"))
    except (Exception, KeyboardInterrupt):
        sys.exit("Download failed. Check your account, City access, network and local folder.")
    print(f"Open {result} in Settings → GeoLite2 City.")


if __name__ == "__main__":
    main()
