# SPDX-License-Identifier: AGPL-3.0-only
import io
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import Mock
from urllib.request import Request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
import geoip


class CityUpdate(unittest.TestCase):
    def test_only_the_expected_host_receives_auth(self):
        req = Request(geoip.URL, headers={"Authorization": "Basic example"})
        redirect = geoip.DownloadRedirect().redirect_request
        target = redirect(req, None, 302, "", {}, "https://" + geoip.STORAGE + "/file")
        self.assertFalse(target.has_header("Authorization"))
        for bad in ["http://" + geoip.STORAGE, "https://example.invalid", "https://" + geoip.STORAGE + ".invalid"]:
            with self.assertRaises(ValueError):
                redirect(req, None, 302, "", {}, bad)

    def test_replace_only_city_and_keep_previous_copy_on_failure(self):
        with tempfile.TemporaryDirectory() as root:
            data = b"\xab\xcd\xefMaxMind.com GeoLite2-City"
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as archive:
                for path in ["../other", "GeoLite2-City_20260101/" + geoip.NAME]:
                    meta = tarfile.TarInfo(path)
                    meta.size = len(data)
                    archive.addfile(meta, io.BytesIO(data))
            opener = Mock()
            opener.open.return_value = io.BytesIO(buf.getvalue())
            out = geoip.download("123", "example-only", Path(root), opener)
            self.assertEqual(out.read_bytes(), data)
            self.assertEqual(len(list(Path(root).iterdir())), 1)
            opener.open.return_value = io.BytesIO(b"bad")
            with self.assertRaises(tarfile.TarError):
                geoip.download("123", "example-only", Path(root), opener)
            self.assertEqual(out.read_bytes(), data)
