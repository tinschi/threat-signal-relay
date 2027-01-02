# SPDX-License-Identifier: AGPL-3.0-only
import gzip
import io
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.request import Request
from zipfile import ZipFile, ZipInfo

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
import geoip
import release


class CityUpdate(unittest.TestCase):
    def test_release_checks_git_modes_and_zip_attributes_independently(self):
        path = ZipInfo("root/item")
        with ZipFile(io.BytesIO(), "w") as archive:
            archive.writestr(path, b"example")
            tree = b"100644 blob abc\titem\0"
            self.assertEqual(len(release.archive_entries(archive, "root/", tree)[0]), 1)
            with self.assertRaises(ValueError):
                release.archive_entries(archive, "root/", tree.replace(b"100644", b"120000"))
            path.external_attr = 0o120777 << 16
            with self.assertRaises(ValueError):
                release.archive_entries(archive, "root/", tree)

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
            with patch.object(geoip, "EXPANDED_LIMIT", 12288), self.assertRaisesRegex(ValueError, "Expanded"):
                opener.open.return_value = io.BytesIO(buf.getvalue() + gzip.compress(b"x" * 16384))
                geoip.download("123", "example-only", Path(root), opener)
            self.assertEqual(out.read_bytes(), data)
            opener.open.return_value = io.BytesIO(b"bad")
            with self.assertRaises(tarfile.TarError):
                geoip.download("123", "example-only", Path(root), opener)
            self.assertEqual(out.read_bytes(), data)
