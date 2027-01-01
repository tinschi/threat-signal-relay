# SPDX-License-Identifier: AGPL-3.0-only
"""Run only against the isolated Loki test container created by stack.cjs."""
from dataclasses import replace
import json
from pathlib import Path
import re
import sys
import time
from urllib.request import Request, build_opener, ProxyHandler

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_reporter import BASE, SECOND, flow, packet, alert
from reporter.diagnostics import APPLICATIONS, diagnose, inventory
from reporter.inputs import NoRedirect

url = sys.argv[1]
if not re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}", url):
    sys.exit("Expected the loopback test container.")

cfg = replace(BASE, source="loki", loki=url)
at = (int(time.time()) - 400) * SECOND
events = dict(flow=flow(at), packet=packet(at), alert=alert(at))
streams = [dict(stream=cfg.streams()[kind], values=[[str(ts), line]]) for kind, (ts, line) in events.items()]
req = Request(url + "/loki/api/v1/push", data=json.dumps({"streams": streams}).encode(),
              headers={"Content-Type": "application/json"})
# The test-only Loki push returns 204. The reporter HTTP client requires 200.
with build_opener(ProxyHandler({}), NoRedirect()).open(req, timeout=5) as response:
    assert response.status == 204
apps = {k: getattr(cfg, k) for k in APPLICATIONS}
for _ in range(10):
    data = inventory("loki", url, apps, time.time_ns())
    if len(data["suggestions"]) == 3:
        break
    time.sleep(1)
assert len(data["suggestions"]) == 3
checks = diagnose(cfg, time.time_ns())
assert checks.get("counts") == dict(records=3, packets=1, abuse=1, waiting=0), checks["rows"]
print("Loki wizard checks found three labelled streams, a verified handshake and one eligible block.")
