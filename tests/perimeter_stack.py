# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise named, disposable Compose projects on the GitHub-hosted CI runner only."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from urllib.error import HTTPError
from urllib.request import urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from reporter.perimeters import Perimeter

run = os.environ.get("GITHUB_RUN_ID", "")
if (os.environ.get("GITHUB_ACTIONS") != "true" or not run.isdecimal()
        or os.environ.get("COMPOSE_PROJECT_NAME") != "tsr-ci-" + run):
    sys.exit("This test requires an isolated CI project.")
env = {k: v for k, v in os.environ.items() if not k.startswith(("COMPOSE_", "TSR_"))}
root = Path("local")
projects = set()
for i, zone in enumerate(("wan", "wan", "dmz")):
    p = Perimeter(f"ci-{run}-{i}", zone, 18878 + i)
    p.create(root)
    compose = ["docker", "compose", "--env-file", str(root / p.name / "profile.env")]
    spec = json.loads(subprocess.check_output(compose + ["config", "--format", "json"], env=env))
    assert spec["name"] == p.project and p.project not in projects
    projects.add(p.project)
    service = spec["services"]["reporter"]
    assert service["environment"]["TSR_PROJECT"] == p.project
    assert service["environment"]["TSR_ZONE"] == zone
    assert service["ports"][0]["host_ip"] == "127.0.0.1" and int(service["ports"][0]["published"]) == p.port
    assert spec["volumes"]["state"]["name"] == p.project + "_state"
    monitor = next(v for v in service["volumes"] if v["target"] == "/monitor")
    assert monitor["read_only"] and Path(monitor["source"]) == (root / p.name / "monitor").resolve()
    if not p.monitor:
        continue
    (root / p.name / "monitor" / "dns.log").write_text(json.dumps(dict(ts=int(time.time()), query="private.invalid",
                                                                      rcode_name="NXDOMAIN")) + "\n")
    base = f"http://127.0.0.1:{p.port}"
    try:
        subprocess.run(compose + ["up", "-d", "--wait", "--wait-timeout", "65", "--no-build"], env=env, check=True)
        with urlopen(base + "/status.json", timeout=5) as response:
            status = json.load(response)
        assert status["state"] == "monitor" and status["profile"] == p.name
        assert status["abuseipdb"] == status["dshield"] == "off"
        assert status["monitoring"]["sources"]["dns"]["values"]["nxdomain"] == 1
        with urlopen(base + "/metrics", timeout=5) as response:
            metrics = response.read()
        assert b"tsr_monitor_only 1\n" in metrics and b"tsr_dns_nxdomain 1\n" in metrics
        assert "private.invalid" not in json.dumps(status) and b"private.invalid" not in metrics
        try:
            urlopen(base + "/setup/", timeout=5).close()
            raise AssertionError("Unexpected setup page")
        except HTTPError as exc:
            assert exc.code == 403
            exc.close()
        result = subprocess.run(compose + ["run", "--rm", "-T", "setup", "web"], env=env, capture_output=True)
        assert result.returncode and b"Monitoring only" in result.stderr
        print("Monitor-only DMZ blocked setup and exported aggregate DNS health. Named WAN projects are independent.")
    finally:
        subprocess.run(compose + ["down", "-v"], env=env, check=True)
