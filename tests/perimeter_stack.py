# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise named, disposable Compose projects on the GitHub-hosted CI runner only."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from reporter.perimeters import Perimeter
from test_folder import native_files
from test_reporter import DST, SRC, SECOND

run = os.environ.get("GITHUB_RUN_ID", "")
if (os.environ.get("GITHUB_ACTIONS") != "true" or not run.isdecimal()
        or os.environ.get("COMPOSE_PROJECT_NAME") != "tsr-ci-" + run):
    sys.exit("This test requires an isolated CI project.")
env = {k: v for k, v in os.environ.items() if not k.startswith(("COMPOSE_", "TSR_"))}
root = Path("local")
projects = set()


def check_folder(profile, command):
    base = f"http://127.0.0.1:{profile.port}"
    command = command + ["--profile", "sources"]
    spec = json.loads(subprocess.check_output(command + ["config", "--format", "json"], env=env))
    sources = spec["services"]["sources"]
    assert sources["network_mode"] == "none" and sources["read_only"]
    assert {v["target"] for v in sources["volumes"]} == {"/sources", "/prepared"}
    assert next(v["read_only"] for v in sources["volumes"] if v["target"] == "/sources")
    assert next(v["read_only"] for v in spec["services"]["reporter"]["volumes"] if v["target"] == "/prepared")
    native_files(root / profile.name / "sources", (int(time.time()) - 400) * SECOND)
    try:
        subprocess.run(command + ["up", "-d", "--wait", "--wait-timeout", "65", "--no-build"], env=env, check=True)
        code = subprocess.check_output(command + ["run", "--rm", "-T", "--entrypoint", "python", "setup",
                                       "-c", "from reporter.setup import issue; print(issue(''))"], env=env, text=True).strip()

        def wizard(action, **params):
            req = Request(base + "/setup/api", data=json.dumps(dict(action=action, **params)).encode(),
                          headers={"Authorization": "Bearer " + code, "Content-Type": "application/json", "Origin": base})
            with urlopen(req, timeout=5) as response:
                return json.load(response)

        state = wizard("open")
        assert state["values"]["source"] == "folder" and profile.command in state["folder_command"]
        with urlopen(base + "/setup/log-guide.html", timeout=5) as response:
            manual = response.read().decode()
        assert profile.command + " --profile sources ps" in manual
        assert code not in manual
        for directory in ("input", "sources", "collector"):
            assert f"local/{profile.name}/{directory}/" in manual
        for path in ("log-guide.css", "log-guide.js"):
            with urlopen(base + "/setup/" + path, timeout=5) as response:
                assert response.read()
        draft = state["values"]
        detected = wizard("inspect", values=draft)
        assert detected["interfaces"] == ["outside"] and detected["captures"] == [["capture", "external"]]
        draft.update(zeek=True, wan_interface="outside", zeek_node="capture", zeek_interface="external",
                     dynamic=False, wan_addresses=[DST])
        check = wizard("check", values=draft)
        assert check["counts"]["abuse"] == check["counts"]["packets"] == 1
        assert not any(word in json.dumps([detected, check]) for word in (SRC, DST, "private", "50001"))
        assert wizard("save", values=draft, receipt=check["receipt"])["saved"]
        for _ in range(45):
            with urlopen(base + "/status.json", timeout=5) as response:
                current = json.load(response)
            if current["state"] == "running":
                break
            time.sleep(1)
        assert current["state"] == "running" and current["source"] == "folder"
        assert current["abuseipdb"] == current["dshield"] == "preview"
        assert current["abuse_ready"] == current["dshield_ready"] == 1
        assert current["confirmed"] == current["transported"] == current["queued"] == 0
        print("Named WAN folder auto-detection and isolated native log previews passed.")
    finally:
        subprocess.run(command + ["down", "-v"], env=env, check=True)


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
    if i == 1:
        check_folder(p, compose)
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
