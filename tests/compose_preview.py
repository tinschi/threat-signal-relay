# SPDX-License-Identifier: AGPL-3.0-only
"""Integration test exclusively for the empty, ephemeral GitHub-hosted CI project."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_reporter import BASE, DST, SRC, SECOND, scan_pair

if os.environ.get("GITHUB_ACTIONS") != "true" or not os.environ.get("COMPOSE_PROJECT_NAME", "").startswith("tsr-ci-"):
    sys.exit("This test requires an isolated CI project.")


def status():
    with urlopen("http://127.0.0.1:8787/status.json", timeout=5) as response:
        return json.load(response)


if status()["state"] != "setup":
    sys.exit("Expected empty test state.")
ts = (int(time.time()) - 400) * SECOND
with Path("local/input/events.jsonl").open("x", encoding="utf-8") as output:
    for kind, records in scan_pair(ts).items():
        for at, line in records:
            print(json.dumps(dict(time_ns=at, labels=BASE.streams()[kind], line=line)), file=output)
answers = ["n", "", "edge", "outside", "", DST, "", "y", "probe", "capture", "external", "n", "", "", "y"]
subprocess.run(["docker", "compose", "run", "--rm", "-T", "--entrypoint", "python", "setup",
                "-c", "from reporter.setup import wizard; wizard()"], input="\n".join(answers) + "\n",
               text=True, check=True, stdout=subprocess.DEVNULL)
code = subprocess.check_output(["docker", "compose", "run", "--rm", "-T", "--entrypoint", "python", "setup",
                                "-c", "from reporter.setup import issue; print(issue(''))"], text=True).strip()


def wizard_call(action, **params):
    base = "http://127.0.0.1:8787"
    request = Request(base + "/setup/api", data=json.dumps(dict(action=action, **params)).encode(),
                      headers={"Authorization": "Bearer " + code, "Content-Type": "application/json", "Origin": base})
    with urlopen(request, timeout=5) as response:
        return json.load(response)


draft = wizard_call("open")["values"]
assert draft["scan_ports"] == 2
trial = wizard_call("simulate", values=draft)
assert "receipt" not in trial and trial["cowrie"] is False
assert trial["variants"]["2"]["single"][-1]["reports"] == 0
assert trial["variants"]["1"]["single"][-1]["reports"] == 1
assert trial["variants"]["2"]["block"][0]["packets"] == 1
assert all(value not in json.dumps(trial) for value in (SRC, DST))
print("Draft simulation compared both thresholds without creating a save receipt or returning addresses.")
assert len(wizard_call("inspect", values=draft)["suggestions"]) == 3
directory = Path("local/context")
directory.mkdir(exist_ok=True)
(directory / "GeoLite2-ASN-Blocks-IPv6.csv").write_text(
    "network,autonomous_system_number,autonomous_system_organization\n3000::/64,64500,Fixture network\n",
    encoding="utf-8")
subprocess.run(["docker", "compose", "run", "--rm", "-T", "intel", "import-asn"], check=True)
check = wizard_call("check", values=draft)
assert check["inspector"]["sources"][0]["context"] == {"asn": 64500, "organization": "Fixture network"}
assert not any(item in json.dumps(check) for item in (SRC, DST, "Synthetic", "50001"))
print("Read-only reporter matched a synthetic network imported in the independent context volume.")
assert check["counts"]["abuse"] == check["counts"]["packets"] == 1
assert wizard_call("save", values=draft, receipt=check["receipt"])["saved"]
print("Web setup discovered the mounted feed, checked evidence and saved a preview across containers.")
for _ in range(50):
    current = status()
    if current["state"] == "running":
        break
    time.sleep(1)
assert current["state"] == "running", current["state"]
assert current["scan_ports"] == 2
assert current["abuseipdb"] == current["dshield"] == "preview"
assert current["abuse_ready"] == current["dshield_ready"] == 1
assert current["confirmed"] == current["transported"] == current["queued"] == 0
assert all(value not in json.dumps(current) for value in (SRC, DST))
doctor = json.loads(subprocess.check_output(
    ["docker", "compose", "exec", "-T", "reporter", "python", "-m", "reporter.doctor", "--json"]))
assert doctor == current["diagnostics"]
assert doctor["state"] == "running" and doctor["input"] == "files"
assert all(value not in json.dumps(doctor) for value in (SRC, DST, "edge", "capture", "outside"))
print("Compose loaded guided settings and recognized two independent preview cases. No submissions.")
