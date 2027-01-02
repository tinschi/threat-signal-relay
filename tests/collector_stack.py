# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the optional collector and shared read-only volume on disposable CI hosts."""
from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from reporter.collector import plan
from test_reporter import BASE, flow, SECOND

if os.environ.get("GITHUB_ACTIONS") != "true" or not os.environ.get("COMPOSE_PROJECT_NAME", "").startswith("tsr-ci-"):
    sys.exit("This test requires an isolated CI project.")

root = Path("local/collector")
root.mkdir()
cfg = replace(BASE, dshield="off")
(root / "plan.json").write_text(json.dumps(plan(cfg)))
(root / "zeek.jsonl").write_text(flow((int(time.time()) - 60) * SECOND)[1] + "\n")
(root / "suricata.jsonl").touch()
compose = ["docker", "compose", "-f", "compose.yaml", "-f", "compose.collector.yaml"]
subprocess.run(compose + ["config", "--quiet"], check=True)
for service, code in (
    ("collector", "from reporter.collector import *; publish(Path('/collected'),build(Path('/sources'),time.time_ns())[0])"),
    ("reporter", "from reporter.inputs import *; rows=list(file_rows(INPUT)); assert len(rows)==1 and rows[0][0]['application']=='zeek_conn'"),
):
    subprocess.run(compose + ["run", "--rm", "-T", "--no-deps", "--entrypoint", "python", service, "-c", code], check=True)
print("Isolated collector and reporter shared a sanitized synthetic Zeek record.")
