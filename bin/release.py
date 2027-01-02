# SPDX-License-Identifier: AGPL-3.0-only
"""Package a clean checkout locally. Publishing is restricted to the tag workflow."""
import base64
import hashlib
import io
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "dist"
REPO = "https://github.com/tinschi/threat-signal-relay"
TAG = re.compile(r"v0\.[0-9]{2}")


def offline_demo(version):
    sys.path.insert(0, str(ROOT))
    from reporter.simulation import simulate
    data = json.dumps(simulate(), separators=(",", ":")).replace("<", "\\u003c")
    js = read("src/theme.js") + read("reporter/test.js") + f"""
const start = () => window.tsrTest.open({data}, false);
document.querySelector('#show').addEventListener('click', start);
start();
"""
    require("</script" not in js.lower(), "Unexpected script terminator")
    digest = base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()
    css = read("src/theme.css") + read("reporter/console.css") + read("reporter/test.css")
    return f"""<!doctype html>
<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'sha256-{digest}'; style-src 'unsafe-inline'; connect-src 'none'; base-uri 'none'; form-action 'none'">
<title>ThreatSignalRelay {version} · Offline reporter examples</title>
<style>{css} .intro{{max-width:640px;margin:12vh auto;padding:24px}} .intro p{{margin:20px auto}}</style>
<main class="intro"><div class="theme-switch" hidden></div> <small>ThreatSignalRelay {version} · AGPL v3</small>
<h1>Reporter test mode</h1><p>Six synthetic incidents, no connections and no submissions.
The source and license are in the project archive.</p>
<button id="show" type="button">Explore scenarios →</button>
<noscript>Enable JavaScript to run the examples.</noscript></main>
<script>{js}</script></html>
""".encode()


def run(*args):
    return subprocess.check_output(args, cwd=ROOT)


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def changes(tag):
    require(TAG.fullmatch(tag), "Unexpected version")
    match = re.search(r"^## " + re.escape(tag[1:]) + r" — [^\n]+\n(.*?)(?=^## |\Z)",
                      read("CHANGELOG.md"), re.MULTILINE | re.DOTALL)
    require(match and match[1].strip(), "Add a changelog entry for " + tag)
    return match[1].strip()


def history():
    pattern = (r"^\| \[(v0\.\d{2})\].+?/commit/([a-f0-9]{40})\) \| (\d+) \| (\d+|—) \| "
               r"(\d+) \| .+?/actions/runs/(\d+)\) \|$")
    rows = re.findall(pattern, read("docs/validation.md"), re.MULTILINE)
    require(sorted(r[0] for r in rows) == [f"v0.{n:02}" for n in range(1, 13)], "Incomplete history")
    return sorted(rows)


def notes(tag, run_id, archived=False):
    require(re.fullmatch(r"[0-9]+", run_id), "Expected a workflow run ID")
    status = ("Historical preview reconstructed from the original tag and changelog. "
              "The publication date is later than the tagged commit. Use a recent preview for evaluation."
              if archived else "Work in progress. Start in preview and verify observations before enabling delivery.")
    return (status + "\n\n" + changes(tag) + "\n\n"
            f"[Checks on this commit]({REPO}/actions/runs/{run_id}) · "
            f"[Source at {tag}]({REPO}/tree/{tag}) · "
            f"[Test scope and known limits]({REPO}/blob/main/docs/validation.md)\n\n"
            "Tests use synthetic data. Live provider acceptance has not been verified.\n")


def archive_entries(source, prefix, tree):
    """Validate Git modes and archive paths before copying any file."""
    modes = {}
    for row in tree.split(b"\0"):
        if not row:
            continue
        meta, raw = row.split(b"\t", 1)
        mode, kind, _ = meta.split()
        require(kind == b"blob" and mode in (b"100644", b"100755"), "Only regular files may be released")
        name = raw.decode("utf-8")
        require("\\" not in name and not set(name.split("/")) & {"", ".", ".."}, "Unsafe archive path")
        modes[prefix + name] = int(mode, 8)
    entries = [item for item in source.infolist() if not item.is_dir()]
    require(len(entries) == len(modes) and {e.filename for e in entries} == modes.keys(), "Archive mismatch")
    for item in entries:
        require(stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG), "Unexpected archive member")
    return entries, modes


def build():
    version = read("VERSION").strip()
    tag = "v" + version
    changes(tag)
    require(not run("git", "status", "--porcelain"), "Build from a clean checkout")
    run("git", "diff", "--exit-code", "HEAD")
    subprocess.run(["node", "bin/build.js"], cwd=ROOT, check=True)
    name = "ThreatSignalRelay-" + version
    page = OUT / (name + ".html")
    require(version in page.read_text(encoding="utf-8"), "Offline version mismatch")
    extras = {page.name: page.read_bytes(), f"TSR-{version}-test-mode.html": offline_demo(version)}
    for palette in ("standard", "lcars"):
        for fmt, suffix in (("html", "demo.html"), ("grafana", "demo.json"), ("loki", "loki.json")):
            data = run("node", "bin/tsr.js", "--palette", palette, "--map", "--format", fmt,
                       "--reporter" if fmt == "loki" else "--demo")
            if fmt != "html":
                require(json.loads(data)["panels"], "Expected Grafana panels")
            extras[f"TSR-{version}-{palette}-{suffix}"] = data
    bundle = OUT / (name + ".zip")
    archive = run("git", "-c", "core.autocrlf=input", "archive", "--format=zip", "--prefix=" + name + "/", "HEAD")
    with ZipFile(io.BytesIO(archive)) as source, ZipFile(bundle, "w", compression=ZIP_DEFLATED) as output:
        entries, tracked = archive_entries(source, name + "/", run("git", "ls-tree", "-rz", "HEAD"))
        for item in entries:
            entry = ZipInfo(item.filename, item.date_time)
            entry.create_system = 3
            entry.external_attr = tracked[item.filename] << 16
            output.writestr(entry, source.read(item), compress_type=ZIP_DEFLATED)
        for filename, data in extras.items():
            entry = ZipInfo(name + "/" + filename, source.getinfo(name + "/VERSION").date_time)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            output.writestr(entry, data, compress_type=ZIP_DEFLATED)
            (OUT / filename).write_bytes(data)
    with ZipFile(bundle) as result:
        require(result.testzip() is None and len(result.namelist()) == len(tracked) + len(extras), "Bad ZIP")
        require(result.read(name + "/" + page.name) == page.read_bytes(), "Wrong portable HTML")
    checksums = "".join(hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name + "\n" for p in (bundle, page))
    (OUT / "SHA256SUMS").write_text(checksums, encoding="utf-8", newline="\n")
    print(checksums, end="")


if __name__ == "__main__":
    build()
