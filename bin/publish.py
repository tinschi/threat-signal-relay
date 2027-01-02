# SPDX-License-Identifier: AGPL-3.0-only
"""Publish only the checked tag. Backfill the documented history once at v0.13."""
import json
import os
from pathlib import Path

from release import OUT, REPO, TAG, history, notes, read, require, run


def api(path):
    return json.loads(run("gh", "api", "repos/{owner}/{repo}/" + path))


def verify(tag, sha, check):
    require(TAG.fullmatch(tag) and run("git", "rev-list", "-n", "1", "refs/tags/" + tag).decode().strip() == sha,
            "The local tag does not match the recorded commit")
    require(check["head_sha"] == sha and check["event"] == "push" and check["head_branch"] == "main"
            and check["conclusion"] == "success", "Missing successful main checks on " + tag)


def publish():
    tag = os.environ["GITHUB_REF_NAME"]
    sha = os.environ["GITHUB_SHA"]
    require(os.environ["GITHUB_REF_TYPE"] == "tag" and tag == "v" + read("VERSION").strip() and TAG.fullmatch(tag)
            and "https://github.com/" + os.environ["GITHUB_REPOSITORY"] == REPO, "Unexpected release context")
    require(run("git", "rev-parse", "HEAD").decode().strip() == sha, "Wrong checkout")
    checks = api("actions/workflows/checks.yml/runs?event=push&branch=main&head_sha=" + sha)["workflow_runs"]
    check = next(c for c in checks if c["conclusion"] == "success")
    verify(tag, sha, check)
    existing = {r["tag_name"] for r in api("releases?per_page=100")}
    pending = []
    if tag == "v0.13":
        for old, commit, _, _, _, run_id in history():
            if old not in existing:
                verify(old, commit, api("actions/runs/" + run_id))
                pending.append((old, run_id))
    if tag not in existing:
        pending.append((tag, str(check["id"])))
    for version, run_id in pending:
        archived = version != tag
        body = notes(version, run_id, archived)
        title = f"ThreatSignalRelay {version} · " + ("Historical preview" if archived else "Preview")
        assets = []
        if not archived:
            base = OUT / ("ThreatSignalRelay-" + tag[1:])
            assets = [str(base) + ".zip", str(base) + ".html", str(OUT / "SHA256SUMS")]
            require(all(Path(p).is_file() for p in assets), "Missing release artifacts")
            body += ("\nDownload the project ZIP for Docker, the offline reporter examples and the example dashboards. "
                     "Open the standalone HTML locally for the offline workspace. "
                     "Use SHA256SUMS to verify either download.\n")
        print(run("gh", "release", "create", version, "--verify-tag", "--prerelease",
                  "--title", title, "--notes", body, *assets).decode().strip())


if __name__ == "__main__":
    publish()
