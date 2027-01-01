#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run on the Cowrie host. Publish service health only, without reading or forwarding log contents."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

WARMUP = 300
INTERVAL = 30
MAX_GAP = 90


def identity(unit, log):
    """Match one running systemd invocation and a readable regular log."""
    try:
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,112}\.service", unit):
            return None
        if not stat.S_ISREG(log.lstat().st_mode) or not os.access(log, os.R_OK):
            return None
        result = subprocess.run(
            ["/usr/bin/systemctl", "show", "--property=ActiveState,SubState,InvocationID", "--", unit],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, timeout=3, check=False)
        if result.returncode:
            return None
        fields = dict(line.split("=", 1) for line in result.stdout.splitlines())
        if fields.get("ActiveState") != "active" or fields.get("SubState") != "running":
            return None
        invocation = fields.get("InvocationID", "")
        if re.fullmatch("[a-fA-F0-9]{32}", invocation) and int(invocation, 16):
            return invocation
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return None


class Health:
    def __init__(self):
        self.instance = None
        self.since = self.last = 0

    def observe(self, instance, tick):
        if not instance or instance != self.instance or not 0 <= tick - self.last <= MAX_GAP:
            self.since = tick
        self.instance = instance
        self.last = tick
        return bool(instance and tick - self.since >= WARMUP)


def publish(directory, ready, now):
    target = directory / "auth.ready"
    with tempfile.NamedTemporaryFile(mode="w", dir=directory, encoding="utf-8", delete=False) as file:
        tmp = Path(file.name)
        try:
            print(json.dumps(dict(v=1, kind="heartbeat", ts=now, ready=ready)), file=file)
            file.flush()
            os.fsync(file.fileno())
        except OSError:
            tmp.unlink(missing_ok=True)
            raise
    try:
        os.replace(tmp, target)
    finally:
        tmp.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unit", default="cowrie.service", help="Local systemd service unit")
    parser.add_argument("--log", required=True, type=Path, help="Local Cowrie JSON log")
    parser.add_argument("--output-dir", required=True, type=Path, help="Private directory for auth.ready")
    args = parser.parse_args()
    os.umask(0o077)
    directory = args.output_dir
    if not directory.is_dir() or directory.is_symlink() or args.log.resolve() == (directory / "auth.ready").resolve():
        parser.error("Choose a private output directory separate from the log file.")
    health = Health()
    previous = None
    try:
        while True:
            instance = identity(args.unit, args.log)
            ready = health.observe(instance, time.monotonic())
            state = "ready" if ready else "warming up" if instance else "inactive or unavailable"
            try:
                publish(directory, ready, time.time_ns())
            except OSError:
                health = Health()
                state = "publication failed"
            if state != previous:
                print("Cowrie health · " + state, flush=True)
                previous = state
            time.sleep(INTERVAL)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            publish(directory, False, time.time_ns())
        except OSError:
            pass


if __name__ == "__main__":
    main()
