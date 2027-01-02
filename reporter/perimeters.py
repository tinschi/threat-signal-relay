# SPDX-License-Identifier: AGPL-3.0-only
"""Create independent Compose projects for named perimeters."""
import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import re
import sys

ZONES = ("wan", "lan", "dmz", "other")


@dataclass(frozen=True)
class Perimeter:
    name: str = ""
    zone: str = "wan"
    port: int = 8787

    def __post_init__(self):
        if self.zone not in ZONES or not 1024 <= self.port <= 65535:
            raise ValueError("Choose wan, lan, dmz or other and a port from 1024 to 65535.")
        if self.name and (not re.fullmatch("[a-z][a-z0-9-]{0,30}", self.name)
                          or re.fullmatch("con|prn|aux|nul|com[0-9]|lpt[0-9]|input|state|monitor|context|collector|intel|sources|prepared", self.name)):
            raise ValueError("Choose a short name starting with a lowercase letter. Use letters, digits and hyphens.")
        if not self.name and self.zone != "wan":
            raise ValueError("A monitoring perimeter requires a profile name.")

    @property
    def monitor(self):
        return self.zone != "wan"

    @property
    def project(self):
        return f"tsr-{self.zone}-{self.name}"

    @property
    def command(self):
        return "docker compose" + (f" --env-file local/{self.name}/profile.env" if self.name else "")

    @classmethod
    def current(cls):
        p = cls(os.getenv("TSR_PROFILE", ""), os.getenv("TSR_ZONE", "wan"), int(os.getenv("TSR_PORT", "8787")))
        project = os.getenv("TSR_PROJECT", "")
        if (p.name and project != p.project) or (not p.name and re.match("tsr-(wan|lan|dmz|other)-", project)):
            raise ValueError("Compose project name differs from the profile. Check environment overrides.")
        return p

    def create(self, root):
        if not self.name:
            raise ValueError("A profile name is required.")
        if self.port == 8787:
            raise ValueError("Port 8787 is reserved for the default reporter. Choose another loopback port.")
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        for config in root.glob("*/profile.env"):
            if f"TSR_PORT={self.port}" in config.read_text(encoding="utf-8").splitlines():
                raise ValueError("This port is assigned to another local profile.")
        base = root / self.name
        base.mkdir(mode=0o700)
        for folder in (("monitor",) if self.monitor else ("monitor", "input", "context", "collector", "sources")):
            (base / folder).mkdir()
        with (base / "profile.env").open("x", encoding="utf-8", newline="\n") as out:
            out.write(f"COMPOSE_PROJECT_NAME={self.project}\nTSR_PROFILE={self.name}\n"
                      f"TSR_ZONE={self.zone}\nTSR_PORT={self.port}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("zone", choices=ZONES)
    parser.add_argument("port", type=int)
    args = parser.parse_args()
    try:
        p = Perimeter(args.name, args.zone, args.port)
        p.create(Path("local"))
    except FileExistsError:
        sys.exit("This profile directory already exists. Choose a new name.")
    except ValueError as exc:
        sys.exit(str(exc))
    except OSError:
        sys.exit("Cannot create the profile. Check permissions under local/.")
    print(p.command + " up -d --build")
    if not p.monitor:
        print(p.command + " run --rm setup web")
    print(f"http://127.0.0.1:{p.port}/")


if __name__ == "__main__":
    main()
