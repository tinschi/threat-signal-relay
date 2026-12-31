# Changelog

## Unreleased

## 0.01 — 2027-01-01

### Added

- Open the offline dashboard in a browser and explore four synthetic firewall sources.
- Configure profiles for pfSense, OPNsense, FortiGate and Linux UFW with independent UTC offsets.
- Import IPv4 and IPv6 log files, inspect rejected-line counts and filter records locally.
- Generate Grafana snapshots, Grafana dashboards for Loki and standalone HTML reports.
- Choose the optional LCARS color scheme in the report builder or CLI.
- Stream normalized records without IP addresses through the CLI to an existing log collector.
- Run automated parser, privacy, browser and Grafana integration checks.

### Changed

- Switched the interface, documentation and development workflow to English.

### Scope

- Observation and local exports only. No honeypot, device login, reputation lookup or abuse submission.

## Project setup — 2026-12-31

- Defined the project goal and selected [AGPL v3 only](LICENSE).
- Reserved `0.01` for the first runnable version.
- Named the project ThreatSignalRelay (TSR) and renamed the repository to `threat-signal-relay`.
- Added [acknowledgments](README.md#acknowledgments) for ChatGPT 6.2 Sol and Codex 6.3 Astra.
