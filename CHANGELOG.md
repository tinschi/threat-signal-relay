# Changelog

## Unreleased

## 0.22 — 2027-01-02

- Show per-source health in the console, status JSON and Prometheus metrics. Distinguish quiet inputs from expired heartbeats, stale snapshots and read failures.

## 0.21 — 2027-01-02

- Troubleshoot the last poll from the reporter console or Docker with stable codes, local next steps and a support JSON report.
- Add Docker and SSH checks for people and AI assistants, an offline diagnostic catalog and a separate report for unsaved setup checks. Distinguish missing sensor evidence from WAN failures.
- Explain how to enable logging for pfSense, OPNsense, FortiGate and UFW. FortiGate and UFW remain dashboard imports only.

## 0.20 — 2027-01-02

- Show why each finding is held in the evidence inspector and copy application labels with source suggestions.
- Check the total expanded GeoLite2 download, reject non-regular release entries and rebuild archive permissions from Git.
- Pin the multi-platform Python base image and check browser dependency integrity with a locked test install.

## 0.19 — 2027-01-02

- Restrict console access by socket peer as well as local host name. Use a dedicated Docker bridge and keep loopback publishing.
- Bound reporter HTTP exchanges including slow response bodies. Reject replaced inputs, symlinks and non-regular files.
- Expire isolated collector snapshots after 90 seconds and keep authentication outages visible during the five-minute hold. Rebuild the collector and reporter together.

## 0.18 — 2027-01-02

- Carry the original dynamic WAN snapshot interval with queued DShield packets. A later lease change preserves valid evidence.
- Exclude queued packets with conflicting or missing evidence, including legacy dynamic queues. Keep distinct subsecond observations while suppressing exact replays.
- Clean up interrupted setup writes, roll back credentials on failed activation and keep disabled modes safe on storage errors.

## 0.17 — 2027-01-02

- Require the assigned honeypot observation for Suricata alerts as well as dedicated connections and login events.
- Keep SSH and Telnet findings separate across WAN destinations. Select a single report per source without disclosing the local target.
- Test missing, partial and matching sensor evidence, the one-port override, exploit signatures and multi-address logins.

## 0.16 — 2027-01-02

- Switch between light and dark views across TSR and try the black LCARS (Alpha) report.
- Share the graphite, green and amber palette across the reporter, setup, handbook, offline tools and website. Follow the system until a mode is selected.
- Add section links and curved rails to LCARS HTML reports. Standard HTML reports include a script-free appearance switch.
- Update Grafana panel colors for snapshots and Loki. Grafana retains control of the dashboard background.

## 0.15 — 2027-01-02

- Add step-by-step log connection guides in Setup, on the project site and in the offline archive.
- Show input-specific help, copyable commands and links to the relevant chapters when source checks fail.
- Document existing syslog receivers, labelled feeds, WAN snapshots and sensor exports. No new listener or service is installed.
- Clarify community support and add an optional PayPal link on GitHub and the project website.

## 0.14 — 2027-01-02

- Try six synthetic reporting scenarios in the browser and compare one-port and two-port decisions.
- Add a public project site with Docker instructions, screenshots, the LCARS report, FAQ and versioned downloads.
- Build the examples from the reporter simulation and the FAQ from the README. Check the static site at desktop and mobile widths.
- Wait for Grafana's local country boundaries and validate the returned GeoJSON independently of the visible map canvas.

## 0.13 — 2027-01-01

- Explain how to report firewall and honeypot evidence, reduce false reports and compare the two destinations.
- Add the CI badge, a contribution guide, a security policy and a privacy-preserving field test template.
- Reconstruct the test history from successful runs on tagged commits. Package tested previews with an offline dashboard and checksums.

## 0.12 — 2027-01-01

- Add an optional network-isolated log reader for each WAN. Read filterlog, Zeek JSON, Suricata EVE and supported decoy logs from a private folder.
- Discover files, record counts, interfaces and capture labels in setup. Apply suggestions to a preview draft and verify WAN ownership separately.
- Explain missing files, duplicate names, stale snapshots and invalid timestamps. Include a tailored file list and optional helpers in the setup kit.
- Add terminal folder setup and exercise the complete preview path in the browser and in a disposable Docker project.

## 0.11 — 2027-01-01

- Replace file-age-only Cowrie readiness with explicit v1 health records. Empty markers now hold weak findings.
- Include a local systemd health helper with a five-minute warm-up on startup and after interruptions.
- Accept health records from existing sanitized relays and hold a weak scan when its source also touched an authentication port.

## 0.10 — 2027-01-01

- Add source health, heartbeat warnings, clock checks and the latest provider outcome to the console.
- Read optional local Zeek, pfBlockerNG and HAProxy snapshots independently of reporting and export aggregate Prometheus gauges.
- Generate separate Compose projects for named WANs and monitoring-only LAN, DMZ or other segments.
- Separate packet decoding and provider wire formats from the evidence policy and delivery ledger.
- Normalize tracked text to LF for consistent archives across hosts.

## 0.09 — 2027-01-01

- Inspect verified events, displaced scans, held decisions and eligible firewall packets during authorized setup checks.
- Add optional, operator-initiated AbuseIPDB checks and ISC Global INFOCon with local caching.
- Import GeoLite2 ASN CSV files locally and look up the most specific network for each inspected source.
- Keep older Cowrie authentication ports out of the Zeek-only list when disabling the legacy feed.

## 0.08 — 2027-01-01

- Separate dedicated TCP ports from SSH and Telnet authentication evidence.
- Match normalized observations from six configurable honeypot adapters to unique Zeek WAN sessions.
- Generate a private collector plan, BSD WAN snapshot helper and Alloy configuration in setup.
- Add an optional network-isolated collector with a read-only sensor mount and a separate output volume.

## 0.07 — 2027-01-01

- Show a fixed five-minute test timeline with the final decision for each destination.
- Recognize Zeek records stamped at connection start or completion and identify implausible timestamps in setup.
- Requeue direct DShield 401, 403 and 429 rejections with backoff. Never replay an uncertain transmission.

## 0.06 — 2027-01-01

### Added

- Replay six synthetic reporting scenarios in the console before setup or from the wizard using draft rules.
- Compare scan minimums, step through delayed Cowrie evidence and inspect separate AbuseIPDB and DShield decisions.
- Exercise request construction and duplicate suppression with isolated in-memory ledgers and simulated provider responses.

## 0.05 — 2027-01-01

### Changed

- Require two distinct destination ports by default for scans and decoy probes. Preserve saved values, including one. Show the minimum in both setup paths and the reporter console.
- Enable a single destination from preview with its explicit terminal command and credentials. There is no additional confirmation prompt.
- Retry invalid terminal answers in place, keep disabled destinations off and explain missing Zeek configuration before requesting a key.

### Fixed

- Require a single loopback Host header for console pages, status, health and setup.
- Explain record, UTF-8 byte and time limits. Discard incomplete input windows and stop starting new Loki queries once the poll budget expires.

## 0.04 — 2027-01-01

### Added

- Configure one trusted WAN boundary in a four-step browser wizard using a short-lived terminal link.
- Inspect local files or a terminal-authorized Loki endpoint for matching labels and capture settings.
- Check timestamps, WAN ownership, inbound packets, Zeek handshakes, Suricata correlation and optional sanitized Cowrie events before saving.
- Explain warnings at the affected setup step and require fresh checks after edits.
- Preserve disabled destinations and keep live configuration read-only in the wizard. Delivery controls remain in the terminal.
- Test browser setup, private access, configuration changes, Docker storage and a disposable Loki instance.

## 0.03 — 2027-01-01

### Added

- Start a portable Docker reporter with a read-only console and interactive setup.
- Review AbuseIPDB and SANS DShield independently. Each requires explicit activation.
- Read trusted Loki streams or a bounded local feed. Validate WAN snapshots, inbound blocks, Suricata signatures and exact Zeek handshakes.
- Optionally correlate sanitized Cowrie failures by protocol and prefer stronger evidence over pending scans.
- Persist attempts before transmission. Separate confirmed addresses, HTTP delivery, failures and uncertain results.
- Include optional reporter counters in the Grafana Loki export.

### Scope

- No live submissions in development or tests. No honeypot deployment, reputation scoring or automated firewall changes.

## 0.02 — 2027-01-01

### Added

- Map blocked events and highlight the top countries using embedded Natural Earth boundaries.
- Load GeoLite2 City or GeoIP2 City locally for IPv4 and IPv6. Keep fictional locations in the demo.
- Download GeoLite2 City with a separate interactive helper. No database or credentials are bundled.
- Opt into coarse location data in Grafana snapshots, Loki dashboards, JSONL and print reports.
- Test coverage, special address exclusions, malformed inputs and browser data removal.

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
