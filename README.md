> [!WARNING]
> **Work in Progress (WIP)**
> This project is under active development.
> Features may change or be incomplete.

# ThreatSignalRelay

*Observe. Correlate. Report.*

[![Automated tests](https://github.com/tinschi/threat-signal-relay/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/tinschi/threat-signal-relay/actions/workflows/checks.yml)
[Interactive demo](https://tinschi.github.io/threat-signal-relay/#demo) · [Releases](https://github.com/tinschi/threat-signal-relay/releases) · [Test history](docs/validation.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

**ThreatSignalRelay (TSR) 0.21** is a self-hosted, open-source firewall and
honeypot reporter for **AbuseIPDB** and **SANS DShield**. It runs with Docker
Compose. Send eligible inbound blocks from pfSense or compatible OPNsense
logs to DShield. For AbuseIPDB, TSR checks Zeek TCP connections against
Suricata alerts or dedicated honeypot activity to reduce false reports.

Both destinations start in **preview**. See why TSR would send or hold a
report before enabling either destination. Try six synthetic incidents
without an API key, firewall or honeypot. Grafana and GeoLite2 are optional.

> Every report should make the internet safer. Every false report can make it worse.

**New here?** [Try the five-minute reporting example in your browser](https://tinschi.github.io/threat-signal-relay/#demo).
Compare the two scan thresholds and see when failed SSH logins replace
a pending scan. The public demo only replays fictional observations.
Keep real logs and setup codes on your own host.

**Already installed?** Open **Reporter → Troubleshoot** or run the local
diagnostic in the project directory. Append `--json` for a support report
you can review before sharing with a person or AI assistant.

```sh
docker compose exec -T reporter python -m reporter.doctor
```

[Docker startup, SSH and error codes](docs/troubleshooting.md) ·
[Enable pfSense or OPNsense logging](https://tinschi.github.io/threat-signal-relay/log-guide.html#firewall) ·
[FortiGate and UFW dashboard imports](https://tinschi.github.io/threat-signal-relay/log-guide.html#imports)

## What problems does ThreatSignalRelay solve?

### How can I automatically report attacks to AbuseIPDB?

Connect a [Zeek WAN capture and Suricata alerts or dedicated decoys](docs/sources.md).
Check your public addresses and exclusions. Compare candidates with the
original observations in preview. [Enable AbuseIPDB in the terminal](docs/reporter.md#activate-or-stop-one-destination)
only after reviewing the evidence. DShield can stay in preview.

### How can I submit pfSense or OPNsense firewall logs to DShield?

Supply a [compatible filterlog stream](docs/sources.md#files-to-supply)
from one trusted WAN. TSR checks the interface, direction, public destination
and packet details. A blocked inbound SYN can qualify for DShield without
Zeek. HTTP delivery alone does not confirm ingestion by the
[SANS Internet Storm Center](https://isc.sans.edu/howto.html).

### How does TSR reduce false reports from spoofed IP addresses?

A blocked SYN or an IDS alert alone cannot qualify for AbuseIPDB.
TSR requires one matching, completed TCP handshake with plausible timing
on the trusted WAN sensor. It also checks ownership and exclusions.
A handshake alone does not establish malicious intent.
See the [decision rules](docs/reporter.md#decision-rules).

### How do I combine Cowrie, Zeek and Suricata?

Assign only dedicated decoy ports. Correlate Cowrie failures with the
public endpoints and event times seen by Zeek. The [collector guide](docs/collector.md)
also covers OpenCanary, Heralding, Dionaea, Conpot and T-Pot. Only explicit
Cowrie failures, including those in T-Pot, count as failed logins.

### What if a port scan turns into a brute-force attempt?

TSR holds a qualifying scan for five minutes. Three distinct, correlated
login failures for the same source, WAN target and protocol within that
window outrank the scan. SSH and Telnet are counted separately.
[Replay the case in Test mode](docs/reporter.md#test-mode).

### What has been tested on real networks?

The [verification record](docs/validation.md) distinguishes simulated tests,
disposable Docker stacks and field observations. No production deployment
or live provider acceptance is claimed. [Known limits](docs/validation.md#known-limits)
include capture placement, log formats and provider responses.

## Start the reporter

**Still setting up your logs?** Follow the [log connection guide](https://tinschi.github.io/threat-signal-relay/log-guide.html)
for [pfSense](https://tinschi.github.io/threat-signal-relay/log-guide.html#pfsense),
[OPNsense](https://tinschi.github.io/threat-signal-relay/log-guide.html#opnsense),
Zeek, Suricata, honeypots and Grafana Loki. The same handbook is available
offline in [reporter/log-guide.html](reporter/log-guide.html). Open it from
the extracted archive or choose **How do I connect my logs?** in Setup.
TSR expects an existing exporter or receiver for remote syslog.

Extract the project on a host with Docker Compose v2.

**Already have firewall or sensor logs?** Put logs from one trusted WAN in
`local/sources/`. Use `filter.log` for DShield or Zeek `conn.log` and Suricata
`eve.json` for AbuseIPDB. See the [log folder guide](docs/sources.md) for
supported formats, dynamic addresses and optional honeypots. Start the
isolated reader and reporter together.

```sh
docker compose --profile sources up -d --build
docker compose run --rm setup web
```

Press Enter for local files. Open the private link and select **Log folder**.
Choose **Inspect source** and review **Use suggestions** before confirming
the WAN and capture settings.

**For the demo, Loki or an existing `events.jsonl` feed**, start the reporter
from the project directory with

```sh
docker compose up -d --build
docker compose run --rm setup web
```

**Want to try it first?** The first command alone starts the local console.
Open `http://127.0.0.1:8787` and choose [Test mode](docs/reporter.md#test-mode).
Follow a scan as new evidence arrives, compare one and two ports, and see
what each destination would receive. All six examples run with synthetic
events and simulated responses. No feed, keys or setup link required.

Enter a trusted Loki base URL at the terminal prompt, or press Enter for a local
file. Open the **private link** printed in your terminal. It expires in 20 minutes.
You can also open `http://127.0.0.1:8787/setup/` and paste the setup code.
Use a protected loopback tunnel for a remote Docker host.

Choose **Inspect source** to discover files or collector labels. Verify your WAN boundary,
select optional evidence and choose **Run checks**. The [setup wizard](docs/reporter.md#source-checks)
explains missing feeds, timing problems, mismatched labels and incomplete
handshakes. **Save preview** never enables a submission. The reporter console
is at `http://127.0.0.1:8787`. No TrueNAS-specific paths, database server,
public ports, device logins or privileged containers are required.

| Destination | Required evidence | What a successful response means |
| --- | --- | --- |
| AbuseIPDB | Owned WAN target, approved alert or designated decoy, one matching Zeek TCP handshake, rank and cooldown checks | API returned the submitted address |
| SANS DShield | Eligible inbound block on the configured WAN interface and owned destination | HTTP delivery only. Verify ingestion separately |

A firewall that drops the initial SYN protects the service. That event may
qualify for DShield. It cannot provide the completed handshake TSR requires
for AbuseIPDB. An isolated decoy can supply additional evidence. No honeypot
is installed by this project. The optional sanitized Cowrie input is off by default.
The [honeypot collector](docs/collector.md) supports Cowrie, OpenCanary, Heralding,
Dionaea, Conpot and T-Pot. Other TCP decoys can use dedicated Zeek-only ports.

**Upgrading a Cowrie collector?** A touched `auth.ready` file can no longer
clear a hold. Use a [service-aware heartbeat](docs/collector.md#cowrie-service-health)
or supply v1 heartbeats with a sanitized login feed. Allow five minutes
after a service restart.

New setups require **two distinct destination ports** for a scan from one
source to one WAN target. Repeated hits on the same port count once. Change
the minimum under **Evidence** or in terminal setup. Existing values are
preserved. See [decision rules](docs/reporter.md#decision-rules) for details.

Open the **Evidence inspector** under **Run checks** to see verified events,
held findings and stronger evidence for the same source. Optional
[network and reputation context](docs/intelligence.md) adds cached AbuseIPDB
confidence, GeoLite2 ASN and ISC Global INFOCon. All lookups are opt-in.
Context cannot authorize a report.

Open **System health** to check source activity, heartbeats, clock skew and
provider responses. The [monitoring guide](docs/monitoring.md) covers optional
Zeek, pfBlockerNG and HAProxy snapshots, Prometheus metrics, independent WAN
profiles and monitoring-only LAN, DMZ and other segments.

**Before enabling delivery**, read the [reporter guide](docs/reporter.md),
validate your labels, timestamps, WAN ownership and exclusions, and inspect
both previews. The terminal enable command activates the selected destination
as soon as you supply credentials. There is no further confirmation prompt.
This is an early release with synthetic integration tests.
No live provider submission is part of the test suite.

## Open the offline workspace

1. Download and extract the source archive, then open [index.html](index.html)
   in a modern browser. Keep the `src` folder next to it. A standalone HTML build
   also works without the source tree.
2. Explore **Overview** and **Events**. The demo passes 2,037 synthetic records
   through the same parsers used for local imports.
3. In **Settings**, edit a firewall profile or create one for each log source.
   Pick the firewall type and the UTC offset for timestamps without a zone.
   Choose **Save profiles**.
4. Choose **Import logs**. Select the matching profile, then open a UTF-8 log
   file or paste one record per line. **Use sample** lets you try a profile
   before loading local data.
5. In **Reports**, pick an output, choose **Standard** or **LCARS (Alpha)**, select
   the sections you want and download the file. See the [Grafana guide](docs/grafana.md).

Use the sun and moon buttons in the header to change appearance. TSR follows
your system until you choose a mode. Standard HTML reports open in that mode.
LCARS (Alpha) reports use a black background. For Grafana, select its dark theme.

The first successful local import replaces the demo. Later imports append to
the same session, so you can compare different firewalls. Invalid imports leave
existing events intact. Open the data badge at the top right to clear the
session or reload the demo. Editing a profile never changes existing records.

## Optional source map

The demo has fictional locations. For your own logs, choose **Settings → GeoLite2 City**
and select an extracted City database. The map counts blocked observations by coarse
source region. It cannot determine reputation, intent or eligibility for a report.
The [map guide](docs/geoip.md) covers the optional download, file selection and exports.

## Supported inputs

The table below covers the **offline workspace and CLI**. The DShield
reporter accepts pfSense-compatible filterlog records. FortiGate and UFW
imports are for analysis and exports only. See the [reporter inputs](docs/reporter.md#evidence-inputs).

| Profile | CLI key | Expected input |
| --- | --- | --- |
| pfSense | `pfsense` | [Raw filterlog CSV](https://docs.netgate.com/pfsense/en/latest/monitoring/logs/raw-filter-format.html), including common syslog wrappers |
| OPNsense | `opnsense` | [Packet filter CSV](https://github.com/opnsense/ports/blob/master/opnsense/filterlog/files/description.txt) or filterlog syslog messages |
| FortiGate | `fortigate` | [FortiOS key-value traffic logs](https://docs.fortinet.com/document/fortigate/7.6.5/administration-guide/363127/local-in-policy), including `type="traffic"` and `srcintf` |
| Linux UFW | `ufw` | Kernel logs with UFW markers such as `[UFW BLOCK]` or `[UFW ALLOW]` |

IPv4 and IPv6 records are supported. Each input must use one format. TSR reads
log text, without logging in to devices, listening on a syslog port or importing
firewall configuration backups. An existing collector can pipe continuously
to the optional CLI.

- Up to 5 MiB per browser import, 8,192 characters per line and 50,000 records
  per session. A line with missing TCP or UDP ports is rejected.
- Counts represent log records. Repeated lines count again. A port label is a
  conventional service name, never proof of application traffic.
- **Observed** means the log provides no clear allow or block decision, for
  example a UFW audit or a FortiGate session close.
- Time filters end at the most recent event in the selected profile. Times
  are displayed in UTC. An asterisk marks a supplied offset, an inferred
  year or import time. For yearless syslog, TSR uses the file modification
  date or the current time as a reference, allowing one day of clock skew.
  Prefer explicit UTC timestamps for historical data and daylight-saving transitions.
- Parsing is tested against synthetic fixtures. Firmware variants and truncated
  syslog messages may require changes. Check the rejected-line counts.

## Privacy and evidence

The Docker reporter is the only component that can submit events. It reads
trusted feeds independently of browser imports. It retains a private SQLite
ledger and never uses a location, reputation score or firewall label as proof.
The console shows aggregate results without source addresses. The offline
workspace and the Node CLI have no connection to the submission queue.

The browser holds event rows in memory and masks imported IPs by default.
Masking is a display option. Saved profiles and appearance preferences use
local storage where available. Each site or port has its own preference.
Choose neutral profile names. Clear the session after use and
remove saved profiles through browser site settings if needed.
Downloads persist wherever you save them. Static reports include counts,
ports, UTC times and optionally coarse source locations, which can still disclose activity patterns. Review them
before sharing. The optional JSONL stream includes one record per observation
and requires its own access controls and retention policy.

## Optional command line

Use Node.js 22 or newer for optional offline exports. The Docker reporter uses
Python 3.12 or newer and the standard library.
The following commands use a POSIX shell and write files outside the source tree.

```sh
node bin/tsr.js --demo --palette lcars > ../demo-dashboard.json
node bin/tsr.js --firewall pfsense --input ../firewall.log --format html > ../report.html
node bin/tsr.js --firewall ufw --format jsonl < ../ufw.log > ../events.jsonl
node bin/tsr.js --format loki --palette lcars --map --reporter > ../loki-dashboard.json
node bin/tsr.js --help
```

PowerShell users can write UTF-8 explicitly with `node bin/tsr.js --demo | Set-Content -Encoding utf8 ../demo-dashboard.json`.
The CLI reads UTF-8 stdin by default. Diagnostics go to stderr. Check the exit
code before using an output file. Use `--offset=-05:00` for a negative offset.

## Community

This is a community-driven spare-time project. Support is provided on a best-effort basis, as time permits. Contributions, improvements and forks are always welcome.

Read [CONTRIBUTING.md](CONTRIBUTING.md) for a first change, a reproducible
test case and the release process. Follow [SECURITY.md](SECURITY.md) for
sensitive issues.

## Development

```sh
node --test tests/core.test.js tests/geo.test.js
python -m unittest discover -s tests -p 'test_*.py'
node tests/check-project.cjs
node bin/build.js
```

The build places a portable HTML file and the license in `dist/`. The optional
browser and integration checks use Playwright with Chromium. The stack check
also requires Docker on Linux. See the [test workflow](.github/workflows/checks.yml).

The browser and CLI share [input adapters](src/core.js) and
[report generators](src/reports.js). The [reporter policy](reporter/policy.py)
evaluates the original evidence and keeps the [delivery ledger](reporter/delivery.py)
separate. The reduced dashboard stream cannot be used to reconstruct submissions.

To extend the reporter, pair a diagnostic header reader with a strict
[firewall decoder](reporter/firewalls.py). Keep WAN ownership, inbound
direction, protocol and flag checks in the shared policy. The only active
reporter format is raw pfSense-compatible filterlog. A new format also needs
explicit selection, collector support and negative tests for ambiguous input.

The [provider adapters](reporter/providers.py) define fixed endpoints, payloads,
success criteria and permitted retry codes. Adding a service also requires
separate credentials, opt-in mode controls, a ledger policy, preview behavior
and simulated responses. No dynamic adapter loading or user-defined submission
URLs are supported.

When contributing, include synthetic fixtures, update the [changelog](CHANGELOG.md)
and keep the interface, documentation and commit messages in English.
Avoid production logs, private addresses, configuration exports and credentials.
Each finished change gets a separate commit. To roll back the standalone app,
open the previous release in a clean browser profile.

## Acknowledgments

I could not have built ThreatSignalRelay without the help of ChatGPT 6.2 Sol
and Codex 6.3 Astra.

## License

The project's original source code is licensed under the
[GNU Affero General Public License, version 3 only](LICENSE) (`AGPL-3.0-only`).
The bundled boundaries come from [Natural Earth](https://www.naturalearthdata.com/about/terms-of-use/) (public domain).
No third-party location database is included. Third-party tools retain their respective licenses.

## ☕ Support the project

ThreatSignalRelay is developed in my spare time and will always remain free and open source.

If you find it useful and would like to support its continued development,
feel free to [buy me a cup of Earl Grey](https://paypal.me/ThreatSignalRelay "PayPal"). Hot. 🖖

Every contribution is appreciated, never expected.
