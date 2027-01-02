# System health and perimeters

Open **System health** on the reporter console. A quiet source can mean
there was no traffic. Compare the last event age, source checks and heartbeat
before treating it as a collector failure. The container health check only
tests whether the local HTTP service answers.

## Default WAN

The existing `docker compose up -d --build` workflow still uses the default
project and `http://127.0.0.1:8787`. The reporter still evaluates one trusted
WAN per project. For a single WAN you do not need a named profile.

**System health** shows counts and ages for configured input streams. It
flags waiting WAN snapshots, missing authentication heartbeats, and local
file timestamps over five seconds ahead. Loki range queries end at the poll
time and cannot reveal records beyond that time.

Read `source_health` in `/status.json` or graph `tsr_feed_<source>_health`
from `/metrics`, for example `tsr_feed_dnsbl_health`.

| Console | JSON | Gauge | Meaning |
| --- | --- | --- | --- |
| Ready | `current` | 3 | Recent input was received. Reporting eligibility is checked separately. |
| Quiet | `quiet` | 2 | The read succeeded with no matching events, or only healthy login heartbeats. |
| Stale | `stale` | 1 | The latest available record, heartbeat or snapshot exceeded its freshness window. |
| Unavailable | `unavailable` | 0 | A read failed, required readiness is missing or a snapshot is unreliable. Check the console detail. |

Login heartbeats expire after 150 seconds and WAN snapshots after 180 seconds.
New login events cannot refresh a heartbeat. For event-only feeds the reporter
checks the available window (15 minutes for blocks, 30 minutes for other events).
An empty window cannot distinguish an idle network from a stopped upstream sender.
A shared read failure appears as `input`. Feeds that could not be assessed are
omitted. Optional monitor files appear after first detection.

Each destination shows the latest delivery outcome within 24 hours when
available. HTTP 401 and 403 warrant an account check. HTTP 429 indicates a
rate limit. A rejected DShield batch can be queued again. An uncertain
submission stays suppressed. A DShield HTTP success only confirms transport.
Preview does not make an API request to test credentials.

## Named profiles

From the repository root, use Python 3.12 or newer to generate a profile.
Choose a different name and free loopback port for each boundary.

```sh
python -m reporter.perimeters uplink-a wan 8801
python -m reporter.perimeters uplink-b wan 8802
python -m reporter.perimeters inside lan 8803
python -m reporter.perimeters services dmz 8804
python -m reporter.perimeters lab other 8805
```

The generator creates directories and prints the commands. It never starts
a service or copies an existing configuration. For example, to start the
first WAN and the DMZ, run

```sh
docker compose --env-file local/uplink-a/profile.env up -d --build
docker compose --env-file local/uplink-a/profile.env run --rm setup web
docker compose --env-file local/services/profile.env up -d --build
```

Open `http://127.0.0.1:8801` for WAN or `http://127.0.0.1:8804` for DMZ.
The setup command prints a private link on the selected WAN port. For the
[optional collector](collector.md), use the same project selection.

```sh
docker compose --env-file local/uplink-a/profile.env -f compose.yaml -f compose.collector.yaml up -d --build
```

For the [log folder reader](sources.md), use `local/uplink-a/sources/` for
this WAN's files. Start it with the WAN reporter using the same profile.

```sh
docker compose --env-file local/uplink-a/profile.env --profile sources up -d --build
docker compose --env-file local/uplink-a/profile.env run --rm setup web
```

- Always use the matching `--env-file` for status, updates, setup, collector,
  context commands and shutdown. Remove conflicting shell overrides for
  `COMPOSE_PROJECT_NAME` and `TSR_*`. The worker checks its [Compose project name](https://docs.docker.com/compose/how-tos/project-name/)
  against the profile and zone. Keep the generated file private and intact.
- A WAN profile has its own project, state, keys, settings, cache, queue and
  loopback port. Replace `local/` with `local/uplink-a/` in input examples.
  Each WAN starts with empty state. A new profile does not inherit cooldowns.
  Separate projects cannot coordinate duplicate suppression or account limits.
  Never feed overlapping observations to two live workers. Keep secondary
  projects in preview if they share a provider account.
- LAN, DMZ and other profiles display local monitoring snapshots only.
  The worker skips the ledger and delivery pipeline. The setup page, setup
  API and terminal setup are disabled. The offline simulator remains available.
- Use one consistent source of truth for each directory. The generator
  refuses to overwrite an existing profile and reserves port 8787 for the
  default. Check for other processes using the chosen ports.

## Optional monitoring snapshots

Place only the files you want to monitor under `local/monitor`, or under
`local/<profile>/monitor`. Use a dedicated directory readable by UID 10001.
Publish complete newline-terminated UTF-8 snapshots by atomic replacement.
A separate reader checks the read-only mount every 30 seconds. No monitoring
record is converted into report evidence.

| File | Expected format | Display |
| --- | --- | --- |
| `dns.log` | Zeek JSON with `ts`, `query` and optional `rcode_name` or `rcode` | DNS records and NXDOMAIN count |
| `ssl.log` | [Zeek TLS JSON](https://docs.zeek.org/en/current/logs/ssl.html) with `ts` and boolean `established` | Records and established sessions |
| `notice.log` | Zeek JSON with `ts` and `note` | Notice count |
| `weird.log` | Zeek JSON with `ts` and `name` | Anomaly count |
| `capture_loss.log` | [Zeek capture loss](https://docs.zeek.org/en/current/logs/capture-loss-and-reporter.html) JSON with `ts` and `percent_lost` | Highest sample in the window |
| `dnsbl.log` | [pfBlockerNG](https://github.com/pfBlockerNG/pfBlockerNG/blob/devel/docs/misc/alerts-reports-pipeline.md) DNSBL CSV with a `DNSBL-` prefix and group in column 7 | Records and distinct non-empty groups |
| `ip_block.log` | pfBlockerNG IP CSV with timestamp first, action in column 5 and IP version in column 6 | Block rows and IPv6 count |
| `haproxy.prom` | [HAProxy Prometheus exposition](https://www.haproxy.com/documentation/haproxy-configuration-tutorials/alerts-and-monitoring/prometheus/) from one scrape | Sum of frontend sessions and cumulative HTTP requests |

Zeek rows use UTC epoch seconds. Only the last 30 minutes contribute to
their counters. Future events over five seconds ahead are excluded. Use a
rolling window for CSV files. The reader counts rows, including repeated
rows, and uses the file modification time for freshness. For HAProxy, export
`haproxy_frontend_current_sessions` and `haproxy_frontend_http_requests_total`
once per frontend. The latter can reset when HAProxy restarts. A scrape older
than five minutes is stale. Use a single exporter per file.

Each file is limited to the last 2 MiB and 10,000 complete lines. A line
over 16 KiB, an invalid row, truncation or a missing final newline marks a
partial sample. Incomplete HAProxy totals are suppressed. A source that
disappears after detection is flagged until it returns or the reader restarts.
Domain names, addresses, rule names and exporter labels stay out of the results.

## Prometheus

For a Prometheus process on the same host, scrape
`http://127.0.0.1:8787/metrics` or the profile's port. The endpoint follows
the same loopback Host policy as the console. Keep it private. These fixed
numeric gauges contain no dynamic labels. For example, inspect
`tsr_worker_running`, `tsr_monitor_only`, `tsr_monitor_timestamp_seconds`,
`tsr_loss_peak_loss_pct`, `tsr_dns_nxdomain` and `tsr_haproxy_sessions`.
Check freshness and `*_current` alongside values. Missing data can mean the
source is optional, unreadable or has not produced a complete sample.
