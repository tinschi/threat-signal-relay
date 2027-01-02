# Honeypots and local collection

These adapters read logs from existing, isolated sensors. All are optional.
Keep normal services and authorized probes out of the decoy list. Never open
ports on a production firewall for this project.

For a single trusted WAN, the [log folder reader](sources.md) can read
supported sensor logs directly alongside `filter.log`, `conn.log` and
`eve.json`. It assigns labels locally. The port policy and service health
requirements below apply to both collection methods.

## Choose a port policy

On **Evidence**, enable the trusted Zeek WAN capture. A port in **Zeek only**
can contribute a verified TCP connection without a separate sensor feed.
For example, enter `22,23,8080` only if all three are dedicated decoys.

Under **Require matching honeypot logs**, put each port in exactly one
sensor's field instead. A matching observation and a unique Zeek connection
are required for every AbuseIPDB finding on that port, including scan
and exploit alerts. Use the same public source IP, source port, TCP destination
port and event time at both sensors. The observation must fall within the
connection, allowing one second of clock skew. No NAT or proxy mapping is
guessed. Keep separate boundaries for sensors that share a public port.

Enable **Correlate failed logins** independently for dedicated SSH or Telnet.
A checked service designates its own port as a decoy. Older saved Cowrie
configurations retain their 22/23 assignments. Other ports such as 8080
do not need a Cowrie heartbeat. The default two-port threshold still applies
to weak probes. Three distinct failures within five minutes on one protocol
take priority independently of that threshold.

## Use the isolated collector

1. Choose **Local file**. On **Evidence**, choose **Download collector kit**.
   The kit contains private sensor labels. Store it outside source control.
2. Extract `plan.json` into `local/collector`. Its labels must match the
   wizard. Provide each input listed in `START.md`. Publish complete, rolling
   33-minute snapshots as newline-terminated UTF-8 JSON, one object per line.
   Keep the source directory private, readable by container UID 10001.
3. From the project directory start both containers with the same Compose files.

```sh
docker compose -f compose.yaml -f compose.collector.yaml up -d --build
```

4. The collector reads only `local/collector`, runs with networking disabled
   and atomically publishes to a separate volume. The reporter sees that
   volume read-only in place of `local/input`. The collector cannot access
   provider keys. Refresh the kit after changing assignments. Inspect the
   collector logs for skipped rows. Invalid snapshots invalidate the output.
5. Run **Inspect source** and **Run checks** again. Verify labels, WAN ownership
   and exclusions. Save a preview and compare it with the original sensor data.
   To return to an existing file feed, recreate the reporter with the base
   Compose file and stop the optional collector. Preserve the state volume.

## Source formats

| File | Expected input |
| --- | --- |
| `filterlog.jsonl` | pfSense-compatible filterlog CSV after removing the syslog envelope, wrapped with the original UTC timestamp |
| `suricata.jsonl` | Suricata fast alert in the same envelope. An empty complete file is valid for a quiet or decoy-only installation |
| `wan.jsonl` | Dynamic WAN snapshots in that envelope. The kit includes a BSD `ifconfig` example for the selected interface |
| `zeek.jsonl` | Dedicated WAN [Zeek conn.log JSON](https://docs.zeek.org/en/current/reference/logs/conn.html). Missing capture labels are added from the plan. Existing labels are preserved for verification |
| `cowrie.jsonl` | [Cowrie JSON events](https://docs.cowrie.org/en/stable/OUTPUT.html) with the peer tuple, timestamp and session. A connection event must precede an explicit failed login |
| `opencanary.jsonl` | [OpenCanary JSON](https://github.com/thinkst/opencanary/blob/master/opencanary/logger.py) with `utc_time`, `src_host`, `src_port` and `dst_port` for supported TCP service log types |
| `heralding.jsonl` | [Heralding session JSON](https://github.com/johnnykv/heralding) with source and destination ports. Authentication attempts alone are insufficient |
| `dionaea.jsonl` | [Dionaea log_json](https://dionaea.readthedocs.io/en/stable/ihandler/log_json.html) with `timestamp` and nested accepted TCP `connection.local` and `connection.remote` |
| `conpot.jsonl` | [Conpot JSON](https://github.com/mushorg/conpot/blob/master/conpot/core/loggers/json_log.py) with `timestamp`, `src_ip`, `src_port`, `dst_port` and a supported TCP `data_type` |
| `tpot.jsonl` | [T-Pot Logstash](https://github.com/telekom-security/tpotce/blob/master/docker/elk/logstash/dist/logstash.conf) normalized document or `_source` with `@timestamp`, `type`, `src_ip`, `src_port` and `dest_port` |
| `auth.jsonl` | [Sanitized v1 failures](reporter.md#optional-sanitized-login-feed) for authentication ports without a native Cowrie or T-Pot binding |
| `auth.ready` | A v1 JSON heartbeat from an independent supervisor. A file timestamp alone is ignored |

For the first three files use the exact form
`{"time_ns":1800000000000000000,"line":"WAN_TARGETS_V1 192.0.2.10"}`.
The example address cannot qualify. For pfSense, forward firewall events to
a trusted local syslog receiver through a protected channel. Keep the original
event time and CSV body. Run the generated WAN script on the actual BSD
firewall once a minute through an existing trusted scheduler, inspect the
addresses and collect its output. The script prints one row and makes no
configuration changes. LAN addresses, carrier NAT and missing snapshots
require investigation.

## Cowrie service health

**Upgrade from 0.10 and earlier.** Replace any job that only touches
`auth.ready`. The collector reads the embedded timestamp and the boolean
`ready` flag. A missing, empty, malformed, future or stale marker keeps weak
findings on hold. File copies cannot refresh that timestamp.

Choose the option that fits your source.

- If you already have a service-aware relay, keep its v1 heartbeats with
  the sanitized failures in `auth.jsonl`. This works without a separate
  marker for a fully sanitized feed. A negative heartbeat keeps weak findings
  on hold for five minutes even if a newer positive heartbeat arrives.
  In a mixed deployment the sanitized feed needs its own fresh heartbeat.
- With native Cowrie events, the private collector kit includes
  `cowrie-health.py` when login correlation is enabled. Run the helper on
  the systemd host that runs Cowrie. Specify the actual log and an existing
  private output directory. Reserve the file `auth.ready` in that directory
  for the helper. It replaces that file atomically.

```sh
python3 cowrie-health.py --unit cowrie.service --log /path/to/cowrie.json --output-dir /path/to/private-status
```

The helper uses [systemctl show](https://man7.org/linux/man-pages/man1/systemctl.1.html)
every 30 seconds. It checks for a running service, a stable invocation ID
and a readable regular log. It reads no log contents, needs no provider key
and makes no network connections. Run it unprivileged under a local supervisor.
Copy the JSON over a trusted one-way channel, keeping the original timestamp.
Publish it next to the collector inputs with read access for UID 10001.

On startup, a service restart, a failed check, a publication failure or a
probe gap over 90 seconds, readiness requires another 300 continuous seconds.
The helper cannot verify a remote forwarding queue. If an intermediate
relay is used, it must withhold readiness during loss or backlog. For
T-Pot or multiple sources use a supervisor covering **all** selected feeds.
If both heartbeat sources are present, an unhealthy one prevents readiness.
A heartbeat expires after 150 seconds.

## Snapshot handoff

Rebuild the reporter and collector together when upgrading to 0.19.
The collector override enables `TSR_COLLECTED=1` on the reporter, which
requires an internal generation timestamp and byte count. Snapshots expire
after 90 seconds, even if a failed write also prevents invalidation. The
collector tries to invalidate or remove its output on failure and retries
every 30 seconds. The separate log folder reader also expires snapshots
after 90 seconds. Direct, operator-supplied `events.jsonl` files keep their
existing format and require no extra header.

## Trust boundaries and compatibility

Only explicit `cowrie.login.failed` records in Cowrie or a T-Pot Cowrie
document become login evidence. Other adapters supply observations. The
collector drops passwords, usernames, commands and session payloads from
decoy output. Keep raw logs private. Missing fields, unknown versions and
unsupported protocols cannot qualify. Timezone-free sensor timestamps are
interpreted as UTC. Synchronize sensors and preserve source ports.

For a separate trusted pipeline, the kit includes an optional
[Alloy process configuration](https://grafana.com/docs/alloy/latest/reference/components/loki/loki.process/).
Set `TSR_EVIDENCE_FILE` to an append-only stream of validated, normalized
collector rows ordered as `time_ns`, `labels` and `line`. Set `TSR_LOKI_PUSH_URL`
to a private write endpoint. Avoid tailing repeatedly replaced snapshots.
Sensor streams use `job=tsr-decoys`, `application=observation` and the lower-case
adapter name as `hostname`. The message has exactly `v=1`, `kind=observation`,
`ts` in nanoseconds, `ip`, `sport` and `dport`. Never trust labels from log text.
