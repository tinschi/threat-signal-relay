# Reporter guide

The reporter evaluates evidence for one WAN boundary. This release has two
independent destinations. Neither requires Grafana, GeoLite2 or a honeypot.

```text
Trusted Loki streams or a local labelled file
    ├─ WAN ownership and exclusions
    ├─ WAN filterlog blocks ────────────────────────────► DShield preview
    └─ Suricata + Zeek WAN + optional sanitized logins ─► AbuseIPDB preview
                           │
                   Independent mode checks
                           │
                SQLite ledger before each POST
                           │
             Provider response and local counters
```

## First start

1. From the extracted folder run `docker compose up -d --build`. Check
   `docker compose ps`. Open `http://127.0.0.1:8787` on the Docker host.
   The read-only console starts with empty counters. The health check covers
   the local service. Review the worker status and last poll separately.
2. Run `docker compose run --rm setup` in a private terminal. Choose **Loki**
   if an existing collector already labels your streams, or **files** for
   one rolling local input. Enter the firewall job, hostname label and actual
   WAN interface. Use exact values from the collector.
3. Enter only public WAN addresses you control, separated by commas.
   Choose `dynamic` only with the snapshot feed described below. Exclude your
   other networks, provider infrastructure and authorized test sources.
4. Configure the Zeek WAN capture for AbuseIPDB, or skip it to use DShield
   alone. Leave the Cowrie input off unless you operate a dedicated decoy and
   trust its sanitized feed. Saving setup returns **both** destinations to
   preview and removes their saved keys. The service polls every 30 seconds.
5. Check the console for held events, excluded packets and candidate categories.
   Compare each decision with original records on the trusted source. The UI
   shows up to five recent AbuseIPDB decisions without IPs. The preview
   considers the current evidence window. Live mode starts at a new boundary.

The console is local and has no built-in authentication. Keep the port bound to
loopback. For a remote Docker host use an authenticated tunnel or a protected
reverse proxy with access controls. Run a separate project, state volume and
local port for each independent WAN boundary. Do not mount the Docker socket.

## Evidence inputs

The reporter consumes unmodified message bodies, using **trusted labels**
assigned by a collector. Prevent tenants and untrusted senders from injecting
records or overriding labels. Never use public syslog, attacker-controlled
hostnames or forged receipt times as authoritative evidence. Synchronize clocks.
Each timestamp is UTC in nanoseconds. Browser imports, demos and reduced
`tsr1` dashboard records cannot qualify.

| Input | Default job | Application | Body |
| --- | --- | --- | --- |
| Firewall blocks | firewall | filterlog | Raw pfSense or compatible OPNsense filterlog CSV after removing the syslog envelope |
| WAN snapshots | firewall | wan-addresses | `WAN_TARGETS_V1` followed by a space and comma-separated owned addresses |
| Signatures | firewall | suricata | Suricata fast alert starting with `[gid:sid:rev]`, classification, priority and TCP endpoints |
| Handshakes | zeek | zeek_conn | Zeek conn JSON with `capture_node` and `capture_interface` from the WAN capture |
| Failed logins | cowrie-auth | auth | Optional strict, sanitized v1 records only |

Every stream requires an exact `job`, `application` and `hostname` label.
Snapshots and alerts also require the configured `facility` label, initially
`local0`. Hostname values for the firewall, Zeek and decoy are independent.
A missing or mismatched label yields no eligible observations. Standardize
labels in the collector or adjust the fields in [Settings](../reporter/config.py)
inside the private state volume while the worker is stopped. Keep both modes
in preview during changes. Preserve exact values when editing `settings.json`.
The interactive defaults are one distinct qualified scan port and at most
100 AbuseIPDB attempts per rolling day. `scan_ports` can increase the threshold.
`daily_limit` accepts 1 through 1,000. Stay within your provider allowance.

**Loki** uses the [range query API](https://grafana.com/docs/loki/latest/reference/loki-http-api/#query-logs-within-a-range-of-time)
at the chosen base URL from the container. Use a protected, read-only endpoint
or an authenticated proxy on a trusted network. Credentials in URLs, redirects
and embedded tokens are unsupported. Prefer HTTPS. A host's loopback address
inside a container refers to that container. Full pages split into smaller time
ranges. An incomplete query, malformed response or excessive volume pauses the
poll. The limit is 50,000 matched rows or 32 MiB of message bodies per poll.

**Files** reads `local/input/events.jsonl` through a read-only mount. Have the
trusted collector atomically replace a newline-terminated, UTF-8 snapshot
covering the most recent 33 minutes, at most 64 MiB. Allow the container user
(UID 10001) to read it. Each row has an integer `time_ns`, a `labels` object and
a single-line `line` string of at most 16,384 characters. This example uses a
documentation address that cannot qualify for delivery.

```json
{"time_ns":1800000000000000000,"labels":{"job":"firewall","application":"wan-addresses","hostname":"edge","facility":"local0"},"line":"WAN_TARGETS_V1 192.0.2.10"}
```

This first release supports pfSense-style packet evidence for DShield.
FortiGate and UFW imports are available in the tactical workspace. Their
normalized actions alone lack the packet evidence required by this reporter.

## Decision rules

- A dynamic WAN event needs matching snapshots bracketing the event, at most
  180 seconds apart. A conflict, `NONE`, stale snapshot or gap cannot authorize
  delivery. Fixed targets must be exact addresses. Local, documentation,
  excluded and known owned sources are rejected.
- DShield considers the last 15 minutes of inbound `match,block,in` on the
  configured WAN interface. TCP needs an initial SYN, optionally with ECN flags.
  UDP excludes common service replies and DHCP. The reporter batches up to
  1,000 packets per 30 minutes. Repeated inputs are deduplicated.
- AbuseIPDB needs a completed TCP handshake (`S+h+A` in Zeek history), zero
  missed bytes, an accepted connection state, a single matching tuple and
  plausible timing on the configured WAN node and interface. Connections can
  arrive late. The review window is 30 minutes. No address translation is
  inferred. An IDS alert alone is insufficient.
- A qualifying scan signature or connection to an explicitly designated decoy
  port is rank 1, category 14. It waits five minutes for stronger evidence.
  A reviewed exploit needs both a matching signature family and an approved
  identifier. It is rank 3, category 15. The initial allowlist is in
  [the policy module](../reporter/policy.py). No proprietary rules are bundled.
- The optional existing Cowrie feed provides rank 2. Require three distinct
  failed logins in five minutes from the same source, on the same owned target
  and protocol, each uniquely correlated with a Zeek WAN session.
  SSH uses categories 18 and 22. Telnet uses 18. Protocols must qualify
  independently. For designated ports, hold weak evidence if the latest ready
  heartbeat is older than 150 seconds or reports a failure.
- Choose the strongest candidate per source. A confirmed lower rank can
  escalate after 930 seconds. Equal, weaker, failed and unconfirmed attempts
  stay suppressed for 24 hours. An unknown transport outcome never triggers
  an automatic replay. Rate limits and backend errors apply a backoff.

## Optional sanitized login feed

Use only a dedicated, isolated honeypot with an existing trusted one-way relay.
No honeypot or relay is installed. Never label an ordinary SSH or Telnet service
as a decoy. Enabling a port treats a verified unsolicited connection to it as
weak evidence, even before a qualifying set of failed logins exists.

Version 1 accepts exactly the following fields. A heartbeat has `v`, `kind`
(`heartbeat`), `ts` and boolean `ready`. A failure has `v`, `kind`
(`login_failed`), `id` (64 lowercase hexadecimal characters), `ts`,
`session_start`, `ip`, `sport` and `dport`. Timestamps are integer nanoseconds,
ports are integers and `dport` must be a designated 22 or 23. Reject extra
fields, especially usernames, passwords, payloads and commands. Protect the
source address and limit retention at the collector as well.

## Activate or stop one destination

Review the [AbuseIPDB API](https://docs.abuseipdb.com/api/v2),
[category definitions](https://www.abuseipdb.com/categories) and
[SANS DShield submission guidance](https://isc.sans.edu/howto.html).
Confirm your right to share the data and exclude authorized activity.
Each enable command requires preview mode, a private terminal and typed
confirmation. Run **only the one you intend to activate**.

| Destination | Enable real delivery | Return to preview |
| --- | --- | --- |
| AbuseIPDB | `docker compose run --rm setup enable abuseipdb` | `docker compose run --rm setup preview abuseipdb` |
| SANS DShield | `docker compose run --rm setup enable dshield` | `docker compose run --rm setup preview dshield` |

Replace `preview` with `off` to disable a destination. To stop the service
immediately run `docker compose stop reporter`. Do not assume a request already
in progress can be recalled. The web console never changes settings.

AbuseIPDB receives the source address, categories, timestamp and a generated
description including destination ports. A matching returned address confirms
the API response. DShield receives **both IP addresses**, ports, timestamp,
protocol, IP version and flags. Successful HTTP transport does not establish
SANS ingestion. Verify receipt in your provider account. Keep any native
DShield honeypot feed separate and avoid overlapping data.

## Operations

The named state volume contains `settings.json`, mode-specific credentials in
owner-only files and `reporter.sqlite`. Protect it like the original logs.
Secrets are stored in plaintext on this private volume. Use encrypted storage,
restrict host access and never share it. The ledger records attempts before
HTTP requests. It retains source addresses for AbuseIPDB and unsent DShield
packets. Attempted packet bodies are cleared. Records age out on healthy
polls after 24 hours. Secure backups and SQLite journals separately.
Only the aggregate [reporter status](grafana.md#reporter-status) goes to stdout.

Use `docker compose logs --tail 10 reporter` to check recent polls. Empty
counters can mean missing labels. A paused worker indicates unavailable input,
invalid configuration, an incomplete query or a storage fault. Inspect those
locally before resuming. Never post raw diagnostics or keys in a public issue.

For upgrades or rollback, return both modes to preview, stop the worker and
back up the volume securely. Check out the selected release and rebuild with
`docker compose up -d --build`. Verify the preview before any activation.
Keep the ledger intact. Never restore an old sending state or reuse a preview
file as a live feed. An ordinary restart can retain unattempted DShield packets
within the same trust boundary. A change to that boundary expires the queue.
