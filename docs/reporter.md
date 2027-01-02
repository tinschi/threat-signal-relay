# Reporter guide

Each reporter evaluates evidence for one WAN boundary. This release has two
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

If you already export firewall or sensor logs, start with the
[log folder guide](sources.md). It covers the optional reader, automatic
label assignment and the WAN checks. For Loki or a prepared file, follow
the steps below.

1. From the extracted folder run `docker compose up -d --build`. Check
   `docker compose ps`. Open `http://127.0.0.1:8787` on the Docker host.
   The read-only console starts with empty counters. The health check covers
   the local service. Review the worker status and last poll separately.
2. Run `docker compose run --rm setup web` in a private terminal. Enter the
   trusted Loki base URL as seen by the container, without credentials or
   query parameters. For a local file, press Enter on first setup. If you have
   a previous Loki URL, Enter keeps it and `-` allows only files. Open the
   private link or enter the code under **Setup**. Choose **Inspect source**
   to find candidate labels. Verify the hostname and actual WAN interface.
3. Enter only public WAN addresses you control, separated by commas.
   Choose `dynamic` only with the snapshot feed described below. Exclude your
   other networks, provider infrastructure and authorized test sources.
4. Configure the Zeek WAN capture for AbuseIPDB, or skip it to use DShield
   alone. Review **Minimum distinct destination ports** under **Evidence**.
   Leave the Cowrie input off unless you operate a dedicated decoy and
   trust its sanitized feed. Choose **Run checks** and review each result.
   **Save preview** preserves disabled destinations. The web wizard cannot
   change a live configuration. The service polls every 30 seconds.
5. Check the console for held events, excluded packets and candidate categories.
   Compare each decision with original records on the trusted source. The UI
   shows up to five recent AbuseIPDB decisions without IPs. The preview
   considers the current evidence window. Live mode starts at a new boundary.

The status console is unauthenticated. Keep its port bound to loopback.
Use an authenticated tunnel to the Docker host's loopback port if working
remotely. All console routes, including `/status.json` and `/health`, require
a single local Host header (`127.0.0.1`, `localhost` or `[::1]`, optionally
with a port). The setup API also checks the browser origin. Health probes
should use the loopback address. Compose gives the reporter a dedicated
bridge. The console checks the socket peer on both reads and writes,
allowing loopback and the container's default IPv4 gateway. It ignores
forwarded address headers. If a local port forwarder uses another source,
set `TSR_CONSOLE_PEERS` to its exact IP (comma-separated for several) and
recreate the reporter. Never add an untrusted proxy or expose the host port.
These checks do not authenticate individual users on the same host.
For a different local port, open
`/setup/` on the forwarded port and enter the code. Run a separate project,
state volume and local port for each independently managed WAN boundary.
See [System health and perimeters](monitoring.md) to create isolated profiles
and inspect optional local monitoring data.
Do not mount the Docker socket.

## Test mode

On the reporter console, choose **Test mode** for a built-in example with
Zeek, a dedicated SSH decoy and both destinations. This works immediately
after `docker compose up -d --build`. The example uses its own policy even
when the worker is already configured.

To try a draft, open the private wizard and choose **Test these settings**
on the **Evidence** step. The simulation uses your WAN mode, Zeek and Cowrie
choices, scan minimum, daily limit and disabled destinations. It substitutes
fictional addresses and sensor labels. A comparison only changes the view.
Close the panel to return to the original draft.

Choose a scenario to see the entire five-minute timeline and its outcome.
Times are minutes and seconds after the first observation. These outcomes
assume the built-in policy and the two-port minimum.

| Scenario | What to look for |
| --- | --- |
| Scan followed by failed logins | At 01:30 two failures have arrived. At 02:00 the third failure replaces the scan. At 05:00 the total remains one report. |
| Repeated alerts on one port | Two alerts count as one port. Compare minimums of 1 and 2 at 05:00. |
| Scan across two ports | A scan qualifies at 05:00. |
| Firewall blocks the first SYN | DShield receives a simulated packet. AbuseIPDB lacks a handshake. |
| Alerts without a complete handshake | The alerts cannot qualify for AbuseIPDB. |
| Unowned WAN destination | Both destinations reject evidence outside the WAN boundary. |

The simulator passes generated records through the reporter's label filter,
evidence rules, request builders and duplicate checks. Every case uses an
empty in-memory ledger and a local stand-in for both providers. It cannot
read provider keys, send submissions, populate the worker's queue or authorize
a save. A running worker continues on its own schedule.

Use **Run checks** separately for feed connectivity, actual labels, timestamps
and WAN evidence. Review your exclusions and verify provider acceptance
separately. The simulator cannot test either against fictional data.

## Source checks

The private link is a temporary operator credential. Never send it to the
project, include it in screenshots or paste it into a public chat. It allows
inspection of local collector labels and the saved input configuration,
including configured WAN targets and exclusions. Remote reads are restricted
to the Loki URL authorized in the terminal. The browser has no provider key
fields. The setup API never reads provider keys, calls a submission endpoint,
writes to the ledger or modifies the worker during a check. An independently
running live worker keeps operating during diagnostics.

**Inspect source** samples the last 33 minutes of local data or up to 60
recent Loki records per configured application. Only bounded label and
interface suggestions are shown. IP literals are omitted from suggestions.
Select the correct suggestion for each source and verify it independently.
Expand **Application and sensor labels** if your collector uses other names.
Selecting a sensor never turns on the Cowrie feed.

**Run checks** uses the reporter's input reader and evidence policy. Counts
are evidence matches before daily limits, cooldowns and delivery history.
They are separate from submitted reports. The wizard shows the affected
step for each warning. Correct the setting and run the checks again.

Expand a source under **Evidence inspector** for UTC timestamps, public
destination ports, verified event types and the decision for that source.
See [private inspection and optional context](intelligence.md) for sampling
limits and the separate terminal commands.

| Result | What to check |
| --- | --- |
| Unavailable input | Confirm the mounted file, read access, complete lines, Docker DNS or Loki authorization. Check the URL from inside the reporter network. |
| No matching rows | Inspect labels, capitalization, application and facility. A quiet window can also have zero matches. |
| Wrong timestamp units or clock skew | Supply integer UTC nanoseconds and synchronize the collector, sensor and Docker host clocks. |
| No stable WAN interval | Verify the publisher and bracket each event with identical snapshots within 180 seconds. Never classify LAN traffic as WAN to pass a check. |
| Missing or ambiguous handshake | Check capture node, interface, connection state and direction before NAT. Look for duplicate Zeek feeds. A blocked SYN is expected on a protected service. |
| Stale Cowrie heartbeat | Verify the trusted relay, ready flag and clock. Do not send raw login records. |
| Below scan threshold | Compare the number of distinct verified destination ports for each source and target. A single port is expected to stay below the default. |

Input errors block saving. Review and acknowledge warnings before saving a
preview. Recheck after changes or after five minutes. Saving, ending the
session or issuing another link invalidates the previous link. To revoke
access manually, run `docker compose run --rm setup revoke`. Closing a tab
alone does not revoke the private link. Keep it private for its entire life.

For terminal-only setup use `docker compose run --rm setup`. Invalid answers
repeat the affected question. The scan minimum appears when Zeek is selected.
Saving preserves disabled destinations, returns active ones to preview and
removes saved provider keys. Declining to save leaves the configuration and
keys untouched. Run the web wizard separately to verify the evidence sources.

## Evidence inputs

The [log connection guide](https://tinschi.github.io/threat-signal-relay/log-guide.html)
covers each input from source to preview. In Setup, open **How do I connect
my logs?** for the selected input. Guide links open a separate local tab
and leave the draft in place. The setup timer continues while you read.

**Log folder** reads a [private WAN log folder](sources.md) through a
network-isolated reader. It keeps selected evidence fields, assigns labels
locally and uses the same decision rules as the other sources. The terminal
shortcut is `docker compose run --rm setup folder`.

**Loki** and **Local file** use unmodified message bodies with **trusted labels**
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
New configurations default to `scan_ports=2` and `daily_limit=100` AbuseIPDB
attempts per rolling day. Existing installations with a saved value of `1`
keep that value on upgrade. The web wizard accepts a scan minimum of 1 through
65,535 and a daily limit of 1 through 1,000. Stay within your provider allowance.

**Loki** uses the [range query API](https://grafana.com/docs/loki/latest/reference/loki-http-api/#query-logs-within-a-range-of-time)
at the chosen base URL from the container. Use a protected, read-only endpoint
or an authenticated proxy on a trusted network. Credentials in URLs, redirects
and embedded tokens are unsupported. Prefer HTTPS. A host's loopback address
inside a container refers to that container. Full pages split into smaller time
ranges. An incomplete query, malformed response or excessive volume pauses the
poll. The limit is 50,000 matched rows or 32 MiB of message bodies per poll.

**Local file** reads `local/input/events.jsonl` through a read-only mount. Have the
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
  arrive late. The collector can timestamp the row with the Zeek start
  time (within 1 ms of `ts`) or at completion (up to two seconds early)
  or later. The session must have ended by the poll. The review window
  is 30 minutes. No address translation is
  inferred. An IDS alert alone is insufficient. A port assigned to a
  honeypot sensor also requires an observation matching that exact Zeek
  session, even for an approved exploit signature.
- Scan alerts require **two distinct destination ports** by default. Each
  port needs its own matching WAN handshake. Ten alerts on port 22 count as
  one port. A qualifying alert on port 23 from the same source to the same
  target within the review window can supply the second port.
- Verified connections to designated decoys use the same minimum, counted
  separately from scan alerts over the two minutes ending at the latest
  decoy connection. With one dedicated port and the default minimum, a
  connection alone cannot qualify. Failed login evidence can still qualify.
- Setting the minimum to `1` allows a single qualifying scan alert or decoy
  connection. Both are rank 1, category 14. The five-minute wait for stronger
  evidence starts at the first qualifying observation. Review the preview for
  legitimate traffic before switching to live delivery.
- A reviewed exploit needs both a matching signature family and an approved
  identifier. It is rank 3, category 15. The initial allowlist is in
  [the policy module](../reporter/policy.py). No proprietary rules are bundled.
- The optional existing Cowrie feed provides rank 2. Require three distinct
  failed logins in five minutes from the same source, on the same owned target
  and protocol, each uniquely correlated with a Zeek WAN session.
  SSH uses categories 18 and 22. Telnet uses 18. Protocols must qualify
  independently. Combine SSH and Telnet only for the same WAN target.
  The target stays local. When a source also has a verified handshake on a designated
  authentication port, hold its weak findings until the latest heartbeat is
  ready and at most 150 seconds old. This applies even to a scan on other
  ports. Stronger, independently verified evidence keeps its priority.
  See [service health](collector.md#cowrie-service-health) for the restart delay.
- Choose the strongest candidate per source. A confirmed lower rank can
  escalate after 930 seconds. Equal, weaker, failed and unconfirmed attempts
  stay suppressed for 24 hours. An unknown transport outcome never triggers
  an automatic replay. Rate limits and backend errors apply a backoff.

## Optional sanitized login feed

Use only a dedicated, isolated honeypot with a trusted one-way relay or
the [optional collector](collector.md). Never label an ordinary SSH or Telnet service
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
Each enable command requires preview mode and a private interactive terminal.
Run **only the one you intend to activate**. Enter the numeric user ID for
DShield, then the hidden key. AbuseIPDB only prompts for its key. Use Ctrl+C
to cancel before submitting the key. Once the key passes the local format
check, the selected destination is enabled for the next poll **without a
second prompt**. This command does not verify acceptance by the provider.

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
Secrets are stored in plaintext on this private volume. Setup stages writes in
private files, flushes them and cleans up on errors. Enabling commits the mode
only after saving the key. If the mode write fails, setup removes the new key.
Disabling commits the safer mode before deleting credentials. The next locked
setup session retries interrupted cleanup. Use encrypted storage,
restrict host access and never share it. The ledger records attempts before
HTTP requests. It retains source addresses for AbuseIPDB and unsent DShield
packets. Attempted packet bodies are cleared before transmission. Only a
direct DShield rejection with HTTP 401, 403 or 429 restores a batch to the
queue. Check credentials on 401 or 403. Retries respect the batch interval
and `Retry-After` in seconds or HTTP date format. Missing or invalid values
default to one hour. Requeued packets expire 24 hours after the observation.
Timeouts, ambiguous responses, interrupted sends and server errors never
trigger automatic replays. The AbuseIPDB policy is unchanged. Records age out on healthy
polls after 24 hours. Secure backups and SQLite journals separately.
Only the aggregate [reporter status](grafana.md#reporter-status) goes to stdout.

Start with [Troubleshoot and local diagnostics](troubleshooting.md).
Use `docker compose logs --tail 10 reporter` privately to check recent polls. Empty
counters can mean missing labels. The console and logs show a reason when
processing pauses. The worker retries after 30 seconds. An incomplete read
is discarded in full. Persistent overload will continue to pause processing.
The reporter runs each HTTP exchange in a short-lived child with a wall-clock
budget. The parent stops the child on timeout, including during a slow
response. A timed-out submission has an unknown outcome and stays suppressed.
Input files must be regular files. Publish completed snapshots atomically
and restrict write access to the trusted producer.

| Message | What to check |
| --- | --- |
| More than 50,000 matched records | Check for duplicate ingestion and narrow the collector labels to the required WAN streams. |
| Matched message bodies exceed 32 MiB | Count UTF-8 bytes across matched messages. Exclude unrelated streams at the collector. |
| Input exceeds 64 MiB | Atomically replace the local file with a complete rolling 33-minute snapshot. |
| Input exceeded 60 seconds | Check Loki range query latency, collector load and storage speed. |

Preserve complete evidence windows. Sampling can hide conflicting sessions or
stronger evidence. Never post raw diagnostics or keys in a public issue.

For upgrades or rollback, return both modes to preview, stop the worker and
back up the volume securely. Check out the selected release and rebuild with
`docker compose up -d --build`. Verify the preview before any activation.
Keep the ledger intact. Never restore an old sending state or reuse a preview
file as a live feed. An ordinary restart can retain unattempted DShield packets
within the same trust boundary. A change to that boundary expires the queue.

TSR identifies replays by the observed nanosecond timestamp and normalized
packet fields. DShield receives seconds. Two distinct packets in one second can
therefore look identical to the receiver. Preserve the original event times
and avoid overlapping feeds.

For dynamic WANs the ledger saves the two agreeing snapshot times around
each queued observation alongside its checked destination. Delivery requires
a fresh feed and validates the event time, packet identity and original
interval. A later address change is valid. Missing proof (including older
dynamic queues) or a contradictory snapshot within that interval excludes
the packet. The snapshot times are internal and never sent to DShield.
