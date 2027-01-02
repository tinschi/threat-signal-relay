# Connect a WAN log folder

For step-by-step export instructions, open the [log connection guide](https://tinschi.github.io/threat-signal-relay/log-guide.html#folder).
An [offline copy](../reporter/log-guide.html) ships with the project. Its
firewall examples assume an existing, trusted syslog receiver.

Use **Log folder** when your firewall or sensors already export logs to the
Docker host. The optional reader assigns local labels and prepares evidence
without Loki, a collector plan or a hand-built `events.jsonl`. It never logs in
to your devices. You supply and refresh the files.

## Start with one source

1. Create a private `local/sources/` directory under the project and allow
   container UID 10001 to traverse it and read the files. Use **one trusted
   WAN** per folder. Keep unrelated hosts and untrusted writers out.
2. Start with `filter.log` for DShield or `conn.log` plus `eve.json` for
   AbuseIPDB. Use all three for both destinations. For a changing public
   address, include `wan.jsonl` as described below.
3. Start the optional reader and open setup from the project directory.

```sh
docker compose --profile sources up -d --build
docker compose run --rm setup web
```

4. Press Enter for local files on first setup. With a saved Loki URL, type
   `-` to restrict setup to local files. Open the private link. A fresh reader
   snapshot selects **Log folder** on first setup. You can also select it
   yourself. Allow up to 30 seconds for a refresh.
5. Choose **Inspect source**. Review the files, recent counts and ignored
   rows. **Use suggestions** updates the draft with available firewall,
   Zeek and Suricata inputs. Check the actual WAN interface and the Zeek
   capture. An interface seen in a log can be internal.
6. Confirm your WAN addresses and exclusions. Select dedicated decoy ports
   only if you operate them. Choose **Run checks** and compare the results
   with the original logs. Resolve errors, review warnings and choose
   **Save preview**. Both destinations start in preview. An existing
   disabled destination stays off.

For terminal setup, use `docker compose run --rm setup folder`. Use the
web wizard for discovery and source checks. On a
[named WAN](monitoring.md#named-profiles), supply the same `--env-file` on
every command. Keep **Log folder** separate from the
[plan-based collector](collector.md#use-the-isolated-collector).

## Files to supply

Use one name per row. Each JSON log contains one object per line. A quiet
source can supply an empty file. On **Evidence**, **Download collector kit**
lists the inputs for your draft and includes the relevant optional helpers.

| File | What to provide |
| --- | --- |
| `filter.log` | One dedicated pfSense or compatible OPNsense filterlog stream. See the accepted headers below. Alternatively use `filterlog.jsonl` with a timestamped CSV body. |
| `conn.log` or `zeek.jsonl` | Dedicated WAN [Zeek connection log](https://docs.zeek.org/en/current/reference/logs/conn.html) in JSON format. Preserve the original timestamp, endpoints, UID, duration, state, history and missed bytes. |
| `eve.json` | [Suricata EVE](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html) with TCP alerts. Keep the original timestamp, endpoints, protocol, signature, GID, SID, revision and severity. Alternatively use `suricata.jsonl` with a timestamped fast alert. |
| `wan.jsonl` | Timestamped `WAN_TARGETS_V1` observations from your firewall for dynamic WAN ownership. |
| `cowrie.json`, `opencanary.json`, `heralding.json`, `dionaea.json`, `conpot.json` or `tpot.json` | [Supported sensor records](collector.md#source-formats). Each name also accepts `.jsonl`. OpenCanary also accepts `opencanary.log`. Assign ports explicitly on **Evidence**. |
| `auth.jsonl` | Optional [sanitized login failures](reporter.md#optional-sanitized-login-feed) and v1 heartbeats from a trusted relay. |
| `auth.ready` | A [v1 health record](collector.md#cowrie-service-health) for native Cowrie or T-Pot login correlation. The supervisor must cover all selected authentication feeds. |

**Firewall.** Select RFC 5424 in the [pfSense log settings](https://docs.netgate.com/pfsense/en/latest/monitoring/logs/settings.html).
Use a protected path to a trusted receiver. Route only the firewall's
`filterlog` records to this file. Keep the original event time with year and
timezone, and the [filterlog CSV](https://docs.netgate.com/pfsense/en/latest/monitoring/logs/raw-filter-format.html)
unchanged. The reader accepts these layouts. Replace the placeholders with
the sender's original values.

```text
<PRI>1 TIMESTAMP HOST filterlog PID MSGID - CSV
TIMESTAMP HOST filterlog[PID]: CSV
```

The second form also accepts `filterlog:` without a PID. Use an ISO timestamp
such as `2027-01-01T10:00:00.123456Z`. Legacy timestamps like `Jan 1 10:00:00`
are ambiguous. Never substitute file time or receiver time.

**Zeek and Suricata.** Use a single WAN capture per folder. The reader keeps
existing `capture_node` and `capture_interface` values. Missing values come
from the capture you verified in setup. Check that the sensors see the same
public endpoints and source ports. A matching completed TCP handshake is
required for AbuseIPDB. A decoy-only installation can deselect Suricata and
use [dedicated ports](collector.md#choose-a-port-policy) with Zeek.

**Dynamic WAN.** The kit includes `wan-snapshot.sh` for a BSD firewall when
dynamic addressing is selected. Verify the interface, collect its output
once a minute on the firewall and keep a rolling `wan.jsonl`. For this file
and the two timestamped alternatives above, use the
[collector envelope](collector.md#source-formats) with integer `time_ns`
and string `line`. TSR needs observations on both sides of the event. It
never infers address ownership from a log destination.

## Keep the reader healthy

- Publish regular, newline-terminated UTF-8 files. Avoid symlinks. Rotate
  with atomic replacements that retain the last 33 minutes, including the
  overlap across rotations. The reader scans each file from the beginning
  on every pass and ignores rotated filenames. Synchronize all clocks.
- Each file is limited to 64 MiB, 100,000 lines and 256 KiB per line.
  The combined snapshot is limited to 64 MiB. The reporter still limits
  each poll to 50,000 matched rows and 32 MiB of message bodies.
- For a missing or stale snapshot, check `docker compose --profile sources ps`
  and `docker compose logs --tail 10 sources`. A snapshot expires after
  90 seconds. Rerun **Inspect source** after fixing permissions, duplicate
  aliases, incomplete writes or invalid timestamps. **Run checks** lists
  missing selected files. A fresh snapshot alone cannot prove that a
  quiet upstream exporter is still running.
- The reader has no network or access to reporter state and provider keys.
  It processes every recognized file in the folder, even before selection.
  Supply only the logs you intend to process. The reporter reads a separate
  `prepared` volume and uses the selected feeds for decisions. That volume
  contains sensitive IP addresses, ports and event metadata. Protect it and
  the raw inputs. The latest snapshot persists when the reader stops.
- To switch away, first put any live destinations in preview or turn them
  off. Check and save the new source in the wizard, then stop the reader
  with `docker compose --profile sources stop sources`. Keep the project
  volumes to preserve settings and the delivery ledger.
