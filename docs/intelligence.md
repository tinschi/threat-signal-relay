# Private evidence inspection

Open the [setup wizard](reporter.md#source-checks), select the trusted feeds and choose **Run checks**.
Expand a source in **Evidence inspector** to see the events behind the decision.
For example, a scan can be superseded by three verified failed logins.
The selected finding appears first. An eligible finding still has to pass
the live boundary, cooldowns, queue checks and provider limits.

- Only the authorized setup session can open the inspector. Source numbers are
  temporary. Match the UTC times, public destination ports and signature IDs
  against local sensor records. The inspector omits IPs, source ports, session
  identifiers, account data, raw payloads and provider keys.
- It shows up to 20 sources, three findings per source and 20 events per
  finding. Login samples show up to ten events per protocol. Check the
  aggregate counters if the full window contains more evidence.
- Up to ten recent qualifying DShield packets appear separately. A verified
  block does not establish a TCP handshake. A stale WAN feed holds delivery.
- A check recomputes the window. It does not retrieve the historical decision
  for a previously sent report. No trace is saved by the wizard.

## Optional context

The worker and browser never initiate reputation or global status requests.
The commands below run in a separate container without the reporter state or
its delivery keys. Only the local context volume is shared with the reporter,
which mounts it read-only. Choose **Check again** after a context update.

### AbuseIPDB confidence

```sh
docker compose run --rm intel reputation
```

Enter a public source address from your own records. A cache miss discloses
that address to the [AbuseIPDB CHECK endpoint](https://docs.abuseipdb.com/api/v2)
and consumes a lookup. Supply the API key only at the hidden terminal prompt.
The request asks about the last 30 days. TSR checks the returned address and
stores a hashed lookup key, timestamp, country code when available and
confidence score. A score of 100 cannot promote a finding, change a category
or bypass the hold. A low score cannot clear a verified event either.

Reuse lasts 24 hours. Old entries are ignored immediately upon expiry and
pruned on the next successful lookup. The cache holds up to 10,000 entries.
Treat it as private. Hashes of public IPs can be matched against known addresses.
Clear cached API responses with `docker compose run --rm intel clear`.

### Local network names

Place the extracted [GeoLite2 ASN CSV](https://dev.maxmind.com/geoip/docs/databases/asn/)
files in `local/context`. Use `GeoLite2-ASN-Blocks-IPv4.csv`,
`GeoLite2-ASN-Blocks-IPv6.csv` or both. Keep your database and license private.

```sh
docker compose run --rm intel import-asn
```

Each successful import replaces the full index. Include both files on each
refresh to retain coverage of both address families. A failed import rolls
back. The most specific matching prefix supplies the AS number and operator
name. Shared networks can contain many unrelated users. For location maps,
see the separate [GeoLite2 City workflow](geoip.md).

### Global situation

```sh
docker compose run --rm intel infocon
```

This requests the [ISC Global INFOCon level](https://isc.sans.edu/diary/12796)
without sending an incident or a source IP. The result is displayed for one
hour when checks have matching input. The command reuses a fresh result.
There is no scheduled refresh. A missing or unreadable cache leaves the
reporting policy unchanged.
