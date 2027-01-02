# Grafana reports

Open **Reports** and choose a format. The **Standard** palette is the default.
It uses amber for blocks and green for allowed events.
**LCARS (Alpha)** uses amber for totals, coral for blocked events, periwinkle for
allowed events, mauve for observations and peach for source counts.

- **Grafana snapshot or Loki** — Both exports set panel colors. For Standard,
  choose the sun or moon to match the target Grafana theme before exporting.
  The CLI defaults to the dark palette. For LCARS (Alpha),
  select **Dark** in [Grafana preferences](https://grafana.com/docs/grafana/latest/administration/organization-preferences/).
  Grafana controls the page theme and panel layout. The JSON uses native panels.
- **Printable report** — Standard HTML opens in the workspace mode and has an
  independent light/dark switch. LCARS (Alpha) always opens on black with curved
  rails and links to the selected sections on larger screens. Both work offline
  without scripts. Enable background graphics when printing LCARS in color.

## Snapshot from a file or demo

1. Choose a firewall profile and a time range at the top of **Reports**.
   Filters on the Events table only affect that table.
2. Select **Grafana snapshot**. Review the event count and timestamps.
3. Pick a color scheme and optional sections. Click **Download dashboard**.
4. In Grafana, open **Dashboards → New → Import**, upload the JSON and
   select **Import**. See [Grafana's import instructions](https://grafana.com/docs/grafana/latest/visualizations/dashboards/build-dashboards/import-dashboards/).

The exported file is a classic dashboard with embedded
[Grafana snapshot data frames](https://github.com/grafana/grafana/blob/v13.0.1/public/app/features/dashboard-scene/serialization/transformSceneToSaveModel.ts).
It contains up to twelve panels, including a scope note, five totals, activity over
time, three tables and an optional [source map and country ranking](geoip.md).
It needs no external data source. It never publishes
to a snapshot service. To update the numbers, generate a fresh file.

For a simple handout, choose **Printable report** instead. Open the downloaded
HTML locally and use your browser's print dialog to save a PDF.

## Live data with an existing Loki installation

This optional path is independent of the browser session. The browser only
generates a dashboard template. An operator must connect their own collector.

```text
Firewall log → TSR command line → filtered JSONL → Alloy → Loki → Grafana
```

1. Send one firewall format at a time to the CLI. This Linux example follows
   new lines only and appends the output to a separate, restricted file.
   Use operator-controlled paths outside the source tree.

   ```sh
   umask 077
   tail -n 0 -F /var/log/ufw.log | node bin/tsr.js --firewall ufw --format jsonl >> /var/log/tsr/ufw.jsonl
   ```

   Create the output directory first and grant the reader access to that file.
   The JSONL stream includes normalized time, time provenance, firewall family,
   action, protocol, IP version and destination port where available. It omits
   addresses, interface names, profile names, source ports and raw log lines.
   A stream has no checkpoint or replay protection. Repeated inputs count again.
   Plan rotation, retention and monitoring outside the CLI.

2. Review [the Alloy example](../examples/tsr.alloy) before using it. Set
   `TSR_LOG_FILE` to the absolute path of the filtered JSONL file as seen by
   Alloy. Set `TSR_LOKI_PUSH_URL` to your authorized Loki push endpoint.
   The example assumes a trusted local connection. Configure authentication
   and transport protection for your environment. It reads the timestamp,
   drops the filename label and sets `job="tsr"`. Never point it at raw logs.
   See the [Alloy file source](https://grafana.com/docs/alloy/latest/reference/components/loki/loki.source.file/)
   and [processing stages](https://grafana.com/docs/alloy/latest/reference/components/loki/loki.process/).

3. Check recent entries in Grafana Explore with the following LogQL query.

   ```logql
   {job="tsr"} | json | __error__="" | schema="tsr1"
   ```

4. In **Reports**, select **Grafana with Loki**, pick sections and colors,
   then import the downloaded file. Select your Loki data source when prompted.
   The template uses a six-hour window, a one-minute refresh and
   [Loki metric queries](https://grafana.com/docs/loki/latest/query/metric_queries/).
   The timeline uses [Grafana's automatic interval](https://grafana.com/docs/grafana/latest/datasources/loki/template-variables/).

## Reporter status

The [Docker reporter](reporter.md) writes a compact JSON status line to
standard output after each poll. Route only these lines from one reporter
through a trusted collector to a separate Loki job named `tsr_reporter`.
For example, select the container's stdout in an existing Alloy setup, unwrap
the Docker log envelope and assign the job label. Keep the numbers as JSON fields.
No access to the Docker socket is required by the reporter.

In the offline workspace select **Reports → Grafana with Loki → Reporter status**
or add `--reporter` to the Loki export command. Four extra panels display the
most recent running poll in five minutes. They show rolling 24-hour counts of
confirmed AbuseIPDB addresses, DShield packets delivered by HTTP, failed attempts
and uncertain outcomes. Missing data stays missing. The DShield counter cannot
confirm ingestion. Use the local console to verify the current operating mode.

The tactical map uses a separate `tsr` stream. The optional reporter counters
never depend on location data or a GeoLite2 license.

## Troubleshooting

- **No events in a local report** — confirm the selected format, check rejected
  lines, then reset the time and firewall selectors.
- **Blank snapshot** — import the JSON as a dashboard. Older installations may
  lack the built-in snapshot query support used by the target Grafana version.
  Use the standalone HTML export as a fallback.
- **Empty live panels** — check the selected Loki source, the Explore query,
  the range and the timestamps. Loki can reject historical or out-of-order
  events. A snapshot import never sends data to Loki.
- **Repeated counts** — each input line is one observation. Do not feed the
  same log through two collectors or re-import overlapping files.
