#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
const fs = require('node:fs');
const { once } = require('node:events');
const { parseArgs } = require('node:util');
const core = require('../src/core.js');
const report = require('../src/reports.js');
const { demo } = require('../src/demo.js');
const geo = require('../src/geo.js');

const help = [
  'ThreatSignalRelay ' + core.VERSION + ' · offline firewall log processor',
  '',
  'node bin/tsr.js --demo [--format grafana|html]',
  'node bin/tsr.js --firewall TYPE [--input PATH] [--offset +00:00] [--format grafana|html|jsonl]',
  'node bin/tsr.js --format loki [--palette lcars] [--map] [--reporter]',
  'Use --map for demo or Loki panels. For local inputs, --mmdb PATH enables maps or coarse JSONL fields.',
  'Dashboard and HTML exports support --palette standard (default) or --palette lcars for LCARS (Alpha).',
  '',
  'TYPE: pfsense, opnsense, fortigate, ufw. Use UTC offsets such as --offset=-04:00.',
  'Input defaults to UTF-8 stdin. Output defaults to a Grafana snapshot on stdout.',
  'jsonl streams records without addresses. loki creates a dashboard template only.',
  'Diagnostics go to stderr. No network connections or abuse reports.',
].join('\n');

async function write(data) {
  if (!process.stdout.write(data)) await once(process.stdout, 'drain');
}

async function processLogs(input, source, streaming, fileDate, database) {
  let total = 0, rejected = 0, size = 0, partial = '', overflow = false;
  const events = [];
  const now = Date.now();

  async function accept(line) {
    if (!overflow && !line.trim()) return;
    if (!streaming && total + rejected >= core.MAX_LINES) throw new core.Invalid('Snapshot exceeds 50,000 lines.');
    if (overflow) { rejected++; return; }
    let event;
    try { event = core.parse(line.replace(/\r$/, ''), source, streaming ? Date.now() : now, fileDate); }
    catch (e) {
      if (!(e instanceof core.Invalid)) throw e;
      rejected++;
      return;
    }
    if (database && event.action === 'Blocked') event.geo = database.lookup(event.src);
    if (streaming) await write(JSON.stringify(report.record(event)) + '\n');
    else events.push(event);
    total++;
  }

  input.setEncoding('utf8');
  for await (const chunk of input) {
    if (!streaming && (size += Buffer.byteLength(chunk)) > core.MAX_BYTES) throw new core.Invalid('Snapshot exceeds 5 MiB.');
    const parts = chunk.split('\n');
    for (let i = 0; i < parts.length; i++) {
      if (partial.length + parts[i].length > core.MAX_LINE + 1) overflow = true;
      if (!overflow) partial += parts[i];
      if (i < parts.length - 1) {
        await accept(partial);
        partial = '';
        overflow = false;
      }
    }
  }
  if (partial || overflow) await accept(partial);
  console.error(total + ' parsed, ' + rejected + ' rejected.');
  if (!total) throw new core.Invalid('No records matched the selected firewall format.');
  return events;
}

async function main() {
  let opts;
  try {
    const string = { type: 'string' };
    const flag = { type: 'boolean' };
    opts = parseArgs({ options: {
      firewall: string, input: string, offset: string, format: string, palette: string, demo: flag, help: flag, version: flag,
      map: flag, mmdb: string, reporter: flag
    } }).values;
  } catch { throw new core.Invalid('Invalid arguments. Run with --help.'); }
  if (opts.help) return console.log(help);
  if (opts.version) return console.log(core.VERSION);
  const format = opts.format ?? 'grafana';
  const palette = opts.palette ?? 'standard';
  if (!Object.hasOwn(report.palettes, palette) || (format === 'jsonl' && opts.palette)) {
    throw new core.Invalid('Choose standard or lcars for dashboard and HTML exports only.');
  }
  if (!['grafana', 'html', 'jsonl', 'loki'].includes(format)) throw new core.Invalid('Unknown format. Run with --help.');
  if (opts.mmdb !== undefined && (!opts.mmdb || opts.demo || format === 'loki')) throw new core.Invalid('Use --mmdb PATH with firewall logs only.');
  if (opts.map && !opts.demo && format !== 'loki') throw new core.Invalid('Use --mmdb PATH to map local logs.');
  if (opts.reporter && format !== 'loki') throw new core.Invalid('Reporter status requires a Loki template.');
  const include = [...report.sections];
  if (opts.map || opts.mmdb) include.push('map');
  if (opts.reporter) include.push('reporter');
  if (format === 'loki') {
    if (Object.keys(opts).some(k => !['format', 'palette', 'map', 'reporter'].includes(k))) throw new core.Invalid('Loki templates do not take log input.');
    return write(JSON.stringify(report.lokiDashboard(include, palette), null, 2) + '\n');
  }
  let events;
  if (opts.demo) {
    if (opts.firewall || opts.input || opts.offset || format === 'jsonl') throw new core.Invalid('Use --demo only for a standalone report.');
    events = demo();
  } else {
    const source = core.profile({ type: opts.firewall, offset: opts.offset, name: 'CLI' });
    const file = opts.input && opts.input !== '-';
    const fileDate = file ? fs.statSync(opts.input).mtimeMs : undefined;
    let database;
    if (opts.mmdb) {
      const stat = fs.statSync(opts.mmdb);
      if (!stat.isFile() || stat.size > geo.MAX_BYTES) throw new core.Invalid('Expected a City database up to 192 MiB.');
      database = geo.open(fs.readFileSync(opts.mmdb));
      console.error(database.edition + ' · built ' + database.built + ' · ' + report.attribution);
    }
    const input = file ? fs.createReadStream(opts.input) : process.stdin;
    events = await processLogs(input, source, format === 'jsonl', fileDate, database);
  }
  if (format === 'jsonl') return;
  const summary = report.summarize(events);
  const options = { demo: Boolean(opts.demo), palette, include };
  await write((format === 'html' ? report.html(summary, options) : JSON.stringify(report.snapshot(summary, options), null, 2)) + '\n');
}

process.stdout.on('error', e => { process.exitCode = e.code === 'EPIPE' ? 0 : 1; });
main().catch(e => {
  console.error(e instanceof core.Invalid ? e.message : 'Unable to process input. Check file access and UTF-8 encoding.');
  process.exitCode = 1;
});
