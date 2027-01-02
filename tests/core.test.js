// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const core = require('../src/core');
const reports = require('../src/reports');
const { demo, example } = require('../src/demo');

const when = Date.parse('2026-01-02T03:04:05.000Z');
const pf = '12,,,0,em0,match,block,in,4,0x0,,60,72,0,DF,6,tcp,60,192.0.2.1,198.51.100.2,49171,443,0,S,0,,64,,';
const pf6 = '12,,,0,igc1,match,pass,out,6,0x00,0x0,64,udp,17,60,2001:db8:0:1::2,2001:db8:2::7,53000,53,8';
const ufw = '[UFW BLOCK] IN=eth0 OUT= MAC= SRC=192.0.2.4 DST=198.51.100.1 LEN=55 PROTO=UDP SPT=5353 DPT=53 LEN=35';
const forti = 'date=2026-01-02 time=09:04:05 tz="+0600" type="traffic" subtype="forward" srcintf="uplink 1" srcip=192.0.2.4 srcport=3071 dstip=198.51.100.2 dstport=443 proto=6 action="deny"';
const profile = (type, offset = '+00:00') => core.profile({ type, name: 'Test profile', offset });
const parse = (type, line, zone) => core.parse(line, profile(type, zone), when);
const parseFile = (type, text) => core.read(text, profile(type), when);

for (const type of Object.keys(core.TYPES)) {
  for (const v6 of [true, false]) {
    test(type + ' accepts synthetic ' + (v6 ? 'IPv6' : 'IPv4') + ' with UTC time and TCP ports', () => {
      const row = parse(type, example(type, when, 1, 443, false, false, v6));
      assert.equal(row.time, when);
      assert.equal(row.timing, 'explicit');
      assert.equal(row.version, v6 ? 6 : 4);
      assert.equal(row.sport, 49153);
      assert.equal(row.dport, 443);
      assert.equal(row.action, 'Allowed');
      assert.equal(row.protocol, 'TCP');
      assert.equal(row.type, type);
      assert.equal(row.name, 'Test profile');
      assert.ok(!Object.hasOwn(row, 'raw'));
    });
  }
}

test('pfSense raw CSV uses explicit import time without inventing a capture date', () => {
  const e = parse('pfsense', pf);
  assert.deepEqual([e.time, e.timing, e.dport, e.iface, e.direction], [when, 'import', 443, 'em0', 'in']);
});
test('OPNsense IPv6 UDP uses the alternate protocol field order', () => {
  const e = parse('opnsense', '<134>1 2026-01-02T03:04:05Z unit filterlog 1 - - ' + pf6);
  assert.deepEqual([e.time, e.protocol, e.dport, e.version, e.action], [when, 'UDP', 53, 6, 'Allowed']);
});
test('ICMP is not misread as having ports', () => {
  const row = parse('pfsense', pf.replace('6,tcp', '1,icmp').replace(/49171,.*/, 'request,456,1'));
  assert.equal(row.protocol, 'ICMP');
  assert.equal(row.sport, null);
  assert.equal(row.dport, null);
  assert.deepEqual(reports.summarize([row]).ports, []);
});
test('syslog time with an explicit zone takes precedence over the profile', () => {
  const e = parse('pfsense', '<134>2026-01-02T01:04:05.456777-02:00 sample filterlog[5]: ' + pf, '+06:00');
  assert.equal(e.time, when + 456);
});
test('BSD syslog in January resolves a December stamp to the previous year', () => {
  const row = parse('ufw', '<4>Dec 31 23:59:59 kernel: ' + ufw, '+02:00');
  assert.equal(new Date(row.time).toISOString(), '2025-12-31T21:59:59.000Z');
  assert.equal(row.timing, 'year');
});
test('year inference can use file modification time without changing the import clock', () => {
  const result = core.read('Feb  7 12:00:00 kernel: ' + ufw + '\n' + ufw, profile('ufw'), when, Date.UTC(2023, 5));
  assert.equal(result.events[0].time, Date.UTC(2023, 1, 7, 12));
  assert.equal(result.events[1].time, when);
});
test('FortiGate quotes do not create fake fields', () => {
  const e = parse('fortigate', forti + ' msg="action=accept srcip=192.0.2.99"');
  assert.equal(e.action, 'Blocked');
  assert.equal(e.iface, 'uplink 1');
  assert.equal(e.src, '192.0.2.4');
  assert.equal(e.time, when);
});
test('FortiGate prioritizes epoch time and distinguishes session closure from an allow', () => {
  const e = parse('fortigate', forti.replace('deny', 'close') + ' eventtime=1735689600123456789');
  assert.equal(e.time, 1735689600123);
  assert.equal(e.action, 'Observed');
});
test('FortiGate non-traffic logs do not count as decisions', () => {
  assert.throws(() => parse('fortigate', forti.replace('traffic', 'event')), /traffic/);
});
test('UFW handles repeated lengths and distinguishes a forwarded packet from a local one', () => {
  const e = parse('ufw', ufw.replace('OUT=', 'OUT=eth1').replace('BLOCK', 'AUDIT'));
  assert.equal(e.direction, 'forward');
  assert.equal(e.action, 'Observed');
  assert.equal(e.dport, 53);
});
test('UFW time without a zone applies the profile offset', () => {
  const e = parse('ufw', '2026-01-02 04:04:05 kernel: ' + ufw, '+01:00');
  assert.equal(e.time, when);
  assert.equal(e.timing, 'offset');
});
test('unknown interfaces never yield WAN evidence', () => {
  const e = parse('pfsense', pf.replace('em0', 'lan1'));
  assert.equal(e.iface, 'lan1');
  assert.ok(!('wan' in e) && !('attack' in e) && !('report' in e));
});
test('wrong parsers, duplicate fields, invalid IPs, ports and protocols fail closed', () => {
  const rows = [
    ['pfsense', ufw], ['fortigate', pf], ['ufw', pf6], ['ufw', ufw + ' SRC=192.0.2.8'],
    ['pfsense', pf.replace('192.0.2.1', '999.0.0.1')], ['pfsense', pf.replace('443', '70000')],
    ['opnsense', pf6.replace('2001:db8:2::7', '198.51.100.1')], ['opnsense', pf6.replace('::2', ':::2')],
    ['pfsense', pf.replace('6,tcp', '17,tcp')], ['pfsense', pf.split(',').slice(0, 17).join(',')],
    ['ufw', ufw.replace('DPT=53', 'DPT=-1')], ['fortigate', forti + ' action="accept"'],
    ['fortigate', forti.replace('2026-01-02', '2026-02-31')], ['ufw', '2026-01-02T25:22:05Z ' + ufw],
    ['pfsense', pf.replace('em0', '<img>')], ['ufw', ufw + '\u0000']
  ];
  for (const [type, value] of rows) assert.throws(() => parse(type, value), core.Invalid);
});
test('profiles require known types, valid names and offsets', () => {
  for (const type of ['__proto__', 'toString', 'other', null]) assert.throws(() => profile(type), core.Invalid);
  for (const offset of ['+14:30', '-31:00', '00', 'GMT']) assert.throws(() => profile('ufw', offset), core.Invalid);
  assert.throws(() => core.profile({ type: 'ufw', name: '<script>' }), core.Invalid);
});
test('ingest accounts for every non-empty line, including repeated observations, without raw diagnostics', () => {
  const parsed = parseFile('pfsense', '\r\n' + pf + '\n' + pf + '\r\nprivate-message\n');
  assert.deepEqual([parsed.events.length, parsed.rejected, parsed.lines], [2, 1, 3]);
  assert.ok(!JSON.stringify(parsed).includes('private-message'));
});
test('input limits apply before exporting any partial snapshot', () => {
  assert.throws(() => parseFile('ufw', 'x'.repeat(core.MAX_BYTES + 1)), /5 MiB/);
  assert.throws(() => parseFile('ufw', 'q\n'.repeat(core.MAX_LINES + 1)), /50,000/);
  assert.equal(parseFile('ufw', ufw + ' '.repeat(core.MAX_LINE)).rejected, 1);
});

const rows = demo(when);
const stats = reports.summarize(rows);
test('synthetic demo is deterministic and covers the four adapters', () => {
  assert.equal(stats.total, 2037);
  assert.equal(stats.firewalls.length, 4);
  assert.equal(stats.bins.length, 60);
  assert.equal(stats.bins.reduce((n, b) => n + b.total, 0), rows.length);
  assert.equal(stats.counts.Blocked + stats.counts.Allowed + stats.counts.Observed, stats.total);
  assert.ok(rows.every(e => /^(192\.0\.2\.|2001:db8:)/.test(e.src)));
});
test('snapshot panel frames are rectangular and all grid slots are distinct', () => {
  const model = reports.snapshot(stats, { demo: true });
  assert.equal(model.panels.length, 10);
  assert.equal(model.uid, null);
  const used = new Set();
  for (const panel of model.panels) {
    const { x, y, w, h } = panel.gridPos;
    assert.ok(x >= 0 && x + w <= 24);
    for (let i = x; i < x + w; i++) for (let j = y; j < y + h; j++) {
      const key = i + ':' + j;
      assert.ok(!used.has(key));
      used.add(key);
    }
    if (panel.type === 'text') continue;
    const target = panel.targets[0];
    assert.equal(target.queryType, 'snapshot');
    assert.equal(target.datasource.type, 'grafana');
    const { schema, data } = target.snapshot[0];
    assert.equal(schema.fields.length, data.values.length);
    assert.ok(data.values.every(col => col.length === data.values[0].length));
  }
  assert.equal(model.panels[1].targets[0].snapshot[0].data.values[0][0], 2037);
  assert.equal(reports.snapshot(stats, { include: [] }).panels.length, 6);
});
test('empty reports fail explicitly, while a single row still has a nonzero time range', () => {
  assert.throws(() => reports.html(reports.summarize([])), /No matching/);
  assert.throws(() => reports.snapshot(reports.summarize([])), /No matching/);
  const board = reports.snapshot(reports.summarize([rows[0]]));
  assert.ok(Date.parse(board.time.from) < Date.parse(board.time.to));
});
test('no original addresses, profile names or raw messages in any export', () => {
  const row = parse('fortigate', forti + ' msg="internal-detail"');
  const summary = reports.summarize([row]);
  const all = JSON.stringify([reports.record(row), reports.snapshot(summary), reports.html(summary), reports.lokiDashboard()]);
  for (const token of ['Test profile', row.src, row.dst, row.iface, 'internal-detail', '<script', 'http://', 'https://']) {
    assert.equal(all.includes(token), false);
  }
  assert.deepEqual(Object.keys(reports.record(row)).sort(),
    ['action', 'dport', 'firewall', 'protocol', 'schema', 'time', 'timing', 'version']);
});
test('live templates use a mapped data source and the expected stream', () => {
  const live = reports.lokiDashboard();
  assert.equal(live.__inputs[0].pluginId, 'loki');
  for (const panel of live.panels) {
    assert.equal(panel.datasource.uid, '$' + '{DS_LOKI}');
    assert.match(panel.targets[0].expr, /job="tsr".+schema="tsr1"/);
  }
});
test('version file and application agree', () => {
  assert.equal(fs.readFileSync(path.resolve(__dirname, '../VERSION'), 'utf8').trim(), core.VERSION);
});

test('Appearance changes Grafana panel colors without changing data or queries', () => {
  for (const generate of [appearance => reports.snapshot(stats, { appearance }),
    appearance => reports.lokiDashboard(undefined, 'standard', appearance)]) {
    const dark = generate('dark'), light = generate('light');
    assert.deepEqual(dark.panels.map(p => p.targets), light.panels.map(p => p.targets));
    for (const [board, blocked, allowed] of [[dark, '#ffac50', '#71d578'], [light, '#a64e07', '#207235']]) {
      const color = key => board.panels.find(p => p.title === key).fieldConfig.defaults.color.fixedColor;
      assert.equal(color('Blocked'), blocked);
      assert.equal(color('Allowed'), allowed);
    }
  }
});

test('HTML reports have no scripts and the LCARS frame only links to included sections', () => {
  const report = options => reports.html(stats, options);
  const alpha = report({ palette: 'lcars', include: ['ports'] });
  assert.equal(alpha, report({ palette: 'lcars', appearance: 'light', include: ['ports'] }));
  assert.match(alpha, /LCARS \(Alpha\)/);
  assert.match(alpha, /href="#details"/);
  assert.doesNotMatch(alpha, /href="#(?:activity|map)"|<input/);
  assert.match(report({ appearance: 'light' }), /id="day" type="radio" name="theme" checked/);
  assert.doesNotMatch(alpha + report({}), /<script|https?:\/\//i);
});

test('LCARS affects presentation only, including live series and tables', () => {
  for (const generate of [palette => reports.snapshot(stats, { palette }), palette => reports.lokiDashboard(undefined, palette)]) {
    const standard = generate('standard'), lcars = generate('lcars');
    assert.match(lcars.title, /LCARS \(Alpha\)$/);
    assert.ok(lcars.tags.includes('LCARS') && !standard.tags.includes('LCARS'));
    assert.deepEqual(lcars.panels.map(p => p.targets), standard.panels.map(p => p.targets));
    const stat = lcars.panels.find(p => p.title === 'Blocked');
    assert.equal(stat.fieldConfig.defaults.color.fixedColor, '#ff7766');
    assert.equal(stat.options.colorMode, 'background_solid');
    const series = lcars.panels.find(p => p.type === 'timeseries');
    assert.equal(series.fieldConfig.overrides[1].properties[0].value.fixedColor, '#9999ff');
    const ports = lcars.panels.find(p => p.title.startsWith('Destination'));
    assert.ok(JSON.stringify(ports.fieldConfig).includes('#ffb346'));
  }
  assert.throws(() => reports.snapshot(stats, { palette: 'unknown' }), /Unknown palette/);
  assert.match(reports.html(stats, { palette: 'lcars' }), /#ffb346/);
});

test('CLI validates palette switches for both dashboard modes', () => {
  for (const args of [['--demo'], ['--format', 'loki']]) {
    assert.ok(JSON.parse(cli([...args, '--palette', 'lcars']).stdout).tags.includes('LCARS'));
    assert.ok(!JSON.parse(cli(args).stdout).tags.includes('LCARS'));
  }
  assert.equal(cli(['--demo', '--palette', 'unknown']).status, 1);
});

function cli(args, input = '') {
  return spawnSync(process.execPath, [path.resolve(__dirname, '../bin/tsr.js'), ...args], { input, encoding: 'utf8' });
}
test('CLI pipes valid rows only and keeps diagnostics on stderr', () => {
  const result = cli(['--firewall', 'ufw', '--format', 'jsonl'], ufw + '\nprivate-message\n' + ufw);
  assert.equal(result.status, 0);
  assert.match(result.stderr, /2 parsed, 1 rejected/);
  assert.ok(!result.stderr.includes('private-message'));
  assert.equal(result.stdout.trim().split('\n').map(s => JSON.parse(s)).length, 2);
  assert.ok(!result.stdout.includes('192.0.2.4'));
});
test('CLI rejects a large stream line and resumes with the next complete line', () => {
  const result = cli(['--firewall', 'ufw', '--format', 'jsonl'], 'x'.repeat(100000) + '\n' + ufw);
  assert.equal(result.status, 0);
  assert.equal(JSON.parse(result.stdout).dport, 53);
  assert.match(result.stderr, /1 parsed, 1 rejected/);
});
test('CLI invalid input does not produce an empty success report', () => {
  const result = cli(['--firewall', 'opnsense'], ufw);
  assert.equal(result.status, 1);
  assert.equal(result.stdout, '');
});
test('CLI exports demo and live templates as standalone JSON', () => {
  assert.equal(JSON.parse(cli(['--demo']).stdout).panels.length, 10);
  assert.equal(JSON.parse(cli(['--format', 'loki']).stdout).panels.length, 8);
  assert.match(cli(['--demo', '--format', 'html']).stdout, /Synthetic demo/);
});
