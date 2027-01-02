// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const G = require('../src/geo');
const R = require('../src/reports');
const { fixture } = require('./geo-fixture.cjs');
const { example, demo } = require('../src/demo');

test('binary City reader supports 24, 28 and 32 bits and respects address families', () => {
  for (const width of [24, 28, 32]) {
    const db = G.open(fixture(width));
    assert.deepEqual(db.lookup('3000::'), { country: 'DE', cell: 'u33' });
    assert.equal(G.open(fixture(width, 4)).lookup('3000::'), null);
    const v4 = [40, 0, 0, 0].join('.');
    assert.equal(G.open(fixture(width, 4)).lookup(v4).country, 'DE');
    assert.equal(db.lookup(v4).country, 'DE');
  }
  assert.equal(G.cellOf(0, 0), 's00');
  for (const cell of ['000', 'zzz', 'u33', 'gcp']) {
    const { lat, lon } = G.center(cell);
    assert.equal(G.cellOf(lat, lon), cell);
  }
  assert.equal(G.open(fixture(28, 6, NaN)).lookup('3000::').cell, null);
  assert.equal(G.open(fixture(28, 6, 12, 190)).lookup('3000::').cell, null);
});

test('rejects damaged databases, invalid offsets, pointer loops and non-City data', () => {
  assert.throws(() => G.open(fixture().subarray(0, 96)), /City database/);
  const city = fixture();
  city[city.indexOf('GeoLite2')] = 0;
  assert.throws(() => G.open(city), /City database/);
  const out = fixture();
  out[1] = 50;
  assert.throws(() => G.open(out).lookup('3000::'), /City database/);
  const loop = fixture();
  loop.set([32, 0], 23);
  assert.throws(() => G.open(loop).lookup('3000::'), /City database/);
});

test('ignore documentation, private, loopback and special source ranges and all non-blocks', () => {
  const db = G.open(fixture());
  for (const ip of ['192.0.2.1', '203.0.113.1', '198.51.100.1', '127.0.0.1', [10, 0, 0, 2].join('.'),
    '::1', 'fc00::', 'fe80::', '2001:db8::3', '3fff::', 'ff02::1']) assert.equal(db.lookup(ip), null);
  const rows = ['Blocked', 'Blocked', 'Allowed', 'Observed'].map(action => ({ src: '3000::', action }));
  let calls = 0;
  G.enrich(rows, { lookup(src) { calls++; return db.lookup(src); } });
  assert.equal(calls, 1);
  assert.equal(rows.filter(e => e.geo).length, 2);
  G.enrich(rows, null);
  assert.ok(rows.every(e => !e.geo));
});

test('map distinguishes coverage and country, caps cells and exports no source addresses', () => {
  const events = demo();
  const summary = R.summarize(events);
  assert.ok(summary.map.located > 0 && summary.map.located < summary.counts.Blocked);
  assert.equal(summary.map.countries.length, 10);
  const options = { demo: true, include: [...R.sections, 'map'], palette: 'lcars' };
  const board = R.snapshot(summary, options);
  assert.equal(board.panels.length, 12);
  const p = board.panels.find(p => p.type === 'geomap');
  assert.equal(p.options.basemap.config.src, 'public/maps/countries.geojson');
  assert.equal(p.options.layers[0].config.style.color.fixed, '#ffb346');
  assert.equal(p.targets[0].snapshot[0].data.values[1].reduce((a, b) => a + b), summary.map.located);
  const html = R.html(summary, options);
  assert.match(html, /Fictional demo locations/);
  assert.doesNotMatch(html + JSON.stringify(board), /192\.0\.2\.|2001:db8|script>|https?:\/\//);
  assert.doesNotMatch(R.html(summary), /Tactical map/);
  const many = Array.from({ length: 330 }, (_, i) => ({ ...events[0], action: 'Blocked',
    geo: { cell: G.cellOf(-30 + 2 * Math.floor(i / 180), (i % 180) * 2 - 180), country: 'DE' } }));
  many.push({ ...events[0], action: 'Blocked', geo: { cell: null, country: 'FR' } });
  const result = R.summarize(many);
  assert.deepEqual([result.map.cells.length, result.map.totalCells, result.map.identified], [300, 330, 331]);
});

test('CLI makes real enrichment explicit and keeps private inputs out of the data stream', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tsr-geo-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const db = path.join(dir, 'fixture.mmdb');
  fs.writeFileSync(db, fixture());
  const input = example('ufw', Date.now(), 1, 443, true, false, true).replace('2001:db8:1::1', '3000::');
  const cli = args => spawnSync(process.execPath, [path.join(__dirname, '../bin/tsr.js'), ...args], { input, encoding: 'utf8' });
  const base = ['--firewall', 'ufw', '--format', 'jsonl'];
  assert.doesNotMatch(cli(base).stdout, /geohash|tsr_country/);
  const record = cli([...base, '--mmdb', db]);
  assert.equal(JSON.parse(record.stdout).geohash, 'u33');
  assert.equal(JSON.parse(record.stdout).tsr_country, 'DE');
  assert.doesNotMatch(record.stdout, /3000::|2001:|fixture|52\.51/);
  assert.equal(cli(['--demo', '--mmdb', db]).status, 1);
  assert.equal(JSON.parse(cli(['--demo', '--map']).stdout).panels.length, 12);
  const live = JSON.parse(cli(['--format', 'loki', '--map']).stdout);
  assert.equal(live.panels.length, 10);
  assert.match(live.panels.find(p => p.type === 'geomap').targets[0].expr, /action="Blocked".+geohash/);
});
