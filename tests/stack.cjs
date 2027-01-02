// SPDX-License-Identifier: AGPL-3.0-only
// Disposable integration stack. No personal data, production endpoints, or host credentials.
'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { randomUUID } = require('node:crypto');
const { setTimeout: delay } = require('node:timers/promises');
const { chromium } = require('playwright');
const reports = require('../src/reports');
const { demo } = require('../src/demo');

const name = 'tsr-' + randomUUID();
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tsr-check-'));
const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] }).trim();
const containers = [];
const file = (filename, content) => {
  const full = path.join(dir, filename);
  fs.writeFileSync(full, content, { mode: 0o644 });
  return full;
};
const bind = (source, dest) => ['-v', source + ':' + dest + ':ro'];
function start(alias, ...args) {
  const id = docker('run', '-d', '--network', name, '--network-alias', alias, ...args);
  assert.match(id, /^[0-9a-f]{64}$/);
  containers.push(id);
  return id;
}
function endpoint(id, port) {
  const bound = docker('port', id, String(port));
  assert.match(bound, /^127\.0\.0\.1:\d+$/);
  return 'http://' + bound;
}
async function ready(base, route) {
  for (let i = 0; i < 75; i++) {
    try { if ((await fetch(base + route, { signal: AbortSignal.timeout(2000) })).ok) return; }
    catch { /* Wait for the container to start. */ }
    await delay(1000);
  }
  throw new Error('Temporary service not ready: ' + route);
}

async function run() {
  let network = false, browser;
  try {
    docker('network', 'create', name);
    network = true;
    const end = Date.now();
    const rows = demo(end);
    const sections = [...reports.sections, 'map'];
    const model = reports.snapshot(reports.summarize(rows), { demo: true, palette: 'lcars', include: sections });
    model.uid = 'tsr-test';
    const dashboard = file('tsr.json', JSON.stringify(model));
    const provisioning = file('test.yaml', [
      'apiVersion: 1', 'providers:', '  - name: TSR', '    type: file', '    options:', '      path: /etc/tsr', ''
    ].join('\n'));
    const grafana = endpoint(start('grafana', '-p', '127.0.0.1::3000',
      '-e', 'GF_AUTH_ANONYMOUS_ENABLED=true', '-e', 'GF_AUTH_ANONYMOUS_ORG_ROLE=Viewer',
      '-e', 'GF_ANALYTICS_REPORTING_ENABLED=false', '-e', 'GF_ANALYTICS_CHECK_FOR_UPDATES=false',
      '-e', 'GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES=false', '-e', 'GF_PLUGINS_PREINSTALL_DISABLED=true',
      '-e', 'GF_SECURITY_ADMIN_PASSWORD=' + randomUUID(),
      ...bind(dashboard, '/etc/tsr/tsr.json'), ...bind(provisioning, '/etc/grafana/provisioning/dashboards/test.yaml'),
      'grafana/grafana:13.0.1'), 3000);
    const loki = endpoint(start('loki', '-p', '127.0.0.1::3100', 'grafana/loki:3.6.3',
      '-config.file=/etc/loki/local-config.yaml', '-reporting.enabled=false'), 3100);
    await Promise.all([ready(grafana, '/api/health'), ready(loki, '/ready')]);
    execFileSync(process.env.TSR_PYTHON || 'python3', [path.join(__dirname, 'loki_wizard.py'), loki],
      { stdio: ['ignore', 'inherit', 'inherit'] });
    const config = file('tsr-evidence.alloy', execFileSync(process.env.TSR_PYTHON || 'python3',
      ['-c', 'from reporter.kit import ALLOY; print(ALLOY)']));
    docker('run', '--rm', '--network', 'none', '-e', 'TSR_EVIDENCE_FILE=/tmp/evidence.jsonl',
      '-e', 'TSR_LOKI_PUSH_URL=http://loki:3100/loki/api/v1/push', ...bind(config, '/etc/tsr/evidence.alloy'),
      'grafana/alloy:v1.13.1', 'validate', '/etc/tsr/evidence.alloy');
    console.log('The generated reporter evidence configuration passed Alloy validation.');
    const records = rows.slice(0, 20).reverse().map(e => JSON.stringify(reports.record(e)));
    const sample = file('demo.jsonl', records.join('\n') + '\n');
    start('alloy', '-e', 'TSR_LOG_FILE=/etc/tsr/demo.jsonl', '-e', 'TSR_LOKI_PUSH_URL=http://loki:3100/loki/api/v1/push',
      ...bind(sample, '/etc/tsr/demo.jsonl'), ...bind(path.resolve(__dirname, '../examples/tsr.alloy'), '/etc/tsr/test.alloy'),
      'grafana/alloy:v1.13.1', 'run', '--disable-reporting', '--storage.path=/tmp/alloy', '/etc/tsr/test.alloy');

    browser = await chromium.launch({ executablePath: process.env.TSR_CHROME || undefined });
    const page = await browser.newPage({ viewport: { width: 1460, height: 1850 } });
    await page.route('**/*', route => {
      if (new URL(route.request().url()).origin === grafana) return route.continue();
      return route.abort();
    });
    // The map canvas and country table can both render before the boundary layer arrives.
    const [boundaries] = await Promise.all([
      page.waitForResponse(response => {
        const url = new URL(response.url());
        return url.origin === grafana && url.pathname.endsWith('/maps/countries.geojson');
      }, { timeout: 45000 }),
      page.goto(grafana + '/d/tsr-test/tsr-test?theme=dark')
    ]);
    assert.ok(boundaries.ok(), 'Grafana country boundaries returned HTTP ' + boundaries.status());
    const regionData = await boundaries.json();
    assert.equal(regionData.type, 'FeatureCollection');
    assert.ok(Array.isArray(regionData.features) && regionData.features.length > 100,
      'Expected the bundled country boundaries from Grafana.');
    await page.getByText(/^2,?037$/).first().waitFor({ timeout: 45000 });
    await page.getByText(/pfSense/).first().waitFor({ timeout: 20000 });
    await page.locator('.ol-viewport canvas').first().waitFor({ timeout: 20000 });
    await page.getByText('United States', { exact: true }).first().waitFor({ timeout: 20000 });
    await page.waitForLoadState('domcontentloaded');
    console.log('Grafana rendered the LCARS dashboard, Geomap, country ranking and firewall table.');

    async function query(target) {
      const expr = target.expr.replaceAll('$__range', '1h').replaceAll('$__auto', '5m');
      const endpoint = target.queryType === 'range' ? '/query_range' : '/query';
      const url = new URL(loki + '/loki/api/v1' + endpoint);
      url.searchParams.set('query', expr);
      const response = await fetch(url);
      if (!response.ok) throw new Error('Loki query failed: ' + (await response.text()).slice(0, 200));
      return (await response.json()).data.result;
    }
    const panels = reports.lokiDashboard([...sections, 'reporter']).panels;
    for (let i = 0; i < 30; i++) {
      if (Number((await query(panels[0].targets[0]))[0]?.value[1]) === records.length) break;
      await delay(1000);
    }
    for (const [i, panel] of panels.entries()) {
      if (panel.title.startsWith('AbuseIPDB')) {
        const status = JSON.stringify({ schema: 'tsr_reporter', state: 'running', confirmed: 3, transported: 7, failed: 0, uncertain: 1 });
        const push = await fetch(loki + '/loki/api/v1/push', { method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ streams: [{ stream: { job: 'tsr_reporter' }, values: [[String(Date.now()) + '000000', status]] }] }) });
        assert.ok(push.ok);
        await delay(1100);
      }
      const result = await query(panel.targets[0]);
      assert.ok(result.length > 0, 'No data returned for ' + panel.title);
      if (panel.type === 'geomap') {
        assert.equal(result.reduce((n, r) => n + Number(r.value[1]), 0), rows.slice(0, 20).filter(e => e.geo?.cell).length);
      }
      if (!i) assert.equal(Number(result[0].value[1]), records.length);
      if (panel.title.startsWith('AbuseIPDB')) assert.equal(Number(result[0].value[1]), 3);
      if (panel.title.startsWith('DShield')) assert.equal(Number(result[0].value[1]), 7);
    }
    console.log('Alloy ingested synthetic events. All ' + panels.length + ' LogQL queries passed.');
  } catch (e) {
    for (const id of containers) {
      try { console.error(docker('logs', '--tail', '5', id)); } catch { /* Best effort diagnostics. */ }
    }
    throw e;
  } finally {
    if (browser) await browser.close();
    for (const id of containers.reverse()) docker('rm', '-fv', id);
    if (network) docker('network', 'rm', name);
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
run().catch(e => { console.error(e); process.exitCode = 1; });
