// SPDX-License-Identifier: AGPL-3.0-only
// A disposable worker and empty state. External requests are blocked.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');
const { chromium } = require('playwright');

async function run() {
  let worker, browser, directory;
  const host = 'http://127.0.0.1:8787';
  try {
    if (!process.argv.includes('--compose')) {
      directory = fs.mkdtempSync(path.join(os.tmpdir(), 'tsr-sandbox-'));
      worker = spawn(process.env.TSR_PYTHON || 'python3', ['-m', 'reporter.server'], {
        cwd: path.join(__dirname, '..'), env: { ...process.env, TSR_STATE: directory, TSR_INPUT: directory, TSR_BIND: 'loopback' },
        windowsHide: true, stdio: ['ignore', 'ignore', 'inherit']
      });
    }
    for (let i = 0; i < 50; i++) {
      if (worker) assert.equal(worker.exitCode, null);
      try { if ((await (await fetch(host + '/health')).json()).state === 'setup') break; } catch {}
      await delay(200);
    }
    const status = await (await fetch(host + '/status.json')).json();
    assert.equal(status.state, 'setup');
    assert.equal(status.confirmed + status.transported + status.queued, 0);
    for (const resource of ['settings.json', 'abuseipdb.key', 'reporter.sqlite', 'events.jsonl', 'tools/src/../local/data']) {
      assert.equal((await fetch(host + '/' + resource)).status, 404);
    }
    browser = await chromium.launch({ executablePath: process.env.TSR_CHROME || undefined });
    const page = await browser.newPage({ viewport: { width: 1370, height: 980 } });
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await page.route('**/*', route => {
      if (new URL(route.request().url()).origin === host) return route.continue();
      errors.push('Unexpected request');
      return route.abort();
    });
    await page.goto(host);
    await page.getByText('Setup required').waitFor();
    assert.equal(await page.getByText('Preview', { exact: true }).count(), 2);
    if (process.env.TSR_CAPTURE) await page.screenshot({path: path.join(process.env.TSR_CAPTURE, 'reporter.png')});
    await page.click('#start');
    assert.ok(await page.locator('#setup code').first().isVisible());
    await page.evaluate(() => draw({ state: 'running', abuseipdb: 'preview', dshield: 'preview',
      time: new Date().toISOString(), wan_ready: true, zeek: true, rows: { flow: 4 },
      examples: [{ time: new Date().toISOString(), categories: [18, 22], kind: 'failed logins', hits: 3 }],
      reasons: { 'Waiting five minutes for stronger evidence': 1 } }));
    assert.match(await page.locator('#examples').innerText(), /18, 22/);
    for (const width of [1000, 770, 390, 320]) {
      await page.setViewportSize({ width, height: 900 });
      assert.ok(await page.locator('body').evaluate(body => body.scrollWidth <= innerWidth), 'Console overflows at ' + width);
    }
    await page.click('a[href="/tools/#overview"]');
    await page.locator('#map-view circle').first().waitFor();
    assert.deepEqual(errors, []);
    console.log('Reporter starts unconfigured. Both previews, protected paths, local controls and tactical tools passed.');
  } finally {
    if (browser) await browser.close();
    if (worker && worker.exitCode === null) {
      const closed = once(worker, 'close');
      worker.kill();
      await closed;
    }
    if (directory) fs.rmSync(directory, { recursive: true, force: true, maxRetries: 3 });
  }
}
run().catch(e => { console.error(e); process.exitCode = 1; });
