// SPDX-License-Identifier: AGPL-3.0-only
// Optional development check. Playwright and its Chromium build must already be installed.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright');
const { example } = require('../src/demo.js');

async function run() {
  const browser = await chromium.launch({ executablePath: process.env.TSR_CHROME || undefined });
  try {
    const page = await browser.newPage({ viewport: { width: 1360, height: 900 } });
    page.setDefaultTimeout(5000);
    const errors = [], external = [];
    page.on('pageerror', e => errors.push(e.message));
    page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
    await page.route(/^https?:/, route => { external.push(route.request().url()); return route.abort(); });
    const text = sel => page.locator(sel).innerText();
    const capture = async name => {
      if (process.env.TSR_CAPTURE) await page.screenshot({ path: path.join(process.env.TSR_CAPTURE, name + '.png') });
    };
    const download = async () => {
      const [file] = await Promise.all([page.waitForEvent('download'), page.click('#download')]);
      const body = await fs.readFile(await file.path(), 'utf8');
      await file.delete();
      return body;
    };
    const entry = process.argv[2] || path.resolve(__dirname, '../index.html');
    await page.goto(pathToFileURL(path.resolve(entry)).href);
    assert.match(await text('#metrics'), /2,037/);
    await page.locator('#chart').hover();
    assert.match(await text('#tip'), /UTC/);
    await page.click('#view-all');
    await page.waitForSelector('#event-controls');
    assert.equal(await page.locator('#rows tr').count(), 25);
    await page.click('#next');
    assert.match(await text('#results'), /26–50/);
    await page.selectOption('#decision', 'Allowed');
    assert.doesNotMatch(await text('#rows'), /Blocked/);
    await page.fill('#search', 'no-match');
    assert.equal(await page.locator('#rows tr').count(), 0);
    await page.click('#reset');
    await page.click('nav a[href="#settings"]');
    await page.click('#add-profile');
    const custom = page.locator('.profile').last();
    await custom.locator('.name').fill('Branch');
    await custom.locator('.type').selectOption('ufw');
    await custom.locator('.zone').fill('+22:00');
    await page.click('#save');
    assert.match(await text('#saved'), /Invalid UTC offset/);
    await custom.locator('.zone').fill('+02:00');
    await page.click('#save');
    assert.match(await text('#saved'), /saved/);
    await capture('settings');
    await page.reload();
    await page.waitForSelector('.profile:nth-child(5)');
    assert.equal(await page.locator('.profile').last().locator('.type').inputValue(), 'ufw');
    await page.click('nav a[href="#overview"]');
    await page.click('#import');
    await page.selectOption('#source', '4');
    await page.fill('#paste', 'invalid log');
    await page.click('#apply-import');
    assert.match(await text('#import-result'), /No records/);
    assert.match(await text('#metrics'), /2,037/);
    await capture('import');
    await page.click('#sample');
    await page.click('#apply-import');
    assert.match(await text('#data-menu'), /Demo data/);
    assert.equal(await page.locator('#rows tr').count(), 3);
    await page.click('#import');
    const fixture = example('ufw', 1730000000000, 29) + '\ninvalid private detail\n' + example('ufw', 1730003600000, 30);
    await page.setInputFiles('#file', { name: 'synthetic.log', mimeType: 'text/plain', buffer: Buffer.from(fixture) });
    await page.click('#apply-import');
    await page.waitForSelector('#import-dialog', { state: 'hidden' });
    assert.match(await text('#flash'), /2 records from Branch. 1 rejected/);
    assert.doesNotMatch(await text('#rows'), /192\.0\.2/);
    await page.click('#mask');
    assert.match(await text('#rows'), /192\.0\.2\.29/);
    await page.click('#import');
    assert.ok(await page.locator('#sample').isHidden());
    await page.selectOption('#source', '2');
    await page.fill('#paste', example('fortigate', 1730003511000, 1));
    await page.click('#apply-import');
    assert.equal(await page.locator('#rows tr').count(), 3);
    await page.selectOption('#firewall', 'ufw:Branch');
    await page.selectOption('#period', '15');
    assert.equal(await page.locator('#rows tr').count(), 1);
    await page.click('nav a[href="#reports"]');
    await page.waitForSelector('#report-preview');
    await capture('reports');
    const snapshot = await download();
    const model = JSON.parse(snapshot);
    assert.equal(model.panels.length, 10);
    assert.equal(model.panels[1].targets[0].snapshot[0].data.values[0][0], 1);
    assert.doesNotMatch(snapshot, /192\.0\.2|Branch|private detail|synthetic\.log/);
    await page.check('[name="palette"][value="lcars"]');
    assert.match(await text('#palette-note'), /LCARS/);
    await capture('lcars');
    const themed = JSON.parse(await download());
    assert.equal(themed.panels[2].fieldConfig.defaults.color.fixedColor, '#ff7766');
    assert.equal(themed.panels[2].options.colorMode, 'background_solid');
    await page.uncheck('#sections [value="timeline"]');
    assert.equal(JSON.parse(await download()).panels.length, 9);
    await page.check('[name="format"][value="html"]');
    assert.match(await download(), /<!doctype html>/);
    await page.check('[name="format"][value="loki"]');
    const live = JSON.parse(await download());
    assert.equal(live.__inputs[0].pluginId, 'loki');
    assert.ok(live.tags.includes('LCARS'));
    assert.equal(live.panels.length, 7);
    await page.click('#data-menu');
    await page.click('#clear-data');
    await page.check('[name="format"][value="snapshot"]');
    assert.ok(await page.locator('#download').isDisabled());
    await page.click('#data-menu');
    await page.click('#demo-data');
    await page.click('nav a[href="#overview"]');
    await page.waitForSelector('#chart svg');
    for (const width of [1440, 1024, 800, 390, 320]) {
      await page.setViewportSize({ width, height: 900 });
      for (const name of ['overview', 'reports', 'events', 'settings']) {
        await page.click('nav a[href="#' + name + '"]');
        await page.waitForSelector('nav a[aria-current][href="#' + name + '"]');
        assert.equal(await page.locator('body').evaluate(body => body.scrollWidth <= innerWidth), true, name + ' overflows at ' + width);
      }
    }
    assert.deepEqual(errors, []);
    assert.deepEqual(external, []);
    console.log('Passed: file:// UI, filters, profile persistence, imports, masking, three exports, responsive layout, no outbound requests.');
  } finally { await browser.close(); }
}

run().catch(e => { console.error(e); process.exitCode = 1; });
