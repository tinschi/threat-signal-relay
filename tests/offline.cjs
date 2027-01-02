// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright');

(async () => {
  const version = fs.readFileSync('VERSION', 'utf8').trim();
  const file = process.argv[2] || 'dist/TSR-' + version + '-test-mode.html';
  const browser = await chromium.launch({executablePath: process.env.TSR_CHROME || undefined});
  try {
    const page = await browser.newPage({viewport: {width: 390, height: 840}});
    page.setDefaultTimeout(5000);
    const errors = [];
    page.on('pageerror', err => errors.push(err.message));
    page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
    await page.route(/^https?:/, route => { errors.push('Network request'); return route.abort(); });
    await page.goto(pathToFileURL(path.resolve(file)).href);
    assert.equal(await page.locator('#test-case option').count(), 6);
    for (const ports of [1, 2]) {
      await page.click('#test-ports button[value="' + ports + '"]');
      for (const name of ['logins','scan','block','single','incomplete','ownership']) {
        await page.selectOption('#test-case', name);
        assert.match(await page.innerText('#test-total'), /05:00/);
        const decision = await page.innerText('#test-abuse');
        if (name === 'single') assert.match(decision, ports === 1 ? /Category 14/ : /Below scan threshold/);
        if (name === 'block') assert.match(await page.innerText('#test-sans'), /Would include one packet/);
      }
    }
    await page.click('#test-done');
    await page.getByRole('button', { name: 'Light mode' }).click();
    assert.equal(await page.getAttribute('html', 'data-theme'), 'light');
    await page.getByRole('button', { name: 'Dark mode' }).click();
    assert.equal(await page.getAttribute('html', 'data-theme'), 'dark');
    await page.click('#show');
    assert.match(await page.innerText('#test-abuse'), /Categories 18, 22/);
    assert.deepEqual(errors, []);
    console.log('Offline demo passed for 12 scenario views with no external requests.');
  } finally { await browser.close(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
