// SPDX-License-Identifier: AGPL-3.0-only
// A disposable worker and empty state. External requests are blocked.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');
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
        cwd: path.join(__dirname, '..'), env: { ...process.env, TSR_STATE: directory, TSR_INPUT: directory,
          TSR_INTEL: directory, TSR_CONTEXT: directory, TSR_MONITOR: directory, TSR_PREPARED: directory, TSR_BIND: 'loopback' },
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
    const page = await browser.newPage({ colorScheme: 'dark', viewport: { width: 1370, height: 980 } });
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await page.route('**/*', route => {
      if (new URL(route.request().url()).origin === host) return route.continue();
      errors.push('Unexpected request');
      return route.abort();
    });
    await page.goto(host);
    await page.getByText('Setup required', {exact:true}).waitFor();
    await page.click('#doctor summary');
    assert.match(await page.innerText('#doctor-list'), /TSR-002/);
    assert.equal(await page.locator('#doctor-list a').getAttribute('href'), '/setup/log-guide.html#start');
    assert.deepEqual(JSON.parse(await page.inputValue('#doctor-data')), status.diagnostics);
    await page.click('#copy-doctor');
    await page.locator('#copy-result').filter({hasText: /copied|Selected/}).waitFor();
    for (const width of [320, 390, 1370]) {
      await page.setViewportSize({width, height:980});
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    }
    if (process.env.TSR_CAPTURE) await page.screenshot({path: path.join(process.env.TSR_CAPTURE, 'doctor.png'), fullPage:true});
    await page.click('#doctor summary');
    assert.equal(await page.getAttribute('html', 'data-theme'), 'dark');
    assert.equal(await page.getByText('Preview', { exact: true }).count(), 2);
    if (process.env.TSR_CAPTURE) await page.screenshot({path: path.join(process.env.TSR_CAPTURE, 'reporter.png')});
    await exerciseExamples(page, host);
    await page.getByRole('button', { name: 'Light mode' }).click();
    await page.click('#start');
    await page.waitForSelector('#unlock');
    assert.equal(await page.getAttribute('html', 'data-theme'), 'light');
    await page.fill('#code', 'invalid');
    await page.getByRole('button', { name: 'Dark mode' }).click();
    assert.equal(await page.inputValue('#code'), 'invalid');
    assert.deepEqual(await page.evaluate(() => Object.entries(localStorage)), [['tsr.appearance', 'dark']]);
    await page.click('#enter');
    await page.getByText(/expired or invalid/).waitFor();
    if (directory) await exerciseWizard(page, host, directory);
    await page.goto(host);
    await page.waitForSelector('#status[data-state]');
    await page.locator('#setup summary').click();
    assert.ok(await page.locator('#setup code').first().isVisible());
    await page.evaluate(() => draw({ state: 'paused', reason: 'More than 50,000 matched records in one poll.' }));
    assert.match(await page.locator('#intro-text').innerText(), /50,000.*30 seconds/);
    await page.evaluate(() => draw({ state: 'running', abuseipdb: 'preview', dshield: 'preview',
      time: new Date().toISOString(), wan_ready: true, zeek: true, scan_ports: 2, rows: { flow: 4 },
      examples: [{ time: new Date().toISOString(), categories: [18, 22], kind: 'failed logins', hits: 3 }],
      reasons: { 'Waiting five minutes for stronger evidence': 1 } }));
    assert.match(await page.locator('#examples').innerText(), /18, 22/);
    assert.match(await page.locator('#abuse-note').innerText(), /2 distinct destination ports/);
    await page.evaluate(() => draw({ state: 'running', abuseipdb: 'preview', dshield: 'preview', zone: 'wan',
      profile: 'uplink-a', wan_ready: true, zeek: true, rows: {flow: 4, auth: 1, alert: 0}, ages: {flow: 90}, future_rows: 2,
      source_health: {flow: 'current', auth: 'stale', alert: 'quiet', dnsbl: 'unavailable'},
      auth_enabled: true, auth_ready: false, delivery: {dshield: {time: new Date().toISOString(), state: 'retry', code: 429}},
      monitoring: {sources: {loss: {state: 'current', age: 55, values: {peak_loss_pct: 0.125, records: 2}},
        dns: {state: 'current', age: 80, values: {nxdomain: 2, records: 53}}, dnsbl: {state: 'missing'},
        haproxy: {state: 'current', age: 10, values: {sessions: 34, requests: 542}}}} }));
    await page.click('#health summary');
    const health = await page.innerText('#health-list');
    for (const state of ['Ready', 'Quiet', 'Stale', 'Unavailable']) assert.ok(health.includes(state), state);
    assert.equal(health.split('pfBlockerNG DNSBL').length, 2);
    for (const word of ['Loss detected', 'heartbeat', 'HTTP 429', '2 NXDOMAIN', '34 current sessions', 'Missing file', 'Ahead']) {
      assert.ok(health.includes(word), word);
    }
    if (process.env.TSR_CAPTURE) await page.screenshot({path: path.join(process.env.TSR_CAPTURE, 'health.png'), fullPage:true});
    for (const width of [1000, 770, 390, 320]) {
      await page.setViewportSize({ width, height: 900 });
      assert.ok(await page.locator('body').evaluate(body => body.scrollWidth <= innerWidth), 'Console overflows at ' + width);
    }
    await page.evaluate(() => draw({ state: 'monitor', profile: 'inside', zone: 'lan', monitoring: { sources: {} } }));
    assert.ok(await page.locator('#setup').isHidden() && await page.locator('#guide').isHidden());
    assert.ok(await page.locator('#health-list').isVisible() || await page.locator('#health[open]').isVisible());
    assert.match(await page.innerText('#monitor-help'), /local\/inside\/monitor/);
    assert.equal((await fetch(host + '/metrics')).status, 200);
    await page.getByRole('button', { name: 'Light mode' }).click();
    await page.click('a[href="/tools/#overview"]');
    await page.locator('#map-view circle').first().waitFor();
    assert.equal(await page.getAttribute('html', 'data-theme'), 'light');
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

async function exerciseExamples(page, host) {
  const text = sel => page.locator(sel).innerText();
  await page.click('#examples-open');
  await page.waitForSelector('#test-mode[open]', {timeout: 5000});
  assert.match(await text('#test-profile'), /EXAMPLE POLICY/);
  assert.match(await text('#test-abuse'), /Categories 18, 22/);
  assert.match(await text('#test-total'), /reports 1/);
  if (process.env.TSR_CAPTURE) await page.screenshot({path:path.join(process.env.TSR_CAPTURE, 'test-logins.png')});
  assert.equal(await page.locator('#test-track button').count(), 0);
  assert.match(await text('#test-track'), /Duplicate suppressed/);
  assert.match(await text('#test-total'), /05:00.*reports 1/);
  await page.selectOption('#test-case', 'single');
  assert.match(await text('#test-abuse'), /Below scan threshold/);
  await page.click('#test-ports button[value="1"]');
  assert.match(await text('#test-abuse'), /Category 14/);
  await page.click('#test-ports button[value="2"]');
  await page.selectOption('#test-case', 'scan');
  assert.match(await text('#test-abuse'), /Category 14/);
  await page.selectOption('#test-case', 'incomplete');
  assert.match(await text('#test-abuse'), /Handshake missing/);
  await page.selectOption('#test-case', 'ownership');
  assert.match(await text('#test-sans'), /Packet excluded/);
  await page.selectOption('#test-case', 'block');
  assert.match(await text('#test-sans'), /Would include one packet/);
  assert.match(await text('#test-abuse'), /No completed connection/);
  for (const width of [820, 525, 390, 320, 1370]) {
    await page.setViewportSize({width, height:980});
    assert.ok(await page.locator('#test-mode').evaluate(d => d.scrollWidth <= d.clientWidth && d.offsetWidth <= innerWidth),
      'Test mode overflows at ' + width);
    if (width === 390 && process.env.TSR_CAPTURE) await page.screenshot({path:path.join(process.env.TSR_CAPTURE, 'test-phone.png')});
  }
  await page.keyboard.press('Escape');
  assert.ok(await page.locator('#test-mode').isHidden());
  const status = await (await fetch(host + '/status.json')).json();
  assert.equal(status.state, 'setup');
  assert.equal(status.confirmed + status.transported + status.queued, 0);
  console.log('Six synthetic cases, fixed timeline, threshold comparison and isolated counters passed.');
}

async function exerciseWizard(page, host, directory) {
  const screenshot = async name => {
    if (process.env.TSR_CAPTURE) await page.screenshot({path: path.join(process.env.TSR_CAPTURE, name + '.png'), fullPage:true});
  };
  const python = source => execFileSync(process.env.TSR_PYTHON || 'python3', ['-c', source], {
    cwd: path.join(__dirname, '..'), env: { ...process.env, TSR_STATE: directory, TSR_INPUT: directory, TSR_INTEL: directory },
    windowsHide: true, encoding: 'utf8'
  }).trim();
  const grant = () => python('from reporter.setup import issue; print(issue(""))');
  const first = grant();
  for (const origin of ['https://example.invalid', 'null', '']) {
    const r = await fetch(host + '/setup/api', { method: 'POST', headers: { Origin: origin,
      'Content-Type': 'application/json', Authorization: 'Bearer ' + first }, body: JSON.stringify({ action: 'open' }) });
    assert.equal(r.status, 403);
  }
  assert.equal((await fetch(host + '/setup-access.json')).status, 404);
  assert.equal((await fetch(host + '/setup/api')).status, 404);
  const manual = host + '/setup/log-guide.html';
  assert.equal(await page.locator('#access .help-link').getAttribute('href'), 'log-guide.html');
  const guideResponse = await fetch(manual);
  assert.equal(guideResponse.status,200);
  assert.equal(guideResponse.headers.get('referrer-policy'),'no-referrer');
  assert.ok(!(await guideResponse.text()).includes(first));
  await page.fill('#code', first);
  await page.click('#enter');
  await page.waitForSelector('#page1');
  await page.click('#inspect');
  await page.getByText(/Missing events.jsonl/).waitFor();
  assert.ok(await page.locator('#files-guide').isVisible());
  assert.ok(await page.locator('#loki-locked').isVisible());
  assert.equal(await page.locator('#problem a').getAttribute('href'),'log-guide.html#files');
  const [book] = await Promise.all([page.waitForEvent('popup'), page.click('#guide-chapter')]);
  await book.locator('#files').waitFor();
  assert.equal(book.url(),manual+'#files');
  assert.ok(await book.evaluate(()=>!window.opener && !document.referrer));
  await book.close();
  assert.ok(await page.locator('#page1').isVisible());
  await page.check('#folder');
  assert.ok(await page.locator('#folder-guide').isVisible());
  assert.ok(await page.locator('#files-guide').isHidden());
  await page.check('#files');
  python([
    'import sys,json,time',
    'sys.path.insert(0,"tests")',
    'from test_reporter import BASE,SECOND,flow,packet,alert',
    'from reporter.config import INPUT',
    'from reporter.intelligence import cache, ROOT, digest, ip',
    'db=cache(ROOT)',
    'db.execute("INSERT INTO reputation VALUES(?,?,?,?)",(digest(ip("3000::1")),int(time.time()),100,"DE"))',
    'db.commit()',
    'db.close()',
    'ts=(int(time.time())-400)*SECOND',
    'with (INPUT / "events.jsonl").open("x") as f:',
    ' for kind,(t,line) in {"flow":flow(ts),"packet":packet(ts),"alert":alert(ts)}.items():',
    '  print(json.dumps(dict(labels=BASE.streams()[kind], time_ns=t, line=line)),file=f)'
  ].join('\n'));
  await page.click('#guide-retry');
  await page.locator('.suggestion').first().waitFor();
  for (const id of ['filter_app', 'zeek_app', 'alert_app']) {
    await page.locator('#' + id).evaluate(input => {input.value = '';});
  }
  await page.locator('.suggestion').filter({ hasText: /^Firewall ·/ }).click();
  await page.locator('.suggestion').filter({ hasText: 'Zeek' }).click();
  await page.locator('.suggestion').filter({ hasText: 'Suricata' }).click();
  assert.equal(await page.inputValue('#filter_app'), 'filterlog');
  assert.equal(await page.inputValue('#zeek_app'), 'zeek_conn');
  assert.equal(await page.inputValue('#alert_app'), 'suricata');
  assert.equal(await page.inputValue('#wan_interface'), 'outside');
  assert.equal(await page.inputValue('#zeek_node'), 'capture');
  await screenshot('wizard-input');
  const widths = async () => {
    for (const width of [1024, 810, 390, 320, 1370]) {
      await page.setViewportSize({ width, height: 980 });
      assert.ok(await page.locator('body').evaluate(body => body.scrollWidth <= innerWidth), 'Wizard overflows at ' + width);
    }
  };
  await widths();
  await page.click('#next');
  await page.check('#ownership');
  await page.click('#next');
  await page.click('#test-draft');
  await page.waitForSelector('#test-mode[open]', {timeout:5000});
  assert.match(await page.innerText('#test-abuse'), /Zeek required/);
  await page.click('#test-close');
  await page.check('#zeek');
  assert.equal(await page.inputValue('#scan_ports'), '2');
  assert.ok(await page.locator('#scan_ports').isVisible());
  assert.ok(await page.locator('#single-port').isHidden());
  await page.check('#cowrie');
  await page.fill('#auth_host', 'decoy');
  await page.click('#next');
  assert.match(await page.innerText('#problem'), /dedicated/);
  await page.check('#ssh');
  await page.locator('#sensor-config summary').click();
  await page.fill('#decoy_ports', '8080');
  await page.fill('#cowrie-ports', '22');
  await page.fill('#opencanary', '8080');
  await page.click('#kit');
  await page.waitForSelector('#opencanary[aria-invalid=true]', {timeout: 5000});
  await page.fill('#opencanary', '8888');
  await page.fill('#conpot', '502');
  const [kit] = await Promise.all([page.waitForEvent('download', {timeout:5000}), page.click('#kit')]);
  assert.equal(kit.suggestedFilename(), 'tsr-private-collector.zip');
  assert.equal(fs.readFileSync(await kit.path()).subarray(0, 2).toString(), 'PK');
  await kit.delete();
  await widths();
  await screenshot('wizard-honeypots');
  await page.click('#test-draft');
  await page.waitForSelector('#test-mode[open]', {timeout:5000});
  assert.match(await page.innerText('#test-profile'), /SETUP DRAFT/);
  assert.match(await page.innerText('#test-abuse'), /Categories 18, 22/);
  await page.click('#test-ports button[value="1"]');
  await page.click('#test-close');
  assert.equal(await page.inputValue('#scan_ports'), '2');
  for (const id of ['cowrie-ports', 'opencanary', 'conpot']) await page.fill('#' + id, '');
  await page.locator('#sensor-config summary').click();
  assert.ok(!fs.existsSync(path.join(directory, 'settings.json')));
  await widths();
  await page.click('#next');
  await page.getByText('No WAN snapshots', {exact:true}).waitFor();
  await page.click('#draft-support summary');
  const support = JSON.parse(await page.inputValue('#draft-data'));
  assert.equal(support.state, 'draft');
  assert.ok(support.findings.some(row => row.code === 'TSR-201'));
  assert.ok(support.findings.some(row => row.code === 'TSR-206'));
  assert.doesNotMatch(JSON.stringify(support), /3000::|receipt|inspector|profile|hostname|private\.invalid/);
  await page.click('#copy-draft');
  await page.locator('#draft-result').filter({hasText: /copied|Selected/}).waitFor();
  await page.click('#draft-support summary');
  assert.equal(await page.locator('.check.warn').filter({hasText:'No WAN snapshots'}).locator('a').getAttribute('href'),'log-guide.html#wan');
  assert.equal(await page.locator('.check.warn').filter({hasText:'Cowrie heartbeat'}).locator('a').getAttribute('href'),'log-guide.html#honeypots');
  assert.equal(await page.locator('.check.warn').count(), 2);
  assert.ok(await page.locator('#next').isDisabled());
  await screenshot('wizard-warning');
  await page.getByRole('button', {name:'Edit settings for No WAN snapshots'}).click();
  await page.check('#static');
  await page.fill('#wan_addresses', '192.0.2.1');
  await page.check('#ownership');
  await page.click('#next');
  await page.uncheck('#cowrie');
  await page.click('#next');
  await page.waitForSelector('#wan_addresses[aria-invalid=true]');
  assert.match(await page.innerText('#problem'), /public IP/);
  await page.fill('#wan_addresses', '3000::2');
  await page.check('#ownership');
  await page.click('#next');
  await page.click('#next');
  await page.getByText('Exact alert correlation', {exact:true}).waitFor();
  await page.getByText('Below scan threshold', {exact:true}).waitFor();
  assert.deepEqual(await page.locator('#counters b').allTextContents(), ['3','1','0','0']);
  await page.locator('#inspector summary').first().click();
  assert.match(await page.innerText('#inspector'), /Held[\s\S]*Context only[\s\S]*100\/100[\s\S]*Below distinct port threshold/);
  assert.doesNotMatch(await page.innerText('#inspector'), /Verified WAN target|Eligible for AbuseIPDB/);
  assert.equal(await page.locator('#inspector p.held').count(), 1);
  await screenshot('wizard-threshold');
  await page.click('#back');
  await page.fill('#scan_ports', '1');
  assert.ok(await page.locator('#single-port').isVisible());
  await widths();
  await screenshot('wizard-one-port');
  await page.click('#next');
  await page.getByText('Exact alert correlation', {exact:true}).waitFor();
  assert.equal(await page.getByText('Below scan threshold', {exact:true}).count(), 0);
  assert.equal(await page.locator('.check.warn').count(), 0);
  assert.deepEqual(await page.locator('#counters b').allTextContents(), ['3','1','1','0']);
  for (const row of await page.locator('#inspector summary').all()) await row.click();
  assert.match(await page.innerText('#inspector'), /Category 14[\s\S]*Zeek TCP handshake[\s\S]*Suricata SID 100[\s\S]*IPv6 · TCP 443/);
  assert.doesNotMatch(JSON.stringify(await (await fetch(host + '/status.json')).json()), /inspector|3000::|ASN|confidence/);
  assert.doesNotMatch(await page.innerText('#page4'), /3000::|Synthetic/);
  await widths();
  await screenshot('wizard-results');
  assert.ok(!fs.existsSync(path.join(directory, 'settings.json')));
  await page.click('#next');
  await page.waitForSelector('#done');
  assert.equal(await page.inputValue('#draft-data'), '');
  assert.equal(await page.locator('#inspector details').count(), 0);
  const saved = JSON.parse(fs.readFileSync(path.join(directory, 'settings.json'), 'utf8'));
  assert.equal(saved.abuseipdb, 'preview');
  assert.equal(saved.dshield, 'preview');
  assert.equal(saved.auth_host, '');
  assert.equal(saved.scan_ports, 1);
  assert.deepEqual(saved.decoy_ports, [8080]);
  assert.deepEqual(saved.auth_ports, []);
  await page.goto(host + '/setup/');
  await page.fill('#code', first);
  await page.click('#enter');
  await page.getByText(/expired or invalid/).waitFor();
  await page.goto(host + '/setup/#' + grant());
  await page.waitForSelector('#page1');
  assert.ok(!page.url().includes('#'));
  assert.equal(await page.inputValue('#firewall_host'), 'edge');
  assert.equal(await page.inputValue('#scan_ports'), '1');
  await page.click('#close');
  await page.waitForSelector('#access');
  assert.equal(await page.inputValue('#firewall_host'), '');
  assert.ok(!fs.existsSync(path.join(directory, 'setup-access.json')));
  await page.goto(host + '/setup/#' + grant());
  await page.waitForSelector('#page1');
  await page.check('#folder');
  await page.click('#inspect');
  await page.getByText(/No fresh folder snapshot/).waitFor();
  await page.locator('#folder-state a[href="log-guide.html#checks"]').waitFor();
  assert.equal(await page.locator('#guide-chapter').getAttribute('href'),'log-guide.html#folder');
  assert.match(await page.innerText('#folder-command'), /--profile sources/);
  assert.ok(await page.locator('#firewall_host').isHidden());
  await widths();
  await screenshot('wizard-log-guide');
  python([
    'import time',
    'from reporter.config import INPUT',
    'from reporter.folder import publish, snapshot',
    'publish(INPUT,snapshot(INPUT,time.time_ns()))'
  ].join('\n'));
  await page.click('#guide-retry');
  await page.locator('#folder-missing a[href="log-guide.html#firewall"]').waitFor();
  await page.uncheck('#folder_packets');
  assert.ok(await page.locator('#folder-missing').isHidden());
  await page.check('#folder_packets');
  python([
    'import sys,time',
    'sys.path.insert(0,"tests")',
    'from test_folder import native_files',
    'from reporter.config import INPUT',
    'from reporter.folder import publish, snapshot',
    'now=time.time_ns()',
    'native_files(INPUT,now-400*10**9)',
    'publish(INPUT,snapshot(INPUT,now))'
  ].join('\n'));
  await page.click('#inspect');
  await page.getByText('Use outside', {exact:true}).waitFor();
  assert.ok(await page.locator('#folder-missing').isHidden());
  assert.doesNotMatch(await page.innerText('#folder-files'), /3000::|private/);
  await screenshot('wizard-folder');
  if (process.argv.includes('--site') && !process.argv.includes('--compose')) {
    assert.ok(!page.url().includes('#'));
    assert.equal(await page.inputValue('#code'), '');
    assert.equal(await page.locator('#access').isVisible(), false);
    for (const mode of ['light', 'dark']) {
      await page.click('.theme-switch button[value="' + mode + '"]');
      const file = mode === 'light' ? 'setup-light.png' : 'setup.png';
      await page.screenshot({path: path.join(__dirname, '../dist/pages', file), fullPage:true, animations:'disabled'});
    }
  }
  await page.fill('#wan_interface', '');
  await page.click('#folder-apply');
  assert.equal(await page.inputValue('#wan_interface'), 'outside');
  assert.equal(await page.inputValue('#zeek_interface'), 'external');
  assert.equal(await page.inputValue('#zeek_node'), 'capture');
  await widths();
  await page.click('#next');
  assert.ok(!await page.locator('#ownership').isChecked());
  await page.check('#ownership');
  await page.click('#next');
  assert.ok(await page.locator('#zeek_host').isHidden());
  assert.ok(await page.locator('#folder_alerts').isChecked());
  await page.click('#next');
  await page.getByText('Log folder connected', {exact:true}).waitFor();
  assert.deepEqual(await page.locator('#counters b').allTextContents(), ['5','1','1','0']);
  await page.click('#next');
  await page.waitForSelector('#done');
  const updated = JSON.parse(fs.readFileSync(path.join(directory, 'settings.json'), 'utf8'));
  assert.equal(updated.source, 'folder');
  assert.equal(updated.abuseipdb, 'preview');
  assert.equal(updated.dshield, 'preview');
  const ticket = python('from reporter.setup import issue; print(issue("https://loki.example.org"))');
  await page.goto(host + '/setup/#' + ticket);
  await page.waitForSelector('#page1');
  await page.click('#source-guide summary');
  assert.ok(await page.locator('#loki-guide').isVisible());
  assert.equal(await page.locator('#guide-chapter').getAttribute('href'),'log-guide.html#loki');
  assert.ok(await page.locator('#loki-locked').isHidden());
  await widths();
  await page.click('#close');
  await page.waitForSelector('#access');
  console.log('Offline guides, all three inputs, missing file hints, retry and diagnostic links passed.');
  console.log('Folder connection, interface selection, protected WAN verification and preview passed.');
  console.log('Web setup checks, label suggestions, warning navigation, privacy, save and revocation passed.');
}

run().catch(e => { console.error(e); process.exitCode = 1; });
