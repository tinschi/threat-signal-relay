// SPDX-License-Identifier: AGPL-3.0-only
// Test the exact publication directory under the same prefix as GitHub Pages.
'use strict';
const fs = require('node:fs');
const http = require('node:http');
const {once} = require('node:events');
const path = require('node:path');
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const {VERSION} = require('../src/core');
const repo = 'https://github.com/tinschi/threat-signal-relay';
const funding = 'https://paypal.me/ThreatSignalRelay';
const source = name => fs.readFileSync(path.join(__dirname, '..', name), 'utf8');
assert.equal(source('.github/FUNDING.yml').trim(), 'custom: ["' + funding + '"]');
assert.ok(source('README.md').includes('](' + funding + ' "PayPal")'));
const prefix = '/threat-signal-relay/';
const root = path.resolve(__dirname, '../dist/pages');
const files = ['index.html','LICENSE','.nojekyll','mark.svg','world.js','globe.js','site.js','site.css',
               'replay.js','sitemap.xml','builder.png','lcars.png','overview.png','preview.png','setup.png',
               'log-guide.html','log-guide.css','log-guide.js','theme.css','theme.js',
               'setup-light.png','overview-light.png','builder-light.png'];
assert.deepEqual(fs.readdirSync(root).sort(),files.toSorted());
for(const file of files) {
  const full = path.join(root,file);
  assert.ok(fs.lstatSync(full).isFile());
  if (!file.endsWith('.png')) {
    assert.doesNotMatch(fs.readFileSync(full,'utf8'), /\{\{[A-Z]+\}\}|[a-z]:\\Users\\|localhost:\d+|file:\/\/|setup\/#/i);
  }
}
const mime = {html:'text/html; charset=utf-8',js:'text/javascript; charset=utf-8',css:'text/css',
              svg:'image/svg+xml',png:'image/png',xml:'application/xml'};
const host = http.createServer((request,response) => {
  const key = request.url.slice(prefix.length) || 'index.html';
  if (!request.url.startsWith(prefix) || !files.includes(key)) {
    response.writeHead(404); response.end(); return;
  }
  response.setHeader('content-type', mime[key.split('.').at(-1)] || 'text/plain');
  response.end(fs.readFileSync(path.join(root,key)));
});
async function check(browser, url) {
  const issues = [];
  const page = await browser.newPage({viewport:{width:1440,height:960}, reducedMotion:'reduce'});
  page.setDefaultTimeout(5000);
  page.on('pageerror', e => issues.push(e.message));
  page.on('console', m => { if (m.type()==='error') issues.push(m.text()); });
  page.on('response', r => {if(r.status()>=400)issues.push(r.status()+' '+r.url());});
  await page.route('**/*', route => {
    const req = route.request();
    if(req.url().startsWith(url) && req.method()==='GET') return route.continue();
    issues.push('Unexpected request ' + req.url());
    return route.abort();
  });
  const image = async name => {
    if(process.env.TSR_CAPTURE) await page.screenshot({path:path.join(process.env.TSR_CAPTURE,'pages-'+name+'.png')});
  };
  // Keep the host clipboard untouched and exercise both success and denial.
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', {value: {
      async writeText(value) {
        if (value.includes('--profile')) throw new Error('Simulated denial');
        window.copiedText = value;
      }
    }});
  });
  await page.emulateMedia({colorScheme:'light'});
  await page.goto(url);
  assert.equal(await page.getAttribute('html','data-theme'),'light');
  await page.getByRole('button',{name:'Dark mode'}).click();
  assert.equal(await page.getAttribute('html','data-theme'),'dark');
  assert.match(await page.title(), /ThreatSignalRelay/);
  assert.equal(await page.locator('h1').count(),1);
  assert.ok((await page.locator('.version').innerText()).includes(VERSION));
  assert.equal(await page.locator('#faq details').count(),6);
  assert.equal(await page.locator('#downloads li').count(),Number(VERSION.slice(2)));
  const tea = page.getByRole('link',{name:/Earl Grey via PayPal/});
  assert.equal(await tea.getAttribute('href'),funding);
  assert.equal(await tea.getAttribute('rel'),'noreferrer');
  assert.ok(source('README.md').includes(await page.locator('#support p').first().innerText()));
  for (const link of await page.locator('a').evaluateAll(nodes=>nodes.map(node=>node.getAttribute('href')))) {
    if(link.startsWith('#')) assert.equal(await page.locator(link).count(),1,link);
    else if(link.startsWith(repo+'/blob/main/')) {
      const [filename,fragment] = link.slice((repo+'/blob/main/').length).split('#');
      const body = fs.readFileSync(path.join(__dirname,'..',filename),'utf8');
      if(fragment) assert.ok(body.split('\n').some(x=>x.replace(/^#+ /,'').trim().toLowerCase().replaceAll(' ','-')===fragment),link);
    } else assert.ok(link===funding||link.startsWith(repo)||files.includes(link)||link.startsWith('https://isc.sans.edu/')||
          link.startsWith('https://www.naturalearthdata.com/'),link);
  }
  await image('home');
  await page.click('.primary');
  await image('demo');
  for(const ports of [1,2]) {
    await page.click('#threshold button[value="'+ports+'"]');
    for(const key of ['logins','single','block','scan','incomplete','ownership']) {
      await page.selectOption('#case',key);
      assert.match(await page.innerText('#timeline'),/05:00/);
      const texts={logins:/Would report failed logins/,single:ports===1?/Would report a scan/:/Below scan threshold/,
        block:/No completed connection/,scan:/Would report a scan/,incomplete:/Handshake missing/,ownership:/WAN target mismatch/};
      assert.match(await page.innerText('#abuse'),texts[key]);
      if(key==='block')assert.match(await page.innerText('#dshield'),/Would include one packet/);
    }
  }
  for(const route of ['loki','folder','demo']) {
    await page.click('#paths button[value="'+route+'"]');
    assert.equal(await page.locator('#log-guide').getAttribute('href'), 'log-guide.html' + (route === 'demo' ? '' : '#' + route));
    assert.ok(await page.locator('#'+route+'-tip').isVisible());
    const cmd = await page.innerText('#commands');
    assert.equal(cmd.includes('--profile sources'),route==='folder');
    assert.equal(cmd.includes('setup web'),route!=='demo');
    assert.doesNotMatch(cmd,/enable|token|key/i);
    await page.click('#copy');
    await page.locator('#copy').filter({hasText:/Copied|Selected/}).waitFor();
    const copied = await page.evaluate(()=>window.getSelection().toString() || window.copiedText);
    assert.equal(copied, cmd);
  }
  for(const item of ['setup','builder','lcars','overview']){
    await page.click('#gallery button[value="'+item+'"]');
    await page.locator('#shot').evaluate(e=>e.decode());
    for (const mode of ['light','dark']) {
      await page.click('.theme-switch button[value="'+mode+'"]');
      await page.locator('#shot').scrollIntoViewIfNeeded();
      await page.locator('#shot').evaluate(e=>e.decode());
      const expected = item+(mode==='light' && item!=='lcars'?'-light':'')+'.png';
      assert.ok((await page.locator('#zoom').getAttribute('href')).endsWith(expected));
    }
  }
  await page.locator('#faq summary').first().click();
  await page.locator('#downloads summary').click();
  for(const width of [1440,1024,901,820,721,680,390,320]) {
    await page.setViewportSize({width,height:844});
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'Overflow at '+width);
    if (process.env.TSR_CAPTURE && (width === 1440 || width === 390)) {
      await page.evaluate(()=>scrollTo(0,document.documentElement.scrollHeight));
      await image('support-'+width);
    }
    if(width === 390) {
      await page.locator('footer .brand').click();
      await page.evaluate(()=>scrollTo(0,0));
      await image('phone');
      await page.click('.menu');
      await page.click('#nav a[href="#demo"]');
      assert.ok(!await page.locator('#nav').isVisible());
      await image('small-demo');
    }
  }
  await page.goto(url + 'log-guide.html');
  assert.equal(await page.getAttribute('html','data-theme'),'dark');
  await page.getByRole('button',{name:'Light mode'}).click();
  assert.equal(await page.getAttribute('html','data-theme'),'light');
  assert.equal(await page.locator('h1').innerText(),'Connect your logs.');
  const canonical = 'https://tinschi.github.io/threat-signal-relay/log-guide.html';
  assert.equal(await page.locator('link[rel=canonical]').getAttribute('href'),canonical);
  assert.ok(fs.readFileSync(path.join(root,'sitemap.xml'),'utf8').includes(canonical));
  const anchors = await page.locator('[id]').evaluateAll(nodes=>nodes.map(node=>node.id));
  assert.equal(anchors.length,new Set(anchors).size);
  for (const link of await page.locator('a').evaluateAll(nodes=>nodes.map(node=>node.getAttribute('href')))) {
    if (link.startsWith('#')) assert.ok(anchors.includes(link.slice(1)),link);
    else assert.ok(link==='./'||link.startsWith('https://'),link);
  }
  for (const [,id] of source('reporter/wizard.html').matchAll(/href="log-guide\.html#([a-z]+)"/g)) {
    assert.ok(anchors.includes(id),'Missing wizard guide section: '+id);
  }
  for (const width of [1440,1024,901,820,721,680,390,320]) {
    await page.setViewportSize({width,height:844});
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'Guide overflow at '+width);
    if(width===1440||width===390) await image('log-guide-'+width);
  }
  for(const id of ['folder','files','loki','pfsense','opnsense','receiver','fortigate','ufw','zeek','suricata','honeypots','wan','doctor','checks']) {
    await page.click('nav a[href="#'+id+'"]');
    await page.locator('nav a[aria-current][href="#'+id+'"]').waitFor();
    assert.equal(page.url(),url+'log-guide.html#'+id);
  }
  for(const block of await page.locator('pre[data-copy]').all()){
    const example=await block.locator('code').textContent();
    await block.locator('button').click();
    await block.locator('button').filter({hasText:/Copied|Selected/}).waitFor();
    const value=example.includes('--profile') ? await page.evaluate(()=>getSelection().toString()) : await page.evaluate(()=>window.copiedText);
    assert.equal(value,example);
  }
  assert.deepEqual(issues,[]);
  console.log('Site passed under the project prefix. Tested 12 decisions, setup paths, gallery, log guide, copy buttons and 8 widths.');
}
(async()=>{
  host.listen(0,'127.0.0.1');
  await once(host,'listening');
  let browser;
  try {
    browser=await chromium.launch({executablePath:process.env.TSR_CHROME||undefined});
    await check(browser, 'http://127.0.0.1:'+host.address().port+prefix);
  } finally { if(browser) await browser.close(); host.close(); }
})().catch(err=>{console.error(err);process.exitCode=1;});
