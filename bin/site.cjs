// SPDX-License-Identifier: AGPL-3.0-only
// Build a standalone public site from reviewed text, fixed synthetic examples and fresh screenshots.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright');
const { VERSION } = require('../src/core');
const root = path.resolve(__dirname, '..');
const out = path.join(root, 'dist', 'pages');
const read = file => fs.readFileSync(path.join(root, file), 'utf8').replaceAll('\r\n', '\n');
const put = (file, data) => fs.writeFileSync(path.join(out, file), data);
const run = (binary, ...args) => execFileSync(binary, args, {cwd: root, encoding: 'utf8', windowsHide:true});
const repo = 'https://github.com/tinschi/threat-signal-relay';
const base = 'https://tinschi.github.io/threat-signal-relay/';
const assets = repo + '/releases/download/v' + VERSION + '/ThreatSignalRelay-' + VERSION;
const escape = s => s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
function links(text) {
  return escape(text.replace(/\s+/g,' ').trim()).replace(/\[([^\]]+)\]\(([^)]+)\)/g, (_,title,href) => {
    assert.match(href,/^(?:docs\/[a-z-]+\.md(?:#[a-z0-9-]+)?|https:\/\/isc\.sans\.edu\/howto\.html)$/);
    return '<a href="' + (href.startsWith('docs/') ? repo + '/blob/main/' : '') + href + '">' + title + '</a>';
  });
}
function render() {
  const part = read('README.md').split('## What problems does ThreatSignalRelay solve?')[1].split('\n## ')[0];
  const questions = part.split('\n### ').slice(1).map(block => {
    const [q,...rest] = block.split('\n');
    return '<details><summary>' + escape(q) + '</summary><p>' + links(rest.join(' ')) + '</p></details>';
  });
  assert.ok(questions.length >= 5);
  const versions = read('CHANGELOG.md').split(/^## (?=0\.\d+ — )/m).slice(1).map(block => {
    const tag = 'v' + block.split(' ')[0];
    const first = block.match(/^- (.*)/m)[1].replace(/`/g,'').split('. ')[0].replace(/\.$/,'');
    assert.match(tag, /^v0\.\d{2}$/);
    return '<li><a href="' + repo + '/releases/tag/' + tag + '">' + tag + '</a>' + escape(first) + '</li>';
  });
  assert.ok(versions[0].includes('v' + VERSION + '"'));
  const fields = {REPO:repo,BASE:base,VERSION,ZIP:assets + '.zip',ASSETS:assets,DOC:repo + '/blob/main/docs/',
                  FAQ:questions.join('\n'),HISTORY:versions.join('\n')};
  const page = read('site/index.html').replace(/\{\{(\w+)\}\}/g, (_,key) => {
    assert.ok(Object.hasOwn(fields,key), key); return fields[key];
  });
  put('index.html', page);
  const manual = read('reporter/log-guide.html')
    .replaceAll('../src/theme.', 'theme.')
    .replace('class="brand" href="#start"', 'class="brand" href="./"')
    .replace('</head>', '  <link rel="canonical" href="' + base + 'log-guide.html">\n</head>');
  put('log-guide.html', manual);
  const pages = [base, base + 'log-guide.html'].map(url => '<url><loc>' + url + '</loc></url>').join('');
  put('sitemap.xml','<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' + pages + '</urlset>\n');
  put('.nojekyll', '');
  for (const file of ['site/site.css','site/site.js','site/globe.js','src/theme.js','src/theme.css','src/world.js','src/mark.svg',
                      'reporter/log-guide.css','reporter/log-guide.js','LICENSE']) {
    put(path.basename(file),read(file));
  }
  const sample = JSON.parse(run(process.env.TSR_PYTHON || 'python3','-c',
    'from reporter.simulation import simulate; import json; print(json.dumps(simulate()["variants"]))'));
  assert.deepEqual(Object.keys(sample),['1','2']);
  for (const sets of Object.values(sample)) {
    assert.equal(Object.keys(sets).length,6);
    for(const steps of Object.values(sets)) assert.equal(steps.at(-1).elapsed,300);
  }
  const data = JSON.stringify(sample);
  assert.doesNotMatch(data,/3000::|session_start|https?:|@|<|api[_-]?key|password/i);
  put('replay.js', 'window.tsrReplay=' + data + ';\n');
}

async function capture() {
  const offline = 'dist/ThreatSignalRelay-' + VERSION + '.html';
  run(process.execPath,'bin/build.js');
  const lcars = 'dist/TSR-' + VERSION + '-lcars-demo.html';
  fs.writeFileSync(path.join(root,lcars),run(process.execPath,'bin/tsr.js','--demo','--format','html','--palette','lcars','--map'));
  const browser = await chromium.launch({executablePath:process.env.TSR_CHROME || undefined});
  try {
    const page = await browser.newPage({colorScheme:'dark',viewport:{width:1440,height:940},locale:'en-US',timezoneId:'UTC'});
    page.setDefaultTimeout(7500);
    const problems=[];
    page.on('pageerror', e=>problems.push(e.message));
    page.on('console', m=>{if(m.type()==='error')problems.push(m.text());});
    await page.route(/^https?:/, route => {problems.push('Unexpected request');return route.abort();});
    const open = file => page.goto(pathToFileURL(path.join(root,file)).href);
    const shot = name => page.screenshot({path:path.join(out,name+'.png'),animations:'disabled'});
    const both = async name => {
      await shot(name);
      await page.getByRole('button',{name:'Light mode'}).click();
      await shot(name+'-light');
      await page.getByRole('button',{name:'Dark mode'}).click();
    };
    await open(offline);
    assert.match(await page.innerText('#metrics'), /2,037/);
    await page.locator('#map-view circle').first().waitFor();
    const height = await page.locator('#geo-panels').evaluate(e=>Math.ceil(e.getBoundingClientRect().bottom+22));
    await page.setViewportSize({width:1440,height});
    await both('overview');
    await page.setViewportSize({width:1440,height:940});
    await page.click('nav a[href="#reports"]');
    await page.check('[name="palette"][value="lcars"]');
    await page.check('#include-map');
    await page.getByText('LCARS (Alpha)',{exact:true}).first().waitFor();
    await both('builder');
    await open(lcars);
    assert.match(await page.innerText('body'), /2,037/);
    await shot('lcars');
    await page.setViewportSize({width:1200,height:630});
    await open('dist/pages/index.html');
    await page.waitForSelector('#timeline li');
    await shot('preview');
    assert.deepEqual(problems,[]);
  } finally {await browser.close();}
}
fs.mkdirSync(out,{recursive:true});
render();
console.log(run(process.execPath,'tests/console.cjs','--site').trim());
capture().then(()=>console.log('Built dist/pages from synthetic data for v' + VERSION))
  .catch(e=>{console.error(e);process.exitCode=1;});
