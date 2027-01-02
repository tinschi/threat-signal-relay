// SPDX-License-Identifier: AGPL-3.0-only
// Build a portable, readable copy without loading a bundler or fetching dependencies.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { VERSION } = require('../src/core');
const root = path.resolve(__dirname, '..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8').replace(/\r\n/g, '\n');
const dest = path.join(root, 'dist');
const logo = 'data:image/svg+xml;base64,' + Buffer.from(read('src/mark.svg')).toString('base64');
const hashes = [];
function inlineScript(file) {
  const script = read(file);
  if (/<\/script/i.test(script)) throw new Error('Invalid script end marker.');
  hashes.push("'sha256-" + createHash('sha256').update(script).digest('base64') + "'");
  return '<script>' + script + '</script>';
}
let page = read('index.html')
  .replaceAll('src/mark.svg', logo)
  .replace('<link rel="stylesheet" href="src/theme.css">', () => '<style>' + read('src/theme.css') + '</style>')
  .replace('<script src="src/theme.js"></script>', () => inlineScript('src/theme.js'))
  .replace('<link rel="stylesheet" href="src/ui.css">', () => '<style>' + read('src/ui.css') + '</style>');
// Move scripts after the markup because defer does not apply to inline scripts.
const scripts = [];
page = page.replace(/<script defer src="(src\/[a-z]+\.js)"><\/script>/g, (_, file) => {
  scripts.push(inlineScript(file));
  return '';
});
if (scripts.length !== 8) throw new Error('Unexpected script count.');
page = page.replace("script-src 'self'", () => 'script-src ' + hashes.join(' '))
  .replace('</body>', () => scripts.join('\n') + '\n</body>');
if (/(src|href)="src\//.test(page)) throw new Error('Unresolved local asset.');
fs.mkdirSync(dest, { recursive: true });
const out = 'ThreatSignalRelay-' + VERSION + '.html';
fs.writeFileSync(path.join(dest, out), page);
fs.copyFileSync(path.join(root, 'LICENSE'), path.join(dest, 'LICENSE'));
console.log('Built dist/' + out);
