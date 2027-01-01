// SPDX-License-Identifier: AGPL-3.0-only
// A narrow safety net for accidental imports. Review the full staged diff before pushing.
'use strict';
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '..');
const tracked = execFileSync('git', ['ls-files', '-z'], { cwd: root, encoding: 'utf8' }).split('\0').filter(Boolean);
const flags = [
  /-----BEGIN [^-]*PRIVATE KEY-----/,
  /\b(?:ghp_|github_pat_|gho_|ghs_)[a-zA-Z0-9_]{20,}/,
  /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/,
  /(?:password|passwd|api[_-]?key|token|secret)\s*[:=]\s*['"]?[a-zA-Z0-9+_/.-]{15,}/i,
  /(?:[a-z]:\\(?:Users|Documents)\\|\/home\/[a-z0-9_-]+\/|\/mnt\/[a-z0-9_-]+\/)/i,
  /\b(?:[a-f0-9]{2}:){5}[a-f0-9]{2}\b/i
];
for (const name of tracked) {
  const full = path.join(root, name);
  assert.ok(!/(^|\/)(?:setup-access\.json|settings\.json|configuration\.lock)$/i.test(name),
    'Private reporter state in source control: ' + name);
  assert.ok(!fs.lstatSync(full).isSymbolicLink(), 'Review symlink: ' + name);
  assert.ok(!/(^|\/)(?:private|data|reports|dist|local|secrets|GeoIP\.conf.*|\.env[^/]*)(?:\/|$)|\.(?:csv|docx|log|ndjson|jsonl|sqlite3?|db|mmdb|key|pem|pcap|xml|zip|har|gz)$/i.test(name),
    'Unexpected project file: ' + name);
  const bytes = fs.readFileSync(full);
  assert.ok(!bytes.includes(0), 'Review binary file: ' + name);
  const source = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  for (const re of flags) assert.ok(!re.test(source), 'Review sensitive pattern in ' + name);
  for (const ip of source.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []) {
    const doc = /^(192\.0\.2|198\.51\.100|203\.0\.113|127\.0\.0)\./.test(ip);
    const invalid = ip.split('.').some(p => +p > 255);
    assert.ok(doc || invalid, 'Review address in ' + name);
  }
  if (name.endsWith('.md')) {
    for (const [, url] of source.matchAll(/\]\(([^)]+)\)/g)) {
      if (/^https:\/\//.test(url)) continue;
      const [file, hash] = url.split('#');
      const target = path.resolve(path.dirname(full), file || path.basename(full));
      assert.ok(fs.existsSync(target), 'Broken link in ' + name);
      if (hash) assert.ok(fs.readFileSync(target, 'utf8').split('\n').some(line => /^#+ /.test(line) &&
        line.trim().replace(/^#+ /, '').toLowerCase().replaceAll(' ', '-') === hash), 'Missing heading in ' + name);
    }
  }
}
const main = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
assert.ok(main.includes("connect-src 'none'") && main.includes('lang="en"'));
assert.ok(!/https?:\/\//.test(main), 'Unexpected network dependency in the app.');
console.log('Checked ' + tracked.length + ' tracked paths, common credential patterns, local links and app policy.');
