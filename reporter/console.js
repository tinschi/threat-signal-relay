// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
const el = id => document.getElementById(id);
const put = (id, value) => { el(id).textContent = value; };
const count = n => Number.isInteger(n) ? n.toLocaleString('en-US') : '—';
const state = (id, key, label) => {
  el(id).dataset.state = key;
  put(id, label || key[0].toUpperCase() + key.slice(1));
};
function rows(id, values, placeholder) {
  const box = el(id);
  box.replaceChildren();
  for (const [label, value] of values.length ? values : [[placeholder, '']]) {
    const row = document.createElement('div');
    const text = document.createElement('span'), number = document.createElement('b');
    text.textContent = label;
    number.textContent = value;
    row.append(text, number);
    box.append(row);
  }
}
function draw(s) {
  const running = s.state === 'running', paused = s.state === 'paused';
  const fallback = s.state === 'setup' ? 'preview' : 'unknown';
  state('status', s.state, { setup: 'Setup required', running: 'Worker running' }[s.state]);
  state('abuseipdb', s.abuseipdb || fallback);
  state('dshield', s.dshield || fallback);
  put('stamp', (running ? (s.source === 'loki' ? 'Loki' : 'Local feed') : 'Local worker') +
    (s.time ? ' · Last poll ' + new Date(s.time).toISOString().slice(11, 19) + ' UTC' : ''));
  el('intro').hidden = running && ((s.abuseipdb === 'off' && s.dshield === 'off') ||
    (s.wan_ready && (s.zeek || s.abuseipdb === 'off')));
  put('intro-title', paused ? 'Processing paused' : running ?
    (!s.wan_ready ? 'Waiting for WAN snapshots' : 'AbuseIPDB needs a Zeek WAN capture') : 'Connect your evidence sources');
  put('intro-text', paused ? (s.reason ? s.reason + ' The worker retries after 30 seconds.' : 'The console cannot reach the worker. Check service logs.') :
    running ? (!s.wan_ready ? 'Provide fresh, matching WAN snapshots on both sides of each event.' :
      'SANS DShield can use qualifying firewall records independently.') :
      'Start with a trusted log feed. Both destinations start in preview. No API keys required.');
  for (const field of ['abuse_ready', 'dshield_ready', 'confirmed', 'transported', 'uncertain', 'failed', 'queued']) {
    put(field, count(s[field]));
  }
  put('wan', !running ? '—' : !s.wan_ready ? 'Waiting' : s.dynamic ? 'Fresh' : 'Static');
  put('zeek', !running ? '—' : s.abuseipdb === 'off' ? 'Off' : !s.zeek ? 'Missing' : count(s.rows.flow) + ' records');
  put('cowrie', !s.auth_enabled ? 'Off' : s.auth_ready ? 'Fresh' : 'Waiting');
  put('abuse-note', s.abuse_paused ? 'Backoff active. Further submissions are on hold.' :
    s.scan_ports && s.zeek && s.abuseipdb !== 'off' ?
      'Scan threshold · ' + count(s.scan_ports) + ' distinct destination port' + (s.scan_ports === 1 ? '' : 's') +
      ' per source and WAN target. A verified TCP handshake is required.' :
      'Requires a verified TCP handshake and an approved alert or dedicated decoy evidence.');
  put('sans-note', (s.dshield_paused ? 'Batch interval or backoff active. ' : 'Only qualifying inbound WAN blocks. ') +
    'HTTP delivery does not confirm database ingestion.');
  rows('examples', (s.examples || []).map(c => [c.time.slice(11, 19) + ' · ' + c.kind + ' × ' + c.hits,
    'Category ' + c.categories.join(', ')]), 'No eligible sources in this poll.');
  rows('reasons', Object.entries(s.reasons || {}).map(([k, v]) => [k, count(v)]), 'No held or excluded records in this poll.');
}
async function refresh() {
  try {
    const res = await fetch('/status.json', { cache: 'no-store', signal: AbortSignal.timeout(6000) });
    if (!res.ok) throw new Error();
    draw(await res.json());
  } catch { draw({ state: 'paused' }); }
  setTimeout(refresh, 15000);
}
el('examples-open').onclick = async () => {
  const button = el('examples-open');
  button.disabled = true;
  el('examples-error').hidden = true;
  try {
    const res = await fetch('/test/examples.json', { cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(8000) });
    if (!res.ok) throw new Error();
    window.tsrTest.open(await res.json(), false);
  } catch {
    put('examples-error', 'Cannot load the examples. Check the local reporter and try again.');
    el('examples-error').hidden = false;
  } finally {
    button.disabled = false;
  }
};
if (location.hash === '#setup') el('setup').open = true;
refresh();
