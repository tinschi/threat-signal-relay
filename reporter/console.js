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
const age = seconds => seconds < 60 ? seconds + 's ago' :
  seconds < 3600 ? Math.floor(seconds / 60) + ' min ago' : Math.floor(seconds / 3600) + 'h ago';
function drawHealth(s, monitor) {
  const box = el('health-list'), readings = [], data = s.monitoring || {};
  const add = (label, status, detail, level = '') => readings.push({ label, status, detail, level });
  const names = { flow: 'Zeek TCP', packet: 'Firewall blocks', alert: 'Suricata', wan: 'WAN snapshots', auth: 'Login feed',
    sensor_opencanary: 'OpenCanary', sensor_cowrie: 'Cowrie', sensor_conpot: 'Conpot', sensor_heralding: 'Heralding',
    sensor_dionaea: 'Dionaea', sensor_tpot: 'T-Pot', dns: 'Zeek DNS', tls: 'Zeek TLS', notices: 'Zeek notices',
    weird: 'Zeek anomalies', loss: 'Zeek capture loss', ip_blocks: 'pfBlockerNG IP', dnsbl: 'pfBlockerNG DNSBL', haproxy: 'HAProxy' };
  const states = { current: 'Ready', quiet: 'Quiet', stale: 'Stale', unavailable: 'Unavailable' };
  for (const key of new Set([...Object.keys(s.rows || {}), ...Object.keys(s.source_health || {})])) {
    if (data.sources?.[key]) continue;
    const total = s.rows?.[key];
    const state = s.source_health?.[key] || (total ? 'current' : 'quiet');
    const problem = state === 'unavailable' || state === 'stale';
    const detail = count(total) + ' records' + (s.ages?.[key] !== undefined ? ' · Last event ' + age(s.ages[key]) : '');
    let message = total ? detail : 'No matches. Check the feed labels or wait for traffic.';
    if (state === 'quiet' && key === 'auth') message = 'Heartbeat OK. No failed logins in the current window.';
    if (problem && key === 'auth') message = 'Check the ready heartbeat within 150 seconds and the warm-up period.';
    if (problem && key === 'wan') message = 'Check WAN ownership and snapshots within 180 seconds.';
    if (total === undefined) message = s.reason || 'Check the input and read permissions.';
    add(names[key] || 'Shared input', states[state], message, problem ? 'alert' : state === 'quiet' ? 'quiet' : '');
  }
  if (s.future_rows) add('Input clock', 'Ahead', count(s.future_rows) + ' timestamps over 5s ahead. Check clock synchronization.', 'alert');
  for (const [key, item] of Object.entries(s.delivery || {})) {
    const failed = !['confirmed', 'transported'].includes(item.state);
    const reason = { 401: 'Check the credentials.', 403: 'Check account access.', 429: 'Rate limit reached.' }[item.code];
    add(key === 'dshield' ? 'SANS DShield' : 'AbuseIPDB', item.code ? 'HTTP ' + item.code : 'Unconfirmed',
      item.time.slice(11, 19) + ' UTC · ' + (item.state === 'retry' ? 'Rejected batch queued for retry' : item.state) +
      (reason ? ' · ' + reason : ''), failed ? 'alert' : '');
  }
  const metrics = { records: 'records', nxdomain: 'NXDOMAIN', established: 'established', peak_loss_pct: '% peak loss',
    groups: 'groups', ipv6: 'IPv6', sessions: 'current sessions', requests: 'lifetime requests' };
  const statuses = { ...states, clock: 'Unavailable · Check clock', partial: 'Unavailable · Partial snapshot',
    missing: 'Unavailable · Missing file' };
  for (const [key, item] of Object.entries(data.sources || {})) {
    const values = item.values || {};
    const parts = Object.entries(values).filter(([k]) => k !== 'records' || key !== 'haproxy')
      .map(([k, v]) => v.toLocaleString('en-US', {maximumFractionDigits:4}) + ' ' + metrics[k]);
    if (item.age !== undefined) parts.push(age(item.age));
    if (item.invalid) parts.push(count(item.invalid) + ' invalid');
    if (item.ahead) parts.push(count(item.ahead) + ' ahead');
    const loss = values.peak_loss_pct > 0 && item.state === 'current';
    add(names[key], loss ? 'Loss detected' : statuses[item.state], parts.join(' · ') || 'Check the mounted snapshot.',
      item.state === 'quiet' ? 'quiet' : loss || item.state !== 'current' ? 'alert' : '');
  }
  if (data.error || (data.checked && Date.now() / 1000 - data.checked > 120)) {
    add('Health checks', 'Delayed', 'Check the monitor directory and worker clock.', 'alert');
  }
  const warnings = readings.filter(r => r.level === 'alert').length;
  put('health-summary', warnings ? warnings + (warnings === 1 ? ' needs attention' : ' need attention') :
    readings.length ? readings.length + (readings.length === 1 ? ' check' : ' checks') : 'No readings yet');
  el('health-summary').classList.toggle('alert', !!warnings);
  put('health-note', 'Quiet feeds can be normal. Optional monitoring data never enters the reporting queue.');
  box.replaceChildren();
  for (const row of readings.sort((a, b) => Number(b.level === 'alert') - Number(a.level === 'alert'))) {
    const item = document.createElement('article'), title = document.createElement('div'), label = document.createElement('b');
    const value = document.createElement('span'), detail = document.createElement('p');
    title.className = 'title';
    label.textContent = row.label;
    value.textContent = row.status;
    value.className = row.level;
    detail.textContent = row.detail;
    title.append(label, value);
    item.append(title, detail);
    box.append(item);
  }
  put('monitor-help', 'Optional snapshots · local/' + (s.profile ? s.profile + '/' : '') +
    'monitor · Zeek JSON, pfBlockerNG CSV and HAProxy Prometheus text · Refresh every 30s');
  if (monitor && el('health').dataset.monitor !== 'yes') {
    el('health').open = true;
    el('health').dataset.monitor = 'yes';
  }
}
function drawDoctor(data, monitor) {
  const box = el('doctor-list');
  el('doctor').hidden = !data;
  el('doctor-guide').hidden = monitor;
  const text = data ? JSON.stringify(data, null, 2) : '';
  if (text === el('doctor-data').value) return;
  el('doctor-data').value = text;
  put('copy-result', '');
  box.replaceChildren();
  if (!data) return;
  const alerts = data.findings.filter(row => row.level !== 'info').length;
  put('doctor-summary', alerts ? alerts + ' to review' : data.findings.length ? 'Guidance available' : 'No known issue');
  el('doctor-summary').classList.toggle('alert', !!alerts);
  if (!data.findings.length) box.textContent = 'No known issue in this poll. Provider acceptance is unverified.';
  for (const row of data.findings) {
    const item = document.createElement('article');
    const code = document.createElement('b'), detail = document.createElement('p');
    code.textContent = row.code + ' · ' + (row.provider ? row.provider + ' · ' : '') + row.title;
    code.classList.toggle('alert', row.level !== 'info');
    detail.textContent = row.action;
    item.append(code, detail);
    if (!monitor) {
      const link = document.createElement('a');
      link.href = '/setup/log-guide.html#' + row.guide;
      link.textContent = 'Open guide →';
      item.append(link);
    }
    box.append(item);
  }
}
el('copy-doctor').onclick = async () => {
  const field = el('doctor-data');
  try {
    await navigator.clipboard.writeText(field.value);
    put('copy-result', 'Report copied.');
  } catch {
    field.focus();
    field.select();
    put('copy-result', 'Selected. Copy manually.');
  }
};
function draw(s) {
  const monitor = s.state === 'monitor' || Boolean(s.zone && s.zone !== 'wan');
  for (const part of document.querySelectorAll('#guide, #start, .cards, .strip, .hint, #setup')) part.hidden = monitor;
  const profile = s.profile ? s.profile + ' · ' + s.zone.toUpperCase() + ' · ' : '';
  drawHealth(s, monitor);
  drawDoctor(s.diagnostics, monitor);
  if (monitor) {
    state('status', 'off', 'Monitoring only');
    put('stamp', profile + 'Local snapshots');
    el('intro').hidden = false;
    put('intro-title', 'Monitoring only');
    put('intro-text', 'Delivery and reporter setup are disabled for this segment. Test mode uses fictional WAN data.');
    return;
  }
  const running = s.state === 'running', paused = s.state === 'paused';
  const fallback = s.state === 'setup' ? 'preview' : 'unknown';
  state('status', s.state, { setup: 'Setup required', running: 'Worker running' }[s.state]);
  state('abuseipdb', s.abuseipdb || fallback);
  state('dshield', s.dshield || fallback);
  put('stamp', profile + (running ? ({loki: 'Loki', folder: 'Log folder'}[s.source] || 'Local feed') : 'Local worker') +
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
  } catch {
    drawDoctor(null, false);
    if (el('health').dataset.monitor === 'yes') {
      state('status', 'paused', 'Disconnected');
      put('health-summary', 'Readings may be stale');
    } else draw({ state: 'paused' });
  }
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
