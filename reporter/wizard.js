// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const el = (tag, text, cls) => {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (cls) node.className = cls;
    return node;
  };
  const labels = ['firewall_job', 'firewall_host', 'wan_interface', 'facility', 'filter_app', 'wan_app',
    'alert_app', 'zeek_app', 'zeek_job', 'auth_app', 'auth_job', 'zeek_host', 'zeek_node', 'zeek_interface', 'auth_host'];
  const numbers = ['scan_ports', 'daily_limit'];
  const sensors = ['cowrie', 'opencanary', 'heralding', 'dionaea', 'conpot', 'tpot'];
  const sensorInput = key => key === 'cowrie' ? 'cowrie-ports' : key;
  const parsePorts = id => $(id).value.trim() ? $(id).value.split(',').map(p => /^[0-9]{1,5}$/.test(p.trim()) ? Number(p) : 0) : [];
  const split = id => $(id).value.split(/[,\n]/).map(s => s.trim()).filter(Boolean);
  const steps = [...document.querySelectorAll('[data-step]')];
  let access = location.hash.slice(1);
  if (location.hash) history.replaceState(null, '', location.pathname);
  let page = 1, visited = 1, session, receipt, timer, busy = false;

  async function api(action, values) {
    const response = await fetch('/setup/api', {
      method: 'POST', credentials: 'omit', redirect: 'error', cache: 'no-store',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + access },
      body: JSON.stringify({ action, values, receipt, acknowledge: $('ack').checked }),
      signal: AbortSignal.timeout(55000)
    });
    const data = await response.json();
    if (!response.ok) throw Object.assign(new Error(data.message), { status: response.status, field: data.field });
    return data;
  }

  function reset(message = '') {
    window.tsrTest.close();
    clearInterval(timer);
    access = '';
    receipt = session = null;
    $('workspace').hidden = true;
    $('access').hidden = false;
    $('access-error').textContent = message;
    $('wizard').reset();
    $('code').value = '';
    for (const id of ['source-name', 'suggestions', 'checks', 'counters', 'found', 'inspector']) $(id).replaceChildren();
    $('findings').hidden = true;
    page = visited = 1;
  }

  function remaining() {
    if (!session) return;
    const seconds = Math.ceil((session.until - performance.now()) / 1000);
    if (seconds <= 0) return reset('Session expired. Run the web setup command again.');
    $('expires').textContent = Math.ceil(seconds / 60) + ' min remaining';
  }

  function edit(field, message) {
    const input = $(field === 'source' ? 'files' : field);
    if (input) {
      const area = input.closest('.step');
      if (area) show(Number(area.id.slice(-1)));
      const details = input.closest('details');
      if (details) details.open = true;
      input.setAttribute('aria-invalid', 'true');
      input.setAttribute('aria-describedby', 'problem');
      requestAnimationFrame(() => { input.focus(); input.scrollIntoView({ block: 'center' }); });
    }
    $('problem').hidden = false;
    $('problem').textContent = message;
  }

  function clearProblem() {
    $('problem').hidden = true;
    document.querySelectorAll('[aria-invalid]').forEach(node => {
      node.removeAttribute('aria-invalid');
      node.removeAttribute('aria-describedby');
    });
  }

  async function task(label, operation) {
    if (busy) return;
    busy = true;
    clearProblem();
    $('busy').textContent = label;
    $('workspace').inert = $('enter').disabled = true;
    $('access-error').textContent = '';
    try {
      await operation();
    } catch (e) {
      const message = e.status ? e.message : 'The setup service did not respond. Check the reporter and try again.';
      if (!session || e.status === 403) reset(message);
      else {
        if (e.status === 409) {
          receipt = null;
          $('next').disabled = true;
        }
        edit(e.field === 'cowrie' ? sensorInput(e.field) : e.field, message);
      }
    } finally {
      $('workspace').inert = $('enter').disabled = false;
      $('busy').textContent = '';
      busy = false;
    }
  }

  function updateSource() {
    const loki = $('loki').checked;
    const root = session.profile ? 'local/' + session.profile : 'local';
    $('source-name').textContent = loki ? session.loki : root + '/input/events.jsonl';
    $('source-hint').textContent = loki ? 'Authorized from the terminal. Check the latest records for each application.' :
      session.loki ? 'Read from the Docker host. Use a complete rolling snapshot.' :
        'Read from the Docker host. To use Loki, authorize its URL when you generate a new link.';
  }

  function conditional() {
    $('fixed-list').hidden = $('dynamic').checked;
    $('dynamic-info').hidden = !$('dynamic').checked;
    $('zeek-fields').hidden = !$('zeek').checked;
    $('auth-fields').hidden = !$('cowrie').checked;
    $('single-port').hidden = $('scan_ports').valueAsNumber !== 1;
  }

  function show(step) {
    clearProblem();
    page = step;
    visited = Math.max(visited, step);
    steps.forEach((button, i) => {
      const current = i + 1;
      $('page' + current).hidden = current !== step;
      button.disabled = current > visited || (current === 4 && step !== 4);
      if (current === step) button.setAttribute('aria-current', 'step');
      else button.removeAttribute('aria-current');
      button.classList.toggle('complete', current < step);
      button.querySelector('i').textContent = current < step ? '✓' : current;
    });
    $('next').textContent = ['Continue →', 'Continue →', 'Run checks →', 'Save preview'][step - 1];
    $('next').disabled = step === 4;
    $('next').hidden = step === 4 && session.locked;
    $('back').disabled = step === 1;
    window.scrollTo(0, 0);
  }

  function unlock() {
    task('', async () => {
      session = await api('open');
      session.until = performance.now() + session.remaining * 1000;
      const v = session.values;
      for (const key of [...labels, ...numbers]) $(key).value = v[key];
      for (const key of ['dynamic', 'zeek', 'cowrie']) $(key).checked = v[key];
      $('static').checked = !v.dynamic;
      $('loki').disabled = !session.loki;
      $(v.source).checked = true;
      $('decoy_ports').value = v.decoy_ports.join(', ');
      for (const key of sensors) $(sensorInput(key)).value = (v.sensor_ports[key] || []).join(', ');
      $('ssh').checked = v.auth_ports.includes(22);
      $('telnet').checked = v.auth_ports.includes(23);
      $('sensor-config').open = !!Object.keys(v.sensor_ports).length;
      for (const key of ['wan_addresses', 'exclusions']) $(key).value = v[key].join('\n');
      $('code').value = '';
      $('access').hidden = true;
      $('workspace').hidden = false;
      $('locked').hidden = !session.locked;
      $('mode').textContent = session.locked ? 'Read-only checks' : 'Preview only';
      $('mode').dataset.state = session.locked ? 'paused' : 'preview';
      updateSource();
      conditional();
      show(1);
      timer = setInterval(remaining, 1000);
      remaining();
    });
  }

  function values() {
    const out = { source: $('loki').checked ? 'loki' : 'files', dynamic: $('dynamic').checked,
      zeek: $('zeek').checked, cowrie: $('zeek').checked && $('cowrie').checked,
      wan_addresses: split('wan_addresses'), exclusions: split('exclusions'), decoy_ports: parsePorts('decoy_ports'),
      auth_ports: [], sensor_ports: {} };
    for (const key of sensors) {
      const ports = parsePorts(sensorInput(key));
      if (ports.length) out.sensor_ports[key] = ports;
    }
    for (const key of labels) out[key] = $(key).value.trim();
    for (const key of numbers) out[key] = $(key).valueAsNumber;
    if ($('ssh').checked) out.auth_ports.push(22);
    if ($('telnet').checked) out.auth_ports.push(23);
    return out;
  }

  function choose(row) {
    const source = row.kind === 'flow' ? 'zeek' : row.kind === 'auth' ? 'auth' : 'firewall';
    $(source + '_host').value = row.host;
    $(source + '_job').value = row.job;
    if (row.facility) $('facility').value = row.facility;
    if (row.kind === 'packet' && row.interface) $('wan_interface').value = row.interface;
    if (row.kind === 'flow') {
      $('zeek_node').value = row.node;
      $('zeek_interface').value = row.interface;
    }
    $('ownership').checked = false;
    clearProblem();
    $('found').textContent = source === 'firewall' ? 'Firewall fields updated. Verify the interface before continuing.' :
      'Sensor fields copied to Evidence. Enable this source there if intended.';
  }

  $('inspect').onclick = () => task('Reading sources…', async () => {
    $('findings').hidden = true;
    $('suggestions').replaceChildren();
    const data = await api('inspect', values());
    const names = { packet: 'Firewall', alert: 'Suricata', wan: 'WAN', flow: 'Zeek', auth: 'Cowrie' };
    const total = data.counts.read || 0;
    $('found').textContent = data.suggestions.length ?
      'Select a suggestion to copy its labels. Verify the WAN interface and sensor yourself.' :
      !total ? 'No records found. Check the input and application labels, or wait for fresh data.' :
      data.counts.old === total ? 'All records are older than 33 minutes. Check timestamps and rotation.' :
      data.counts.future === total ? 'All timestamps are in the future. Compare system clocks in UTC.' :
      'No usable labels. Check job, hostname and application values. Numeric IP labels are omitted from suggestions.';
    for (const row of data.suggestions) {
      const button = el('button', undefined, 'suggestion');
      button.type = 'button';
      const title = el('span', names[row.kind] + ' · ' + row.host);
      const fields = [row.job, row.app, row.facility, row.node, row.interface].filter(Boolean);
      title.append(el('small', fields.join(' / ') + ' · ' + row.count.toLocaleString('en-US') + ' sampled'));
      button.append(title, el('b', 'Use labels'));
      button.onclick = () => choose(row);
      $('suggestions').append(button);
    }
    $('findings').hidden = false;
  });

  function validate(step) {
    for (const input of $('page' + step).querySelectorAll('input[required]')) {
      if (input.closest('[hidden]') && input.closest('[hidden]') !== $('page' + step)) continue;
      if (!input.checkValidity() || !input.value.trim()) {
        edit(input.id, input.validationMessage || 'Enter this value before continuing.');
        return false;
      }
    }
    if (step === 2) {
      if ($('static').checked && !split('wan_addresses').length) {
        edit('wan_addresses', 'Enter at least one exact public WAN address.');
        return false;
      }
      if (!$('ownership').checked) {
        edit('ownership', 'Confirm the WAN boundary and exclusions before running checks.');
        return false;
      }
    }
    if (step === 3 && $('zeek').checked && $('cowrie').checked && !$('ssh').checked && !$('telnet').checked) {
      edit('ssh', 'Select only dedicated decoy ports, or disable the Cowrie input.');
      return false;
    }
    return true;
  }

  function resultRow(row) {
    const item = el('div', undefined, 'check ' + row.level);
    const icon = el('span', { pass: '✓', warn: '!', error: '×', info: 'i' }[row.level], 'state');
    icon.setAttribute('aria-label', { pass: 'Passed', warn: 'Warning', error: 'Error', info: 'Information' }[row.level]);
    const text = el('div');
    text.append(el('b', row.title), el('p', row.detail));
    item.append(icon, text);
    if (row.level === 'warn' || row.level === 'error') {
      const button = el('button', 'Edit →');
      button.type = 'button';
      button.setAttribute('aria-label', 'Edit settings for ' + row.title);
      button.onclick = () => show(row.step);
      item.append(button);
    }
    return item;
  }

  function inspectEvidence(data) {
    const root = $('inspector');
    root.replaceChildren();
    root.hidden = !data || !(data.sources.length || data.packets.length || data.infocon || data.unavailable);
    if (root.hidden) return;
    root.append(el('h3', 'Evidence inspector'), el('p', 'Samples from this check · UTC · Before delivery limits'));
    if (data.infocon) root.append(el('p', 'ISC Global INFOCon · ' + data.infocon.toUpperCase() + ' · Context only'));
    if (data.unavailable) root.append(el('p', 'Local context unavailable. Evidence checks are independent.'));
    function panel(title, state, held) {
      const card = el('details');
      const summary = el('summary', title);
      summary.append(el('span', state, held ? 'held' : 'eligible'));
      card.append(summary);
      root.append(card);
      return card;
    }
    data.sources.forEach(({ findings, context }, i) => {
      const first = findings[0];
      const card = panel('Source ' + (i + 1) + ' · ' + first.kind, first.reason ? 'Held' : 'Eligible', first.reason);
      const notes = [];
      if (context.asn) notes.push('AS' + context.asn + ' ' + context.organization);
      if (context.score !== undefined) {
        notes.push('AbuseIPDB confidence ' + context.score + '/100');
        if (context.country) notes.push(context.country);
        notes.push(Math.floor(context.age / 60) + ' min old');
      }
      if (notes.length) card.append(el('p', 'Context only · ' + notes.join(' · '), 'intel'));
      for (const row of findings) {
        const ports = row.ports + (row.ports === 1 ? ' port' : ' ports');
        card.append(el('b', row.kind + ' · ' + ports + ' · ' + row.hits + (row.hits === 1 ? ' event' : ' events')));
        card.append(el('p', row.reason || 'Evidence qualifies for AbuseIPDB · ' +
          (row.categories.length > 1 ? 'Categories ' : 'Category ') + row.categories.join(', ')));
        card.append(el('p', 'Verified WAN target and Zeek TCP handshake'));
        const events = el('ul');
        for (const e of row.events) events.append(el('li', e.time + ' · TCP ' + e.port + ' · ' + e.label));
        if (row.events.length < row.hits) events.append(el('li', (row.hits - row.events.length) + ' additional events'));
        card.append(events);
      }
    });
    if (data.packets.length) {
      const card = panel('DShield · WAN blocks', data.fresh ? 'Eligible' : 'Held', !data.fresh);
      card.append(el('p', data.fresh ? 'Inbound blocks on the selected interface · Up to 10 latest packets' : 'Stale WAN snapshots'));
      const events = el('ul');
      for (const e of data.packets) events.append(el('li', e.time + ' · IPv' + e.version + ' · ' + e.protocol + ' ' + e.port));
      card.append(events);
    }
    if (data.sources.length) root.append(el('small', 'Up to 20 sources. Numbers apply to this check only. Cached context cannot trigger a report.'));
  }

  function runChecks() {
    for (const step of [1, 2, 3]) if (!validate(step)) return;
    show(4);
    task('Checking evidence…', async () => {
      receipt = null;
      $('checks').replaceChildren();
      inspectEvidence();
      $('counters').hidden = $('save-note').hidden = true;
      $('ack').checked = false;
      $('check-summary').textContent = 'Reading recent records and checking the configured evidence. No submissions.';
      const data = await api('check', values());
      if (!session) return;
      inspectEvidence(data.inspector);
      receipt = data.receipt;
      const warnings = data.rows.filter(row => row.level === 'warn').length;
      const errors = data.rows.some(row => row.level === 'error');
      const passed = data.rows.filter(row => row.level === 'pass').length;
      $('check-summary').textContent = errors ? 'Resolve the errors below and run the checks again.' :
        passed + ' passed · ' + warnings + (warnings === 1 ? ' warning' : ' warnings') + ' · Evidence only, before cooldowns and delivery limits.';
      if (data.counts) {
        $('counters').hidden = false;
        $('counters').replaceChildren();
        const keys = { records: 'Matched rows', packets: 'DShield packets', abuse: 'AbuseIPDB sources', waiting: '5 min hold' };
        for (const [k, label] of Object.entries(keys)) {
          const box = el('div');
          box.append(el('small', label), el('b', data.counts[k].toLocaleString('en-US')));
          $('counters').append(box);
        }
      }
      const order = { error: 0, warn: 1, pass: 2, info: 3 };
      for (const row of data.rows.sort((a, b) => order[a.level] - order[b.level])) $('checks').append(resultRow(row));
      $('save-note').hidden = !receipt;
      $('warning-box').hidden = !warnings;
      $('save-help').textContent = session.off.length ? 'Disabled destinations remain off. Other destinations stay in preview.' :
        'Saving starts both destinations in preview. Only the terminal can enable real delivery.';
      $('next').disabled = !receipt || !!warnings;
    });
  }

  $('kit').onclick = () => {
    for (const step of [1, 2, 3]) if (!validate(step)) return;
    task('Preparing…', async () => {
      const {archive} = await api('collector', values());
      const link = document.createElement('a');
      link.href = URL.createObjectURL(new Blob([Uint8Array.from(atob(archive), c => c.charCodeAt(0))],
        { type: 'application/zip' }));
      link.download = 'tsr-private-collector.zip';
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 5000);
    });
  };
  $('test-draft').onclick = () => {
    for (const step of [1, 2, 3]) if (!validate(step)) return;
    task('Simulating…', async () => {
      const data = await api('simulate', values());
      if (session) window.tsrTest.open(data, true);
    });
  };

  $('wizard').oninput = e => {
    clearProblem();
    if (e.target.id === 'ack') {
      $('next').disabled = !receipt || !$('ack').checked;
      return;
    }
    receipt = null;
    if (e.target.id !== 'ownership' && page <= 2) $('ownership').checked = false;
    if (e.target.name === 'source' || e.target.id.endsWith('_app')) {
      updateSource();
      $('findings').hidden = true;
    }
    conditional();
  };
  $('wizard').onsubmit = e => {
    e.preventDefault();
    if (busy) return;
    if (page < 3) {
      if (validate(page)) show(page + 1);
    } else if (page === 3) runChecks();
    else if (receipt && !$('next').disabled) {
      task('Saving…', async () => {
        await api('save', values());
        reset();
        $('access').hidden = true;
        $('done').hidden = false;
        window.scrollTo(0, 0);
      });
    }
  };
  steps.forEach((button, index) => {
    button.onclick = () => { if (index + 1 < 4) show(index + 1); };
  });
  $('back').onclick = () => show(Math.max(1, page - 1));
  $('again').onclick = runChecks;
  $('close').onclick = () => task('Closing…', async () => {
    await api('close');
    reset('Session closed. The link can no longer be used.');
  });
  $('copy').onclick = async () => {
    try {
      await navigator.clipboard.writeText($('command').textContent);
      $('copy').textContent = 'Copied';
      setTimeout(() => { $('copy').textContent = 'Copy'; }, 2000);
    } catch {
      const range = document.createRange();
      range.selectNodeContents($('command'));
      getSelection().removeAllRanges();
      getSelection().addRange(range);
    }
  };
  $('unlock').onsubmit = e => {
    e.preventDefault();
    access = $('code').value.trim();
    unlock();
  };
  window.addEventListener('pageshow', event => { if (event.persisted) reset(); });
  window.addEventListener('hashchange', () => {
    const code = location.hash.slice(1);
    history.replaceState(null, '', location.pathname);
    if (code && !busy) {
      reset();
      $('done').hidden = true;
      access = code;
      unlock();
    }
  });
  if (access) unlock();
})();
