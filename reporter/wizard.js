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
  const chapters = {folder: 'Log folder', files: 'Local file', loki: 'Grafana Loki', wan: 'WAN addresses',
    firewall: 'Firewall logs', zeek: 'Zeek', suricata: 'Suricata', honeypots: 'Honeypots', checks: 'Troubleshooting'};
  const selectedSource = () => $('loki').checked ? 'loki' : $('folder').checked ? 'folder' : 'files';
  function feedChapter(kind) {
    if (kind === 'packet') return 'firewall';
    if (kind === 'flow') return 'zeek';
    if (kind === 'alert') return 'suricata';
    if (kind === 'wan') return 'wan';
    if (kind === 'auth' || kind === 'marker' || kind.startsWith('sensor_')) return 'honeypots';
    return 'checks';
  }
  function instructions(chapter) {
    const link = el('a', chapters[chapter] + ' guide ↗', 'help-link');
    link.href = 'log-guide.html#' + chapter;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    return link;
  }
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
    draftSupport();
    $('code').value = '';
    for (const id of ['source-name', 'suggestions', 'checks', 'counters', 'found', 'inspector',
      'folder-command', 'folder-files', 'folder-state', 'folder-missing', 'folder-plan', 'interfaces']) $(id).replaceChildren();
    $('source-guide').open = false;
    $('folder-suggestion').hidden = true;
    $('folder-apply').onclick = null;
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
        if (page === 1 && e.status === 422) {
          $('source-guide').open = true;
          $('problem').append(' ', instructions(selectedSource()));
        }
      }
    } finally {
      $('workspace').inert = $('enter').disabled = false;
      $('busy').textContent = '';
      busy = false;
    }
  }

  function missingFirewall() {
    const hint = $('folder-missing');
    const data = session.folder;
    hint.hidden = !data || !!data.error || !$('folder_packets').checked || data.files.some(item => item.kind === 'packet');
    hint.replaceChildren();
    if (!hint.hidden) {
      hint.append(el('b', 'No firewall log file detected'),
        el('p', 'DShield needs filter.log or filterlog.jsonl in the WAN log folder. Check the receiver and file permissions.'),
        instructions('firewall'));
    }
  }

  function displayFolder(data) {
    const files = $('folder-files');
    files.replaceChildren();
    $('interfaces').replaceChildren();
    $('folder-state').textContent = data?.error || (!data ? 'Choose Inspect source after starting the reader.' :
      !data.files.length ? 'Reader connected. No supported files found yet.' :
      'Reader connected · Snapshot ' + data.age + 's old · Last 33 minutes');
    $('folder-state').classList.toggle('issue', !!data?.error);
    if (data?.error) $('folder-state').append(' ', instructions('checks'));
    missingFirewall();
    for (const item of data?.files || []) {
      const box = el('article');
      box.append(el('b', item.file, item.issue ? 'issue' : 'ok'));
      box.append(el('p', item.issue || item.count.toLocaleString('en-US') + (item.count === 1 ? ' record' : ' records') +
        (item.ignored ? ' · ' + item.ignored.toLocaleString('en-US') + ' ignored' : '')));
      if (item.issue) box.append(instructions(feedChapter(item.kind)));
      files.append(box);
    }
    for (const iface of data?.interfaces || []) {
      const button = el('button', 'Use ' + iface, 'quiet');
      button.type = 'button';
      button.onclick = () => {
        $('wan_interface').value = iface;
        $('ownership').checked = false;
        receipt = null;
        clearProblem();
      };
      $('interfaces').append(button);
    }
    $('interfaces').hidden = !$('interfaces').childElementCount;
    const detected = new Set((data?.files || []).filter(file => !file.issue).map(file => file.kind));
    const inputs = [];
    if (detected.has('packet')) inputs.push('Firewall blocks');
    if (detected.has('flow')) inputs.push('Zeek');
    if (detected.has('alert') && detected.has('flow')) inputs.push('Suricata');
    const unique = data?.interfaces.length === 1 ? data.interfaces[0] : '';
    if (unique) inputs.push('Interface ' + unique);
    $('folder-suggestion').hidden = !inputs.length || session.locked ||
      data.files.some(item => item.issue && ['packet', 'flow', 'alert'].includes(item.kind));
    $('folder-plan').textContent = inputs.join(' · ') + '. Review WAN ownership and capture settings before saving.';
    $('folder-apply').onclick = () => {
      if (!session) return;
      if (unique) $('wan_interface').value = unique;
      const has = key => data.files.some(item => item.kind === key);
      if (session.fresh_setup || has('packet')) $('folder_packets').checked = has('packet');
      if (has('flow')) {
        $('zeek').checked = true;
        if (session.fresh_setup || has('alert')) $('folder_alerts').checked = has('alert');
        const [node, iface] = data.captures.length === 1 ? data.captures[0] : ['wan', $('wan_interface').value];
        if (data.captures.length <= 1) {
          $('zeek_node').value = node;
          $('zeek_interface').value = iface;
        }
      }
      $('ownership').checked = false;
      receipt = null;
      clearProblem();
      missingFirewall();
      conditional();
      $('folder-suggestion').hidden = true;
      $('folder-state').textContent = 'Suggestions applied to this draft. Review the interface and the Evidence step.';
    };
  }

  function updateSource() {
    const loki = $('loki').checked, folder = $('folder').checked;
    const source = selectedSource();
    for (const id of ['folder', 'files', 'loki']) $(id + '-guide').hidden = id !== source;
    $('guide-name').textContent = chapters[source];
    $('guide-chapter').href = 'log-guide.html#' + source;
    $('loki-locked').hidden = !!session.loki;
    const root = session.profile ? 'local/' + session.profile : 'local';
    for (const part of document.querySelectorAll('.external-label')) part.hidden = folder;
    for (const id of ['folder-details', 'alert-source', 'folder-zeek', 'folder-login']) $(id).hidden = !folder;
    $('interfaces').hidden = !folder || !$('interfaces').childElementCount;
    $('firewall-heading').textContent = folder ? 'Verify the firewall boundary' : 'Firewall labels';
    $('firewall-help').textContent = folder ? 'Verify the public interface yourself. Detected interfaces can include internal traffic.' :
      'Match the collector labels exactly. Only select a WAN interface you have verified.';
    $('kit-help').textContent = folder ? 'The private kit lists the files for your selected feeds and includes any required local helpers.' :
      'The private kit includes your labels, required files, an Alloy example and a WAN snapshot script for dynamic BSD firewalls.';
    $('source-name').textContent = loki ? session.loki : root + (folder ? '/sources/' : '/input/events.jsonl');
    $('source-hint').textContent = folder ? 'Dedicated WAN folder on the Docker host. Labels are assigned locally.' :
      loki ? 'Authorized from the terminal. Check the latest records for each application.' :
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
      $('folder-command').textContent = session.folder_command;
      $('folder_packets').checked = v.folder_packets;
      $('folder_alerts').checked = v.folder_alerts;
      for (const key of [...labels, ...numbers]) $(key).value = v[key];
      for (const key of ['dynamic', 'zeek', 'cowrie']) $(key).checked = v[key];
      $('static').checked = !v.dynamic;
      $('loki').disabled = !session.loki;
      $(v.source).checked = true;
      displayFolder(session.folder);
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
    const out = { source: selectedSource(), dynamic: $('dynamic').checked,
      folder_packets: $('folder_packets').checked, folder_alerts: $('folder_alerts').checked,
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
    const application = {packet: 'filter_app', wan: 'wan_app', alert: 'alert_app', flow: 'zeek_app', auth: 'auth_app'};
    $(application[row.kind]).value = row.app;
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
    if (!session) return;
    if ($('folder').checked) {
      session.folder = data;
      displayFolder(data);
      $('source-guide').open = !data.files.length || data.files.some(item => item.issue);
      return;
    }
    const names = { packet: 'Firewall', alert: 'Suricata', wan: 'WAN', flow: 'Zeek', auth: 'Cowrie' };
    const total = data.counts.read || 0;
    $('found').textContent = data.suggestions.length ?
      'Select a suggestion to copy its labels. Verify the WAN interface and sensor yourself.' :
      !total ? 'No records found. Check the input and application labels, or wait for fresh data.' :
      data.counts.old === total ? 'All records are older than 33 minutes. Check timestamps and rotation.' :
      data.counts.future === total ? 'All timestamps are in the future. Compare system clocks in UTC.' :
      'No usable labels. Check job, hostname and application values. Numeric IP labels are omitted from suggestions.';
    $('source-guide').open = !data.suggestions.length;
    if (!data.suggestions.length) $('found').append(' ', instructions(selectedSource()));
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
  $('guide-retry').onclick = () => $('inspect').click();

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
    if (row.code) text.append(el('small', row.code));
    item.append(icon, text);
    if (row.level === 'warn' || row.level === 'error') {
      const topics = row.feeds?.map(feedChapter) || [row.step === 2 ? 'wan' : row.step === 3 ? 'zeek' : selectedSource()];
      const help = el('div', undefined, 'guide-links');
      for (const topic of new Set(topics)) help.append(instructions(topic));
      text.append(help);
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
        const state = row.reason ? 'held' : 'eligible';
        card.append(el('b', row.kind + ' · ' + ports + ' · ' + row.hits + (row.hits === 1 ? ' event' : ' events'), state));
        if (row.reason) {
          card.append(el('p', 'Held · ' + row.reason, 'held'));
        } else {
          card.append(el('p', 'Eligible for AbuseIPDB before delivery limits · ' +
            (row.categories.length > 1 ? 'Categories ' : 'Category ') + row.categories.join(', ')));
          card.append(el('p', 'Verified WAN target and Zeek TCP handshake'));
        }
        const events = el('ul');
        events.className = state;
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

  function draftSupport(data) {
    $('draft-support').hidden = !data;
    $('draft-support').open = false;
    $('draft-result').textContent = '';
    $('draft-data').value = data ? JSON.stringify(data, null, 2) : '';
  }
  $('copy-draft').onclick = async () => {
    try {
      await navigator.clipboard.writeText($('draft-data').value);
      $('draft-result').textContent = 'Report copied.';
    } catch {
      $('draft-data').focus();
      $('draft-data').select();
      $('draft-result').textContent = 'Selected. Copy manually.';
    }
  };

  function runChecks() {
    for (const step of [1, 2, 3]) if (!validate(step)) return;
    show(4);
    task('Checking evidence…', async () => {
      receipt = null;
      $('checks').replaceChildren();
      draftSupport();
      inspectEvidence();
      $('counters').hidden = $('save-note').hidden = true;
      $('ack').checked = false;
      $('check-summary').textContent = 'Reading recent records and checking the configured evidence. No submissions.';
      const data = await api('check', values());
      if (!session) return;
      inspectEvidence(data.inspector);
      draftSupport(data.diagnostics);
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
    if (e.target.id === 'folder_packets') missingFirewall();
    if (e.target.name === 'source' || e.target.id.endsWith('_app')) {
      updateSource();
      $('findings').hidden = true;
    }
    if (e.target.id === 'zeek' && $('zeek').checked && $('folder').checked) {
      const pairs = session.folder?.captures || [];
      const [node, iface] = pairs.length === 1 ? pairs[0] : ['wan', $('wan_interface').value];
      if (!$('zeek_node').value) $('zeek_node').value = node;
      if (!$('zeek_interface').value) $('zeek_interface').value = iface;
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
  async function copyCommand(button, command) {
    try {
      await navigator.clipboard.writeText($(command).textContent);
      $(button).textContent = 'Copied';
      setTimeout(() => { $(button).textContent = 'Copy'; }, 2000);
    } catch {
      const range = document.createRange();
      range.selectNodeContents($(command));
      getSelection().removeAllRanges();
      getSelection().addRange(range);
    }
  }
  $('copy').onclick = () => copyCommand('copy', 'command');
  $('folder-copy').onclick = () => copyCommand('folder-copy', 'folder-command');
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
