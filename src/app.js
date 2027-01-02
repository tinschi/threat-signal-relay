// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
(() => {
  const C = globalThis.TSRCore, R = globalThis.TSRReports, D = globalThis.TSRDemo;
  const G = globalThis.TSRGeo, map = globalThis.TSRMap;
  const $ = id => document.getElementById(id);
  const number = n => n.toLocaleString('en-US');
  const icons = {
    overview: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
    list: 'M9 5h12M9 12h12M9 19h12M3 5h1M3 12h1M3 19h1',
    report: 'M6 3H3v18h18V3h-3M8 3h8v4H8zM8 17v-4m4 4v-7m4 7v-5',
    settings: 'M9 3l.7-1h4.6l.8 3 2 1 3-.8 2 3.8-2.2 2.2v2l2.2 2.1-2 3.7-3-.8-2 1-.8 2.8H9.7L9 19l-2-1-3 .8-2-3.7L4 13v-2L2 9l2-3.8 3 .8 2-1zM15.5 12a3.5 3.5 0 1 1-7 0 3.5 3.5 0 1 1 7 0',
    shield: 'M12 2l8 3v6q0 7-8 11-8-4-8-11V5zM8 12l3 3 5-6',
    lock: 'M5 10h14v11H5zM8 10V7a4 4 0 1 1 8 0v3M12 14v3',
    lab: 'M8 3h8M10 3v7L4 19q-1 2 2 2h12q3 0 2-2l-6-9V3M8 14h8',
    layers: 'M12 3l10 5-10 5L2 8zM2 12l10 5 10-5M2 16l10 5 10-5',
    clock: 'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M12 6v6l4 2',
    upload: 'M12 16V3m-5 5 5-5 5 5M4 15v5h16v-5',
    download: 'M12 3v13m-5-5 5 5 5-5M4 16v5h16v-5',
    arrow: 'M4 12h16m-6-6 6 6-6 6',
    eye: 'M2 12q10-15 20 0-10 15-20 0M15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0',
    hide: 'M3 3l18 18M6 6Q3 8 2 12q6 9 14 6M10 5q7-2 12 7l-3 4M9 10a3 3 0 0 0 5 5',
    search: 'M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0m-2 5 6 6',
    plus: 'M12 4v16M4 12h16', close: 'M5 5l14 14M19 5 5 19',
    reset: 'M3 11a9 9 0 1 1 2.4 7M3 4v7h7',
    block: 'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M5 5l14 14',
    sources: 'M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4m-6 4v-4h12v4',
    activity: 'M2 12h5l3-9 4 18 3-9h5', down: 'M6 9l6 6 6-6',
    remove: 'M3 6h18M9 6V3h6v3m-9 0 1 15h10l1-15M10 10v7m4-7v7'
  };
  const icon = name => `<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="${icons[name]}"/></svg>`;
  document.querySelectorAll('[data-icon]').forEach(el => el.insertAdjacentHTML('afterbegin', icon(el.dataset.icon)));
  $('version').textContent = 'v' + C.VERSION;
  const pages = { overview: 'Firewall overview', events: 'Firewall events', reports: 'Report builder', settings: 'Settings' };
  const defaults = Object.entries(C.TYPES).map(([type, name]) => C.profile({ name, type }));
  const KEY = 'tsr.profiles.v1';
  const pageSize = 25;
  const formats = { pfsense: 'filterlog CSV or syslog', opnsense: 'filterlog CSV or syslog',
    fortigate: 'FortiOS key=value traffic logs', ufw: 'Linux kernel logs with [UFW …] markers' };
  const labels = { explicit: 'Explicit timestamp', offset: 'Profile offset applied', year: 'Year inferred', import: 'Import time used' };
  const service = { 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 123: 'NTP',
    443: 'HTTPS', 445: 'SMB', 3389: 'RDP', 8080: 'HTTP-alt', 8443: 'HTTPS-alt' };

  function validProfiles(rows) {
    if (!Array.isArray(rows) || !rows.length || rows.length > 24) throw new C.Invalid('Keep 1–24 profiles.');
    const result = rows.map(C.profile);
    if (new Set(result.map(p => p.name.toLowerCase())).size !== result.length) throw new C.Invalid('Profile names must be distinct.');
    return result;
  }

  function storedProfiles() {
    try { return validProfiles(JSON.parse(localStorage.getItem(KEY))); }
    catch { return defaults; }
  }

  let profiles = storedProfiles(), events = D.demo(), demo = true, masked = false;
  let page = 'overview', offset = 0, selected = [], summary, bins = [], rejected = 0, profileDraft = false;
  let aliases = new Map(), selectedFile = null, importToken = 0, sample = false;
  let database = null;
  const keyOf = row => row.type + ':' + row.name;
  const format = () => document.querySelector('#formats input:checked').value;
  const plotColors = { Records: 'var(--neutral)', Blocked: 'var(--amber)', Allowed: 'var(--green)',
    Observed: 'var(--violet)', 'Unique sources': 'var(--violet)' };
  const palette = () => document.querySelector('#palettes input:checked').value;
  const included = () => Array.from(document.querySelectorAll('#sections input:checked'), el => el.value);

  function options(select, choices) {
    const current = select.value;
    select.replaceChildren(...choices.map(([value, name]) => new Option(name, value)));
    if (choices.some(([v]) => v === current)) select.value = current;
  }

  function notice(message = '') {
    $('flash').textContent = message;
    $('flash').hidden = !message;
  }

  function clearSearch() {
    $('search').value = $('decision').value = $('protocol').value = '';
    offset = 0;
  }

  function setData(rows, isDemo, skipped = 0) {
    if (isDemo) D.locate(rows);
    else G.enrich(rows, database);
    $('include-map').checked = false;
    map.clear();
    events = rows;
    demo = isDemo;
    rejected = skipped;
    masked = !demo;
    aliases = new Map();
    const keys = new Map();
    for (const e of rows) {
      if (!aliases.has(e.src)) aliases.set(e.src, 'IP ' + (aliases.size + 1));
      if (!aliases.has(e.dst)) aliases.set(e.dst, 'IP ' + (aliases.size + 1));
      keys.set(keyOf(e), e.name === C.TYPES[e.type] ? e.name : e.name + ' · ' + C.TYPES[e.type]);
    }
    options($('firewall'), [['', 'All firewalls'], ...[...keys].sort()]);
    options($('protocol'), [['', 'All protocols'], ...[...new Set(rows.map(e => e.protocol))].sort().map(v => [v, v])]);
    $('firewall').value = '';
    $('period').value = '0';
    $('data-menu').innerHTML = icon(demo ? 'lab' : 'layers') + (demo ? 'Demo data' : rows.length ? 'Local data' : 'No data') + icon('down');
    $('data-menu').title = 'Manage dataset · ' + $('data-menu').textContent;
    $('data-menu').classList.toggle('loaded', !demo);
    clearSearch();
    notice();
    render();
  }

  function render() {
    const next = location.hash.slice(1);
    page = Object.hasOwn(pages, next) ? next : 'overview';
    const liveReport = page === 'reports' && format() === 'loki';
    document.title = pages[page] + ' · ThreatSignalRelay';
    $('page-title').textContent = pages[page];
    document.querySelectorAll('nav a').forEach(el => {
      if (el.hash === '#' + page) el.setAttribute('aria-current', 'page');
      else el.removeAttribute('aria-current');
    });
    for (const name of ['overview', 'reports', 'settings']) $(name).hidden = page !== name;
    $('filters').hidden = page === 'settings' || liveReport;
    $('event-card').hidden = page !== 'overview' && page !== 'events';
    $('event-controls').hidden = $('paging').hidden = page !== 'events';
    $('view-all').hidden = page === 'events';
    $('table-title').textContent = page === 'overview' ? 'Recent events' : 'Event log';
    const key = $('firewall').value;
    selected = events.filter(row => !key || keyOf(row) === key);
    const minutes = Number($('period').value);
    if (minutes && selected.length) {
      const start = selected[0].time - minutes * 60000;
      selected = selected.filter(row => row.time >= start);
    }
    summary = R.summarize(selected);
    const sources = new Set(selected.map(keyOf)).size;
    $('subtitle').textContent = page === 'settings' ? 'Configure log formats and timestamp handling.' :
      liveReport ? 'Generate a dashboard for your Loki data source.' :
        `${sources} firewall${sources === 1 ? '' : 's'} · ${demo ? 'Synthetic demo' : 'Session data'} · All times UTC`;
    if (page === 'settings' && !profileDraft) renderProfiles();
    if (page === 'reports') renderReport();
    if (page === 'overview') renderOverview();
    if (!$('event-card').hidden) renderTable();
  }

  function line(points) {
    return points.map(([x, y], i) => (i ? 'L' : 'M') + x.toFixed(2) + ',' + y.toFixed(2)).join('');
  }

  function gradient(id, color, opacity) {
    return `<defs><linearGradient id="${id}" x1="0" x2="0" y1="0" y2="1"><stop stop-color="${color}" stop-opacity="${opacity}"/><stop offset="1" stop-color="${color}" stop-opacity="0.015"/></linearGradient></defs>`;
  }

  function spark(values, color, id) {
    const max = Math.max(...values, 1);
    const points = values.map((value, i) => [i * 110 / (values.length - 1 || 1), 32 - value / max * 29]);
    if (values.length < 2) return '';
    const path = line(points);
    return `<svg class="spark" viewBox="0 0 110 37" preserveAspectRatio="none" aria-hidden="true">
      ${gradient(id, color, .28)}<path d="${path}L110,37H0Z" fill="url(#${id})"/>
      <path d="${path}" fill="none" stroke="${color}" stroke-width="1.7" stroke-linejoin="round" vector-effect="non-scaling-stroke"/></svg>`;
  }

  function renderOverview() {
    const s = summary;
    bins = s.bins;
    const sourceBins = bins.map(() => new Set());
    for (const e of selected) sourceBins[Math.floor((e.time - bins[0].time) / s.step)].add(e.src);
    const metrics = [
      ['Total events', s.total, 'activity', plotColors.Records, bins.map(b => b.total)],
      ['Blocked', s.counts.Blocked, 'block', plotColors.Blocked, bins.map(b => b.Blocked)],
      ['Allowed', s.counts.Allowed, 'shield', plotColors.Allowed, bins.map(b => b.Allowed)],
      ['Unique sources', s.sources, 'sources', plotColors['Unique sources'], sourceBins.map(set => set.size)]
    ];
    $('metrics').innerHTML = metrics.map(([label, count, glyph, color, data], i) =>
      `<article class="card metric" style="--accent:${color}"><div class="metric-label">${icon(glyph)}${label}</div>
        <div><strong>${number(count)}</strong>${spark(data.filter((_, n) => n % 2 === 0 || data.length < 35), color, 'spark' + i)}</div></article>`).join('');
    $('legend').innerHTML = C.ACTIONS.filter(a => a !== 'Observed' || s.counts[a]).map(a =>
      `<span><i class="dot ${a.toLowerCase()}" style="--accent:${plotColors[a]}"></i>${a}${a === 'Observed' ? ' ' + number(s.counts[a]) : ''}</span>`).join('');
    const ports = s.ports.slice(0, 6);
    $('port-count').textContent = 'Events';
    $('ports').innerHTML = ports.map(([port, count]) => `<div class="port">
      <span class="port-label"><b>${port}</b><small>${service[port] || ''}</small></span>
      <span class="rail"><i style="width:${100 * count / ports[0][1]}%"></i></span><b>${number(count)}</b></div>`).join('') ||
      '<div class="empty">No TCP or UDP ports in this selection.</div>';
    drawChart();
    map.show(s, demo, database);
  }

  function drawChart() {
    const chart = $('chart'), tip = $('tip');
    tip.hidden = true;
    if (page !== 'overview') return;
    if (!bins.length) { chart.innerHTML = '<div class="empty">Import logs to see activity.</div>'; return; }
    const width = chart.clientWidth, height = chart.clientHeight;
    const actions = C.ACTIONS.filter(a => a !== 'Observed' || summary.counts[a]);
    const max = Math.max(1, ...bins.flatMap(b => actions.map(a => b[a])));
    const unit = Math.pow(10, Math.floor(Math.log10(max / 4)));
    const ceiling = Math.max(1, Math.ceil(max / 4 / unit) * unit) * 4;
    const l = max > 999 ? 48 : 32, r = width - 18, top = 14, bottom = height - 31;
    const x = i => bins.length === 1 ? (l + r) / 2 : l + (r - l) * i / (bins.length - 1);
    const y = n => bottom - (bottom - top) * n / ceiling;
    let svg = `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Firewall events by action, ${summary.step / 1000} seconds per sample">`;
    for (let i = 0; i <= 4; i++) {
      const n = Math.round(i * ceiling / 4);
      svg += `<text x="${l - 10}" y="${y(n) + 4}" text-anchor="end">${number(n)}</text>
        <path stroke="var(--line)" stroke-dasharray="3 4" d="M${l} ${y(n)}H${r}"/>`;
    }
    const nLabels = Math.min(bins.length, Math.max(2, Math.floor(width / 94)));
    for (let j = 0; j < nLabels; j++) {
      const i = Math.round(j * (bins.length - 1) / (nLabels - 1 || 1));
      const stamp = new Date(bins[i].time).toISOString();
      const label = summary.step >= 86400000 ? stamp.slice(5, 10) : summary.step >= 3600000 ?
        stamp.slice(5, 16).replace('T', ' ') : stamp.slice(11, summary.step < 60000 ? 19 : 16);
      svg += `<text x="${x(i)}" y="${height - 5}" text-anchor="${!i ? 'start' : i === bins.length - 1 ? 'end' : 'middle'}">${label}</text>`;
    }
    for (const action of actions) {
      const path = line(bins.map((b, i) => [x(i), y(b[action])]));
      const color = plotColors[action];
      svg += gradient(action, color, .17) + (bins.length === 1 ?
        `<circle cx="${x(0)}" cy="${y(bins[0][action])}" r="4" fill="${color}"/>` :
        `<path d="${path}V${bottom}H${l}Z" fill="url(#${action})"/>
        <path d="${path}" fill="none" stroke="${color}" stroke-width="2.1" stroke-linejoin="round" ${action === 'Allowed' ? 'stroke-dasharray="6 3"' : ''}/>`);
    }
    chart.innerHTML = svg + '<g id="guide"></g></svg>';
    chart.onpointermove = event => {
      if (!bins.length) return;
      const pos = event.clientX - chart.getBoundingClientRect().left;
      const i = Math.round(Math.max(0, Math.min(1, (pos - l) / (r - l))) * (bins.length - 1));
      const b = bins[i];
      $('guide').innerHTML = `<path d="M${x(i)} ${top}V${bottom}" stroke="var(--muted)" stroke-dasharray="3 3"/>` +
        actions.map(a => `<circle cx="${x(i)}" cy="${y(b[a])}" r="4" fill="${plotColors[a]}" stroke="var(--card)"/>`).join('');
      tip.innerHTML = '<small>' + R.date(b.time) + '</small>' + actions.map(a =>
        `<div><i class="dot ${a.toLowerCase()}" style="--accent:${plotColors[a]}"></i>${a}<b>${b[a]}</b></div>`).join('');
      tip.hidden = false;
      tip.style.left = Math.max(4, Math.min(width - tip.offsetWidth + 10, x(i) + 35)) + 'px';
      tip.style.top = '50px';
    };
    chart.onpointerleave = () => { tip.hidden = true; if ($('guide')) $('guide').replaceChildren(); };
  }

  function renderTable() {
    const overview = page === 'overview';
    const action = $('decision').value, protocol = $('protocol').value, q = $('search').value.toLowerCase().trim();
    const address = value => masked ? aliases.get(value) : value;
    const rows = overview ? selected : selected.filter(e => (!action || e.action === action) &&
      (!protocol || e.protocol === protocol) && (!q || [e.iface, e.name, address(e.src), address(e.dst), e.dport]
        .join(' ').toLowerCase().includes(q)));
    const from = overview ? 0 : offset, to = Math.min(from + (overview ? 6 : pageSize), rows.length);
    $('mask').innerHTML = icon(masked ? 'eye' : 'hide') + (masked ? 'Show IPs' : 'Mask IPs');
    $('mask').title = masked ? 'Show IP addresses' : 'Mask IP addresses';
    $('mask').setAttribute('aria-label', $('mask').title);
    $('search').placeholder = masked ? 'Search alias, interface or port' : 'Search address, interface or port';
    $('results').textContent = rows.length ? `${number(from + 1)}–${number(to)} of ${number(rows.length)}` : '0 events';
    $('prev').disabled = from === 0;
    $('next').disabled = to >= rows.length;
    $('no-results').hidden = !!rows.length;
    $('rows').replaceChildren();
    for (const row of rows.slice(from, to)) {
      const tr = $('rows').insertRow();
      const stamp = new Date(row.time).toISOString();
      const time = overview && stamp.slice(0, 10) === new Date(summary.last).toISOString().slice(0, 10) ?
        stamp.slice(11, 19) : stamp.slice(0, 19).replace('T', ' ');
      const cell = (text, css = '') => {
        const td = tr.insertCell(); td.textContent = text; td.className = css; return td;
      };
      cell(time + (row.timing === 'explicit' ? '' : ' *'), 'mono').title = R.date(row.time) + ' · ' + labels[row.timing];
      cell(row.name).title = C.TYPES[row.type];
      const chip = document.createElement('span');
      chip.className = 'action ' + row.action;
      chip.textContent = row.action;
      cell('').appendChild(chip);
      cell(row.protocol); cell(address(row.src), 'mono'); cell(address(row.dst), 'mono');
      cell(row.dport ?? '—', 'mono'); cell(row.iface).title = 'Direction: ' + row.direction;
    }
  }

  function renderReport() {
    const s = summary, mode = format(), live = mode === 'loki';
    const includeMap = $('include-map');
    $('include-reporter-label').hidden = !live;
    if (!live) $('include-reporter').checked = false;
    includeMap.disabled = !live && !s.map.located && !s.map.identified;
    if (includeMap.disabled) includeMap.checked = false;
    $('export-geo').textContent = live ? 'Map panels need a TSR stream enriched with --mmdb.' :
      includeMap.disabled ? 'No known source locations. Load a City database in Settings or try the demo.' :
        R.coverage(s) + '. Map exports include approximate regions and countries.';
    const scheme = palette();
    const swatches = scheme === 'lcars' ? R.palettes[scheme] : plotColors;
    $('report-title').parentElement.classList.toggle('lcars-summary', scheme === 'lcars');
    const preview = $('palette-preview');
    preview.className = scheme;
    preview.replaceChildren();
    for (const label of ['Records', ...C.ACTIONS]) {
      const tile = document.createElement('span');
      tile.style.setProperty('--swatch', swatches[label]);
      tile.textContent = label;
      preview.append(tile);
    }
    const printable = mode === 'html';
    $('palette-note').textContent = scheme === 'lcars' ?
      (printable ? 'LCARS (Alpha) uses a black background and colored rails in both modes.' :
        'LCARS (Alpha) exports the panel colors. Select Dark in Grafana. The curved frame is exclusive to HTML.') :
      (printable ? 'The report opens in your current appearance. You can switch modes inside the file.' :
        'Match the sun or moon to your Grafana theme before exporting. Grafana controls the background.');
    $('report-title').textContent = live ? 'Live dashboard' : mode === 'html' ? 'Report summary' : 'Snapshot summary';
    const items = live ? [
      ['Source', 'Loki'], ['Stream', '{job="tsr"}'], ['Refresh', '1 minute'],
      ['Panels', R.lokiDashboard(included()).panels.length]
    ] : [
      ['Dataset', demo ? 'Synthetic demo' : 'Local data'], ['Events', number(s.total)],
      ['Blocked / allowed / observed', C.ACTIONS.map(a => number(s.counts[a])).join(' / ')],
      ['Unique sources', number(s.sources)],
      ['First event', s.total ? R.date(s.first) : '—'], ['Last event', s.total ? R.date(s.last) : '—'],
      ...(mode === 'snapshot' && s.total ? [['Panels', R.snapshot(s, { include: included() }).panels.length]] : [])
    ];
    $('report-preview').innerHTML = items.map(([name, value]) => `<div>${name}<b>${value}</b></div>`).join('');
    $('report-help').textContent = live ?
      'Import the JSON in Grafana and select your Loki source. Set up ingestion separately. Reporter status requires the separate tsr_reporter job. Demo events never enter the reporter.' :
      (!s.total ? 'Select or import events first.' :
        'Includes the firewall and time range shown above. Event table searches do not apply. No IP addresses are exported. ' +
        (mode === 'html' ? 'Open the file locally and use Print to save a PDF.' : 'In Grafana, go to Dashboards → New → Import and upload the JSON file.'));
    $('download').disabled = !live && !s.total;
    $('download').innerHTML = icon('download') + (mode === 'html' ? 'Download report' : 'Download dashboard');
  }

  $('download').onclick = () => {
    const mode = format(), html = mode === 'html';
    const opts = { demo, include: included(), palette: palette(), appearance: document.documentElement.dataset.theme };
    const body = html ? R.html(summary, opts) : JSON.stringify(mode === 'loki' ? R.lokiDashboard(opts.include, opts.palette, opts.appearance) :
      R.snapshot(summary, opts), null, 2);
    const link = document.createElement('a');
    link.download = 'tsr-' + (mode === 'loki' ? 'loki' : (demo ? 'demo-' : '') + (html ? 'report' : 'snapshot')) +
      (opts.palette === 'lcars' ? '-lcars' : '') + (html ? '.html' : '.json');
    link.href = URL.createObjectURL(new Blob([body], { type: html ? 'text/html;charset=utf-8' : 'application/json' }));
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 30000);
  };

  function useDatabase(next) {
    if (!demo) G.enrich(events, next);
    database = next;
    $('include-map').checked = false;
    $('remove-city').disabled = !database;
    $('city-state').textContent = database ? database.edition + ' · built ' + database.built +
      ' · ' + (demo ? 'Ready for local imports.' : R.coverage(R.summarize(events)) + '.') : 'No database loaded.';
    map.clear();
    render();
  }
  $('choose-city').onclick = () => $('city-file').click();
  $('remove-city').onclick = () => useDatabase(null);
  $('city-file').onchange = async () => {
    const file = $('city-file').files[0];
    if (!file) return;
    $('choose-city').disabled = $('remove-city').disabled = true;
    $('city-state').textContent = 'Reading City database locally…';
    try {
      if (file.size > G.MAX_BYTES) throw new C.Invalid('The database exceeds 192 MiB.');
      useDatabase(G.open(new Uint8Array(await file.arrayBuffer())));
    } catch (e) {
      $('city-state').textContent = (e instanceof C.Invalid ? e.message : 'Unable to open the City database.') +
        (database ? ' Previous database retained.' : ' No database loaded.');
    } finally {
      $('choose-city').disabled = false;
      $('remove-city').disabled = !database;
      $('city-file').value = '';
    }
  };

  function addProfile(source) {
    const div = document.createElement('div');
    div.className = 'profile';
    div.innerHTML = '<label class="field">Profile name<input class="name" maxlength="32" autocomplete="off"></label>' +
      '<label class="field">Firewall type<select class="type"></select></label>' +
      '<label class="field">UTC offset<input class="zone" maxlength="6" placeholder="+00:00"></label>' +
      '<button class="icon" aria-label="Remove profile" title="Remove profile">' + icon('remove') + '</button>';
    div.querySelector('.name').value = source.name;
    options(div.querySelector('.type'), Object.entries(C.TYPES));
    div.querySelector('.type').value = source.type;
    div.querySelector('.zone').value = source.offset;
    div.querySelector('button').onclick = () => { div.remove(); markDraft(); };
    $('profiles').append(div);
  }

  function markDraft() {
    profileDraft = true;
    $('saved').className = '';
    $('saved').textContent = 'Unsaved changes';
  }

  function renderProfiles() {
    $('profiles').replaceChildren();
    profiles.forEach(addProfile);
    $('saved').textContent = '';
    $('saved').className = '';
    profileDraft = false;
  }

  $('profiles').oninput = markDraft;
  $('add-profile').onclick = () => {
    if ($('profiles').children.length >= 24) { $('saved').textContent = 'Maximum 24 profiles.'; return; }
    addProfile({ name: '', type: 'pfsense', offset: '+00:00' });
    markDraft();
    $('profiles').lastChild.querySelector('input').focus();
  };
  $('discard').onclick = renderProfiles;
  $('save').onclick = () => {
    try {
      profiles = validProfiles([...$('profiles').children].map(row => ({
        name: row.querySelector('.name').value, type: row.querySelector('.type').value, offset: row.querySelector('.zone').value
      })));
      renderProfiles();
      try {
        localStorage.setItem(KEY, JSON.stringify(profiles));
        $('saved').textContent = 'Profiles saved on this device.';
      } catch {
        $('saved').textContent = 'Storage unavailable. Profiles apply to this session only.';
      }
    } catch (e) {
      $('saved').textContent = e.message;
      $('saved').className = 'error';
    }
  };

  function manageData() {
    $('session-stats').textContent = `${number(events.length)} events in memory. ${number(rejected)} rejected lines. ${demo ? 'Synthetic demo.' : 'Local data.'}`;
    $('data-dialog').showModal();
  }
  $('manage-data').onclick = $('data-menu').onclick = manageData;
  $('demo-data').onclick = () => { $('data-dialog').close(); setData(D.demo(), true); };
  $('clear-data').onclick = () => { $('data-dialog').close(); setData([], false); };
  document.querySelectorAll('[data-close]').forEach(button => { button.onclick = () => button.closest('dialog').close(); });

  function showFile(file) {
    sample = false;
    selectedFile = file;
    if (file) $('paste').value = '';
    else $('file').value = '';
    $('file-name').replaceChildren(document.createTextNode(file ? file.name : 'Choose a log file or drop it here'));
    $('file-name').insertAdjacentHTML('afterbegin', icon('upload'));
    $('import-result').textContent = '';
    importToken++;
    $('apply-import').disabled = false;
  }

  const active = () => profiles[Number($('source').value)];
  function updateHint() {
    const source = active();
    $('source-hint').textContent = C.TYPES[source.type] + ' · ' + formats[source.type] + ' · UTC' + source.offset;
  }
  $('source').onchange = () => {
    if (sample) {
      sample = false;
      $('paste').value = '';
    }
    updateHint();
    $('import-result').textContent = '';
    importToken++;
    $('apply-import').disabled = false;
  };
  $('import').onclick = () => {
    options($('source'), profiles.map((p, index) => [String(index),
      p.name === C.TYPES[p.type] ? p.name : p.name + ' · ' + C.TYPES[p.type]]));
    $('sample').hidden = !demo && events.length > 0;
    const selectedIndex = profiles.findIndex(p => keyOf(p) === $('firewall').value);
    if (selectedIndex >= 0) $('source').value = String(selectedIndex);
    updateHint();
    $('import-note').textContent = (demo ? 'A valid import replaces the demo. ' : 'Records append to this session. ') +
      'Choose the matching profile. Logs stay on this device.';
    showFile(null);
    $('import-dialog').showModal();
  };
  $('edit-settings').onclick = () => $('import-dialog').close();
  $('import-dialog').onclose = () => { $('paste').value = ''; showFile(null); };
  $('file').onchange = () => showFile($('file').files[0] || null);
  $('paste').oninput = () => showFile(null);
  $('drop').ondragover = e => { e.preventDefault(); $('drop').classList.add('drag'); };
  $('drop').ondragleave = () => $('drop').classList.remove('drag');
  $('drop').ondrop = e => {
    e.preventDefault(); $('drop').classList.remove('drag');
    if (e.dataTransfer.files.length === 1) showFile(e.dataTransfer.files[0]);
    else { showFile(null); $('import-result').textContent = 'Select one file per import.'; }
  };
  $('sample').onclick = () => {
    showFile(null);
    sample = true;
    const type = active().type;
    $('paste').value = [1, 2, 3].map(i => D.example(type, Date.now() - i * 12000, i, [0, 443, 53, 22][i], i !== 2, i === 2, i === 3)).join('\n');
    $('import-result').className = '';
    $('import-result').textContent = 'Synthetic sample. Your next log import will replace it.';
  };

  $('apply-import').onclick = async () => {
    const token = ++importToken, file = selectedFile, source = active();
    const result = $('import-result');
    result.className = 'error';
    $('apply-import').disabled = true;
    try {
      if (file && file.size > C.MAX_BYTES) throw new C.Invalid('The file exceeds 5 MiB. Choose a smaller excerpt.');
      const text = file ? await file.text() : $('paste').value;
      if (token !== importToken || !$('import-dialog').open) return;
      if (!text.trim()) throw new C.Invalid('Choose a file or paste log lines.');
      const parsed = C.read(text, source, Date.now(), file?.lastModified || undefined);
      const detail = Object.entries(parsed.errors).map(([k, v]) => k + ' (' + number(v) + ')').join(', ');
      if (!parsed.events.length) throw new C.Invalid('No records matched this profile. ' + detail);
      const old = demo ? [] : events;
      if (old.length + parsed.events.length > C.MAX_LINES) throw new C.Invalid('Session limit is 50,000 records. Clear events first.');
      const rows = old.concat(parsed.events).sort((a, b) => b.time - a.time);
      setData(rows, sample, (demo ? 0 : rejected) + parsed.rejected);
      $('import-dialog').close();
      notice(`Imported ${number(parsed.events.length)} records from ${source.name}. ${number(parsed.rejected)} rejected. ${detail}` +
        (summary.missing + summary.inferred ? ` * ${summary.missing} at import time, ${summary.inferred} with inferred year or zone.` : ''));
    } catch (e) {
      result.textContent = e instanceof C.Invalid ? e.message : 'Unable to read this file. Select a UTF-8 text log.';
    } finally { if (token === importToken) $('apply-import').disabled = false; }
  };

  $('mask').onclick = () => { masked = !masked; $('search').value = ''; offset = 0; renderTable(); };
  $('prev').onclick = () => { offset = Math.max(0, offset - pageSize); renderTable(); };
  $('next').onclick = () => { offset += pageSize; renderTable(); };
  $('reset').onclick = () => { clearSearch(); $('firewall').value = ''; $('period').value = '0'; render(); };
  for (const id of ['search', 'decision', 'protocol']) $(id).oninput = () => { offset = 0; renderTable(); };
  for (const id of ['firewall', 'period']) $(id).onchange = () => { offset = 0; render(); };
  $('sections').onchange = renderReport;
  $('palettes').onchange = renderReport;
  $('formats').onchange = render;
  window.addEventListener('hashchange', () => {
    notice();
    offset = 0;
    render();
    window.scrollTo(0, 0);
  });
  new ResizeObserver(drawChart).observe($('chart'));
  setData(events, true);
})();
