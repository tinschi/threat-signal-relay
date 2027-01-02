// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
(function () {
  const { TYPES, ACTIONS, VERSION } = typeof module !== 'undefined' ? require('./core.js') : globalThis.TSRCore;
  const geo = typeof module !== 'undefined' ? require('./geo.js') : globalThis.TSRGeo;
  const world = typeof module !== 'undefined' ? require('./world.js') : globalThis.TSRWorld;
  const styles = typeof module !== 'undefined' ? require('./reportstyle.js') : globalThis.TSRReportStyle;
  const maxCells = 300;
  const attribution = 'Geolocation data by MaxMind · https://www.maxmind.com';
  const palettes = {
    standard: { Records: '#c2cecc', Blocked: '#ffac50', Allowed: '#71d578', Observed: '#b69be9',
      'Unique sources': '#b69be9', map: '#ffac50', breakdowns: ['#c2cecc', '#71d578', '#b69be9'] },
    lcars: { Records: '#ffb346', Blocked: '#ff7766', Allowed: '#9999ff', Observed: '#cc99cc',
      'Unique sources': '#ffcc99', map: '#ffb346', breakdowns: ['#cc99cc', '#ffb346', '#9999ff'] }
  };
  const colors = palettes.standard;
  const daylight = { Records: '#506663', Blocked: '#a64e07', Allowed: '#207235', Observed: '#7354a4',
    'Unique sources': '#7354a4', map: '#c26208', breakdowns: ['#506663', '#207235', '#7354a4'] };

  function fieldColors(palette, appearance) {
    if (!Object.hasOwn(palettes, palette)) throw new Error('Unknown palette.');
    return palette === 'standard' && appearance === 'light' ? daylight : palettes[palette];
  }

  const sections = ['timeline', 'firewalls', 'ports', 'protocols'];
  const date = ms => new Date(ms).toISOString().slice(0, 19).replace('T', ' ') + ' UTC';

  function ranked(map) {
    return [...map.entries()].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])));
  }

  // Aggregate at the boundary. Never send event objects, profile labels, or addresses to a renderer.
  function summarize(events) {
    const addresses = new Set();
    const counts = { Blocked: 0, Allowed: 0, Observed: 0 };
    const types = new Map(), protocols = new Map(), ports = new Map();
    const cells = new Map(), countries = new Map(), labels = new Map();
    let located = 0, identified = 0;
    const inc = (map, key) => map.set(key, (map.get(key) || 0) + 1);
    let first = Infinity, last = -Infinity, inferred = 0, missing = 0;
    for (const e of events) {
      first = Math.min(e.time, first);
      last = Math.max(e.time, last);
      addresses.add(e.src);
      counts[e.action]++;
      if (e.action === 'Blocked' && e.geo) {
        const { cell, country } = e.geo;
        if (geo.validCountry(country)) { inc(countries, country); identified++; }
        if (geo.validCell(cell)) {
          inc(cells, cell);
          located++;
          if (!labels.has(cell)) labels.set(cell, new Set());
          if (geo.validCountry(country)) labels.get(cell).add(country);
        }
      }
      inc(types, TYPES[e.type]);
      inc(protocols, e.protocol);
      if (e.dport !== null) inc(ports, e.dport);
      if (e.timing === 'import') missing++;
      else if (e.timing !== 'explicit') inferred++;
    }
    const empty = !events.length;
    if (empty) first = last = 0;
    const span = last - first;
    const step = [1000, 5000, 10000, 30000, 60000, 300000, 900000, 3600000, 21600000, 86400000]
      .find(s => span < 60 * s) || Math.ceil(span / 59 / 86400000) * 86400000;
    const start = Math.floor(first / step) * step;
    const bins = Array.from({ length: empty ? 0 : Math.floor((last - start) / step) + 1 }, (_, i) =>
      ({ time: start + i * step, Blocked: 0, Allowed: 0, Observed: 0, total: 0 }));
    for (const e of events) {
      const bucket = bins[Math.floor((e.time - start) / step)];
      bucket[e.action]++;
      bucket.total++;
    }
    const map = { located, identified, totalCells: cells.size, countries: ranked(countries).slice(0, 10),
      cells: ranked(cells).slice(0, maxCells).map(([cell, count]) => ({ cell, count, codes: [...labels.get(cell)].sort() })) };
    return { total: events.length, sources: addresses.size, counts, first, last, step, bins, missing, inferred, map,
      firewalls: ranked(types), protocols: ranked(protocols), ports: ranked(ports).slice(0, 10) };
  }

  function applyPalette(board, palette, appearance) {
    const theme = fieldColors(palette, appearance);
    const lcars = palette === 'lcars';
    if (lcars) {
      board.title += ' · LCARS (Alpha)';
      board.description += ' LCARS (Alpha) is designed for the Grafana dark theme.';
      board.tags.push('LCARS');
    }
    const fixed = fixedColor => ({ mode: 'fixed', fixedColor });
    const byName = (name, properties) => ({ matcher: { id: 'byName', options: name }, properties });
    for (const p of board.panels) {
      const { defaults, overrides } = p.fieldConfig;
      if (p.type === 'stat') {
        p.options.colorMode = lcars ? 'background_solid' : 'value';
        defaults.color = fixed(theme[p.title] || theme[p.title.startsWith('AbuseIPDB') ? 'Allowed' :
          p.title.startsWith('DShield') ? 'Records' : 'Blocked']);
      }
      if (p.type === 'timeseries') {
        for (const action of ACTIONS) {
          overrides.push(byName(action, [{ id: 'color', value: fixed(theme[action]) }]));
        }
      }
      if (p.type === 'table' || p.type === 'bargauge') {
        const index = p.title.startsWith('Firewall') ? 0 : p.title.startsWith('Destination') ? 1 : 2;
        const color = fixed(p.title.startsWith('Top countries') ? theme.map : theme.breakdowns[index]);
        if (p.type === 'bargauge') defaults.color = color;
        else overrides.push(byName('Records', [{ id: 'color', value: color },
          { id: 'custom.cellOptions', value: { type: 'color-text' } }]));
      }
    }
    return board;
  }

  function dashboard(title, description, from, to) {
    return { id: null, uid: null, title, description, tags: ['TSR', 'firewall'], timezone: 'utc',
      schemaVersion: 39, version: 1, editable: true, refresh: '', time: { from, to },
      templating: { list: [] }, annotations: { list: [] }, panels: [] };
  }

  function panel(board, type, title, x, y, w, h, options = {}) {
    const p = { id: board.panels.length + 1, type, title, gridPos: { x, y, w, h }, options,
      fieldConfig: { defaults: { decimals: 0 }, overrides: [] }, targets: [] };
    board.panels.push(p);
    return p;
  }

  // Grafana's built-in snapshot query takes data frames in column-major order.
  function frame(p, names, types, rows) {
    const ds = { type: 'grafana', uid: 'grafana' };
    const fields = names.map((name, i) => ({ name, type: types[i], config: {} }));
    p.datasource = ds;
    p.targets.push({ refId: 'A', datasource: ds, queryType: 'snapshot',
      snapshot: [{ schema: { refId: 'A', name: p.title, fields },
        data: { values: names.map((_, i) => rows.map(row => row[i])) } }] });
  }

  function info(s, demo) {
    return (demo ? 'Synthetic demo' : 'Local import') + ' · ' + date(s.first) + ' – ' + date(s.last) +
      ' · ' + s.missing + ' at import time · ' + s.inferred + ' with inferred year or zone. ' +
      'Static counts of log records. No addresses, raw text or automatic abuse submissions.';
  }

  function coverage(s) {
    const { located, totalCells } = s.map;
    return located.toLocaleString('en-US') + ' of ' + s.counts.Blocked.toLocaleString('en-US') + ' blocked events located' +
      (totalCells > maxCells ? ' · top ' + maxCells + ' of ' + totalCells.toLocaleString('en-US') + ' cells shown' : '');
  }

  function mapPanels(board, y, palette, live, appearance) {
    const style = { color: { fixed: fieldColors(palette, appearance).map }, opacity: 0.8,
      size: { field: live ? 'Value' : 'Records', fixed: 6, min: 4, max: 18 },
      symbol: { mode: 'fixed', fixed: 'img/icons/marker/circle.svg' } };
    const map = panel(board, 'geomap', 'Tactical map · blocked events', 0, y, 16, 12, {
      view: { id: 'coords', lat: 22, lon: 0, zoom: 1.4 },
      controls: { showZoom: true, mouseWheelZoom: false }, tooltip: { mode: 'details' },
      basemap: { type: 'geojson', name: 'Countries', tooltip: false, config: {
        src: 'public/maps/countries.geojson', rules: [], style: { color: { fixed: palette === 'lcars' ? '#997da9' : '#74837b' }, opacity: 0.46, lineWidth: 1 } } },
      layers: [{ type: 'markers', name: 'Blocked events', tooltip: true,
        location: { mode: 'geohash', geohash: 'geohash' }, config: { style, showLegend: false } }]
    });
    const countries = panel(board, 'bargauge', 'Top countries · blocked events', 16, y, 8, 12,
      { orientation: 'horizontal', displayMode: 'basic', reduceOptions: { values: false, calcs: ['lastNotNull'], fields: '' } });
    countries.fieldConfig.defaults.min = 0;
    return { map, countries };
  }

  function snapshot(s, { demo = false, include = sections, palette = 'standard', appearance = 'dark' } = {}) {
    if (!s.total) throw new Error('No matching events to export.');
    const note = info(s, demo) + (include.includes('map') ? ' ' + coverage(s) + '. Approximate source locations. ' +
      (demo ? 'Fictional locations.' : attribution) : '');
    const board = dashboard('ThreatSignalRelay · ' + (demo ? 'Demo' : 'Firewall') + ' snapshot · ' + date(s.last),
      note, new Date(s.bins[0].time).toISOString(), new Date(s.bins.at(-1).time + s.step).toISOString());
    board.timepicker = { hidden: true };
    panel(board, 'text', 'Scope', 0, 0, 24, 4, { mode: 'markdown', content: note });
    const stats = [['Records', s.total], ...ACTIONS.map(a => [a, s.counts[a]]), ['Unique sources', s.sources]];
    stats.forEach(([label, count], i) => {
      const p = panel(board, 'stat', label, i * 5, 4, i === 4 ? 4 : 5, 4,
        { graphMode: 'none', textMode: 'value', reduceOptions: { calcs: ['lastNotNull'], fields: '', values: false } });
      frame(p, [label], ['number'], [[count]]);
    });
    let y = 8;
    if (include.includes('map')) {
      const { map, countries } = mapPanels(board, y, palette, false, appearance);
      frame(map, ['geohash', 'Records'], ['string', 'number'], s.map.cells.map(p => [p.cell, p.count]));
      const top = s.map.countries;
      frame(countries, top.map(([code]) => geo.countryName(code)), top.map(() => 'number'), [top.map(([, n]) => n)]);
      y += 12;
    }
    if (include.includes('timeline')) {
      const p = panel(board, 'timeseries', 'Records by action · UTC', 0, y, 24, 9,
        { legend: { displayMode: 'list', placement: 'bottom', showLegend: true }, tooltip: { mode: 'multi' } });
      p.fieldConfig.defaults.custom = { drawStyle: 'bars', fillOpacity: 70, stacking: { mode: 'normal', group: 'A' } };
      frame(p, ['Time', ...ACTIONS], ['time', 'number', 'number', 'number'],
        s.bins.map(b => [b.time, ...ACTIONS.map(a => b[a])]));
      y += 9;
    }
    const tables = [['firewalls', 'Firewall type'], ['ports', 'Destination port'], ['protocols', 'Protocol']]
      .filter(([key]) => include.includes(key));
    tables.forEach(([key, title], i) => {
      const w = 24 / tables.length;
      const p = panel(board, 'table', title + (key === 'ports' ? ' · top 10' : ''), i * w, y, w, 10,
        { showHeader: true });
      frame(p, [title, 'Records'], ['string', 'number'], s[key].map(([label, value]) => [String(label), value]));
    });
    return applyPalette(board, palette, appearance);
  }

  // Live dashboards depend only on a stable, low-cardinality job label. No local UIDs.
  function lokiDashboard(include = sections, palette = 'standard', appearance = 'dark') {
    const board = dashboard('ThreatSignalRelay · Firewall activity',
      'Live observations from the TSR JSONL stream. Counts are log records, not attacks.', 'now-6h', 'now');
    const ds = { type: 'loki', uid: '$' + '{DS_LOKI}' };
    board.__inputs = [{ name: 'DS_LOKI', label: 'Loki', description: 'Select the Loki source for TSR records',
      type: 'datasource', pluginId: 'loki', pluginName: 'Loki' }];
    board.refresh = '1m';
    const selector = '{job="tsr"} | json | __error__="" | schema="tsr1"';
    function query(p, expr, legend, instant = true) {
      p.datasource = ds;
      p.targets = [{ refId: 'A', expr, legendFormat: legend, queryType: instant ? 'instant' : 'range', datasource: ds }];
    }
    ['Records', ...ACTIONS].forEach((label, i) => {
      const filter = i ? ' | action="' + label + '"' : '';
      query(panel(board, 'stat', label, 6 * i, 0, 6, 4, { graphMode: 'none', textMode: 'value' }),
        'sum(count_over_time(' + selector + filter + ' [$__range])) or vector(0)', label);
    });
    let y = 4;
    if (include.includes('reporter')) {
      const stats = [['confirmed', 'AbuseIPDB · confirmed'], ['transported', 'DShield · HTTP delivered'],
        ['uncertain', 'Uncertain'], ['failed', 'Failed']];
      stats.forEach(([key, title], i) => {
        const p = panel(board, 'stat', title + ' · 24h', i * 6, y, 6, 4, { graphMode: 'none', textMode: 'value' });
        p.description = 'Latest reporter poll, rolling 24 hours. DShield counts packets with successful HTTP transport. Ingestion remains unconfirmed.';
        query(p, 'last_over_time({job="tsr_reporter"} | json | __error__="" | schema="tsr_reporter" | state="running" | keep ' +
          key + ' | unwrap ' + key + ' | __error__="" [5m])', title);
      });
      y += 4;
    }
    if (include.includes('map')) {
      const { map, countries } = mapPanels(board, y, palette, true, appearance);
      const blocked = selector + ' | action="Blocked"';
      const group = (key, regex, k) => 'topk(' + k + ', sum by (' + key + ') (count_over_time(' +
        blocked + ' | ' + key + '=~"' + regex + '" [$__range])))';
      query(map, group('geohash', '[0-9bcdefghjkmnpqrstuvwxyz]{3}', maxCells), '{{geohash}}');
      map.transformations = [{ id: 'labelsToFields', options: { mode: 'columns', keepLabels: ['geohash'] } },
        { id: 'merge', options: {} }];
      map.description = 'Top ' + maxCells + ' coarse source cells. Counts are observations. ' + attribution;
      query(countries, group('tsr_country', '[A-Z]{2}', 10), '{{tsr_country}}');
      countries.description = 'Country codes from the source database. ' + attribution;
      y += 12;
    }
    if (include.includes('timeline')) {
      query(panel(board, 'timeseries', 'Records by action', 0, y, 24, 9),
        'sum by (action) (count_over_time(' + selector + ' [$__auto]))', '{{action}}', false);
      y += 9;
    }
    const dimensions = [['firewalls', 'firewall', 'Firewall type'], ['ports', 'dport', 'Destination ports'],
      ['protocols', 'protocol', 'Protocol']].filter(([key]) => include.includes(key));
    dimensions.forEach(([, field, title], i) => {
      const w = 24 / dimensions.length;
      const filter = field === 'dport' ? ' | dport!=""' : '';
      const q = 'sum by (' + field + ') (count_over_time(' + selector + filter + ' [$__range]))';
      query(panel(board, 'bargauge', title, w * i, y, w, 9, { orientation: 'horizontal', displayMode: 'basic' }),
        field === 'dport' ? 'topk(10, ' + q + ')' : q, '{{' + field + '}}');
    });
    return applyPalette(board, palette, appearance);
  }

  // The stream is for aggregate dashboards only; it cannot establish a source or a WAN flow.
  function record(e) {
    const row = { schema: 'tsr1', time: new Date(e.time).toISOString(), timing: e.timing,
      firewall: TYPES[e.type], action: e.action, protocol: e.protocol, version: e.version };
    if (e.dport !== null) row.dport = e.dport;
    if (e.action === 'Blocked' && e.geo) {
      if (geo.validCell(e.geo.cell)) row.geohash = e.geo.cell;
      if (geo.validCountry(e.geo.country)) row.tsr_country = e.geo.country;
    }
    return row;
  }

  function escape(value) {
    return String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  }

  function mapSvg(s, palette = 'standard') {
    if (!Object.hasOwn(palettes, palette)) throw new Error('Unknown palette.');
    const { cells } = s.map;
    const peak = cells[0]?.count || 1;
    const points = cells.map(({ cell, count, codes }) => {
      const { lat, lon } = geo.center(cell);
      const x = ((lon + 180) * 3).toFixed(2), y = ((90 - lat) * 3).toFixed(2);
      const r = (3 + 15 * Math.sqrt(count / peak)).toFixed(1);
      const label = (codes.map(geo.countryName).join(' / ') || 'Unknown country') + ' · ' +
        count.toLocaleString('en-US') + ' blocked' + ' · cell ' + cell;
      return `<circle cx="${x}" cy="${y}" r="${r}" data-codes="${codes.join(' ')}"><title>${escape(label)}</title></circle>`;
    }).join('');
    const height = cells.some(p => geo.center(p.cell).lat < -62) ? 540 : 468;
    const water = palette === 'lcars' ? '#000' : 'var(--sea, #121618)';
    const land = palette === 'lcars' ? '#42344e' : 'var(--land, #3c4443)';
    return `<svg viewBox="0 0 1080 ${height}" role="img" aria-label="World map of approximate blocked source locations. ${coverage(s)}">
      <rect width="1080" height="540" fill="${water}"/>
      <path d="M0 90H1080M0 180H1080M0 270H1080M0 360H1080M0 450H1080M180 0V540M360 0V540M540 0V540M720 0V540M900 0V540" stroke="#89988d" stroke-opacity=".13" stroke-dasharray="3 5"/>
      <path d="${world}" transform="scale(.1)" fill="${land}" fill-rule="evenodd" stroke="${water}" stroke-width="9" stroke-linejoin="round"/>
      <g fill="${palette === 'lcars' ? palettes.lcars.map : 'var(--map-dot, #ffac50)'}" fill-opacity=".84" stroke="var(--map-edge, #ffcc84)" stroke-width=".8" stroke-opacity=".85">${points}</g></svg>`;
  }

  function printMap(s, palette, demo) {
    const rows = s.map.countries.map(([code, n]) => '<tr><td>' + escape(geo.countryName(code)) + '</td><td>' + n + '</td></tr>').join('');
    return '<section id="map"><div class="bar"><h2>Tactical map · blocked events</h2><small>' + coverage(s) + '</small></div>' +
      '<div class="locations"><div class="scope">' + mapSvg(s, palette) + '</div>' +
      '<table><thead><tr><th>Top countries</th><th>Events</th></tr></thead><tbody>' +
      rows + '</tbody></table></div><small>Approximate source locations · ' +
      (demo ? 'Fictional demo locations' : attribution) + ' · Boundaries by Natural Earth</small></section>';
  }

  function html(s, { demo = false, include = sections, palette = 'standard', appearance = 'dark' } = {}) {
    if (!s.total) throw new Error('No matching events to export.');
    if (!Object.hasOwn(palettes, palette)) throw new Error('Unknown palette.');
    const alpha = palette === 'lcars';
    const max = Math.max(...s.bins.map(b => b.total), 1);
    const cards = [['Records', s.total], ...ACTIONS.map(a => [a, s.counts[a]]), ['Unique sources', s.sources]];
    const tone = name => 'var(--' + (name === 'Unique sources' ? 'sources' : name.toLowerCase()) + ')';
    const numbers = cards.map(([k, v]) => '<div style="--tone:' + tone(k) + '">' + k +
      '<strong>' + v.toLocaleString('en-US') + '</strong></div>').join('');
    const bars = s.bins.map(b => '<div title="' + date(b.time) + ' · ' + b.total + '">' +
      ACTIONS.map(a => '<i style="height:' + (100 * b[a] / max) + '%;background:' + tone(a) + '"></i>').join('') + '</div>').join('');
    const key = ACTIONS.map(a => '<span style="--tone:' + tone(a) + '">' + a + '</span>').join('');
    const tables = [['firewalls', 'Firewall type'], ['ports', 'Top destination ports'], ['protocols', 'Protocol']]
      .filter(([id]) => include.includes(id)).map(([id, title]) =>
        '<section><h2>' + title + '</h2><table><thead><tr><th>Group</th><th>Records</th></tr></thead><tbody>' +
        s[id].map(([k, v]) => '<tr><td>' + escape(k) + '</td><td>' + v + '</td></tr>').join('') +
        '</tbody></table></section>').join('');
    const timeline = include.includes('timeline') ? '<section id="activity"><div class="bar"><h2>Records by action</h2>' +
      '<div class="key">' + key + '</div></div><figure>' + bars + '</figure><small>' +
      date(s.bins[0].time) + ' · ' + s.step / 1000 + ' s per bar · peak ' + max + '</small></section>' : '';
    const rail = alpha ? '<nav class="rail" aria-label="Report sections"><a href="#overview">Overview</a>' +
      (include.includes('map') ? '<a href="#map">Map</a>' : '') + (timeline ? '<a href="#activity">Activity</a>' : '') +
      (tables ? '<a href="#details">Details</a>' : '') + '<i aria-hidden="true"></i></nav>' : '';
    // Keep reports script-free. The light/dark switch changes only this open document.
    const light = appearance === 'light';
    const controls = alpha ? '<div class="edition">LCARS (Alpha)</div>' :
      '<fieldset class="controls" aria-label="Appearance">' +
      '<label><input id="day" type="radio" name="theme"' + (light ? ' checked' : '') + '>Light</label>' +
      '<label><input id="night" type="radio" name="theme"' + (light ? '' : ' checked') + '>Dark</label></fieldset>';
    return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
      '<meta http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;; style-src &#39;unsafe-inline&#39;; base-uri &#39;none&#39;; form-action &#39;none&#39;">' +
      '<title>TSR · Firewall report' + (alpha ? ' · LCARS (Alpha)' : '') + '</title><style>' + styles(alpha) + '</style></head>' +
      '<body class="' + palette + '"><div class="console"><header><div class="brand">ThreatSignal<span>Relay</span> <small>v' +
      VERSION + '</small></div>' + controls + '</header><div class="summary"><div class="bar"><h1>Firewall activity report</h1>' +
      (alpha ? '<div class="readout"><span>' + (demo ? 'Demo' : 'Local') + '</span><span>' + date(s.last).slice(11) + '</span></div>' : '') +
      '</div><p>' + escape(info(s, demo)) + '</p></div></div><div class="deck">' + rail +
      '<main id="overview"><div class="metrics">' + numbers + '</div>' +
      (include.includes('map') ? printMap(s, palette, demo) : '') + timeline +
      (tables ? '<div class="breakdowns" id="details">' + tables + '</div>' : '') +
      '</main><footer><b>Observe. Correlate. Report.</b>Counts describe firewall decisions, not verified attacks.</footer></div></body></html>';
  }

  const api = { summarize, snapshot, html, record, lokiDashboard, sections, date, colors, palettes, mapSvg, coverage, attribution };
  if (typeof module !== 'undefined') module.exports = api;
  else globalThis.TSRReports = api;
})();
