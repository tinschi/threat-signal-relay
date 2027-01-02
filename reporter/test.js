// SPDX-License-Identifier: AGPL-3.0-only
// Only aggregate simulation results reach the page. Comparisons send no requests.
'use strict';
window.tsrTest = (() => {
  const panel = document.createElement('dialog');
  panel.id = 'test-mode';
  panel.setAttribute('aria-labelledby', 'test-heading');
  panel.innerHTML = `
    <div class="sim-heading">
      <div><small id="test-profile"></small><h2 id="test-heading">Reporter test mode</h2></div>
      <button id="test-close" type="button" aria-label="Close test mode">×</button>
    </div>
    <p id="test-intro"></p>
    <div class="sim-controls">
      <label>Scenario
        <select id="test-case">
          <option value="logins">Scan followed by failed logins</option>
          <option value="single">Repeated alerts on one port</option>
          <option value="scan">Scan across two ports</option>
          <option value="block">Firewall blocks the first SYN</option>
          <option value="incomplete">Alerts without a complete handshake</option>
          <option value="ownership">Unowned WAN destination</option>
        </select>
      </label>
      <div><b id="test-port-label">Minimum distinct ports</b>
        <div id="test-ports" role="group" aria-labelledby="test-port-label"></div>
      </div>
    </div>
    <p id="test-settings"></p>
    <div class="sim-track" id="test-track" role="list" aria-label="First five minutes"></div>
    <div aria-live="polite" aria-atomic="true">
      <div id="test-evidence"></div>
      <div class="sim-cards">
        <article id="test-abuse"><div>AbuseIPDB</div><h3></h3><p></p><strong></strong></article>
        <article id="test-sans"><div>SANS DShield</div><h3></h3><p></p></article>
      </div>
      <p id="test-total"></p>
    </div>
    <div class="sim-foot"><span>No submissions · No settings saved</span>
      <button id="test-done" type="button">Done</button>
    </div>`;
  document.body.append(panel);
  const el = key => panel.querySelector('#test-' + key);
  const node = (tag, text) => {
    const out = document.createElement(tag);
    out.textContent = text;
    return out;
  };
  const time = seconds => [Math.floor(seconds / 60), seconds % 60].map(n => String(n).padStart(2, '0')).join(':');
  let sample, minimum;
  const frames = () => sample.variants[minimum][el('case').value];

  function decision(id, item) {
    const card = el(id);
    card.dataset.state = item.state;
    card.querySelector('h3').textContent = item.title;
    card.querySelector('p').textContent = item.detail;
    if (item.categories) {
      card.querySelector('strong').textContent = item.categories.length ?
        (item.categories.length > 1 ? 'Categories ' : 'Category ') + item.categories.join(', ') : '';
    }
  }

  function show() {
    const steps = frames();
    const frame = steps.at(-1);
    el('track').replaceChildren();
    for (const step of steps) {
      const event = step.abuse.state === 'ready' ? step.abuse.title :
        step.dshield.state === 'ready' ? 'Blocked packet' :
        step.logins === 2 ? 'Two failures' : step.packets ? step.dshield.title : step.abuse.title;
      const item = node('span', event);
      item.setAttribute('role', 'listitem');
      item.prepend(node('b', time(step.elapsed)));
      el('track').append(item);
    }
    el('evidence').replaceChildren();
    for (const [label, value] of [['WAN handshakes', frame.handshakes], ['Scan ports', frame.ports],
      ['Matched failures', frame.logins], ['Eligible blocks', frame.blocks]]) {
      const field = node('span', label);
      field.prepend(node('b', value));
      el('evidence').append(field);
    }
    decision('abuse', (steps.find(s => s.abuse.state === 'ready') || frame).abuse);
    decision('sans', (steps.find(s => s.dshield.state === 'ready') || frame).dshield);
    el('total').textContent = 'Simulated totals at ' + time(frame.elapsed) + '  ·  AbuseIPDB reports ' +
      frame.reports + '  ·  DShield packets ' + frame.packets;
  }


  function chooseMinimum(value) {
    minimum = value;
    for (const button of el('ports').children) button.setAttribute('aria-pressed', Number(button.value) === value);
    el('settings').textContent = (sample.dynamic ? 'Dynamic WAN' : 'Static WAN') +
      (sample.zeek ? '  ·  Zeek on' : '  ·  Zeek off') +
      (sample.cowrie ? '  ·  Cowrie ' + (sample.service === 22 ? 'SSH' : 'Telnet') : '  ·  Cowrie off, login events ignored') +
      (value === sample.ports ? '' : '  ·  Temporary comparison only');
    show();
  }

  function open(data, draft) {
    sample = data;
    minimum = sample.ports;
    el('profile').textContent = draft ? 'SETUP DRAFT  /  SYNTHETIC EVENTS' : 'EXAMPLE POLICY  /  SYNTHETIC EVENTS';
    el('intro').textContent = draft ?
      'Try your evidence rules on fictional sensors and addresses. Use Run checks for real data, labels and WAN ownership.' :
      'Five minutes of simulated events. To try your own rules, choose Test these settings in the setup wizard.';
    el('ports').replaceChildren();
    for (const key of Object.keys(sample.variants)) {
      const label = Number(key) === minimum ? (draft ? ' · Yours' : ' · Default') : '';
      const button = node('button', key + label);
      button.type = 'button';
      button.value = key;
      button.onclick = () => chooseMinimum(Number(key));
      el('ports').append(button);
    }
    el('case').value = 'logins';
    chooseMinimum(minimum);
    panel.showModal();
    panel.scrollTop = 0;
    el('case').focus({ preventScroll: true });
  }
  el('case').onchange = show;
  el('done').onclick = () => panel.close();
  el('close').onclick = () => panel.close();
  panel.onclose = () => { sample = null; };
  return { open, close() { if (panel.open) panel.close(); } };
})();
